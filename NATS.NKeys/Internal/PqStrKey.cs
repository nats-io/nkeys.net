using System;
using System.Security.Cryptography;

namespace NATS.NKeys.Internal;

/// <summary>
/// Post-quantum NKeys key strings as the Go implementation encodes them: the &lt;Role&gt;PQ&lt;Param&gt;
/// headers, hash IDs, and canonical-only decoding. Classical (Ed25519, X25519) strings are
/// refused here, never passed on to a classical decoder.
/// </summary>
internal static class PqStrKey
{
    public const int SeedLength = 32;

    // Unpadded Base32 length of header + payload + CRC16.
    internal const int MaxEncodedKeyLength = 4156;  // ML-DSA-87 public key
    internal const int MaxEncodedSeedLength = 61;
    internal const int MaxEncodedIdLength = 111;    // ML-DSA-87 SHA-512 ID

    private const byte PrefixSeed = NKeysConstants.PrefixByteSeed;
    private const byte PrefixPrivate = NKeysConstants.PrefixBytePrivate;

    private const byte PqLeadLow3 = 0x03;   // top 3 bits of 'P' in b0[2:0]
    private const byte PqByte1Mask = 0xFE;  // low 2 bits of 'P' + 5 bits of 'Q'
    private const byte PqByte1Value = 0xE0;
    private const byte PqIdBit = 0x08;      // b2[3]: 1 = hash ID
    private const byte PqSeedByte1Low = 0x1F;

    private const int XWingMLDsa44PublicKeySize = 1216 + 1312;
    private const int MLKem768EncapsulationKeySize = 1184;
    private const int MLKemQ = 3329;

    /// <summary>True when the string decodes as a post-quantum key, ID, private key or seed.</summary>
    public static bool IsPostQuantum(ReadOnlySpan<char> text)
    {
        // Every post-quantum string carries the characters "PQ" after the role: at 1 and 2, or
        // at 2 and 3 for a seed. This keeps classical keys off the full decode below.
        if (text.Length < 4 || !((text[1] == 'P' && text[2] == 'Q') || (text[0] == 'S' && text[2] == 'P' && text[3] == 'Q')))
            return false;

        if (!TryDecodeRaw(text, MaxEncodedKeyLength, out var raw))
        {
            return false;
        }

        try
        {
            if ((raw[0] & 0xF8) == PrefixSeed)
            {
                return TryParseSeed(raw, out _, out _);
            }

            return TryParseHeader(raw, allowPrivate: true, out _, out _, out _, out _);
        }
        finally
        {
            Array.Clear(raw, 0, raw.Length);
        }
    }

    /// <summary>
    /// Reads the role and algorithm of a post-quantum public key or hash ID from its header, and
    /// tells whether the payload has the length of a key or of an ID. No exception for other input.
    /// </summary>
    public static bool TryClassify(ReadOnlySpan<char> text, out PrefixByte role, out NKeysAlgorithm algorithm, out bool isId, out bool lengthOk)
    {
        role = default;
        algorithm = default;
        isId = false;
        lengthOk = false;
        if (text.Length < 4 || text[1] != 'P' || text[2] != 'Q' || !TryDecodeRaw(text, MaxEncodedKeyLength, out var raw))
        {
            return false;
        }

        if (!TryParseHeader(raw, allowPrivate: false, out var prefix, out algorithm, out isId, out var offset))
        {
            // Not a public key or ID, so it may be a private key: do not leave the decoded copy behind.
            Array.Clear(raw, 0, raw.Length);
            return false;
        }

        role = (PrefixByte)prefix;
        lengthOk = raw.Length - offset == (isId ? IdDigestSize(algorithm) : PublicKeySize(algorithm));
        return true;
    }

    /// <summary>Throws unless the role fits the algorithm.</summary>
    public static void CheckRole(PrefixByte role, NKeysAlgorithm algorithm) => CheckRoleAndAlgorithm(role, algorithm);

    /// <summary>Throws unless the role fits the algorithm and the seed has the right length.</summary>
    public static void CheckSeed(PrefixByte role, NKeysAlgorithm algorithm, ReadOnlySpan<byte> seed)
    {
        CheckRoleAndAlgorithm(role, algorithm);
        if (seed.Length != SeedLength)
        {
            throw new NKeysException("Invalid seed length.");
        }
    }

    public static string EncodeSeed(PrefixByte role, NKeysAlgorithm algorithm, ReadOnlySpan<byte> seed)
    {
        CheckSeed(role, algorithm, seed);

        // 32-bit header: S(5) | Role(5) | 'P'(5) | 'Q'(5) | Param(5) | zero(7)
        var param = Param(algorithm);
        var r = (byte)role;
        byte[] header =
        [
            (byte)(PrefixSeed | (r >> 5)),
            (byte)(((r & 0x18) << 3) | PqSeedByte1Low),
            (byte)((param >> 1) & 0x0F),
            (byte)((param & 0x01) << 7),
        ];
        return EncodeRaw(header, seed);
    }

    /// <summary>Decodes a post-quantum seed. Outer whitespace is trimmed.</summary>
    public static byte[] DecodeSeed(ReadOnlySpan<char> text, out PrefixByte role, out NKeysAlgorithm algorithm)
    {
        text = text.Trim();
        if (!TryDecodeRaw(text, MaxEncodedSeedLength, out var raw))
        {
            throw new NKeysException("Invalid seed encoding.");
        }

        try
        {
            if (!TryParseSeed(raw, out role, out algorithm))
            {
                throw new NKeysException("Invalid post-quantum seed.");
            }

            return raw.AsSpan(4).ToArray();
        }
        finally
        {
            Array.Clear(raw, 0, raw.Length);
        }
    }

    public static string EncodePublicKey(PrefixByte role, NKeysAlgorithm algorithm, ReadOnlySpan<byte> publicKey)
    {
        if (publicKey.Length != PublicKeySize(algorithm))
        {
            throw new NKeysException("Invalid public key length.");
        }

        return EncodeRaw(Header((byte)CheckRoleAndAlgorithm(role, algorithm), algorithm, isId: false), publicKey);
    }

    /// <summary>Decodes a full post-quantum public key. A hash ID is refused.</summary>
    public static byte[] DecodePublicKey(ReadOnlySpan<char> text, out PrefixByte role, out NKeysAlgorithm algorithm)
    {
        if (!TryDecodeRaw(text, MaxEncodedKeyLength, out var raw))
        {
            throw new NKeysException("Invalid public key encoding.");
        }

        try
        {
            if (!TryParseHeader(raw, allowPrivate: false, out var prefix, out algorithm, out var isId, out var offset))
            {
                throw new NKeysException("Invalid post-quantum public key.");
            }

            if (isId)
            {
                throw new NKeysException("Key ID is not a public key.");
            }

            if (raw.Length - offset != PublicKeySize(algorithm))
            {
                throw new NKeysException("Invalid public key length.");
            }

            // An X-Wing key starts with the ML-KEM-768 encapsulation key. Go nkeys refuses one that
            // fails the FIPS 203 check, and so does every provider when the key is loaded; checking
            // here makes the helpers that only read the string agree with them.
            if (algorithm == NKeysAlgorithm.XWingMLDsa44 && !IsValidMLKem768EncapsulationKey(raw.AsSpan(offset, MLKem768EncapsulationKeySize)))
            {
                throw new NKeysException("Invalid public key.");
            }

            role = (PrefixByte)prefix;
            return raw.AsSpan(offset).ToArray();
        }
        finally
        {
            // Whatever the text was, a seed or private key included, and whether or not it was accepted.
            Array.Clear(raw, 0, raw.Length);
        }
    }

    /// <summary>
    /// The FIPS 203 modulus check on an ML-KEM-768 encapsulation key (section 7.2): the first
    /// 1152 bytes hold 768 coefficients of 12 bits, each of which must be below q = 3329. The
    /// 32 bytes after them are a seed and take any value.
    /// </summary>
    public static bool IsValidMLKem768EncapsulationKey(ReadOnlySpan<byte> key)
    {
        if (key.Length != MLKem768EncapsulationKeySize)
        {
            return false;
        }

        for (var i = 0; i < MLKem768EncapsulationKeySize - 32; i += 3)
        {
            var even = key[i] | ((key[i + 1] & 0x0F) << 8);
            var odd = (key[i + 1] >> 4) | (key[i + 2] << 4);
            if (even >= MLKemQ || odd >= MLKemQ)
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>The hash ID of a raw public key: header with isID set, then H(public-key header || key).</summary>
    public static string EncodeId(PrefixByte role, NKeysAlgorithm algorithm, ReadOnlySpan<byte> publicKey)
    {
        var prefix = (byte)CheckRoleAndAlgorithm(role, algorithm);
        return EncodeRaw(Header(prefix, algorithm, isId: true), IdDigest(role, algorithm, publicKey));
    }

    /// <summary>The digest inside a hash ID: H(public-key header || key).</summary>
    public static byte[] IdDigest(PrefixByte role, NKeysAlgorithm algorithm, ReadOnlySpan<byte> publicKey)
    {
        if (publicKey.Length != PublicKeySize(algorithm))
        {
            throw new NKeysException("Invalid public key length.");
        }

        var prefix = (byte)CheckRoleAndAlgorithm(role, algorithm);
        var header = Header(prefix, algorithm, isId: false);
        var input = new byte[header.Length + publicKey.Length];
        header.CopyTo(input, 0);
        publicKey.CopyTo(input.AsSpan(header.Length));

        using HashAlgorithm hash = algorithm switch
        {
            NKeysAlgorithm.MLDsa65 => SHA384.Create(),
            NKeysAlgorithm.MLDsa87 => SHA512.Create(),
            _ => SHA256.Create(),
        };
        return hash.ComputeHash(input);
    }

    public static string IdFromPublicKey(ReadOnlySpan<char> publicKey)
    {
        var raw = DecodePublicKey(publicKey, out var role, out var algorithm);
        return EncodeId(role, algorithm, raw);
    }

    /// <summary>Decodes a post-quantum hash ID and returns its digest. A full public key is refused.</summary>
    public static byte[] DecodeId(ReadOnlySpan<char> text, out PrefixByte role, out NKeysAlgorithm algorithm)
    {
        role = default;
        algorithm = default;
        if (text.Length > MaxEncodedIdLength || !TryDecodeRaw(text, MaxEncodedIdLength, out var raw))
        {
            throw new NKeysException("Invalid post-quantum ID.");
        }

        try
        {
            if (!TryParseHeader(raw, allowPrivate: false, out var prefix, out algorithm, out var isId, out var offset)
                || !isId
                || raw.Length - offset != IdDigestSize(algorithm))
            {
                throw new NKeysException("Invalid post-quantum ID.");
            }

            role = (PrefixByte)prefix;
            return raw.AsSpan(offset).ToArray();
        }
        finally
        {
            // A private key string is short enough to get this far, and it holds the seed.
            Array.Clear(raw, 0, raw.Length);
        }
    }

    /// <summary>The private key string: the P prefix with the algorithm header over the 32-byte seed.</summary>
    public static string EncodePrivateKey(NKeysAlgorithm algorithm, ReadOnlySpan<byte> seed)
    {
        if (seed.Length != SeedLength)
        {
            throw new NKeysException("Invalid seed length.");
        }

        return EncodeRaw(Header(PrefixPrivate, algorithm, isId: false), seed);
    }

    // FIPS 204 public key lengths; the X-Wing curve key is the X-Wing key followed by an ML-DSA-44 key.
    internal static int PublicKeySize(NKeysAlgorithm algorithm) => algorithm switch
    {
        NKeysAlgorithm.MLDsa44 => 1312,
        NKeysAlgorithm.MLDsa65 => 1952,
        NKeysAlgorithm.MLDsa87 => 2592,
        NKeysAlgorithm.XWingMLDsa44 => XWingMLDsa44PublicKeySize,
        _ => throw new NKeysException("Invalid algorithm."),
    };

    // FIPS 204 signature lengths.
    internal static int SignatureSize(NKeysAlgorithm algorithm) => algorithm switch
    {
        NKeysAlgorithm.MLDsa44 => 2420,
        NKeysAlgorithm.MLDsa65 => 3309,
        NKeysAlgorithm.MLDsa87 => 4627,
        _ => throw new NKeysException("Not a signing algorithm."),
    };

    private static int IdDigestSize(NKeysAlgorithm algorithm) => algorithm switch
    {
        NKeysAlgorithm.MLDsa65 => 48,
        NKeysAlgorithm.MLDsa87 => 64,
        _ => 32,
    };

    // Base32 indices of the Param character: '2', '3', '5', 'W'.
    private static byte Param(NKeysAlgorithm algorithm) => algorithm switch
    {
        NKeysAlgorithm.MLDsa44 => 26,
        NKeysAlgorithm.MLDsa65 => 27,
        NKeysAlgorithm.MLDsa87 => 29,
        NKeysAlgorithm.XWingMLDsa44 => 22,
        _ => throw new NKeysException("Invalid algorithm."),
    };

    private static bool TryAlgorithm(int param, out NKeysAlgorithm algorithm)
    {
        switch (param)
        {
        case 26:
            algorithm = NKeysAlgorithm.MLDsa44;
            return true;
        case 27:
            algorithm = NKeysAlgorithm.MLDsa65;
            return true;
        case 29:
            algorithm = NKeysAlgorithm.MLDsa87;
            return true;
        case 22:
            algorithm = NKeysAlgorithm.XWingMLDsa44;
            return true;
        default:
            algorithm = default;
            return false;
        }
    }

    private static bool IsRole(byte prefix) =>
        prefix is NKeysConstants.PrefixByteAccount or NKeysConstants.PrefixByteCluster or NKeysConstants.PrefixByteServer
            or NKeysConstants.PrefixByteOperator or NKeysConstants.PrefixByteUser or NKeysConstants.PrefixByteCurve;

    // Curve keys are X-Wing only; signing roles are ML-DSA only.
    private static bool AllowedFor(byte prefix, NKeysAlgorithm algorithm) =>
        prefix == PrefixPrivate || (prefix == (byte)PrefixByte.Curve) == (algorithm == NKeysAlgorithm.XWingMLDsa44);

    private static PrefixByte CheckRoleAndAlgorithm(PrefixByte role, NKeysAlgorithm algorithm)
    {
        _ = Param(algorithm);
        if (!IsRole((byte)role) || !AllowedFor((byte)role, algorithm))
        {
            throw new NKeysException("Invalid role for the algorithm.");
        }

        return role;
    }

    // Non-seed header, 3 bytes: b0 = role | 0b011, b1 = 0b1110000 | param[4],
    // b2 = param[3:0] << 4 | isID << 3, low three bits reserved zero.
    private static byte[] Header(byte prefix, NKeysAlgorithm algorithm, bool isId)
    {
        var param = Param(algorithm);
        return
        [
            (byte)(prefix | PqLeadLow3),
            (byte)(PqByte1Value | ((param >> 4) & 0x01)),
            (byte)(((param & 0x0F) << 4) | (isId ? PqIdBit : 0)),
        ];
    }

    private static bool TryParseHeader(byte[] raw, bool allowPrivate, out byte prefix, out NKeysAlgorithm algorithm, out bool isId, out int offset)
    {
        prefix = (byte)(raw[0] & 0xF8);
        algorithm = default;
        isId = false;
        offset = 3;

        var isPrivate = prefix == PrefixPrivate;
        if (!(IsRole(prefix) || (isPrivate && allowPrivate))
            || (raw[0] & 0x07) != PqLeadLow3
            || raw.Length < 3
            || (raw[1] & PqByte1Mask) != PqByte1Value
            || (raw[2] & 0x07) != 0
            || !TryAlgorithm(((raw[1] & 0x01) << 4) | ((raw[2] & 0xF0) >> 4), out algorithm)
            || !AllowedFor(prefix, algorithm))
        {
            return false;
        }

        isId = (raw[2] & PqIdBit) != 0;
        return !(isPrivate && isId);
    }

    private static bool TryParseSeed(byte[] raw, out PrefixByte role, out NKeysAlgorithm algorithm)
    {
        role = default;
        algorithm = default;
        if (raw.Length != 4 + SeedLength || (raw[0] & 0xF8) != PrefixSeed)
        {
            return false;
        }

        var prefix = (byte)(((raw[0] & 0x07) << 5) | ((raw[1] & 0xC0) >> 3));
        if (!IsRole(prefix)
            || (raw[1] & 0x3F) != PqSeedByte1Low
            || (raw[2] & 0xF0) != 0
            || (raw[3] & 0x7F) != 0
            || !TryAlgorithm(((raw[2] & 0x0F) << 1) | ((raw[3] & 0x80) >> 7), out algorithm)
            || !AllowedFor(prefix, algorithm))
        {
            return false;
        }

        role = (PrefixByte)prefix;
        return true;
    }

    private static string EncodeRaw(byte[] header, ReadOnlySpan<byte> payload)
    {
        var raw = new byte[header.Length + payload.Length + 2];
        try
        {
            header.CopyTo(raw, 0);
            payload.CopyTo(raw.AsSpan(header.Length));
            var crc = Crc16.Checksum(raw.AsSpan(0, raw.Length - 2));
            raw[raw.Length - 2] = (byte)crc;
            raw[raw.Length - 1] = (byte)(crc >> 8);
            var chars = new char[Base32.GetEncodedLength(raw)];
            var length = Base32.ToBase32(raw, chars);
            return new string(chars, 0, length);
        }
        finally
        {
            Array.Clear(raw, 0, raw.Length);
        }
    }

    // Canonical Base32, then the CRC16 over everything before it. Returns header + payload.
    private static bool TryDecodeRaw(ReadOnlySpan<char> text, int maxLength, out byte[] raw)
    {
        raw = Array.Empty<byte>();
        if (text.Length == 0 || text.Length > maxLength || !StrictBase32.TryDecode(text, out var decoded))
        {
            return false;
        }

        var n = decoded.Length;
        if (n < 4 || Crc16.Checksum(decoded.AsSpan(0, n - 2)) != (decoded[n - 2] | (decoded[n - 1] << 8)))
        {
            Array.Clear(decoded, 0, n);
            return false;
        }

        raw = decoded.AsSpan(0, n - 2).ToArray();
        Array.Clear(decoded, 0, n);
        return true;
    }
}
