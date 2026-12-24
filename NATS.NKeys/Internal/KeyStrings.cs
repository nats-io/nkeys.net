using System;

namespace NATS.NKeys.Internal;

/// <summary>
/// Checks on encoded public keys and IDs that need no key material: role, algorithm, validity
/// and the ID of a public key. Nothing here throws for malformed input.
/// </summary>
internal static class KeyStrings
{
    private const int ClassicalKeyLength = 32;

    // Small-order Ed25519 points, compared with the sign bit cleared.
    private static readonly byte[][] SmallOrderKeys =
    [
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        [38, 232, 149, 143, 194, 178, 39, 176, 69, 195, 244, 137, 242, 239, 152, 240, 213, 223, 172, 5, 211, 198, 51, 57, 177, 56, 2, 136, 109, 83, 252, 5],
        [199, 23, 106, 112, 61, 77, 216, 79, 186, 60, 11, 118, 13, 16, 103, 15, 42, 32, 83, 250, 44, 57, 204, 198, 78, 199, 253, 119, 146, 172, 3, 122],
        [236, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 127],
        [237, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 127],
        [238, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 127],
    ];

    /// <summary>
    /// Role and algorithm from the header of a public key or ID. The payload must have the length
    /// of a key or of an ID for that header; the key bytes are not looked at.
    /// </summary>
    public static bool TryClassify(ReadOnlySpan<char> text, out PrefixByte prefix, out NKeysAlgorithm algorithm)
    {
        // A string can carry extra bytes and still pass the CRC16, so the length is checked for
        // what the header says, as Go nkeys Inspect does.
        var known = PqStrKey.TryClassify(text, out prefix, out algorithm, out _, out var lengthOk)
            || TryDecodeClassical(text, out prefix, out algorithm, out lengthOk, out _);
        if (known && lengthOk)
        {
            return true;
        }

        prefix = default;
        algorithm = default;
        return false;
    }

    /// <summary>
    /// Role and algorithm from the header of a public key or ID, whatever the length of the payload.
    /// False for a seed, a private key and anything that does not decode.
    /// </summary>
    public static bool TryClassifyHeader(ReadOnlySpan<char> text, out PrefixByte prefix, out NKeysAlgorithm algorithm)
    {
        if (PqStrKey.TryClassify(text, out prefix, out algorithm, out _, out _)
            || TryDecodeClassical(text, out prefix, out algorithm, out _, out _))
        {
            return true;
        }

        prefix = default;
        algorithm = default;
        return false;
    }

    /// <summary>True for an Ed25519 or X25519 public key, or a post-quantum hash ID.</summary>
    public static bool IsValidId(ReadOnlySpan<char> text, out PrefixByte prefix)
    {
        if (PqStrKey.TryClassify(text, out prefix, out _, out var isId, out var lengthOk))
        {
            return isId && lengthOk && text.Length <= PqStrKey.MaxEncodedIdLength;
        }

        return text.Length <= PqStrKey.MaxEncodedIdLength && TryDecodeClassical(text, out prefix, out _, out _, out var valid) && valid;
    }

    /// <summary>
    /// The ID of a full public key: the key itself for Ed25519 and X25519, the hash ID for a
    /// post-quantum key. False for a hash ID or anything that is not a public key.
    /// </summary>
    public static bool TryGetId(ReadOnlySpan<char> publicKey, out PrefixByte prefix, out string id)
    {
        id = string.Empty;
        if (PqStrKey.TryClassify(publicKey, out prefix, out var algorithm, out var isId, out var lengthOk))
        {
            if (isId || !lengthOk)
            {
                return false;
            }

            try
            {
                id = PqStrKey.EncodeId(prefix, algorithm, PqStrKey.DecodePublicKey(publicKey, out _, out _));
                return true;
            }
            catch (NKeysException)
            {
                // The right length, but not a key: an X-Wing key whose ML-KEM part is not valid.
                return false;
            }
        }

        if (!TryDecodeClassical(publicKey, out prefix, out _, out _, out var valid) || !valid)
        {
            return false;
        }

        id = publicKey.ToString();
        return true;
    }

    /// <summary>Role and algorithm of the key an encoded seed holds. Nothing is trimmed.</summary>
    public static bool TryClassifySeed(ReadOnlySpan<char> seed, out PrefixByte prefix, out NKeysAlgorithm algorithm)
    {
        prefix = default;
        algorithm = default;
        if (seed.Length == 0 || seed.Length > PqStrKey.MaxEncodedSeedLength)
        {
            return false;
        }

        if (PqStrKey.IsPostQuantum(seed))
        {
            try
            {
                var pq = PqStrKey.DecodeSeed(seed, out prefix, out algorithm);
                Array.Clear(pq, 0, pq.Length);
                return true;
            }
            catch (NKeysException)
            {
                return false;
            }
        }

        if (!StrictBase32.TryDecode(seed, out var raw))
        {
            return false;
        }

        try
        {
            // Classical seed: S(5) | Role(5) | zero(6), then the 32-byte seed and the CRC16.
            var n = raw.Length;
            if (n != 2 + PqStrKey.SeedLength + 2
                || Crc16.Checksum(raw.AsSpan(0, n - 2)) != (raw[n - 2] | (raw[n - 1] << 8))
                || (raw[0] & 0xF8) != NKeysConstants.PrefixByteSeed
                || (raw[1] & 0x3F) != 0)
            {
                return false;
            }

            var role = (byte)(((raw[0] & 0x07) << 5) | ((raw[1] & 0xC0) >> 3));
            if (!IsPublicRole(role))
            {
                return false;
            }

            prefix = (PrefixByte)role;
            algorithm = role == NKeysConstants.PrefixByteCurve ? NKeysAlgorithm.X25519 : NKeysAlgorithm.Ed25519;
            return true;
        }
        finally
        {
            Array.Clear(raw, 0, raw.Length);
        }
    }

    /// <summary>True for the small-order Ed25519 encodings, the sign bit ignored. The key is 32 bytes.</summary>
    public static bool IsSmallOrder(ReadOnlySpan<byte> key)
    {
        foreach (var bad in SmallOrderKeys)
        {
            if ((key[31] & 127) == bad[31] && key.Slice(0, 31).SequenceEqual(bad.AsSpan(0, 31)))
            {
                return true;
            }
        }

        return false;
    }

    // Canonical Base32 and CRC16, a public role, and the classical header (low three bits zero).
    // lengthOk is true when the payload is 32 bytes; validKey when it is also, for Ed25519, not a
    // small-order point.
    private static bool TryDecodeClassical(ReadOnlySpan<char> text, out PrefixByte prefix, out NKeysAlgorithm algorithm, out bool lengthOk, out bool validKey)
    {
        prefix = default;
        algorithm = default;
        lengthOk = false;
        validKey = false;
        if (text.Length == 0 || text.Length > PqStrKey.MaxEncodedKeyLength || !StrictBase32.TryDecode(text, out var raw))
        {
            return false;
        }

        var n = raw.Length;

        // Anything refused below may be a seed or private key: do not leave the decoded copy behind.
        var role = n < 1 ? (byte)0 : (byte)(raw[0] & 0xF8);
        if (n < 4
            || Crc16.Checksum(raw.AsSpan(0, n - 2)) != (raw[n - 2] | (raw[n - 1] << 8))
            || (raw[0] & 0x07) != 0
            || !IsPublicRole(role))
        {
            Array.Clear(raw, 0, n);
            return false;
        }

        prefix = (PrefixByte)role;
        algorithm = role == NKeysConstants.PrefixByteCurve ? NKeysAlgorithm.X25519 : NKeysAlgorithm.Ed25519;
        var key = raw.AsSpan(1, n - 3);
        lengthOk = key.Length == ClassicalKeyLength;
        validKey = lengthOk && !(algorithm == NKeysAlgorithm.Ed25519 && IsSmallOrder(key));
        return true;
    }

    private static bool IsPublicRole(byte role) =>
        role is NKeysConstants.PrefixByteAccount or NKeysConstants.PrefixByteCluster or NKeysConstants.PrefixByteOperator
            or NKeysConstants.PrefixByteServer or NKeysConstants.PrefixByteUser or NKeysConstants.PrefixByteCurve;
}
