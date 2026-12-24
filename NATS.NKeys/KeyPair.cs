using System;
using System.IO;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using NaCl;
using NATS.NKeys.Internal;
using NATS.NKeys.NaCl;
using X25519;

namespace NATS.NKeys;

/// <summary>
/// Represents a NKeys cryptographic key pair.
/// </summary>
public sealed class KeyPair : IDisposable
{
    private const int CurveKeyLen = 32;
    private const int ClassicalPublicKeyLength = 32;
    private const int CurveDecodeLen = 35;
    private const int CurveEncodedLen = 56;
    private const int CurveNonceLen = 24;
    private const string XKeyVersionV1 = "xkv1";
    private static readonly byte[] XKeyVersionV1Bytes = Encoding.ASCII.GetBytes(XKeyVersionV1);
    private static readonly int Vlen = XKeyVersionV1.Length;
    private static readonly char[] LineBreaks = ['\r', '\n'];

    // The box key of an all-zero X25519 agreement: HSalsa20 of a zero key and a zero nonce.
    private static readonly byte[] ZeroAgreementBoxKey =
    [
        0x35, 0x1f, 0x86, 0xfa, 0xa3, 0xb9, 0x88, 0x46, 0x8a, 0x85, 0x01, 0x22, 0xb6, 0x5b, 0x0a, 0xce,
        0xce, 0x9c, 0x48, 0x26, 0x80, 0x6a, 0xee, 0xe6, 0x3d, 0xe9, 0xc0, 0xda, 0x2b, 0xd7, 0xf9, 0x1e,
    ];

    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    private readonly PrefixByte _type;
    private readonly byte[] _seed;
    private readonly byte[] _sk;
    private readonly byte[] _pk;
    private readonly NKeysAlgorithm _algorithm;
    private readonly IMLDsaKey? _mldsa;
    private readonly XWingKey? _xwing;
    private int _disposed;

    private KeyPair(PrefixByte type, byte[] seed, byte[] sk, byte[] pk)
    {
        _type = type;
        _seed = seed;
        _sk = sk;
        _pk = pk;
        _algorithm = type == PrefixByte.Curve ? NKeysAlgorithm.X25519 : NKeysAlgorithm.Ed25519;
    }

    private KeyPair(PrefixByte type, NKeysAlgorithm algorithm, byte[] seed, byte[] pk, IMLDsaKey mldsa)
    {
        _type = type;
        _seed = seed;
        _sk = Array.Empty<byte>();
        _pk = pk;
        _algorithm = algorithm;
        _mldsa = mldsa;
    }

    private KeyPair(byte[] seed, XWingKey xwing)
    {
        _type = PrefixByte.Curve;
        _seed = seed;
        _sk = Array.Empty<byte>();
        _pk = xwing.PublicKey;
        _algorithm = NKeysAlgorithm.XWingMLDsa44;
        _xwing = xwing;
    }

    /// <summary>
    /// Gets the type of the key as a <see cref="PrefixByte"/> enumeration value.
    /// </summary>
    /// <remarks>
    /// The prefix indicates the role or purpose of the key, such as Operator, Server, Cluster, Account, User, or Curve.
    /// </remarks>
    public PrefixByte Prefix => _type;

    /// <summary>
    /// Gets the cryptographic algorithm of the key.
    /// </summary>
    public NKeysAlgorithm Algorithm => _algorithm;

    /// <summary>
    /// Gets the length in bytes of the signatures this key makes and verifies:
    /// 64 for Ed25519, and 2420, 3309 or 4627 for ML-DSA-44, ML-DSA-65 or ML-DSA-87.
    /// </summary>
    /// <exception cref="NKeysException">Thrown for a curve key.</exception>
    public int SignatureSize
    {
        get
        {
            if (_type == PrefixByte.Curve)
                ThrowInvalidCurveKeyOperationException();

            return _mldsa == null ? 64 : PqStrKey.SignatureSize(_algorithm);
        }
    }

    private bool IsPostQuantum => _mldsa != null || _xwing != null;

    /// <summary>
    /// Validates if a given public key matches the provided prefix type.
    /// </summary>
    /// <param name="prefix">The expected prefix type to validate against.</param>
    /// <param name="publicKey">The public key to validate.</param>
    /// <returns>
    /// <c>true</c> if the text is a public key with the given prefix; <c>false</c> if it is a public key with
    /// another prefix, or a well-formed post-quantum key ID, which is not a public key.
    /// </returns>
    /// <exception cref="NKeysException">
    /// Thrown for any other text: one that cannot be decoded, a seed or private key, a key or key ID of the
    /// wrong length, an Ed25519 key of small order, or an X-Wing key whose ML-KEM part is not valid.
    /// </exception>
    /// <remarks>
    /// This method throws for text that is not a key; it returns <c>false</c> only for the two cases above.
    /// The bytes of an ML-DSA key are not checked beyond their length. The ML-KEM part of an X-Wing key
    /// must pass the FIPS 203 encapsulation key check, as it must for <see cref="FromPublicKey(ReadOnlySpan{char})"/>.
    /// </remarks>
    public static bool IsValidPublicKey(PrefixByte prefix, ReadOnlySpan<char> publicKey)
    {
        if (PqStrKey.IsPostQuantum(publicKey))
        {
            // A hash ID is well formed but is not a public key. One of the wrong length is not an
            // ID either and is refused below like any other malformed text.
            if (PqStrKey.TryClassify(publicKey, out _, out _, out var isId, out var lengthOk) && isId && lengthOk)
                return false;

            PqStrKey.DecodePublicKey(publicKey, out var role, out _);
            return role == prefix;
        }

        Span<byte> key = stackalloc byte[ClassicalPublicKeyLength];
        return DecodeClassicalPublicKey(publicKey, key) == prefix;
    }

    /// <summary>
    /// Reads the role and algorithm of an encoded public key or key ID from its header.
    /// </summary>
    /// <param name="key">An encoded public key or key ID. Whitespace is not trimmed.</param>
    /// <param name="prefix">The role of the key.</param>
    /// <param name="algorithm">The algorithm of the key.</param>
    /// <returns>
    /// <c>true</c> if the text has a valid encoding, a public key or key ID header, and a payload of the length
    /// that header calls for; otherwise, <c>false</c>.
    /// </returns>
    /// <remarks>
    /// The key bytes are not checked. Use <see cref="IsValidPublicKey"/>, <see cref="IsValidId"/> or
    /// <see cref="TryGetId"/> to validate a key.
    /// </remarks>
    public static bool TryGetKeyInfo(ReadOnlySpan<char> key, out PrefixByte prefix, out NKeysAlgorithm algorithm) =>
        KeyStrings.TryClassify(key, out prefix, out algorithm);

    /// <summary>
    /// Reads the role and algorithm of an encoded public key or key ID from its header alone.
    /// </summary>
    /// <param name="key">An encoded public key or key ID. Whitespace is not trimmed.</param>
    /// <param name="prefix">The role the header names.</param>
    /// <param name="algorithm">The algorithm the header names.</param>
    /// <returns>
    /// <c>true</c> if the text has a valid encoding and checksum and the header of a public key or key ID;
    /// otherwise, <c>false</c>. A seed or a private key gives <c>false</c>.
    /// </returns>
    /// <remarks>
    /// This classifies a string, it does not validate it: neither the payload length nor the key bytes
    /// are checked, so <c>true</c> does not mean the text is a key. It answers what kind of key a string
    /// claims to be, as <c>Prefix</c> and <c>Algorithm</c> do in Go nkeys. Use <see cref="TryGetKeyInfo"/>
    /// to have the length checked as well, and <see cref="IsValidPublicKey"/>, <see cref="IsValidId"/> or
    /// <see cref="TryGetId"/> to validate a key.
    /// </remarks>
    public static bool TryGetKeyHeader(ReadOnlySpan<char> key, out PrefixByte prefix, out NKeysAlgorithm algorithm) =>
        KeyStrings.TryClassifyHeader(key, out prefix, out algorithm);

    /// <summary>
    /// Checks that the text is a valid key ID for the given role: an Ed25519 or X25519 public key,
    /// or the hash ID of a post-quantum public key.
    /// </summary>
    /// <param name="prefix">The expected role.</param>
    /// <param name="id">The key ID to check.</param>
    /// <returns><c>true</c> if the text is a valid ID with the given role; otherwise, <c>false</c>.</returns>
    public static bool IsValidId(PrefixByte prefix, ReadOnlySpan<char> id) =>
        KeyStrings.IsValidId(id, out var role) && role == prefix;

    /// <summary>
    /// Gets the ID of an encoded public key: the key itself for Ed25519 and X25519 keys, and
    /// the hash ID for post-quantum keys.
    /// </summary>
    /// <param name="publicKey">The full encoded public key.</param>
    /// <param name="id">The ID of the key.</param>
    /// <returns><c>true</c> if the text is a full public key; <c>false</c> for a post-quantum hash ID or any other text.</returns>
    /// <remarks>
    /// The bytes of an ML-DSA key are not checked beyond their length. An X-Wing key whose ML-KEM part
    /// fails the FIPS 203 encapsulation key check is not a public key and has no ID.
    /// </remarks>
    public static bool TryGetId(ReadOnlySpan<char> publicKey, out string id) =>
        KeyStrings.TryGetId(publicKey, out _, out id);

    /// <summary>
    /// Reads the role and algorithm of the key an encoded seed holds, without creating the key.
    /// </summary>
    /// <param name="encodedSeed">The encoded seed. Whitespace is not trimmed.</param>
    /// <param name="prefix">The role of the key.</param>
    /// <param name="algorithm">The algorithm of the key.</param>
    /// <returns><c>true</c> if the text is a valid seed; otherwise, <c>false</c>.</returns>
    public static bool TryGetSeedInfo(ReadOnlySpan<char> encodedSeed, out PrefixByte prefix, out NKeysAlgorithm algorithm) =>
        KeyStrings.TryClassifySeed(encodedSeed, out prefix, out algorithm);

    /// <summary>
    /// Creates a <see cref="KeyPair"/> object from a public key.
    /// </summary>
    /// <param name="publicKey">The public key to create the <see cref="KeyPair"/> object from.</param>
    /// <returns>A new <see cref="KeyPair"/> object.</returns>
    /// <exception cref="NKeysException">Thrown if the public key is not a valid NKey, or if a provider refuses it.</exception>
    /// <exception cref="PlatformNotSupportedException">Thrown for a post-quantum key where the platform has no implementation of an algorithm the key needs.</exception>
    public static KeyPair FromPublicKey(ReadOnlySpan<char> publicKey) => FromPublicKey(publicKey, NKeysOptions.Default);

    /// <summary>
    /// Creates a <see cref="KeyPair"/> object from a public key, using the given implementations for a post-quantum key.
    /// </summary>
    /// <param name="publicKey">The public key to create the <see cref="KeyPair"/> object from. A post-quantum key ID is refused.</param>
    /// <param name="options">The implementations to use for a post-quantum key.</param>
    /// <returns>A new <see cref="KeyPair"/> object.</returns>
    /// <exception cref="ArgumentNullException">Thrown if the options are null.</exception>
    /// <exception cref="ArgumentException">Thrown if a provider in the options is null.</exception>
    /// <exception cref="NKeysException">Thrown if the public key is not a valid NKey, or if a provider refuses it.</exception>
    /// <exception cref="PlatformNotSupportedException">Thrown for a post-quantum key where the provider has no implementation on this platform.</exception>
    public static KeyPair FromPublicKey(ReadOnlySpan<char> publicKey, NKeysOptions options)
    {
        CheckOptions(options);

        publicKey = publicKey.Trim();
        if (PqStrKey.IsPostQuantum(publicKey))
        {
            var raw = PqStrKey.DecodePublicKey(publicKey, out var role, out var algorithm);
            if (algorithm == NKeysAlgorithm.XWingMLDsa44)
                return new KeyPair(Array.Empty<byte>(), XWingKey.FromPublicKey(raw, options));

            return new KeyPair(role, algorithm, Array.Empty<byte>(), raw, ImportMLDsaPublicKey(options.MLDsaProvider, algorithm, raw));
        }

        Span<byte> key = stackalloc byte[ClassicalPublicKeyLength];
        var prefix = DecodeClassicalPublicKey(publicKey, key);
        return new KeyPair(prefix, Array.Empty<byte>(), Array.Empty<byte>(), key.ToArray());
    }

    /// <summary>
    /// Creates a <see cref="KeyPair"/> object from a seed.
    /// </summary>
    /// <param name="encodedSeed">The seed encoded as a ReadOnlySpan of characters.</param>
    /// <returns>A new <see cref="KeyPair"/> object representing the generated key pair.</returns>
    /// <exception cref="NKeysException">Thrown if the encoded seed is not valid or the key pair cannot be created.</exception>
    /// <exception cref="PlatformNotSupportedException">Thrown for a post-quantum key where the platform has no implementation of an algorithm the key needs.</exception>
    public static KeyPair FromSeed(ReadOnlySpan<char> encodedSeed) => FromSeed(encodedSeed, NKeysOptions.Default);

    /// <summary>
    /// Creates a <see cref="KeyPair"/> object from a seed, using the given implementations for a post-quantum seed.
    /// </summary>
    /// <param name="encodedSeed">The seed encoded as a ReadOnlySpan of characters.</param>
    /// <param name="options">The implementations to use for a post-quantum seed.</param>
    /// <returns>A new <see cref="KeyPair"/> object representing the generated key pair.</returns>
    /// <exception cref="ArgumentNullException">Thrown if the options are null.</exception>
    /// <exception cref="ArgumentException">Thrown if a provider in the options is null.</exception>
    /// <exception cref="NKeysException">Thrown if the encoded seed is not valid or the key pair cannot be created.</exception>
    /// <exception cref="PlatformNotSupportedException">Thrown for a post-quantum key where the provider has no implementation on this platform.</exception>
    public static KeyPair FromSeed(ReadOnlySpan<char> encodedSeed, NKeysOptions options)
    {
        CheckOptions(options);

        encodedSeed = encodedSeed.Trim();
        if (PqStrKey.IsPostQuantum(encodedSeed))
        {
            var raw = PqStrKey.DecodeSeed(encodedSeed, out var role, out var algorithm);
            try
            {
                return FromPostQuantumSeed(role, algorithm, raw, options);
            }
            catch
            {
                CryptoBytes.Wipe(raw);
                throw;
            }
        }

        var seed = new ArraySegment<byte>(new byte[32]);
        var pk = new ArraySegment<byte>(new byte[32]);
        var sk = new ArraySegment<byte>(new byte[64]);
        PrefixByte type;

        Span<byte> buffer = stackalloc byte[64];
        try
        {
            var len = Decode(encodedSeed, buffer);
            DecodeSeed(buffer.Slice(0, len), out var seedSpan, out type);
            seedSpan.CopyTo(seed.Array);
        }
        finally
        {
            // The decoded seed, whether or not it was accepted.
            Kdf.Zero(buffer);
        }

        if (type == PrefixByte.Curve)
        {
            var publicKey = Curve25519.ScalarMultiplication(seed.Array!, Curve25519.Basepoint);
            publicKey.AsSpan().CopyTo(pk.Array);
        }
        else
        {
            Ed25519.KeyPairFromSeed(pk, sk, seed);
        }

        return new KeyPair(type, seed.Array!, sk.Array!, pk.Array!);
    }

    /// <summary>
    /// Creates a new Ed25519 <see cref="KeyPair"/> object with the specified prefix, or an X25519 one for <see cref="PrefixByte.Curve"/>.
    /// </summary>
    /// <param name="prefix">The prefix byte to use for the key pair.</param>
    /// <returns>A new <see cref="KeyPair"/> object.</returns>
    /// <remarks>
    /// Kept for existing callers. Use <see cref="CreatePair(PrefixByte, NKeysAlgorithm)"/>, which names the algorithm.
    /// </remarks>
    [Obsolete("Use CreatePair(PrefixByte, NKeysAlgorithm) and name the algorithm. This overload creates an Ed25519 key, or an X25519 key for PrefixByte.Curve.")]
    public static KeyPair CreatePair(PrefixByte prefix)
    {
        using var rng = RandomNumberGenerator.Create();
        return CreateClassicalPair(prefix, rng);
    }

    /// <summary>
    /// Creates a new Ed25519 <see cref="KeyPair"/> object with a specified prefix and random number generator, or an X25519 one for <see cref="PrefixByte.Curve"/>.
    /// </summary>
    /// <param name="prefix">The prefix byte for the <see cref="KeyPair"/> object. Must be a valid prefix.</param>
    /// <param name="rng">The random number generator used to generate the seed.</param>
    /// <returns>A new <see cref="KeyPair"/> object.</returns>
    /// <exception cref="ArgumentNullException">Thrown if the random number generator is null.</exception>
    /// <exception cref="NKeysException">Thrown if the prefix is not valid.</exception>
    /// <remarks>
    /// Kept for existing callers. Use <see cref="CreatePair(PrefixByte, NKeysAlgorithm, RandomNumberGenerator)"/>, which names the algorithm.
    /// </remarks>
    [Obsolete("Use CreatePair(PrefixByte, NKeysAlgorithm, RandomNumberGenerator) and name the algorithm. This overload creates an Ed25519 key, or an X25519 key for PrefixByte.Curve.")]
    public static KeyPair CreatePair(PrefixByte prefix, RandomNumberGenerator rng)
    {
        if (rng == null)
            throw new ArgumentNullException(nameof(rng));

        return CreateClassicalPair(prefix, rng);
    }

    /// <summary>
    /// Creates a new <see cref="KeyPair"/> object with the specified prefix and algorithm.
    /// </summary>
    /// <param name="prefix">The prefix byte to use for the key pair.</param>
    /// <param name="algorithm">The algorithm: Ed25519 or ML-DSA for signing prefixes, X25519 or X-Wing for <see cref="PrefixByte.Curve"/>.</param>
    /// <returns>A new <see cref="KeyPair"/> object.</returns>
    /// <exception cref="NKeysException">Thrown if the prefix is not valid for the algorithm, or if a provider fails to create the key.</exception>
    /// <exception cref="PlatformNotSupportedException">Thrown for a post-quantum key where the platform has no implementation of an algorithm the key needs.</exception>
    public static KeyPair CreatePair(PrefixByte prefix, NKeysAlgorithm algorithm) => CreatePair(prefix, algorithm, NKeysOptions.Default);

    /// <summary>
    /// Creates a new <see cref="KeyPair"/> object with the specified prefix and algorithm, using the given implementations for a post-quantum algorithm.
    /// </summary>
    /// <param name="prefix">The prefix byte to use for the key pair.</param>
    /// <param name="algorithm">The algorithm: Ed25519 or ML-DSA for signing prefixes, X25519 or X-Wing for <see cref="PrefixByte.Curve"/>.</param>
    /// <param name="options">The implementations to use for a post-quantum algorithm.</param>
    /// <returns>A new <see cref="KeyPair"/> object.</returns>
    /// <exception cref="ArgumentNullException">Thrown if the options are null.</exception>
    /// <exception cref="ArgumentException">Thrown if a provider in the options is null.</exception>
    /// <exception cref="NKeysException">Thrown if the prefix is not valid for the algorithm, or if a provider fails to create the key.</exception>
    /// <exception cref="PlatformNotSupportedException">Thrown for a post-quantum key where the provider has no implementation on this platform.</exception>
    public static KeyPair CreatePair(PrefixByte prefix, NKeysAlgorithm algorithm, NKeysOptions options)
    {
        CheckOptions(options);

        using var rng = RandomNumberGenerator.Create();
        return CreatePairCore(prefix, algorithm, rng, options);
    }

    /// <summary>
    /// Creates a new <see cref="KeyPair"/> object with the specified prefix and algorithm, taking the seed from the given random number generator.
    /// </summary>
    /// <param name="prefix">The prefix byte to use for the key pair.</param>
    /// <param name="algorithm">The algorithm: Ed25519 or ML-DSA for signing prefixes, X25519 or X-Wing for <see cref="PrefixByte.Curve"/>.</param>
    /// <param name="rng">The random number generator used to generate the 32-byte seed.</param>
    /// <returns>A new <see cref="KeyPair"/> object.</returns>
    /// <exception cref="ArgumentNullException">Thrown if the random number generator is null.</exception>
    /// <exception cref="NKeysException">Thrown if the prefix is not valid for the algorithm, or if a provider fails to create the key.</exception>
    /// <exception cref="PlatformNotSupportedException">Thrown for a post-quantum key where the platform has no implementation of an algorithm the key needs.</exception>
    public static KeyPair CreatePair(PrefixByte prefix, NKeysAlgorithm algorithm, RandomNumberGenerator rng) => CreatePair(prefix, algorithm, rng, NKeysOptions.Default);

    /// <summary>
    /// Creates a new <see cref="KeyPair"/> object with the specified prefix and algorithm, taking the seed from the given random number generator
    /// and using the given implementations for a post-quantum algorithm.
    /// </summary>
    /// <param name="prefix">The prefix byte to use for the key pair.</param>
    /// <param name="algorithm">The algorithm: Ed25519 or ML-DSA for signing prefixes, X25519 or X-Wing for <see cref="PrefixByte.Curve"/>.</param>
    /// <param name="rng">The random number generator used to generate the 32-byte seed.</param>
    /// <param name="options">The implementations to use for a post-quantum algorithm.</param>
    /// <returns>A new <see cref="KeyPair"/> object.</returns>
    /// <exception cref="ArgumentNullException">Thrown if the random number generator or the options are null.</exception>
    /// <exception cref="ArgumentException">Thrown if a provider in the options is null.</exception>
    /// <exception cref="NKeysException">Thrown if the prefix is not valid for the algorithm, or if a provider fails to create the key.</exception>
    /// <exception cref="PlatformNotSupportedException">Thrown for a post-quantum key where the provider has no implementation on this platform.</exception>
    public static KeyPair CreatePair(PrefixByte prefix, NKeysAlgorithm algorithm, RandomNumberGenerator rng, NKeysOptions options)
    {
        if (rng == null)
            throw new ArgumentNullException(nameof(rng));

        CheckOptions(options);

        return CreatePairCore(prefix, algorithm, rng, options);
    }

    /// <summary>
    /// Retrieves the encoded seed used to generate the key pair.
    /// </summary>
    /// <returns>The encoded seed used to generate the key pair.</returns>
    /// <exception cref="NKeysException">Thrown if the key pair was loaded from a public key and has no seed.</exception>
    /// <exception cref="ObjectDisposedException">Thrown if the key pair has been disposed.</exception>
    public string GetSeed()
    {
        ThrowIfDisposed();

        if (_seed.Length == 0)
            ThrowNoSeedException();

        if (IsPostQuantum)
            return PqStrKey.EncodeSeed(_type, _algorithm, _seed);

        return Encode((byte)_type, true, _seed);
    }

    /// <summary>
    /// Returns the encoded public key of the <see cref="KeyPair"/> object.
    /// </summary>
    /// <returns>The encoded public key of the <see cref="KeyPair"/> object.</returns>
    /// <remarks>
    /// For a post-quantum key this is the full public key, which is several thousand characters long.
    /// </remarks>
    /// <exception cref="ObjectDisposedException">Thrown if the key pair has been disposed.</exception>
    public string GetPublicKey()
    {
        ThrowIfDisposed();

        return IsPostQuantum ? PqStrKey.EncodePublicKey(_type, _algorithm, _pk) : Encode((byte)_type, false, _pk);
    }

    /// <summary>
    /// Returns the short identifier of the key: the public key for Ed25519 and X25519 keys,
    /// and the hash ID of the public key for post-quantum keys.
    /// </summary>
    /// <returns>The encoded identifier.</returns>
    /// <exception cref="ObjectDisposedException">Thrown if the key pair has been disposed.</exception>
    public string GetId()
    {
        ThrowIfDisposed();

        return IsPostQuantum ? PqStrKey.EncodeId(_type, _algorithm, _pk) : GetPublicKey();
    }

    /// <summary>
    /// Signs a message with the private key of the <see cref="KeyPair"/> object.
    /// </summary>
    /// <param name="message">The message to be signed.</param>
    /// <param name="signature">The memory to store the signature.</param>
    /// <exception cref="NKeysException">
    /// Thrown for a curve key, for a key pair loaded from a public key, for an ML-DSA key if the signature memory
    /// is not <see cref="SignatureSize"/> bytes or the provider throws <see cref="CryptographicException"/> or
    /// <see cref="ArgumentException"/>, which is then the inner exception, and for an Ed25519 key if the message
    /// or signature memory is not backed by an array.
    /// </exception>
    /// <exception cref="ArgumentException">May be thrown for an Ed25519 key if the array behind the signature memory is too short; see the remarks.</exception>
    /// <exception cref="PlatformNotSupportedException">Thrown by an ML-DSA provider that has no implementation on this platform. It is not wrapped.</exception>
    /// <exception cref="ObjectDisposedException">Thrown if the key pair has been disposed.</exception>
    /// <remarks>
    /// The signature memory must be <see cref="SignatureSize"/> bytes. An ML-DSA key refuses any other length.
    /// An Ed25519 key does not check the length of the memory: pass exactly 64 bytes. Only the array behind
    /// the memory is checked: if 64 bytes from the start of the memory do not fit in it, the call fails with
    /// <see cref="ArgumentException"/> or <see cref="IndexOutOfRangeException"/>. A slice shorter than 64 bytes
    /// of a longer array is not detected, and the bytes after it are written. ML-DSA keys sign with an empty context.
    /// </remarks>
    public void Sign(ReadOnlyMemory<byte> message, Memory<byte> signature)
    {
        ThrowIfDisposed();

        if (_type == PrefixByte.Curve)
            ThrowInvalidCurveKeyOperationException();

        if (_mldsa != null)
        {
            SignMLDsa(message.Span, signature.Span, ReadOnlySpan<byte>.Empty);
            return;
        }

        if (_sk.Length == 0)
            ThrowNoSecretKeyException();

        if (!MemoryMarshal.TryGetArray(message, out var messageArray))
            ThrowCouldNotGetArrayException(nameof(message));

        ReadOnlyMemory<byte> readOnlyMemory = signature;
        if (!MemoryMarshal.TryGetArray(readOnlyMemory, out var signatureArray))
            ThrowCouldNotGetArrayException(nameof(signature));

        Ed25519.Sign(signatureArray, messageArray, new ArraySegment<byte>(_sk));
    }

    /// <summary>
    /// Verifies the authenticity of a message using the given signature.
    /// </summary>
    /// <param name="message">The message to verify.</param>
    /// <param name="signature">The signature to use for verification.</param>
    /// <returns>
    /// <c>true</c> if the message is authentic and the signature is valid;
    /// otherwise, <c>false</c>.
    /// </returns>
    /// <exception cref="NKeysException">
    /// Thrown for a curve key, if the ML-DSA provider throws <see cref="CryptographicException"/> or
    /// <see cref="ArgumentException"/>, which is then the inner exception, and for an Ed25519 key if the message
    /// or signature memory is not backed by an array.
    /// </exception>
    /// <exception cref="ArgumentException">Thrown for an Ed25519 key if the signature is not 64 bytes.</exception>
    /// <exception cref="PlatformNotSupportedException">Thrown by an ML-DSA provider that has no implementation on this platform. It is not wrapped.</exception>
    /// <exception cref="ObjectDisposedException">Thrown if the key pair has been disposed.</exception>
    /// <remarks>
    /// An ML-DSA key returns <c>false</c> for a signature of the wrong length.
    /// </remarks>
    public bool Verify(ReadOnlyMemory<byte> message, ReadOnlyMemory<byte> signature)
    {
        ThrowIfDisposed();

        if (_type == PrefixByte.Curve)
            ThrowInvalidCurveKeyOperationException();

        if (_mldsa != null)
            return VerifyMLDsa(message.Span, signature.Span, ReadOnlySpan<byte>.Empty);

        if (!MemoryMarshal.TryGetArray(message, out var messageArray))
            ThrowCouldNotGetArrayException(nameof(message));

        if (!MemoryMarshal.TryGetArray(signature, out var signatureArray))
            ThrowCouldNotGetArrayException(nameof(signature));

        return Ed25519.Verify(signatureArray, messageArray, new ArraySegment<byte>(_pk));
    }

    /// <summary>
    /// Signs a message under a context. A signature made under a context verifies only under that context.
    /// </summary>
    /// <param name="message">The message to be signed.</param>
    /// <param name="signature">The memory to store the signature, <see cref="SignatureSize"/> bytes.</param>
    /// <param name="context">The context, at most 255 bytes of UTF-8. An empty context is the same as signing without one.</param>
    /// <exception cref="ArgumentNullException">Thrown if the context is null.</exception>
    /// <exception cref="NKeysException">
    /// Thrown if the context is too long or is not valid UTF-16, or is not empty for an Ed25519 key, which has no
    /// contexts, and in the cases <see cref="Sign(ReadOnlyMemory{byte}, Memory{byte})"/> lists.
    /// </exception>
    /// <exception cref="ArgumentException">May be thrown for an Ed25519 key, as for <see cref="Sign(ReadOnlyMemory{byte}, Memory{byte})"/>.</exception>
    /// <exception cref="PlatformNotSupportedException">Thrown by an ML-DSA provider that has no implementation on this platform. It is not wrapped.</exception>
    /// <exception cref="ObjectDisposedException">Thrown if the key pair has been disposed.</exception>
    public void Sign(ReadOnlyMemory<byte> message, Memory<byte> signature, string context)
    {
        ThrowIfDisposed();

        var contextBytes = ContextBytes(context);
        if (contextBytes.Length == 0 || _type == PrefixByte.Curve)
        {
            Sign(message, signature);
            return;
        }

        if (_mldsa == null)
            ThrowContextNotSupportedException();

        SignMLDsa(message.Span, signature.Span, contextBytes);
    }

    /// <summary>
    /// Verifies the authenticity of a message using the given signature made under a context.
    /// </summary>
    /// <param name="message">The message to verify.</param>
    /// <param name="signature">The signature to use for verification.</param>
    /// <param name="context">The context, at most 255 bytes of UTF-8. An empty context is the same as verifying without one.</param>
    /// <returns><c>true</c> if the signature is valid under the context; otherwise, <c>false</c>.</returns>
    /// <exception cref="ArgumentNullException">Thrown if the context is null.</exception>
    /// <exception cref="NKeysException">
    /// Thrown if the context is too long or is not valid UTF-16, or is not empty for an Ed25519 key, which has no
    /// contexts, and in the cases <see cref="Verify(ReadOnlyMemory{byte}, ReadOnlyMemory{byte})"/> lists.
    /// </exception>
    /// <exception cref="ArgumentException">Thrown for an Ed25519 key if the signature is not 64 bytes.</exception>
    /// <exception cref="PlatformNotSupportedException">Thrown by an ML-DSA provider that has no implementation on this platform. It is not wrapped.</exception>
    /// <exception cref="ObjectDisposedException">Thrown if the key pair has been disposed.</exception>
    public bool Verify(ReadOnlyMemory<byte> message, ReadOnlyMemory<byte> signature, string context)
    {
        ThrowIfDisposed();

        var contextBytes = ContextBytes(context);
        if (contextBytes.Length == 0 || _type == PrefixByte.Curve)
            return Verify(message, signature);

        if (_mldsa == null)
            ThrowContextNotSupportedException();

        return VerifyMLDsa(message.Span, signature.Span, contextBytes);
    }

    /// <summary>
    /// Encrypts a data payload for a specified receiver using public-key cryptography.
    /// </summary>
    /// <param name="data">The data to be encrypted.</param>
    /// <param name="receiver">The public key of the receiver to encrypt the data for. CR and LF in an X25519 key are ignored.</param>
    /// <returns>A byte array containing the sealed encrypted message including necessary metadata.</returns>
    /// <exception cref="ArgumentNullException">Thrown when either the data or receiver is null.</exception>
    /// <exception cref="NKeysException">
    /// Thrown if this is not a curve key or has no private key, if the receiver's public key is invalid, or for an
    /// X-Wing key if a provider throws <see cref="CryptographicException"/> or <see cref="ArgumentException"/>,
    /// which is then the inner exception.
    /// </exception>
    /// <exception cref="PlatformNotSupportedException">
    /// Thrown for an X-Wing key where a provider the key needs (ML-KEM, ML-DSA, AES-GCM or SHA-3) has no
    /// implementation on this platform. One thrown by a provider is not wrapped.
    /// </exception>
    /// <exception cref="ObjectDisposedException">Thrown if the key pair has been disposed.</exception>
    public byte[] Seal(byte[] data, string receiver)
    {
        ThrowIfDisposed();

        if (_type != PrefixByte.Curve)
        {
            throw new NKeysException("Curve key only operation");
        }

        if (data == null)
            throw new ArgumentNullException(nameof(data));
        if (receiver == null)
            throw new ArgumentNullException(nameof(receiver));

        // A key loaded from a public key has nothing to seal with.
        if (_seed.Length == 0)
            ThrowNoSeedException();

        if (_xwing != null)
            return _xwing.Seal(data, receiver);

        var rpub = DecodePubCurveKey(receiver);
        var key = BoxKey(rpub);
        try
        {
            var nonce = new byte[CurveNonceLen];
            using (var rng = RandomNumberGenerator.Create())
            {
                rng.GetBytes(nonce);
            }

            var @out = new byte[Vlen + CurveNonceLen];

            Array.Copy(XKeyVersionV1Bytes, 0, @out, 0, Vlen);
            Array.Copy(nonce, 0, @out, Vlen, CurveNonceLen);

            var box = TweetNaCl.CryptoBoxAfternm(data, nonce, key);

            var ret = new byte[@out.Length + box.Length];
            Array.Copy(@out, 0, ret, 0, @out.Length);
            Array.Copy(box, 0, ret, @out.Length, box.Length);

            return ret;
        }
        finally
        {
            CryptoBytes.Wipe(key);
        }
    }

    /// <summary>
    /// Decrypts encrypted data using the sender's public key and the current instance's private key.
    /// </summary>
    /// <param name="input">The encrypted data to decrypt.</param>
    /// <param name="sender">The sender's public key used for encryption. CR and LF in an X25519 key are ignored.</param>
    /// <returns>The decrypted byte array of the original data.</returns>
    /// <exception cref="ArgumentNullException">Thrown when either the input or sender is null.</exception>
    /// <exception cref="NKeysException">
    /// Thrown if this is not a curve key or has no private key, if the input data or the sender's public key is
    /// invalid, if decryption fails, or for an X-Wing key if a provider throws <see cref="CryptographicException"/>
    /// or <see cref="ArgumentException"/>, which is then the inner exception.
    /// </exception>
    /// <exception cref="PlatformNotSupportedException">
    /// Thrown for an X-Wing key where a provider the key needs (ML-KEM, ML-DSA, AES-GCM or SHA-3) has no
    /// implementation on this platform. One thrown by a provider is not wrapped.
    /// </exception>
    /// <exception cref="ObjectDisposedException">Thrown if the key pair has been disposed.</exception>
    public byte[] Open(byte[] input, string sender)
    {
        ThrowIfDisposed();

        if (_type != PrefixByte.Curve)
        {
            throw new NKeysException("Curve key only operation");
        }

        if (input == null)
            throw new ArgumentNullException(nameof(input));
        if (sender == null)
            throw new ArgumentNullException(nameof(sender));

        // A key loaded from a public key has nothing to open with.
        if (_seed.Length == 0)
            ThrowNoSeedException();

        if (_xwing != null)
            return _xwing.Open(input, sender);

        if (input.Length < Vlen + CurveNonceLen + TweetNaCl.BoxBoxZeroBytes)
        {
            throw new NKeysException("Encrypted input is not valid");
        }

        var nonce = new byte[CurveNonceLen];

        if (!input.AsSpan().Slice(0, Vlen).SequenceEqual(XKeyVersionV1Bytes))
        {
            throw new NKeysException("Encrypted input is not valid");
        }

        Array.Copy(input, Vlen, nonce, 0, CurveNonceLen);
        var spub = DecodePubCurveKey(sender);
        var key = BoxKey(spub);
        try
        {
            return TweetNaCl.CryptoBoxOpenAfternm(input.AsSpan().Slice(Vlen + CurveNonceLen).ToArray(), nonce, key)!;
        }
        catch (TweetNaCl.NKeyNaclException ex)
        {
            throw new NKeysException("Decryption failed", ex);
        }
        finally
        {
            CryptoBytes.Wipe(key);
        }
    }

    /// <summary>
    /// Disposes the KeyPair object, wiping the sensitive data.
    /// </summary>
    /// <remarks>
    /// This method should be called when the KeyPair object is no longer
    /// needed to safely wipe the sensitive data, such as the seed,
    /// secret key, and public key. Afterwards <see cref="GetSeed"/>, <see cref="GetPublicKey"/>,
    /// <see cref="GetId"/>, <c>Sign</c>, <c>Verify</c>, <see cref="Seal"/> and <see cref="Open"/> throw
    /// <see cref="ObjectDisposedException"/>. <see cref="Prefix"/>, <see cref="Algorithm"/> and
    /// <see cref="SignatureSize"/> hold no key material and still answer. This differs from Go nkeys,
    /// where the algorithm is unknown after <c>Wipe</c>. Only the first call to Dispose has an effect.
    /// Dispose is not synchronised with the other members: do not call it while another thread is
    /// using the key pair.
    /// </remarks>
    public void Dispose()
    {
        // Only the first call clears the key and reaches the provider keys.
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
            return;

        CryptoBytes.Wipe(_seed);
        CryptoBytes.Wipe(_sk);
        CryptoBytes.Wipe(_pk);
        _mldsa?.Dispose();
        _xwing?.Dispose();
    }

    internal static byte[] DecodePubCurveKey(string key)
    {
        var pub = new byte[CurveKeyLen];
        DecodePubCurveKey(key, pub);
        return pub;
    }

    // The X25519 public key of the other side of Seal or Open. CR and LF are removed first, as
    // Go nkeys does for a peer key; what is left must be the canonical string of a curve key.
    internal static void DecodePubCurveKey(string key, Span<byte> pub)
    {
        var text = key ?? string.Empty;
        if (text.IndexOfAny(LineBreaks) >= 0)
        {
            text = text.Replace("\r", string.Empty).Replace("\n", string.Empty);
        }

        if (text.Length != CurveEncodedLen || !StrictBase32.TryDecode(text.AsSpan(), out var buf))
        {
            throw new NKeysException("Not a valid curve key");
        }

        try
        {
            if (buf.Length != CurveDecodeLen || buf[0] != (byte)PrefixByte.Curve)
            {
                throw new NKeysException("Not a valid curve key");
            }

            var crc = (ushort)(buf[CurveDecodeLen - 2] | buf[CurveDecodeLen - 1] << 8);
            if (crc != Crc16.Checksum(buf.AsSpan(0, CurveDecodeLen - 2)))
            {
                ThrowInvalidCrcException();
            }

            buf.AsSpan(1, CurveKeyLen).CopyTo(pub);
        }
        finally
        {
            // The text may have been a private key, which is as long as a public one.
            Array.Clear(buf, 0, buf.Length);
        }
    }

    private static void CheckOptions(NKeysOptions options)
    {
        if (options == null)
            throw new ArgumentNullException(nameof(options));
        if (options.MLDsaProvider == null || options.MLKemProvider == null || options.AesGcmProvider == null || options.Sha3Provider == null)
            throw new ArgumentException("A provider is not set", nameof(options));
    }

    private static KeyPair CreatePairCore(PrefixByte prefix, NKeysAlgorithm algorithm, RandomNumberGenerator rng, NKeysOptions options)
    {
        switch (algorithm)
        {
        case NKeysAlgorithm.Ed25519 when prefix != PrefixByte.Curve:
        case NKeysAlgorithm.X25519 when prefix == PrefixByte.Curve:
            return CreateClassicalPair(prefix, rng);
        case NKeysAlgorithm.MLDsa44:
        case NKeysAlgorithm.MLDsa65:
        case NKeysAlgorithm.MLDsa87:
        case NKeysAlgorithm.XWingMLDsa44:
            // Nothing is read from the generator for a role the algorithm cannot have.
            PqStrKey.CheckRole(prefix, algorithm);

            var seed = new byte[PqStrKey.SeedLength];
            try
            {
                rng.GetBytes(seed);
                return FromPostQuantumSeed(prefix, algorithm, seed, options);
            }
            catch
            {
                CryptoBytes.Wipe(seed);
                throw;
            }

        default:
            throw new NKeysException("Invalid prefix for the algorithm");
        }
    }

    // An Ed25519 key, or an X25519 key for the curve prefix, from 32 bytes of the generator.
    private static KeyPair CreateClassicalPair(PrefixByte prefix, RandomNumberGenerator rng)
    {
        if (!IsValidPublicPrefixByte((byte)prefix))
            throw new NKeysException("Invalid prefix");

        var seed = new byte[32];
        rng.GetBytes(seed);
        var sk = Ed25519.ExpandedPrivateKeyFromSeed(seed);
        byte[] pk;
        if (prefix == PrefixByte.Curve)
        {
            pk = Curve25519.ScalarMultiplication(seed, Curve25519.Basepoint);
        }
        else
        {
            pk = Ed25519.PublicKeyFromSeed(seed);
        }

        return new KeyPair(prefix, seed, sk, pk);
    }

    private static KeyPair FromPostQuantumSeed(PrefixByte prefix, NKeysAlgorithm algorithm, byte[] seed, NKeysOptions options)
    {
        // Validates the prefix and the seed length before any key material is derived.
        PqStrKey.CheckSeed(prefix, algorithm, seed);

        if (algorithm == NKeysAlgorithm.XWingMLDsa44)
            return new KeyPair(seed, XWingKey.FromSeed(seed, options));

        IMLDsaKey? key = null;
        try
        {
            key = options.MLDsaProvider.ImportSeed(algorithm, seed);
            var publicKey = key.ExportPublicKey();
            if (publicKey == null || publicKey.Length != PqStrKey.PublicKeySize(algorithm))
                throw new NKeysException("ML-DSA provider returned a public key of the wrong length");

            return new KeyPair(prefix, algorithm, seed, publicKey, key);
        }
        catch (Exception e) when (IsProviderFailure(e))
        {
            DisposeAfterFailure(key);
            throw new NKeysException("Could not create the key pair", e);
        }
        catch
        {
            DisposeAfterFailure(key);
            throw;
        }
    }

    // For a key that failed while it was being made. The caller reports that failure, so one from
    // the provider key's Dispose is dropped and does not take its place.
    private static void DisposeAfterFailure(IMLDsaKey? key)
    {
        try
        {
            key?.Dispose();
        }
        catch (Exception)
        {
        }
    }

    private static IMLDsaKey ImportMLDsaPublicKey(IMLDsaProvider provider, NKeysAlgorithm algorithm, byte[] publicKey)
    {
        try
        {
            return provider.ImportPublicKey(algorithm, publicKey);
        }
        catch (Exception e) when (IsProviderFailure(e))
        {
            throw new NKeysException("Not a valid public NKey", e);
        }
    }

    // What a provider throws for a key or an input it cannot use. It is reported as NKeysException
    // with the provider's exception inside. PlatformNotSupportedException is neither and passes through.
    private static bool IsProviderFailure(Exception e) => e is CryptographicException or ArgumentException;

    private static byte[] ContextBytes(string context)
    {
        if (context == null)
            throw new ArgumentNullException(nameof(context));

        // A string that is not valid UTF-16 has no UTF-8 form. Encoding.UTF8 would replace the bad
        // part with U+FFFD and give two different strings the same context.
        byte[] bytes;
        try
        {
            bytes = StrictUtf8.GetBytes(context);
        }
        catch (EncoderFallbackException)
        {
            throw new NKeysException("Invalid context");
        }

        if (bytes.Length > NKeysContexts.MaxLength)
            throw new NKeysException("Invalid context");

        return bytes;
    }

    private static string Encode(byte prefixByte, bool seed, byte[] src)
    {
        if (!IsValidPublicPrefixByte(prefixByte))
            throw new NKeysException("Invalid prefix");

        if (src.Length != 32)
            throw new NKeysException("Invalid seed size");

        var stream = new MemoryStream();

        if (seed)
        {
            // To make this human printable for both bytes, we need to do a little
            // bit manipulation to set up for base32 encoding which takes 5 bits at a time.
            var b1 = (byte)(NKeysConstants.PrefixByteSeed | (prefixByte >> 5));
            var b2 = (byte)((prefixByte & 31) << 3); // 31 = 00011111

            stream.WriteByte(b1);
            stream.WriteByte(b2);
        }
        else
        {
            stream.WriteByte(prefixByte);
        }

        // write payload
        stream.Write(src, 0, src.Length);

        // Calculate and write crc16 checksum
        var checksum = BitConverter.GetBytes(Crc16.Checksum(stream.ToArray()));
        stream.Write(checksum, 0, checksum.Length);

        var buffer = stream.ToArray();
        var length = Base32.GetEncodedLength(buffer);
        var chars = new char[length];
        Base32.ToBase32(buffer, chars);
        return new string(chars);
    }

    // An Ed25519 or X25519 public key string: one prefix byte with no bits set below the role,
    // a 32-byte key and the CRC16. An Ed25519 key of small order is refused: every signature
    // verifies under such a key.
    private static PrefixByte DecodeClassicalPublicKey(ReadOnlySpan<char> publicKey, Span<byte> key)
    {
        Span<byte> buffer = stackalloc byte[64];
        try
        {
            var len = Decode(publicKey, buffer);
            var prefix = TypeFromPrefix(buffer[0]);
            if (!prefix.HasValue || len != 1 + ClassicalPublicKeyLength)
            {
                throw new NKeysException("Not a valid public NKey");
            }

            var raw = buffer.Slice(1, ClassicalPublicKeyLength);
            if (prefix.Value != PrefixByte.Curve && KeyStrings.IsSmallOrder(raw))
            {
                throw new NKeysException("Not a valid public NKey");
            }

            raw.CopyTo(key);
            return prefix.Value;
        }
        finally
        {
            // The text may have been a seed, which decodes into the same buffer before it is refused.
            Kdf.Zero(buffer);
        }
    }

    // Canonical Base32 only (no padding, no dangling character, zero trailing bits), then the
    // CRC16. Returns the length without the CRC16.
    private static int Decode(ReadOnlySpan<char> src, Span<byte> buffer)
    {
        // 8 characters carry 5 bytes: anything longer cannot fit, and is refused before it is decoded.
        if (src.Length > (buffer.Length * 8 / 5) + 1)
            ThrowDataTooLargeException("decode");

        if (!StrictBase32.TryDecode(src, out var raw))
            throw new NKeysException("Invalid encoded key");

        try
        {
            var len = raw.Length;
            if (len > buffer.Length)
                ThrowDataTooLargeException("decode");

            // A prefix byte and the CRC16 at least.
            if (len < 3)
                throw new NKeysException("Invalid encoded key");

            var crc = (ushort)(raw[len - 2] | raw[len - 1] << 8);
            var data = raw.AsSpan(0, len - 2);
            if (crc != Crc16.Checksum(data))
                ThrowInvalidCrcException();

            data.CopyTo(buffer);
            return data.Length;
        }
        finally
        {
            // The text may be a seed.
            Array.Clear(raw, 0, raw.Length);
        }
    }

    private static void DecodeSeed(ReadOnlySpan<byte> raw, out ReadOnlySpan<byte> buffer, out PrefixByte type)
    {
        // The length first: the prefix below is read from the first two bytes.
        if (raw.Length != 34)
        {
            ThrowInvalidSeedException();
        }

        // Need to do the reverse here to get back to internal representation.
        var b1 = (byte)(raw[0] & 248);  // 248 = 11111000
        var prefix = (byte)((raw[0] & 7) << 5 | ((raw[1] & 248) >> 3)); // 7 = 00000111

        // The three bits below the role are not part of it and are zero in every seed.
        if (b1 != NKeysConstants.PrefixByteSeed || (raw[1] & 7) != 0)
        {
            ThrowInvalidSeedException();
        }

        var prefixByte = TypeFromPrefix(prefix);
        if (!prefixByte.HasValue)
        {
            ThrowInvalidPublicPrefixException();
        }

        type = prefixByte!.Value;

        // Trim off the first two bytes e.g. SU... bit in base32 encoded form
        buffer = raw.Slice(2, raw.Length - 2);
    }

    private static PrefixByte? TypeFromPrefix(byte prefixByte)
    {
        switch (prefixByte)
        {
        case NKeysConstants.PrefixByteServer:
            return PrefixByte.Server;
        case NKeysConstants.PrefixByteCluster:
            return PrefixByte.Cluster;
        case NKeysConstants.PrefixByteOperator:
            return PrefixByte.Operator;
        case NKeysConstants.PrefixByteAccount:
            return PrefixByte.Account;
        case NKeysConstants.PrefixByteUser:
            return PrefixByte.User;
        case NKeysConstants.PrefixByteCurve:
            return PrefixByte.Curve;
        }

        return null;
    }

    private static bool IsValidPublicPrefixByte(byte prefixByte) => prefixByte switch
    {
        NKeysConstants.PrefixByteServer
            or NKeysConstants.PrefixByteCluster
            or NKeysConstants.PrefixByteOperator
            or NKeysConstants.PrefixByteAccount
            or NKeysConstants.PrefixByteUser
            or NKeysConstants.PrefixByteCurve => true,
        _ => false,
    };

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void ThrowContextNotSupportedException() => throw new NKeysException("Context not supported for this key");

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void ThrowCouldNotGetArrayException(string param) => throw new NKeysException($"Could not get {param} array");

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void ThrowDataTooLargeException(string param) => throw new NKeysException($"Data too large for {param}");

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void ThrowInvalidCrcException() => throw new NKeysException("Invalid CRC");

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void ThrowInvalidSeedException() => throw new NKeysException("Invalid Seed");

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void ThrowInvalidPublicPrefixException() => throw new NKeysException("Invalid Public Prefix Byte");

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void ThrowNoSeedException() => throw new NKeysException("No seed");

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void ThrowNoSecretKeyException() => throw new NKeysException("No secret key");

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void ThrowInvalidCurveKeyOperationException() => throw new NKeysException("Invalid curve key operation");

    private void SignMLDsa(ReadOnlySpan<byte> message, Span<byte> signature, ReadOnlySpan<byte> context)
    {
        if (_seed.Length == 0)
            ThrowNoSecretKeyException();

        if (signature.Length != PqStrKey.SignatureSize(_algorithm))
            throw new NKeysException("Invalid signature buffer size");

        try
        {
            _mldsa!.Sign(message, context, signature);
        }
        catch (Exception e) when (IsProviderFailure(e))
        {
            throw new NKeysException("Signing failed", e);
        }
    }

    private void ThrowIfDisposed()
    {
        if (Volatile.Read(ref _disposed) != 0)
            throw new ObjectDisposedException(nameof(KeyPair));
    }

    // The key of the box between this key and a peer, which the caller clears. Go nkeys refuses a
    // peer key whose X25519 agreement with this key is all zero, which is what a low-order point
    // gives: the box key would then depend on neither private key. The agreement is computed once,
    // for the box key, and an all-zero one is recognised by the box key it always gives.
    private byte[] BoxKey(byte[] peer)
    {
        var key = TweetNaCl.CryptoBoxBeforenm(peer, _seed);
        if (CryptoBytes.ConstantTimeEquals(key, ZeroAgreementBoxKey))
            throw new NKeysException("Not a valid curve key");

        return key;
    }

    private bool VerifyMLDsa(ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature, ReadOnlySpan<byte> context)
    {
        if (signature.Length != PqStrKey.SignatureSize(_algorithm))
            return false;

        try
        {
            return _mldsa!.Verify(message, context, signature);
        }
        catch (Exception e) when (IsProviderFailure(e))
        {
            throw new NKeysException("Verification failed", e);
        }
    }
}
