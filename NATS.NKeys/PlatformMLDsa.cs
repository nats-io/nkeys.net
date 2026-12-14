using System;
using System.Security.Cryptography;

namespace NATS.NKeys;

/// <summary>
/// ML-DSA from the platform through <see cref="MLDsa"/>: Windows CNG, or OpenSSL 3.5 and later.
/// Where the platform has no ML-DSA, importing a key throws <see cref="PlatformNotSupportedException"/>.
/// </summary>
public sealed class PlatformMLDsa : IMLDsaProvider
{
    /// <summary>
    /// The shared instance.
    /// </summary>
    public static readonly PlatformMLDsa Instance = new();

    private PlatformMLDsa()
    {
    }

    /// <inheritdoc />
    public bool IsSupported => MLDsa.IsSupported;

    /// <inheritdoc />
    public IMLDsaKey ImportSeed(NKeysAlgorithm algorithm, ReadOnlySpan<byte> seed) =>
        new Key(MLDsa.ImportMLDsaPrivateSeed(Parameters(algorithm), seed));

    /// <inheritdoc />
    public IMLDsaKey ImportPublicKey(NKeysAlgorithm algorithm, ReadOnlySpan<byte> publicKey) =>
        new Key(MLDsa.ImportMLDsaPublicKey(Parameters(algorithm), publicKey));

    private static MLDsaAlgorithm Parameters(NKeysAlgorithm algorithm)
    {
        var parameters = algorithm switch
        {
            NKeysAlgorithm.MLDsa44 => MLDsaAlgorithm.MLDsa44,
            NKeysAlgorithm.MLDsa65 => MLDsaAlgorithm.MLDsa65,
            NKeysAlgorithm.MLDsa87 => MLDsaAlgorithm.MLDsa87,
            _ => throw new NKeysException("Not an ML-DSA algorithm"),
        };

        if (!MLDsa.IsSupported)
            throw new PlatformNotSupportedException("ML-DSA is not available on this platform.");

        return parameters;
    }

    private sealed class Key(MLDsa key) : IMLDsaKey
    {
        public byte[] ExportPublicKey() => key.ExportMLDsaPublicKey();

        public void Sign(ReadOnlySpan<byte> message, ReadOnlySpan<byte> context, Span<byte> signature) =>
            key.SignData(message, signature, context);

        public bool Verify(ReadOnlySpan<byte> message, ReadOnlySpan<byte> context, ReadOnlySpan<byte> signature) =>
            key.VerifyData(message, signature, context);

        public void Dispose() => key.Dispose();
    }
}
