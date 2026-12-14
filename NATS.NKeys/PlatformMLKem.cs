using System;
using System.Security.Cryptography;

namespace NATS.NKeys;

/// <summary>
/// ML-KEM-768 from the platform through <see cref="MLKem"/>: Windows CNG, or OpenSSL 3.5 and later.
/// Where the platform has no ML-KEM, importing a key throws <see cref="PlatformNotSupportedException"/>.
/// </summary>
public sealed class PlatformMLKem : IMLKemProvider
{
    /// <summary>
    /// The shared instance.
    /// </summary>
    public static readonly PlatformMLKem Instance = new();

    private PlatformMLKem()
    {
    }

    /// <inheritdoc />
    public bool IsSupported => MLKem.IsSupported;

    /// <inheritdoc />
    public IMLKemKey ImportSeed(ReadOnlySpan<byte> seed)
    {
        ThrowIfNotSupported();
        return new Key(MLKem.ImportPrivateSeed(MLKemAlgorithm.MLKem768, seed));
    }

    /// <inheritdoc />
    public IMLKemKey ImportEncapsulationKey(ReadOnlySpan<byte> encapsulationKey)
    {
        ThrowIfNotSupported();
        return new Key(MLKem.ImportEncapsulationKey(MLKemAlgorithm.MLKem768, encapsulationKey));
    }

    private static void ThrowIfNotSupported()
    {
        if (!MLKem.IsSupported)
            throw new PlatformNotSupportedException("ML-KEM is not available on this platform.");
    }

    private sealed class Key(MLKem key) : IMLKemKey
    {
        public byte[] ExportEncapsulationKey() => key.ExportEncapsulationKey();

        public void Encapsulate(Span<byte> ciphertext, Span<byte> sharedSecret) =>
            key.Encapsulate(ciphertext, sharedSecret);

        public void Decapsulate(ReadOnlySpan<byte> ciphertext, Span<byte> sharedSecret) =>
            key.Decapsulate(ciphertext, sharedSecret);

        public void Dispose() => key.Dispose();
    }
}
