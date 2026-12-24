using System;

namespace NATS.NKeys;

/// <summary>
/// The ML-KEM-768 (FIPS 203) operations an X-Wing curve <see cref="KeyPair"/> needs.
/// The X-Wing combiner, HPKE and key strings are handled by <see cref="KeyPair"/>; a provider only does the arithmetic.
/// The default is <see cref="PlatformMLKem"/>; another is set in <see cref="NKeysOptions"/>.
/// </summary>
/// <remarks>
/// An implementation must copy any seed or key bytes it keeps. The spans it is given point at buffers
/// the caller clears or reuses as soon as the call returns, so a key that held on to one would lose its
/// key material.
/// </remarks>
public interface IMLKemProvider
{
    /// <summary>
    /// Gets a value indicating whether ML-KEM-768 is available from this provider on this machine.
    /// </summary>
    bool IsSupported { get; }

    /// <summary>
    /// Derives an ML-KEM-768 key pair from a 64-byte seed, d followed by z (FIPS 203 ML-KEM.KeyGen_internal).
    /// </summary>
    /// <param name="seed">The 64-byte seed. The caller clears it after the call: copy what the key needs.</param>
    /// <returns>A key that can encapsulate and decapsulate.</returns>
    IMLKemKey ImportSeed(ReadOnlySpan<byte> seed);

    /// <summary>
    /// Creates an encapsulate-only key from an ML-KEM-768 encapsulation key.
    /// An encapsulation key that fails the FIPS 203 input checks must be refused.
    /// </summary>
    /// <param name="encapsulationKey">The 1184-byte encapsulation key. Copy it if the key keeps it.</param>
    /// <returns>A key that can encapsulate.</returns>
    IMLKemKey ImportEncapsulationKey(ReadOnlySpan<byte> encapsulationKey);
}

/// <summary>
/// One ML-KEM-768 key. Disposing clears any secret material it holds.
/// </summary>
public interface IMLKemKey : IDisposable
{
    /// <summary>
    /// Returns the 1184-byte encapsulation key.
    /// </summary>
    /// <returns>The encapsulation key.</returns>
    byte[] ExportEncapsulationKey();

    /// <summary>
    /// Makes a shared secret and the ciphertext that carries it to the holder of the decapsulation key.
    /// </summary>
    /// <param name="ciphertext">The destination for the ciphertext, exactly 1088 bytes.</param>
    /// <param name="sharedSecret">The destination for the shared secret, exactly 32 bytes.</param>
    void Encapsulate(Span<byte> ciphertext, Span<byte> sharedSecret);

    /// <summary>
    /// Recovers the shared secret from a ciphertext.
    /// </summary>
    /// <param name="ciphertext">The ciphertext, exactly 1088 bytes.</param>
    /// <param name="sharedSecret">The destination for the shared secret, exactly 32 bytes.</param>
    void Decapsulate(ReadOnlySpan<byte> ciphertext, Span<byte> sharedSecret);
}
