using System;

namespace NATS.NKeys;

/// <summary>
/// The ML-DSA (FIPS 204) operations a post-quantum <see cref="KeyPair"/> needs.
/// Key strings, IDs and contexts are handled by <see cref="KeyPair"/>; a provider only does the arithmetic.
/// The default is <see cref="PlatformMLDsa"/>; another is set in <see cref="NKeysOptions"/>.
/// </summary>
/// <remarks>
/// An implementation must copy any seed or key bytes it keeps. The spans it is given point at buffers
/// the caller clears or reuses as soon as the call returns, so a key that held on to one would lose its
/// key material.
/// </remarks>
public interface IMLDsaProvider
{
    /// <summary>
    /// Gets a value indicating whether ML-DSA is available from this provider on this machine.
    /// </summary>
    bool IsSupported { get; }

    /// <summary>
    /// Derives a key pair from a 32-byte seed (FIPS 204 ML-DSA.KeyGen_internal).
    /// </summary>
    /// <param name="algorithm">One of the ML-DSA algorithms.</param>
    /// <param name="seed">The 32-byte seed. The caller clears it after the call: copy what the key needs.</param>
    /// <returns>A key that can sign and verify.</returns>
    IMLDsaKey ImportSeed(NKeysAlgorithm algorithm, ReadOnlySpan<byte> seed);

    /// <summary>
    /// Creates a verify-only key from an encoded public key.
    /// </summary>
    /// <param name="algorithm">One of the ML-DSA algorithms.</param>
    /// <param name="publicKey">The encoded public key, of the exact length for the algorithm. Copy it if the key keeps it.</param>
    /// <returns>A key that can verify.</returns>
    IMLDsaKey ImportPublicKey(NKeysAlgorithm algorithm, ReadOnlySpan<byte> publicKey);
}

/// <summary>
/// One ML-DSA key. Disposing clears any secret material it holds.
/// </summary>
public interface IMLDsaKey : IDisposable
{
    /// <summary>
    /// Returns the encoded public key.
    /// </summary>
    /// <returns>The encoded public key.</returns>
    byte[] ExportPublicKey();

    /// <summary>
    /// Makes a hedged ML-DSA signature over a message under a context.
    /// </summary>
    /// <param name="message">The message to sign.</param>
    /// <param name="context">The context, 0 to 255 bytes.</param>
    /// <param name="signature">The destination, exactly the signature size of the algorithm.</param>
    void Sign(ReadOnlySpan<byte> message, ReadOnlySpan<byte> context, Span<byte> signature);

    /// <summary>
    /// Verifies an ML-DSA signature over a message under a context.
    /// </summary>
    /// <param name="message">The signed message.</param>
    /// <param name="context">The context, 0 to 255 bytes.</param>
    /// <param name="signature">The signature, exactly the signature size of the algorithm.</param>
    /// <returns><c>true</c> if the signature is valid; otherwise, <c>false</c>.</returns>
    bool Verify(ReadOnlySpan<byte> message, ReadOnlySpan<byte> context, ReadOnlySpan<byte> signature);
}
