using System;

namespace NATS.NKeys;

/// <summary>
/// AES-256-GCM for the X-Wing curve key message format.
/// The default is <see cref="PlatformAesGcm"/>, which needs .NET 8 or later; on .NET Standard 2.0 one must be set in <see cref="NKeysOptions"/> to seal or open a message.
/// </summary>
/// <remarks>
/// An implementation must not keep the key, nonce or plaintext spans it is given past the call: they are
/// borrowed, and the caller may clear or reuse those buffers at any time afterwards.
/// </remarks>
public interface IAesGcmProvider
{
    /// <summary>
    /// Gets a value indicating whether AES-GCM is available from this provider on this machine.
    /// </summary>
    bool IsSupported { get; }

    /// <summary>
    /// Encrypts with AES-256-GCM.
    /// </summary>
    /// <param name="key">The 32-byte key.</param>
    /// <param name="nonce">The 12-byte nonce.</param>
    /// <param name="plaintext">The data to encrypt.</param>
    /// <param name="ciphertext">The destination for the ciphertext, the same length as the plaintext.</param>
    /// <param name="tag">The destination for the 16-byte authentication tag.</param>
    /// <param name="associatedData">Data that is authenticated but not encrypted.</param>
    void Encrypt(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> plaintext, Span<byte> ciphertext, Span<byte> tag, ReadOnlySpan<byte> associatedData);

    /// <summary>
    /// Decrypts with AES-256-GCM.
    /// </summary>
    /// <param name="key">The 32-byte key.</param>
    /// <param name="nonce">The 12-byte nonce.</param>
    /// <param name="ciphertext">The data to decrypt.</param>
    /// <param name="tag">The 16-byte authentication tag.</param>
    /// <param name="plaintext">The destination for the plaintext, the same length as the ciphertext.</param>
    /// <param name="associatedData">Data that was authenticated but not encrypted.</param>
    /// <returns><c>true</c> if the tag is valid and the plaintext was written; otherwise, <c>false</c>.</returns>
    bool Decrypt(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> tag, Span<byte> plaintext, ReadOnlySpan<byte> associatedData);
}
