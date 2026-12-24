using System;

namespace NATS.NKeys.Tests;

// An AES-GCM provider around another one that can be made to fail when it encrypts or decrypts.
internal sealed class WrappingAesGcm(IAesGcmProvider inner) : IAesGcmProvider
{
    public Exception? EncryptError { get; set; }

    public Exception? DecryptError { get; set; }

    public bool IsSupported => inner.IsSupported;

    public void Encrypt(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> plaintext, Span<byte> ciphertext, Span<byte> tag, ReadOnlySpan<byte> associatedData)
    {
        if (EncryptError != null)
            throw EncryptError;
        inner.Encrypt(key, nonce, plaintext, ciphertext, tag, associatedData);
    }

    public bool Decrypt(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> tag, Span<byte> plaintext, ReadOnlySpan<byte> associatedData)
    {
        if (DecryptError != null)
            throw DecryptError;
        return inner.Decrypt(key, nonce, ciphertext, tag, plaintext, associatedData);
    }
}
