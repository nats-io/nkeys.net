using System;
#if NET8_0_OR_GREATER
using System.Security.Cryptography;
#endif

namespace NATS.NKeys;

/// <summary>
/// AES-256-GCM from the runtime, on .NET 8 and later.
/// On .NET Standard 2.0 there is none and using it throws <see cref="PlatformNotSupportedException"/>.
/// </summary>
/// <remarks>
/// Only AES-256-GCM as <see cref="IAesGcmProvider"/> describes it: a key that is not 32 bytes, a nonce that is
/// not 12 bytes or a tag that is not 16 bytes is refused with <see cref="ArgumentException"/>.
/// </remarks>
public sealed class PlatformAesGcm : IAesGcmProvider
{
    /// <summary>
    /// The shared instance.
    /// </summary>
    public static readonly PlatformAesGcm Instance = new();

    private const int KeySize = 32;
    private const int NonceSize = 12;
    private const int TagSize = 16;

    private PlatformAesGcm()
    {
    }

#if NET8_0_OR_GREATER
    /// <inheritdoc />
    public bool IsSupported => AesGcm.IsSupported;

    /// <inheritdoc />
    public void Encrypt(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> plaintext, Span<byte> ciphertext, Span<byte> tag, ReadOnlySpan<byte> associatedData)
    {
        CheckSizes(key.Length, nonce.Length, tag.Length);
        using var aes = new AesGcm(key, TagSize);
        aes.Encrypt(nonce, plaintext, ciphertext, tag, associatedData);
    }

    /// <inheritdoc />
    public bool Decrypt(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> tag, Span<byte> plaintext, ReadOnlySpan<byte> associatedData)
    {
        CheckSizes(key.Length, nonce.Length, tag.Length);
        using var aes = new AesGcm(key, TagSize);
        try
        {
            aes.Decrypt(nonce, ciphertext, tag, plaintext, associatedData);
            return true;
        }
        catch (AuthenticationTagMismatchException)
        {
            return false;
        }
    }

    // The runtime also takes 16 and 24 byte keys and, on some platforms, shorter tags.
    private static void CheckSizes(int key, int nonce, int tag)
    {
        if (key != KeySize)
            throw new ArgumentException("The key must be 32 bytes", nameof(key));
        if (nonce != NonceSize)
            throw new ArgumentException("The nonce must be 12 bytes", nameof(nonce));
        if (tag != TagSize)
            throw new ArgumentException("The tag must be 16 bytes", nameof(tag));
    }
#else
    /// <inheritdoc />
    public bool IsSupported => false;

    /// <inheritdoc />
    public void Encrypt(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> plaintext, Span<byte> ciphertext, Span<byte> tag, ReadOnlySpan<byte> associatedData) =>
        throw new PlatformNotSupportedException("AES-GCM is not available on this runtime. Pass another IAesGcmProvider.");

    /// <inheritdoc />
    public bool Decrypt(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> tag, Span<byte> plaintext, ReadOnlySpan<byte> associatedData) =>
        throw new PlatformNotSupportedException("AES-GCM is not available on this runtime. Pass another IAesGcmProvider.");
#endif
}
