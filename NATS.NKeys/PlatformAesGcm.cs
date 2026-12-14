using System;
#if NET8_0_OR_GREATER
using System.Security.Cryptography;
#endif

namespace NATS.NKeys;

/// <summary>
/// AES-256-GCM from the runtime, on .NET 8 and later.
/// On .NET Standard 2.0 there is none and using it throws <see cref="PlatformNotSupportedException"/>.
/// </summary>
public sealed class PlatformAesGcm : IAesGcmProvider
{
    /// <summary>
    /// The shared instance.
    /// </summary>
    public static readonly PlatformAesGcm Instance = new();

    private PlatformAesGcm()
    {
    }

#if NET8_0_OR_GREATER
    /// <inheritdoc />
    public bool IsSupported => AesGcm.IsSupported;

    /// <inheritdoc />
    public void Encrypt(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> plaintext, Span<byte> ciphertext, Span<byte> tag, ReadOnlySpan<byte> associatedData)
    {
        using var aes = new AesGcm(key, tag.Length);
        aes.Encrypt(nonce, plaintext, ciphertext, tag, associatedData);
    }

    /// <inheritdoc />
    public bool Decrypt(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> tag, Span<byte> plaintext, ReadOnlySpan<byte> associatedData)
    {
        using var aes = new AesGcm(key, tag.Length);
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
