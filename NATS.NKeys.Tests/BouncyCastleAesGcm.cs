using System;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Parameters;

namespace NATS.NKeys.Tests;

// A second AES-256-GCM implementation for the tests: it runs on .NET Framework, where the runtime has none.
internal sealed class BouncyCastleAesGcm : IAesGcmProvider
{
    public static readonly BouncyCastleAesGcm Instance = new();

    public bool IsSupported => true;

    public void Encrypt(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> plaintext, Span<byte> ciphertext, Span<byte> tag, ReadOnlySpan<byte> associatedData)
    {
        var cipher = Create(true, key, nonce, tag.Length, associatedData);
        var input = plaintext.ToArray();
        var output = new byte[cipher.GetOutputSize(input.Length)];
        var written = cipher.ProcessBytes(input, 0, input.Length, output, 0);
        cipher.DoFinal(output, written);
        output.AsSpan(0, input.Length).CopyTo(ciphertext);
        output.AsSpan(input.Length).CopyTo(tag);
    }

    public bool Decrypt(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> tag, Span<byte> plaintext, ReadOnlySpan<byte> associatedData)
    {
        var cipher = Create(false, key, nonce, tag.Length, associatedData);
        var input = new byte[ciphertext.Length + tag.Length];
        ciphertext.CopyTo(input);
        tag.CopyTo(input.AsSpan(ciphertext.Length));
        var output = new byte[cipher.GetOutputSize(input.Length)];
        try
        {
            var written = cipher.ProcessBytes(input, 0, input.Length, output, 0);
            cipher.DoFinal(output, written);
        }
        catch (InvalidCipherTextException)
        {
            return false;
        }

        output.AsSpan(0, ciphertext.Length).CopyTo(plaintext);
        return true;
    }

    private static GcmBlockCipher Create(bool encrypt, ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, int tagSize, ReadOnlySpan<byte> associatedData)
    {
        var cipher = new GcmBlockCipher(new AesEngine());
        cipher.Init(encrypt, new AeadParameters(new KeyParameter(key.ToArray()), tagSize * 8, nonce.ToArray(), associatedData.ToArray()));
        return cipher;
    }
}
