using System;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;

namespace NATS.NKeys.Internal;

// HKDF-SHA256 (RFC 5869) and helpers the X-Wing code needs on every target.
// .NET 8 and later use the runtime's HKDF; .NET Standard 2.0 builds it from the runtime's HMAC-SHA256.
internal static class Kdf
{
    public const int HashSize = 32;

    public static void Extract(ReadOnlySpan<byte> ikm, ReadOnlySpan<byte> salt, Span<byte> prk)
    {
#if NET8_0_OR_GREATER
        HKDF.Extract(HashAlgorithmName.SHA256, ikm, salt, prk);
#else
        var key = salt.IsEmpty ? new byte[HashSize] : salt.ToArray();
        var input = ikm.ToArray();
        byte[]? output = null;
        try
        {
            using var hmac = new HMACSHA256(key);
            output = hmac.ComputeHash(input);
            output.CopyTo(prk);
        }
        finally
        {
            Zero(key);
            Zero(input);
            Zero(output);
        }
#endif
    }

    public static void Expand(ReadOnlySpan<byte> prk, ReadOnlySpan<byte> info, Span<byte> output)
    {
#if NET8_0_OR_GREATER
        HKDF.Expand(HashAlgorithmName.SHA256, prk, output, info);
#else
        if (output.Length > 255 * HashSize)
            throw new ArgumentException("Output too long", nameof(output));

        var key = prk.ToArray();
        var input = new byte[HashSize + info.Length + 1];
        var previous = Array.Empty<byte>();
        try
        {
            using var hmac = new HMACSHA256(key);

            // T(n) = HMAC(prk, T(n-1) || info || n)
            byte counter = 1;
            while (!output.IsEmpty)
            {
                previous.CopyTo(input, 0);
                info.CopyTo(input.AsSpan(previous.Length));
                input[previous.Length + info.Length] = counter++;
                var block = hmac.ComputeHash(input, 0, previous.Length + info.Length + 1);
                Zero(previous);
                previous = block;

                var take = Math.Min(HashSize, output.Length);
                block.AsSpan(0, take).CopyTo(output);
                output = output.Slice(take);
            }
        }
        finally
        {
            Zero(key);
            Zero(input);
            Zero(previous);
        }
#endif
    }

    public static void Sha256(ReadOnlySpan<byte> data, Span<byte> digest)
    {
#if NET8_0_OR_GREATER
        SHA256.HashData(data, digest);
#else
        // The data may be a plaintext, and both arrays are copies nothing else clears.
        var copy = data.ToArray();
        byte[]? hash = null;
        try
        {
            using var sha = SHA256.Create();
            hash = sha.ComputeHash(copy);
            hash.CopyTo(digest);
        }
        finally
        {
            Zero(copy);
            Zero(hash);
        }
#endif
    }

    // Not inlined, so the clear of a buffer that is not read again is not optimized away.
    [MethodImpl(MethodImplOptions.NoInlining)]
    public static void Zero(Span<byte> buffer)
    {
#if NET8_0_OR_GREATER
        CryptographicOperations.ZeroMemory(buffer);
#else
        buffer.Clear();
#endif
    }

    public static void Zero(byte[]? buffer)
    {
        if (buffer != null)
            Zero(buffer.AsSpan());
    }
}
