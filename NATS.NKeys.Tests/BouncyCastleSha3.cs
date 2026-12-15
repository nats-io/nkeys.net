using System;
using Org.BouncyCastle.Crypto.Digests;

namespace NATS.NKeys.Tests;

// SHA-3 from BouncyCastle, counting calls so a test can tell it was used.
internal sealed class BouncyCastleSha3 : ISha3Provider
{
    public bool IsSupported { get; set; } = true;

    public int ShakeCalls { get; private set; }

    public int DigestCalls { get; private set; }

    public void Shake256(ReadOnlySpan<byte> input, Span<byte> output)
    {
        ShakeCalls++;
        var shake = new ShakeDigest(256);
        var data = input.ToArray();
        shake.BlockUpdate(data, 0, data.Length);
        var result = new byte[output.Length];
        shake.OutputFinal(result, 0, result.Length);
        result.CopyTo(output);
    }

    public void Sha3256(ReadOnlySpan<byte> input, Span<byte> digest)
    {
        DigestCalls++;
        var sha3 = new Sha3Digest(256);
        var data = input.ToArray();
        sha3.BlockUpdate(data, 0, data.Length);
        var result = new byte[32];
        sha3.DoFinal(result, 0);
        result.CopyTo(digest);
    }
}
