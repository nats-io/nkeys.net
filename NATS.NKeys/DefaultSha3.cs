using System;
using NATS.NKeys.Internal;

namespace NATS.NKeys;

/// <summary>
/// SHA-3 from the runtime where it has it, and from an implementation in this library where it does not:
/// on .NET Standard 2.0, and on platforms where .NET has no SHA-3, such as macOS.
/// </summary>
public sealed class DefaultSha3 : ISha3Provider
{
    /// <summary>
    /// The shared instance.
    /// </summary>
    public static readonly DefaultSha3 Instance = new();

    private DefaultSha3()
    {
    }

    /// <inheritdoc />
    public bool IsSupported => true;

    /// <inheritdoc />
    public void Shake256(ReadOnlySpan<byte> input, Span<byte> output) => Keccak.Shake256(input, output);

    /// <inheritdoc />
    public void Sha3256(ReadOnlySpan<byte> input, Span<byte> digest)
    {
        if (digest.Length != 32)
            throw new ArgumentException("Digest must be 32 bytes", nameof(digest));

        Keccak.Sha3_256(input, digest);
    }
}
