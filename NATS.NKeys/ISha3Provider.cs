using System;

namespace NATS.NKeys;

/// <summary>
/// The SHA-3 (FIPS 202) functions an X-Wing curve <see cref="KeyPair"/> needs.
/// The default is <see cref="DefaultSha3"/>; another is set in <see cref="NKeysOptions"/>.
/// </summary>
public interface ISha3Provider
{
    /// <summary>
    /// Gets a value indicating whether SHA-3 is available from this provider on this machine.
    /// </summary>
    bool IsSupported { get; }

    /// <summary>
    /// Computes SHAKE256 over the input and fills the output with it.
    /// </summary>
    /// <param name="input">The data to hash.</param>
    /// <param name="output">The destination; its length is the number of bytes produced.</param>
    void Shake256(ReadOnlySpan<byte> input, Span<byte> output);

    /// <summary>
    /// Computes the SHA3-256 hash of the input.
    /// </summary>
    /// <param name="input">The data to hash.</param>
    /// <param name="digest">The destination, exactly 32 bytes.</param>
    void Sha3256(ReadOnlySpan<byte> input, Span<byte> digest);
}
