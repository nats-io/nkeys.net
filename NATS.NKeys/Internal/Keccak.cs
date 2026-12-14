using System;
using System.Buffers.Binary;
#if NET8_0_OR_GREATER
using System.Security.Cryptography;
#endif

namespace NATS.NKeys.Internal;

// SHAKE256 and SHA3-256 (FIPS 202) for the X-Wing key expansion and combiner.
// The runtime implementation is used where there is one; the managed sponge covers the rest
// (.NET Standard 2.0, and platforms where .NET has no SHA-3, such as macOS).
internal static class Keccak
{
    private const int Rate = 136;

    private static readonly ulong[] RoundConstants =
    {
        0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
        0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
        0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
        0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
        0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
        0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
    };

    private static readonly int[] Rotations = { 1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44 };

    private static readonly int[] Lanes = { 10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1 };

    public static void Shake256(ReadOnlySpan<byte> input, Span<byte> output)
    {
#if NET8_0_OR_GREATER
        if (System.Security.Cryptography.Shake256.IsSupported)
        {
            System.Security.Cryptography.Shake256.HashData(input, output);
            return;
        }
#endif

        ManagedShake256(input, output);
    }

    public static void Sha3_256(ReadOnlySpan<byte> input, Span<byte> output)
    {
#if NET8_0_OR_GREATER
        if (SHA3_256.IsSupported)
        {
            SHA3_256.HashData(input, output);
            return;
        }
#endif

        ManagedSha3_256(input, output);
    }

    internal static void ManagedShake256(ReadOnlySpan<byte> input, Span<byte> output) => Sponge(input, output, 0x1F);

    internal static void ManagedSha3_256(ReadOnlySpan<byte> input, Span<byte> output) => Sponge(input, output.Slice(0, 32), 0x06);

    private static void Sponge(ReadOnlySpan<byte> input, Span<byte> output, byte suffix)
    {
        Span<ulong> state = stackalloc ulong[25];
        Span<byte> block = stackalloc byte[Rate];
        state.Clear();

        while (input.Length >= Rate)
        {
            Absorb(state, input.Slice(0, Rate));
            input = input.Slice(Rate);
        }

        block.Clear();
        input.CopyTo(block);
        block[input.Length] ^= suffix;
        block[Rate - 1] ^= 0x80;
        Absorb(state, block);

        while (true)
        {
            for (var i = 0; i < Rate / 8; i++)
                BinaryPrimitives.WriteUInt64LittleEndian(block.Slice(8 * i), state[i]);

            var take = Math.Min(Rate, output.Length);
            block.Slice(0, take).CopyTo(output);
            output = output.Slice(take);
            if (output.IsEmpty)
                break;

            Permute(state);
        }

        state.Clear();
        block.Clear();
    }

    private static void Absorb(Span<ulong> state, ReadOnlySpan<byte> block)
    {
        for (var i = 0; i < Rate / 8; i++)
            state[i] ^= BinaryPrimitives.ReadUInt64LittleEndian(block.Slice(8 * i));

        Permute(state);
    }

    private static ulong RotateLeft(ulong value, int offset) => (value << offset) | (value >> (64 - offset));

    private static void Permute(Span<ulong> s)
    {
        Span<ulong> c = stackalloc ulong[5];
        for (var round = 0; round < 24; round++)
        {
            for (var x = 0; x < 5; x++)
                c[x] = s[x] ^ s[x + 5] ^ s[x + 10] ^ s[x + 15] ^ s[x + 20];

            for (var x = 0; x < 5; x++)
            {
                var d = c[(x + 4) % 5] ^ RotateLeft(c[(x + 1) % 5], 1);
                for (var y = 0; y < 25; y += 5)
                    s[y + x] ^= d;
            }

            var t = s[1];
            for (var i = 0; i < 24; i++)
            {
                var lane = Lanes[i];
                var next = s[lane];
                s[lane] = RotateLeft(t, Rotations[i]);
                t = next;
            }

            for (var y = 0; y < 25; y += 5)
            {
                s.Slice(y, 5).CopyTo(c);
                for (var x = 0; x < 5; x++)
                    s[y + x] = c[x] ^ (~c[(x + 1) % 5] & c[(x + 2) % 5]);
            }

            s[0] ^= RoundConstants[round];
        }

        c.Clear();
    }
}
