#nullable enable
using System;
#if NET8_0_OR_GREATER
using System.Runtime.CompilerServices;
using static System.Numerics.BitOperations;
#else
using static Pqc.BitOperations;
#endif

namespace Pqc;

#if NET8_0_OR_GREATER
[InlineArray(25)]
internal struct KeccakState
{
    private ulong _lane0;
}
#else
// No InlineArray before .NET 8: a fixed buffer, reached through a pinned pointer.
internal unsafe struct KeccakState
{
    public fixed ulong Lanes[25];
}
#endif

internal static class Keccak
{
#if NET8_0_OR_GREATER
    private static ReadOnlySpan<ulong> RoundConstants =>
#else
    // A span-returning collection expression of ulong allocates on every call without
    // RuntimeHelpers.CreateSpan, so hold the table in an array.
    private static readonly ulong[] RoundConstants =
#endif
    [
        0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
        0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
        0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
        0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
        0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
        0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
    ];

    // Keccak-f[1600], FIPS 202 section 3.3. Lanes are held in locals so the JIT can keep
    // them in registers; ~x & y compiles to ANDN where BMI1 is available.
    public static void Permute(Span<ulong> state)
    {
        ulong a0 = state[0], a1 = state[1], a2 = state[2], a3 = state[3], a4 = state[4];
        ulong a5 = state[5], a6 = state[6], a7 = state[7], a8 = state[8], a9 = state[9];
        ulong a10 = state[10], a11 = state[11], a12 = state[12], a13 = state[13], a14 = state[14];
        ulong a15 = state[15], a16 = state[16], a17 = state[17], a18 = state[18], a19 = state[19];
        ulong a20 = state[20], a21 = state[21], a22 = state[22], a23 = state[23], a24 = state[24];

        ReadOnlySpan<ulong> rc = RoundConstants;
        for (int round = 0; round < 24; round++)
        {
            // theta
            ulong c0 = a0 ^ a5 ^ a10 ^ a15 ^ a20;
            ulong c1 = a1 ^ a6 ^ a11 ^ a16 ^ a21;
            ulong c2 = a2 ^ a7 ^ a12 ^ a17 ^ a22;
            ulong c3 = a3 ^ a8 ^ a13 ^ a18 ^ a23;
            ulong c4 = a4 ^ a9 ^ a14 ^ a19 ^ a24;

            ulong d0 = c4 ^ RotateLeft(c1, 1);
            ulong d1 = c0 ^ RotateLeft(c2, 1);
            ulong d2 = c1 ^ RotateLeft(c3, 1);
            ulong d3 = c2 ^ RotateLeft(c4, 1);
            ulong d4 = c3 ^ RotateLeft(c0, 1);

            // rho and pi
            ulong b0 = a0 ^ d0;
            ulong b10 = RotateLeft(a1 ^ d1, 1);
            ulong b7 = RotateLeft(a10 ^ d0, 3);
            ulong b11 = RotateLeft(a7 ^ d2, 6);
            ulong b17 = RotateLeft(a11 ^ d1, 10);
            ulong b18 = RotateLeft(a17 ^ d2, 15);
            ulong b3 = RotateLeft(a18 ^ d3, 21);
            ulong b5 = RotateLeft(a3 ^ d3, 28);
            ulong b16 = RotateLeft(a5 ^ d0, 36);
            ulong b8 = RotateLeft(a16 ^ d1, 45);
            ulong b21 = RotateLeft(a8 ^ d3, 55);
            ulong b24 = RotateLeft(a21 ^ d1, 2);
            ulong b4 = RotateLeft(a24 ^ d4, 14);
            ulong b15 = RotateLeft(a4 ^ d4, 27);
            ulong b23 = RotateLeft(a15 ^ d0, 41);
            ulong b19 = RotateLeft(a23 ^ d3, 56);
            ulong b13 = RotateLeft(a19 ^ d4, 8);
            ulong b12 = RotateLeft(a13 ^ d3, 25);
            ulong b2 = RotateLeft(a12 ^ d2, 43);
            ulong b20 = RotateLeft(a2 ^ d2, 62);
            ulong b14 = RotateLeft(a20 ^ d0, 18);
            ulong b22 = RotateLeft(a14 ^ d4, 39);
            ulong b9 = RotateLeft(a22 ^ d2, 61);
            ulong b6 = RotateLeft(a9 ^ d4, 20);
            ulong b1 = RotateLeft(a6 ^ d1, 44);

            // chi and iota
            a0 = b0 ^ (~b1 & b2) ^ rc[round];
            a1 = b1 ^ (~b2 & b3);
            a2 = b2 ^ (~b3 & b4);
            a3 = b3 ^ (~b4 & b0);
            a4 = b4 ^ (~b0 & b1);

            a5 = b5 ^ (~b6 & b7);
            a6 = b6 ^ (~b7 & b8);
            a7 = b7 ^ (~b8 & b9);
            a8 = b8 ^ (~b9 & b5);
            a9 = b9 ^ (~b5 & b6);

            a10 = b10 ^ (~b11 & b12);
            a11 = b11 ^ (~b12 & b13);
            a12 = b12 ^ (~b13 & b14);
            a13 = b13 ^ (~b14 & b10);
            a14 = b14 ^ (~b10 & b11);

            a15 = b15 ^ (~b16 & b17);
            a16 = b16 ^ (~b17 & b18);
            a17 = b17 ^ (~b18 & b19);
            a18 = b18 ^ (~b19 & b15);
            a19 = b19 ^ (~b15 & b16);

            a20 = b20 ^ (~b21 & b22);
            a21 = b21 ^ (~b22 & b23);
            a22 = b22 ^ (~b23 & b24);
            a23 = b23 ^ (~b24 & b20);
            a24 = b24 ^ (~b20 & b21);
        }

        state[0] = a0;
        state[1] = a1;
        state[2] = a2;
        state[3] = a3;
        state[4] = a4;
        state[5] = a5;
        state[6] = a6;
        state[7] = a7;
        state[8] = a8;
        state[9] = a9;
        state[10] = a10;
        state[11] = a11;
        state[12] = a12;
        state[13] = a13;
        state[14] = a14;
        state[15] = a15;
        state[16] = a16;
        state[17] = a17;
        state[18] = a18;
        state[19] = a19;
        state[20] = a20;
        state[21] = a21;
        state[22] = a22;
        state[23] = a23;
        state[24] = a24;
    }
}
