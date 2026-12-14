#nullable enable
#if !NET8_0_OR_GREATER
// netstandard2.0 stand-ins for the few framework APIs the library uses. Types in namespace
// Pqc take precedence over the using directives, so the shared source calls them unchanged.
using System;
using System.Runtime.CompilerServices;

namespace Pqc
{
    internal static class BitOperations
    {
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static ulong RotateLeft(ulong value, int offset) => (value << offset) | (value >> (64 - offset));
    }

    internal static class ArgumentNullException
    {
        public static void ThrowIfNull(object? argument, string? paramName = null)
        {
            if (argument is null)
            {
                throw new System.ArgumentNullException(paramName);
            }
        }
    }

    internal static class CryptographicOperations
    {
        [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.NoOptimization)]
        public static void ZeroMemory(Span<byte> buffer) => buffer.Clear();

        // Reads every byte whatever the contents; only the lengths are compared early.
        [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.NoOptimization)]
        public static bool FixedTimeEquals(ReadOnlySpan<byte> left, ReadOnlySpan<byte> right)
        {
            if (left.Length != right.Length)
            {
                return false;
            }

            int accum = 0;
            for (int i = 0; i < left.Length; i++)
            {
                accum |= left[i] - right[i];
            }

            return accum == 0;
        }
    }

    internal static class RandomNumberGenerator
    {
        private static readonly System.Security.Cryptography.RandomNumberGenerator Rng =
            System.Security.Cryptography.RandomNumberGenerator.Create();

        public static void Fill(Span<byte> data)
        {
            byte[] buffer = new byte[data.Length];
            try
            {
                Rng.GetBytes(buffer);
                buffer.CopyTo(data);
            }
            finally
            {
                Array.Clear(buffer, 0, buffer.Length);
            }
        }
    }
}

namespace System
{
    // Enough of Index and Range for the compiler to lower span slicing such as s[..n] and
    // s[n..] to Slice calls.
    internal readonly struct Index
    {
        private readonly int _value;

        public Index(int value, bool fromEnd = false) => _value = fromEnd ? ~value : value;

        public int Value => _value < 0 ? ~_value : _value;

        public bool IsFromEnd => _value < 0;

        public static Index Start => new(0);

        public static Index End => new(0, fromEnd: true);

        public static implicit operator Index(int value) => new(value);

        public int GetOffset(int length) => IsFromEnd ? length - Value : Value;
    }

    internal readonly struct Range
    {
        public Range(Index start, Index end)
        {
            Start = start;
            End = end;
        }

        public Index Start { get; }

        public Index End { get; }

        public static Range StartAt(Index start) => new(start, Index.End);

        public static Range EndAt(Index end) => new(Index.Start, end);

        public static Range All => new(Index.Start, Index.End);
    }
}
#endif
