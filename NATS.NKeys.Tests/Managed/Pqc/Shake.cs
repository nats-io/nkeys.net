#nullable enable
using System;
using System.Runtime.InteropServices;

namespace Pqc;

/// <summary>
/// Keccak sponge for SHAKE128, SHAKE256 and the SHA-3 fixed-length hashes (FIPS 202).
/// This is a mutable struct: keep it in a local or a non-readonly field and do not copy it
/// between Absorb and Squeeze calls unless a fork of the state is intended.
/// </summary>
#if NET8_0_OR_GREATER
public struct Shake
#else
public unsafe struct Shake
#endif
{
#if !NET8_0_OR_GREATER
#pragma warning disable CS0169 // used only through fixed (_state.Lanes), which the compiler does not count
#endif
    private KeccakState _state;
#if !NET8_0_OR_GREATER
#pragma warning restore CS0169
#endif
    private readonly int _rate;
    private readonly byte _suffix;
    private int _pos;
    private bool _squeezing;

    private Shake(int rate, byte suffix)
    {
        if (!BitConverter.IsLittleEndian)
        {
            throw new PlatformNotSupportedException("Big-endian platforms are not supported.");
        }

        _rate = rate;
        _suffix = suffix;
    }

    public static Shake Shake128() => new(168, 0x1F);

    public static Shake Shake256() => new(136, 0x1F);

    public static Shake Sha3_256() => new(136, 0x06);

    public static Shake Sha3_512() => new(72, 0x06);

    public void Absorb(ReadOnlySpan<byte> data)
    {
        if (_rate == 0)
        {
            throw new InvalidOperationException("Use one of the factory methods to create a Shake.");
        }

        if (_squeezing)
        {
            throw new InvalidOperationException("Cannot absorb after squeezing has started.");
        }

#if NET8_0_OR_GREATER
        Span<byte> bytes = MemoryMarshal.AsBytes((Span<ulong>)_state);
#else
        fixed (ulong* lanes = _state.Lanes)
        {
        Span<ulong> state = new(lanes, 25);
        Span<byte> bytes = MemoryMarshal.AsBytes(state);
#endif
        while (!data.IsEmpty)
        {
            int n = Math.Min(_rate - _pos, data.Length);
            Span<byte> block = bytes.Slice(_pos, n);
            for (int i = 0; i < n; i++)
            {
                block[i] ^= data[i];
            }

            _pos += n;
            data = data[n..];
            if (_pos == _rate)
            {
#if NET8_0_OR_GREATER
                Keccak.Permute(_state);
#else
                Keccak.Permute(state);
#endif
                _pos = 0;
            }
        }
#if !NET8_0_OR_GREATER
        }
#endif
    }

    public void Squeeze(Span<byte> output)
    {
        if (_rate == 0)
        {
            throw new InvalidOperationException("Use one of the factory methods to create a Shake.");
        }

#if NET8_0_OR_GREATER
        Span<ulong> state = _state;
#else
        fixed (ulong* lanes = _state.Lanes)
        {
        Span<ulong> state = new(lanes, 25);
#endif
        Span<byte> bytes = MemoryMarshal.AsBytes(state);
        if (!_squeezing)
        {
            bytes[_pos] ^= _suffix;
            bytes[_rate - 1] ^= 0x80;
            Keccak.Permute(state);
            _pos = 0;
            _squeezing = true;
        }

        while (!output.IsEmpty)
        {
            if (_pos == _rate)
            {
                Keccak.Permute(state);
                _pos = 0;
            }

            int n = Math.Min(_rate - _pos, output.Length);
            bytes.Slice(_pos, n).CopyTo(output);
            _pos += n;
            output = output[n..];
        }
#if !NET8_0_OR_GREATER
        }
#endif
    }
}
