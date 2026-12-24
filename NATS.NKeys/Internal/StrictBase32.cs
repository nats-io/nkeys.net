using System;

namespace NATS.NKeys.Internal;

/// <summary>
/// RFC 4648 Base32, upper case, no padding, with canonical-only decoding: a character outside the
/// alphabet (lower case, padding, whitespace), a length no encoder produces, or non-zero unused
/// trailing bits is refused.
/// </summary>
internal static class StrictBase32
{
    public static bool TryDecode(ReadOnlySpan<char> text, out byte[] data)
    {
        data = Array.Empty<byte>();

        // 1, 3 and 6 leftover characters carry fewer than 8 new bits: no encoder emits them.
        var rem = text.Length % 8;
        if (rem is 1 or 3 or 6)
            return false;

        var result = new byte[text.Length * 5 / 8];
        var buffer = 0;
        var bits = 0;
        var n = 0;
        foreach (var c in text)
        {
            int v;
            if (c is >= 'A' and <= 'Z')
            {
                v = c - 'A';
            }
            else if (c is >= '2' and <= '7')
            {
                v = c - '2' + 26;
            }
            else
            {
                Array.Clear(result, 0, result.Length);
                return false;
            }

            buffer = ((buffer << 5) | v) & 0xFFF;
            bits += 5;
            if (bits >= 8)
            {
                bits -= 8;
                result[n++] = (byte)(buffer >> bits);
            }
        }

        if ((buffer & ((1 << bits) - 1)) != 0)
        {
            Array.Clear(result, 0, result.Length);
            return false;
        }

        data = result;
        return true;
    }
}
