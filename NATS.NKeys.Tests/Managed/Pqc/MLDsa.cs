#nullable enable
using System;
using System.Runtime.CompilerServices;
#if NET8_0_OR_GREATER
using System.Runtime.Intrinsics;
using System.Runtime.Intrinsics.X86;
#endif
using System.Security.Cryptography;

namespace Pqc;

/// <summary>
/// ML-DSA (FIPS 204). Scalar implementation.
/// Not reviewed for side channels; do not use it to protect real keys.
/// </summary>
public static class MLDsa
{
    public const int SeedBytes = 32;

    internal const int N = 256;
    internal const int Q = 8380417;
    internal const int D = 13;

    private const int QInv = 58728449; // Q^-1 mod 2^32
    private const int RhoBytes = 32;
    private const int KeyBytes = 32;
    private const int TrBytes = 64;
    private const int MuBytes = 64;
    private const int RndBytes = 32;

    private static readonly int[] Zetas = BuildZetas();
    private static readonly int InvNttScale = BuildInvNttScale();

    /// <summary>ML-DSA.KeyGen_internal, FIPS 204 algorithm 6.</summary>
    public static void GenerateKey(MLDsaParameters p, ReadOnlySpan<byte> seed, Span<byte> publicKey, Span<byte> privateKey)
    {
        ArgumentNullException.ThrowIfNull(p);
        CheckLength(seed.Length, SeedBytes, nameof(seed));
        CheckLength(publicKey.Length, p.PublicKeyBytes, nameof(publicKey));
        CheckLength(privateKey.Length, p.PrivateKeyBytes, nameof(privateKey));

        Span<byte> expanded = stackalloc byte[RhoBytes + 64 + KeyBytes];
        var h = Shake.Shake256();
        h.Absorb(seed);
        h.Absorb([(byte)p.K, (byte)p.L]);
        h.Squeeze(expanded);
        ReadOnlySpan<byte> rho = expanded[..RhoBytes];
        ReadOnlySpan<byte> rhoPrime = expanded.Slice(RhoBytes, 64);
        ReadOnlySpan<byte> key = expanded.Slice(RhoBytes + 64, KeyBytes);

        int[] a = ExpandA(p, rho);
        int[] s1 = new int[p.L * N];
        int[] s2 = new int[p.K * N];
        for (int i = 0; i < p.L; i++)
        {
            RejBoundedPoly(p, rhoPrime, (ushort)i, Poly(s1, i));
        }

        for (int i = 0; i < p.K; i++)
        {
            RejBoundedPoly(p, rhoPrime, (ushort)(p.L + i), Poly(s2, i));
        }

        int[] s1Hat = (int[])s1.Clone();
        NttVector(s1Hat);

        int[] t = new int[p.K * N];
        MatrixMultiply(p, a, s1Hat, t);

        rho.CopyTo(publicKey);
        rho.CopyTo(privateKey);
        key.CopyTo(privateKey[RhoBytes..]);

        int skOffset = RhoBytes + KeyBytes + TrBytes;
        Span<int> tmp = stackalloc int[N];
        for (int i = 0; i < p.L; i++)
        {
            PackOffset(Poly(s1, i), p.Eta, p.EtaBits, privateKey.Slice(skOffset, 32 * p.EtaBits));
            skOffset += 32 * p.EtaBits;
        }

        for (int i = 0; i < p.K; i++)
        {
            PackOffset(Poly(s2, i), p.Eta, p.EtaBits, privateKey.Slice(skOffset, 32 * p.EtaBits));
            skOffset += 32 * p.EtaBits;
        }

        for (int i = 0; i < p.K; i++)
        {
            Span<int> ti = Poly(t, i);
            Span<int> s2i = Poly(s2, i);
            InvNtt(ti);
            for (int n = 0; n < N; n++)
            {
                // Power2Round, FIPS 204 algorithm 35.
                int r = Freeze(ti[n] + s2i[n]);
                int r1 = (r + (1 << (D - 1)) - 1) >> D;
                int r0 = r - (r1 << D);
                tmp[n] = r1;
                ti[n] = r0;
            }

            PackBits(tmp, 10, publicKey.Slice(RhoBytes + (i * 320), 320));
            PackOffset(ti, 1 << (D - 1), D, privateKey.Slice(skOffset, 32 * D));
            skOffset += 32 * D;
        }

        var trHash = Shake.Shake256();
        trHash.Absorb(publicKey);
        trHash.Squeeze(privateKey.Slice(RhoBytes + KeyBytes, TrBytes));

        CryptographicOperations.ZeroMemory(expanded);
        Array.Clear(s1, 0, s1.Length);
        Array.Clear(s2, 0, s2.Length);
        Array.Clear(s1Hat, 0, s1Hat.Length);
    }

    /// <summary>
    /// ML-DSA.Sign, FIPS 204 algorithm 2. Hedged by default; pass deterministic to use an all-zero rnd.
    /// </summary>
    public static void Sign(
        MLDsaParameters p,
        ReadOnlySpan<byte> privateKey,
        ReadOnlySpan<byte> message,
        ReadOnlySpan<byte> context,
        Span<byte> signature,
        bool deterministic = false)
    {
        ArgumentNullException.ThrowIfNull(p);
        CheckLength(privateKey.Length, p.PrivateKeyBytes, nameof(privateKey));
        CheckLength(signature.Length, p.SignatureBytes, nameof(signature));
        if (context.Length > 255)
        {
            throw new ArgumentException("Context must be at most 255 bytes.", nameof(context));
        }

        Span<byte> rnd = stackalloc byte[RndBytes];
        if (!deterministic)
        {
            RandomNumberGenerator.Fill(rnd);
        }

        Span<byte> mu = stackalloc byte[MuBytes];
        ComputeMu(privateKey.Slice(RhoBytes + KeyBytes, TrBytes), context, message, mu);
        SignMu(p, privateKey, mu, rnd, signature);
    }

    /// <summary>ML-DSA.Verify, FIPS 204 algorithm 3.</summary>
    public static bool Verify(
        MLDsaParameters p,
        ReadOnlySpan<byte> publicKey,
        ReadOnlySpan<byte> message,
        ReadOnlySpan<byte> context,
        ReadOnlySpan<byte> signature)
    {
        ArgumentNullException.ThrowIfNull(p);
        if (publicKey.Length != p.PublicKeyBytes || signature.Length != p.SignatureBytes || context.Length > 255)
        {
            return false;
        }

        Span<byte> tr = stackalloc byte[TrBytes];
        var trHash = Shake.Shake256();
        trHash.Absorb(publicKey);
        trHash.Squeeze(tr);

        Span<byte> mu = stackalloc byte[MuBytes];
        ComputeMu(tr, context, message, mu);
        return VerifyMu(p, publicKey, mu, signature);
    }

    /// <summary>ML-DSA.Sign_internal with a caller supplied M' and rnd, FIPS 204 algorithm 7.</summary>
    internal static void SignInternal(
        MLDsaParameters p,
        ReadOnlySpan<byte> privateKey,
        ReadOnlySpan<byte> formattedMessage,
        ReadOnlySpan<byte> rnd,
        Span<byte> signature)
    {
        Span<byte> mu = stackalloc byte[MuBytes];
        var h = Shake.Shake256();
        h.Absorb(privateKey.Slice(RhoBytes + KeyBytes, TrBytes));
        h.Absorb(formattedMessage);
        h.Squeeze(mu);
        SignMu(p, privateKey, mu, rnd, signature);
    }

    /// <summary>ML-DSA.Verify_internal with a caller supplied M', FIPS 204 algorithm 8.</summary>
    internal static bool VerifyInternal(
        MLDsaParameters p,
        ReadOnlySpan<byte> publicKey,
        ReadOnlySpan<byte> formattedMessage,
        ReadOnlySpan<byte> signature)
    {
        if (publicKey.Length != p.PublicKeyBytes || signature.Length != p.SignatureBytes)
        {
            return false;
        }

        Span<byte> tr = stackalloc byte[TrBytes];
        var h = Shake.Shake256();
        h.Absorb(publicKey);
        h.Squeeze(tr);

        Span<byte> mu = stackalloc byte[MuBytes];
        h = Shake.Shake256();
        h.Absorb(tr);
        h.Absorb(formattedMessage);
        h.Squeeze(mu);
        return VerifyMu(p, publicKey, mu, signature);
    }

    private static void ComputeMu(ReadOnlySpan<byte> tr, ReadOnlySpan<byte> context, ReadOnlySpan<byte> message, Span<byte> mu)
    {
        var h = Shake.Shake256();
        h.Absorb(tr);
        h.Absorb([0, (byte)context.Length]);
        h.Absorb(context);
        h.Absorb(message);
        h.Squeeze(mu);
    }

    private static void SignMu(
        MLDsaParameters p,
        ReadOnlySpan<byte> privateKey,
        ReadOnlySpan<byte> mu,
        ReadOnlySpan<byte> rnd,
        Span<byte> signature)
    {
        int k = p.K;
        int l = p.L;
        ReadOnlySpan<byte> rho = privateKey[..RhoBytes];
        ReadOnlySpan<byte> key = privateKey.Slice(RhoBytes, KeyBytes);

        int[] s1Hat = new int[l * N];
        int[] s2Hat = new int[k * N];
        int[] t0Hat = new int[k * N];
        int offset = RhoBytes + KeyBytes + TrBytes;
        for (int i = 0; i < l; i++)
        {
            UnpackEta(p, privateKey.Slice(offset, 32 * p.EtaBits), Poly(s1Hat, i));
            offset += 32 * p.EtaBits;
        }

        for (int i = 0; i < k; i++)
        {
            UnpackEta(p, privateKey.Slice(offset, 32 * p.EtaBits), Poly(s2Hat, i));
            offset += 32 * p.EtaBits;
        }

        for (int i = 0; i < k; i++)
        {
            UnpackOffset(privateKey.Slice(offset, 32 * D), 1 << (D - 1), D, Poly(t0Hat, i));
            offset += 32 * D;
        }

        NttVector(s1Hat);
        NttVector(s2Hat);
        NttVector(t0Hat);

        int[] a = ExpandA(p, rho);

        Span<byte> rhoPrimePrime = stackalloc byte[64];
        var h = Shake.Shake256();
        h.Absorb(key);
        h.Absorb(rnd);
        h.Absorb(mu);
        h.Squeeze(rhoPrimePrime);

        int[] y = new int[l * N];
        int[] yHat = new int[l * N];
        int[] w = new int[k * N];
        int[] z = new int[l * N];
        int[] r = new int[k * N];
        int[] r1 = new int[k * N];
        byte[] hint = new byte[k * N];
        byte[] w1Packed = new byte[k * 32 * p.W1Bits];
        Span<byte> maskBytes = stackalloc byte[32 * p.ZBits];
        Span<byte> cTilde = stackalloc byte[p.CTildeBytes];
        Span<int> c = stackalloc int[N];
        Span<int> tmp = stackalloc int[N];

        int kappa = 0;
        while (true)
        {
            // ExpandMask, FIPS 204 algorithm 34.
            for (int i = 0; i < l; i++)
            {
                ushort nonce = (ushort)(kappa + i);
                h = Shake.Shake256();
                h.Absorb(rhoPrimePrime);
                h.Absorb([(byte)nonce, (byte)(nonce >> 8)]);
                h.Squeeze(maskBytes);
                UnpackOffset(maskBytes, p.Gamma1, p.ZBits, Poly(y, i));
            }

            kappa += l;

            y.CopyTo(yHat, 0);
            NttVector(yHat);
            MatrixMultiply(p, a, yHat, w);
            for (int i = 0; i < k; i++)
            {
                Span<int> wi = Poly(w, i);
                InvNtt(wi);
                for (int n = 0; n < N; n++)
                {
                    wi[n] = Freeze(wi[n]);
                    Decompose(p, wi[n], out tmp[n], out _);
                }

                PackBits(tmp, p.W1Bits, w1Packed.AsSpan(i * 32 * p.W1Bits, 32 * p.W1Bits));
            }

            h = Shake.Shake256();
            h.Absorb(mu);
            h.Absorb(w1Packed);
            h.Squeeze(cTilde);

            SampleInBall(p, cTilde, c);
            Ntt(c);

            bool reject = false;
            for (int i = 0; i < l && !reject; i++)
            {
                PointwiseMultiply(c, Poly(s1Hat, i), tmp);
                InvNtt(tmp);
                Span<int> yi = Poly(y, i);
                Span<int> zi = Poly(z, i);
                for (int n = 0; n < N; n++)
                {
                    zi[n] = Center(yi[n] + tmp[n]);
                }

                reject = ExceedsNorm(zi, p.Gamma1 - p.Beta);
            }

            for (int i = 0; i < k && !reject; i++)
            {
                PointwiseMultiply(c, Poly(s2Hat, i), tmp);
                InvNtt(tmp);
                Span<int> wi = Poly(w, i);
                Span<int> ri = Poly(r, i);
                Span<int> r1i = Poly(r1, i);
                for (int n = 0; n < N; n++)
                {
                    ri[n] = Freeze(wi[n] - tmp[n]);
                    Decompose(p, ri[n], out r1i[n], out tmp[n]);
                }

                reject = ExceedsNorm(tmp, p.Gamma2 - p.Beta);
            }

            int hintCount = 0;
            for (int i = 0; i < k && !reject; i++)
            {
                PointwiseMultiply(c, Poly(t0Hat, i), tmp);
                InvNtt(tmp);
                for (int n = 0; n < N; n++)
                {
                    tmp[n] = Center(tmp[n]);
                }

                if (ExceedsNorm(tmp, p.Gamma2))
                {
                    reject = true;
                    break;
                }

                // MakeHint, FIPS 204 algorithm 39, with z = -ct0 and r = w - cs2 + ct0.
                Span<int> ri = Poly(r, i);
                Span<int> r1i = Poly(r1, i);
                for (int n = 0; n < N; n++)
                {
                    Decompose(p, Freeze(ri[n] + tmp[n]), out int high, out _);
                    byte bit = (byte)(high != r1i[n] ? 1 : 0);
                    hint[(i * N) + n] = bit;
                    hintCount += bit;
                }
            }

            if (reject || hintCount > p.Omega)
            {
                continue;
            }

            break;
        }

        // sigEncode, FIPS 204 algorithm 26.
        cTilde.CopyTo(signature);
        int sigOffset = p.CTildeBytes;
        for (int i = 0; i < l; i++)
        {
            PackOffset(Poly(z, i), p.Gamma1, p.ZBits, signature.Slice(sigOffset, 32 * p.ZBits));
            sigOffset += 32 * p.ZBits;
        }

        Span<byte> hintBytes = signature.Slice(sigOffset, p.Omega + k);
        hintBytes.Clear();
        int index = 0;
        for (int i = 0; i < k; i++)
        {
            for (int n = 0; n < N; n++)
            {
                if (hint[(i * N) + n] != 0)
                {
                    hintBytes[index++] = (byte)n;
                }
            }

            hintBytes[p.Omega + i] = (byte)index;
        }

        CryptographicOperations.ZeroMemory(rhoPrimePrime);
        CryptographicOperations.ZeroMemory(maskBytes);
        Array.Clear(s1Hat, 0, s1Hat.Length);
        Array.Clear(s2Hat, 0, s2Hat.Length);
        Array.Clear(t0Hat, 0, t0Hat.Length);
        Array.Clear(y, 0, y.Length);
        Array.Clear(yHat, 0, yHat.Length);
    }

    private static bool VerifyMu(MLDsaParameters p, ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> mu, ReadOnlySpan<byte> signature)
    {
        int k = p.K;
        int l = p.L;
        ReadOnlySpan<byte> rho = publicKey[..RhoBytes];
        ReadOnlySpan<byte> cTilde = signature[..p.CTildeBytes];

        int[] z = new int[l * N];
        int sigOffset = p.CTildeBytes;
        for (int i = 0; i < l; i++)
        {
            Span<int> zi = Poly(z, i);
            UnpackOffset(signature.Slice(sigOffset, 32 * p.ZBits), p.Gamma1, p.ZBits, zi);
            sigOffset += 32 * p.ZBits;
            if (ExceedsNorm(zi, p.Gamma1 - p.Beta))
            {
                return false;
            }
        }

        // HintBitUnpack, FIPS 204 algorithm 21.
        ReadOnlySpan<byte> hintBytes = signature.Slice(sigOffset, p.Omega + k);
        byte[] hint = new byte[k * N];
        int index = 0;
        for (int i = 0; i < k; i++)
        {
            int end = hintBytes[p.Omega + i];
            if (end < index || end > p.Omega)
            {
                return false;
            }

            int first = index;
            for (; index < end; index++)
            {
                if (index > first && hintBytes[index - 1] >= hintBytes[index])
                {
                    return false;
                }

                hint[(i * N) + hintBytes[index]] = 1;
            }
        }

        for (; index < p.Omega; index++)
        {
            if (hintBytes[index] != 0)
            {
                return false;
            }
        }

        int[] a = ExpandA(p, rho);

        Span<int> c = stackalloc int[N];
        SampleInBall(p, cTilde, c);
        Ntt(c);

        NttVector(z);
        int[] w = new int[k * N];
        MatrixMultiply(p, a, z, w);

        byte[] w1Packed = new byte[k * 32 * p.W1Bits];
        Span<int> t1 = stackalloc int[N];
        Span<int> tmp = stackalloc int[N];
        for (int i = 0; i < k; i++)
        {
            UnpackBits(publicKey.Slice(RhoBytes + (i * 320), 320), 10, t1);
            for (int n = 0; n < N; n++)
            {
                t1[n] <<= D;
            }

            Ntt(t1);
            PointwiseMultiply(c, t1, tmp);
            Span<int> wi = Poly(w, i);
            for (int n = 0; n < N; n++)
            {
                wi[n] = Reduce32(wi[n] - tmp[n]);
            }

            InvNtt(wi);
            for (int n = 0; n < N; n++)
            {
                tmp[n] = UseHint(p, Freeze(wi[n]), hint[(i * N) + n]);
            }

            PackBits(tmp, p.W1Bits, w1Packed.AsSpan(i * 32 * p.W1Bits, 32 * p.W1Bits));
        }

        Span<byte> expected = stackalloc byte[p.CTildeBytes];
        var h = Shake.Shake256();
        h.Absorb(mu);
        h.Absorb(w1Packed);
        h.Squeeze(expected);
        return CryptographicOperations.FixedTimeEquals(expected, cTilde);
    }

    private static Span<int> Poly(int[] vector, int index) => vector.AsSpan(index * N, N);

    private static void CheckLength(int actual, int expected, string name)
    {
        if (actual != expected)
        {
            throw new ArgumentException($"Expected {expected} bytes, got {actual}.", name);
        }
    }

    // ExpandA, FIPS 204 algorithm 32. Row major, k rows of l polynomials, already in the NTT domain.
    private static int[] ExpandA(MLDsaParameters p, ReadOnlySpan<byte> rho)
    {
        int[] a = new int[p.K * p.L * N];
        Span<byte> block = stackalloc byte[168];
        for (int i = 0; i < p.K; i++)
        {
            for (int j = 0; j < p.L; j++)
            {
                Span<int> poly = a.AsSpan(((i * p.L) + j) * N, N);
                var g = Shake.Shake128();
                g.Absorb(rho);
                g.Absorb([(byte)j, (byte)i]);

                int count = 0;
                while (count < N)
                {
                    g.Squeeze(block);
                    for (int b = 0; b < block.Length && count < N; b += 3)
                    {
                        int value = block[b] | (block[b + 1] << 8) | ((block[b + 2] & 0x7F) << 16);
                        if (value < Q)
                        {
                            poly[count++] = value;
                        }
                    }
                }
            }
        }

        return a;
    }

    // RejBoundedPoly, FIPS 204 algorithm 31.
    private static void RejBoundedPoly(MLDsaParameters p, ReadOnlySpan<byte> rhoPrime, ushort nonce, Span<int> poly)
    {
        var h = Shake.Shake256();
        h.Absorb(rhoPrime);
        h.Absorb([(byte)nonce, (byte)(nonce >> 8)]);

        Span<byte> block = stackalloc byte[136];
        int count = 0;
        while (count < N)
        {
            h.Squeeze(block);
            for (int b = 0; b < block.Length && count < N; b++)
            {
                int low = block[b] & 0x0F;
                int high = block[b] >> 4;
                if (p.Eta == 2)
                {
                    if (low < 15)
                    {
                        poly[count++] = 2 - (low % 5);
                    }

                    if (high < 15 && count < N)
                    {
                        poly[count++] = 2 - (high % 5);
                    }
                }
                else
                {
                    if (low < 9)
                    {
                        poly[count++] = 4 - low;
                    }

                    if (high < 9 && count < N)
                    {
                        poly[count++] = 4 - high;
                    }
                }
            }
        }

        CryptographicOperations.ZeroMemory(block);
    }

    // SampleInBall, FIPS 204 algorithm 29.
    private static void SampleInBall(MLDsaParameters p, ReadOnlySpan<byte> cTilde, Span<int> c)
    {
        var h = Shake.Shake256();
        h.Absorb(cTilde);

        Span<byte> signBytes = stackalloc byte[8];
        h.Squeeze(signBytes);
        ulong signs = System.Buffers.Binary.BinaryPrimitives.ReadUInt64LittleEndian(signBytes);

        c.Clear();
        Span<byte> one = stackalloc byte[1];
        for (int i = N - p.Tau; i < N; i++)
        {
            do
            {
                h.Squeeze(one);
            }
            while (one[0] > i);

            int j = one[0];
            c[i] = c[j];
            c[j] = 1 - (2 * (int)(signs & 1));
            signs >>= 1;
        }
    }

    private static void MatrixMultiply(MLDsaParameters p, int[] a, int[] vectorHat, int[] result)
    {
        for (int i = 0; i < p.K; i++)
        {
            Span<int> acc = Poly(result, i);
            acc.Clear();
            for (int j = 0; j < p.L; j++)
            {
                ReadOnlySpan<int> aij = a.AsSpan(((i * p.L) + j) * N, N);
                ReadOnlySpan<int> vj = vectorHat.AsSpan(j * N, N);
#if NET8_0_OR_GREATER
                if (Avx2.IsSupported)
                {
                    for (int n = 0; n < N; n += 8)
                    {
                        Vector256<int> sum = Vector256.Create<int>(acc.Slice(n, 8))
                            + MontgomeryMultiply(Vector256.Create(aij.Slice(n, 8)), Vector256.Create(vj.Slice(n, 8)));
                        sum.CopyTo(acc.Slice(n, 8));
                    }
                }
                else
#endif
                {
                    for (int n = 0; n < N; n++)
                    {
                        acc[n] += MontgomeryReduce((long)aij[n] * vj[n]);
                    }
                }
            }

            for (int n = 0; n < N; n++)
            {
                acc[n] = Reduce32(acc[n]);
            }
        }
    }

    internal static void PointwiseMultiply(ReadOnlySpan<int> a, ReadOnlySpan<int> b, Span<int> result)
    {
#if NET8_0_OR_GREATER
        if (Avx2.IsSupported)
        {
            for (int n = 0; n < N; n += 8)
            {
                MontgomeryMultiply(Vector256.Create(a.Slice(n, 8)), Vector256.Create(b.Slice(n, 8)))
                    .CopyTo(result.Slice(n, 8));
            }

            return;
        }

#endif
        PointwiseMultiplyScalar(a, b, result);
    }

    internal static void PointwiseMultiplyScalar(ReadOnlySpan<int> a, ReadOnlySpan<int> b, Span<int> result)
    {
        for (int n = 0; n < N; n++)
        {
            result[n] = MontgomeryReduce((long)a[n] * b[n]);
        }
    }

    private static void NttVector(int[] vector)
    {
        for (int i = 0; i < vector.Length; i += N)
        {
            Ntt(vector.AsSpan(i, N));
        }
    }

    // Forward NTT. Input coefficients below Q in absolute value, output below 9Q.
    internal static void Ntt(Span<int> a)
    {
#if NET8_0_OR_GREATER
        if (Avx2.IsSupported)
        {
            NttAvx2(a);
            return;
        }

#endif
        NttScalar(a);
    }

    internal static void NttScalar(Span<int> a) => NttScalarLayers(a, 128, 0);

#if NET8_0_OR_GREATER
    // The layers with a butterfly distance of 8 or more work on whole vectors with one
    // zeta per block. The last three layers stay scalar.
    internal static void NttAvx2(Span<int> a)
    {
        int k = 0;
        for (int len = 128; len >= 8; len >>= 1)
        {
            for (int start = 0; start < N; start += 2 * len)
            {
                Vector256<int> zeta = Vector256.Create(Zetas[++k]);
                for (int j = start; j < start + len; j += 8)
                {
                    Vector256<int> low = Vector256.Create<int>(a.Slice(j, 8));
                    Vector256<int> t = MontgomeryMultiply(zeta, Vector256.Create<int>(a.Slice(j + len, 8)));
                    (low - t).CopyTo(a.Slice(j + len, 8));
                    (low + t).CopyTo(a.Slice(j, 8));
                }
            }
        }

        NttScalarLayers(a, 4, k);
    }
#endif

    private static void NttScalarLayers(Span<int> a, int firstLen, int k)
    {
        for (int len = firstLen; len > 0; len >>= 1)
        {
            for (int start = 0; start < N; start += 2 * len)
            {
                int zeta = Zetas[++k];
                for (int j = start; j < start + len; j++)
                {
                    int t = MontgomeryReduce((long)zeta * a[j + len]);
                    a[j + len] = a[j] - t;
                    a[j] += t;
                }
            }
        }
    }

    // Inverse NTT, also multiplies by the Montgomery factor 2^32. Input below Q in absolute
    // value, output below Q in absolute value.
    internal static void InvNtt(Span<int> a)
    {
#if NET8_0_OR_GREATER
        if (Avx2.IsSupported)
        {
            InvNttAvx2(a);
            return;
        }

#endif
        InvNttScalar(a);
    }

    internal static void InvNttScalar(Span<int> a)
    {
        InvNttScalarLayers(a, N, N);
        for (int j = 0; j < N; j++)
        {
            a[j] = MontgomeryReduce((long)InvNttScale * a[j]);
        }
    }

#if NET8_0_OR_GREATER
    internal static void InvNttAvx2(Span<int> a)
    {
        int k = InvNttScalarLayers(a, 8, N);
        for (int len = 8; len < N; len <<= 1)
        {
            for (int start = 0; start < N; start += 2 * len)
            {
                Vector256<int> zeta = Vector256.Create(-Zetas[--k]);
                for (int j = start; j < start + len; j += 8)
                {
                    Vector256<int> low = Vector256.Create<int>(a.Slice(j, 8));
                    Vector256<int> high = Vector256.Create<int>(a.Slice(j + len, 8));
                    (low + high).CopyTo(a.Slice(j, 8));
                    MontgomeryMultiply(zeta, low - high).CopyTo(a.Slice(j + len, 8));
                }
            }
        }

        Vector256<int> scale = Vector256.Create(InvNttScale);
        for (int j = 0; j < N; j += 8)
        {
            MontgomeryMultiply(scale, Vector256.Create<int>(a.Slice(j, 8))).CopyTo(a.Slice(j, 8));
        }
    }
#endif

    // Runs the layers with butterfly distance below endLen and returns the zeta index reached.
    private static int InvNttScalarLayers(Span<int> a, int endLen, int k)
    {
        for (int len = 1; len < endLen; len <<= 1)
        {
            for (int start = 0; start < N; start += 2 * len)
            {
                int zeta = -Zetas[--k];
                for (int j = start; j < start + len; j++)
                {
                    int t = a[j];
                    a[j] = t + a[j + len];
                    a[j + len] = MontgomeryReduce((long)zeta * (t - a[j + len]));
                }
            }
        }

        return k;
    }

#if NET8_0_OR_GREATER
    // Lane-wise a * b * 2^-32 mod Q, same contract as MontgomeryReduce. VPMULDQ multiplies
    // the even 32-bit lanes into 64-bit products, so the odd lanes are shifted down and
    // done in a second pass. The low halves of the product and of t * Q are equal, so the
    // high half of their 64-bit difference is the result.
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static Vector256<int> MontgomeryMultiply(Vector256<int> a, Vector256<int> b)
    {
        Vector256<int> q = Vector256.Create(Q);
        Vector256<int> qInv = Vector256.Create(QInv);

        Vector256<long> even = Avx2.Multiply(a, b);
        Vector256<long> odd = Avx2.Multiply(
            Avx2.ShiftRightLogical(a.AsUInt64(), 32).AsInt32(),
            Avx2.ShiftRightLogical(b.AsUInt64(), 32).AsInt32());

        Vector256<long> tEven = Avx2.Multiply(even.AsInt32(), qInv);
        Vector256<long> tOdd = Avx2.Multiply(odd.AsInt32(), qInv);
        even = Avx2.Subtract(even, Avx2.Multiply(tEven.AsInt32(), q));
        odd = Avx2.Subtract(odd, Avx2.Multiply(tOdd.AsInt32(), q));

        return Avx2.Blend(Avx2.ShiftRightLogical(even.AsUInt64(), 32).AsInt32(), odd.AsInt32(), 0b10101010);
    }
#endif

    // For |a| < 2^31 * Q returns a * 2^-32 mod Q, in (-Q, Q).
    private static int MontgomeryReduce(long a)
    {
        int t = unchecked((int)a * QInv);
        return (int)((a - ((long)t * Q)) >> 32);
    }

    // Returns a value congruent to a mod Q in [-6283008, 6283008].
    private static int Reduce32(int a)
    {
        int t = (a + (1 << 22)) >> 23;
        return a - (t * Q);
    }

    // Returns a mod Q in [0, Q).
    private static int Freeze(int a)
    {
        a = Reduce32(a);
        return a + ((a >> 31) & Q);
    }

    // Returns a mod+- Q in [-(Q-1)/2, (Q-1)/2].
    private static int Center(int a)
    {
        a = Freeze(a);
        return a - (Q & ((((Q - 1) / 2) - a) >> 31));
    }

    // True when any coefficient has absolute value at least bound. Coefficients must be centered.
    private static bool ExceedsNorm(ReadOnlySpan<int> a, int bound)
    {
        int over = 0;
        for (int n = 0; n < a.Length; n++)
        {
            int abs = a[n] - ((a[n] >> 31) & (2 * a[n]));
            over |= (bound - 1 - abs) >> 31;
        }

        return over != 0;
    }

    // Decompose, FIPS 204 algorithm 36, for a in [0, Q).
    private static void Decompose(MLDsaParameters p, int a, out int high, out int low)
    {
        int a1 = (a + 127) >> 7;
        if (p.Gamma2 == (Q - 1) / 32)
        {
            a1 = ((a1 * 1025) + (1 << 21)) >> 22;
            a1 &= 15;
        }
        else
        {
            a1 = ((a1 * 11275) + (1 << 23)) >> 24;
            a1 ^= ((43 - a1) >> 31) & a1;
        }

        int a0 = a - (a1 * 2 * p.Gamma2);
        a0 -= ((((Q - 1) / 2) - a0) >> 31) & Q;
        high = a1;
        low = a0;
    }

    // UseHint, FIPS 204 algorithm 40, for a in [0, Q). Hints are public.
    private static int UseHint(MLDsaParameters p, int a, byte hint)
    {
        Decompose(p, a, out int a1, out int a0);
        if (hint == 0)
        {
            return a1;
        }

        if (p.Gamma2 == (Q - 1) / 32)
        {
            return a0 > 0 ? (a1 + 1) & 15 : (a1 - 1) & 15;
        }

        if (a0 > 0)
        {
            return a1 == 43 ? 0 : a1 + 1;
        }

        return a1 == 0 ? 43 : a1 - 1;
    }

    // SimpleBitPack, FIPS 204 algorithm 16.
    private static void PackBits(ReadOnlySpan<int> values, int bits, Span<byte> destination)
    {
        ulong acc = 0;
        int accBits = 0;
        int o = 0;
        for (int n = 0; n < values.Length; n++)
        {
            acc |= (ulong)(uint)values[n] << accBits;
            accBits += bits;
            while (accBits >= 8)
            {
                destination[o++] = (byte)acc;
                acc >>= 8;
                accBits -= 8;
            }
        }
    }

    // SimpleBitUnpack, FIPS 204 algorithm 18.
    private static void UnpackBits(ReadOnlySpan<byte> source, int bits, Span<int> values)
    {
        ulong acc = 0;
        int accBits = 0;
        int i = 0;
        uint mask = (1u << bits) - 1;
        for (int n = 0; n < values.Length; n++)
        {
            while (accBits < bits)
            {
                acc |= (ulong)source[i++] << accBits;
                accBits += 8;
            }

            values[n] = (int)(acc & mask);
            acc >>= bits;
            accBits -= bits;
        }
    }

    // BitPack, FIPS 204 algorithm 17: stores upper - w.
    private static void PackOffset(ReadOnlySpan<int> values, int upper, int bits, Span<byte> destination)
    {
        Span<int> mapped = stackalloc int[N];
        for (int n = 0; n < N; n++)
        {
            mapped[n] = upper - values[n];
        }

        PackBits(mapped, bits, destination);
        mapped.Clear();
    }

    // BitUnpack, FIPS 204 algorithm 19.
    private static void UnpackOffset(ReadOnlySpan<byte> source, int upper, int bits, Span<int> values)
    {
        UnpackBits(source, bits, values);
        for (int n = 0; n < N; n++)
        {
            values[n] = upper - values[n];
        }
    }

    private static void UnpackEta(MLDsaParameters p, ReadOnlySpan<byte> source, Span<int> values)
    {
        UnpackBits(source, p.EtaBits, values);
        int invalid = 0;
        for (int n = 0; n < N; n++)
        {
            invalid |= ((2 * p.Eta) - values[n]) >> 31;
            values[n] = p.Eta - values[n];
        }

        if (invalid != 0)
        {
            throw new CryptographicException("Malformed ML-DSA private key.");
        }
    }

    private static int[] BuildZetas()
    {
        const long Mont = (1L << 32) % Q;
        int[] zetas = new int[N];
        for (int i = 1; i < N; i++)
        {
            int reversed = 0;
            for (int bit = 0; bit < 8; bit++)
            {
                reversed |= ((i >> bit) & 1) << (7 - bit);
            }

            long value = ModPow(1753, reversed) * Mont % Q;
            if (value > (Q - 1) / 2)
            {
                value -= Q;
            }

            zetas[i] = (int)value;
        }

        return zetas;
    }

    private static int BuildInvNttScale()
    {
        // 2^64 / 256 mod Q.
        const long Mont = (1L << 32) % Q;
        return (int)(Mont * Mont % Q * ModPow(256, Q - 2) % Q);
    }

    private static long ModPow(long value, long exponent)
    {
        long result = 1;
        value %= Q;
        while (exponent > 0)
        {
            if ((exponent & 1) != 0)
            {
                result = result * value % Q;
            }

            value = value * value % Q;
            exponent >>= 1;
        }

        return result;
    }
}
