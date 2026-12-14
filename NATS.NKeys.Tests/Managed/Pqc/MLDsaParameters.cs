#nullable enable
using System;
namespace Pqc;

/// <summary>ML-DSA parameter sets, FIPS 204 table 1.</summary>
public sealed class MLDsaParameters
{
    public static readonly MLDsaParameters MLDsa44 =
        new("ML-DSA-44", k: 4, l: 4, eta: 2, tau: 39, gamma1Bits: 17, gamma2: (MLDsa.Q - 1) / 88, omega: 80, cTildeBytes: 32);

    public static readonly MLDsaParameters MLDsa65 =
        new("ML-DSA-65", k: 6, l: 5, eta: 4, tau: 49, gamma1Bits: 19, gamma2: (MLDsa.Q - 1) / 32, omega: 55, cTildeBytes: 48);

    public static readonly MLDsaParameters MLDsa87 =
        new("ML-DSA-87", k: 8, l: 7, eta: 2, tau: 60, gamma1Bits: 19, gamma2: (MLDsa.Q - 1) / 32, omega: 75, cTildeBytes: 64);

    private MLDsaParameters(string name, int k, int l, int eta, int tau, int gamma1Bits, int gamma2, int omega, int cTildeBytes)
    {
        Name = name;
        K = k;
        L = l;
        Eta = eta;
        Tau = tau;
        Beta = tau * eta;
        Gamma1Bits = gamma1Bits;
        Gamma1 = 1 << gamma1Bits;
        Gamma2 = gamma2;
        Omega = omega;
        CTildeBytes = cTildeBytes;
        EtaBits = eta == 2 ? 3 : 4;
        ZBits = gamma1Bits + 1;
        W1Bits = gamma2 == (MLDsa.Q - 1) / 88 ? 6 : 4;
        PublicKeyBytes = 32 + (k * 320);
        PrivateKeyBytes = 128 + (32 * (((k + l) * EtaBits) + (MLDsa.D * k)));
        SignatureBytes = cTildeBytes + (l * 32 * ZBits) + omega + k;
    }

    public string Name { get; }

    public int PublicKeyBytes { get; }

    public int PrivateKeyBytes { get; }

    public int SignatureBytes { get; }

    internal int K { get; }

    internal int L { get; }

    internal int Eta { get; }

    internal int Tau { get; }

    internal int Beta { get; }

    internal int Gamma1Bits { get; }

    internal int Gamma1 { get; }

    internal int Gamma2 { get; }

    internal int Omega { get; }

    internal int CTildeBytes { get; }

    internal int EtaBits { get; }

    internal int ZBits { get; }

    internal int W1Bits { get; }

    public override string ToString() => Name;
}
