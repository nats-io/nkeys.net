using System;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;

namespace NATS.NKeys.Tests;

// A second ML-DSA implementation for the tests: it runs where the platform has no ML-DSA,
// and it can sign with a fixed rnd, which reproduces the known-answer signatures.
internal sealed class BouncyCastleMLDsa(bool deterministic) : IMLDsaProvider
{
    public static readonly BouncyCastleMLDsa Hedged = new(deterministic: false);

    public static readonly BouncyCastleMLDsa Deterministic = new(deterministic: true);

    public bool IsSupported => true;

    public IMLDsaKey ImportSeed(NKeysAlgorithm algorithm, ReadOnlySpan<byte> seed)
    {
        var parameters = Parameters(algorithm);
        var privateKey = MLDsaPrivateKeyParameters.FromSeed(parameters, seed.ToArray());
        return new Key(parameters, privateKey.GetPublicKey(), privateKey, deterministic);
    }

    public IMLDsaKey ImportPublicKey(NKeysAlgorithm algorithm, ReadOnlySpan<byte> publicKey)
    {
        var parameters = Parameters(algorithm);
        return new Key(parameters, MLDsaPublicKeyParameters.FromEncoding(parameters, publicKey.ToArray()), null, deterministic);
    }

    private static MLDsaParameters Parameters(NKeysAlgorithm algorithm) => algorithm switch
    {
        NKeysAlgorithm.MLDsa44 => MLDsaParameters.ml_dsa_44,
        NKeysAlgorithm.MLDsa65 => MLDsaParameters.ml_dsa_65,
        NKeysAlgorithm.MLDsa87 => MLDsaParameters.ml_dsa_87,
        _ => throw new ArgumentOutOfRangeException(nameof(algorithm)),
    };

    private sealed class Key(MLDsaParameters parameters, MLDsaPublicKeyParameters publicKey, MLDsaPrivateKeyParameters? privateKey, bool deterministic) : IMLDsaKey
    {
        public byte[] ExportPublicKey() => publicKey.GetEncoded();

        public void Sign(ReadOnlySpan<byte> message, ReadOnlySpan<byte> context, Span<byte> signature)
        {
            var signer = new MLDsaSigner(parameters, deterministic);
            signer.Init(true, new ParametersWithContext(privateKey ?? throw new InvalidOperationException("No private key"), context.ToArray()));
            var data = message.ToArray();
            signer.BlockUpdate(data, 0, data.Length);
            signer.GenerateSignature().CopyTo(signature);
        }

        public bool Verify(ReadOnlySpan<byte> message, ReadOnlySpan<byte> context, ReadOnlySpan<byte> signature)
        {
            var signer = new MLDsaSigner(parameters, deterministic);
            signer.Init(false, new ParametersWithContext((ICipherParameters)publicKey, context.ToArray()));
            var data = message.ToArray();
            signer.BlockUpdate(data, 0, data.Length);
            return signer.VerifySignature(signature.ToArray());
        }

        public void Dispose()
        {
        }
    }
}
