using System;
using Org.BouncyCastle.Crypto.Kems;
using Org.BouncyCastle.Crypto.Parameters;

namespace NATS.NKeys.Tests;

// A second ML-KEM-768 implementation for the tests: it runs where the platform has no ML-KEM.
internal sealed class BouncyCastleMLKem : IMLKemProvider
{
    public static readonly BouncyCastleMLKem Instance = new();

    private const int CiphertextSize = 1088;
    private const int SharedSecretSize = 32;

    public bool IsSupported => true;

    public IMLKemKey ImportSeed(ReadOnlySpan<byte> seed)
    {
        var privateKey = MLKemPrivateKeyParameters.FromSeed(MLKemParameters.ml_kem_768, seed.ToArray());
        return new Key(privateKey.GetPublicKey(), privateKey);
    }

    public IMLKemKey ImportEncapsulationKey(ReadOnlySpan<byte> encapsulationKey) =>
        new Key(MLKemPublicKeyParameters.FromEncoding(MLKemParameters.ml_kem_768, encapsulationKey.ToArray()), null);

    private sealed class Key(MLKemPublicKeyParameters publicKey, MLKemPrivateKeyParameters? privateKey) : IMLKemKey
    {
        public byte[] ExportEncapsulationKey() => publicKey.GetEncoded();

        public void Encapsulate(Span<byte> ciphertext, Span<byte> sharedSecret)
        {
            var encapsulator = new MLKemEncapsulator(MLKemParameters.ml_kem_768);
            encapsulator.Init(publicKey);
            var enc = new byte[CiphertextSize];
            var secret = new byte[SharedSecretSize];
            encapsulator.Encapsulate(enc, 0, enc.Length, secret, 0, secret.Length);
            enc.CopyTo(ciphertext);
            secret.CopyTo(sharedSecret);
        }

        public void Decapsulate(ReadOnlySpan<byte> ciphertext, Span<byte> sharedSecret)
        {
            var decapsulator = new MLKemDecapsulator(MLKemParameters.ml_kem_768);
            decapsulator.Init(privateKey ?? throw new InvalidOperationException("No private key"));
            var enc = ciphertext.ToArray();
            var secret = new byte[SharedSecretSize];
            decapsulator.Decapsulate(enc, 0, enc.Length, secret, 0, secret.Length);
            secret.CopyTo(sharedSecret);
        }

        public void Dispose()
        {
        }
    }
}
