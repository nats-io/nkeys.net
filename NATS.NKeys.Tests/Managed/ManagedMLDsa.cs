using System;
using Pqc;

namespace NATS.NKeys.Tests;

// A third ML-DSA implementation for the tests: the managed code under Managed/Pqc.
// It is not reviewed for side channels and is not part of the library.
internal sealed class ManagedMLDsa(bool deterministic) : IMLDsaProvider
{
    public static readonly ManagedMLDsa Hedged = new(deterministic: false);

    // Signs with an all-zero rnd, which reproduces the known-answer signatures.
    public static readonly ManagedMLDsa Deterministic = new(deterministic: true);

    public bool IsSupported => true;

    public IMLDsaKey ImportSeed(NKeysAlgorithm algorithm, ReadOnlySpan<byte> seed)
    {
        var parameters = Parameters(algorithm);
        if (seed.Length != MLDsa.SeedBytes)
            throw new ArgumentException("Invalid seed length", nameof(seed));

        var publicKey = new byte[parameters.PublicKeyBytes];
        var privateKey = new byte[parameters.PrivateKeyBytes];
        MLDsa.GenerateKey(parameters, seed, publicKey, privateKey);
        return new Key(parameters, publicKey, privateKey, deterministic);
    }

    public IMLDsaKey ImportPublicKey(NKeysAlgorithm algorithm, ReadOnlySpan<byte> publicKey)
    {
        var parameters = Parameters(algorithm);
        if (publicKey.Length != parameters.PublicKeyBytes)
            throw new ArgumentException("Invalid public key length", nameof(publicKey));

        return new Key(parameters, publicKey.ToArray(), null, deterministic);
    }

    private static MLDsaParameters Parameters(NKeysAlgorithm algorithm) => algorithm switch
    {
        NKeysAlgorithm.MLDsa44 => MLDsaParameters.MLDsa44,
        NKeysAlgorithm.MLDsa65 => MLDsaParameters.MLDsa65,
        NKeysAlgorithm.MLDsa87 => MLDsaParameters.MLDsa87,
        _ => throw new ArgumentOutOfRangeException(nameof(algorithm)),
    };

    private sealed class Key(MLDsaParameters parameters, byte[] publicKey, byte[]? privateKey, bool deterministic) : IMLDsaKey
    {
        public byte[] ExportPublicKey() => (byte[])publicKey.Clone();

        public void Sign(ReadOnlySpan<byte> message, ReadOnlySpan<byte> context, Span<byte> signature) =>
            MLDsa.Sign(parameters, privateKey ?? throw new InvalidOperationException("No private key"), message, context, signature, deterministic);

        public bool Verify(ReadOnlySpan<byte> message, ReadOnlySpan<byte> context, ReadOnlySpan<byte> signature) =>
            MLDsa.Verify(parameters, publicKey, message, context, signature);

        public void Dispose()
        {
            if (privateKey != null)
                Array.Clear(privateKey, 0, privateKey.Length);
        }
    }
}
