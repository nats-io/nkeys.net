using System;

namespace NATS.NKeys.Tests;

// An ML-DSA provider around another one, for the tests that need a provider to fail at a chosen
// step or need to see what the library asked of it.
internal sealed class WrappingMLDsa(IMLDsaProvider inner) : IMLDsaProvider
{
    public Exception? ImportSeedError { get; set; }

    public Exception? ImportPublicKeyError { get; set; }

    public Exception? ExportError { get; set; }

    public Exception? SignError { get; set; }

    public Exception? VerifyError { get; set; }

    public Exception? DisposeError { get; set; }

    // Signatures come out with one bit changed.
    public bool CorruptSignatures { get; set; }

    public int VerifyCalls { get; private set; }

    public int VerifyFailures { get; private set; }

    public int DisposeCalls { get; private set; }

    public bool IsSupported => inner.IsSupported;

    public IMLDsaKey ImportSeed(NKeysAlgorithm algorithm, ReadOnlySpan<byte> seed)
    {
        if (ImportSeedError != null)
            throw ImportSeedError;
        return new Key(this, inner.ImportSeed(algorithm, seed));
    }

    public IMLDsaKey ImportPublicKey(NKeysAlgorithm algorithm, ReadOnlySpan<byte> publicKey)
    {
        if (ImportPublicKeyError != null)
            throw ImportPublicKeyError;
        return new Key(this, inner.ImportPublicKey(algorithm, publicKey));
    }

    private sealed class Key(WrappingMLDsa owner, IMLDsaKey key) : IMLDsaKey
    {
        public byte[] ExportPublicKey()
        {
            if (owner.ExportError != null)
                throw owner.ExportError;
            return key.ExportPublicKey();
        }

        public void Sign(ReadOnlySpan<byte> message, ReadOnlySpan<byte> context, Span<byte> signature)
        {
            if (owner.SignError != null)
                throw owner.SignError;
            key.Sign(message, context, signature);
            if (owner.CorruptSignatures)
                signature[signature.Length / 2] ^= 1;
        }

        public bool Verify(ReadOnlySpan<byte> message, ReadOnlySpan<byte> context, ReadOnlySpan<byte> signature)
        {
            owner.VerifyCalls++;
            if (owner.VerifyError != null)
                throw owner.VerifyError;
            var valid = key.Verify(message, context, signature);
            if (!valid)
                owner.VerifyFailures++;
            return valid;
        }

        public void Dispose()
        {
            owner.DisposeCalls++;
            key.Dispose();
            if (owner.DisposeError != null)
                throw owner.DisposeError;
        }
    }
}
