using System;

namespace NATS.NKeys.Tests;

// An ML-KEM provider around another one whose keys can be made to fail when disposed.
internal sealed class WrappingMLKem(IMLKemProvider inner) : IMLKemProvider
{
    public Exception? DisposeError { get; set; }

    public int DisposeCalls { get; private set; }

    public bool IsSupported => inner.IsSupported;

    public IMLKemKey ImportSeed(ReadOnlySpan<byte> seed) => new Key(this, inner.ImportSeed(seed));

    public IMLKemKey ImportEncapsulationKey(ReadOnlySpan<byte> encapsulationKey) => new Key(this, inner.ImportEncapsulationKey(encapsulationKey));

    private sealed class Key(WrappingMLKem owner, IMLKemKey key) : IMLKemKey
    {
        public byte[] ExportEncapsulationKey() => key.ExportEncapsulationKey();

        public void Encapsulate(Span<byte> ciphertext, Span<byte> sharedSecret) => key.Encapsulate(ciphertext, sharedSecret);

        public void Decapsulate(ReadOnlySpan<byte> ciphertext, Span<byte> sharedSecret) => key.Decapsulate(ciphertext, sharedSecret);

        public void Dispose()
        {
            owner.DisposeCalls++;
            key.Dispose();
            if (owner.DisposeError != null)
                throw owner.DisposeError;
        }
    }
}
