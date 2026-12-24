using System;
using System.Runtime.ExceptionServices;
using System.Security.Cryptography;
using System.Text;

namespace NATS.NKeys.Internal;

// An X-Wing with ML-DSA-44 curve key and the xkv2 message format:
// HPKE(X-Wing, HKDF-SHA256, AES-256-GCM) over an ML-DSA-44 sender signature followed by the plaintext.
// AES-GCM comes from an IAesGcmProvider; the default has none on .NET Standard 2.0.
internal sealed class XWingKey : IDisposable
{
    private const int MLDsaPublicKeySize = 1312;
    private const int MLDsaSignatureSize = 2420;
    private const int DigestSize = 32;
    private const int VersionSize = 4;
    private const int HeaderSize = VersionSize + XWing.EncSize;
    private const int MinSize = HeaderSize + MLDsaSignatureSize + Hpke.TagSize;

    private static readonly byte[] Version = Encoding.ASCII.GetBytes("xkv2");
    private static readonly byte[] SeedSalt = Encoding.ASCII.GetBytes("NATS nkeys XPQW seed v1");
    private static readonly byte[] SeedInfoKem = Encoding.ASCII.GetBytes("X-Wing");
    private static readonly byte[] SeedInfoSig = Encoding.ASCII.GetBytes("ML-DSA-44");
    private static readonly byte[] HpkeInfoLabel = Encoding.ASCII.GetBytes("NATS nkeys xkv2 hpke v1");
    private static readonly byte[] AuthExportLabel = Encoding.ASCII.GetBytes("NATS nkeys xkv2 auth v1");
    private static readonly byte[] MLDsaContext = Encoding.ASCII.GetBytes("NATS nkeys xkv2 sender");

    private readonly IMLDsaProvider _mldsaProvider;
    private readonly IMLKemProvider _mlkemProvider;
    private readonly IAesGcmProvider _aesProvider;
    private readonly ISha3Provider _sha3Provider;
    private readonly IMLKemKey _mlkem;
    private readonly IMLDsaKey _mldsa;
    private readonly byte[] _x25519Secret;
    private readonly byte[] _digest;
    private bool _disposed;

    private XWingKey(NKeysOptions options, IMLKemKey mlkem, IMLDsaKey mldsa, byte[] x25519Secret, byte[] publicKey)
    {
        _mldsaProvider = options.MLDsaProvider;
        _mlkemProvider = options.MLKemProvider;
        _aesProvider = options.AesGcmProvider;
        _sha3Provider = options.Sha3Provider;
        _mlkem = mlkem;
        _mldsa = mldsa;
        _x25519Secret = x25519Secret;
        PublicKey = publicKey;
        _digest = PqStrKey.IdDigest(PrefixByte.Curve, NKeysAlgorithm.XWingMLDsa44, publicKey);
    }

    // X-Wing public key (ML-KEM-768 encapsulation key, then X25519 public key), then the ML-DSA-44 public key.
    public byte[] PublicKey { get; }

    public static XWingKey FromSeed(ReadOnlySpan<byte> seed, NKeysOptions options)
    {
        ThrowIfNoSha3(options.Sha3Provider);

        Span<byte> prk = stackalloc byte[32];
        Span<byte> kemSeed = stackalloc byte[XWing.SeedSize];
        Span<byte> sigSeed = stackalloc byte[32];
        byte[]? mlkemSeed = null;
        byte[]? x25519Secret = null;
        IMLKemKey? mlkem = null;
        IMLDsaKey? mldsa = null;
        try
        {
            Kdf.Extract(seed, SeedSalt, prk);
            Kdf.Expand(prk, SeedInfoKem, kemSeed);
            Kdf.Expand(prk, SeedInfoSig, sigSeed);

            XWing.Expand(options.Sha3Provider, kemSeed, out mlkemSeed, out x25519Secret);
            mlkem = options.MLKemProvider.ImportSeed(mlkemSeed);
            mldsa = options.MLDsaProvider.ImportSeed(NKeysAlgorithm.MLDsa44, sigSeed);

            var publicKey = new byte[XWing.PublicKeySize + MLDsaPublicKeySize];
            var encapsulationKey = mlkem.ExportEncapsulationKey();
            var mldsaPublicKey = mldsa.ExportPublicKey();
            if (encapsulationKey is not { Length: XWing.MLKemPublicKeySize } || mldsaPublicKey is not { Length: MLDsaPublicKeySize })
                throw new NKeysException("Provider returned a public key of the wrong length");

            encapsulationKey.CopyTo(publicKey, 0);
            XWing.X25519PublicKey(x25519Secret).CopyTo(publicKey, XWing.MLKemPublicKeySize);
            mldsaPublicKey.CopyTo(publicKey, XWing.PublicKeySize);

            return new XWingKey(options, mlkem, mldsa, x25519Secret, publicKey);
        }
        catch (Exception e) when (IsProviderFailure(e))
        {
            ReleaseAfterFailure(x25519Secret, mlkem, mldsa);
            throw new NKeysException("Could not create the key pair", e);
        }
        catch
        {
            ReleaseAfterFailure(x25519Secret, mlkem, mldsa);
            throw;
        }
        finally
        {
            Kdf.Zero(prk);
            Kdf.Zero(kemSeed);
            Kdf.Zero(sigSeed);
            Kdf.Zero(mlkemSeed);
        }
    }

    public static XWingKey FromPublicKey(byte[] publicKey, NKeysOptions options)
    {
        var mlkem = ImportEncapsulationKey(options.MLKemProvider, publicKey);
        IMLDsaKey? mldsa = null;
        try
        {
            mldsa = ImportMLDsaPublicKey(options.MLDsaProvider, publicKey);
            return new XWingKey(options, mlkem, mldsa, Array.Empty<byte>(), publicKey);
        }
        catch
        {
            ReleaseAfterFailure(null, mlkem, mldsa);
            throw;
        }
    }

    public byte[] Seal(ReadOnlySpan<byte> data, string recipient)
    {
        ThrowIfDisposed();
        ThrowIfNoAesGcm();
        ThrowIfNoSha3(_sha3Provider);
        var recipientKey = DecodePeer(recipient, out var recipientDigest);

        Span<byte> sharedSecret = stackalloc byte[XWing.SharedSecretSize];
        Span<byte> signed = stackalloc byte[2 * DigestSize];
        var output = new byte[HeaderSize + MLDsaSignatureSize + data.Length + Hpke.TagSize];
        var inner = new byte[MLDsaSignatureSize + data.Length];
        try
        {
            Version.CopyTo(output, 0);
            var recipientKem = ImportEncapsulationKey(_mlkemProvider, recipientKey);
            var encapsulated = false;
            try
            {
                var recipientX25519 = recipientKey.AsSpan(XWing.MLKemPublicKeySize, XWing.X25519Size);
                encapsulated = XWing.TryEncapsulate(_sha3Provider, recipientKem, recipientX25519, output.AsSpan(VersionSize, XWing.EncSize), sharedSecret);
            }
            finally
            {
                // A key that was refused has failed the call, like one that threw.
                if (encapsulated)
                    recipientKem.Dispose();
                else
                    DisposeAfterFailure(recipientKem);
            }

            if (!encapsulated)
                throw new NKeysException("Not a valid curve key");

            using var hpke = new Hpke(sharedSecret, Info(_digest, recipientDigest), _aesProvider);

            // The signature covers a secret exported from this HPKE context, then the hash of the plaintext.
            hpke.Export(AuthExportLabel, signed.Slice(0, DigestSize));
            Kdf.Sha256(data, signed.Slice(DigestSize));
            _mldsa.Sign(signed, MLDsaContext, inner.AsSpan(0, MLDsaSignatureSize));
            data.CopyTo(inner.AsSpan(MLDsaSignatureSize));

            hpke.Seal(output.AsSpan(0, HeaderSize), inner, output.AsSpan(HeaderSize));
            return output;
        }
        catch (Exception e) when (IsProviderFailure(e))
        {
            throw new NKeysException("Encryption failed", e);
        }
        finally
        {
            Kdf.Zero(sharedSecret);
            Kdf.Zero(signed);
            Kdf.Zero(inner);
        }
    }

    public byte[] Open(ReadOnlySpan<byte> input, string sender)
    {
        ThrowIfDisposed();
        ThrowIfNoAesGcm();
        ThrowIfNoSha3(_sha3Provider);
        if (input.Length < MinSize || !input.Slice(0, VersionSize).SequenceEqual(Version))
            throw new NKeysException("Encrypted input is not valid");

        var senderKey = DecodePeer(sender, out var senderDigest);

        Span<byte> sharedSecret = stackalloc byte[XWing.SharedSecretSize];
        Span<byte> signed = stackalloc byte[2 * DigestSize];
        var inner = new byte[input.Length - HeaderSize - Hpke.TagSize];
        IMLDsaKey? senderMLDsa = null;
        try
        {
            // The whole sender key is checked before anything is decrypted, the ML-KEM part included.
            ImportEncapsulationKey(_mlkemProvider, senderKey).Dispose();
            senderMLDsa = ImportMLDsaPublicKey(_mldsaProvider, senderKey);

            var enc = input.Slice(VersionSize, XWing.EncSize);
            var x25519Public = PublicKey.AsSpan(XWing.MLKemPublicKeySize, XWing.X25519Size);
            if (!XWing.TryDecapsulate(_sha3Provider, _mlkem, _x25519Secret, x25519Public, enc, sharedSecret))
                throw new NKeysException("Decryption failed");

            using var hpke = new Hpke(sharedSecret, Info(senderDigest, _digest), _aesProvider);
            if (!hpke.TryOpen(input.Slice(0, HeaderSize), input.Slice(HeaderSize), inner))
                throw new NKeysException("Decryption failed");

            var plaintext = inner.AsSpan(MLDsaSignatureSize);
            hpke.Export(AuthExportLabel, signed.Slice(0, DigestSize));
            Kdf.Sha256(plaintext, signed.Slice(DigestSize));

            if (!senderMLDsa.Verify(signed, MLDsaContext, inner.AsSpan(0, MLDsaSignatureSize)))
                throw new NKeysException("Decryption failed");

            var opened = plaintext.ToArray();

            // The call has succeeded, so a failure of Dispose is reported like any other.
            var verified = senderMLDsa;
            senderMLDsa = null;
            verified.Dispose();
            return opened;
        }
        catch (Exception e) when (IsProviderFailure(e))
        {
            throw new NKeysException("Decryption failed", e);
        }
        finally
        {
            Kdf.Zero(sharedSecret);
            Kdf.Zero(signed);
            Kdf.Zero(inner);
            if (senderMLDsa != null)
                DisposeAfterFailure(senderMLDsa);
        }
    }

    public void Dispose()
    {
        _disposed = true;
        Release(_x25519Secret, _mlkem, _mldsa);
    }

    private static byte[] DecodePeer(string key, out byte[] digest)
    {
        if (!PqStrKey.IsPostQuantum(key.AsSpan()))
            throw new NKeysException("Not a valid curve key");

        var raw = PqStrKey.DecodePublicKey(key.AsSpan(), out var role, out var algorithm);
        if (role != PrefixByte.Curve || algorithm != NKeysAlgorithm.XWingMLDsa44)
            throw new NKeysException("Not a valid curve key");

        digest = PqStrKey.IdDigest(role, algorithm, raw);
        return raw;
    }

    private static IMLKemKey ImportEncapsulationKey(IMLKemProvider provider, byte[] publicKey)
    {
        try
        {
            return provider.ImportEncapsulationKey(publicKey.AsSpan(0, XWing.MLKemPublicKeySize));
        }
        catch (Exception e) when (IsProviderFailure(e))
        {
            throw new NKeysException("Not a valid curve key", e);
        }
    }

    private static IMLDsaKey ImportMLDsaPublicKey(IMLDsaProvider provider, byte[] publicKey)
    {
        try
        {
            return provider.ImportPublicKey(NKeysAlgorithm.MLDsa44, publicKey.AsSpan(XWing.PublicKeySize));
        }
        catch (Exception e) when (IsProviderFailure(e))
        {
            throw new NKeysException("Not a valid curve key", e);
        }
    }

    // Clears the X25519 secret and disposes both provider keys. Every step runs even if a
    // provider key throws from Dispose; the first such exception is thrown after the last step.
    private static void Release(byte[]? x25519Secret, IMLKemKey? mlkem, IMLDsaKey? mldsa)
    {
        Kdf.Zero(x25519Secret);

        ExceptionDispatchInfo? first = null;
        try
        {
            mlkem?.Dispose();
        }
        catch (Exception e)
        {
            first = ExceptionDispatchInfo.Capture(e);
        }

        try
        {
            mldsa?.Dispose();
        }
        catch (Exception e)
        {
            first ??= ExceptionDispatchInfo.Capture(e);
        }

        first?.Throw();
    }

    // For a key that failed while it was being made. The caller reports that failure, so one from
    // a provider key's Dispose here is dropped and does not take its place.
    private static void ReleaseAfterFailure(byte[]? x25519Secret, IMLKemKey? mlkem, IMLDsaKey? mldsa)
    {
        try
        {
            Release(x25519Secret, mlkem, mldsa);
        }
        catch (Exception)
        {
        }
    }

    // For a key made for one call that failed. The caller reports that failure, so one from the
    // key's Dispose is dropped and does not take its place.
    private static void DisposeAfterFailure(IDisposable key)
    {
        try
        {
            key.Dispose();
        }
        catch (Exception)
        {
        }
    }

    // What a provider throws for a key or an input it cannot use, whichever provider it is. It is
    // reported as NKeysException with the provider's exception inside. No argument of the caller
    // reaches a provider unchecked, so an ArgumentException here is the provider's own.
    // PlatformNotSupportedException is neither and passes through.
    private static bool IsProviderFailure(Exception e) => e is CryptographicException or ArgumentException;

    private static void ThrowIfNoSha3(ISha3Provider provider)
    {
        if (!provider.IsSupported)
            throw new PlatformNotSupportedException("SHA-3 is not available from this provider. Pass another ISha3Provider.");
    }

    // info = label || sender ID digest || recipient ID digest
    private static byte[] Info(byte[] senderDigest, byte[] recipientDigest)
    {
        var info = new byte[HpkeInfoLabel.Length + (2 * DigestSize)];
        HpkeInfoLabel.CopyTo(info, 0);
        senderDigest.CopyTo(info, HpkeInfoLabel.Length);
        recipientDigest.CopyTo(info, HpkeInfoLabel.Length + DigestSize);
        return info;
    }

    // Checked when a message is sealed or opened, so a key can be loaded for its strings and ID without AES-GCM.
    private void ThrowIfNoAesGcm()
    {
        if (!_aesProvider.IsSupported)
            throw new PlatformNotSupportedException("AES-GCM is not available from this provider. Pass another IAesGcmProvider.");
    }

    private void ThrowIfDisposed()
    {
        if (_disposed)
            throw new ObjectDisposedException(nameof(KeyPair));
    }
}
