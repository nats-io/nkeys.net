using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using NATS.NKeys.Benchmarks;
using Xunit;

namespace NATS.NKeys.Tests;

// X-Wing curve keys and xkv2 messages against testvectors/nkeys_pq_vectors.json from Go nkeys v1.0.0,
// once per pair of ML-DSA and ML-KEM providers. Platform providers are left out where the platform has none.
public class XWingKeyPairTest
{
    private static readonly JsonElement Root = Load();

    public static IEnumerable<object[]> Providers => ProviderNames.Select(n => new object[] { n });

    private static IEnumerable<string> ProviderNames
    {
        get
        {
            if (PlatformMLDsa.Instance.IsSupported && PlatformMLKem.Instance.IsSupported && PlatformAesGcm.Instance.IsSupported)
                yield return "platform";
            yield return "bouncycastle";
            yield return "managed-mldsa";
        }
    }

    [Fact]
    public void Xkv1_vector_opens()
    {
        var v = Find("xkey_vectors", "xkv1-two-party-decrypt");
        var senderPublicKey = Str(v, "sender_public_key");
        using var sender = KeyPair.FromSeed(ClassicalCurveSeed(Str(v, "sender_raw_seed_hex")).AsSpan());
        using var recipient = KeyPair.FromSeed(ClassicalCurveSeed(Str(v, "recipient_raw_seed_hex")).AsSpan());
        Assert.Equal(NKeysAlgorithm.X25519, recipient.Algorithm);
        Assert.Equal(senderPublicKey, sender.GetPublicKey());
        Assert.Equal(Str(v, "recipient_public_key"), recipient.GetPublicKey());
        Assert.Equal(Str(v, "recipient_id"), recipient.GetId());
        Assert.Equal(FromHex(Str(v, "plaintext_hex")), recipient.Open(FromHex(Str(v, "ciphertext_hex")), senderPublicKey));
    }

    [Theory]
    [MemberData(nameof(Providers))]
    public void Key_pair_from_seed_matches_go(string providerName)
    {
        var (mldsa, mlkem, aes) = Provider(providerName);
        var v = Find("vectors", "xwing-ml-dsa-44-curve");
        var seed = Str(v, "seed");

        using var kp = KeyPair.FromSeed(seed.AsSpan(), new NKeysOptions { MLDsaProvider = mldsa, MLKemProvider = mlkem, AesGcmProvider = aes });
        Assert.Equal(PrefixByte.Curve, kp.Prefix);
        Assert.Equal(NKeysAlgorithm.XWingMLDsa44, kp.Algorithm);
        Assert.Equal(seed, kp.GetSeed());
        Assert.Equal(Str(v, "public_key"), kp.GetPublicKey());
        Assert.Equal(Str(v, "id"), kp.GetId());
        Assert.True(KeyPair.IsValidPublicKey(PrefixByte.Curve, kp.GetPublicKey().AsSpan()));

        // A curve key does not sign.
        Assert.Throws<NKeysException>(() => kp.SignatureSize);
        Assert.Throws<NKeysException>(() => kp.Sign(new byte[1], new byte[2420]));
        Assert.Throws<NKeysException>(() => kp.Verify(new byte[1], new byte[2420]));

        // A public key cannot seal, open or give a seed.
        using var pub = KeyPair.FromPublicKey(kp.GetPublicKey().AsSpan(), new NKeysOptions { MLDsaProvider = mldsa, MLKemProvider = mlkem, AesGcmProvider = aes });
        Assert.Equal(kp.GetPublicKey(), pub.GetPublicKey());
        Assert.Equal(kp.GetId(), pub.GetId());
        Assert.Throws<NKeysException>(() => pub.GetSeed());
        Assert.Throws<NKeysException>(() => pub.Seal(new byte[1], kp.GetPublicKey()));
        Assert.Throws<NKeysException>(() => pub.Open(new byte[4096], kp.GetPublicKey()));
        Assert.Throws<NKeysException>(() => KeyPair.FromPublicKey(kp.GetId().AsSpan(), new NKeysOptions { MLDsaProvider = mldsa, MLKemProvider = mlkem, AesGcmProvider = aes }));
    }

    [Theory]
    [MemberData(nameof(Providers))]
    public void Xkv2_vector_opens(string providerName)
    {
        var (mldsa, mlkem, aes) = Provider(providerName);
        var v = Find("xkey_vectors", "xkv2-two-party-decrypt");
        var senderPublicKey = Str(v, "sender_public_key");
        var plaintext = FromHex(Str(v, "plaintext_hex"));
        var ciphertext = FromHex(Str(v, "ciphertext_hex"));

        using var sender = FromRawSeed(Str(v, "sender_raw_seed_hex"), mldsa, mlkem, aes);
        using var recipient = FromRawSeed(Str(v, "recipient_raw_seed_hex"), mldsa, mlkem, aes);
        Assert.Equal(senderPublicKey, sender.GetPublicKey());
        Assert.Equal(Str(v, "sender_id"), sender.GetId());
        Assert.Equal(Str(v, "recipient_public_key"), recipient.GetPublicKey());
        Assert.Equal(Str(v, "recipient_id"), recipient.GetId());

        Assert.Equal(plaintext, recipient.Open(ciphertext, senderPublicKey));

        // Only the named recipient opens it, and only from the named sender.
        Assert.Throws<NKeysException>(() => sender.Open(ciphertext, senderPublicKey));
        Assert.Throws<NKeysException>(() => recipient.Open(ciphertext, recipient.GetPublicKey()));
        Assert.Throws<NKeysException>(() => recipient.Open(ciphertext, sender.GetId()));

        // Any changed byte is refused: version, KEM ciphertext, X25519 share, signature, plaintext, tag.
        foreach (var index in new[] { 0, 4, 1000, 1100, 1124, 1124 + 2420, ciphertext.Length - 1 })
        {
            var changed = (byte[])ciphertext.Clone();
            changed[index] ^= 1;
            Assert.Throws<NKeysException>(() => recipient.Open(changed, senderPublicKey));
        }

        Assert.Throws<NKeysException>(() => recipient.Open(ciphertext.AsSpan(0, ciphertext.Length - 1).ToArray(), senderPublicKey));
        Assert.Throws<NKeysException>(() => recipient.Open(ciphertext.AsSpan(0, 4 + 1120 + 2420 + 15).ToArray(), senderPublicKey));
    }

    [Theory]
    [MemberData(nameof(Providers))]
    public void Seal_opens_under_every_provider(string providerName)
    {
        var (mldsa, mlkem, aes) = Provider(providerName);
        using var sender = KeyPair.CreatePair(PrefixByte.Curve, NKeysAlgorithm.XWingMLDsa44, new NKeysOptions { MLDsaProvider = mldsa, MLKemProvider = mlkem, AesGcmProvider = aes });
        Assert.StartsWith("SXPQW", sender.GetSeed());
        Assert.StartsWith("XPQW", sender.GetPublicKey());
        Assert.NotEqual(sender.GetPublicKey(), sender.GetId());

        foreach (var size in new[] { 0, 1, 1000 })
        {
            var data = new byte[size];
            new Random(size).NextBytes(data);

            foreach (var other in ProviderNames)
            {
                var (otherMLDsa, otherMLKem, otherAes) = Provider(other);
                using var recipient = KeyPair.CreatePair(PrefixByte.Curve, NKeysAlgorithm.XWingMLDsa44, new NKeysOptions { MLDsaProvider = otherMLDsa, MLKemProvider = otherMLKem, AesGcmProvider = otherAes });

                var sealed1 = sender.Seal(data, recipient.GetPublicKey());
                var sealed2 = sender.Seal(data, recipient.GetPublicKey());
                Assert.Equal(4 + 1120 + 2420 + size + 16, sealed1.Length);
                Assert.Equal("xkv2", Encoding.ASCII.GetString(sealed1, 0, 4));
                Assert.NotEqual(sealed1, sealed2);
                Assert.Equal(data, recipient.Open(sealed1, sender.GetPublicKey()));
                Assert.Equal(data, recipient.Open(sealed2, sender.GetPublicKey()));
            }
        }

        // The recipient must be a full X-Wing public key.
        using var classical = KeyPair.CreatePair(PrefixByte.Curve, NKeysAlgorithm.X25519);
        using var user = KeyPair.CreatePair(PrefixByte.User, NKeysAlgorithm.MLDsa44, new NKeysOptions { MLDsaProvider = mldsa });
        Assert.Throws<NKeysException>(() => sender.Seal(new byte[1], classical.GetPublicKey()));
        Assert.Throws<NKeysException>(() => sender.Seal(new byte[1], user.GetPublicKey()));
        Assert.Throws<NKeysException>(() => sender.Seal(new byte[1], sender.GetId()));

        // The two message formats do not mix.
        var xkv1 = classical.Seal(new byte[4096], classical.GetPublicKey());
        Assert.Throws<NKeysException>(() => sender.Open(xkv1, sender.GetPublicKey()));
        Assert.Throws<NKeysException>(() => classical.Seal(new byte[1], sender.GetPublicKey()));
    }

    [Theory]
    [MemberData(nameof(Providers))]
    public void Recipient_with_low_order_x25519_key_is_refused(string providerName)
    {
        var (mldsa, mlkem, aes) = Provider(providerName);
        using var sender = KeyPair.CreatePair(PrefixByte.Curve, NKeysAlgorithm.XWingMLDsa44, new NKeysOptions { MLDsaProvider = mldsa, MLKemProvider = mlkem, AesGcmProvider = aes });
        var raw = Internal.PqStrKey.DecodePublicKey(sender.GetPublicKey().AsSpan(), out _, out _);
        Array.Clear(raw, 1184, 32);
        var recipient = Internal.PqStrKey.EncodePublicKey(PrefixByte.Curve, NKeysAlgorithm.XWingMLDsa44, raw);
        Assert.Throws<NKeysException>(() => sender.Seal(new byte[1], recipient));
    }

    [Theory]
    [MemberData(nameof(Providers))]
    public void Malformed_peer_keys_and_shares_are_refused(string providerName)
    {
        var (mldsa, mlkem, aes) = Provider(providerName);
        using var sender = KeyPair.CreatePair(PrefixByte.Curve, NKeysAlgorithm.XWingMLDsa44, new NKeysOptions { MLDsaProvider = mldsa, MLKemProvider = mlkem, AesGcmProvider = aes });
        using var recipient = KeyPair.CreatePair(PrefixByte.Curve, NKeysAlgorithm.XWingMLDsa44, new NKeysOptions { MLDsaProvider = mldsa, MLKemProvider = mlkem, AesGcmProvider = aes });
        var data = new byte[] { 1, 2, 3 };
        var message = sender.Seal(data, recipient.GetPublicKey());

        // An ML-KEM encapsulation key with a coefficient that is not reduced (0xFFF) fails the FIPS 203 check.
        var raw = Internal.PqStrKey.DecodePublicKey(sender.GetPublicKey().AsSpan(), out _, out _);
        raw[0] = 0xFF;
        raw[1] |= 0x0F;
        var badKey = Internal.PqStrKey.EncodePublicKey(PrefixByte.Curve, NKeysAlgorithm.XWingMLDsa44, raw);
        Assert.Throws<NKeysException>(() => sender.Seal(data, badKey));
        Assert.Throws<NKeysException>(() => recipient.Open(message, badKey));
        Assert.Throws<NKeysException>(() => KeyPair.FromPublicKey(badKey.AsSpan(), new NKeysOptions { MLDsaProvider = mldsa, MLKemProvider = mlkem, AesGcmProvider = aes }));

        // A low-order X25519 share in the message.
        var changed = (byte[])message.Clone();
        Array.Clear(changed, 4 + 1088, 32);
        Assert.Throws<NKeysException>(() => recipient.Open(changed, sender.GetPublicKey()));

        // A disposed key does not seal or open.
        var publicKey = recipient.GetPublicKey();
        using var disposed = KeyPair.FromSeed(sender.GetSeed().AsSpan(), new NKeysOptions { MLDsaProvider = mldsa, MLKemProvider = mlkem, AesGcmProvider = aes });
        disposed.Dispose();
        Assert.Throws<ObjectDisposedException>(() => disposed.Seal(data, publicKey));
        Assert.Throws<ObjectDisposedException>(() => disposed.Open(message, publicKey));
    }

    // The same checks, in the same order, as for an X25519 key.
    [Theory]
    [MemberData(nameof(Providers))]
    public void Seal_and_Open_check_arguments_and_need_the_private_key(string providerName)
    {
        var (mldsa, mlkem, aes) = Provider(providerName);
        var options = new NKeysOptions { MLDsaProvider = mldsa, MLKemProvider = mlkem, AesGcmProvider = aes };
        using var kp = KeyPair.CreatePair(PrefixByte.Curve, NKeysAlgorithm.XWingMLDsa44, options);
        var key = kp.GetPublicKey();
        using var publicOnly = KeyPair.FromPublicKey(key.AsSpan(), options);
        var encrypted = kp.Seal([1, 2, 3], key);

        foreach (var pair in new[] { kp, publicOnly })
        {
            Assert.Equal("data", Assert.Throws<ArgumentNullException>(() => pair.Seal(null!, key)).ParamName);
            Assert.Equal("receiver", Assert.Throws<ArgumentNullException>(() => pair.Seal([1], null!)).ParamName);
            Assert.Equal("input", Assert.Throws<ArgumentNullException>(() => pair.Open(null!, key)).ParamName);
            Assert.Equal("sender", Assert.Throws<ArgumentNullException>(() => pair.Open(encrypted, null!)).ParamName);
        }

        Assert.Equal("No seed", Assert.Throws<NKeysException>(() => publicOnly.Seal([1], key)).Message);
        Assert.Equal("No seed", Assert.Throws<NKeysException>(() => publicOnly.Open(encrypted, key)).Message);
    }

    [Theory]
    [MemberData(nameof(Providers))]
    public void Create_pair_takes_the_seed_from_the_generator(string providerName)
    {
        var (mldsa, mlkem, aes) = Provider(providerName);
        var options = new NKeysOptions { MLDsaProvider = mldsa, MLKemProvider = mlkem, AesGcmProvider = aes };
        var expected = new byte[32];
        new FixedRng().GetBytes(expected);

        using var kp = KeyPair.CreatePair(PrefixByte.Curve, NKeysAlgorithm.XWingMLDsa44, new FixedRng(), options);
        Assert.Equal(NKeysAlgorithm.XWingMLDsa44, kp.Algorithm);
        Assert.Equal(expected, Internal.PqStrKey.DecodeSeed(kp.GetSeed().AsSpan(), out _, out _));

        using var again = KeyPair.CreatePair(PrefixByte.Curve, NKeysAlgorithm.XWingMLDsa44, new FixedRng(), options);
        Assert.Equal(kp.GetPublicKey(), again.GetPublicKey());

        // The X25519 key of the same generator has the same seed bytes under the classical header.
        using var classical = KeyPair.CreatePair(PrefixByte.Curve, NKeysAlgorithm.X25519, new FixedRng(), options);
        Assert.Equal(NKeysAlgorithm.X25519, classical.Algorithm);
        Assert.Equal(ClassicalCurveSeed(ToHex(expected)), classical.GetSeed());

        Assert.Throws<NKeysException>(() => KeyPair.CreatePair(PrefixByte.User, NKeysAlgorithm.XWingMLDsa44, new FixedRng(), options));
    }

    // The string helpers, FromPublicKey and Seal give the same answer for an X-Wing public key,
    // and it is the answer of Go nkeys v1.0.0-0: only the ML-KEM coefficients are checked
    // (each below 3329). The seed after them, the X25519 key and the ML-DSA key take any value,
    // except that Seal refuses an X25519 key that gives an all-zero shared secret.
    [Theory]
    [MemberData(nameof(Providers))]
    public void XWing_public_key_checks_agree(string providerName)
    {
        var (mldsa, mlkem, aes) = Provider(providerName);
        var options = new NKeysOptions { MLDsaProvider = mldsa, MLKemProvider = mlkem, AesGcmProvider = aes };
        using var sender = KeyPair.CreatePair(PrefixByte.Curve, NKeysAlgorithm.XWingMLDsa44, options);
        using var other = KeyPair.CreatePair(PrefixByte.Curve, NKeysAlgorithm.XWingMLDsa44, options);
        var original = Internal.PqStrKey.DecodePublicKey(other.GetPublicKey().AsSpan(), out _, out _);

        (string Name, Action<byte[]> Change, bool Valid, bool Seals)[] cases =
        [
            ("valid", _ => { }, true, true),
            ("first coefficient 3328", k => SetCoefficient(k, 0, 3328), true, true),
            ("first coefficient 3329", k => SetCoefficient(k, 0, 3329), false, false),
            ("middle coefficient 3328", k => SetCoefficient(k, 383, 3328), true, true),
            ("middle coefficient 3329", k => SetCoefficient(k, 383, 3329), false, false),
            ("last coefficient 3328", k => SetCoefficient(k, 767, 3328), true, true),
            ("last coefficient 3329", k => SetCoefficient(k, 767, 3329), false, false),
            ("last coefficient 4095", k => SetCoefficient(k, 767, 4095), false, false),
            ("ML-KEM part all 0xFF", k => Fill(k, 0, 1184, 0xFF), false, false),
            ("ML-KEM seed all 0xFF", k => Fill(k, 1152, 32, 0xFF), true, true),
            ("X25519 part all zero", k => Fill(k, 1184, 32, 0), true, false),
            ("X25519 part all 0xFF", k => Fill(k, 1184, 32, 0xFF), true, true),
            ("ML-DSA part all 0xFF", k => Fill(k, 1216, 1312, 0xFF), true, true),
            ("ML-DSA part all zero", k => Fill(k, 1216, 1312, 0), true, true),
        ];

        foreach (var (name, change, valid, seals) in cases)
        {
            var raw = (byte[])original.Clone();
            change(raw);
            var key = EncodeXWingPublicKey(raw);

            bool isValid;
            try
            {
                isValid = KeyPair.IsValidPublicKey(PrefixByte.Curve, key.AsSpan());
            }
            catch (NKeysException)
            {
                isValid = false;
            }

            Assert.True(valid == isValid, $"IsValidPublicKey: {name}");
            Assert.True(valid == KeyPair.TryGetId(key.AsSpan(), out var id), $"TryGetId: {name}");

            // TryGetKeyInfo reads the header and the length, not the key bytes.
            Assert.True(KeyPair.TryGetKeyInfo(key.AsSpan(), out _, out var algorithm) && algorithm == NKeysAlgorithm.XWingMLDsa44, $"TryGetKeyInfo: {name}");

            if (valid)
            {
                using var loaded = KeyPair.FromPublicKey(key.AsSpan(), options);
                Assert.Equal(key, loaded.GetPublicKey());
                Assert.Equal(id, loaded.GetId());
                Assert.True(KeyPair.IsValidId(PrefixByte.Curve, id.AsSpan()), $"IsValidId: {name}");
            }
            else
            {
                Assert.Throws<NKeysException>(() => KeyPair.FromPublicKey(key.AsSpan(), options));
            }

            if (seals)
            {
                Assert.NotEmpty(sender.Seal([1], key));
            }
            else
            {
                Assert.Throws<NKeysException>(() => sender.Seal([1], key));
            }
        }
    }

    // A message that decrypts and authenticates but carries a sender signature that does not verify.
    // Changing bytes of the ciphertext does not get this far: AES-GCM refuses those first.
    [Theory]
    [MemberData(nameof(Providers))]
    public void Sender_signature_is_checked(string providerName)
    {
        var (mldsa, mlkem, aes) = Provider(providerName);
        var signing = new WrappingMLDsa(mldsa);
        var verifying = new WrappingMLDsa(mldsa);
        using var sender = KeyPair.CreatePair(PrefixByte.Curve, NKeysAlgorithm.XWingMLDsa44, new NKeysOptions { MLDsaProvider = signing, MLKemProvider = mlkem, AesGcmProvider = aes });
        using var recipient = KeyPair.CreatePair(PrefixByte.Curve, NKeysAlgorithm.XWingMLDsa44, new NKeysOptions { MLDsaProvider = verifying, MLKemProvider = mlkem, AesGcmProvider = aes });
        byte[] data = [1, 2, 3];

        var good = sender.Seal(data, recipient.GetPublicKey());
        Assert.Equal(data, recipient.Open(good, sender.GetPublicKey()));
        Assert.Equal(1, verifying.VerifyCalls);
        Assert.Equal(0, verifying.VerifyFailures);

        signing.CorruptSignatures = true;
        var bad = sender.Seal(data, recipient.GetPublicKey());
        Assert.Equal(good.Length, bad.Length);
        var ex = Assert.Throws<NKeysException>(() => recipient.Open(bad, sender.GetPublicKey()));
        Assert.Equal("Decryption failed", ex.Message);

        // The verifier was asked and said no: the refusal is the signature check, not the decryption.
        Assert.Equal(2, verifying.VerifyCalls);
        Assert.Equal(1, verifying.VerifyFailures);

        // A changed ciphertext is refused before the verifier is asked.
        var changed = (byte[])good.Clone();
        changed[changed.Length - 20] ^= 1;
        Assert.Throws<NKeysException>(() => recipient.Open(changed, sender.GetPublicKey()));
        Assert.Equal(2, verifying.VerifyCalls);
    }

    [Fact]
    public void Every_provider_key_is_disposed_when_one_of_them_fails()
    {
        var failure = new InvalidOperationException("dispose");

        // Dispose of the key pair: the ML-KEM key throws, the ML-DSA key is still disposed.
        var mlkem = new WrappingMLKem(BouncyCastleMLKem.Instance) { DisposeError = failure };
        var mldsa = new WrappingMLDsa(BouncyCastleMLDsa.Hedged);
        var options = new NKeysOptions { MLDsaProvider = mldsa, MLKemProvider = mlkem, AesGcmProvider = BouncyCastleAesGcm.Instance };
        var kp = KeyPair.CreatePair(PrefixByte.Curve, NKeysAlgorithm.XWingMLDsa44, options);
        var seed = kp.GetSeed();
        var publicKey = kp.GetPublicKey();
        Assert.Same(failure, Assert.Throws<InvalidOperationException>(() => kp.Dispose()));
        Assert.Equal(1, mlkem.DisposeCalls);
        Assert.Equal(1, mldsa.DisposeCalls);
        Assert.Throws<ObjectDisposedException>(() => kp.GetSeed());

        // The same for a key that fails while it is being made, from a seed and from a public key.
        // What stopped the key from being made is what the caller gets.
        var export = new NotSupportedException("export");
        mlkem = new WrappingMLKem(BouncyCastleMLKem.Instance) { DisposeError = failure };
        mldsa = new WrappingMLDsa(BouncyCastleMLDsa.Hedged) { ExportError = export };
        options = new NKeysOptions { MLDsaProvider = mldsa, MLKemProvider = mlkem, AesGcmProvider = BouncyCastleAesGcm.Instance };
        Assert.Same(export, Assert.Throws<NotSupportedException>(() => KeyPair.FromSeed(seed.AsSpan(), options)));
        Assert.Equal(1, mlkem.DisposeCalls);
        Assert.Equal(1, mldsa.DisposeCalls);

        var import = new NotSupportedException("import");
        mlkem = new WrappingMLKem(BouncyCastleMLKem.Instance) { DisposeError = failure };
        mldsa = new WrappingMLDsa(BouncyCastleMLDsa.Hedged) { ImportPublicKeyError = import };
        options = new NKeysOptions { MLDsaProvider = mldsa, MLKemProvider = mlkem, AesGcmProvider = BouncyCastleAesGcm.Instance };
        Assert.Same(import, Assert.Throws<NotSupportedException>(() => KeyPair.FromPublicKey(publicKey.AsSpan(), options)));
        Assert.Equal(1, mlkem.DisposeCalls);

        // And the other way round: the ML-DSA key throws last and nothing is skipped.
        mlkem = new WrappingMLKem(BouncyCastleMLKem.Instance);
        mldsa = new WrappingMLDsa(BouncyCastleMLDsa.Hedged) { DisposeError = failure };
        options = new NKeysOptions { MLDsaProvider = mldsa, MLKemProvider = mlkem, AesGcmProvider = BouncyCastleAesGcm.Instance };
        var other = KeyPair.FromSeed(seed.AsSpan(), options);
        Assert.Same(failure, Assert.Throws<InvalidOperationException>(() => other.Dispose()));
        Assert.Equal(1, mlkem.DisposeCalls);
        Assert.Equal(1, mldsa.DisposeCalls);
    }

    [Fact]
    public void The_first_failure_is_the_one_reported()
    {
        var first = new InvalidOperationException("ml-kem");
        var second = new InvalidOperationException("ml-dsa");

        // Both provider keys throw from Dispose: both are disposed and the first failure comes out.
        var mlkem = new WrappingMLKem(BouncyCastleMLKem.Instance) { DisposeError = first };
        var mldsa = new WrappingMLDsa(BouncyCastleMLDsa.Hedged) { DisposeError = second };
        var options = new NKeysOptions { MLDsaProvider = mldsa, MLKemProvider = mlkem, AesGcmProvider = BouncyCastleAesGcm.Instance };
        var kp = KeyPair.CreatePair(PrefixByte.Curve, NKeysAlgorithm.XWingMLDsa44, options);
        var seed = kp.GetSeed();
        var publicKey = kp.GetPublicKey();
        Assert.Same(first, Assert.Throws<InvalidOperationException>(() => kp.Dispose()));
        Assert.Equal(1, mlkem.DisposeCalls);
        Assert.Equal(1, mldsa.DisposeCalls);

        // A provider failure while a key is made is reported as NKeysException with that failure
        // inside, also when releasing what had been made so far fails as well.
        void Reported(Exception expected, Action action) => Assert.Same(expected, Assert.Throws<NKeysException>(action).InnerException);

        var export = new System.Security.Cryptography.CryptographicException("export");
        mlkem = new WrappingMLKem(BouncyCastleMLKem.Instance) { DisposeError = first };
        mldsa = new WrappingMLDsa(BouncyCastleMLDsa.Hedged) { ExportError = export, DisposeError = second };
        options = new NKeysOptions { MLDsaProvider = mldsa, MLKemProvider = mlkem, AesGcmProvider = BouncyCastleAesGcm.Instance };
        Reported(export, () => KeyPair.FromSeed(seed.AsSpan(), options));
        Assert.Equal(1, mlkem.DisposeCalls);
        Assert.Equal(1, mldsa.DisposeCalls);
        Reported(export, () => KeyPair.CreatePair(PrefixByte.Curve, NKeysAlgorithm.XWingMLDsa44, options));
        Assert.Equal(2, mlkem.DisposeCalls);
        Assert.Equal(2, mldsa.DisposeCalls);

        var import = new ArgumentException("import");
        mlkem = new WrappingMLKem(BouncyCastleMLKem.Instance) { DisposeError = first };
        mldsa = new WrappingMLDsa(BouncyCastleMLDsa.Hedged) { ImportPublicKeyError = import };
        options = new NKeysOptions { MLDsaProvider = mldsa, MLKemProvider = mlkem, AesGcmProvider = BouncyCastleAesGcm.Instance };
        Reported(import, () => KeyPair.FromPublicKey(publicKey.AsSpan(), options));
        Assert.Equal(1, mlkem.DisposeCalls);

        // The same for an ML-DSA key.
        using var signing = KeyPair.CreatePair(PrefixByte.User, NKeysAlgorithm.MLDsa44, new NKeysOptions { MLDsaProvider = BouncyCastleMLDsa.Hedged });
        mldsa = new WrappingMLDsa(BouncyCastleMLDsa.Hedged) { ExportError = export, DisposeError = second };
        options = new NKeysOptions { MLDsaProvider = mldsa };
        Reported(export, () => KeyPair.FromSeed(signing.GetSeed().AsSpan(), options));
        Assert.Equal(1, mldsa.DisposeCalls);
        Reported(export, () => KeyPair.CreatePair(PrefixByte.User, NKeysAlgorithm.MLDsa44, options));
        Assert.Equal(2, mldsa.DisposeCalls);
    }

    // Seal imports the recipient's ML-KEM key and Open the sender's ML-DSA key for the one call.
    // Such a key is disposed whatever happens, and a failure of its Dispose does not take the
    // place of the failure of the call.
    [Fact]
    public void A_key_made_for_one_call_does_not_hide_the_failure_of_the_call()
    {
        var good = new NKeysOptions { MLDsaProvider = BouncyCastleMLDsa.Hedged, MLKemProvider = BouncyCastleMLKem.Instance, AesGcmProvider = BouncyCastleAesGcm.Instance };
        using var peer = KeyPair.CreatePair(PrefixByte.Curve, NKeysAlgorithm.XWingMLDsa44, good);
        var seed = peer.GetSeed();
        var publicKey = peer.GetPublicKey();
        byte[] data = [1, 2, 3];
        var box = peer.Seal(data, publicKey);
        var dispose = new InvalidOperationException("dispose");
        Exception[] failures = [new ArgumentException("provider"), new System.Security.Cryptography.CryptographicException("provider"), new PlatformNotSupportedException("provider")];

        var mldsa = new WrappingMLDsa(BouncyCastleMLDsa.Hedged);
        var opener = KeyPair.FromSeed(seed.AsSpan(), new NKeysOptions { MLDsaProvider = mldsa, MLKemProvider = BouncyCastleMLKem.Instance, AesGcmProvider = BouncyCastleAesGcm.Instance });
        mldsa.DisposeError = dispose;
        foreach (var failure in failures)
        {
            mldsa.VerifyError = failure;
            var calls = mldsa.DisposeCalls;
            var ex = Assert.ThrowsAny<Exception>(() => opener.Open(box, publicKey));
            Assert.Same(failure, failure is PlatformNotSupportedException ? ex : Assert.IsType<NKeysException>(ex).InnerException);
            Assert.Equal(calls + 1, mldsa.DisposeCalls);
        }

        // With nothing else wrong the failure of Dispose is the one there is to report.
        mldsa.VerifyError = null;
        Assert.Same(dispose, Assert.Throws<InvalidOperationException>(() => opener.Open(box, publicKey)));

        // What a provider throws from Dispose for a failure is reported like its other failures.
        var cryptographic = new System.Security.Cryptography.CryptographicException("dispose");
        mldsa.DisposeError = cryptographic;
        var disposeCalls = mldsa.DisposeCalls;
        Assert.Same(cryptographic, Assert.Throws<NKeysException>(() => opener.Open(box, publicKey)).InnerException);
        Assert.Equal(disposeCalls + 1, mldsa.DisposeCalls);
        mldsa.DisposeError = null;
        Assert.Equal(data, opener.Open(box, publicKey));
        opener.Dispose();

        var mlkem = new WrappingMLKem(BouncyCastleMLKem.Instance);
        var sealer = KeyPair.FromSeed(seed.AsSpan(), new NKeysOptions { MLDsaProvider = BouncyCastleMLDsa.Hedged, MLKemProvider = mlkem, AesGcmProvider = BouncyCastleAesGcm.Instance });
        mlkem.DisposeError = dispose;
        foreach (var failure in failures)
        {
            mlkem.EncapsulateError = failure;
            var calls = mlkem.DisposeCalls;
            var ex = Assert.ThrowsAny<Exception>(() => sealer.Seal(data, publicKey));
            Assert.Same(failure, failure is PlatformNotSupportedException ? ex : Assert.IsType<NKeysException>(ex).InnerException);
            Assert.Equal(calls + 1, mlkem.DisposeCalls);
        }

        mlkem.EncapsulateError = null;
        Assert.Same(dispose, Assert.Throws<InvalidOperationException>(() => sealer.Seal(data, publicKey)));

        // A recipient key that is refused without an exception has failed the call as well.
        var raw = Internal.PqStrKey.DecodePublicKey(publicKey.AsSpan(), out _, out _);
        Array.Clear(raw, 1184, 32);
        var refused = Internal.PqStrKey.EncodePublicKey(PrefixByte.Curve, NKeysAlgorithm.XWingMLDsa44, raw);
        var refusedCalls = mlkem.DisposeCalls;
        Assert.Equal("Not a valid curve key", Assert.Throws<NKeysException>(() => sealer.Seal(data, refused)).Message);
        Assert.Equal(refusedCalls + 1, mlkem.DisposeCalls);

        // The sender's ML-KEM part is imported by Open only to be checked.
        var kemOpener = KeyPair.FromSeed(seed.AsSpan(), new NKeysOptions { MLDsaProvider = BouncyCastleMLDsa.Hedged, MLKemProvider = mlkem, AesGcmProvider = BouncyCastleAesGcm.Instance });
        mlkem.DisposeError = new System.Security.Cryptography.CryptographicException("dispose");
        Assert.Same(mlkem.DisposeError, Assert.Throws<NKeysException>(() => kemOpener.Open(box, publicKey)).InnerException);
        mlkem.DisposeError = null;
        Assert.Equal(data, kemOpener.Open(box, publicKey));
        kemOpener.Dispose();
        Assert.Equal(data, peer.Open(sealer.Seal(data, publicKey), publicKey));
        sealer.Dispose();
    }

    // The ML-KEM key and the AES-GCM provider follow the rule of the ML-DSA key: CryptographicException
    // and ArgumentException become NKeysException with the original inside, and
    // PlatformNotSupportedException passes through.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Every_provider_failure_in_Seal_and_Open_is_reported_the_same_way(bool argument)
    {
        Exception error = argument ? new ArgumentException("provider") : new System.Security.Cryptography.CryptographicException("provider");
        var platform = new PlatformNotSupportedException("provider");
        var good = new NKeysOptions { MLDsaProvider = BouncyCastleMLDsa.Hedged, MLKemProvider = BouncyCastleMLKem.Instance, AesGcmProvider = BouncyCastleAesGcm.Instance };
        using var peer = KeyPair.CreatePair(PrefixByte.Curve, NKeysAlgorithm.XWingMLDsa44, good);
        var publicKey = peer.GetPublicKey();
        byte[] data = [1, 2, 3];
        var box = peer.Seal(data, publicKey);

        var mlkem = new WrappingMLKem(BouncyCastleMLKem.Instance);
        var aes = new WrappingAesGcm(BouncyCastleAesGcm.Instance);
        using var kp = KeyPair.FromSeed(peer.GetSeed().AsSpan(), new NKeysOptions { MLDsaProvider = BouncyCastleMLDsa.Hedged, MLKemProvider = mlkem, AesGcmProvider = aes });

        void Check(Action<Exception?> set, string message, Action action)
        {
            set(error);
            var ex = Assert.Throws<NKeysException>(action);
            Assert.Same(error, ex.InnerException);
            Assert.Equal(message, ex.Message);
            set(platform);
            Assert.Same(platform, Assert.Throws<PlatformNotSupportedException>(action));
            set(null);
        }

        Check(e => mlkem.EncapsulateError = e, "Encryption failed", () => kp.Seal(data, publicKey));
        Check(e => aes.EncryptError = e, "Encryption failed", () => kp.Seal(data, publicKey));
        Check(e => mlkem.DecapsulateError = e, "Decryption failed", () => kp.Open(box, publicKey));
        Check(e => aes.DecryptError = e, "Decryption failed", () => kp.Open(box, publicKey));
        Assert.Equal(data, kp.Open(kp.Seal(data, publicKey), publicKey));
    }

    [Fact]
    public void Dispose_releases_provider_keys_once()
    {
        var mlkem = new WrappingMLKem(BouncyCastleMLKem.Instance);
        var mldsa = new WrappingMLDsa(BouncyCastleMLDsa.Hedged);
        var options = new NKeysOptions { MLDsaProvider = mldsa, MLKemProvider = mlkem, AesGcmProvider = BouncyCastleAesGcm.Instance };
        var kp = KeyPair.CreatePair(PrefixByte.Curve, NKeysAlgorithm.XWingMLDsa44, options);
        var publicKey = kp.GetPublicKey();
        kp.Dispose();
        kp.Dispose();
        kp.Dispose();
        Assert.Equal(1, mlkem.DisposeCalls);
        Assert.Equal(1, mldsa.DisposeCalls);

        // A key pair loaded from a public key holds provider keys too.
        mlkem = new WrappingMLKem(BouncyCastleMLKem.Instance);
        mldsa = new WrappingMLDsa(BouncyCastleMLDsa.Hedged);
        options = new NKeysOptions { MLDsaProvider = mldsa, MLKemProvider = mlkem, AesGcmProvider = BouncyCastleAesGcm.Instance };
        kp = KeyPair.FromPublicKey(publicKey.AsSpan(), options);
        kp.Dispose();
        kp.Dispose();
        Assert.Equal(1, mlkem.DisposeCalls);
        Assert.Equal(1, mldsa.DisposeCalls);

        // A first call that threw is still the only one that reaches the provider keys.
        var failure = new InvalidOperationException("dispose");
        mlkem = new WrappingMLKem(BouncyCastleMLKem.Instance) { DisposeError = failure };
        mldsa = new WrappingMLDsa(BouncyCastleMLDsa.Hedged) { DisposeError = failure };
        options = new NKeysOptions { MLDsaProvider = mldsa, MLKemProvider = mlkem, AesGcmProvider = BouncyCastleAesGcm.Instance };
        kp = KeyPair.CreatePair(PrefixByte.Curve, NKeysAlgorithm.XWingMLDsa44, options);
        Assert.Same(failure, Assert.Throws<InvalidOperationException>(() => kp.Dispose()));
        kp.Dispose();
        Assert.Equal(1, mlkem.DisposeCalls);
        Assert.Equal(1, mldsa.DisposeCalls);
        Assert.Throws<ObjectDisposedException>(() => kp.GetPublicKey());

        // The same for an ML-DSA key.
        mldsa = new WrappingMLDsa(BouncyCastleMLDsa.Hedged);
        kp = KeyPair.CreatePair(PrefixByte.User, NKeysAlgorithm.MLDsa44, new NKeysOptions { MLDsaProvider = mldsa });
        kp.Dispose();
        kp.Dispose();
        Assert.Equal(1, mldsa.DisposeCalls);

        mldsa = new WrappingMLDsa(BouncyCastleMLDsa.Hedged) { DisposeError = failure };
        kp = KeyPair.CreatePair(PrefixByte.User, NKeysAlgorithm.MLDsa44, new NKeysOptions { MLDsaProvider = mldsa });
        Assert.Same(failure, Assert.Throws<InvalidOperationException>(() => kp.Dispose()));
        kp.Dispose();
        Assert.Equal(1, mldsa.DisposeCalls);
    }

    [Fact]
    public void Managed_keccak_matches_known_answers()
    {
        var digest = new byte[32];
        Internal.Keccak.ManagedSha3_256(ReadOnlySpan<byte>.Empty, digest);
        Assert.Equal("a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a", ToHex(digest));
        Internal.Keccak.ManagedSha3_256(Encoding.ASCII.GetBytes("abc"), digest);
        Assert.Equal("3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532", ToHex(digest));

        var output = new byte[32];
        Internal.Keccak.ManagedShake256(ReadOnlySpan<byte>.Empty, output);
        Assert.Equal("46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f", ToHex(output));

#if NET8_0_OR_GREATER
        // Across the block boundary, against the platform where it has SHA-3.
        if (!System.Security.Cryptography.Shake256.IsSupported || !System.Security.Cryptography.SHA3_256.IsSupported)
            return;

        foreach (var length in new[] { 1, 135, 136, 137, 271, 272, 273, 1000 })
        {
            var input = new byte[length];
            new Random(length).NextBytes(input);

            var managed = new byte[300];
            Internal.Keccak.ManagedShake256(input, managed);
            Assert.Equal(System.Security.Cryptography.Shake256.HashData(input, 300), managed);

            Internal.Keccak.ManagedSha3_256(input, digest);
            Assert.Equal(System.Security.Cryptography.SHA3_256.HashData(input), digest);
        }
#endif
    }

    [Fact]
    public void Sha3_provider_is_used_and_matches_the_default()
    {
        var v = Find("vectors", "xwing-ml-dsa-44-curve");
        var sha3 = new BouncyCastleSha3();
        var options = new NKeysOptions
        {
            MLDsaProvider = BouncyCastleMLDsa.Hedged,
            MLKemProvider = BouncyCastleMLKem.Instance,
            AesGcmProvider = BouncyCastleAesGcm.Instance,
            Sha3Provider = sha3,
        };

        // The public key of the Go vector comes out only if the seed expansion is right.
        using var kp = KeyPair.FromSeed(Str(v, "seed").AsSpan(), options);
        Assert.Equal(Str(v, "public_key"), kp.GetPublicKey());
        Assert.Equal(1, sha3.ShakeCalls);

        // A key that uses the default SHA-3 opens what this one seals, and the reverse.
        var defaults = new NKeysOptions
        {
            MLDsaProvider = BouncyCastleMLDsa.Hedged,
            MLKemProvider = BouncyCastleMLKem.Instance,
            AesGcmProvider = BouncyCastleAesGcm.Instance,
        };
        using var other = KeyPair.CreatePair(PrefixByte.Curve, NKeysAlgorithm.XWingMLDsa44, defaults);
        var data = Encoding.ASCII.GetBytes("hello");
        Assert.Equal(data, other.Open(kp.Seal(data, other.GetPublicKey()), kp.GetPublicKey()));
        Assert.Equal(data, kp.Open(other.Seal(data, kp.GetPublicKey()), other.GetPublicKey()));
        Assert.Equal(2, sha3.DigestCalls);
    }

    [Fact]
    public void Sha3_provider_that_is_not_supported_is_refused()
    {
        var v = Find("vectors", "xwing-ml-dsa-44-curve");
        var options = new NKeysOptions
        {
            MLDsaProvider = BouncyCastleMLDsa.Hedged,
            MLKemProvider = BouncyCastleMLKem.Instance,
            AesGcmProvider = BouncyCastleAesGcm.Instance,
            Sha3Provider = new BouncyCastleSha3 { IsSupported = false },
        };
        Assert.Throws<PlatformNotSupportedException>(() => KeyPair.FromSeed(Str(v, "seed").AsSpan(), options));
    }

    [Fact]
    public void Options_must_be_set()
    {
        Assert.True(DefaultSha3.Instance.IsSupported);
        Assert.Throws<ArgumentNullException>(() => KeyPair.CreatePair(PrefixByte.User, NKeysAlgorithm.MLDsa44, (NKeysOptions)null!));
        Assert.Throws<ArgumentException>(() => KeyPair.CreatePair(PrefixByte.User, NKeysAlgorithm.MLDsa44, new NKeysOptions { MLDsaProvider = null! }));
        Assert.Throws<ArgumentException>(() => KeyPair.CreatePair(PrefixByte.Curve, NKeysAlgorithm.XWingMLDsa44, new NKeysOptions { Sha3Provider = null! }));
    }

    [Fact]
    public void Default_aes_gcm_needs_net8()
    {
        var v = Find("vectors", "xwing-ml-dsa-44-curve");
        var publicKey = Str(v, "public_key");
        Assert.True(KeyPair.IsValidPublicKey(PrefixByte.Curve, publicKey.AsSpan()));
#if NET8_0_OR_GREATER
        Assert.True(PlatformAesGcm.Instance.IsSupported);
#else
        Assert.False(PlatformAesGcm.Instance.IsSupported);

        // Without AES-GCM a key still loads and gives its strings; only sealing and opening need it.
        using var kp = KeyPair.FromSeed(Str(v, "seed").AsSpan(), new NKeysOptions { MLDsaProvider = BouncyCastleMLDsa.Hedged, MLKemProvider = BouncyCastleMLKem.Instance });
        using var pub = KeyPair.FromPublicKey(publicKey.AsSpan(), new NKeysOptions { MLDsaProvider = BouncyCastleMLDsa.Hedged, MLKemProvider = BouncyCastleMLKem.Instance });
        Assert.Equal(publicKey, kp.GetPublicKey());
        Assert.Equal(kp.GetId(), pub.GetId());
        Assert.Throws<PlatformNotSupportedException>(() => kp.Seal(new byte[1], publicKey));
        Assert.Throws<PlatformNotSupportedException>(() => kp.Open(new byte[4096], publicKey));
#endif
    }

#if NET8_0_OR_GREATER
    // The platform provider is AES-256-GCM only: 32-byte key, 12-byte nonce, 16-byte tag.
    [Theory]
    [InlineData(32, 12, 16, null)]
    [InlineData(16, 12, 16, "key")]
    [InlineData(24, 12, 16, "key")]
    [InlineData(31, 12, 16, "key")]
    [InlineData(32, 11, 16, "nonce")]
    [InlineData(32, 13, 16, "nonce")]
    [InlineData(32, 12, 12, "tag")]
    [InlineData(32, 12, 15, "tag")]
    [InlineData(32, 12, 17, "tag")]
    [InlineData(16, 12, 12, "key")]
    public void Platform_aes_gcm_takes_only_the_documented_sizes(int keySize, int nonceSize, int tagSize, string? refused)
    {
        if (!PlatformAesGcm.Instance.IsSupported)
            return;

        var key = new byte[keySize];
        var nonce = new byte[nonceSize];
        var tag = new byte[tagSize];
        var plaintext = new byte[] { 1, 2, 3 };
        var ciphertext = new byte[plaintext.Length];
        var opened = new byte[plaintext.Length];
        byte[] aad = [4];

        if (refused == null)
        {
            PlatformAesGcm.Instance.Encrypt(key, nonce, plaintext, ciphertext, tag, aad);
            Assert.True(PlatformAesGcm.Instance.Decrypt(key, nonce, ciphertext, tag, opened, aad));
            Assert.Equal(plaintext, opened);
            tag[0] ^= 1;
            Assert.False(PlatformAesGcm.Instance.Decrypt(key, nonce, ciphertext, tag, opened, aad));
            return;
        }

        // The runtime refuses some of these sizes itself. The message shows the refusal is the provider's.
        var ex = Assert.Throws<ArgumentException>(() => PlatformAesGcm.Instance.Encrypt(key, nonce, plaintext, ciphertext, tag, aad));
        Assert.Equal(refused, ex.ParamName);
        Assert.StartsWith($"The {refused} must be ", ex.Message);
        ex = Assert.Throws<ArgumentException>(() => PlatformAesGcm.Instance.Decrypt(key, nonce, ciphertext, tag, opened, aad));
        Assert.Equal(refused, ex.ParamName);
        Assert.StartsWith($"The {refused} must be ", ex.Message);
    }
#endif

    // A provider that fails must not leave a key or a later call in a bad state.
    [Fact]
    public void Sha3_provider_failure_is_reported_and_leaves_keys_usable()
    {
        var sha3 = new FailingSha3();
        var options = new NKeysOptions
        {
            MLDsaProvider = BouncyCastleMLDsa.Hedged,
            MLKemProvider = BouncyCastleMLKem.Instance,
            AesGcmProvider = new BouncyCastleAesGcm(),
            Sha3Provider = sha3,
        };

        sha3.FailShake = true;
        Assert.Throws<InvalidOperationException>(() => KeyPair.CreatePair(PrefixByte.Curve, NKeysAlgorithm.XWingMLDsa44, options));
        sha3.FailShake = false;

        using var sender = KeyPair.CreatePair(PrefixByte.Curve, NKeysAlgorithm.XWingMLDsa44, options);
        using var recipient = KeyPair.CreatePair(PrefixByte.Curve, NKeysAlgorithm.XWingMLDsa44, options);
        byte[] message = [1, 2, 3];
        var encrypted = sender.Seal(message, recipient.GetPublicKey());

        sha3.FailDigest = true;
        Assert.Throws<InvalidOperationException>(() => sender.Seal(message, recipient.GetPublicKey()));
        Assert.Throws<InvalidOperationException>(() => recipient.Open(encrypted, sender.GetPublicKey()));
        sha3.FailDigest = false;

        Assert.Equal(message, recipient.Open(encrypted, sender.GetPublicKey()));
        Assert.Equal(message, recipient.Open(sender.Seal(message, recipient.GetPublicKey()), sender.GetPublicKey()));
    }

    private static KeyPair FromRawSeed(string hex, IMLDsaProvider mldsa, IMLKemProvider mlkem, IAesGcmProvider aes)
    {
        var seed = Internal.PqStrKey.EncodeSeed(PrefixByte.Curve, NKeysAlgorithm.XWingMLDsa44, FromHex(hex));
        return KeyPair.FromSeed(seed.AsSpan(), new NKeysOptions { MLDsaProvider = mldsa, MLKemProvider = mlkem, AesGcmProvider = aes });
    }

    private static (IMLDsaProvider MLDsa, IMLKemProvider MLKem, IAesGcmProvider Aes) Provider(string name) => name switch
    {
        "platform" => (PlatformMLDsa.Instance, PlatformMLKem.Instance, PlatformAesGcm.Instance),
        "bouncycastle" => (BouncyCastleMLDsa.Hedged, BouncyCastleMLKem.Instance, BouncyCastleAesGcm.Instance),
        "managed-mldsa" => (ManagedMLDsa.Hedged, BouncyCastleMLKem.Instance, BouncyCastleAesGcm.Instance),
        _ => throw new ArgumentOutOfRangeException(nameof(name)),
    };

    // Coefficient k of an ML-KEM encapsulation key: 12 bits, two coefficients in three bytes.
    private static void SetCoefficient(byte[] key, int k, int value)
    {
        var i = 3 * (k / 2);
        if (k % 2 == 0)
        {
            key[i] = (byte)value;
            key[i + 1] = (byte)((key[i + 1] & 0xF0) | (value >> 8));
        }
        else
        {
            key[i + 1] = (byte)((key[i + 1] & 0x0F) | ((value & 0x0F) << 4));
            key[i + 2] = (byte)(value >> 4);
        }
    }

    private static void Fill(byte[] key, int from, int count, byte value)
    {
        for (var i = 0; i < count; i++)
            key[from + i] = value;
    }

    // An X-Wing public key string built here, so that a key the library would not encode can be tested:
    // the header X, P, Q, W in 5-bit symbols with a zero ID bit, the key and the CRC16.
    private static string EncodeXWingPublicKey(byte[] key)
    {
        var raw = new byte[3 + key.Length + 2];
        raw[0] = 0xBB;
        raw[1] = 0xE1;
        raw[2] = 0x60;
        key.CopyTo(raw, 3);
        var crc = Internal.Crc16.Checksum(raw.AsSpan(0, raw.Length - 2));
        raw[raw.Length - 2] = (byte)crc;
        raw[raw.Length - 1] = (byte)(crc >> 8);
        var chars = new char[Base32.GetEncodedLength(raw)];
        Base32.ToBase32(raw, chars);
        return new string(chars);
    }

    // "SX" seed: two prefix bytes, the 32-byte seed, CRC16.
    private static string ClassicalCurveSeed(string hex)
    {
        var raw = new byte[36];
        raw[0] = 149;
        raw[1] = 192;
        FromHex(hex).CopyTo(raw, 2);
        var crc = Internal.Crc16.Checksum(raw.AsSpan(0, 34));
        raw[34] = (byte)crc;
        raw[35] = (byte)(crc >> 8);
        var chars = new char[Base32.GetEncodedLength(raw)];
        Base32.ToBase32(raw, chars);
        return new string(chars);
    }

    private static string Str(JsonElement v, string property) => v.GetProperty(property).GetString()!;

    private static JsonElement Find(string array, string name) =>
        Root.GetProperty(array).EnumerateArray().Single(v => Str(v, "name") == name);

    private static byte[] FromHex(string hex)
    {
        var bytes = new byte[hex.Length / 2];
        for (var i = 0; i < bytes.Length; i++)
            bytes[i] = Convert.ToByte(hex.Substring(2 * i, 2), 16);
        return bytes;
    }

    private static string ToHex(byte[] bytes) => BitConverter.ToString(bytes).Replace("-", string.Empty).ToLowerInvariant();

    private static JsonElement Load()
    {
        using var doc = JsonDocument.Parse(File.ReadAllText("nkeys_pq_vectors.json"));
        return doc.RootElement.Clone();
    }

    private sealed class FailingSha3 : ISha3Provider
    {
        private readonly BouncyCastleSha3 _inner = new();

        public bool IsSupported => true;

        public bool FailShake { get; set; }

        public bool FailDigest { get; set; }

        public void Shake256(ReadOnlySpan<byte> input, Span<byte> output)
        {
            if (FailShake)
                throw new InvalidOperationException("shake");
            _inner.Shake256(input, output);
        }

        public void Sha3256(ReadOnlySpan<byte> input, Span<byte> digest)
        {
            if (FailDigest)
                throw new InvalidOperationException("digest");
            _inner.Sha3256(input, digest);
        }
    }
}
