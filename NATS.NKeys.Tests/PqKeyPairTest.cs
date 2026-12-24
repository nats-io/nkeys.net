using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using NATS.NKeys.Benchmarks;
using Xunit;

namespace NATS.NKeys.Tests;

// Post-quantum key pairs against testvectors/nkeys_pq_vectors.json from Go nkeys v1.0.0,
// once per ML-DSA provider: the platform, BouncyCastle and the managed code under Managed/.
// The platform provider is left out where the platform has no ML-DSA.
public class PqKeyPairTest
{
    private static readonly JsonElement Root = Load();

    public static IEnumerable<object[]> SigningVectors => ByProvider(Names("vectors", v => Str(v, "alg").StartsWith("ml-dsa", StringComparison.Ordinal)));

    public static IEnumerable<object[]> ContextVectors => ByProvider(Names("context_vectors", _ => true));

    public static IEnumerable<object[]> ClassicalVectors => Names("vectors", v => Str(v, "alg") is "ed25519" or "x25519").Select(n => new object[] { n });

    public static IEnumerable<object[]> Providers => ProviderNames.Select(n => new object[] { n });

    private static IEnumerable<string> ProviderNames
    {
        get
        {
            if (PlatformMLDsa.Instance.IsSupported)
                yield return "platform";
            yield return "bouncycastle";
            yield return "managed";
        }
    }

    [Fact]
    public void Hash_id_is_not_a_valid_public_key()
    {
        var publicKey = Str(Find("vectors", "ml-dsa-44-user"), "public_key");
        Assert.True(KeyPair.TryGetId(publicKey.AsSpan(), out var id));
        Assert.True(KeyPair.IsValidPublicKey(PrefixByte.User, publicKey.AsSpan()));
        Assert.True(KeyPair.IsValidId(PrefixByte.User, id.AsSpan()));
        Assert.False(KeyPair.IsValidPublicKey(PrefixByte.User, id.AsSpan()));
    }

    [Fact]
    public void Outer_whitespace_is_ignored()
    {
        using var ed = KeyPair.CreatePair(PrefixByte.User, NKeysAlgorithm.Ed25519);
        using var fromSeed = KeyPair.FromSeed((" " + ed.GetSeed() + "\r\n").AsSpan());
        using var fromPublicKey = KeyPair.FromPublicKey((ed.GetPublicKey() + "\n").AsSpan());
        Assert.Equal(ed.GetPublicKey(), fromSeed.GetPublicKey());
        Assert.Equal(ed.GetPublicKey(), fromPublicKey.GetPublicKey());

        var v = Find("vectors", "ml-dsa-44-user");
        using var pq = KeyPair.FromSeed(("\t" + Str(v, "seed") + "\n").AsSpan(), new NKeysOptions { MLDsaProvider = BouncyCastleMLDsa.Hedged });
        using var pqPublic = KeyPair.FromPublicKey((Str(v, "public_key") + "\n").AsSpan(), new NKeysOptions { MLDsaProvider = BouncyCastleMLDsa.Hedged });
        Assert.Equal(Str(v, "public_key"), pq.GetPublicKey());
        Assert.Equal(pq.GetId(), pqPublic.GetId());
    }

    [Fact]
    public void Unknown_algorithm_is_refused()
    {
        Assert.Equal(NKeysAlgorithm.Unknown, default(NKeysAlgorithm));
        Assert.Throws<NKeysException>(() => KeyPair.CreatePair(PrefixByte.User, NKeysAlgorithm.Unknown));
        Assert.Throws<NKeysException>(() => KeyPair.CreatePair(PrefixByte.Curve, NKeysAlgorithm.Unknown));
    }

    [Theory]
    [MemberData(nameof(SigningVectors))]
    public void Key_pair_from_seed_matches_go(string providerName, string name)
    {
        var provider = Provider(providerName);
        var v = Find("vectors", name);
        var seed = Str(v, "seed");
        var publicKey = Str(v, "public_key");
        var message = FromHex(Str(v, "message_hex"));
        var goSignature = FromHex(Str(v, "signature_hex"));

        using var kp = KeyPair.FromSeed(seed.AsSpan(), new NKeysOptions { MLDsaProvider = provider });
        Assert.Equal(v.GetProperty("prefix_byte").GetInt32(), (int)kp.Prefix);
        Assert.Equal((NKeysAlgorithm)v.GetProperty("alg_code").GetInt32(), kp.Algorithm);
        Assert.Equal(seed, kp.GetSeed());
        Assert.Equal(publicKey, kp.GetPublicKey());
        Assert.Equal(Str(v, "id"), kp.GetId());
        Assert.Equal(goSignature.Length, kp.SignatureSize);
        Assert.True(KeyPair.IsValidPublicKey(kp.Prefix, publicKey.AsSpan()));

        // The known answer, byte for byte. Only a provider that can fix rnd can reproduce it.
        using (var fixedRnd = KeyPair.FromSeed(seed.AsSpan(), new NKeysOptions { MLDsaProvider = BouncyCastleMLDsa.Deterministic }))
        {
            var known = new byte[fixedRnd.SignatureSize];
            fixedRnd.Sign(message, known);
            Assert.Equal(goSignature, known);
        }

        using (var fixedRnd = KeyPair.FromSeed(seed.AsSpan(), new NKeysOptions { MLDsaProvider = ManagedMLDsa.Deterministic }))
        {
            var known = new byte[fixedRnd.SignatureSize];
            fixedRnd.Sign(message, known);
            Assert.Equal(goSignature, known);
        }

        // Go's signature verifies from the public key alone, and only as issued.
        using var pub = KeyPair.FromPublicKey(publicKey.AsSpan(), new NKeysOptions { MLDsaProvider = provider });
        Assert.Equal(kp.Algorithm, pub.Algorithm);
        Assert.Equal(publicKey, pub.GetPublicKey());
        Assert.Equal(kp.GetId(), pub.GetId());
        Assert.True(pub.Verify(message, goSignature));
        Assert.True(pub.Verify(message, goSignature, string.Empty));
        Assert.False(pub.Verify(message, goSignature, NKeysContexts.ClientAuthNonceV1));
        Assert.False(pub.Verify(message, goSignature.AsMemory(0, goSignature.Length - 1)));
        goSignature[10] ^= 1;
        Assert.False(pub.Verify(message, goSignature));

        // Hedged signing differs each time and verifies under every provider.
        var hedged = new byte[kp.SignatureSize];
        kp.Sign(message, hedged);
        Assert.NotEqual(Str(v, "signature_hex"), ToHex(hedged));
        AssertEveryProviderAccepts(publicKey, message, hedged, string.Empty);

        // A public key cannot sign or give a seed, and the buffer must be the signature size.
        Assert.Throws<NKeysException>(() => pub.Sign(message, hedged));
        Assert.Throws<NKeysException>(() => pub.GetSeed());
        Assert.Throws<NKeysException>(() => kp.Sign(message, new byte[64]));
    }

    [Theory]
    [MemberData(nameof(ContextVectors))]
    public void Context_signatures_match_go(string providerName, string name)
    {
        var provider = Provider(providerName);
        var v = Find("context_vectors", name);
        var publicKey = Str(v, "public_key");
        var context = Str(v, "context");
        var message = FromHex(Str(v, "message_hex"));
        var goSignature = FromHex(Str(v, "signature_hex"));

        using var pub = KeyPair.FromPublicKey(publicKey.AsSpan(), new NKeysOptions { MLDsaProvider = provider });
        Assert.True(pub.Verify(message, goSignature, context));
        Assert.False(pub.Verify(message, goSignature));
        Assert.False(pub.Verify(message, goSignature, context + "x"));

        var seed = FromHex(Str(v, "raw_seed_hex"));
        var encodedSeed = Internal.PqStrKey.EncodeSeed(pub.Prefix, pub.Algorithm, seed);
        using (var fixedRnd = KeyPair.FromSeed(encodedSeed.AsSpan(), new NKeysOptions { MLDsaProvider = BouncyCastleMLDsa.Deterministic }))
        {
            var known = new byte[fixedRnd.SignatureSize];
            fixedRnd.Sign(message, known, context);
            Assert.Equal(goSignature, known);
        }

        using var kp = KeyPair.FromSeed(encodedSeed.AsSpan(), new NKeysOptions { MLDsaProvider = provider });
        Assert.Equal(publicKey, kp.GetPublicKey());
        var signature = new byte[kp.SignatureSize];
        kp.Sign(message, signature, context);
        AssertEveryProviderAccepts(publicKey, message, signature, context);
    }

    [Theory]
    [MemberData(nameof(Providers))]
    public void Create_pair_round_trips(string providerName)
    {
        var provider = Provider(providerName);
        var nonce = Encoding.ASCII.GetBytes("nonce");
        foreach (var algorithm in new[] { NKeysAlgorithm.MLDsa44, NKeysAlgorithm.MLDsa65, NKeysAlgorithm.MLDsa87 })
        {
            using var kp = KeyPair.CreatePair(PrefixByte.User, algorithm, new NKeysOptions { MLDsaProvider = provider });
            Assert.Equal(algorithm, kp.Algorithm);
            Assert.Equal(PrefixByte.User, kp.Prefix);

            using var again = KeyPair.FromSeed(kp.GetSeed().AsSpan(), new NKeysOptions { MLDsaProvider = provider });
            Assert.Equal(kp.GetPublicKey(), again.GetPublicKey());
            Assert.NotEqual(kp.GetPublicKey(), kp.GetId());

            var signature = new byte[kp.SignatureSize];
            kp.Sign(nonce, signature, NKeysContexts.ClientAuthNonceV1);
            using var pub = KeyPair.FromPublicKey(kp.GetPublicKey().AsSpan(), new NKeysOptions { MLDsaProvider = provider });
            Assert.True(pub.Verify(nonce, signature, NKeysContexts.ClientAuthNonceV1));
            Assert.False(pub.Verify(nonce, signature, NKeysContexts.LeafAuthNonceV1));

            // An ID is not a public key.
            Assert.Throws<NKeysException>(() => KeyPair.FromPublicKey(kp.GetId().AsSpan(), new NKeysOptions { MLDsaProvider = provider }));
            Assert.Throws<NKeysException>(() => kp.Sign(nonce, signature, new string('c', NKeysContexts.MaxLength + 1)));
            Assert.Throws<NKeysException>(() => pub.Verify(nonce, signature, new string('c', NKeysContexts.MaxLength + 1)));
        }

        Assert.Throws<NKeysException>(() => KeyPair.CreatePair(PrefixByte.Curve, NKeysAlgorithm.MLDsa44, new NKeysOptions { MLDsaProvider = provider }));
        Assert.Throws<NKeysException>(() => KeyPair.CreatePair(PrefixByte.User, NKeysAlgorithm.XWingMLDsa44, new NKeysOptions { MLDsaProvider = provider }));
        Assert.Throws<NKeysException>(() => KeyPair.CreatePair(PrefixByte.User, NKeysAlgorithm.X25519, new NKeysOptions { MLDsaProvider = provider }));
        Assert.Throws<NKeysException>(() => KeyPair.CreatePair(PrefixByte.Curve, NKeysAlgorithm.Ed25519, new NKeysOptions { MLDsaProvider = provider }));
    }

    [Fact]
    public void Context_that_is_not_valid_utf16_is_refused()
    {
        var options = new NKeysOptions { MLDsaProvider = Provider("bouncycastle") };
        using var kp = KeyPair.CreatePair(PrefixByte.User, NKeysAlgorithm.MLDsa44, options);
        var nonce = Encoding.ASCII.GetBytes("nonce");
        var signature = new byte[kp.SignatureSize];

        // An unpaired high surrogate, an unpaired low surrogate, and one inside other text.
        foreach (var context in new[] { "\uD800", "\uDC00", "client\uD800auth" })
        {
            var ex = Assert.Throws<NKeysException>(() => kp.Sign(nonce, signature, context));
            Assert.Equal("Invalid context", ex.Message);
            ex = Assert.Throws<NKeysException>(() => kp.Verify(nonce, signature, context));
            Assert.Equal("Invalid context", ex.Message);
        }

        // A surrogate pair is valid and is a context like any other.
        kp.Sign(nonce, signature, "\uD83D\uDD11");
        Assert.True(kp.Verify(nonce, signature, "\uD83D\uDD11"));
        Assert.False(kp.Verify(nonce, signature, "\uFFFD"));
    }

    [Fact]
    public void Platform_without_ml_dsa_says_so()
    {
        var seed = Str(Find("vectors", "ml-dsa-44-user"), "seed");
        if (PlatformMLDsa.Instance.IsSupported)
        {
            using var kp = KeyPair.FromSeed(seed.AsSpan());
            Assert.Equal(NKeysAlgorithm.MLDsa44, kp.Algorithm);
        }
        else
        {
            Assert.Throws<PlatformNotSupportedException>(() => KeyPair.FromSeed(seed.AsSpan()));
            Assert.Throws<PlatformNotSupportedException>(() => KeyPair.CreatePair(PrefixByte.User, NKeysAlgorithm.MLDsa44));
        }
    }

    [Theory]
    [MemberData(nameof(ClassicalVectors))]
    public void Classical_keys_are_unchanged(string name)
    {
        var v = Find("vectors", name);
        using var kp = KeyPair.FromSeed(Str(v, "seed").AsSpan());
        Assert.Equal((NKeysAlgorithm)v.GetProperty("alg_code").GetInt32(), kp.Algorithm);
        Assert.Equal(Str(v, "seed"), kp.GetSeed());
        Assert.Equal(Str(v, "public_key"), kp.GetPublicKey());
        Assert.Equal(Str(v, "id"), kp.GetId());

        if (kp.Algorithm == NKeysAlgorithm.X25519)
        {
            Assert.Throws<NKeysException>(() => kp.SignatureSize);
            return;
        }

        var message = FromHex(Str(v, "message_hex"));
        var signature = new byte[kp.SignatureSize];
        Assert.Equal(64, signature.Length);
        kp.Sign(message, signature, string.Empty);
        Assert.Equal(Str(v, "signature_hex"), ToHex(signature));
        Assert.True(kp.Verify(message, signature, string.Empty));

        // Ed25519 has no contexts.
        Assert.Throws<NKeysException>(() => kp.Sign(message, signature, NKeysContexts.ClientAuthNonceV1));
        Assert.Throws<NKeysException>(() => kp.Verify(message, signature, NKeysContexts.ClientAuthNonceV1));
    }

    [Fact]
    public void Create_pair_with_classical_algorithm()
    {
        using var user = KeyPair.CreatePair(PrefixByte.User, NKeysAlgorithm.Ed25519);
        Assert.Equal(NKeysAlgorithm.Ed25519, user.Algorithm);
        Assert.StartsWith("U", user.GetPublicKey());

        using var curve = KeyPair.CreatePair(PrefixByte.Curve, NKeysAlgorithm.X25519);
        Assert.Equal(NKeysAlgorithm.X25519, curve.Algorithm);
        Assert.StartsWith("X", curve.GetPublicKey());
    }

    [Theory]
    [InlineData(PrefixByte.User, NKeysAlgorithm.Ed25519)]
    [InlineData(PrefixByte.Account, NKeysAlgorithm.Ed25519)]
    [InlineData(PrefixByte.Operator, NKeysAlgorithm.Ed25519)]
    [InlineData(PrefixByte.Cluster, NKeysAlgorithm.Ed25519)]
    [InlineData(PrefixByte.Server, NKeysAlgorithm.Ed25519)]
    [InlineData(PrefixByte.Curve, NKeysAlgorithm.X25519)]
    public void Create_pair_without_an_algorithm_still_creates_classical_keys(PrefixByte prefix, NKeysAlgorithm algorithm)
    {
        // The overloads without an algorithm are obsolete and stay for existing callers.
#pragma warning disable CS0618
        using var plain = KeyPair.CreatePair(prefix);
        using var withRng = KeyPair.CreatePair(prefix, new FixedRng());
        Assert.Throws<NKeysException>(() => KeyPair.CreatePair((PrefixByte)1));
        Assert.Throws<NKeysException>(() => KeyPair.CreatePair((PrefixByte)1, new FixedRng()));
#pragma warning restore CS0618

        Assert.Equal(algorithm, plain.Algorithm);
        Assert.Equal(prefix, plain.Prefix);
        Assert.Equal(56, plain.GetPublicKey().Length);
        Assert.Equal(algorithm, withRng.Algorithm);

        // The same generator gives the same key through the overload that names the algorithm.
        using var named = KeyPair.CreatePair(prefix, algorithm, new FixedRng());
        Assert.Equal(named.GetSeed(), withRng.GetSeed());
        Assert.Equal(named.GetPublicKey(), withRng.GetPublicKey());
    }

    [Fact]
    public void Create_pair_overloads_without_an_algorithm_are_obsolete_warnings()
    {
        var overloads = typeof(KeyPair).GetMethods().Where(m => m.Name == nameof(KeyPair.CreatePair)).ToList();
        Assert.Equal(6, overloads.Count);
        foreach (var method in overloads)
        {
            var obsolete = (ObsoleteAttribute?)Attribute.GetCustomAttribute(method, typeof(ObsoleteAttribute));
            var parameters = method.GetParameters().Select(p => p.ParameterType).ToList();
            if (parameters.Contains(typeof(NKeysAlgorithm)))
            {
                Assert.Null(obsolete);
                continue;
            }

            Assert.NotNull(obsolete);
            Assert.False(obsolete!.IsError);

            // The message names the overload to use: the same parameters with the algorithm after the prefix.
            var named = "CreatePair(" + string.Join(", ", new[] { "PrefixByte", "NKeysAlgorithm" }.Concat(parameters.Skip(1).Select(p => p.Name))) + ")";
            Assert.Contains(named, obsolete.Message);
        }
    }

    [Theory]
    [MemberData(nameof(Providers))]
    public void Create_pair_takes_the_seed_from_the_generator(string providerName)
    {
        var options = new NKeysOptions { MLDsaProvider = Provider(providerName) };
        var expected = new byte[32];
        new FixedRng().GetBytes(expected);

        foreach (var algorithm in new[] { NKeysAlgorithm.MLDsa44, NKeysAlgorithm.MLDsa65, NKeysAlgorithm.MLDsa87 })
        {
            using var kp = KeyPair.CreatePair(PrefixByte.Account, algorithm, new FixedRng(), options);
            Assert.Equal(algorithm, kp.Algorithm);
            Assert.Equal(PrefixByte.Account, kp.Prefix);
            Assert.Equal(expected, Internal.PqStrKey.DecodeSeed(kp.GetSeed().AsSpan(), out _, out _));

            using var again = KeyPair.CreatePair(PrefixByte.Account, algorithm, new FixedRng(), options);
            Assert.Equal(kp.GetPublicKey(), again.GetPublicKey());

            using var other = KeyPair.CreatePair(PrefixByte.Account, algorithm, new FixedRng(7), options);
            Assert.NotEqual(kp.GetSeed(), other.GetSeed());
        }

        // The role and the algorithm must agree here as well.
        Assert.Throws<NKeysException>(() => KeyPair.CreatePair(PrefixByte.Curve, NKeysAlgorithm.MLDsa44, new FixedRng(), options));
        Assert.Throws<NKeysException>(() => KeyPair.CreatePair(PrefixByte.User, NKeysAlgorithm.X25519, new FixedRng(), options));
        Assert.Throws<NKeysException>(() => KeyPair.CreatePair(PrefixByte.Curve, NKeysAlgorithm.Ed25519, new FixedRng(), options));
        Assert.Throws<NKeysException>(() => KeyPair.CreatePair(PrefixByte.User, NKeysAlgorithm.Unknown, new FixedRng(), options));
        Assert.Throws<NKeysException>(() => KeyPair.CreatePair((PrefixByte)1, NKeysAlgorithm.Ed25519, new FixedRng(), options));
    }

    // Go nkeys v1.0.0-0 answers every one of these with an error after Wipe. Here the arrays are
    // cleared but keep their length, so without a check a disposed key gives out the strings of an
    // all-zero key and signs with one.
    [Theory]
    [InlineData(PrefixByte.User, NKeysAlgorithm.Ed25519)]
    [InlineData(PrefixByte.Curve, NKeysAlgorithm.X25519)]
    [InlineData(PrefixByte.User, NKeysAlgorithm.MLDsa44)]
    [InlineData(PrefixByte.Account, NKeysAlgorithm.MLDsa65)]
    [InlineData(PrefixByte.Operator, NKeysAlgorithm.MLDsa87)]
    [InlineData(PrefixByte.Curve, NKeysAlgorithm.XWingMLDsa44)]
    public void Disposed_key_pair_is_refused(PrefixByte prefix, NKeysAlgorithm algorithm)
    {
        var options = new NKeysOptions
        {
            MLDsaProvider = BouncyCastleMLDsa.Hedged,
            MLKemProvider = BouncyCastleMLKem.Instance,
            AesGcmProvider = BouncyCastleAesGcm.Instance,
        };
        var kp = KeyPair.CreatePair(prefix, algorithm, options);
        var publicKey = kp.GetPublicKey();
        var publicOnly = KeyPair.FromPublicKey(publicKey.AsSpan(), options);
        var curve = prefix == PrefixByte.Curve;
        var message = new byte[] { 1, 2, 3 };
        var signature = new byte[curve ? 64 : kp.SignatureSize];
        var box = Array.Empty<byte>();
        if (curve)
            box = kp.Seal(message, publicKey);
        else
            kp.Sign(message, signature);

        foreach (var pair in new[] { kp, publicOnly })
        {
            pair.Dispose();
            pair.Dispose();

            Assert.Throws<ObjectDisposedException>(() => pair.GetSeed());
            Assert.Throws<ObjectDisposedException>(() => pair.GetPublicKey());
            Assert.Throws<ObjectDisposedException>(() => pair.GetId());
            Assert.Throws<ObjectDisposedException>(() => pair.Sign(message, new byte[signature.Length]));
            Assert.Throws<ObjectDisposedException>(() => pair.Sign(message, new byte[signature.Length], string.Empty));
            Assert.Throws<ObjectDisposedException>(() => pair.Sign(message, new byte[signature.Length], "context"));
            Assert.Throws<ObjectDisposedException>(() => pair.Verify(message, signature));
            Assert.Throws<ObjectDisposedException>(() => pair.Verify(message, signature, string.Empty));
            Assert.Throws<ObjectDisposedException>(() => pair.Verify(message, signature, "context"));
            Assert.Throws<ObjectDisposedException>(() => pair.Seal(message, publicKey));
            Assert.Throws<ObjectDisposedException>(() => pair.Open(box, publicKey));

            // What the key is stays readable.
            Assert.Equal(prefix, pair.Prefix);
            Assert.Equal(algorithm, pair.Algorithm);
            if (!curve)
                Assert.Equal(signature.Length, pair.SignatureSize);
        }
    }

    [Fact]
    public void Create_pair_with_a_generator_checks_its_arguments()
    {
        Assert.Throws<ArgumentNullException>(() => KeyPair.CreatePair(PrefixByte.User, NKeysAlgorithm.Ed25519, (System.Security.Cryptography.RandomNumberGenerator)null!));
        Assert.Throws<ArgumentNullException>(() => KeyPair.CreatePair(PrefixByte.User, NKeysAlgorithm.Ed25519, null!, NKeysOptions.Default));
        Assert.Throws<ArgumentNullException>(() => KeyPair.CreatePair(PrefixByte.User, NKeysAlgorithm.Ed25519, new FixedRng(), null!));
        Assert.Throws<ArgumentException>(() => KeyPair.CreatePair(PrefixByte.User, NKeysAlgorithm.Ed25519, new FixedRng(), new NKeysOptions { MLDsaProvider = null! }));
#pragma warning disable CS0618
        Assert.Equal("rng", Assert.Throws<ArgumentNullException>(() => KeyPair.CreatePair(PrefixByte.User, (System.Security.Cryptography.RandomNumberGenerator)null!)).ParamName);
#pragma warning restore CS0618
    }

    // Signing is hedged: the same key, message and context give a different signature each time,
    // and each one verifies. A comparison with one fixed signature would not show that.
    [Theory]
    [MemberData(nameof(Providers))]
    public void Signing_the_same_message_twice_gives_two_valid_signatures(string providerName)
    {
        var options = new NKeysOptions { MLDsaProvider = Provider(providerName) };
        foreach (var algorithm in new[] { NKeysAlgorithm.MLDsa44, NKeysAlgorithm.MLDsa65, NKeysAlgorithm.MLDsa87 })
        {
            using var kp = KeyPair.CreatePair(PrefixByte.User, algorithm, options);
            var publicKey = kp.GetPublicKey();
            var message = new byte[] { 1, 2, 3, 4 };
            foreach (var context in new[] { string.Empty, NKeysContexts.ClientAuthNonceV1 })
            {
                var first = new byte[kp.SignatureSize];
                var second = new byte[kp.SignatureSize];
                kp.Sign(message, first, context);
                kp.Sign(message, second, context);
                Assert.NotEqual(first, second);
                Assert.True(kp.Verify(message, first, context));
                Assert.True(kp.Verify(message, second, context));
                AssertEveryProviderAccepts(publicKey, message, first, context);
                AssertEveryProviderAccepts(publicKey, message, second, context);
            }
        }
    }

    // A provider that cannot use a key or an input says so with CryptographicException or
    // ArgumentException. The caller gets NKeysException with that exception inside, as for an
    // X-Wing key, from every call that reaches the provider. A provider that is not there at all
    // stays PlatformNotSupportedException.
    [Theory]
    [InlineData(NKeysAlgorithm.MLDsa44, false)]
    [InlineData(NKeysAlgorithm.MLDsa87, true)]
    [InlineData(NKeysAlgorithm.XWingMLDsa44, false)]
    [InlineData(NKeysAlgorithm.XWingMLDsa44, true)]
    public void Provider_failures_are_reported_as_NKeysException(NKeysAlgorithm algorithm, bool argument)
    {
        Exception error = argument ? new ArgumentException("provider") : new System.Security.Cryptography.CryptographicException("provider");
        var prefix = algorithm == NKeysAlgorithm.XWingMLDsa44 ? PrefixByte.Curve : PrefixByte.User;
        var good = new NKeysOptions { MLDsaProvider = BouncyCastleMLDsa.Hedged, MLKemProvider = BouncyCastleMLKem.Instance, AesGcmProvider = BouncyCastleAesGcm.Instance };
        using var kp = KeyPair.CreatePair(prefix, algorithm, good);
        var seed = kp.GetSeed();
        var publicKey = kp.GetPublicKey();

        NKeysOptions Failing(Action<WrappingMLDsa> set)
        {
            var provider = new WrappingMLDsa(BouncyCastleMLDsa.Hedged);
            set(provider);
            return new NKeysOptions { MLDsaProvider = provider, MLKemProvider = BouncyCastleMLKem.Instance, AesGcmProvider = BouncyCastleAesGcm.Instance };
        }

        string Wrapped(Action action)
        {
            var ex = Assert.Throws<NKeysException>(action);
            Assert.Same(error, ex.InnerException);
            return ex.Message;
        }

        Wrapped(() => KeyPair.FromPublicKey(publicKey.AsSpan(), Failing(p => p.ImportPublicKeyError = error)));
        Wrapped(() => KeyPair.FromSeed(seed.AsSpan(), Failing(p => p.ImportSeedError = error)));
        Wrapped(() => KeyPair.FromSeed(seed.AsSpan(), Failing(p => p.ExportError = error)));
        Wrapped(() => KeyPair.CreatePair(prefix, algorithm, Failing(p => p.ImportSeedError = error)));
        Wrapped(() => KeyPair.CreatePair(prefix, algorithm, new FixedRng(), Failing(p => p.ImportSeedError = error)));

        var platform = new PlatformNotSupportedException("provider");
        Assert.Same(platform, Assert.Throws<PlatformNotSupportedException>(() => KeyPair.FromPublicKey(publicKey.AsSpan(), Failing(p => p.ImportPublicKeyError = platform))));
        Assert.Same(platform, Assert.Throws<PlatformNotSupportedException>(() => KeyPair.FromSeed(seed.AsSpan(), Failing(p => p.ImportSeedError = platform))));
        Assert.Same(platform, Assert.Throws<PlatformNotSupportedException>(() => KeyPair.CreatePair(prefix, algorithm, Failing(p => p.ImportSeedError = platform))));

        // Signing and verifying follow the same rule, for a key with a seed and for a public key,
        // with and without a context. Sealing signs with the ML-DSA part of an X-Wing key and
        // opening verifies with the sender's.
        byte[] data = [1, 2, 3];
        using var signer = KeyPair.FromSeed(seed.AsSpan(), Failing(p => p.SignError = error));
        using var verifier = KeyPair.FromSeed(seed.AsSpan(), Failing(p => p.VerifyError = error));
        using var unsupportedSigner = KeyPair.FromSeed(seed.AsSpan(), Failing(p => p.SignError = platform));
        using var unsupportedVerifier = KeyPair.FromSeed(seed.AsSpan(), Failing(p => p.VerifyError = platform));
        if (prefix == PrefixByte.Curve)
        {
            var box = kp.Seal(data, publicKey);
            Assert.Equal(data, kp.Open(box, publicKey));

            Assert.Equal("Encryption failed", Wrapped(() => signer.Seal(data, publicKey)));
            Assert.Equal("Decryption failed", Wrapped(() => verifier.Open(box, publicKey)));
            Assert.Same(platform, Assert.Throws<PlatformNotSupportedException>(() => unsupportedSigner.Seal(data, publicKey)));
            Assert.Same(platform, Assert.Throws<PlatformNotSupportedException>(() => unsupportedVerifier.Open(box, publicKey)));
        }
        else
        {
            var signature = new byte[kp.SignatureSize];
            kp.Sign(data, signature);
            using var publicOnly = KeyPair.FromPublicKey(publicKey.AsSpan(), Failing(p => p.VerifyError = error));

            Assert.Equal("Signing failed", Wrapped(() => signer.Sign(data, new byte[signer.SignatureSize])));
            Assert.Equal("Signing failed", Wrapped(() => signer.Sign(data, new byte[signer.SignatureSize], "context")));
            Assert.Equal("Verification failed", Wrapped(() => verifier.Verify(data, signature)));
            Assert.Equal("Verification failed", Wrapped(() => verifier.Verify(data, signature, "context")));
            Assert.Equal("Verification failed", Wrapped(() => publicOnly.Verify(data, signature)));
            Assert.Equal("Verification failed", Wrapped(() => publicOnly.Verify(data, signature, "context")));
            Assert.Same(platform, Assert.Throws<PlatformNotSupportedException>(() => unsupportedSigner.Sign(data, new byte[signer.SignatureSize])));
            Assert.Same(platform, Assert.Throws<PlatformNotSupportedException>(() => unsupportedVerifier.Verify(data, signature)));
            Assert.Same(platform, Assert.Throws<PlatformNotSupportedException>(() => unsupportedVerifier.Verify(data, signature, "context")));
        }
    }

    [Theory]
    [InlineData(PrefixByte.Curve, NKeysAlgorithm.Ed25519)]
    [InlineData(PrefixByte.User, NKeysAlgorithm.X25519)]
    [InlineData(PrefixByte.Curve, NKeysAlgorithm.MLDsa44)]
    [InlineData(PrefixByte.Curve, NKeysAlgorithm.MLDsa65)]
    [InlineData(PrefixByte.Curve, NKeysAlgorithm.MLDsa87)]
    [InlineData(PrefixByte.User, NKeysAlgorithm.XWingMLDsa44)]
    [InlineData(PrefixByte.User, NKeysAlgorithm.Unknown)]
    [InlineData((PrefixByte)1, NKeysAlgorithm.Ed25519)]
    [InlineData((PrefixByte)1, NKeysAlgorithm.X25519)]
    [InlineData((PrefixByte)1, NKeysAlgorithm.MLDsa44)]
    [InlineData((PrefixByte)1, NKeysAlgorithm.XWingMLDsa44)]
    [InlineData((PrefixByte)(18 << 3), NKeysAlgorithm.MLDsa44)]
    [InlineData((PrefixByte)(15 << 3), NKeysAlgorithm.MLDsa44)]
    public void Create_pair_reads_no_random_bytes_for_an_invalid_request(PrefixByte prefix, NKeysAlgorithm algorithm)
    {
        var options = new NKeysOptions { MLDsaProvider = BouncyCastleMLDsa.Hedged, MLKemProvider = BouncyCastleMLKem.Instance };
        var rng = new CountingRng();
        Assert.Throws<NKeysException>(() => KeyPair.CreatePair(prefix, algorithm, rng));
        Assert.Throws<NKeysException>(() => KeyPair.CreatePair(prefix, algorithm, rng, options));
        Assert.Throws<NKeysException>(() => KeyPair.CreatePair(prefix, algorithm));
        Assert.Throws<NKeysException>(() => KeyPair.CreatePair(prefix, algorithm, options));
        if (prefix == (PrefixByte)1)
        {
#pragma warning disable CS0618
            Assert.Throws<NKeysException>(() => KeyPair.CreatePair(prefix, rng));
#pragma warning restore CS0618
        }

        Assert.Equal(0, rng.Calls);
    }

    // A signature from one provider must verify under every provider, and only as issued.
    private static void AssertEveryProviderAccepts(string publicKey, byte[] message, byte[] signature, string context)
    {
        foreach (var name in ProviderNames)
        {
            using var pub = KeyPair.FromPublicKey(publicKey.AsSpan(), new NKeysOptions { MLDsaProvider = Provider(name) });
            Assert.True(pub.Verify(message, signature, context), name);
            Assert.False(pub.Verify(message, signature, context + "x"), name);
        }
    }

    private static IMLDsaProvider Provider(string name) => name switch
    {
        "platform" => PlatformMLDsa.Instance,
        "bouncycastle" => BouncyCastleMLDsa.Hedged,
        "managed" => ManagedMLDsa.Hedged,
        _ => throw new ArgumentOutOfRangeException(nameof(name)),
    };

    private static IEnumerable<object[]> ByProvider(IEnumerable<string> names) =>
        ProviderNames.SelectMany(p => names.Select(n => new object[] { p, n })).ToList();

    private static string Str(JsonElement v, string property) => v.GetProperty(property).GetString()!;

    private static JsonElement Find(string array, string name) =>
        Root.GetProperty(array).EnumerateArray().Single(v => Str(v, "name") == name);

    private static List<string> Names(string array, Func<JsonElement, bool> filter) =>
        Root.GetProperty(array).EnumerateArray().Where(filter).Select(v => Str(v, "name")).ToList();

    private static byte[] FromHex(string hex)
    {
        var bytes = new byte[hex.Length / 2];
        for (var i = 0; i < bytes.Length; i++)
            bytes[i] = Convert.ToByte(hex.Substring(i * 2, 2), 16);
        return bytes;
    }

    private static string ToHex(byte[] bytes) => BitConverter.ToString(bytes).Replace("-", string.Empty).ToLowerInvariant();

    private static JsonElement Load()
    {
        using var document = JsonDocument.Parse(File.ReadAllText("nkeys_pq_vectors.json"));
        return document.RootElement.Clone();
    }

    private sealed class CountingRng : System.Security.Cryptography.RandomNumberGenerator
    {
        public int Calls { get; private set; }

        public override void GetBytes(byte[] data) => Calls++;
    }
}
