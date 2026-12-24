using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json.Nodes;
using Xunit;

namespace NATS.NKeys.Tests;

// Post-quantum signatures and xkv2 messages made by the Go nkeys library (test_data.json, written by main.go),
// once per provider. Platform providers are left out where the platform has none.
public class PqGoCompareTest
{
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

    [Theory]
    [MemberData(nameof(Providers))]
    public void Signatures_compare_to_Go_nkeys_library(string providerName)
    {
        var (mldsa, _, _) = Provider(providerName);
        var signatures = JsonNode.Parse(File.ReadAllText("test_data.json"))!["pq_signatures"]!.AsArray();
        Assert.NotEmpty(signatures);

        foreach (var data in signatures)
        {
            var seed = data!["seed"]!.GetValue<string>();
            var pk = data["pk"]!.GetValue<string>();
            var context = data["context"]!.GetValue<string>();
            var text = Convert.FromBase64String(data["text"]!.GetValue<string>());
            var signature = Convert.FromBase64String(data["signature"]!.GetValue<string>());

            using var kp = KeyPair.FromSeed(seed.AsSpan(), new NKeysOptions { MLDsaProvider = mldsa });
            Assert.Equal((NKeysAlgorithm)data["alg"]!.GetValue<int>(), kp.Algorithm);
            Assert.Equal(pk, kp.GetPublicKey());
            Assert.Equal(data["id"]!.GetValue<string>(), kp.GetId());

            // Verify the signature made by Go nkeys library, from the public key alone
            using var pub = KeyPair.FromPublicKey(pk.AsSpan(), new NKeysOptions { MLDsaProvider = mldsa });
            Assert.True(pub.Verify(text, signature, context));
            Assert.False(pub.Verify(text, signature, context + "x"));

            // Signing is randomized, so sign again and verify instead of comparing
            var signature2 = new byte[kp.SignatureSize];
            kp.Sign(text, signature2, context);
            Assert.True(pub.Verify(text, signature2, context));
        }
    }

    [Theory]
    [MemberData(nameof(Providers))]
    public void XKey_pq_seal_open_compare_to_Go_nkeys_library(string providerName)
    {
        var (mldsa, mlkem, aes) = Provider(providerName);
        var xkeys = JsonNode.Parse(File.ReadAllText("test_data.json"))!["xkeys_pq"]!.AsArray();
        Assert.NotEmpty(xkeys);

        foreach (var data in xkeys)
        {
            var pk1 = data!["pk1"]!.GetValue<string>();
            var pk2 = data["pk2"]!.GetValue<string>();
            var text = Convert.FromBase64String(data["text"]!.GetValue<string>());
            var cypherText = Convert.FromBase64String(data["cypher_text"]!.GetValue<string>());

            using var kp1 = KeyPair.FromSeed(data["seed1"]!.GetValue<string>().AsSpan(), new NKeysOptions { MLDsaProvider = mldsa, MLKemProvider = mlkem, AesGcmProvider = aes });
            using var kp2 = KeyPair.FromSeed(data["seed2"]!.GetValue<string>().AsSpan(), new NKeysOptions { MLDsaProvider = mldsa, MLKemProvider = mlkem, AesGcmProvider = aes });
            Assert.Equal(NKeysAlgorithm.XWingMLDsa44, kp1.Algorithm);
            Assert.Equal(pk1, kp1.GetPublicKey());
            Assert.Equal(pk2, kp2.GetPublicKey());

            // Open cipher sealed by Go nkeys library
            Assert.Equal(text, kp2.Open(cypherText, pk1));

            // Sealing is randomized, so seal again and open instead of comparing
            Assert.Equal(text, kp2.Open(kp1.Seal(text, pk2), pk1));
        }
    }

    private static (IMLDsaProvider MLDsa, IMLKemProvider MLKem, IAesGcmProvider Aes) Provider(string name) => name switch
    {
        "platform" => (PlatformMLDsa.Instance, PlatformMLKem.Instance, PlatformAesGcm.Instance),
        "bouncycastle" => (BouncyCastleMLDsa.Hedged, BouncyCastleMLKem.Instance, BouncyCastleAesGcm.Instance),
        "managed-mldsa" => (ManagedMLDsa.Hedged, BouncyCastleMLKem.Instance, BouncyCastleAesGcm.Instance),
        _ => throw new ArgumentOutOfRangeException(nameof(name)),
    };
}
