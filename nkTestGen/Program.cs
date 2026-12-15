using System.Security.Cryptography;
using System.Text.Json.Nodes;
using NATS.NKeys;
using NATS.NKeys.Tests;

// Post-quantum keys come from the platform where it has ML-DSA and ML-KEM, and from BouncyCastle elsewhere.
var platform = PlatformMLDsa.Instance.IsSupported && PlatformMLKem.Instance.IsSupported;
IMLDsaProvider mldsa = platform ? PlatformMLDsa.Instance : BouncyCastleMLDsa.Hedged;
IMLKemProvider mlkem = platform ? PlatformMLKem.Instance : BouncyCastleMLKem.Instance;
var aes = PlatformAesGcm.Instance;

Console.Error.WriteLine("Generating test data...");
Console.Error.WriteLine($"Post-quantum provider: {(platform ? "platform" : "BouncyCastle")}");
Console.WriteLine(new JsonObject
{
    ["xkeys"] = GenerateXKeysTestData(NKeysAlgorithm.X25519, 100),
    ["xkeys_pq"] = GenerateXKeysTestData(NKeysAlgorithm.XWingMLDsa44, 8),
    ["pq_signatures"] = GeneratePqSignTestData(),
});
Console.Error.WriteLine("bye");

JsonArray GenerateXKeysTestData(NKeysAlgorithm algorithm, int count)
{
    using var rng = RandomNumberGenerator.Create();
    var jsonArray = new JsonArray();

    for (var i = 0; i < count; i++)
    {
        var test = new JsonObject();

        var kp1 = KeyPair.CreatePair(PrefixByte.Curve, algorithm, new NKeysOptions { MLDsaProvider = mldsa, MLKemProvider = mlkem, AesGcmProvider = aes });
        var pk1 = kp1.GetPublicKey();
        test["seed1"] = kp1.GetSeed();
        test["pk1"] = pk1;

        var kp2 = KeyPair.CreatePair(PrefixByte.Curve, algorithm, new NKeysOptions { MLDsaProvider = mldsa, MLKemProvider = mlkem, AesGcmProvider = aes });
        var pk2 = kp2.GetPublicKey();
        test["seed2"] = kp2.GetSeed();
        test["pk2"] = pk2;

        var data = new byte[1 + (i * 100)];
        rng.GetBytes(data);
        test["text"] = Convert.ToBase64String(data);

        var seal = kp1.Seal(data, pk2);
        test["cypher_text"] = Convert.ToBase64String(seal);

        var open = kp2.Open(seal, pk1);
        test["open_text"] = Convert.ToBase64String(open);

        jsonArray.Add(test);
    }

    return jsonArray;
}

JsonArray GeneratePqSignTestData()
{
    using var rng = RandomNumberGenerator.Create();
    var jsonArray = new JsonArray();
    string[] contexts = [string.Empty, NKeysContexts.ClientAuthNonceV1, NKeysContexts.LeafAuthNonceV1, NKeysContexts.ProxyAuthNonceV1];

    foreach (var algorithm in new[] { NKeysAlgorithm.MLDsa44, NKeysAlgorithm.MLDsa65, NKeysAlgorithm.MLDsa87 })
    {
        for (var i = 0; i < contexts.Length; i++)
        {
            var kp = KeyPair.CreatePair(PrefixByte.User, algorithm, new NKeysOptions { MLDsaProvider = mldsa });

            var data = new byte[1 + (i * 100)];
            rng.GetBytes(data);

            var signature = new byte[kp.SignatureSize];
            kp.Sign(data, signature, contexts[i]);

            jsonArray.Add(new JsonObject
            {
                // Go nkeys v0.5.1 numbers its algorithms from 0; NKeysAlgorithm keeps 0 for Unknown.
                ["alg"] = (int)algorithm - 1,
                ["seed"] = kp.GetSeed(),
                ["pk"] = kp.GetPublicKey(),
                ["id"] = kp.GetId(),
                ["context"] = contexts[i],
                ["text"] = Convert.ToBase64String(data),
                ["signature"] = Convert.ToBase64String(signature),
            });
        }
    }

    return jsonArray;
}
