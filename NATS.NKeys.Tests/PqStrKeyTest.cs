using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using NATS.NKeys.Internal;
using Xunit;

namespace NATS.NKeys.Tests;

// Post-quantum key strings against testvectors/nkeys_pq_vectors.json from Go nkeys v1.0.0.
public class PqStrKeyTest
{
    private static readonly JsonElement Root = Load();

    public static IEnumerable<object[]> SigningVectors => Names("vectors", v => Str(v, "alg").StartsWith("ml-dsa", StringComparison.Ordinal));

    public static IEnumerable<object[]> ClassicalVectors => Names("vectors", v => Str(v, "alg") is "ed25519" or "x25519");

    public static IEnumerable<object[]> InvalidVectors => Names("invalid", _ => true);

    public static IEnumerable<object[]> AllVectors => Names("vectors", _ => true);

    [Fact]
    public void Vector_file_is_the_expected_version()
    {
        Assert.Equal("1.0.0", Root.GetProperty("version").GetString());
    }

    [Theory]
    [MemberData(nameof(SigningVectors))]
    public void Key_strings_match_go(string name)
    {
        var v = Find("vectors", name);
        var seed = Str(v, "seed");
        var rawSeed = FromHex(Str(v, "raw_seed_hex"));
        var publicKey = Str(v, "public_key");
        var rawPublicKey = FromHex(Str(v, "raw_public_key_hex"));
        var id = Str(v, "id");

        var decodedSeed = PqStrKey.DecodeSeed(seed.AsSpan(), out var role, out var algorithm);
        Assert.Equal(rawSeed, decodedSeed);
        Assert.Equal(v.GetProperty("prefix_byte").GetInt32(), (int)role);
        Assert.Equal((NKeysAlgorithm)v.GetProperty("alg_code").GetInt32(), algorithm);
        Assert.Equal(seed, PqStrKey.EncodeSeed(role, algorithm, rawSeed));
        Assert.Equal(Str(v, "private_key"), PqStrKey.EncodePrivateKey(algorithm, rawSeed));
        Assert.True(PqStrKey.IsPostQuantum(seed.AsSpan()));
        Assert.True(PqStrKey.IsPostQuantum(Str(v, "private_key").AsSpan()));

        Assert.Equal(rawPublicKey, PqStrKey.DecodePublicKey(publicKey.AsSpan(), out var publicRole, out var publicAlgorithm));
        Assert.Equal(role, publicRole);
        Assert.Equal(algorithm, publicAlgorithm);
        Assert.Equal(publicKey, PqStrKey.EncodePublicKey(role, algorithm, rawPublicKey));
        Assert.True(PqStrKey.IsPostQuantum(publicKey.AsSpan()));

        Assert.Equal(id, PqStrKey.EncodeId(role, algorithm, rawPublicKey));
        Assert.Equal(id, PqStrKey.IdFromPublicKey(publicKey.AsSpan()));
        Assert.Equal(FromHex(Str(v, "id_digest_hex")), PqStrKey.DecodeId(id.AsSpan(), out var idRole, out var idAlgorithm));
        Assert.Equal(role, idRole);
        Assert.Equal(algorithm, idAlgorithm);
        Assert.True(PqStrKey.IsPostQuantum(id.AsSpan()));

        // A hash ID is not a public key, and a public key is not a hash ID.
        Assert.Throws<NKeysException>(() => PqStrKey.DecodePublicKey(id.AsSpan(), out _, out _));
        Assert.Throws<NKeysException>(() => PqStrKey.DecodeId(publicKey.AsSpan(), out _, out _));
    }

    [Fact]
    public void XWing_key_strings_match_go()
    {
        var v = Find("vectors", "xwing-ml-dsa-44-curve");
        var rawSeed = FromHex(Str(v, "raw_seed_hex"));

        Assert.Equal(rawSeed, PqStrKey.DecodeSeed(Str(v, "seed").AsSpan(), out var role, out var algorithm));
        Assert.Equal(PrefixByte.Curve, role);
        Assert.Equal(NKeysAlgorithm.XWingMLDsa44, algorithm);
        Assert.Equal(Str(v, "seed"), PqStrKey.EncodeSeed(role, algorithm, rawSeed));
        Assert.Equal(Str(v, "private_key"), PqStrKey.EncodePrivateKey(algorithm, rawSeed));

        var rawPublicKey = PqStrKey.DecodePublicKey(Str(v, "public_key").AsSpan(), out role, out algorithm);
        Assert.Equal(FromHex(Str(v, "raw_public_key_hex")), rawPublicKey);
        Assert.Equal(Str(v, "public_key"), PqStrKey.EncodePublicKey(role, algorithm, rawPublicKey));
        Assert.Equal(Str(v, "id"), PqStrKey.IdFromPublicKey(Str(v, "public_key").AsSpan()));
    }

    [Fact]
    public void Role_and_algorithm_must_agree()
    {
        var seed = new byte[PqStrKey.SeedLength];
        Assert.Throws<NKeysException>(() => PqStrKey.EncodeSeed(PrefixByte.Curve, NKeysAlgorithm.MLDsa44, seed));
        Assert.Throws<NKeysException>(() => PqStrKey.EncodeSeed(PrefixByte.User, NKeysAlgorithm.XWingMLDsa44, seed));
        Assert.Throws<NKeysException>(() => PqStrKey.EncodeSeed(PrefixByte.User, NKeysAlgorithm.MLDsa44, new byte[31]));
        Assert.Throws<NKeysException>(() => PqStrKey.EncodePublicKey(PrefixByte.User, NKeysAlgorithm.MLDsa44, new byte[1311]));
    }

    [Theory]
    [MemberData(nameof(ClassicalVectors))]
    public void Classical_strings_are_not_post_quantum(string name)
    {
        var v = Find("vectors", name);
        Assert.False(PqStrKey.IsPostQuantum(Str(v, "seed").AsSpan()));
        Assert.False(PqStrKey.IsPostQuantum(Str(v, "public_key").AsSpan()));
        Assert.Throws<NKeysException>(() => PqStrKey.DecodeSeed(Str(v, "seed").AsSpan(), out _, out _));
        Assert.Throws<NKeysException>(() => PqStrKey.DecodePublicKey(Str(v, "public_key").AsSpan(), out _, out _));
        Assert.Throws<NKeysException>(() => PqStrKey.DecodeId(Str(v, "id").AsSpan(), out _, out _));
    }

    [Theory]
    [MemberData(nameof(InvalidVectors))]
    public void Invalid_inputs_are_refused(string name)
    {
        var v = Find("invalid", name);
        var input = Str(v, "input");
        switch (Str(v, "kind"))
        {
        case "seed":
            Assert.Throws<NKeysException>(() => PqStrKey.DecodeSeed(input.AsSpan(), out _, out _));
            break;
        case "public_key":
            Assert.Throws<NKeysException>(() => PqStrKey.DecodePublicKey(input.AsSpan(), out _, out _));
            break;
        case "id":
            Assert.Throws<NKeysException>(() => PqStrKey.DecodeId(input.AsSpan(), out _, out _));
            break;
        default:
            Assert.Fail($"unknown kind {Str(v, "kind")}");
            break;
        }
    }

    [Theory]
    [MemberData(nameof(AllVectors))]
    public void Key_info_and_ids_match_go(string name)
    {
        var v = Find("vectors", name);
        var publicKey = Str(v, "public_key");
        var id = Str(v, "id");
        var role = (PrefixByte)v.GetProperty("prefix_byte").GetInt32();
        var algorithm = (NKeysAlgorithm)v.GetProperty("alg_code").GetInt32();

        foreach (var text in new[] { publicKey, id })
        {
            Assert.True(KeyPair.TryGetKeyInfo(text.AsSpan(), out var gotRole, out var gotAlgorithm));
            Assert.Equal(role, gotRole);
            Assert.Equal(algorithm, gotAlgorithm);
        }

        Assert.True(KeyPair.TryGetId(publicKey.AsSpan(), out var gotId));
        Assert.Equal(id, gotId);
        Assert.True(KeyPair.IsValidId(role, id.AsSpan()));
        Assert.False(KeyPair.IsValidId(role == PrefixByte.User ? PrefixByte.Account : PrefixByte.User, id.AsSpan()));

        Assert.True(KeyPair.TryGetSeedInfo(Str(v, "seed").AsSpan(), out var seedRole, out var seedAlgorithm));
        Assert.False(KeyPair.TryGetSeedInfo((" " + Str(v, "seed")).AsSpan(), out _, out _));
        Assert.False(KeyPair.TryGetSeedInfo((Str(v, "seed") + "\n").AsSpan(), out _, out _));
        Assert.Equal(role, seedRole);
        Assert.Equal(algorithm, seedAlgorithm);
        Assert.False(KeyPair.TryGetSeedInfo(publicKey.AsSpan(), out _, out _));
        Assert.False(KeyPair.TryGetSeedInfo(id.AsSpan(), out _, out _));
        Assert.False(KeyPair.TryGetSeedInfo(Str(v, "private_key").AsSpan(), out _, out _));
        Assert.False(KeyPair.TryGetSeedInfo(Str(v, "seed").ToLowerInvariant().AsSpan(), out _, out _));

        // Seeds and private keys are neither public keys nor IDs.
        foreach (var secret in new[] { Str(v, "seed"), Str(v, "private_key") })
        {
            Assert.False(KeyPair.TryGetKeyInfo(secret.AsSpan(), out _, out _));
            Assert.False(KeyPair.TryGetId(secret.AsSpan(), out _));
            Assert.False(KeyPair.IsValidId(role, secret.AsSpan()));
        }

        if (publicKey != id)
        {
            // A hash ID is not a public key, and a public key is not a hash ID.
            Assert.False(KeyPair.TryGetId(id.AsSpan(), out _));
            Assert.False(KeyPair.IsValidId(role, publicKey.AsSpan()));
        }
    }

    [Theory]
    [MemberData(nameof(InvalidVectors))]
    public void Invalid_inputs_are_not_ids_or_public_keys(string name)
    {
        var v = Find("invalid", name);
        var input = Str(v, "input");
        var kind = Str(v, "kind");

        // An ID given as a public key is still an ID, and the other way round.
        Assert.False(KeyPair.TryGetSeedInfo(input.AsSpan(), out _, out _));
        if (kind != "id")
            Assert.False(KeyPair.TryGetId(input.AsSpan(), out _));
        if (kind != "public_key")
        {
            foreach (var role in new[] { PrefixByte.Account, PrefixByte.Cluster, PrefixByte.Curve, PrefixByte.Operator, PrefixByte.Server, PrefixByte.User })
                Assert.False(KeyPair.IsValidId(role, input.AsSpan()));
        }
    }

    [Fact]
    public void Classical_ids_are_checked_like_go()
    {
        var id = Str(Find("vectors", "ed25519-user-rfc8032"), "id");
        Assert.False(KeyPair.IsValidId(PrefixByte.User, id.ToLowerInvariant().AsSpan()));
        Assert.False(KeyPair.IsValidId(PrefixByte.User, (id + "\n").AsSpan()));
        Assert.False(KeyPair.IsValidId(PrefixByte.User, string.Empty.AsSpan()));
        Assert.False(KeyPair.TryGetKeyInfo("not a key".AsSpan(), out _, out _));

        // A small-order Ed25519 point is not a valid key; an X25519 key is not checked that way.
        var smallOrder = new byte[32];
        smallOrder[0] = 1;
        Assert.False(KeyPair.IsValidId(PrefixByte.User, EncodeClassical(PrefixByte.User, smallOrder).AsSpan()));
        Assert.False(KeyPair.TryGetId(EncodeClassical(PrefixByte.User, smallOrder).AsSpan(), out _));
        Assert.True(KeyPair.IsValidId(PrefixByte.Curve, EncodeClassical(PrefixByte.Curve, smallOrder).AsSpan()));

        // The header classifies and the length must fit it; the key bytes are for the validity functions.
        Assert.True(KeyPair.TryGetKeyInfo(EncodeClassical(PrefixByte.User, smallOrder).AsSpan(), out var role, out var algorithm));
        Assert.Equal(PrefixByte.User, role);
        Assert.Equal(NKeysAlgorithm.Ed25519, algorithm);

        var shortKey = EncodeClassical(PrefixByte.Account, new byte[16]);
        Assert.False(KeyPair.TryGetKeyInfo(shortKey.AsSpan(), out _, out _));
        Assert.False(KeyPair.IsValidId(PrefixByte.Account, shortKey.AsSpan()));
    }

    // A key string can carry extra bytes and still pass the CRC16: when its two CRC bytes are
    // equal, the same string with five zero bytes appended has a valid CRC16 again. Every helper
    // refuses a payload that is not the length the header calls for, as Go nkeys v1.0.0-0 does
    // (Inspect, IsValidPublicKey, IsValidID, IDFromPublicKey, FromPublicKey, DecodeSeed).
    [Theory]
    [InlineData("ed25519 public key", PrefixByte.User, NKeysAlgorithm.Ed25519, "key", 32)]
    [InlineData("x25519 public key", PrefixByte.Curve, NKeysAlgorithm.X25519, "key", 32)]
    [InlineData("ml-dsa-44 public key", PrefixByte.User, NKeysAlgorithm.MLDsa44, "key", 1312)]
    [InlineData("ml-dsa-65 public key", PrefixByte.Account, NKeysAlgorithm.MLDsa65, "key", 1952)]
    [InlineData("ml-dsa-87 public key", PrefixByte.Operator, NKeysAlgorithm.MLDsa87, "key", 2592)]
    [InlineData("x-wing public key", PrefixByte.Curve, NKeysAlgorithm.XWingMLDsa44, "key", 2528)]
    [InlineData("ml-dsa-44 id", PrefixByte.User, NKeysAlgorithm.MLDsa44, "id", 32)]
    [InlineData("ml-dsa-65 id", PrefixByte.Account, NKeysAlgorithm.MLDsa65, "id", 48)]
    [InlineData("ml-dsa-87 id", PrefixByte.Operator, NKeysAlgorithm.MLDsa87, "id", 64)]
    [InlineData("x-wing id", PrefixByte.Curve, NKeysAlgorithm.XWingMLDsa44, "id", 32)]
    [InlineData("ed25519 seed", PrefixByte.User, NKeysAlgorithm.Ed25519, "seed", 32)]
    [InlineData("x25519 seed", PrefixByte.Curve, NKeysAlgorithm.X25519, "seed", 32)]
    [InlineData("ml-dsa-44 seed", PrefixByte.User, NKeysAlgorithm.MLDsa44, "seed", 32)]
    [InlineData("ml-dsa-87 seed", PrefixByte.Operator, NKeysAlgorithm.MLDsa87, "seed", 32)]
    [InlineData("x-wing seed", PrefixByte.Curve, NKeysAlgorithm.XWingMLDsa44, "seed", 32)]
    public void Payload_length_is_checked_for_the_header(string name, PrefixByte role, NKeysAlgorithm algorithm, string kind, int length)
    {
        var data = WithEqualCrcBytes(Header(role, algorithm, kind), length);
        var valid = EncodeRaw(data);

        if (kind == "seed")
        {
            Assert.True(KeyPair.TryGetSeedInfo(valid.AsSpan(), out var seedRole, out var seedAlgorithm), name);
            Assert.Equal(role, seedRole);
            Assert.Equal(algorithm, seedAlgorithm);
            Assert.False(KeyPair.TryGetKeyInfo(valid.AsSpan(), out _, out _), name);
            Assert.False(KeyPair.TryGetKeyHeader(valid.AsSpan(), out _, out _), name);
        }
        else
        {
            Assert.True(KeyPair.TryGetKeyInfo(valid.AsSpan(), out var gotRole, out var gotAlgorithm), name);
            Assert.Equal(role, gotRole);
            Assert.Equal(algorithm, gotAlgorithm);
            Assert.True(KeyPair.TryGetKeyHeader(valid.AsSpan(), out var headerRole, out var headerAlgorithm), name);
            Assert.Equal(role, headerRole);
            Assert.Equal(algorithm, headerAlgorithm);
            Assert.Equal(kind == "key", KeyPair.TryGetId(valid.AsSpan(), out _));
            Assert.Equal(kind == "key", KeyPair.IsValidPublicKey(role, valid.AsSpan()));
            Assert.Equal(kind == "id" || algorithm is NKeysAlgorithm.Ed25519 or NKeysAlgorithm.X25519, KeyPair.IsValidId(role, valid.AsSpan()));
        }

        // The appended zero bytes leave the CRC16 valid: the strict decoder takes the text and
        // the checksum over all but its last two bytes is the last two bytes.
        var shorter = new byte[data.Length - 1];
        Array.Copy(data, shorter, shorter.Length);
        var longer = new byte[data.Length + 1];
        Array.Copy(data, longer, data.Length);
        longer[data.Length] = 0x55;
        (string What, string Text)[] wrong =
        [
            ("five zero bytes appended", valid + "AAAAAAAA"),
            ("ten zero bytes appended", valid + "AAAAAAAAAAAAAAAA"),
            ("one byte short", EncodeRaw(shorter)),
            ("one byte long", EncodeRaw(longer)),
        ];

        foreach (var (what, text) in wrong)
        {
            var label = $"{name}: {what}";
            Assert.True(StrictBase32.TryDecode(text.AsSpan(), out var raw), label);
            Assert.Equal(Crc16.Checksum(raw.AsSpan(0, raw.Length - 2)), (ushort)(raw[raw.Length - 2] | (raw[raw.Length - 1] << 8)));

            Assert.False(KeyPair.TryGetKeyInfo(text.AsSpan(), out var gotRole, out var gotAlgorithm), label);
            Assert.Equal(default, gotRole);
            Assert.Equal(NKeysAlgorithm.Unknown, gotAlgorithm);

            // The header alone still names the role and algorithm of a key or an ID, as Prefix and
            // Algorithm do in Go nkeys v1.0.0-0, unless the text is longer than any key can be.
            // A seed of the wrong length has no role there either.
            var classified = kind != "seed" && text.Length <= PqStrKey.MaxEncodedKeyLength;
            Assert.Equal(classified, KeyPair.TryGetKeyHeader(text.AsSpan(), out var headerRole, out var headerAlgorithm));
            Assert.Equal(classified ? role : default, headerRole);
            Assert.Equal(classified ? algorithm : NKeysAlgorithm.Unknown, headerAlgorithm);

            Assert.False(KeyPair.TryGetSeedInfo(text.AsSpan(), out _, out _), label);
            Assert.False(KeyPair.TryGetId(text.AsSpan(), out _), label);
            Assert.False(KeyPair.IsValidId(role, text.AsSpan()), label);

            // Not a key and not a well-formed ID, so IsValidPublicKey throws: it returns false
            // only for a key of another role and for a well-formed ID.
            Assert.Throws<NKeysException>(() => KeyPair.IsValidPublicKey(role, text.AsSpan()));
            Assert.Throws<NKeysException>(() => KeyPair.FromPublicKey(text.AsSpan()));
            Assert.Throws<NKeysException>(() => KeyPair.FromSeed(text.AsSpan()));
        }
    }

    [Fact]
    public void IsValidPublicKey_returns_false_only_for_a_well_formed_id()
    {
        var v = Find("vectors", "ml-dsa-44-user");
        var id = Str(v, "id");
        Assert.False(KeyPair.IsValidPublicKey(PrefixByte.User, id.AsSpan()));
        Assert.False(KeyPair.IsValidPublicKey(PrefixByte.Account, id.AsSpan()));
        Assert.False(KeyPair.IsValidPublicKey(PrefixByte.Account, Str(v, "public_key").AsSpan()));

        // An ML-DSA-44 ID header with a valid CRC16 and no digest.
        const string empty = "UPQ2RLPT";
        Assert.False(KeyPair.TryGetKeyInfo(empty.AsSpan(), out _, out _));
        Assert.False(KeyPair.IsValidId(PrefixByte.User, empty.AsSpan()));
        Assert.True(KeyPair.TryGetKeyHeader(empty.AsSpan(), out var role, out var algorithm));
        Assert.Equal(PrefixByte.User, role);
        Assert.Equal(NKeysAlgorithm.MLDsa44, algorithm);
        Assert.Throws<NKeysException>(() => KeyPair.IsValidPublicKey(PrefixByte.User, empty.AsSpan()));
    }

    [Fact]
    public void Decoding_is_canonical_only()
    {
        var v = Find("vectors", "ml-dsa-44-user");
        var seed = Str(v, "seed");
        var id = Str(v, "id");
        var publicKey = Str(v, "public_key");

        // Outer whitespace on a seed is trimmed (file and environment input); nothing else is.
        Assert.Equal(FromHex(Str(v, "raw_seed_hex")), PqStrKey.DecodeSeed((" " + seed + "\r\n").AsSpan(), out _, out _));
        Assert.Throws<NKeysException>(() => PqStrKey.DecodeSeed(seed.ToLowerInvariant().AsSpan(), out _, out _));
        Assert.Throws<NKeysException>(() => PqStrKey.DecodeSeed((seed + "=").AsSpan(), out _, out _));
        Assert.Throws<NKeysException>(() => PqStrKey.DecodeSeed(seed.Insert(10, " ").AsSpan(), out _, out _));
        Assert.Throws<NKeysException>(() => PqStrKey.DecodeId((id + " ").AsSpan(), out _, out _));
        Assert.Throws<NKeysException>(() => PqStrKey.DecodeId(id.ToLowerInvariant().AsSpan(), out _, out _));
        Assert.Throws<NKeysException>(() => PqStrKey.DecodePublicKey((publicKey + "\n").AsSpan(), out _, out _));

        // Non-zero unused trailing bits decode to the same bytes in a lenient decoder; refused here.
        var last = id[id.Length - 1];
        var tweaked = id.Substring(0, id.Length - 1) + (char)(last == 'A' ? 'B' : last + 1);
        Assert.Throws<NKeysException>(() => PqStrKey.DecodeId(tweaked.AsSpan(), out _, out _));
    }

    private static string Str(JsonElement v, string property) => v.GetProperty(property).GetString()!;

    private static JsonElement Find(string array, string name) =>
        Root.GetProperty(array).EnumerateArray().Single(v => Str(v, "name") == name);

    private static IEnumerable<object[]> Names(string array, Func<JsonElement, bool> filter) =>
        Root.GetProperty(array).EnumerateArray().Where(filter).Select(v => new object[] { Str(v, "name") }).ToList();

    private static byte[] FromHex(string hex)
    {
        var bytes = new byte[hex.Length / 2];
        for (var i = 0; i < bytes.Length; i++)
            bytes[i] = Convert.ToByte(hex.Substring(i * 2, 2), 16);
        return bytes;
    }

    private static string EncodeClassical(PrefixByte role, byte[] key)
    {
        var data = new byte[1 + key.Length];
        data[0] = (byte)role;
        key.CopyTo(data, 1);
        return EncodeRaw(data);
    }

    // Base32 of the bytes followed by their CRC16, with none of the checks an encoder makes.
    private static string EncodeRaw(byte[] data)
    {
        var raw = new byte[data.Length + 2];
        data.CopyTo(raw, 0);
        var crc = Crc16.Checksum(raw.AsSpan(0, raw.Length - 2));
        raw[raw.Length - 2] = (byte)crc;
        raw[raw.Length - 1] = (byte)(crc >> 8);
        var chars = new char[Base32.GetEncodedLength(raw)];
        return new string(chars, 0, Base32.ToBase32(raw, chars));
    }

    // The header bytes of a public key, a key ID or a seed, written out here and not taken from the library.
    private static byte[] Header(PrefixByte role, NKeysAlgorithm algorithm, string kind)
    {
        var r = (byte)role;
        var classical = algorithm is NKeysAlgorithm.Ed25519 or NKeysAlgorithm.X25519;
        var param = algorithm switch
        {
            NKeysAlgorithm.MLDsa44 => 26,
            NKeysAlgorithm.MLDsa65 => 27,
            NKeysAlgorithm.MLDsa87 => 29,
            NKeysAlgorithm.XWingMLDsa44 => 22,
            _ => 0,
        };

        if (kind == "seed")
        {
            return classical
                ? [(byte)(0x90 | (r >> 5)), (byte)((r & 0x1F) << 3)]
                : [(byte)(0x90 | (r >> 5)), (byte)(((r & 0x18) << 3) | 0x1F), (byte)((param >> 1) & 0x0F), (byte)((param & 1) << 7)];
        }

        return classical
            ? [r]
            : [(byte)(r | 0x03), (byte)(0xE0 | (param >> 4)), (byte)(((param & 0x0F) << 4) | (kind == "id" ? 0x08 : 0))];
    }

    // Header and a payload of the given length whose CRC16 has two equal bytes. The payload is
    // zero but for a counter at its end, so an X-Wing key has a valid ML-KEM part and an
    // Ed25519 key is not a small-order point.
    private static byte[] WithEqualCrcBytes(byte[] header, int length)
    {
        var data = new byte[header.Length + length];
        header.CopyTo(data, 0);
        data[data.Length - 1] = 0x55;
        for (var i = 0; i < 1 << 24; i++)
        {
            data[data.Length - 4] = (byte)i;
            data[data.Length - 3] = (byte)(i >> 8);
            data[data.Length - 2] = (byte)(i >> 16);
            var crc = Crc16.Checksum(data);
            if ((byte)crc == (byte)(crc >> 8))
                return data;
        }

        throw new InvalidOperationException("No payload with equal CRC16 bytes");
    }

    private static JsonElement Load()
    {
        using var document = JsonDocument.Parse(File.ReadAllText("nkeys_pq_vectors.json"));
        return document.RootElement.Clone();
    }
}
