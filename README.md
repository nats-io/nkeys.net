# NATS .NET NKeys

[![Build and Test](https://github.com/nats-io/nkeys.net/actions/workflows/test.yml/badge.svg)](https://github.com/nats-io/nkeys.net/actions/workflows/test.yml)
[![NuGet](https://img.shields.io/nuget/v/NATS.NKeys.svg)](https://www.nuget.org/packages/NATS.NKeys/)

NKeys is an [Ed25519](https://ed25519.cr.yp.to/) public-key signature system
for [NATS](https://nats.io/) authentication and security.

## Install

```shell
dotnet add package NATS.NKeys
```

## Usage

Create a new key pair. `CreatePair` takes the role and the algorithm:
`NKeysAlgorithm.Ed25519` for signing keys, `NKeysAlgorithm.X25519` for
`PrefixByte.Curve`, or one of the post-quantum algorithms below. The overloads
without an algorithm are obsolete; they create Ed25519 and X25519 keys as before.

```csharp
// Create a new Ed25519 key pair for a user
KeyPair keyPair = KeyPair.CreatePair(PrefixByte.User, NKeysAlgorithm.Ed25519);

// Get the seed
// Output example (your seed will be different):
// Seed: SUAOBFVHF4ZWKTBJ6QP4C362WLBBBFIE7ENFTPYKUGZ3M2ESOXY353LXDI
string seed = keyPair.GetSeed();
Console.WriteLine($"Seed: {seed}");

// Get the public key
// Output example (your public key will be different):
// Public key: UBIWK4X3RXCPJ4CMIAVLAFDFABMLCCMZDDLAO5OZZ2265MDLXUTOGO4B
string publicKey = keyPair.GetPublicKey();
Console.WriteLine($"Public key: {publicKey}");
```

Sign and verify a message:

```csharp
// Using already generated seed and public key
var seed = "SOAELH6NJCEK4HST5644G4HK7TOAFZGRRJHNM4EUKUY7PPNDLIKO5IH4JM";
var publicKey = "ODPWIBQJVIQ42462QAFI2RKJC4RZHCQSIVPRDDHWFCJAP52NRZK6Z2YC";

// Create a key pair from seed
KeyPair pair1 = KeyPair.FromSeed(seed);
Assert.Equal(seed, pair1.GetSeed());
Assert.Equal(publicKey, pair1.GetPublicKey());

// Create a key pair from public key
KeyPair pair2 = KeyPair.FromPublicKey(publicKey);
Assert.Equal(publicKey, pair2.GetPublicKey());

// Sign and verify
var message = new ReadOnlyMemory<byte>([42, 43, 44]);
var signature = new Memory<byte>(new byte[64]);
pair1.Sign(message, signature);
Assert.True(pair2.Verify(message, signature));

// Verify fails with corrupt data
var corrupt = new ReadOnlyMemory<byte>([43, 44]);
Assert.False(pair2.Verify(corrupt, signature));
```

## Post-quantum keys

Post-quantum keys are a preview in 1.1.0-preview.1. The API can change before 1.1.0.

Seeds and public keys in the post-quantum format (`SUPQ2...`, `UPQ2...`) are
ML-DSA-44, ML-DSA-65 or ML-DSA-87 ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final))
keys. `KeyPair.FromSeed` and `KeyPair.FromPublicKey` accept them as they do
Ed25519 keys:

```csharp
KeyPair pair = KeyPair.CreatePair(PrefixByte.User, NKeysAlgorithm.MLDsa44);

// The public key is several thousand characters; the ID is its short hash form.
string publicKey = pair.GetPublicKey();
string id = pair.GetId();

// Signatures are larger than 64 bytes and can be bound to a context.
var nonce = new ReadOnlyMemory<byte>([42, 43, 44]);
var signature = new byte[pair.SignatureSize];
pair.Sign(nonce, signature, NKeysContexts.ClientAuthNonceV1);

KeyPair verifier = KeyPair.FromPublicKey(publicKey);
Assert.True(verifier.Verify(nonce, signature, NKeysContexts.ClientAuthNonceV1));
```

ML-DSA comes from the platform through `System.Security.Cryptography.MLDsa`,
which needs Windows with post-quantum support in CNG, or OpenSSL 3.5 or later
on Linux. Where the platform has none (macOS, and Linux distributions with an
older OpenSSL), creating a post-quantum key throws
`PlatformNotSupportedException`; `PlatformMLDsa.Instance.IsSupported` tells
in advance. Ed25519 and X25519 keys are not affected.

Curve keys in the post-quantum format (`SXPQW...`, `XPQW...`) are X-Wing
(ML-KEM-768 with X25519) keys with an ML-DSA-44 key for sender authentication.
`Seal` and `Open` use the `xkv2` message format with them:

```csharp
KeyPair sender = KeyPair.CreatePair(PrefixByte.Curve, NKeysAlgorithm.XWingMLDsa44);
KeyPair receiver = KeyPair.CreatePair(PrefixByte.Curve, NKeysAlgorithm.XWingMLDsa44);

byte[] encrypted = sender.Seal(data, receiver.GetPublicKey());
byte[] decrypted = receiver.Open(encrypted, sender.GetPublicKey());
```

X-Wing keys need ML-KEM from the platform through
`System.Security.Cryptography.MLKem`, with the same platform limits as ML-DSA,
and AES-GCM, which the runtime has on .NET 8 and later. On .NET Standard 2.0
there is no default AES-GCM, so sealing and opening need an `IAesGcmProvider`.
SHA-3 comes from the runtime where it has it and from this library elsewhere.

To use another ML-DSA, ML-KEM, AES-GCM or SHA-3 implementation, implement
`IMLDsaProvider`, `IMLKemProvider`, `IAesGcmProvider` or `ISha3Provider` and
pass it in an `NKeysOptions` to `KeyPair.FromSeed`, `KeyPair.FromPublicKey` or
`KeyPair.CreatePair`:

```csharp
var options = new NKeysOptions { MLDsaProvider = myMLDsa };
KeyPair user = KeyPair.FromSeed(seed, options);
```

## About

Part of the [NATS](https://nats.io/) ecosystem. See also the reference
[Go implementation](https://github.com/nats-io/nkeys).
