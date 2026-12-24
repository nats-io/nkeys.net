using System;
using System.Security.Cryptography;
using X25519;

namespace NATS.NKeys.Internal;

// X-Wing (ML-KEM-768 with X25519), draft-connolly-cfrg-xwing-kem.
// ML-KEM comes from an IMLKemProvider and SHA-3 from an ISha3Provider; X25519 is the code the classical curve keys already use.
internal static class XWing
{
    public const int SeedSize = 32;
    public const int MLKemSeedSize = 64;
    public const int MLKemPublicKeySize = 1184;
    public const int MLKemCiphertextSize = 1088;
    public const int X25519Size = 32;
    public const int PublicKeySize = MLKemPublicKeySize + X25519Size;
    public const int EncSize = MLKemCiphertextSize + X25519Size;
    public const int SharedSecretSize = 32;

    // "\.//^\"
    private static readonly byte[] Label = { 0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c };

    // Expands the 32-byte decapsulation key into the ML-KEM seed (d || z) and the X25519 secret key.
    public static void Expand(ISha3Provider sha3, ReadOnlySpan<byte> seed, out byte[] mlkemSeed, out byte[] x25519Secret)
    {
        Span<byte> expanded = stackalloc byte[MLKemSeedSize + X25519Size];
        try
        {
            sha3.Shake256(seed, expanded);
            mlkemSeed = expanded.Slice(0, MLKemSeedSize).ToArray();
            x25519Secret = expanded.Slice(MLKemSeedSize).ToArray();
        }
        finally
        {
            // Also when the provider throws part way through.
            Kdf.Zero(expanded);
        }
    }

    public static byte[] X25519PublicKey(byte[] x25519Secret) => Curve25519.ScalarMultiplication(x25519Secret, Curve25519.Basepoint);

    // Returns false for a recipient X25519 key that gives an all-zero shared secret.
    public static bool TryEncapsulate(ISha3Provider sha3, IMLKemKey recipient, ReadOnlySpan<byte> recipientX25519, Span<byte> enc, Span<byte> sharedSecret)
    {
        var ephemeral = new byte[X25519Size];
        var mlkemSecret = new byte[SharedSecretSize];
        byte[]? x25519Secret = null;
        try
        {
            using (var rng = RandomNumberGenerator.Create())
            {
                rng.GetBytes(ephemeral);
            }

            var ephemeralPublic = Curve25519.ScalarMultiplication(ephemeral, Curve25519.Basepoint);
            if (!TryAgree(ephemeral, recipientX25519, out x25519Secret))
                return false;

            recipient.Encapsulate(enc.Slice(0, MLKemCiphertextSize), mlkemSecret);
            ephemeralPublic.CopyTo(enc.Slice(MLKemCiphertextSize));
            Combine(sha3, mlkemSecret, x25519Secret, ephemeralPublic, recipientX25519, sharedSecret);
            return true;
        }
        finally
        {
            Kdf.Zero(ephemeral);
            Kdf.Zero(mlkemSecret);
            Kdf.Zero(x25519Secret);
        }
    }

    // Returns false for an X25519 share that gives an all-zero shared secret.
    public static bool TryDecapsulate(ISha3Provider sha3, IMLKemKey key, byte[] x25519Secret, ReadOnlySpan<byte> x25519Public, ReadOnlySpan<byte> enc, Span<byte> sharedSecret)
    {
        var mlkemSecret = new byte[SharedSecretSize];
        byte[]? agreed = null;
        try
        {
            var share = enc.Slice(MLKemCiphertextSize, X25519Size);
            if (!TryAgree(x25519Secret, share, out agreed))
                return false;

            key.Decapsulate(enc.Slice(0, MLKemCiphertextSize), mlkemSecret);
            Combine(sha3, mlkemSecret, agreed, share, x25519Public, sharedSecret);
            return true;
        }
        finally
        {
            Kdf.Zero(mlkemSecret);
            Kdf.Zero(agreed);
        }
    }

    private static bool TryAgree(byte[] secret, ReadOnlySpan<byte> peer, out byte[] agreed)
    {
        // ScalarMultiplication throws on an all-zero result (a low-order point).
        try
        {
            agreed = Curve25519.ScalarMultiplication(secret, peer.ToArray());
            return true;
        }
        catch (Exception e) when (e is not OutOfMemoryException)
        {
            agreed = Array.Empty<byte>();
            return false;
        }
    }

    // SHA3-256(ss_M || ss_X || ct_X || pk_X || label)
    private static void Combine(ISha3Provider sha3, ReadOnlySpan<byte> mlkemSecret, ReadOnlySpan<byte> x25519Secret, ReadOnlySpan<byte> x25519Share, ReadOnlySpan<byte> x25519Public, Span<byte> sharedSecret)
    {
        Span<byte> input = stackalloc byte[SharedSecretSize + (3 * X25519Size) + 6];
        mlkemSecret.CopyTo(input);
        x25519Secret.CopyTo(input.Slice(32));
        x25519Share.CopyTo(input.Slice(64));
        x25519Public.CopyTo(input.Slice(96));
        Label.CopyTo(input.Slice(128));
        try
        {
            sha3.Sha3256(input, sharedSecret);
        }
        finally
        {
            Kdf.Zero(input);
        }
    }
}
