namespace NATS.NKeys;

/// <summary>
/// The cryptographic implementations a post-quantum <see cref="KeyPair"/> uses.
/// Each defaults to what the platform and runtime provide. Ed25519 and X25519 keys use none of them.
/// </summary>
public sealed class NKeysOptions
{
    /// <summary>
    /// Gets the options with every provider at its default.
    /// </summary>
    public static NKeysOptions Default { get; } = new();

    /// <summary>
    /// Gets the ML-DSA implementation, used by ML-DSA signing keys and X-Wing curve keys.
    /// </summary>
    public IMLDsaProvider MLDsaProvider { get; init; } = PlatformMLDsa.Instance;

    /// <summary>
    /// Gets the ML-KEM-768 implementation, used by X-Wing curve keys.
    /// </summary>
    public IMLKemProvider MLKemProvider { get; init; } = PlatformMLKem.Instance;

    /// <summary>
    /// Gets the AES-256-GCM implementation, used when an X-Wing curve key seals or opens a message.
    /// The default has none on .NET Standard 2.0.
    /// </summary>
    public IAesGcmProvider AesGcmProvider { get; init; } = PlatformAesGcm.Instance;

    /// <summary>
    /// Gets the SHA-3 implementation, used by X-Wing curve keys.
    /// </summary>
    public ISha3Provider Sha3Provider { get; init; } = DefaultSha3.Instance;
}
