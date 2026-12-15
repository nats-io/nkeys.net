namespace NATS.NKeys;

/// <summary>
/// The cryptographic algorithm of a <see cref="KeyPair"/>.
/// </summary>
public enum NKeysAlgorithm
{
    /// <summary>No algorithm. Not valid for creating or loading a key.</summary>
    Unknown = 0,

    /// <summary>Ed25519 signing keys.</summary>
    Ed25519 = 1,

    /// <summary>ML-DSA-44 (FIPS 204) signing keys.</summary>
    MLDsa44 = 2,

    /// <summary>ML-DSA-65 (FIPS 204) signing keys.</summary>
    MLDsa65 = 3,

    /// <summary>ML-DSA-87 (FIPS 204) signing keys.</summary>
    MLDsa87 = 4,

    /// <summary>X25519 curve keys.</summary>
    X25519 = 5,

    /// <summary>X-Wing with ML-DSA-44 curve keys: X-Wing for encryption and ML-DSA-44 to sign as the sender.</summary>
    XWingMLDsa44 = 6,
}
