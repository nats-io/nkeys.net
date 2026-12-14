namespace NATS.NKeys;

/// <summary>
/// ML-DSA signing contexts used by NATS. A signature made under one context verifies only under that context.
/// </summary>
public static class NKeysContexts
{
    /// <summary>Context for the nonce a client signs when it connects.</summary>
    public const string ClientAuthNonceV1 = "NATS client auth nonce v1";

    /// <summary>Context for the nonce a leaf node signs when it connects.</summary>
    public const string LeafAuthNonceV1 = "NATS leaf auth nonce v1";

    /// <summary>Context for the nonce a proxy signs.</summary>
    public const string ProxyAuthNonceV1 = "NATS proxy auth nonce v1";

    /// <summary>The longest context, in bytes of UTF-8.</summary>
    public const int MaxLength = 255;
}
