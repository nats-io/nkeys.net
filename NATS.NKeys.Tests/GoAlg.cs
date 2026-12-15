namespace NATS.NKeys.Tests;

// Algorithm numbers as the pinned Go nkeys (v0.5.1) writes them in its vector file and test data.
// Go numbers its algorithms from 0; NKeysAlgorithm keeps 0 for Unknown, so the two differ by one.
internal static class GoAlg
{
    public static NKeysAlgorithm FromCode(int code) => (NKeysAlgorithm)(code + 1);
}
