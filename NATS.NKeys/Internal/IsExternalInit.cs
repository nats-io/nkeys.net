#if !NET5_0_OR_GREATER
#pragma warning disable SA1600
namespace System.Runtime.CompilerServices;

// Lets init-only properties compile for .NET Standard 2.0.
internal static class IsExternalInit
{
}
#endif
