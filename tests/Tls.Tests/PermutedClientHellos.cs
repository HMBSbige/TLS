using Tls.Engine;

namespace Tls.Tests;

/// <summary>
/// With <c>TLS_TESTS_PERMUTE_EXTENSIONS=1</c>, permutes the ClientHello extensions of every client whose options set no layout, for each handshake.
/// </summary>
/// <remarks>
/// No handshake may depend on the order of the extensions, so every test passes in this mode except those that pin the library's order, which skip.
/// Tests that compare extension order across connections set an explicit layout.
/// </remarks>
public static class PermutedClientHellos
{
	public const string Variable = "TLS_TESTS_PERMUTE_EXTENSIONS";

	public static bool IsOn => ContextSettings.FallbackClientHelloLayout is not null;

	[Before(HookType.TestSession)]
	public static void PermuteWhenAsked()
	{
		if (Environment.GetEnvironmentVariable(Variable) is "1")
		{
			ContextSettings.FallbackClientHelloLayout = TlsClientHelloLayout.CreatePermuted();
		}
	}

	/// <summary>Skips a test that pins the library's extension order while the suite permutes it.</summary>
	public static void SkipWhenOn()
	{
		Skip.When(IsOn, $"{Variable} permutes the ClientHellos whose order the test pins.");
	}
}
