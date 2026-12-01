namespace Bogo;

/// <summary>
/// The protocol whose tests a run selects.
/// Each has its own shim config, with its expected failures, and its own output directory.
/// </summary>
/// <param name="Name">The name that --protocol takes.</param>
/// <param name="ConfigFile">The runner's -shim-config in tests/Tls.BogoShim, which also holds the expected failures.</param>
/// <param name="OutputDirectory">The directory in artifacts that the run writes to.</param>
/// <param name="DefaultSelection">The -test patterns that select every test of the protocol.</param>
/// <param name="Skip">The -skip patterns that leave out the tests of the other protocols, or empty.</param>
internal sealed record BogoProtocol(string Name, string ConfigFile, string OutputDirectory, string DefaultSelection, string Skip)
{
	/// <summary>Every DTLS test: all of them have DTLS in their name but SendSplitAlert-* and StrayChangeCipherSpec.</summary>
	public static readonly BogoProtocol Dtls = new("dtls", "bogo_config.json", "bogo", "*DTLS*;SendSplitAlert-*;StrayChangeCipherSpec", "");

	/// <summary>Every test that is neither a DTLS one nor a QUIC one; QUIC tests have QUIC in their name.</summary>
	public static readonly BogoProtocol Tls = new("tls", "bogo_config_tls.json", "bogo-tls", "*", Dtls.DefaultSelection + ";*QUIC*");

	public static IReadOnlyList<BogoProtocol> All { get; } = [Dtls, Tls];

	/// <exception cref="FormatException">The name is neither dtls nor tls.</exception>
	public static BogoProtocol Parse(string name)
	{
		return All.FirstOrDefault(protocol => string.Equals(protocol.Name, name, StringComparison.OrdinalIgnoreCase)) ?? throw new FormatException($"Unknown protocol {name}: dtls or tls.");
	}

	/// <summary>The tests that the protocol's run is for, in words.</summary>
	public string Tests => this == Dtls ? "DTLS tests" : "TLS tests";
}
