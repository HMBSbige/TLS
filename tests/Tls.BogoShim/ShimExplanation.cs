using System.Text;
using System.Text.Json;

namespace Tls.BogoShim;

/// <summary>
/// The -bogo-explain pass reports missing capabilities and omitted bssl_shim checks without connecting to the runner.
/// </summary>
/// <remarks>
/// The runner discards output on exit code 89 but includes stderr following "--- DONE ---" in failure diagnostics.
/// So the shim writes its findings there, one line of JSON after <see cref="Marker" />, and exits with 1; eng/Bogo reads them from the runner's JSON results for every selected test, and with -include-disabled for the disabled ones too.
/// Unlike a run, it goes on past the first unsupported flag.
/// It checks the configuration only when every flag is supported and the protocol is not QUIC, and the first check that fails stops the others.
/// </remarks>
internal static class ShimExplanation
{
	public const string Flag = "-bogo-explain";

	/// <summary>Starts the line that eng/Bogo looks for.</summary>
	public const string Marker = "BOGO-EXPLAIN ";

	/// <summary>The check of whether a client cached a new session, which bssl_shim makes on each connection of a client (<see cref="ShimConfig.ClientKeepsSessions" />).</summary>
	private const string NewSession = "new-session";

	public static int Run(string[] args)
	{
		List<MissingCapability> missing = [];
		ShimConfig initial = ShimFlags.Parse(args, ConnectionKind.Initial, missing);
		ShimConfig resume = ShimFlags.Parse(args, ConnectionKind.Resume, []);
		if (initial.IsQuic)
		{
			missing.Add(new MissingCapability(Capabilities.Quic, "The library implements TLS and DTLS, but not QUIC."));
		}
		else if (missing.Count is 0)
		{
			// Without what the unsupported flags set, such as a delegated credential, the configuration would fail for reasons of its own.
			CheckContexts(initial, resume, missing);
		}

		Write(missing, FindUnchecked(initial, resume));
		return 1;
	}

	/// <summary>
	/// Reports the session-cache check as omitted on connections whose client configuration cannot cache sessions.
	/// </summary>
	private static List<UncheckedExpectation> FindUnchecked(ShimConfig initial, ShimConfig resume)
	{
		List<UncheckedExpectation> found = [];
		foreach (ShimConfig config in initial.ResumeCount > 0 ? [initial, resume] : (ShimConfig[])[initial])
		{
			if (config.IsServer || config.ClientKeepsSessions)
			{
				continue;
			}

			found.Add(new UncheckedExpectation(NewSession, config.NoTicket
				? "-no-ticket turns off AllowResumption, as the library's client has no option to refuse the 1.2 tickets alone, which is all that BoringSSL refuses, so the client keeps no session, and whether it caches one, which bssl_shim checks on each connection of a client, goes unchecked."
				: "The library's client keeps no session without a server name, which the test gives neither by -host-name nor for a resumption, so whether it caches one, which bssl_shim checks on each connection of a client, goes unchecked."));
		}

		return found;
	}

	/// <summary>Creates the contexts as a run does, which checks the configuration, and checks that the resumptions can reuse them.</summary>
	private static void CheckContexts(ShimConfig initial, ShimConfig resume, List<MissingCapability> missing)
	{
		try
		{
			using ShimContexts contexts = ShimContexts.Create(initial);
			// A server can replace its context for resumption, but a client needs the context holding its tickets.
			if (initial.ResumeCount > 0 && !resume.IsServer)
			{
				contexts.CheckResumption(resume);
			}
		}
		catch (UnimplementedException exception)
		{
			missing.Add(new MissingCapability(exception.Capability, exception.Message));
		}
		catch (Exception)
		{
			// The run fails the same way, which is for the test to judge.
		}
	}

	private static void Write(List<MissingCapability> missing, List<UncheckedExpectation> leftOut)
	{
		using MemoryStream buffer = new();
		using (Utf8JsonWriter writer = new(buffer))
		{
			writer.WriteStartObject();
			writer.WriteStartArray("missing");
			foreach (MissingCapability item in missing.Distinct())
			{
				writer.WriteStartObject();
				writer.WriteString("capability", item.Capability.Id);
				writer.WriteString("detail", item.Detail);
				writer.WriteEndObject();
			}

			writer.WriteEndArray();
			writer.WriteStartArray("unchecked");
			foreach (UncheckedExpectation item in leftOut.Distinct())
			{
				writer.WriteStartObject();
				writer.WriteString("check", item.Check);
				writer.WriteString("detail", item.Detail);
				writer.WriteEndObject();
			}

			writer.WriteEndArray();
			writer.WriteEndObject();
		}

		Console.Error.Write($"--- DONE ---\n{Marker}{Encoding.UTF8.GetString(buffer.ToArray())}\n");
	}
}

/// <summary>A bssl_shim check omitted from a test that still runs.</summary>
/// <param name="Check">The name by which eng/Bogo counts the tests.</param>
/// <param name="Detail">Why the shim leaves the check out.</param>
internal sealed record UncheckedExpectation(string Check, string Detail);
