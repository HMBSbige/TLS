using System.Text.Json;
using System.Text.Json.Serialization;

namespace Interop;

/// <summary>An entry of eng/Interop/interop_config.json: expected failures and their reasons.</summary>
/// <param name="Peers">A glob over peer ids, such as openssl-3.* or gnutls-*.</param>
/// <param name="Cases">Globs over case ids, such as dtls13/lib-client/ech.</param>
/// <param name="Kind">
/// peer-limitation (the peer lacks what the case needs), peer-bug (the peer breaks an RFC) or library-defect (to fix, not to keep).
/// </param>
/// <param name="Reason">Reason for the expected failure.</param>
/// <param name="Message">Optional glob restricting which failure messages match.</param>
internal sealed record ConfigEntry(string Peers, IReadOnlyList<string> Cases, string Kind, string Reason, string? Message = null)
{
	public bool Matches(string peer, string @case)
	{
		return Glob.Matches(Peers, peer) && Cases.Any(pattern => Glob.Matches(pattern, @case));
	}

	public bool Matches(CaseResult result)
	{
		return Matches(result.Peer, result.Case) && (Message is null || result.Outcome is not Outcome.Fail || Glob.Matches(Message, result.Message ?? ""));
	}
}

internal sealed record InteropConfig(IReadOnlyList<ConfigEntry> ExpectedFailures)
{
	public static readonly string[] Kinds = ["peer-limitation", "peer-bug", "library-defect"];

	/// <exception cref="InvalidDataException">The configuration deserializes to null, an entry lacks peers, cases or a reason, or the kind is unknown.</exception>
	public static InteropConfig Load(string path)
	{
		InteropConfig config = JsonSerializer.Deserialize(File.ReadAllText(path), InteropJson.Default.InteropConfig) ?? throw new InvalidDataException($"{path} is empty.");
		foreach (ConfigEntry entry in config.ExpectedFailures)
		{
			if (string.IsNullOrWhiteSpace(entry.Reason) || entry.Cases is not { Count: > 0 } || string.IsNullOrWhiteSpace(entry.Peers) || !Kinds.Contains(entry.Kind))
			{
				throw new InvalidDataException($"{path}: every entry needs Peers, Cases, a Reason and a Kind of {string.Join(", ", Kinds)}; {entry.Peers} {string.Join(';', entry.Cases ?? [])} has not.");
			}
		}

		return config;
	}
}

[JsonSourceGenerationOptions(WriteIndented = true, UseStringEnumConverter = true)]
[JsonSerializable(typeof(InteropConfig))]
[JsonSerializable(typeof(RunRecord))]
[JsonSerializable(typeof(List<PeerInfo>))]
internal sealed partial class InteropJson : JsonSerializerContext;
