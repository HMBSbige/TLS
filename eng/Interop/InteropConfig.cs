using System.Text.Json;
using System.Text.Json.Serialization;

namespace Interop;

/// <summary>An entry of eng/Interop/interop_config.json: cases of some peers that fail, or that the run skips, and why.</summary>
/// <param name="Peers">A glob over peer ids, such as openssl-3.* or gnutls-*.</param>
/// <param name="Cases">Globs over case ids, such as dtls13/lib-client/ech.</param>
/// <param name="Kind">
/// peer-limitation (the peer lacks what the case needs), peer-bug (the peer breaks an RFC) or library-defect (to fix, not to keep).
/// </param>
/// <param name="Reason">Reason recorded for the skip or expected failure.</param>
/// <param name="Message">Optional glob restricting which failure messages match.</param>
/// <param name="Intermittent">The failure depends on timing, so a pass is no problem; such an entry needs a <paramref name="Message" />.</param>
internal sealed record ConfigEntry(string Peers, IReadOnlyList<string> Cases, string Kind, string Reason, string? Message = null, bool Intermittent = false)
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

internal sealed record InteropConfig(IReadOnlyList<ConfigEntry> ExpectedFailures, IReadOnlyList<ConfigEntry> Skips)
{
	public static readonly string[] Kinds = ["peer-limitation", "peer-bug", "library-defect"];

	/// <exception cref="InvalidDataException">The configuration deserializes to null, an entry lacks peers, cases or a reason, the kind is unknown, or an intermittent entry lacks a message glob.</exception>
	public static InteropConfig Load(string path)
	{
		InteropConfig config = JsonSerializer.Deserialize(File.ReadAllText(path), InteropJson.Default.InteropConfig) ?? throw new InvalidDataException($"{path} is empty.");
		foreach (ConfigEntry entry in config.ExpectedFailures.Concat(config.Skips))
		{
			if (string.IsNullOrWhiteSpace(entry.Reason) || entry.Cases is not { Count: > 0 } || string.IsNullOrWhiteSpace(entry.Peers) || !Kinds.Contains(entry.Kind) || (entry.Intermittent && entry.Message is null))
			{
				throw new InvalidDataException($"{path}: every entry needs Peers, Cases, a Reason and a Kind of {string.Join(", ", Kinds)}, and an intermittent one a Message; {entry.Peers} {string.Join(';', entry.Cases ?? [])} has not.");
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
