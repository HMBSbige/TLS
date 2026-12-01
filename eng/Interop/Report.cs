using System.Text;
using System.Text.Json;

namespace Interop;

internal sealed record PeerInfo(string Id, string Name, string Version, string Location, PeerCapabilities Capabilities);

/// <summary>artifacts/interop/results.json: the cases a run ran and their outcomes, which the check command judges against the configuration again.</summary>
/// <param name="Started">Run start time in UTC.</param>
/// <param name="Host">Operating system and architecture recorded for the run.</param>
/// <param name="Filter">Semicolon-separated --case globs, or null for an unfiltered run.</param>
/// <param name="Full">Whether no --case filter limited the run, so that a non-intermittent expected failure that matched no case of a peer that ran is stale.</param>
/// <param name="Peers">Detected peers included in this run.</param>
/// <param name="Results">Case outcomes including skips.</param>
internal sealed record RunRecord(DateTimeOffset Started, string Host, string? Filter, bool Full, IReadOnlyList<PeerInfo> Peers, IReadOnlyList<CaseResult> Results)
{
	public static RunRecord Load(string path)
	{
		return JsonSerializer.Deserialize(File.ReadAllText(path), InteropJson.Default.RunRecord) ?? throw new InvalidDataException($"{path} is empty.");
	}

	public void Save(string path)
	{
		File.WriteAllText(path, JsonSerializer.Serialize(this, InteropJson.Default.RunRecord));
	}
}

internal sealed record Judged(CaseResult Result, ConfigEntry? Expected)
{
	public bool IsProblem => (Result.Outcome, Expected) is (Outcome.Fail, null) or (Outcome.Pass, { Intermittent: false });
}

internal sealed class Analysis
{
	private Analysis(RunRecord run, IReadOnlyList<Judged> judged, IReadOnlyList<string> problems)
	{
		Run = run;
		Judged = judged;
		Problems = problems;
	}

	public RunRecord Run { get; }

	public IReadOnlyList<Judged> Judged { get; }

	public IReadOnlyList<string> Problems { get; }

	public static Analysis Create(RunRecord run, InteropConfig config)
	{
		List<Judged> judged = [.. run.Results.Select(result => new Judged(result, result.Outcome is Outcome.Skip ? null : config.ExpectedFailures.FirstOrDefault(entry => entry.Matches(result))))];
		List<string> problems = [];
		foreach (Judged item in judged.Where(static item => item.IsProblem))
		{
			problems.Add(item is { Result.Outcome: not Outcome.Fail, Expected: { } expected }
				? $"{item.Result.Peer} {item.Result.Case} passes, but the config expects it to fail: {expected.Reason}"
				: $"{item.Result.Peer} {item.Result.Case} failed: {item.Result.Message} ({item.Result.Log})");
		}

		if (run.Full)
		{
			foreach (ConfigEntry entry in config.ExpectedFailures.Where(static entry => !entry.Intermittent))
			{
				bool peerRan = run.Peers.Any(peer => Glob.Matches(entry.Peers, peer.Id));
				// A peer skips some cases on some platforms, so an entry whose cases were all skipped there may still hold elsewhere.
				List<CaseResult> cases = [.. run.Results.Where(result => entry.Matches(result.Peer, result.Case))];
				bool skipped = cases.Count is not 0 && cases.TrueForAll(static result => result.Outcome is Outcome.Skip);
				if (peerRan && !skipped && !judged.Any(item => item.Expected == entry))
				{
					problems.Add($"The expected failure '{entry.Reason}' ({entry.Peers}: {string.Join("; ", entry.Cases)}) matched no case that ran; remove it.");
				}
			}
		}

		return new Analysis(run, judged, problems);
	}

	public string Summary(string peer)
	{
		(int passed, int failed, int expected, int skipped) = Count(peer);
		return $"{passed} passed, {failed} failed, {expected} failed as expected, {skipped} skipped";
	}

	private (int Passed, int Failed, int Expected, int Skipped) Count(string peer)
	{
		Span<int> counts = stackalloc int[4];
		foreach (Judged item in Judged)
		{
			if (item.Result.Peer == peer)
			{
				++counts[item.Result.Outcome switch
				{
					Outcome.Pass => 0,
					Outcome.Fail when item.Expected is null => 1,
					Outcome.Fail => 2,
					Outcome.Skip => 3
				}];
			}
		}

		return (counts[0], counts[1], counts[2], counts[3]);
	}

	public string Markdown()
	{
		StringBuilder text = new();
		text.AppendLine("# Interoperability").AppendLine();
		text.AppendLine($"Run of {Run.Started:yyyy-MM-dd HH:mm} UTC on {Run.Host}{(Run.Filter is null ? "" : $", cases {Run.Filter}")}.").AppendLine();
		text.AppendLine("| Peer | Location | Protocols | Passed | Failed | Failed as expected | Skipped |");
		text.AppendLine("| --- | --- | --- | --- | --- | --- | --- |");
		foreach (PeerInfo peer in Run.Peers)
		{
			(int Passed, int Failed, int Expected, int Skipped) count = Count(peer.Id);
			text.AppendLine($"| {peer.Id} | `{peer.Location}` | {string.Join(", ", peer.Capabilities.Protocols)} | {count.Passed} | {count.Failed} | {count.Expected} | {count.Skipped} |");
		}

		text.AppendLine();
		text.AppendLine(Problems.Count is 0 ? "No problems." : $"## Problems ({Problems.Count})").AppendLine();
		foreach (string problem in Problems)
		{
			text.AppendLine($"- {problem}");
		}

		if (Problems.Count > 0)
		{
			text.AppendLine();
		}

		List<(ConfigEntry Entry, CaseResult Result)> expected = [];
		foreach (Judged item in Judged)
		{
			if (item is { Result.Outcome: Outcome.Fail, Expected: { } entry })
			{
				expected.Add((entry, item.Result));
			}
		}

		if (expected.Count > 0)
		{
			text.AppendLine("## Expected failures").AppendLine();
			foreach (IGrouping<ConfigEntry, CaseResult> group in expected.GroupBy(static pair => pair.Entry, static pair => pair.Result))
			{
				text.AppendLine($"- {group.Key.Kind}: {group.Key.Reason} ({string.Join(", ", group.Select(static result => $"{result.Peer} `{result.Case}`"))})");
			}

			text.AppendLine();
		}

		List<Judged> skipped = [.. Judged.Where(static item => item.Result.Outcome is Outcome.Skip)];
		if (skipped.Count > 0)
		{
			text.AppendLine("## Skips").AppendLine();
			foreach (IGrouping<string, Judged> group in skipped.GroupBy(static item => $"{item.Result.Peer}: {item.Result.Message}").OrderBy(static group => group.Key, StringComparer.Ordinal))
			{
				text.AppendLine($"- {group.Key} ({group.Count()}): {string.Join(", ", group.Select(static item => $"`{item.Result.Case}`"))}");
			}

			text.AppendLine();
		}

		foreach (PeerInfo peer in Run.Peers)
		{
			AppendMatrix(text, peer.Id);
		}

		return text.ToString();
	}

	/// <summary>One table per peer, with feature and parameter rows and protocol and library-side columns.</summary>
	private void AppendMatrix(StringBuilder text, string peer)
	{
		Dictionary<string, Judged> byCase = Judged.Where(item => item.Result.Peer == peer).ToDictionary(static item => item.Result.Case, StringComparer.Ordinal);
		if (byCase.Count is 0)
		{
			return;
		}

		string[] columns = [.. Enum.GetValues<WireProtocol>().SelectMany(static protocol => Enum.GetValues<LibrarySide>().Select(side => new InteropCase(protocol, side, Feature.Handshake).Id[..^"/handshake".Length]))];
		text.AppendLine($"## {peer}").AppendLine();
		text.AppendLine("ok: passed, FAIL: failed, xfail: failed as expected, -: skipped, blank: not in the matrix.").AppendLine();
		text.AppendLine($"| Case | {string.Join(" | ", columns)} |");
		text.AppendLine($"| --- |{string.Concat(Enumerable.Repeat(" --- |", columns.Length))}");
		IEnumerable<string> rows = Matrix.All.Select(static @case => $"{@case.FeatureName}{(@case.Parameter is null ? "" : "/" + @case.Parameter)}").Distinct(StringComparer.Ordinal);
		foreach (string row in rows)
		{
			IEnumerable<string> cells = columns.Select(column => byCase.TryGetValue($"{column}/{row}", out Judged? item) ? item switch
			{
				{ Result.Outcome: Outcome.Pass, Expected: null or { Intermittent: true } } => "ok",
				{ Result.Outcome: Outcome.Pass } => "PASS (expected to fail)",
				{ Result.Outcome: Outcome.Fail, Expected: null } => "FAIL",
				{ Result.Outcome: Outcome.Fail } => "xfail",
				{ Result.Outcome: Outcome.Skip } => "-"
			} : "");
			text.AppendLine($"| {row} | {string.Join(" | ", cells)} |");
		}

		text.AppendLine();
	}
}
