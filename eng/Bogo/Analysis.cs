namespace Bogo;

internal enum Outcome
{
	Passed,
	Failed,

	/// <summary>The shim exited with 89: the test needs what the library or the shim lacks.</summary>
	Skipped,

	/// <summary>DisabledTests matches the test and the runner omits it.</summary>
	Disabled,

	/// <summary>A missing result for an enabled test indicates an incomplete run.</summary>
	NoResult
}

internal sealed record TestCase(string Name, Outcome Outcome, string? Error, Explanation? Explanation);

/// <summary>The kinds of problems, in the order check prints them.</summary>
internal enum ProblemKind
{
	/// <summary>
	/// The commit differs from the pin, the passes disagree on selection, or results are empty or incomplete.
	/// </summary>
	Run,

	/// <summary>The protocol's configuration is invalid or needs formatting.</summary>
	Config,

	/// <summary>An explanation is missing, names an unknown capability, or contradicts the result.</summary>
	Explanation,

	/// <summary>A failure matches no expected category or matches multiple categories.</summary>
	UnexpectedFailure,

	/// <summary>An entry of ExpectedFailures that neither a failure nor an intermittent pass matches, which check --fix removes.</summary>
	StaleExpectation,

	/// <summary>A test skipped for a capability that points at a defect.</summary>
	Skip,

	/// <summary>A disable pattern matches a test that ran, or matches nothing in a full run.</summary>
	DisabledTests,

	/// <summary>No enabled test in a full run expects this ErrorMap code.</summary>
	ErrorMap
}

internal sealed record Problem(ProblemKind Kind, string Message);

/// <summary>
/// A category of ExpectedFailures with the failures that count in it, <paramref name="Tests" />.
/// <paramref name="Passed" /> holds the tests of an intermittent category that passed where no failure matched their entry, which would otherwise be stale.
/// </summary>
internal sealed record FailureGroup(FailureCategory Category, IReadOnlyList<string> Tests, IReadOnlyList<string> Passed);

internal sealed record DisabledGroup(DisabledPattern Pattern, IReadOnlyList<string> Tests);

/// <summary>A capability with the tests skipped for lacking it; <paramref name="Only" /> counts those that lack it alone, which would run once it is there.</summary>
internal sealed record SkipGroup(CapabilityInfo Capability, IReadOnlyList<string> Tests, int Only);

/// <summary>Tests that ran without the same bssl_shim check, for the same reason.</summary>
internal sealed record UncheckedGroup(Unchecked Check, IReadOnlyList<string> Tests);

/// <summary>Counts enabled tests that expect this ErrorMap code and the subset that pass.</summary>
internal sealed record ErrorMapUse(string Code, int Expecting, int Passing);

internal sealed record StaleEntry(string Category, string Entry, string Why);

/// <summary>The results of a run held against the protocol's configuration: what check reports and report writes.</summary>
internal sealed class Analysis
{
	/// <summary>The most tests a problem names before it says how many more there are.</summary>
	private const int NamesPerProblem = 5;

	private readonly List<Problem> _problems = [];

	private readonly IReadOnlyDictionary<string, CapabilityInfo> _catalog;

	private Analysis(BoringSslLock pin, RunInfo run, BogoConfig config, IReadOnlyDictionary<string, CapabilityInfo> catalog)
	{
		Pin = pin;
		Run = run;
		Config = config;
		this._catalog = catalog;
	}

	public BoringSslLock Pin { get; }

	public RunInfo Run { get; }

	public BogoConfig Config { get; }

	public IReadOnlyList<TestCase> Tests { get; private set; } = [];

	public IReadOnlyList<Problem> Problems => _problems;

	public IReadOnlyList<FailureGroup> Failures { get; private set; } = [];

	public IReadOnlyList<DisabledGroup> Disabled { get; private set; } = [];

	public IReadOnlyList<SkipGroup> Skips { get; private set; } = [];

	/// <summary>Skipped tests that -bogo-explain found nothing lacking for: the shim found it during the connection.</summary>
	public IReadOnlyList<string> SkippedWhileRunning { get; private set; } = [];

	public IReadOnlyList<ErrorMapUse> ErrorMap { get; private set; } = [];

	/// <summary>The checks that the shim left out of the tests that passed or failed, grouped by reason, most tests first.</summary>
	public IReadOnlyList<UncheckedGroup> Unchecked { get; private set; } = [];

	public IReadOnlyList<StaleEntry> Stale { get; private set; } = [];

	/// <summary>The reason check --fix cannot remove stale entries, or null if removal is allowed.</summary>
	/// <remarks>
	/// It needs a complete run of every test of the protocol at the pinned commit, with the shim and BoringSSL as they are.
	/// A partial run leaves entries unselected, and a diagnostic one changes what fails.
	/// Results of another commit describe other tests, so the entry of a test that the pinned commit added would go as not selected.
	/// An incomplete run, one whose passes listed no test, or one with tests that the -bogo-explain pass did not list says nothing of whether a test still fails.
	/// </remarks>
	public string? FixRefusal
	{
		get
		{
			if (_problems.Where(static problem => problem.Kind is ProblemKind.Run).Select(static problem => problem.Message).ToList() is { Count: > 0 } run)
			{
				return string.Join(" ", run);
			}

			if (!Run.IsFull)
			{
				return $"A partial run, of -test {Run.Selection}, cannot tell a stale expected failure.";
			}

			if (!Run.IsDiagnostic)
			{
				return null;
			}

			return Run.ShimExtraFlags.Length > 0
				? $"A diagnostic run, with -shim-extra-flags {Run.ShimExtraFlags}, cannot tell a stale expected failure."
				: "A diagnostic run, of a runner built with local changes of BoringSSL, cannot tell a stale expected failure; the report lists the changes.";
		}
	}

	public IEnumerable<CapabilityInfo> RuntimeCapabilities => _catalog.Values.Where(static capability => capability.AtRuntime);

	public int Count(Outcome outcome)
	{
		return Tests.Count(test => test.Outcome == outcome);
	}

	/// <summary>
	/// Analyzes <paramref name="explained" />, the results of the -bogo-explain pass, which lists every selected test, the disabled ones too, with <paramref name="results" />, the results of the run, which has no disabled tests.
	/// </summary>
	public static Analysis Create(BoringSslLock pin, RunInfo run, BogoConfig config, IReadOnlyDictionary<string, CapabilityInfo> catalog, IReadOnlyDictionary<string, RunnerResult> explained, IReadOnlyDictionary<string, RunnerResult> results)
	{
		Analysis analysis = new(pin, run, config, catalog);
		analysis.Tests = [.. explained.Keys.Order(StringComparer.Ordinal).Select(name => analysis.ToTestCase(name, explained[name], results.GetValueOrDefault(name)))];
		analysis.CheckRun(explained, results);
		analysis.CheckConfig();
		analysis.CheckExplanations();
		analysis.Failures = analysis.GroupFailures();
		analysis.Skips = analysis.GroupSkips();
		analysis.Disabled = analysis.GroupDisabled();
		analysis.ErrorMap = analysis.CheckErrorMap();
		analysis.Unchecked = analysis.GroupUnchecked();
		return analysis;
	}

	private TestCase ToTestCase(string name, RunnerResult explained, RunnerResult? result)
	{
		Outcome outcome = result?.Status switch
		{
			RunnerStatus.Pass => Outcome.Passed,
			RunnerStatus.Fail => Outcome.Failed,
			RunnerStatus.Skip => Outcome.Skipped,
			_ when Config.DisabledTests.Any(pattern => GoGlob.IsMatch(pattern.Pattern, name)) => Outcome.Disabled,
			_ => Outcome.NoResult
		};
		return new TestCase(name, outcome, result?.Error, RunnerOutput.ReadExplanation(explained.Error));
	}

	private void Add(ProblemKind kind, string message)
	{
		_problems.Add(new Problem(kind, message));
	}

	private void CheckRun(IReadOnlyDictionary<string, RunnerResult> explained, IReadOnlyDictionary<string, RunnerResult> results)
	{
		if (Run.Commit != Pin.Commit)
		{
			Add(ProblemKind.Run, $"The results are of BoringSSL {Run.Commit}, while the lock file pins {Pin.Commit}; run again.");
		}

		// The runner stops with "No tests run" and no results when it selects no test, but in a shard, where it writes empty results.
		if (explained.Count is 0)
		{
			Add(ProblemKind.Run, "The -bogo-explain pass listed no test, as a runner that ran a shard of the tests that holds none of those selected does: the results check nothing; run again.");
		}

		List<string> unlisted = [.. results.Keys.Where(name => !explained.ContainsKey(name)).Order(StringComparer.Ordinal)];
		if (unlisted.Count > 0)
		{
			Add(ProblemKind.Run, $"The run has tests that the -bogo-explain pass did not list: {Names(unlisted)}.");
		}

		List<string> withoutResult = [.. Tests.Where(static test => test.Outcome is Outcome.NoResult).Select(static test => test.Name)];
		if (withoutResult.Count > 0)
		{
			Add(ProblemKind.Run, $"The run has no result for {Names(withoutResult)}, which no pattern of DisabledTests matches: it is incomplete; run again.");
		}
	}

	private void CheckConfig()
	{
		foreach (string error in Config.Errors)
		{
			Add(ProblemKind.Config, error);
		}

		if (!Config.IsFormatted)
		{
			Add(ProblemKind.Config, "The file is not in the form that check --fix writes (indented by two spaces, with LF); the format command rewrites it.");
		}
	}

	private void CheckExplanations()
	{
		List<string> unexplained = [.. Tests.Where(static test => test.Explanation is null).Select(static test => test.Name)];
		if (unexplained.Count > 0)
		{
			Add(ProblemKind.Explanation, $"-bogo-explain wrote nothing that reads for {Names(unexplained)}; see explain.log.");
		}

		foreach (IGrouping<string, string> unknown in Tests.SelectMany(static test => (test.Explanation?.Missing ?? []).Select(missing => (missing.Capability, test.Name)))
			.Where(pair => !_catalog.ContainsKey(pair.Capability)).GroupBy(static pair => pair.Capability, static pair => pair.Name))
		{
			Add(ProblemKind.Explanation, $"-bogo-explain names the capability {unknown.Key}, which -bogo-capabilities does not list, for {Names([.. unknown.Distinct()])}.");
		}

		foreach (TestCase test in Tests)
		{
			if (test is { Outcome: Outcome.Passed or Outcome.Failed, Explanation.Missing: { Count: > 0 } missing })
			{
				string lacking = string.Join(", ", missing.Select(static item => $"{item.Capability} ({item.Detail})").Distinct());
				Add(ProblemKind.Explanation, $"{test.Name} {(test.Outcome is Outcome.Passed ? "passed" : "failed")}, but -bogo-explain says that it lacks {lacking}.");
			}
		}
	}

	private List<FailureGroup> GroupFailures()
	{
		List<TestCase> failed = [.. Tests.Where(static test => test.Outcome is Outcome.Failed)];
		Dictionary<string, List<FailureCategory>> matches = failed.ToDictionary(static test => test.Name, static _ => new List<FailureCategory>(), StringComparer.Ordinal);
		Dictionary<string, TestCase> byName = Tests.ToDictionary(static test => test.Name, StringComparer.Ordinal);
		List<StaleEntry> stale = [];
		Dictionary<string, List<string>> passed = new(StringComparer.Ordinal);
		foreach (FailureCategory category in Config.ExpectedFailures)
		{
			passed[category.Id] = [];
			foreach (string entry in category.Tests)
			{
				if (GoGlob.IsPattern(entry))
				{
					List<TestCase> matched = [.. failed.Where(test => GoGlob.IsMatch(entry, test.Name))];
					foreach (TestCase test in matched.Where(test => !matches[test.Name].Contains(category)))
					{
						matches[test.Name].Add(category);
					}

					List<string> passing = matched.Count is 0 && category.Intermittent
						? [.. Tests.Where(test => test.Outcome is Outcome.Passed && GoGlob.IsMatch(entry, test.Name)).Select(static test => test.Name)]
						: [];
					passed[category.Id].AddRange(passing);
					if (matched.Count is 0 && passing.Count is 0 && Run.IsFull)
					{
						stale.Add(new StaleEntry(category.Id, entry, "matches no failure"));
					}
				}
				else if (byName.TryGetValue(entry, out TestCase? test))
				{
					if (test.Outcome is Outcome.Failed)
					{
						if (!matches[test.Name].Contains(category))
						{
							matches[test.Name].Add(category);
						}
					}
					else if (test.Outcome is Outcome.Passed && category.Intermittent)
					{
						passed[category.Id].Add(test.Name);
					}
					else
					{
						stale.Add(new StaleEntry(category.Id, entry, Describe(test)));
					}
				}
				else if (Run.IsFull)
				{
					stale.Add(new StaleEntry(category.Id, entry, "is not a selected test"));
				}
			}
		}

		// CheckRun must record run problems before FixRefusal evaluates these results.
		string fix = FixRefusal is null ? "check --fix removes it" : "check --fix removes it only after a run of every test of the pinned commit, with the shim and BoringSSL as they are, as it refuses these results";
		foreach (StaleEntry entry in stale)
		{
			Add(ProblemKind.StaleExpectation, $"ExpectedFailures.{entry.Category}: {entry.Entry} {entry.Why}; {fix}.");
		}

		foreach (TestCase test in failed)
		{
			if (matches[test.Name] is [])
			{
				Add(ProblemKind.UnexpectedFailure, $"{test.Name} failed, and no category of ExpectedFailures lists it:\n{Excerpt(test.Error)}");
			}
			else if (matches[test.Name] is [var first, _, ..])
			{
				Add(ProblemKind.UnexpectedFailure, $"{test.Name} is in {string.Join(" and ", matches[test.Name].Select(static category => category.Id))} of ExpectedFailures; it counts in {first.Id}.");
			}
		}

		Stale = stale;
		return [.. Config.ExpectedFailures.Select(category => new FailureGroup(category, [.. failed.Where(test => matches[test.Name] is [var first, ..] && first == category).Select(static test => test.Name)], [.. passed[category.Id].Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal)]))];
	}

	private string Describe(TestCase test)
	{
		return test.Outcome switch
		{
			Outcome.Passed => "passes",
			Outcome.Skipped => $"is skipped ({string.Join(", ", (test.Explanation?.Missing ?? []).Select(static missing => missing.Capability).Distinct())})",
			Outcome.Disabled => "is disabled",
			Outcome.NoResult => "has no result",
			_ => "fails"
		};
	}

	private List<SkipGroup> GroupSkips()
	{
		Dictionary<string, List<string>> tests = new(StringComparer.Ordinal);
		Dictionary<string, int> only = new(StringComparer.Ordinal);
		Dictionary<(string Capability, string Detail), List<string>> defects = new();
		List<string> whileRunning = [];
		foreach (TestCase test in Tests.Where(static test => test.Outcome is Outcome.Skipped))
		{
			List<Missing> missing = [.. test.Explanation?.Missing ?? []];
			List<string> capabilities = [.. missing.Select(static item => item.Capability).Distinct()];
			if (capabilities.Count is 0)
			{
				whileRunning.Add(test.Name);
				continue;
			}

			foreach (string capability in capabilities)
			{
				tests.TryAdd(capability, []);
				tests[capability].Add(test.Name);
				only[capability] = only.GetValueOrDefault(capability) + (capabilities.Count is 1 ? 1 : 0);
			}

			foreach (Missing item in missing.Where(item => _catalog.GetValueOrDefault(item.Capability)?.IsProblem is true).Distinct())
			{
				defects.TryAdd((item.Capability, item.Detail), []);
				defects[(item.Capability, item.Detail)].Add(test.Name);
			}
		}

		foreach (((string capability, string detail), List<string> names) in defects)
		{
			Add(ProblemKind.Skip, $"{capability}: {detail} skips {Names(names)}. {_catalog[capability].Description}");
		}

		SkippedWhileRunning = whileRunning;
		return [.. tests.Where(pair => _catalog.ContainsKey(pair.Key)).Select(pair => new SkipGroup(_catalog[pair.Key], pair.Value, only[pair.Key]))
			.OrderByDescending(static group => group.Tests.Count).ThenBy(static group => group.Capability.Id, StringComparer.Ordinal)];
	}

	private List<UncheckedGroup> GroupUnchecked()
	{
		return [.. Tests.Where(static test => test.Outcome is Outcome.Passed or Outcome.Failed)
			.SelectMany(static test => (test.Explanation?.Unchecked ?? []).Distinct().Select(check => (Check: check, test.Name)))
			.GroupBy(static pair => pair.Check, static pair => pair.Name)
			.Select(static group => new UncheckedGroup(group.Key, [.. group]))
			.OrderByDescending(static group => group.Tests.Count).ThenBy(static group => group.Check.Check, StringComparer.Ordinal).ThenBy(static group => group.Check.Detail, StringComparer.Ordinal)];
	}

	private List<DisabledGroup> GroupDisabled()
	{
		List<DisabledGroup> groups = [];
		foreach (DisabledPattern pattern in Config.DisabledTests)
		{
			List<TestCase> matched = [.. Tests.Where(test => GoGlob.IsMatch(pattern.Pattern, test.Name))];
			if (matched.Count is 0 && Run.IsFull)
			{
				Add(ProblemKind.DisabledTests, $"{pattern.Pattern} matches no selected test.");
			}

			List<string> ran = [.. matched.Where(static test => test.Outcome is not Outcome.Disabled).Select(static test => test.Name)];
			if (ran.Count > 0)
			{
				Add(ProblemKind.DisabledTests, $"{pattern.Pattern} matches {Names(ran)}, which ran: the runner matches patterns otherwise than GoGlob.");
			}

			groups.Add(new DisabledGroup(pattern, [.. matched.Where(static test => test.Outcome is Outcome.Disabled).Select(static test => test.Name)]));
		}

		return groups;
	}

	private List<ErrorMapUse> CheckErrorMap()
	{
		List<ErrorMapUse> uses = [];
		foreach (string code in Config.ErrorMap)
		{
			List<TestCase> expecting = [.. Tests.Where(test => test.Outcome is not Outcome.Disabled && test.Explanation?.ExpectedError == code)];
			if (expecting.Count is 0 && Run.IsFull)
			{
				Add(ProblemKind.ErrorMap, $"No selected test expects {code}.");
			}

			uses.Add(new ErrorMapUse(code, expecting.Count, expecting.Count(static test => test.Outcome is Outcome.Passed)));
		}

		return uses;
	}

	/// <summary>The first lines of a runner's error, indented, for a problem.</summary>
	public static string Excerpt(string? error, int lines = 12)
	{
		if (string.IsNullOrWhiteSpace(error))
		{
			return "    (no error text)";
		}

		List<string> kept = [.. error.ReplaceLineEndings("\n").Split('\n').Select(static line => line.TrimEnd()).Where(static line => line.Length > 0 && line != "extra stderr:")];
		IEnumerable<string> shown = kept.Count > lines ? [.. kept.Take(lines), $"... {kept.Count - lines} more lines"] : kept;
		return string.Join('\n', shown.Select(static line => "    " + line.Replace('\t', ' ')));
	}

	private static string Names(IReadOnlyList<string> names)
	{
		string shown = string.Join(", ", names.Take(NamesPerProblem));
		return names.Count > NamesPerProblem ? $"{shown} and {names.Count - NamesPerProblem} more" : shown;
	}
}
