using System.Globalization;

namespace Bogo.Tests;

public class AnalysisTests
{
	private static readonly BoringSslLock Pin = new("https://boringssl.googlesource.com/boringssl", "main", new string('a', 40));

	private static readonly string OtherCommit = new('b', 40);

	private const string RefusedRemoval = "check --fix removes it only after a run of every test of the pinned commit, with the shim and BoringSSL as they are, as it refuses these results";

	private static readonly Dictionary<string, CapabilityInfo> Catalog = new(StringComparer.Ordinal)
	{
		["ocsp-stapling"] = new CapabilityInfo("ocsp-stapling", "OCSP stapling.", false, false),
		["alps"] = new CapabilityInfo("alps", "ALPS.", false, false),
		["update-timeout"] = new CapabilityInfo("update-timeout", "The runner's U command.", true, false),
		["unknown-flag"] = new CapabilityInfo("unknown-flag", "Declare it in ShimFlags.Table.", false, true)
	};

	private static RunInfo Run(string? selection = null, string? commit = null)
	{
		return new RunInfo(commit ?? Pin.Commit, "A commit", "go1.27.3", "10.0.403", "Test OS", DateTimeOffset.UnixEpoch, 1, selection ?? BogoProtocol.Dtls.DefaultSelection, "", []);
	}

	private static string Messages(Analysis analysis, ProblemKind kind)
	{
		return string.Join("\n", analysis.Problems.Where(problem => problem.Kind == kind).Select(static problem => problem.Message));
	}

	private static BogoConfig Fix(Analysis analysis)
	{
		return BogoConfig.Parse(analysis.Config.WithoutEntries(analysis.Stale.Select(static entry => (entry.Category, entry.Entry))));
	}

	[Test]
	public async Task ExpectedFailures_CoverEveryFailure()
	{
		Fixture fixture = new Fixture().Test("A", RunnerStatus.Pass).Test("B", RunnerStatus.Fail, "unexpected failure").Test("C1", RunnerStatus.Fail).Test("C2", RunnerStatus.Pass);

		Analysis analysis = fixture.Analyze("""{ "ExpectedFailures": { "timing": { "Kind": "bogo-specific", "Reason": "It waits.", "Tests": ["B", "C*"] } } }""");

		await Assert.That(analysis.Problems).IsEmpty();
		await Assert.That(string.Join(",", analysis.Failures.Single().Tests)).IsEqualTo("B,C1");
		await Assert.That(analysis.Count(Outcome.Passed)).IsEqualTo(2);
		await Assert.That(analysis.Count(Outcome.Failed)).IsEqualTo(2);
	}

	[Test]
	public async Task FailureThatNoCategoryLists_IsUnexpected()
	{
		Fixture fixture = new Fixture().Test("B", RunnerStatus.Fail, "unexpected failure\ngot:\n\tstderr:\n\t\tDTLS error: local alert decode_error\n\nextra stderr:\n");

		Analysis analysis = fixture.Analyze("{}");

		await Assert.That(Messages(analysis, ProblemKind.UnexpectedFailure)).IsEqualTo("""
			B failed, and no category of ExpectedFailures lists it:
			    unexpected failure
			    got:
			     stderr:
			      DTLS error: local alert decode_error
			""".ReplaceLineEndings("\n"));
	}

	[Test]
	public async Task EntriesThatNoFailureMatches_AreStale_AndFixRemovesThem()
	{
		Fixture fixture = new Fixture().Test("A", RunnerStatus.Pass).Test("B", RunnerStatus.Fail).Test("S", RunnerStatus.Skip, missing: [("ocsp-stapling", "-enable-ocsp-stapling")]);

		Analysis analysis = fixture.Analyze("""
			{
			  "ExpectedFailures": {
			    "timing": { "Kind": "bogo-specific", "Reason": "It waits.", "Tests": ["A", "B", "S", "Gone"] },
			    "alert": { "Kind": "bogo-specific", "Reason": "It alerts.", "Tests": ["Z-*"] }
			  }
			}
			""");

		await Assert.That(Messages(analysis, ProblemKind.StaleExpectation)).IsEqualTo("""
			ExpectedFailures.timing: A passes; check --fix removes it.
			ExpectedFailures.timing: S is skipped (ocsp-stapling); check --fix removes it.
			ExpectedFailures.timing: Gone is not a selected test; check --fix removes it.
			ExpectedFailures.alert: Z-* matches no failure; check --fix removes it.
			""".ReplaceLineEndings("\n"));
		BogoConfig fixedConfig = Fix(analysis);
		await Assert.That(string.Join(";", fixedConfig.ExpectedFailures.Select(static category => $"{category.Id}={string.Join(",", category.Tests)}"))).IsEqualTo("timing=B");
		await Assert.That(fixture.Analyze(fixedConfig.Format()).Problems).IsEmpty();
	}

	[Test]
	public async Task IntermittentEntries_ThatPass_AreNotStale_AndFixKeepsThem()
	{
		Fixture fixture = new Fixture().Test("A", RunnerStatus.Pass).Test("G-1", RunnerStatus.Pass).Test("S", RunnerStatus.Skip, missing: [("ocsp-stapling", "-enable-ocsp-stapling")]);

		Analysis analysis = fixture.Analyze("""
			{
			  "ExpectedFailures": {
			    "timing": { "Kind": "bogo-specific", "Intermittent": true, "Reason": "It races.", "Tests": ["A", "G-*", "S", "Gone", "Z-*"] }
			  }
			}
			""");

		// An intermittent category explains a pass, but not a skip or an entry that matches no selected test.
		await Assert.That(Messages(analysis, ProblemKind.StaleExpectation)).IsEqualTo("""
			ExpectedFailures.timing: S is skipped (ocsp-stapling); check --fix removes it.
			ExpectedFailures.timing: Gone is not a selected test; check --fix removes it.
			ExpectedFailures.timing: Z-* matches no failure; check --fix removes it.
			""".ReplaceLineEndings("\n"));
		await Assert.That(string.Join(",", analysis.Failures.Single().Passed)).IsEqualTo("A,G-1");
		await Assert.That(analysis.Failures.Single().Tests).IsEmpty();
		BogoConfig fixedConfig = Fix(analysis);
		await Assert.That(string.Join(",", fixedConfig.ExpectedFailures.Single().Tests)).IsEqualTo("A,G-*");
		await Assert.That(fixedConfig.ExpectedFailures.Single().Intermittent).IsTrue();
		await Assert.That(fixture.Analyze(fixedConfig.Format()).Problems).IsEmpty();
	}

	[Test]
	public async Task IntermittentEntries_ThatFail_AreCheckedAsOthers()
	{
		Fixture fixture = new Fixture().Test("A", RunnerStatus.Fail).Test("B", RunnerStatus.Fail).Test("C", RunnerStatus.Fail).Test("G-1", RunnerStatus.Fail).Test("G-2", RunnerStatus.Pass);

		Analysis analysis = fixture.Analyze("""
			{
			  "ExpectedFailures": {
			    "timing": { "Kind": "bogo-specific", "Intermittent": true, "Reason": "It races.", "Tests": ["A", "B", "G-*"] },
			    "alert": { "Kind": "bogo-specific", "Reason": "It alerts.", "Tests": ["B"] }
			  }
			}
			""");

		// G-* matches the failure of G-1, so the pass of G-2 is no intermittent pass.
		await Assert.That(Messages(analysis, ProblemKind.UnexpectedFailure)).StartsWith("""
			B is in timing and alert of ExpectedFailures; it counts in timing.
			C failed, and no category of ExpectedFailures lists it:
			""".ReplaceLineEndings("\n"));
		await Assert.That(string.Join(",", analysis.Failures[0].Tests)).IsEqualTo("A,B,G-1");
		await Assert.That(analysis.Failures[0].Passed).IsEmpty();
		await Assert.That(Messages(analysis, ProblemKind.StaleExpectation)).IsEmpty();
	}

	[Test]
	public async Task FailureInTwoCategories_CountsInTheFirst()
	{
		Fixture fixture = new Fixture().Test("B", RunnerStatus.Fail);

		Analysis analysis = fixture.Analyze("""
			{
			  "ExpectedFailures": {
			    "first": { "Kind": "bogo-specific", "Reason": "One.", "Tests": ["B"] },
			    "second": { "Kind": "bogo-specific", "Reason": "Two.", "Tests": ["B*"] }
			  }
			}
			""");

		await Assert.That(Messages(analysis, ProblemKind.UnexpectedFailure)).IsEqualTo("B is in first and second of ExpectedFailures; it counts in first.");
		await Assert.That(analysis.Failures[0].Tests).HasSingleItem();
		await Assert.That(analysis.Failures[1].Tests).IsEmpty();
	}

	[Test]
	public async Task Skips_AreCountedByCapability()
	{
		Fixture fixture = new Fixture()
			.Test("S1", RunnerStatus.Skip, missing: [("ocsp-stapling", "-enable-ocsp-stapling"), ("ocsp-stapling", "-ocsp-response")])
			.Test("S2", RunnerStatus.Skip, missing: [("ocsp-stapling", "-ocsp-response"), ("alps", "-application-settings")])
			.Test("S3", RunnerStatus.Skip)
			.Test("S4", RunnerStatus.Skip, missing: [("unknown-flag", "-foo")]);

		Analysis analysis = fixture.Analyze("{}");

		await Assert.That(string.Join(";", analysis.Skips.Select(static group => $"{group.Capability.Id}={group.Tests.Count}/{group.Only}"))).IsEqualTo("ocsp-stapling=2/1;alps=1/0;unknown-flag=1/1");
		await Assert.That(string.Join(",", analysis.SkippedWhileRunning)).IsEqualTo("S3");
		await Assert.That(Messages(analysis, ProblemKind.Skip)).IsEqualTo("unknown-flag: -foo skips S4. Declare it in ShimFlags.Table.");
	}

	[Test]
	public async Task DisabledTests_ThatMatchNothing_AreProblems()
	{
		Fixture fixture = new Fixture().Test("D-1", null).Test("A", RunnerStatus.Pass);

		Analysis analysis = fixture.Analyze("""{ "DisabledTests": { "D-*": "Not implemented.", "Gone-*": "Removed upstream." } }""");

		await Assert.That(Messages(analysis, ProblemKind.DisabledTests)).IsEqualTo("Gone-* matches no selected test.");
		await Assert.That(string.Join(",", analysis.Disabled[0].Tests)).IsEqualTo("D-1");
		await Assert.That(analysis.Count(Outcome.Disabled)).IsEqualTo(1);
	}

	[Test]
	public async Task TestsWithoutAResult_ThatNoPatternDisables_MakeTheRunIncomplete_SoThatFixRefusesIt()
	{
		Fixture fixture = new Fixture().Test("D-1", null).Test("E", null).Test("A", RunnerStatus.Pass);

		Analysis analysis = fixture.Analyze("""
			{
			  "DisabledTests": { "D-*": "Not implemented." },
			  "ExpectedFailures": { "timing": { "Kind": "bogo-specific", "Reason": "It waits.", "Tests": ["E"] } }
			}
			""");

		const string incomplete = "The run has no result for E, which no pattern of DisabledTests matches: it is incomplete; run again.";
		await Assert.That(Messages(analysis, ProblemKind.Run)).IsEqualTo(incomplete);
		await Assert.That(analysis.FixRefusal).IsEqualTo(incomplete);
		await Assert.That(Messages(analysis, ProblemKind.DisabledTests)).IsEmpty();
		await Assert.That(Messages(analysis, ProblemKind.StaleExpectation)).IsEqualTo($"ExpectedFailures.timing: E has no result; {RefusedRemoval}.");
		await Assert.That(analysis.Count(Outcome.Disabled)).IsEqualTo(1);
		await Assert.That(analysis.Count(Outcome.NoResult)).IsEqualTo(1);
	}

	[Test]
	public async Task ErrorMap_CodeThatNoRunningTestExpects_IsAProblem()
	{
		Fixture fixture = new Fixture().Test("T1", RunnerStatus.Pass, expected: ":A:").Test("T2", RunnerStatus.Fail, expected: ":A:").Test("D-1", null, expected: ":B:");

		Analysis analysis = fixture.Analyze("""
			{
			  "DisabledTests": { "D-*": "Not implemented." },
			  "ExpectedFailures": { "alert": { "Kind": "bogo-specific", "Reason": "It alerts.", "Tests": ["T2"] } },
			  "ErrorMap": { ":A:": ["local alert decode_error"], ":B:": ["local alert handshake_failure"] }
			}
			""");

		await Assert.That(Messages(analysis, ProblemKind.ErrorMap)).IsEqualTo("No selected test expects :B:.");
		await Assert.That(string.Join(";", analysis.ErrorMap.Select(static use => $"{use.Code}={use.Expecting}/{use.Passing}"))).IsEqualTo(":A:=2/1;:B:=0/0");
	}

	[Test]
	public async Task PartialRun_DoesNotReportWhatItDidNotSelect()
	{
		Fixture fixture = new Fixture().Test("B", RunnerStatus.Fail);

		Analysis analysis = fixture.Analyze("""
			{
			  "DisabledTests": { "Gone-*": "Removed upstream." },
			  "ExpectedFailures": { "timing": { "Kind": "bogo-specific", "Reason": "It waits.", "Tests": ["B", "Other", "Q-*"] } },
			  "ErrorMap": { ":B:": ["local alert decode_error"] }
			}
			""", Run(selection: "B"));

		await Assert.That(analysis.Problems).IsEmpty();
		await Assert.That(analysis.Run.IsFull).IsFalse();
	}

	[Test]
	public async Task RunOfAnotherCommit_IsAProblem_SoThatFixRefusesIt_AndItsStaleEntriesPromiseNoRemoval()
	{
		Fixture fixture = new Fixture().Test("A", RunnerStatus.Pass);

		Analysis analysis = fixture.Analyze("""{ "ExpectedFailures": { "timing": { "Kind": "bogo-specific", "Reason": "It waits.", "Tests": ["A"] } } }""", Run(commit: OtherCommit));

		string otherCommit = $"The results are of BoringSSL {OtherCommit}, while the lock file pins {Pin.Commit}; run again.";
		await Assert.That(Messages(analysis, ProblemKind.Run)).IsEqualTo(otherCommit);
		await Assert.That(analysis.FixRefusal).IsEqualTo(otherCommit);
		await Assert.That(Messages(analysis, ProblemKind.StaleExpectation)).IsEqualTo($"ExpectedFailures.timing: A passes; {RefusedRemoval}.");
	}

	[Test]
	public async Task RunWhosePassesListedNoTest_IsAProblem_SoThatFixRefusesIt()
	{
		// An empty shard can leave both passes without results.
		Analysis analysis = new Fixture().Analyze("""{ "ExpectedFailures": { "timing": { "Kind": "bogo-specific", "Reason": "It waits.", "Tests": ["Elsewhere"] } } }""");

		const string empty = "The -bogo-explain pass listed no test, as a runner that ran a shard of the tests that holds none of those selected does: the results check nothing; run again.";
		await Assert.That(Messages(analysis, ProblemKind.Run)).IsEqualTo(empty);
		await Assert.That(analysis.FixRefusal).IsEqualTo(empty);
	}

	[Test]
	[Arguments(null, "", false, null)]
	[Arguments("A", "", false, "A partial run, of -test A, cannot tell a stale expected failure.")]
	[Arguments(null, "-one-record-per-datagram", false, "A diagnostic run, with -shim-extra-flags -one-record-per-datagram, cannot tell a stale expected failure.")]
	[Arguments(null, "", true, "A diagnostic run, of a runner built with local changes of BoringSSL, cannot tell a stale expected failure; the report lists the changes.")]
	public async Task FixRefusal_SaysWhetherTheRunIsPartialOrDiagnostic(string? selection, string shimExtraFlags, bool localChanges, string? refusal)
	{
		RunInfo run = Run(selection) with { ShimExtraFlags = shimExtraFlags, LocalChanges = localChanges ? [" M go.mod"] : [] };

		Analysis analysis = new Fixture().Test("A", RunnerStatus.Pass).Analyze("{}", run);

		await Assert.That(analysis.FixRefusal).IsEqualTo(refusal);
	}

	[Test]
	public async Task Report_OfARunOfLocalChangesOfBoringSsl_ListsThem()
	{
		RunInfo run = Run() with { LocalChanges = [" M ssl/test/runner/runner.go", "?? ssl/test/runner/extra.go"] };

		string report = MarkdownReport.Write(new Fixture().Test("A", RunnerStatus.Pass).Analyze("{}", run));

		await Assert.That(report).Contains("**Diagnostic run** of a runner built with local changes of BoringSSL, which git status lists as follows: the results may differ from those of the commit.\n\n```text\n M ssl/test/runner/runner.go\n?? ssl/test/runner/extra.go\n```\n");
	}

	[Test]
	public async Task RunInfo_KeepsTheLocalChanges_AndReadsNoneFromAnOlderRun()
	{
		string path = Path.GetTempFileName();
		try
		{
			(Run() with { LocalChanges = [" M go.mod", "?? extra.go"] }).Write(path);

			await Assert.That(string.Join("|", RunInfo.Read(path).LocalChanges)).IsEqualTo(" M go.mod|?? extra.go");

			Run().Write(path);
			string older = (await File.ReadAllTextAsync(path)).Replace("\"localChanges\": [],", "", StringComparison.Ordinal);
			await Assert.That(older).DoesNotContain("localChanges");
			await File.WriteAllTextAsync(path, older);

			await Assert.That(RunInfo.Read(path).LocalChanges).IsEmpty();
		}
		finally
		{
			File.Delete(path);
		}
	}

	[Test]
	public async Task Explanations_ThatAreMissingUnknownOrContradicted_AreProblems()
	{
		Fixture fixture = new Fixture().Test("Ran", RunnerStatus.Pass, missing: [("alps", "-application-settings")]).Test("Odd", RunnerStatus.Skip, missing: [("teleportation", "-beam")]);
		fixture.Explained["Crashed"] = new RunnerResult(RunnerStatus.Fail, "unexpected failure\ngot:\n\tstderr:\n\t\tUnhandled exception\n");
		fixture.Results["Crashed"] = new RunnerResult(RunnerStatus.Pass, null);
		fixture.Results["Unlisted"] = new RunnerResult(RunnerStatus.Pass, null);

		Analysis analysis = fixture.Analyze("{}");

		await Assert.That(Messages(analysis, ProblemKind.Explanation)).IsEqualTo("""
			-bogo-explain wrote nothing that reads for Crashed; see explain.log.
			-bogo-explain names the capability teleportation, which -bogo-capabilities does not list, for Odd.
			Ran passed, but -bogo-explain says that it lacks alps (-application-settings).
			""".ReplaceLineEndings("\n"));
		await Assert.That(Messages(analysis, ProblemKind.Run)).IsEqualTo("The run has tests that the -bogo-explain pass did not list: Unlisted.");
		await Assert.That(analysis.FixRefusal).IsEqualTo("The run has tests that the -bogo-explain pass did not list: Unlisted.");
	}

	[Test]
	public async Task Config_ThatIsMalformedOrNotFormatted_IsAProblem()
	{
		Analysis analysis = new Fixture().AnalyzeAsIs("""{"ExpectedFailures": {"x": {"Kind": "flaky", "Reason": "R.", "Tests": ["A"]}}}""");

		await Assert.That(Messages(analysis, ProblemKind.Config)).IsEqualTo("""
			ExpectedFailures.x: Kind is one of bug, unimplemented, runner-bug, bogo-specific.
			The file is not in the form that check --fix writes (indented by two spaces, with LF); the format command rewrites it.
			""".ReplaceLineEndings("\n"));
	}

	[Test]
	public async Task Report_ShowsTheCountsProblemsAndReasons()
	{
		Fixture fixture = new Fixture().Test("A", RunnerStatus.Pass).Test("B", RunnerStatus.Fail).Test("C", RunnerStatus.Fail).Test("S", RunnerStatus.Skip, missing: [("ocsp-stapling", "-enable-ocsp-stapling")]);
		Analysis analysis = fixture.Analyze("""{ "ExpectedFailures": { "timing": { "Kind": "bogo-specific", "Requirements": ["9147-5.8.2-7"], "Reason": "It waits.", "Tests": ["B"] } } }""");

		string report = MarkdownReport.Write(analysis);

		await Assert.That(report).Contains("| 4 | 1 | 2 | 1 | 0 | 0 |\n");
		await Assert.That(report).Contains("### timing (1, bogo-specific)\n\nRequirements: 9147-5.8.2-7\n\nIt waits.\n\n- `B`\n");
		await Assert.That(report).Contains("## Problems (1)\n\n```text\n== Unexpected failures: 1 problem\n  C failed");
		await Assert.That(report).Contains("| `ocsp-stapling` | 1 | 1 | OCSP stapling. |\n");
	}

	[Test]
	public async Task Report_ShowsTheIntermittentTestsThatPassed()
	{
		Fixture fixture = new Fixture().Test("A", RunnerStatus.Pass).Test("B", RunnerStatus.Fail).Test("C", RunnerStatus.Fail);
		Analysis analysis = fixture.Analyze("""
			{
			  "ExpectedFailures": {
			    "timing": { "Kind": "bogo-specific", "Intermittent": true, "Reason": "It races.", "Tests": ["A", "B"] },
			    "alert": { "Kind": "bogo-specific", "Reason": "It alerts.", "Tests": ["C"] }
			  }
			}
			""");

		string report = MarkdownReport.Write(analysis);

		await Assert.That(analysis.Problems).IsEmpty();
		await Assert.That(report).Contains("### timing (1, bogo-specific, intermittent)\n\nIt races.\n\n- `B`\n\nPassed this time (1):\n\n- `A`\n\n");
		await Assert.That(report).Contains("### alert (1, bogo-specific)\n\nIt alerts.\n\n- `C`\n\n");
	}

	[Test]
	public async Task Report_CountsEachOutcome_SoThatTheCountsAddUpToTheTestsSelected()
	{
		// E1 and E2 have no result, as when the runner stops before them.
		Fixture fixture = new Fixture().Test("A1", RunnerStatus.Pass).Test("A2", RunnerStatus.Pass).Test("B", RunnerStatus.Fail).Test("S", RunnerStatus.Skip, missing: [("ocsp-stapling", "-enable-ocsp-stapling")])
			.Test("D", null).Test("E1", null).Test("E2", null);
		Analysis analysis = fixture.Analyze("""{ "ExpectedFailures": { "timing": { "Kind": "bogo-specific", "Reason": "It waits.", "Tests": ["B"] } }, "DisabledTests": { "D": "Off." } }""");

		string[] table = [.. MarkdownReport.Write(analysis).Split('\n').SkipWhile(static line => !line.StartsWith("| Selected ", StringComparison.Ordinal)).Take(3)];
		int[] counts = [.. table[2].Split('|', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Select(static cell => int.Parse(cell, CultureInfo.InvariantCulture))];

		await Assert.That(table[0]).IsEqualTo("| Selected | Passed | Failed | Skipped (89) | Disabled | No result |");
		await Assert.That(table[2]).IsEqualTo("| 7 | 2 | 1 | 1 | 1 | 2 |");
		await Assert.That(counts[1..].Sum()).IsEqualTo(counts[0]);
	}

	[Test]
	public async Task Report_ListsTheChecksLeftOutOfTheTestsThatRan()
	{
		(string Check, string Detail)[] noName = [("new-session", "No name.")];
		Fixture fixture = new Fixture().Test("A", RunnerStatus.Pass, leftOut: noName).Test("B", RunnerStatus.Fail, leftOut: noName).Test("C", RunnerStatus.Pass)
			.Test("S", RunnerStatus.Skip, missing: [("ocsp-stapling", "-enable-ocsp-stapling")], leftOut: noName).Test("D", null, leftOut: noName);
		Analysis analysis = fixture.Analyze("""{ "ExpectedFailures": { "timing": { "Kind": "bogo-specific", "Reason": "It waits.", "Tests": ["B"] } }, "DisabledTests": { "D": "Off." } }""");

		string report = MarkdownReport.Write(analysis);

		// A skipped or disabled test runs no check, so only the tests that passed or failed count.
		await Assert.That(analysis.Problems).IsEmpty();
		await Assert.That(string.Join(" ", analysis.Unchecked.Single().Tests)).IsEqualTo("A B");
		await Assert.That(report).Contains("## Unchecked (2)\n");
		await Assert.That(report).Contains("| `new-session` | 2 | No name. |\n");
		await Assert.That(report).Contains("<details><summary><code>new-session</code> (2)</summary>\n\n- `A`\n- `B`\n");
	}

	/// <summary>The results of the two passes for made-up tests.</summary>
	private sealed class Fixture
	{
		public Dictionary<string, RunnerResult> Explained { get; } = new(StringComparer.Ordinal);

		public Dictionary<string, RunnerResult> Results { get; } = new(StringComparer.Ordinal);

		/// <param name="name">The test, which the -bogo-explain pass lists as failed, with the shim's findings.</param>
		/// <param name="status">The run's result; null for a test that the run does not list, such as a disabled one.</param>
		/// <param name="error">The runner's error text with <paramref name="status" />.</param>
		/// <param name="expected">The error code that the test expects, as the -bogo-explain pass shows it.</param>
		/// <param name="missing">Missing capabilities reported by the explanation pass.</param>
		/// <param name="leftOut">Omitted checks reported by the explanation pass.</param>
		public Fixture Test(string name, RunnerStatus? status, string? error = null, string? expected = null, (string Capability, string Detail)[]? missing = null, (string Check, string Detail)[]? leftOut = null)
		{
			string want = expected is null ? "" : $"want:\n\tlocal: \"\"\n\tremote: \"{expected}\" mapped to one of:\n\t\tlocal alert decode_error\n\n";
			string items = string.Join(",", (missing ?? []).Select(static item => $"{{\"capability\":\"{item.Capability}\",\"detail\":\"{item.Detail}\"}}"));
			string checks = string.Join(",", (leftOut ?? []).Select(static item => $"{{\"check\":\"{item.Check}\",\"detail\":\"{item.Detail}\"}}"));
			Explained[name] = new RunnerResult(RunnerStatus.Fail, $"unexpected error\ngot:\n\tstderr:\n\t\t\n{want}extra stderr:\nBOGO-EXPLAIN {{\"missing\":[{items}],\"unchecked\":[{checks}]}}\n");
			if (status is { } value)
			{
				Results[name] = new RunnerResult(value, error);
			}

			return this;
		}

		/// <summary>Analyzes the configuration in canonical form, so that only the problem under test is reported.</summary>
		public Analysis Analyze(string config, RunInfo? run = null)
		{
			return AnalyzeAsIs(BogoConfig.Parse(config).Format(), run);
		}

		public Analysis AnalyzeAsIs(string config, RunInfo? run = null)
		{
			return Analysis.Create(Pin, run ?? Run(), BogoConfig.Parse(config), Catalog, Explained, Results);
		}
	}
}
