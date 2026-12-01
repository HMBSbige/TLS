using System.Diagnostics;
using System.Globalization;
using System.Text;

namespace Bogo;

/// <summary>Writes the problems for the console and the report, grouped by kind, each kind with its count.</summary>
internal static class ProblemText
{
	public static string Format(IReadOnlyList<Problem> problems)
	{
		StringBuilder text = new();
		foreach (IGrouping<ProblemKind, Problem> group in problems.GroupBy(static problem => problem.Kind).OrderBy(static group => group.Key))
		{
			text.Append(CultureInfo.InvariantCulture, $"== {Name(group.Key)}: {Count(group.Count(), "problem")}\n");
			foreach (Problem problem in group)
			{
				text.Append(CultureInfo.InvariantCulture, $"  {problem.Message.ReplaceLineEndings("\n  ")}\n");
			}
		}

		return text.ToString();
	}

	public static string Count(int count, string noun, string? plural = null)
	{
		return $"{count} {(count is 1 ? noun : plural ?? noun + "s")}";
	}

	private static string Name(ProblemKind kind)
	{
		return kind switch
		{
			ProblemKind.Run => "Run",
			ProblemKind.Config => "Shim config",
			ProblemKind.Explanation => "Explanations",
			ProblemKind.UnexpectedFailure => "Unexpected failures",
			ProblemKind.StaleExpectation => "Stale expected failures",
			ProblemKind.Skip => "Skips",
			ProblemKind.DisabledTests => "DisabledTests",
			ProblemKind.ErrorMap => "ErrorMap",
			_ => kind.ToString()
		};
	}
}

/// <summary>Names the outcomes in the counts of the console and the report, which give every outcome, so that they add up to the tests selected.</summary>
internal static class OutcomeText
{
	public static IReadOnlyList<Outcome> All { get; } = Enum.GetValues<Outcome>();

	/// <summary>The console's counts: the tests selected, then the count of each outcome.</summary>
	public static string Line(Analysis analysis)
	{
		return $"Selected {analysis.Tests.Count}: {string.Join(", ", All.Select(outcome => $"{analysis.Count(outcome)} {Words(outcome)}"))}.";
	}

	/// <summary>The heading of the outcome's column in the report's table.</summary>
	public static string Heading(Outcome outcome)
	{
		return outcome switch
		{
			Outcome.Passed => "Passed",
			Outcome.Failed => "Failed",
			Outcome.Skipped => "Skipped (89)",
			Outcome.Disabled => "Disabled",
			Outcome.NoResult => "No result",
			_ => throw new UnreachableException()
		};
	}

	private static string Words(Outcome outcome)
	{
		return outcome switch
		{
			Outcome.Passed => "passed",
			Outcome.Failed => "failed",
			Outcome.Skipped => "skipped (89)",
			Outcome.Disabled => "disabled",
			Outcome.NoResult => "without a result",
			_ => throw new UnreachableException()
		};
	}
}

/// <summary>
/// Writes report.md: the counts, the problems, the failures, skips and disabled tests with their reasons, the checks that the shim left out of the tests that ran, and the uses of ErrorMap.
/// </summary>
internal static class MarkdownReport
{
	public static string Write(Analysis analysis)
	{
		StringBuilder text = new();
		RunInfo run = analysis.Run;
		text.Append(CultureInfo.InvariantCulture, $"# BoGo results: {BogoProtocol.Parse(run.Protocol).Tests}\n\n");
		text.Append(CultureInfo.InvariantCulture, $"BoringSSL {CommitLink(analysis.Pin, run.Commit)} (\"{Escape(run.Subject)}\"), {run.GoVersion}, .NET SDK {run.DotnetVersion}, {Escape(run.Os)}; started {run.Started.UtcDateTime:yyyy-MM-dd HH:mm} UTC, {run.Seconds:0} s.\n\n");
		if (!run.IsFull)
		{
			text.Append(CultureInfo.InvariantCulture, $"**Partial run** of `-test {run.Selection}`: what selects no test is not checked.\n\n");
		}

		if (run.ShimExtraFlags.Length > 0)
		{
			text.Append(CultureInfo.InvariantCulture, $"**Diagnostic run** with `-shim-extra-flags {run.ShimExtraFlags}`: the results differ from what the expected failures describe.\n\n");
		}

		if (run.LocalChanges.Count > 0)
		{
			text.Append("**Diagnostic run** of a runner built with local changes of BoringSSL, which git status lists as follows: the results may differ from those of the commit.\n\n```text\n");
			text.AppendJoin('\n', run.LocalChanges);
			text.Append("\n```\n\n");
		}

		text.Append(CultureInfo.InvariantCulture, $"| Selected | {string.Join(" | ", OutcomeText.All.Select(OutcomeText.Heading))} |\n");
		text.Append(CultureInfo.InvariantCulture, $"| --- |{string.Concat(OutcomeText.All.Select(static _ => " --- |"))}\n");
		text.Append(CultureInfo.InvariantCulture, $"| {analysis.Tests.Count} | {string.Join(" | ", OutcomeText.All.Select(analysis.Count))} |\n\n");
		WriteProblems(text, analysis);
		WriteFailures(text, analysis);
		WriteSkips(text, analysis);
		WriteUnchecked(text, analysis);
		WriteDisabled(text, analysis);
		WriteErrorMap(text, analysis);
		return text.ToString();
	}

	private static void WriteProblems(StringBuilder text, Analysis analysis)
	{
		if (analysis.Problems.Count is 0)
		{
			text.Append("No problems: every failure is an expected one, and the expected failures, DisabledTests and ErrorMap are up to date.\n\n");
			return;
		}

		text.Append(CultureInfo.InvariantCulture, $"## Problems ({analysis.Problems.Count})\n\n```text\n{ProblemText.Format(analysis.Problems)}```\n\n");
	}

	private static void WriteFailures(StringBuilder text, Analysis analysis)
	{
		text.Append(CultureInfo.InvariantCulture, $"## Failures ({analysis.Count(Outcome.Failed)})\n\n");
		text.Append(CultureInfo.InvariantCulture, $"Each category of `ExpectedFailures` in `tests/Tls.BogoShim/{BogoProtocol.Parse(analysis.Run.Protocol).ConfigFile}` gives the reason why its tests fail. The tests of an intermittent category, whose outcome depends on timing, may also pass; the category lists those that did.\n\n");
		text.Append("| Kind | Tests | Meaning |\n| --- | --- | --- |\n");
		foreach ((string kind, string meaning) in BogoConfig.Kinds)
		{
			int count = analysis.Failures.Where(group => group.Category.Kind == kind).Sum(static group => group.Tests.Count);
			text.Append(CultureInfo.InvariantCulture, $"| {kind} | {count} | {meaning} |\n");
		}

		text.Append('\n');
		foreach ((string kind, _) in BogoConfig.Kinds)
		{
			foreach (FailureGroup group in analysis.Failures.Where(group => group.Category.Kind == kind))
			{
				FailureCategory category = group.Category;
				text.Append(CultureInfo.InvariantCulture, $"### {category.Id} ({group.Tests.Count}, {kind}{(category.Intermittent ? ", intermittent" : "")})\n\n");
				if (category.Requirements.Count > 0)
				{
					text.Append(CultureInfo.InvariantCulture, $"Requirements: {string.Join(", ", category.Requirements)}\n\n");
				}

				text.Append(CultureInfo.InvariantCulture, $"{category.Reason}\n\n");
				foreach (string test in group.Tests)
				{
					text.Append(CultureInfo.InvariantCulture, $"- `{test}`\n");
				}

				if (group.Passed.Count > 0)
				{
					text.Append(CultureInfo.InvariantCulture, $"{(group.Tests.Count > 0 ? "\n" : "")}Passed this time ({group.Passed.Count}):\n\n");
					foreach (string test in group.Passed)
					{
						text.Append(CultureInfo.InvariantCulture, $"- `{test}`\n");
					}
				}

				text.Append('\n');
			}
		}
	}

	private static void WriteSkips(StringBuilder text, Analysis analysis)
	{
		text.Append(CultureInfo.InvariantCulture, $"## Skipped ({analysis.Count(Outcome.Skipped)})\n\n");
		text.Append("The shim exits with 89 for a test that needs what the library or the shim lacks. A test can lack several capabilities; \"Only this\" counts the tests that lack nothing else that -bogo-explain sees, which checks the configuration only when every flag is supported, so a test that lacks a flag may lack more.\n\n");
		text.Append("| Capability | Tests | Only this | Why |\n| --- | --- | --- | --- |\n");
		foreach (SkipGroup group in analysis.Skips)
		{
			text.Append(CultureInfo.InvariantCulture, $"| `{group.Capability.Id}` | {group.Tests.Count} | {group.Only} | {Escape(group.Capability.Description)} |\n");
		}

		if (analysis.SkippedWhileRunning.Count > 0)
		{
			string capabilities = string.Join(", ", analysis.RuntimeCapabilities.Select(static capability => $"`{capability.Id}`"));
			text.Append(CultureInfo.InvariantCulture, $"| During the connection | {analysis.SkippedWhileRunning.Count} | | The shim found it from a message of the runner, which -bogo-explain does not see: {capabilities}. |\n");
		}

		text.Append('\n');
		foreach (SkipGroup group in analysis.Skips)
		{
			AppendDetails(text, $"<code>{group.Capability.Id}</code> ({group.Tests.Count})", group.Tests);
		}

		if (analysis.SkippedWhileRunning.Count > 0)
		{
			AppendDetails(text, $"During the connection ({analysis.SkippedWhileRunning.Count})", analysis.SkippedWhileRunning);
		}
	}

	private static void WriteUnchecked(StringBuilder text, Analysis analysis)
	{
		text.Append(CultureInfo.InvariantCulture, $"## Unchecked ({analysis.Unchecked.SelectMany(static group => group.Tests).Distinct(StringComparer.Ordinal).Count()})\n\n");
		text.Append("The tests that ran without a check that bssl_shim makes, which the shim leaves out where the library keeps nothing for it to check in the test's configuration; each passed or failed by its other checks.\n\n");
		text.Append("| Check | Tests | Why |\n| --- | --- | --- |\n");
		foreach (UncheckedGroup group in analysis.Unchecked)
		{
			text.Append(CultureInfo.InvariantCulture, $"| `{group.Check.Check}` | {group.Tests.Count} | {Escape(group.Check.Detail)} |\n");
		}

		text.Append('\n');
		foreach (UncheckedGroup group in analysis.Unchecked)
		{
			AppendDetails(text, $"<code>{group.Check.Check}</code> ({group.Tests.Count})", group.Tests);
		}
	}

	private static void WriteDisabled(StringBuilder text, Analysis analysis)
	{
		text.Append(CultureInfo.InvariantCulture, $"## Disabled ({analysis.Count(Outcome.Disabled)})\n\n");
		text.Append("The runner does not run the tests that a pattern of `DisabledTests` matches; a test that two match counts under the first.\n\n");
		text.Append("| Pattern | Tests | Reason |\n| --- | --- | --- |\n");
		HashSet<string> counted = new(StringComparer.Ordinal);
		foreach (DisabledGroup group in analysis.Disabled)
		{
			int count = group.Tests.Count(counted.Add);
			text.Append(CultureInfo.InvariantCulture, $"| `{Escape(group.Pattern.Pattern)}` | {count} | {Escape(group.Pattern.Reason)} |\n");
		}

		text.Append('\n');
	}

	private static void WriteErrorMap(StringBuilder text, Analysis analysis)
	{
		text.Append("## Error map\n\n");
		text.Append("`ErrorMap` translates the BoringSSL error codes that the tests expect into what the shim writes. \"Passing\" counts the tests that expect the code and pass, which shows that the translation holds.\n\n");
		text.Append("| Code | Tests | Passing |\n| --- | --- | --- |\n");
		foreach (ErrorMapUse use in analysis.ErrorMap)
		{
			text.Append(CultureInfo.InvariantCulture, $"| `{Escape(use.Code)}` | {use.Expecting} | {use.Passing} |\n");
		}

		text.Append('\n');
	}

	private static void AppendDetails(StringBuilder text, string summary, IEnumerable<string> tests)
	{
		text.Append(CultureInfo.InvariantCulture, $"<details><summary>{summary}</summary>\n\n");
		foreach (string test in tests)
		{
			text.Append(CultureInfo.InvariantCulture, $"- `{test}`\n");
		}

		text.Append("\n</details>\n\n");
	}

	private static string CommitLink(BoringSslLock pin, string commit)
	{
		string shortCommit = commit.Length > 12 ? commit.Substring(0, 12) : commit;
		return pin.Repository.Contains("googlesource.com", StringComparison.Ordinal) ? $"[`{shortCommit}`]({pin.Repository}/+/{commit})" : $"`{shortCommit}`";
	}

	/// <summary>Keeps text inside a table cell.</summary>
	private static string Escape(string text)
	{
		return text.ReplaceLineEndings(" ").Replace("|", "\\|", StringComparison.Ordinal);
	}
}
