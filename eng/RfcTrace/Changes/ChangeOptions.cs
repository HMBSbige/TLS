using RfcTrace.Checking;
using System.Text;

namespace RfcTrace.Changes;

/// <summary>The arguments of impact and diff: --base &lt;ref&gt;, --staged (impact only) and --output &lt;path&gt;.</summary>
internal sealed record ChangeOptions(string Base, bool BaseGiven, bool Staged, string? Output)
{
	public const string DefaultBase = "main";

	public static ChangeOptions? Parse(IReadOnlyList<string> arguments, bool allowStaged, out string? error)
	{
		string? baseRef = null;
		string? output = null;
		bool staged = false;
		error = null;
		for (int index = 0; index < arguments.Count; ++index)
		{
			switch (arguments[index])
			{
				case "--base" when index + 1 < arguments.Count:
					baseRef = arguments[++index];
					break;
				case "--output" when index + 1 < arguments.Count:
					output = arguments[++index];
					break;
				case "--staged" when allowStaged:
					staged = true;
					break;
				default:
					error = $"Unexpected argument {arguments[index]}.";
					return null;
			}
		}

		if (staged && baseRef is not null)
		{
			error = "Pass --base or --staged, not both.";
			return null;
		}

		return new ChangeOptions(baseRef ?? DefaultBase, baseRef is not null, staged, output);
	}
}

/// <summary>Never compare a partial set of requirements: an unreadable file would look like additions or removals.</summary>
internal static class ComparisonInput
{
	public static async Task<Workspace?> LoadAsync(string command, Snapshot snapshot, TextWriter error, bool isBase = false)
	{
		Workspace workspace = await Workspace.LoadForComparisonAsync(snapshot.Root);
		if (!workspace.HasUnreadableFiles)
		{
			return workspace;
		}

		string advice = isBase ? "compare with a different base" : "fix them";
		await error.WriteLineAsync($"{command}: the requirement files of {snapshot.Description} do not parse; {advice}:");
		foreach (Problem problem in workspace.Problems.In(ProblemCategory.Json))
		{
			await error.WriteLineAsync($"  {problem.Place}: {problem.Message}");
		}

		return null;
	}
}

/// <summary>Where impact and diff write their Markdown: standard output or a file, and the job summary of GitHub Actions when there is one.</summary>
internal static class MarkdownOutput
{
	/// <summary>The most UTF-8 bytes of summary that a step writes, below the 1 MiB that GitHub Actions takes; longer Markdown is cut and points to the log.</summary>
	public const int MaxSummaryBytes = 1000 * 1000;

	public const string SummaryVariable = "GITHUB_STEP_SUMMARY";

	public static void Write(string markdown, string? outputPath, string? summaryPath, TextWriter output)
	{
		if (outputPath is null)
		{
			output.Write(markdown);
		}
		else
		{
			File.WriteAllText(outputPath, markdown);
			output.WriteLine($"Wrote {outputPath}.");
		}

		if (!string.IsNullOrEmpty(summaryPath))
		{
			File.AppendAllText(summaryPath, Truncate(markdown, MaxSummaryBytes) + "\n");
		}
	}

	/// <summary>Cuts Markdown to a number of UTF-8 bytes at a line break, closing an open code fence and saying where the rest is.</summary>
	public static string Truncate(string markdown, int maxBytes)
	{
		const string notice = "\n\n**Cut here: the output is longer than a job summary can be; the log of this step has all of it.**\n";
		if (Encoding.UTF8.GetByteCount(markdown) <= maxBytes)
		{
			return markdown;
		}

		int budget = maxBytes - Encoding.UTF8.GetByteCount(notice) - 16;
		StringBuilder kept = new();
		int bytes = 0;
		string? fence = null;
		foreach (string line in markdown.Split('\n'))
		{
			int size = Encoding.UTF8.GetByteCount(line) + 1;
			if (bytes + size > budget)
			{
				break;
			}

			kept.Append(line).Append('\n');
			bytes += size;
			string trimmed = line.TrimStart();
			if (trimmed.StartsWith("```", StringComparison.Ordinal))
			{
				string run = new([.. trimmed.TakeWhile(character => character is '`')]);
				if (fence is null)
				{
					fence = run;
				}
				else if (run.Length >= fence.Length && trimmed.Trim() == run)
				{
					fence = null;
				}
			}
		}

		if (fence is not null)
		{
			kept.Append(fence).Append('\n');
		}

		return kept.Append(notice).ToString();
	}
}
