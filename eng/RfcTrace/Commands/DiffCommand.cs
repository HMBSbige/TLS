using RfcTrace.Changes;
using RfcTrace.Reporting;

namespace RfcTrace.Commands;

/// <summary>The diff command: compares the report of the base with that of the working tree, as Markdown.</summary>
/// <remarks>
/// <para>
/// --base &lt;ref&gt; (main by default, else origin/main) takes the merge base of ref and HEAD, as impact does.
/// Its src, tests and rfc are extracted to a temporary directory, deleted afterwards, where the current tool builds its report.json in memory.
/// Nothing is written to artifacts/rfc-reports, and no RFC text is downloaded, as the report does not depend on it.
/// </para>
/// <para>
/// Only an empty base means all requirements are new. Unreadable requirements on either side stop the comparison.
/// </para>
/// </remarks>
internal static class DiffCommand
{
	public static async Task<int> RunAsync(CommandContext context)
	{
		return await RunAsync(context.Root, context.Arguments, Console.Out, Console.Error, Environment.GetEnvironmentVariable(MarkdownOutput.SummaryVariable));
	}

	public static async Task<int> RunAsync(string root, IReadOnlyList<string> arguments, TextWriter output, TextWriter error, string? summaryPath)
	{
		if (ChangeOptions.Parse(arguments, allowStaged: false, out string? problem) is not ChangeOptions options)
		{
			await error.WriteLineAsync(problem);
			await error.WriteLineAsync("Usage: diff [--base <ref>] [--output <path>]");
			return 2;
		}

		try
		{
			Snapshot current = Snapshot.WorkingTree(root);
			Workspace? currentWorkspace = await ComparisonInput.LoadAsync("diff", current, error);
			if (currentWorkspace is null)
			{
				return 1;
			}

			if (currentWorkspace.Files.Count is 0)
			{
				await error.WriteLineAsync($"diff: {current.Description} has no report: it has no requirement files in {Workspace.DataDirectory}/.");
				return 1;
			}

			(string commit, string description) = await Git.ResolveBaseAsync(root, options.Base, fallBack: !options.BaseGiven);
			using Snapshot snapshot = await Snapshot.CommitAsync(root, commit, description);
			Workspace? baseWorkspace = await ComparisonInput.LoadAsync("diff", snapshot, error, isBase: true);
			if (baseWorkspace is null)
			{
				return 1;
			}

			ReportDocument after = ReportJson.Build(currentWorkspace);
			string markdown;
			if (baseWorkspace.Files.Count is 0)
			{
				markdown = ReportComparisonMarkdown.WriteWithoutBase(after, snapshot.Description, current.Description);
			}
			else
			{
				ReportDocument before = ReportJson.Build(baseWorkspace);
				markdown = ReportComparisonMarkdown.Write(ReportComparison.Compare(before, after), before, after, snapshot.Description, current.Description);
			}

			MarkdownOutput.Write(markdown, options.Output, summaryPath, output);
			return 0;
		}
		catch (Exception exception) when (exception is GitException or IOException or UnauthorizedAccessException)
		{
			await error.WriteLineAsync($"diff: {exception.Message}");
			return 2;
		}
	}
}
