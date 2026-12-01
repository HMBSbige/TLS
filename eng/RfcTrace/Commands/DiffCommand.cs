using RfcTrace.Changes;
using RfcTrace.Checking;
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
/// A base without requirement files, or with files that this version cannot read, as of an older model, has no report; the output says so and summarizes the current report.
/// The command only reports: it fails only when it cannot run, or when the working tree has no report, as without requirement files or with ones that do not parse, which are of this version's model and so are to be fixed.
/// The lock file and index.json, which the report does not read, stop nothing.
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
			VersionReport after = await BuildAsync(current.Root);
			if (after.Unreadable.Count is not 0)
			{
				await error.WriteLineAsync($"diff: the requirement files of {current.Description} do not parse; fix them:");
				foreach (Problem unreadable in after.Unreadable)
				{
					await error.WriteLineAsync($"  {unreadable.Place}: {unreadable.Message}");
				}

				return 1;
			}

			if (after.Report is not { } afterReport)
			{
				await error.WriteLineAsync($"diff: {current.Description} has no report: {after.Problem}.");
				return 1;
			}

			(string commit, string description) = await Git.ResolveBaseAsync(root, options.Base, fallBack: !options.BaseGiven);
			using Snapshot snapshot = await Snapshot.CommitAsync(root, commit, description);
			VersionReport before = await BuildAsync(snapshot.Root);
			string markdown = before.Report is not { } beforeReport
				? ReportComparisonMarkdown.WriteWithoutBase($"The base has no report: {before.Problem}.", afterReport, snapshot.Description, current.Description)
				: ReportComparisonMarkdown.Write(ReportComparison.Compare(beforeReport, afterReport), beforeReport, afterReport, snapshot.Description, current.Description);
			MarkdownOutput.Write(markdown, options.Output, summaryPath, output);
			return 0;
		}
		catch (Exception exception) when (exception is GitException or IOException or UnauthorizedAccessException)
		{
			await error.WriteLineAsync($"diff: {exception.Message}");
			return 2;
		}
	}

	/// <summary>Builds the report of a version, or says why there is none.</summary>
	private static async Task<VersionReport> BuildAsync(string root)
	{
		try
		{
			Workspace workspace = await Workspace.LoadAsync(root, Snapshot.Offline);
			if (workspace.UnreadableRequirementFiles.ToList() is [var first, ..] unreadable)
			{
				List<string> files = [.. unreadable.Select(static found => found.File).Distinct(StringComparer.Ordinal)];
				return new VersionReport(null, $"this version of the tool cannot read {string.Join(", ", files)} ({first.Message}), which may be of an older model than it reads", unreadable);
			}

			if (workspace.Files.Count is 0)
			{
				return new VersionReport(null, $"it has no requirement files in {Workspace.DataDirectory}/", []);
			}

			return new VersionReport(ReportCommand.BuildDocument(workspace), null, []);
		}
		catch (Exception exception) when (exception is not (GitException or OperationCanceledException or OutOfMemoryException))
		{
			return new VersionReport(null, $"this version of the tool cannot build it: {exception.GetType().Name}: {exception.Message}", []);
		}
	}

	private sealed record VersionReport(ReportDocument? Report, string? Problem, List<Problem> Unreadable);
}
