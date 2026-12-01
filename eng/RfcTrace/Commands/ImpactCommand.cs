using RfcTrace.Changes;
using RfcTrace.Checking;

namespace RfcTrace.Commands;

/// <summary>The impact command: lists the requirements that the changes of code affect, as Markdown for a reviewer.</summary>
/// <remarks>
/// <list type="bullet">
/// <item>--base &lt;ref&gt; compares the merge base of ref and HEAD with the working tree, including uncommitted and untracked files.
/// The default base is main, with origin/main as a fallback.</item>
/// <item>--staged compares HEAD with the index: what the next commit changes.</item>
/// </list>
/// <para>
/// Git copies the base and the index to temporary directories, which are parsed there and then deleted.
/// The current version supplies statuses and tests; removed requirements retain their base text.
/// Comparison uses local files without fetching RFC text.
/// The command only reports: it fails only when it cannot run, or when a requirement file of either version does not parse, as the comparison would lack its requirements.
/// A file of the current version that does not parse is to be fixed; one of the base may be of an older model, which this version of the tool cannot read.
/// </para>
/// </remarks>
internal static class ImpactCommand
{
	public static async Task<int> RunAsync(CommandContext context)
	{
		return await RunAsync(context.Root, context.Arguments, Console.Out, Console.Error, Environment.GetEnvironmentVariable(MarkdownOutput.SummaryVariable));
	}

	public static async Task<int> RunAsync(string root, IReadOnlyList<string> arguments, TextWriter output, TextWriter error, string? summaryPath)
	{
		if (ChangeOptions.Parse(arguments, allowStaged: true, out string? problem) is not ChangeOptions options)
		{
			await error.WriteLineAsync(problem);
			await error.WriteLineAsync("Usage: impact [--base <ref> | --staged] [--output <path>]");
			return 2;
		}

		Snapshot? before = null;
		Snapshot? after = null;
		try
		{
			if (options.Staged)
			{
				string head = await Git.TryResolveCommitAsync(root, "HEAD") ?? throw new GitException("HEAD names no commit.");
				before = await Snapshot.CommitAsync(root, head, $"HEAD ({Git.Short(head)})");
				after = await Snapshot.IndexAsync(root);
			}
			else
			{
				(string commit, string description) = await Git.ResolveBaseAsync(root, options.Base, fallBack: !options.BaseGiven);
				before = await Snapshot.CommitAsync(root, commit, description);
				after = Snapshot.WorkingTree(root);
			}

			Workspace beforeWorkspace = await Workspace.LoadAsync(before.Root, Snapshot.Offline);
			Workspace afterWorkspace = await Workspace.LoadAsync(after.Root, Snapshot.Offline);
			List<string> unreadable =
			[
				.. Unreadable(afterWorkspace, $"the requirement files of {after.Description} do not parse; fix them"),
				.. Unreadable(beforeWorkspace, $"this version of the tool cannot read the requirement files of {before.Description}, which may be of an older model than it reads; compare with a later base")
			];
			if (unreadable.Count > 0)
			{
				foreach (string line in unreadable)
				{
					await error.WriteLineAsync(line);
				}

				return 1;
			}

			List<AffectedRequirement> affected = ImpactAnalysis.Compare(beforeWorkspace, afterWorkspace);
			MarkdownOutput.Write(ImpactMarkdown.Write(affected, before.Description, after.Description), options.Output, summaryPath, output);
			return 0;
		}
		catch (Exception exception) when (exception is GitException or IOException or UnauthorizedAccessException)
		{
			await error.WriteLineAsync($"impact: {exception.Message}");
			return 2;
		}
		finally
		{
			before?.Dispose();
			after?.Dispose();
		}
	}

	/// <summary>The lines that say what it means that requirement files of a version did not parse, then why each did not, with its place; none when all parsed.</summary>
	private static List<string> Unreadable(Workspace workspace, string meaning)
	{
		List<Problem> problems = [.. workspace.UnreadableRequirementFiles];
		return problems.Count is 0 ? [] : [$"impact: {meaning}:", .. problems.Select(static problem => $"  {problem.Place}: {problem.Message}")];
	}
}
