using RfcTrace.Changes;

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

			Workspace? afterWorkspace = await ComparisonInput.LoadAsync("impact", after, error);
			Workspace? beforeWorkspace = await ComparisonInput.LoadAsync("impact", before, error, isBase: true);
			if (afterWorkspace is null || beforeWorkspace is null)
			{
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
}
