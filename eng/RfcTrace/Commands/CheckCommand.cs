using RfcTrace.Checking;
using RfcTrace.Text;

namespace RfcTrace.Commands;

/// <summary>The check command: prints the problems by category and returns 1 when there are any.</summary>
/// <remarks>
/// Checking requirement references in anchors, test tags, BoGo configurations, README.md and docs/*.md requires readable requirement files.
/// </remarks>
internal static class CheckCommand
{
	public static async Task<int> RunAsync(CommandContext context)
	{
		return await RunAsync(context.Root, RfcLibrary.DownloadAsync, Console.Out);
	}

	public static async Task<int> RunAsync(string root, RfcDownloader download, TextWriter output)
	{
		Workspace workspace = await Workspace.LoadAsync(root, download);
		Checker checker = new(workspace);
		checker.Run();
		Problems problems = workspace.Problems;
		problems.Print(output);
		if (workspace.Files.Count is 0 && !workspace.HasUnreadableFiles)
		{
			await output.WriteLineAsync($"No requirement files in {Workspace.DataDirectory}/, so the IDs in anchors, test tags, BoGo configurations, README.md and docs/*.md were not checked against them.");
		}

		int anchors = workspace.Code.Anchors.Count;
		int tags = workspace.Code.Tests.Tags.Count;
		await output.WriteLineAsync($"Checked {workspace.Files.Count} requirement files with {workspace.Requirements.Count} requirements, {anchors} anchors, {workspace.Code.Tests.Tests.Count} tests with {tags} tags, and {workspace.Rfcs.Loaded.Count} source texts.");
		await output.WriteLineAsync(problems.Count is 0 ? "No problems." : $"{Plural.Of(problems.Count, "problem", "problems")}.");
		return problems.Count is 0 ? 0 : 1;
	}
}
