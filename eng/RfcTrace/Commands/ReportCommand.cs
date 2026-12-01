using RfcTrace.Checking;
using RfcTrace.Reporting;
using RfcTrace.Text;

namespace RfcTrace.Commands;

/// <summary>The report command: writes a Markdown file per report, index.md and report.json to artifacts/rfc-reports.</summary>
/// <remarks>
/// The report is written even when check would find problems, which it counts; an undetermined status shows as such.
/// It is not written when a file of rfc/ does not parse, as requirements would be missing from it.
/// </remarks>
internal static class ReportCommand
{
	public const string OutputDirectory = "artifacts/rfc-reports";

	public static async Task<int> RunAsync(CommandContext context)
	{
		return await RunAsync(context.Root, RfcLibrary.DownloadAsync, Console.Out);
	}

	public static async Task<int> RunAsync(string root, RfcDownloader download, TextWriter output)
	{
		Workspace workspace = await Workspace.LoadAsync(root, download);
		if (workspace.HasUnreadableFiles)
		{
			workspace.Problems.Print(output);
			await output.WriteLineAsync("No report written: a file of rfc/ does not parse.");
			return 1;
		}

		new Checker(workspace).Run();
		ReportData data = ReportData.Build(workspace);
		string directory = Path.Combine(root, OutputDirectory);
		Directory.CreateDirectory(directory);
		foreach (string stale in Directory.EnumerateFiles(directory, "*.md").Append(Path.Combine(directory, "report.json")).Where(File.Exists))
		{
			File.Delete(stale);
		}

		foreach (ReportDefinition report in data.Reports)
		{
			await File.WriteAllTextAsync(Path.Combine(directory, report.Name + ".md"), MarkdownReport.Write(data, report, workspace.Lock));
		}

		await File.WriteAllTextAsync(Path.Combine(directory, "index.md"), MarkdownReport.WriteIndex(data, workspace.Index));
		await File.WriteAllTextAsync(Path.Combine(directory, "report.json"), ReportJson.Serialize(ReportJson.Build(data)));
		await output.WriteLineAsync($"Wrote {data.Reports.Count} reports of {data.Entries.Count} requirements, index.md and report.json to {OutputDirectory}.");
		if (workspace.Problems.Count > 0)
		{
			await output.WriteLineAsync($"check finds {Plural.Of(workspace.Problems.Count, "problem", "problems")}; run it for details.");
		}

		return 0;
	}

	/// <summary>Builds what report.json has, as report would write it; for a workspace whose files of rfc/ all parse.</summary>
	public static ReportDocument BuildDocument(Workspace workspace)
	{
		new Checker(workspace).Run();
		return ReportJson.Parse(ReportJson.Serialize(ReportJson.Build(ReportData.Build(workspace))));
	}
}
