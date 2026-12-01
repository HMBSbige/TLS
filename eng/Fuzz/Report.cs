using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Fuzz;

internal sealed record RunReport(string Mode, DateTimeOffset Finished, string System, List<TargetResult> Targets, List<string> Warnings);

[JsonSourceGenerationOptions(WriteIndented = true)]
[JsonSerializable(typeof(RunReport))]
internal sealed partial class FuzzJson : JsonSerializerContext;

internal static class Report
{
	/// <summary>Writes results.json and report.md to <paramref name="directory" /> and appends the report to the GitHub Actions job summary when available.</summary>
	/// <returns>1 when a target failed, 0 otherwise.</returns>
	public static int Finish(string directory, string root, string mode, List<TargetResult> results, List<string> warnings)
	{
		Directory.CreateDirectory(directory);
		RunReport run = new(mode, DateTimeOffset.UtcNow, $"{RuntimeInformation.OSDescription} ({RuntimeInformation.OSArchitecture})", results, warnings);
		File.WriteAllText(Path.Combine(directory, "results.json"), JsonSerializer.Serialize(run, FuzzJson.Default.RunReport));
		string report = Markdown(run);
		string path = Path.Combine(directory, "report.md");
		File.WriteAllText(path, report);
		if (Environment.GetEnvironmentVariable("GITHUB_STEP_SUMMARY") is { Length: > 0 } summary)
		{
			File.AppendAllText(summary, report);
		}

		int failures = results.Sum(static result => result.Failures.Count);
		Console.WriteLine($"Report: {Path.GetRelativePath(root, path).Replace('\\', '/')}. {(failures is 0 ? "No failures." : $"{failures} failures.")}");
		return failures is 0 ? 0 : 1;
	}

	private static string Markdown(RunReport run)
	{
		StringBuilder text = new();
		text.Append($"# Fuzzing ({run.Mode})\n\n{run.System}, finished {run.Finished:u}.\n\n");
		bool coverage = run.Targets.Any(static result => result.Features is not null);
		text.Append(coverage ? "| Target | Seconds | Executions | Features (ft) | Minimized corpus | Failures |\n| --- | ---: | ---: | ---: | ---: | ---: |\n" : "| Target | Seconds | Executions | Seeds | Corpus | Outcomes | Failures |\n| --- | ---: | ---: | ---: | ---: | ---: | ---: |\n");
		foreach (TargetResult result in run.Targets)
		{
			text.Append(coverage
				? $"| {result.Target} | {result.Seconds:F0} | {result.Executions:N0} | {result.Features} | {result.Corpus} | {result.Failures.Count} |\n"
				: $"| {result.Target} | {result.Seconds:F0} | {result.Executions:N0} | {result.Seeds} | {result.Corpus} | {result.Outcomes} | {result.Failures.Count} |\n");
		}

		foreach (TargetResult result in run.Targets.Where(static result => result.Failures.Count is not 0))
		{
			text.Append($"\n## {result.Target}\n\n");
			foreach (Failure failure in result.Failures)
			{
				text.Append($"- **{failure.Kind}** `{failure.Signature}`: {failure.Message.ReplaceLineEndings(" ")} Input of {failure.Length} bytes: `{failure.Reproducer}`.\n");
			}
		}

		if (run.Warnings.Count is not 0)
		{
			text.Append("\n## Warnings\n\n");
			foreach (string warning in run.Warnings)
			{
				text.Append($"- {warning}\n");
			}
		}

		return text.ToString();
	}
}
