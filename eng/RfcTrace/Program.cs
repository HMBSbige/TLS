using RfcTrace.Commands;

namespace RfcTrace;

internal static class Program
{
	private const string Usage = """
		Usage: dotnet run --project eng/RfcTrace -- [command] [arguments] [--root <path>]

		Commands:
		  check                           Checks rfc/, anchors, test tags, source texts, BoGo configurations, documents and comments (the default).
		  report                          Writes the report to artifacts/rfc-reports.
		  format                          Rewrites the JSON files of rfc/ in their canonical form.
		  upstream [--update]             Compares the RFC index, errata, draft revisions, successors and stages, and IANA registries with the lock file.
		                                  --update records metadata only when no draft needs a change of pin.
		  impact [--base <ref> | --staged] [--output <path>]
		                                  Lists the requirements whose code changed since the merge base of ref (main, else origin/main)
		                                  and HEAD, in the working tree; or between HEAD and the index.
		  diff [--base <ref>] [--output <path>]
		                                  Compares the report with that of the merge base of ref (main, else origin/main) and HEAD.
		  extract rfcNNNN|draft-name-NN   Drafts requirements for the sentences with BCP 14 keywords that none covers.

		--root defaults to the nearest directory up from the current one that has .git.
		""";

	private static async Task<int> Main(string[] args)
	{
		CommandLine.UseUtf8WhenRedirected();
		List<string> arguments = [.. args];
		string? root = CommandLine.TakeOption(arguments, "--root");
		if (arguments is ["-h" or "--help" or "help", ..])
		{
			Console.WriteLine(Usage);
			return 0;
		}

		root ??= CommandLine.FindRoot(Environment.CurrentDirectory);
		if (root is null)
		{
			await Console.Error.WriteLineAsync("No directory with .git found up from the current one; pass --root.");
			return 2;
		}

		string command = CommandLine.TakeCommand(arguments, "check");
		CommandContext context = new(Path.GetFullPath(root), arguments);
		return command switch
		{
			"check" => await CheckCommand.RunAsync(context),
			"report" => await ReportCommand.RunAsync(context),
			"format" => await FormatCommand.RunAsync(context),
			"upstream" => await UpstreamCommand.RunAsync(context),
			"impact" => await ImpactCommand.RunAsync(context),
			"diff" => await DiffCommand.RunAsync(context),
			"extract" => await ExtractCommand.RunAsync(context),
			_ => Unknown(command)
		};
	}

	private static int Unknown(string command)
	{
		Console.Error.WriteLine($"Unknown command {command}.");
		Console.Error.WriteLine(Usage);
		return 2;
	}
}

/// <summary>The repository root and the arguments after the command name.</summary>
internal sealed record CommandContext(string Root, IReadOnlyList<string> Arguments);
