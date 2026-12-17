using RfcTrace;
using System.Globalization;

namespace Bogo;

/// <summary>The command line: dotnet run --project eng/Bogo -- [command] [options] [--root path].</summary>
internal static class Program
{
	private const string Usage = """
		Usage: dotnet run --project eng/Bogo -- [command] [options] [--protocol dtls|tls] [--root <path>]

		Runs the DTLS or TLS tests of BoringSSL's BoGo runner against the library through tests/Tls.BogoShim, and holds the results against
		the protocol's shim config, tests/Tls.BogoShim/bogo_config.json for DTLS and bogo_config_tls.json for TLS: every failure must be in a
		category of its ExpectedFailures, which gives the reason, and every entry there must still fail, but for the tests of a category with
		"Intermittent": true, whose outcome depends on timing, which may also pass. The skips are counted by what the tests lack, as the shim
		reports it. --protocol selects the protocol, DTLS by default.

		Commands:
		  run       Fetches the BoringSSL commit of tests/Tls.BogoShim/boringssl.lock.json into artifacts/boringssl, builds its runner
		            (Go, as its go.mod requires) and the shim (NativeAOT, https://aka.ms/nativeaot-prerequisites), runs the tests, then
		            checks the results and writes the report (the default).
		            Local changes of the checkout, which git status lists, are built as they are, and make the run diagnostic; when the
		            checkout is of another commit, run and fetch refuse to check out over them.
		  fetch     Only fetches the pinned commit, as the CI job does before it sets up Go from its go.mod.
		  check     Checks the results of the last run; with --fix, which needs a run of every test of the pinned commit, with the shim
		            and BoringSSL as they are, removes the expected failures that no longer fail, and keeps those of intermittent
		            categories that pass.
		  report    Writes the report of the last run to artifacts/bogo/report.md (artifacts/bogo-tls for TLS).
		  format    Rewrites the shim config in the form that check --fix writes.

		Options of run:
		  --test <patterns>           Semicolon-separated globs of test names; the default selects every test of the protocol: for DTLS
		                              *DTLS*;SendSplitAlert-*;StrayChangeCipherSpec, for TLS * less those and *QUIC*.
		  --shim-extra-flags <flags>  Semicolon-separated flags that the runner adds to each shim command line, for a diagnostic run,
		                              such as -one-record-per-datagram.
		  --num-workers <n>           How many tests run at once; the number of processors by default.
		  --configuration <name>      The configuration of the shim; Release by default.

		run writes to artifacts/bogo, or artifacts/bogo-tls for TLS: results.json (the runner's results, with the error of each failure), explain.json (every selected
		test with what it lacks), runner.log and explain.log, capabilities.json, run.json and report.md. In GitHub Actions, the report
		also goes to the job summary. check and run exit with 1 when there are problems, and with 2 when they cannot run.

		--root defaults to the nearest directory up from the current one that has .git.
		""";

	private static async Task<int> Main(string[] args)
	{
		CommandLine.UseUtf8WhenRedirected();
		List<string> arguments = [.. args];
		if (arguments is ["-h" or "--help" or "help", ..])
		{
			Console.WriteLine(Usage);
			return 0;
		}

		string? root = CommandLine.TakeOption(arguments, "--root") ?? CommandLine.FindRoot(Environment.CurrentDirectory);
		BogoProtocol protocol;
		try
		{
			protocol = CommandLine.TakeOption(arguments, "--protocol") is { } name ? BogoProtocol.Parse(name) : BogoProtocol.Dtls;
		}
		catch (FormatException exception)
		{
			await Console.Error.WriteLineAsync(exception.Message);
			return 2;
		}

		if (root is null)
		{
			await Console.Error.WriteLineAsync("No directory with .git found up from the current one; pass --root.");
			return 2;
		}

		string command = CommandLine.TakeCommand(arguments, "run");
		using CancellationTokenSource cancellation = new();
		Console.CancelKeyPress += (_, e) =>
		{
			e.Cancel = true;
			cancellation.Cancel();
		};

		BogoPaths paths = new(Path.GetFullPath(root), protocol, Environment.GetEnvironmentVariable("GITHUB_STEP_SUMMARY"));
		try
		{
			return command switch
			{
				"run" => await RunAsync(paths, arguments, cancellation.Token),
				"fetch" => await FetchAsync(paths, cancellation.Token),
				"check" => Check(paths, arguments),
				"report" => Report(paths),
				"format" => Format(paths),
				_ => Unknown(command)
			};
		}
		catch (OperationCanceledException)
		{
			await Console.Error.WriteLineAsync("Canceled.");
			return 2;
		}
		catch (Exception exception) when (exception is InvalidOperationException or InvalidDataException or IOException or System.Text.Json.JsonException or FormatException)
		{
			await Console.Error.WriteLineAsync(exception.Message);
			return 2;
		}
	}

	private static async Task<int> RunAsync(BogoPaths paths, List<string> arguments, CancellationToken cancellationToken)
	{
		string selection = CommandLine.TakeOption(arguments, "--test") ?? paths.Protocol.DefaultSelection;
		string extraFlags = CommandLine.TakeOption(arguments, "--shim-extra-flags") ?? "";
		string configuration = CommandLine.TakeOption(arguments, "--configuration") ?? "Release";
		int workers = CommandLine.TakeOption(arguments, "--num-workers") is { } count ? int.Parse(count, CultureInfo.InvariantCulture) : Environment.ProcessorCount;
		if (arguments.Count > 0)
		{
			return Unknown(string.Join(' ', arguments));
		}

		BoringSslLock pin = BoringSslLock.Load(paths.Lock);
		BogoRun run = new(paths, new RunOptions(selection, extraFlags, workers, configuration, paths.Protocol.Skip));
		await run.RunAsync(pin, cancellationToken);
		Analysis analysis = Load(paths);
		WriteReport(paths, analysis);
		return Print(paths, analysis);
	}

	private static async Task<int> FetchAsync(BogoPaths paths, CancellationToken cancellationToken)
	{
		await BogoRun.FetchAsync(paths, BoringSslLock.Load(paths.Lock), cancellationToken);
		return 0;
	}

	internal static int Check(BogoPaths paths, List<string> arguments)
	{
		bool fix = arguments.Remove("--fix");
		if (arguments.Count > 0)
		{
			return Unknown(string.Join(' ', arguments));
		}

		Analysis analysis = Load(paths);
		if (fix)
		{
			if (analysis.FixRefusal is string refusal)
			{
				Console.Error.WriteLine($"--fix needs a run of every one of the {paths.Protocol.Tests} of the pinned commit, with the shim and BoringSSL as they are. {refusal}");
				Console.Error.WriteLine($"The config is unchanged; for such a run: dotnet run --project eng/Bogo -- run --protocol {paths.Protocol.Name}");
				return 2;
			}

			File.WriteAllText(paths.Config, analysis.Config.WithoutEntries(analysis.Stale.Select(static entry => (entry.Category, entry.Entry))));
			Console.WriteLine($"Removed {ProblemText.Count(analysis.Stale.Count, "stale entry", "stale entries")} from {paths.Relative(paths.Config)}.");
			analysis = Load(paths);
			WriteReport(paths, analysis);
		}

		return Print(paths, analysis);
	}

	private static int Report(BogoPaths paths)
	{
		Analysis analysis = Load(paths);
		WriteReport(paths, analysis);
		Console.WriteLine($"Wrote {paths.Relative(paths.Report)}.");
		return 0;
	}

	internal static int Format(BogoPaths paths)
	{
		File.WriteAllText(paths.Config, BogoConfig.Load(paths.Config).Format());
		Console.WriteLine($"Formatted {paths.Relative(paths.Config)}.");
		return 0;
	}

	/// <exception cref="InvalidOperationException">A required run artifact is missing.</exception>
	private static Analysis Load(BogoPaths paths)
	{
		foreach (string file in new[] { paths.RunInfo, paths.Catalog, paths.Explanations, paths.Results })
		{
			if (!File.Exists(file))
			{
				throw new InvalidOperationException($"No {paths.Relative(file)}: run first (dotnet run --project eng/Bogo -- run --protocol {paths.Protocol.Name}).");
			}
		}

		BoringSslLock pin = BoringSslLock.Load(paths.Lock);
		BogoConfig config = BogoConfig.Load(paths.Config);
		Dictionary<string, CapabilityInfo> catalog = RunnerOutput.ReadCatalog(File.ReadAllText(paths.Catalog));
		return Analysis.Create(pin, RunInfo.Read(paths.RunInfo), config, catalog, RunnerOutput.ReadResults(paths.Explanations), RunnerOutput.ReadResults(paths.Results));
	}

	private static void WriteReport(BogoPaths paths, Analysis analysis)
	{
		string report = MarkdownReport.Write(analysis);
		File.WriteAllText(paths.Report, report);
		if (paths.StepSummary is { Length: > 0 } summary)
		{
			File.AppendAllText(summary, report);
		}
	}

	private static int Print(BogoPaths paths, Analysis analysis)
	{
		Console.Write(ProblemText.Format(analysis.Problems));
		Console.WriteLine($"{OutcomeText.Line(analysis)} Report: {paths.Relative(paths.Report)}.");
		Console.WriteLine(analysis.Problems.Count is 0 ? "No problems." : $"{ProblemText.Count(analysis.Problems.Count, "problem")}.");
		return analysis.Problems.Count is 0 ? 0 : 1;
	}

	private static int Unknown(string command)
	{
		Console.Error.WriteLine($"Unknown command or option {command}.");
		Console.Error.WriteLine(Usage);
		return 2;
	}
}
