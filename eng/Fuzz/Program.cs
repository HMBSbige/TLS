using RfcTrace;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;

namespace Fuzz;

internal static class Program
{
	/// <summary>The environment variable that names the target of the libfuzzer command, which libfuzzer-dotnet starts with one argument.</summary>
	public const string TargetVariable = "TLS_FUZZ_TARGET";

	private const string Usage = """
		Usage: dotnet run --project eng/Fuzz -c Release -- [command] [options] [--root <path>]

		Fuzzes what parses bytes from outside: the codecs of src/Tls/Protocol, PEM credential lists, the record layer, the DTLS reassembler and stateless
		server, and whole engines, fed a first flight, a server flight, an honest handshake with one message replaced, or a faulty peer after the
		handshake. Each target lets escape only what the code documents, and checks per input that it ends in time and allocates at most 64 bytes per
		byte of the input, and of the records a faulty peer sends for it, beyond its allowance. The seeds are honest handshakes that the tool records, of
		the scenarios of tests/Tls.Tests/Golden and more, and their messages with the longest trust_anchors.

		Commands:
		  run       The built-in mutational mode, without external tools (the default): seeded and corpus-driven, for --time per target.
		  coverage  The coverage-guided mode on Linux: SharpFuzz instruments Tls.dll and CryptoBase.X509.dll, libFuzzer drives each target.
		  seed      Writes each target's seeds to artifacts/fuzz/seeds/<target>/.
		  repro     Runs files or directories of inputs once and reports what they do: repro <path>... [--target <name>].
		  list      Lists the targets and what each checks.
		  libfuzzer The process that libfuzzer-dotnet starts; the target comes from TLS_FUZZ_TARGET.

		Options:
		  --target <globs>   Semicolon-separated globs of target names, such as codec/*;engine/server; all by default.
		  --time <seconds>   Seconds per target: 60 for run, 300 for coverage.
		  --seed <n>         The seed of the built-in mode's mutations, 1 by default.
		  --runs <n>         Executions per target instead of --time.
		  --parallel <n>     Targets at once: 4 or the number of processors, whichever is less, by default.
		  --workers <n>      coverage: libFuzzer processes per target, which share its corpus; 1 by default.
		  --slow <seconds>   An input that takes longer fails the built-in mode: 2 by default; libFuzzer's -timeout is 10.
		  --seeds <dir>      run: takes each target's seeds from <dir>/<target>/, as seed wrote them, instead of recording handshakes anew, whose
		                     randoms differ in each run; with --runs, a run is then deterministic for its --seed.
		  --save-corpus      run: keeps each target's grown corpus under artifacts/fuzz/corpus/<target>/, which later runs start from.

		run writes artifacts/fuzz/results.json and report.md, and each failure's input with what it did under artifacts/fuzz/failures/<target>/; coverage
		writes the same under artifacts/fuzz/libfuzzer/. In GitHub Actions the report also goes to the job summary. Both exit with 1 when a target
		fails, and with 2 when they cannot run.

		--root defaults to the nearest directory up from the current one that has .git.
		""";

	private static int Main(string[] args)
	{
		CommandLine.UseUtf8WhenRedirected();
		List<string> arguments = [.. args];
		if (arguments is ["-h" or "--help" or "help", ..])
		{
			Console.WriteLine(Usage);
			return 0;
		}

		string command = CommandLine.TakeCommand(arguments, "run");
		if (command is "libfuzzer")
		{
			return LibFuzzer(arguments);
		}

		string? root = CommandLine.TakeOption(arguments, "--root") ?? CommandLine.FindRoot(Environment.CurrentDirectory);
		if (root is null)
		{
			Console.Error.WriteLine("No directory with .git found up from the current one; pass --root.");
			return 2;
		}

		FuzzPaths paths = new(Path.GetFullPath(root));
		try
		{
			return command switch
			{
				"run" => Run(paths, arguments),
				"coverage" => Coverage(paths, arguments),
				"seed" => Seed(paths, arguments),
				"repro" => Repro(paths, arguments),
				"list" => List(arguments),
				_ => Unknown(command)
			};
		}
		catch (Exception exception) when (exception is FuzzException or IOException or JsonException or FormatException)
		{
			Console.Error.WriteLine(exception.Message);
			return 2;
		}
	}

	private static int Run(FuzzPaths paths, List<string> arguments)
	{
		List<FuzzTarget> targets = Targets.Select(CommandLine.TakeOption(arguments, "--target"));
		double seconds = Number(CommandLine.TakeOption(arguments, "--time"), 60);
		int seed = (int)Number(CommandLine.TakeOption(arguments, "--seed"), 1);
		long? runs = CommandLine.TakeOption(arguments, "--runs") is { } count ? long.Parse(count, CultureInfo.InvariantCulture) : null;
		int parallel = (int)Number(CommandLine.TakeOption(arguments, "--parallel"), Math.Min(4, Environment.ProcessorCount));
		TimeSpan slow = TimeSpan.FromSeconds(Number(CommandLine.TakeOption(arguments, "--slow"), 2));
		bool saveCorpus = arguments.Remove("--save-corpus");
		string? seeds = CommandLine.TakeOption(arguments, "--seeds") is { } directory ? Path.GetFullPath(directory) : null;
		if (arguments.Count > 0)
		{
			return Unknown(string.Join(' ', arguments));
		}

		if (Directory.Exists(paths.Failures))
		{
			Directory.Delete(paths.Failures, recursive: true);
		}

		Recording recording = seeds is null ? RecordWithWarnings(paths) : new Recording([], []);
		Console.WriteLine($"Fuzzing {targets.Count} targets for {(runs is { } n ? $"{n} executions" : $"{seconds} s")} each, {parallel} at a time, seed {seed}.");
		TargetResult[] results = new TargetResult[targets.Count];
		List<MutationalRun> active = [];
		Lock gate = new();
		using Watchdog watchdog = new(() =>
		{
			lock (gate)
			{
				return [.. active];
			}
		}, paths);
		ForEachTarget(targets.Count, parallel, index =>
		{
			FuzzTarget target = targets[index];
			MutationalRun run = new(target, seed, TimeSpan.FromSeconds(seconds), runs, slow, Path.Combine(paths.Failures, Targets.FileName(target)), paths.Root);
			lock (gate)
			{
				active.Add(run);
			}

			TargetResult result = RunOnOwnThread(run, [.. seeds is null ? target.Seeds(recording) : Files(Path.Combine(seeds, Targets.FileName(target))), .. Stored(paths, target)]);
			lock (gate)
			{
				active.Remove(run);
			}

			results[index] = result;
			if (saveCorpus)
			{
				SaveCorpus(Path.Combine(paths.Corpus, Targets.FileName(target)), run.Corpus);
			}

			Console.WriteLine($"{target.Name}: {result.Executions:N0} executions in {result.Seconds:F0} s, corpus {result.Seeds} seeds to {result.Corpus}, {result.Outcomes} outcomes, {result.Failures.Count} failures.");
		});

		return Report.Finish(paths.Output, paths.Root, "built-in", [.. results], recording.Warnings);
	}

	/// <summary>Hands each worker one target at a time: Parallel.For hands out ranges of indexes, which leaves targets waiting for a busy worker while others are idle.</summary>
	private static void ForEachTarget(int count, int parallel, Action<int> run)
	{
		Parallel.ForEach(Partitioner.Create(Enumerable.Range(0, count), EnumerablePartitionerOptions.NoBuffering), new ParallelOptions { MaxDegreeOfParallelism = parallel }, run);
	}

	/// <summary>Runs on a thread of its own, as allocations are counted per thread and a pool thread may run other work between inputs.</summary>
	private static TargetResult RunOnOwnThread(MutationalRun run, List<byte[]> seeds)
	{
		TargetResult? result = null;
		Exception? failure = null;
		Thread thread = new(() =>
		{
			try
			{
				result = run.Run(seeds);
			}
			catch (Exception exception)
			{
				failure = exception;
			}
		}, 16 * 1024 * 1024);
		thread.IsBackground = true;
		thread.Name = run.Target.Name;
		thread.Start();
		thread.Join();
		return result ?? throw new FuzzException($"The run of {run.Target.Name} failed: {failure}");
	}

	private static int Coverage(FuzzPaths paths, List<string> arguments)
	{
		List<FuzzTarget> targets = Targets.Select(CommandLine.TakeOption(arguments, "--target"));
		double seconds = Number(CommandLine.TakeOption(arguments, "--time"), 300);
		int parallel = (int)Number(CommandLine.TakeOption(arguments, "--parallel"), Math.Min(4, Environment.ProcessorCount));
		int workers = (int)Number(CommandLine.TakeOption(arguments, "--workers"), 1);
		if (arguments.Count > 0)
		{
			return Unknown(string.Join(' ', arguments));
		}

		if (!RuntimeInformation.IsOSPlatform(OSPlatform.Linux))
		{
			throw new FuzzException("The coverage mode runs on Linux only: libfuzzer-dotnet talks to the .NET process through System V shared memory and fork.");
		}

		Recording recording = RecordWithWarnings(paths);
		LibFuzzerRunner runner = new(paths);
		runner.Prepare();
		TargetResult[] results = new TargetResult[targets.Count];
		ForEachTarget(targets.Count, parallel, index =>
		{
			FuzzTarget target = targets[index];
			results[index] = runner.Run(target, [.. target.Seeds(recording), .. Stored(paths, target)], TimeSpan.FromSeconds(seconds), workers);
			TargetResult result = results[index];
			Console.WriteLine($"{target.Name}: {result.Executions:N0} executions in {result.Seconds:F0} s, ft {result.Features}, corpus {result.Corpus}, {result.Failures.Count} failures.");
		});

		return Report.Finish(paths.LibFuzzer, paths.Root, "libFuzzer", [.. results], recording.Warnings);
	}

	private static int Seed(FuzzPaths paths, List<string> arguments)
	{
		List<FuzzTarget> targets = Targets.Select(CommandLine.TakeOption(arguments, "--target"));
		if (arguments.Count > 0)
		{
			return Unknown(string.Join(' ', arguments));
		}

		Recording recording = RecordWithWarnings(paths);
		foreach (FuzzTarget target in targets)
		{
			string directory = Path.Combine(paths.Seeds, Targets.FileName(target));
			SaveCorpus(directory, [.. target.Seeds(recording)]);
			Console.WriteLine($"{target.Name}: {Directory.GetFiles(directory).Length} seeds in {paths.Relative(directory)}.");
		}

		return 0;
	}

	private static int Repro(FuzzPaths paths, List<string> arguments)
	{
		string? name = CommandLine.TakeOption(arguments, "--target");
		if (arguments.Count is 0)
		{
			return Unknown("repro without a path");
		}

		int failed = 0;
		foreach (string path in arguments.SelectMany<string, string>(static path => Directory.Exists(path) ? Directory.EnumerateFiles(path).Where(static file => !file.EndsWith(".txt", StringComparison.Ordinal)).Order(StringComparer.Ordinal) : [path]))
		{
			FuzzTarget target = Targets.Find(name ?? Path.GetFileName(Path.GetDirectoryName(Path.GetFullPath(path))) ?? "");
			byte[] input = File.ReadAllBytes(path);
			long started = Stopwatch.GetTimestamp();
			Execution execution = Executor.Execute(target, input, slow: null);
			double milliseconds = Stopwatch.GetElapsedTime(started).TotalMilliseconds;
			if (execution.Failure is { } failure)
			{
				++failed;
				Console.WriteLine($"FAIL {target.Name} {paths.Relative(Path.GetFullPath(path))} ({input.Length} bytes, {milliseconds:F0} ms): {failure.Message}");
				Console.WriteLine(failure.Details);
			}
			else
			{
				Console.WriteLine($"ok   {target.Name} {paths.Relative(Path.GetFullPath(path))} ({input.Length} bytes, {milliseconds:F0} ms, {execution.Allocated:N0} bytes allocated): {execution.Outcome}");
			}
		}

		return failed is 0 ? 0 : 1;
	}

	private static int List(List<string> arguments)
	{
		foreach (FuzzTarget target in Targets.Select(CommandLine.TakeOption(arguments, "--target")))
		{
			Console.WriteLine($"{target.Name}: {target.Description}.");
		}

		return 0;
	}

	/// <summary>The process that libfuzzer-dotnet starts: runs the SharpFuzz loop for the target that --target or TLS_FUZZ_TARGET names until libFuzzer stops it.</summary>
	private static int LibFuzzer(List<string> arguments)
	{
		string name = CommandLine.TakeOption(arguments, "--target") ?? Environment.GetEnvironmentVariable(TargetVariable) ?? throw new InvalidOperationException($"Set {TargetVariable} or pass --target.");
		FuzzTarget target = Targets.Find(name);
		SharpFuzz.Fuzzer.LibFuzzer.Run(input => Executor.ExecuteOrThrow(target, input));
		return 0;
	}

	private static Recording RecordWithWarnings(FuzzPaths paths)
	{
		long started = Stopwatch.GetTimestamp();
		Recording recording = Recording.Record(paths.Root);
		Console.WriteLine($"Recorded {recording.Handshakes.Count} honest handshakes in {Stopwatch.GetElapsedTime(started).TotalSeconds:F1} s.");
		foreach (string warning in recording.Warnings)
		{
			Console.WriteLine($"warning: {warning}");
		}

		return recording;
	}

	/// <summary>Loads the minimized libFuzzer corpus and the built-in corpus saved with --save-corpus.</summary>
	private static IEnumerable<byte[]> Stored(FuzzPaths paths, FuzzTarget target)
	{
		return [.. Files(Path.Combine(paths.Minimized, Targets.FileName(target))), .. Files(Path.Combine(paths.Corpus, Targets.FileName(target)))];
	}

	/// <summary>Reads files in ordinal filename order, returning an empty sequence for a missing directory.</summary>
	private static IEnumerable<byte[]> Files(string directory)
	{
		return Directory.Exists(directory) ? Directory.EnumerateFiles(directory).Order(StringComparer.Ordinal).Select(File.ReadAllBytes) : [];
	}

	/// <summary>Writes inputs as files named by their SHA-1 digest, as libFuzzer names its corpus files.</summary>
	public static void SaveCorpus(string directory, IEnumerable<byte[]> inputs)
	{
		Directory.CreateDirectory(directory);
		foreach (byte[] input in inputs)
		{
			File.WriteAllBytes(Path.Combine(directory, Convert.ToHexStringLower(SHA1.HashData(input))), input);
		}
	}

	private static double Number(string? text, double fallback)
	{
		return text is null ? fallback : double.Parse(text, CultureInfo.InvariantCulture);
	}

	private static int Unknown(string command)
	{
		Console.Error.WriteLine($"Unknown command or option {command}.");
		Console.Error.WriteLine(Usage);
		return 2;
	}
}

internal sealed class FuzzPaths(string root)
{
	public string Root { get; } = root;

	public string Output => Path.Combine(Root, "artifacts", "fuzz");

	public string Failures => Path.Combine(Output, "failures");

	public string Corpus => Path.Combine(Output, "corpus");

	public string Seeds => Path.Combine(Output, "seeds");

	public string LibFuzzer => Path.Combine(Output, "libfuzzer");

	public string Minimized => Path.Combine(LibFuzzer, "minimized");

	public string Relative(string path)
	{
		return Path.GetRelativePath(Root, path).Replace('\\', '/');
	}
}

/// <summary>Saves the current input and ends the process when an input runs past the hang limit: a thread stuck in a loop cannot be stopped otherwise.</summary>
internal sealed class Watchdog(Func<List<MutationalRun>> runs, FuzzPaths paths) : IDisposable
{
	private static readonly TimeSpan HangLimit = TimeSpan.FromSeconds(30);

	private readonly Timer _timer = new(_ =>
		{
			foreach (MutationalRun run in runs())
			{
				long started = Volatile.Read(ref run.InputStarted);
				if (started is not 0 && Stopwatch.GetElapsedTime(started) > HangLimit)
				{
					Failure hang = new(run.Target.Name, "hang", "hang", $"An input ran for more than {HangLimit.TotalSeconds} s.", "", "", run.Current.Length);
					Failure saved = Executor.Save(hang, run.Current, Path.Combine(paths.Failures, Targets.FileName(run.Target)), paths.Root);
					Console.WriteLine($"HANG {run.Target.Name}: {saved.Reproducer}");
					Environment.Exit(1);
				}
			}
		}, null, TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(1));

	public void Dispose()
	{
		_timer.Dispose();
	}
}
