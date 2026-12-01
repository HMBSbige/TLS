using System.Diagnostics;
using System.Globalization;
using System.Security.Cryptography;
using System.Text.RegularExpressions;

namespace Fuzz;

/// <summary>
/// The coverage-guided mode: libFuzzer, through the libfuzzer-dotnet driver, runs each target in a copy of this tool whose Tls.dll and CryptoBase.X509.dll SharpFuzz instrumented, with the built-in targets' seeds as its corpus.
/// </summary>
/// <remarks>
/// The driver source is pinned by commit and SHA-256 digest and compiled with clang's -fsanitize=fuzzer.
/// libFuzzer stops at its first crash, so each worker starts it again while time remains.
/// The runner replays crash inputs without instrumentation to capture exceptions and save reproducers.
/// </remarks>
internal sealed partial class LibFuzzerRunner(FuzzPaths paths)
{
	private const string DriverCommit = "bd39d4e88d715ab460a929943645be2a186cde52";
	private const string DriverSha256 = "90f019e2e9ad3a0b93c7ecc2c5afb2fbfc8b5aab6aac51c7e0d349ec79354f36";
	private const string SharpFuzzVersion = "2.3.0";

	private string Output => paths.LibFuzzer;

	private string Driver => Path.Combine(Output, "driver", "libfuzzer-dotnet");

	private string Tools => Path.Combine(Output, "tools");

	private string Bin => Path.Combine(Output, "bin");

	/// <summary>Builds the driver, installs the SharpFuzz tool, and instruments a copy of this tool's output.</summary>
	public void Prepare()
	{
		if (!File.Exists(Driver))
		{
			string driver = Path.Combine(Output, "driver");
			string source = Path.Combine(driver, "libfuzzer-dotnet.cc");
			Directory.CreateDirectory(driver);
			using HttpClient http = new();
			byte[] code = http.GetByteArrayAsync($"https://raw.githubusercontent.com/Metalnem/libfuzzer-dotnet/{DriverCommit}/libfuzzer-dotnet.cc").GetAwaiter().GetResult();
			if (Convert.ToHexStringLower(SHA256.HashData(code)) is not DriverSha256)
			{
				throw new FuzzException($"libfuzzer-dotnet.cc of {DriverCommit} does not have the SHA-256 {DriverSha256}.");
			}

			File.WriteAllBytes(source, code);
			RunTool("clang++", ["-O2", "-fsanitize=fuzzer", source, "-o", Driver], "build libfuzzer-dotnet with clang (install clang and compiler-rt)");
		}

		string sharpfuzz = Path.Combine(Tools, "sharpfuzz");
		if (!File.Exists(sharpfuzz))
		{
			RunTool("dotnet", ["tool", "install", "SharpFuzz.CommandLine", "--version", SharpFuzzVersion, "--tool-path", Tools], "install the sharpfuzz tool");
		}

		if (Directory.Exists(Bin))
		{
			Directory.Delete(Bin, recursive: true);
		}

		Directory.CreateDirectory(Bin);
		foreach (string file in Directory.EnumerateFiles(AppContext.BaseDirectory))
		{
			File.Copy(file, Path.Combine(Bin, Path.GetFileName(file)));
		}

		foreach (string assembly in (string[])["Tls.dll", "CryptoBase.X509.dll"])
		{
			RunTool(sharpfuzz, [Path.Combine(Bin, assembly)], $"instrument {assembly}");
		}
	}

	public TargetResult Run(FuzzTarget target, List<byte[]> seeds, TimeSpan duration, int workers)
	{
		string name = Targets.FileName(target);
		string corpus = Path.Combine(Output, "corpus", name);
		string seedDirectory = Path.Combine(Output, "seeds", name);
		string crashes = Path.Combine(Output, "crashes", name);
		string logs = Path.Combine(Output, "logs");
		string log = Path.Combine(logs, $"{name}.log");
		foreach (string directory in (string[])[corpus, crashes, logs])
		{
			Directory.CreateDirectory(directory);
		}

		if (Directory.Exists(seedDirectory))
		{
			Directory.Delete(seedDirectory, recursive: true);
		}

		Program.SaveCorpus(seedDirectory, seeds);
		File.WriteAllText(log, "");
		Stopwatch clock = Stopwatch.StartNew();
		long executions = 0;
		long features = 0;
		Lock gate = new();
		// Workers reload inputs from the shared corpus using libFuzzer's -reload.
		// libFuzzer's own -fork mode crashes in its parent with libfuzzer-dotnet, whose LLVMFuzzerInitialize starts a .NET process there too.
		Parallel.For(0, workers, new ParallelOptions { MaxDegreeOfParallelism = workers }, _ =>
		{
			while (clock.Elapsed < duration - TimeSpan.FromSeconds(5))
			{
				int seconds = Math.Max(5, (int)(duration - clock.Elapsed).TotalSeconds);
				string output = RunLibFuzzer(target, [corpus, seedDirectory, $"-max_total_time={seconds}", "-timeout=10", "-rss_limit_mb=4096", $"-max_len={Mutator.MaxInputLength}", "-print_final_stats=1", $"-artifact_prefix={crashes}/"], TimeSpan.FromSeconds(seconds + 120));
				lock (gate)
				{
					File.AppendAllText(log, output);
					executions += ExecutedUnits().Matches(output).Sum(static match => long.Parse(match.Groups[1].Value, CultureInfo.InvariantCulture));
					features = Progress().Matches(output).Select(static match => long.Parse(match.Groups[1].Value, CultureInfo.InvariantCulture)).Append(features).Max();
				}

				if (!output.Contains("Test unit written", StringComparison.Ordinal))
				{
					break;
				}
			}
		});

		string minimized = Path.Combine(paths.Minimized, name);
		if (Directory.Exists(minimized))
		{
			Directory.Delete(minimized, recursive: true);
		}

		Directory.CreateDirectory(minimized);
		File.AppendAllText(log, RunLibFuzzer(target, ["-merge=1", "-timeout=10", $"-max_len={Mutator.MaxInputLength}", minimized, corpus, seedDirectory], TimeSpan.FromMinutes(10)));
		Dictionary<string, Failure> failures = [];
		foreach (string crash in Directory.EnumerateFiles(crashes).Order(StringComparer.Ordinal))
		{
			byte[] input = File.ReadAllBytes(crash);
			Execution execution = Executor.Execute(target, input, TimeSpan.FromSeconds(10));
			string file = Path.GetFileName(crash);
			string kind = file.Split('-')[0];
			Failure failure = execution.Failure ?? new Failure(target.Name, kind, $"libfuzzer:{kind}", $"libFuzzer reported {file}, which does not fail when run again uninstrumented: {execution.Outcome}", "", "", input.Length);
			if (!failures.ContainsKey(failure.Signature))
			{
				failures[failure.Signature] = Executor.Save(failure, input, Path.Combine(Output, "failures", name), paths.Root);
			}
		}

		return new TargetResult(target.Name, "libFuzzer", clock.Elapsed.TotalSeconds, executions, seeds.Count, Directory.GetFiles(minimized).Length, 0, features, [.. failures.Values]);
	}

	private string RunLibFuzzer(FuzzTarget target, List<string> arguments, TimeSpan limit)
	{
		ProcessStartInfo start = new(Driver, [.. arguments, $"--target_path={Path.Combine(Bin, "Fuzz")}", "--target_arg=libfuzzer"]) { RedirectStandardError = true, RedirectStandardOutput = true };
		start.Environment[Program.TargetVariable] = target.Name;
		start.Environment["DOTNET_TieredPGO"] = "0";
		using Process process = Process.Start(start) ?? throw new FuzzException("libfuzzer-dotnet did not start.");
		Task<string> output = process.StandardOutput.ReadToEndAsync();
		Task<string> error = process.StandardError.ReadToEndAsync();
		if (!process.WaitForExit(limit))
		{
			process.Kill(entireProcessTree: true);
			process.WaitForExit();
		}

		return output.GetAwaiter().GetResult() + error.GetAwaiter().GetResult();
	}

	private static void RunTool(string program, List<string> arguments, string purpose)
	{
		ProcessStartInfo start = new(program, arguments) { RedirectStandardError = true, RedirectStandardOutput = true };
		start.Environment["DOTNET_ROLL_FORWARD"] = "Major";
		using Process process = Process.Start(start) ?? throw new FuzzException($"Could not start {program} to {purpose}.");
		Task<string> output = process.StandardOutput.ReadToEndAsync();
		Task<string> error = process.StandardError.ReadToEndAsync();
		process.WaitForExit();
		if (process.ExitCode is not 0)
		{
			throw new FuzzException($"Could not {purpose}: {program} exited with {process.ExitCode}: {output.GetAwaiter().GetResult()}{error.GetAwaiter().GetResult()}");
		}
	}

	[GeneratedRegex(@"stat::number_of_executed_units:\s+(\d+)")]
	private static partial Regex ExecutedUnits();

	[GeneratedRegex(@"#\d+\s+\w+\s+cov: \d+ ft: (\d+)")]
	private static partial Regex Progress();
}
