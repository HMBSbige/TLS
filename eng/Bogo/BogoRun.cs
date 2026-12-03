using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;

namespace Bogo;

/// <param name="Selection">Semicolon-separated globs of test names, for the runner's -test.</param>
/// <param name="ShimExtraFlags">Semicolon-separated flags that the runner adds to each shim command line, for a diagnostic run.</param>
/// <param name="Workers">How many tests run at once, for the runner's -num-workers.</param>
/// <param name="Configuration">The configuration that the shim is built in.</param>
/// <param name="Skip">Semicolon-separated globs of test names that the selection leaves out, for the runner's -skip; empty for none.</param>
internal sealed record RunOptions(string Selection, string ShimExtraFlags, int Workers, string Configuration, string Skip = "");

/// <summary>
/// Fetches the pinned BoringSSL, builds its runner and the shim, and runs the runner twice: with -bogo-explain and -include-disabled, which lists every selected test with what it lacks, then to run the tests.
/// </summary>
internal sealed class BogoRun(BogoPaths paths, RunOptions options)
{
	/// <summary>Makes the shim write what a test lacks instead of running it (ShimExplanation.Flag).</summary>
	private const string ExplainFlag = "-bogo-explain";

	/// <summary>Makes the shim write its catalog of capabilities (Capabilities.Flag).</summary>
	private const string CatalogFlag = "-bogo-capabilities";

	/// <summary>How long the runner waits for a silent shim, 15 seconds by default, which many of the expected DTLS failures wait out.</summary>
	private const string IdleTimeout = "5s";

	/// <summary>
	/// The variables by which the runner runs one shard of its selection (ssl/test/runner/sharding.go): those of a sharding harness, and their RUNNER_ forms, which the runner moves them to at startup and reads.
	/// </summary>
	private static readonly string[] ShardingVariables = ["TEST_TOTAL_SHARDS", "TEST_SHARD_INDEX", "TEST_SHARD_STATUS_FILE", "RUNNER_TEST_TOTAL_SHARDS", "RUNNER_TEST_SHARD_INDEX", "RUNNER_TEST_SHARD_STATUS_FILE"];

	/// <summary>Fetches the pinned commit into artifacts/boringssl, unless it is checked out already.</summary>
	/// <exception cref="InvalidOperationException">
	/// The checkout is of another commit and has staged, unstaged or untracked changes, which checking out the pinned one would discard or mix with it.
	/// </exception>
	public static async Task FetchAsync(BogoPaths paths, BoringSslLock pin, CancellationToken cancellationToken)
	{
		string checkout = paths.Checkout;
		// In a worktree of the repository, artifacts/boringssl can be a linked worktree, whose .git is a file.
		string git = Path.Combine(checkout, ".git");
		if (!Directory.Exists(git) && !File.Exists(git))
		{
			Directory.CreateDirectory(checkout);
			await ChildProcess.RunAsync("git", ["init", "--quiet", checkout], cancellationToken: cancellationToken);
			await ChildProcess.RunAsync("git", ["-C", checkout, "remote", "add", "origin", pin.Repository], cancellationToken: cancellationToken);
		}

		string head;
		try
		{
			head = await ChildProcess.ReadAsync("git", ["-C", checkout, "rev-parse", "--verify", "--quiet", "HEAD"], cancellationToken: cancellationToken);
		}
		catch (InvalidOperationException)
		{
			head = "";
		}

		if (head != pin.Commit)
		{
			// Checking out the pinned commit would discard changes made by hand or mix them with it; keeping them or not is for the user.
			List<string> changes = await ReadLocalChangesAsync(checkout, cancellationToken);
			if (changes.Count > 0)
			{
				string relative = paths.Relative(checkout);
				// git stash needs a commit, which a checkout lacks when git init created it and no fetch has filled it.
				string aside = head.Length > 0 ? $"From the repository root, git -C {relative} stash --include-untracked sets them aside" : $"{relative} has no commit, which git stash needs, so move the listed files out of it and unstage any staged ones";
				throw new InvalidOperationException($"{relative} has local changes, which checking out BoringSSL {pin.Commit} would discard or mix with it:\n{string.Join('\n', changes.Select(static change => "  " + change))}\n{aside}; then fetch again with dotnet run --project eng/Bogo -- fetch.");
			}

			Console.WriteLine($"Fetching BoringSSL {pin.Commit}");
			await ChildProcess.RunAsync("git", ["-C", checkout, "remote", "set-url", "origin", pin.Repository], cancellationToken: cancellationToken);
			await ChildProcess.RunAsync("git", ["-C", checkout, "fetch", "--quiet", "--depth", "1", "origin", pin.Commit], cancellationToken: cancellationToken);
			await ChildProcess.RunAsync("git", ["-C", checkout, "-c", "advice.detachedHead=false", "checkout", "--quiet", "--force", "FETCH_HEAD"], cancellationToken: cancellationToken);
		}
	}

	/// <summary>
	/// Porcelain status entries for staged, unstaged and untracked files in the runner checkout.
	/// </summary>
	/// <remarks>A run writes nothing into the checkout, as the runner goes to <see cref="BogoPaths.Bin" />, so whatever this finds was changed by hand.</remarks>
	public static async Task<List<string>> ReadLocalChangesAsync(string checkout, CancellationToken cancellationToken)
	{
		string status = await ChildProcess.ReadAsync("git", ["-C", checkout, "status", "--porcelain", "--untracked-files=all"], cancellationToken: cancellationToken);
		return [.. status.ReplaceLineEndings("\n").Split('\n', StringSplitOptions.RemoveEmptyEntries)];
	}

	/// <exception cref="InvalidOperationException">A build failed, or the runner wrote no results.</exception>
	public async Task<RunInfo> RunAsync(BoringSslLock pin, CancellationToken cancellationToken)
	{
		Directory.CreateDirectory(paths.Bin);
		Directory.CreateDirectory(paths.Output);
		// Removing stale metadata prevents an interrupted run from pairing old metadata with partial results.
		File.Delete(paths.RunInfo);
		await FetchAsync(paths, pin, cancellationToken);
		List<string> changes = await ReadLocalChangesAsync(paths.Checkout, cancellationToken);
		if (changes.Count > 0)
		{
			string checkout = paths.Relative(paths.Checkout);
			Console.WriteLine($"{checkout} has local changes, which the runner is built with, so the run is diagnostic, and check --fix refuses its results:");
			Console.WriteLine(string.Join('\n', changes.Select(static change => "  " + change)));
			Console.WriteLine($"From the repository root, git -C {checkout} stash --include-untracked sets them aside, for a run of the pinned commit as it is.");
		}

		Console.WriteLine("Building the runner");
		await ChildProcess.RunAsync("go", ["test", "-c", "-o", paths.Runner, "./ssl/test/runner"], paths.Checkout, cancellationToken);
		Console.WriteLine("Building the shim");
		await ChildProcess.RunAsync("dotnet", ["publish", paths.ShimProject, "-c", options.Configuration, "-r", RuntimeInformation.RuntimeIdentifier, "-o", paths.ShimOutput, "--nologo", "-v", "quiet"], cancellationToken: cancellationToken);

		string shim = paths.Shim;
		await File.WriteAllTextAsync(paths.Catalog, await ChildProcess.ReadAsync(shim, [CatalogFlag], cancellationToken: cancellationToken) + "\n", cancellationToken);

		Console.WriteLine("Listing the tests and what they lack");
		DateTimeOffset started = DateTimeOffset.UtcNow;
		Stopwatch watch = Stopwatch.StartNew();
		string explainFlags = options.ShimExtraFlags.Length is 0 ? ExplainFlag : $"{options.ShimExtraFlags};{ExplainFlag}";
		await RunRunnerAsync(shim, paths.Explanations, paths.ExplanationLog, ["-include-disabled", "-shim-extra-flags", explainFlags], cancellationToken);
		int selected = RunnerOutput.ReadResults(paths.Explanations).Count;

		Console.WriteLine($"Running {selected} tests");
		await RunRunnerAsync(shim, paths.Results, paths.RunnerLog, options.ShimExtraFlags.Length is 0 ? [] : ["-shim-extra-flags", options.ShimExtraFlags], cancellationToken);

		string subject = await ChildProcess.ReadAsync("git", ["-C", paths.Checkout, "log", "-1", "--format=%s"], cancellationToken: cancellationToken);
		string go = await ChildProcess.ReadAsync("go", ["env", "GOVERSION"], paths.Checkout, cancellationToken);
		string dotnet = await ChildProcess.ReadAsync("dotnet", ["--version"], cancellationToken: cancellationToken);
		RunInfo run = new(pin.Commit, subject, go, dotnet, RuntimeInformation.OSDescription, started, watch.Elapsed.TotalSeconds, options.Selection, options.ShimExtraFlags, changes, paths.Protocol.Name);
		run.Write(paths.RunInfo);
		return run;
	}

	/// <summary>
	/// Runs the runner on the selected tests.
	/// It exits with 1 whenever a test fails, which a run expects, so only missing results are an error.
	/// It leaves the certificates of the tests in its temporary directory when it ends with failures, as os.Exit skips its cleanup, so each pass gets a directory of its own, removed afterwards.
	/// </summary>
	private async Task RunRunnerAsync(string shim, string results, string log, IEnumerable<string> arguments, CancellationToken cancellationToken)
	{
		File.Delete(results);
		Directory.CreateDirectory(paths.Temp);
		List<string> common = ["-test.run", "TestAll", "-test.timeout", "0", "-shim-path", shim, "-shim-config", paths.Config, "-test", options.Selection, "-num-workers", options.Workers.ToString(CultureInfo.InvariantCulture), "-idle-timeout", IdleTimeout, "-allow-unimplemented", "-pipe", "-json-output", results];
		if (options.Skip.Length is not 0)
		{
			common.AddRange(["-skip", options.Skip]);
		}

		try
		{
			await ChildProcess.RunLoggedAsync(paths.Runner, [.. common, .. arguments], paths.Output, log, environment => SetRunnerEnvironment(environment, paths.Temp), cancellationToken);
		}
		finally
		{
			try
			{
				Directory.Delete(paths.Temp, recursive: true);
			}
			catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
			{
				// A shim that the boundary is still ending can hold a certificate open; the next pass removes the rest.
				await Console.Error.WriteLineAsync($"Could not remove {paths.Relative(paths.Temp)}: {exception.Message}");
			}
		}

		if (!File.Exists(results))
		{
			throw new InvalidOperationException($"The runner wrote no results to {paths.Relative(results)}; see {paths.Relative(log)}.");
		}
	}

	/// <summary>
	/// Sets the runner's temporary directory and removes the <see cref="ShardingVariables" />, which a sharding harness can leave: both passes would run one shard alone, and check would take the expected failures of the other shards for unselected tests.
	/// </summary>
	internal static void SetRunnerEnvironment(IDictionary<string, string?> environment, string temp)
	{
		environment["TMP"] = temp;
		environment["TEMP"] = temp;
		environment["TMPDIR"] = temp;
		foreach (string name in ShardingVariables)
		{
			environment.Remove(name);
		}
	}
}
