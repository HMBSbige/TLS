namespace Bogo.Tests;

public class BogoRunTests
{
	private static readonly string TestsDirectory = Path.Combine(Path.GetTempPath(), "bogo-tests");

	[Test]
	public async Task ReadLocalChanges_ListsTheChangedAndUntrackedFiles(CancellationToken cancellationToken)
	{
		string checkout = await CreateCheckoutAsync(cancellationToken);
		try
		{
			await Assert.That(await BogoRun.ReadLocalChangesAsync(checkout, cancellationToken)).IsEmpty();

			await File.AppendAllTextAsync(Path.Combine(checkout, "runner.go"), "// Changed.\n", cancellationToken);
			Directory.CreateDirectory(Path.Combine(checkout, "extra"));
			await File.WriteAllTextAsync(Path.Combine(checkout, "extra", "more.go"), "package extra\n", cancellationToken);

			List<string> changes = await BogoRun.ReadLocalChangesAsync(checkout, cancellationToken);

			await Assert.That(string.Join("|", changes)).IsEqualTo(" M runner.go|?? extra/more.go");
		}
		finally
		{
			Delete(checkout);
		}
	}

	[Test]
	public async Task Fetch_OfAnotherCommitOverLocalChanges_RefusesAndKeepsThem(CancellationToken cancellationToken)
	{
		(string upstream, string root, string first, string second) = await CreateCheckoutOfAnOlderCommitAsync(cancellationToken);
		try
		{
			BogoPaths paths = new(root, BogoProtocol.Dtls);
			string runner = Path.Combine(paths.Checkout, "runner.go");
			await File.AppendAllTextAsync(runner, "// Changed.\n", cancellationToken);
			await File.WriteAllTextAsync(Path.Combine(paths.Checkout, "extra.go"), "package extra\n", cancellationToken);

			InvalidOperationException? refusal = await Assert.That(() => BogoRun.FetchAsync(paths, new BoringSslLock(upstream, "main", second), cancellationToken)).ThrowsExactly<InvalidOperationException>();

			await Assert.That(refusal?.Message).IsEqualTo($"""
				artifacts/boringssl has local changes, which checking out BoringSSL {second} would discard or mix with it:
				   M runner.go
				  ?? extra.go
				From the repository root, git -C artifacts/boringssl stash --include-untracked sets them aside; then fetch again with dotnet run --project eng/Bogo -- fetch.
				""".ReplaceLineEndings("\n"));
			await Assert.That(await HeadAsync(paths.Checkout, cancellationToken)).IsEqualTo(first);
			await Assert.That((await File.ReadAllTextAsync(runner, cancellationToken)).ReplaceLineEndings("\n")).IsEqualTo("package runner\n// Changed.\n");
		}
		finally
		{
			Delete(upstream);
			Delete(root);
		}
	}

	[Test]
	public async Task Fetch_IntoACheckoutWithoutACommitOverLocalChanges_RefusesAndSuggestsMovingThem(CancellationToken cancellationToken)
	{
		string root = Path.Combine(TestsDirectory, Guid.NewGuid().ToString("N"));
		try
		{
			// A fetch that failed after git init leaves the checkout without a commit, where git stash fails.
			BogoPaths paths = new(root, BogoProtocol.Dtls);
			Directory.CreateDirectory(paths.Checkout);
			await ChildProcess.ReadAsync("git", ["-C", paths.Checkout, "init", "--quiet"], cancellationToken: cancellationToken);
			string extra = Path.Combine(paths.Checkout, "extra.go");
			await File.WriteAllTextAsync(extra, "package extra\n", cancellationToken);
			// The refusal comes before any fetch, so the upstream need not exist.
			string upstream = Path.Combine(TestsDirectory, Guid.NewGuid().ToString("N"));

			InvalidOperationException? refusal = await Assert.That(() => BogoRun.FetchAsync(paths, new BoringSslLock(upstream, "main", "0123456789abcdef0123456789abcdef01234567"), cancellationToken)).ThrowsExactly<InvalidOperationException>();

			await Assert.That(refusal?.Message).IsEqualTo("""
				artifacts/boringssl has local changes, which checking out BoringSSL 0123456789abcdef0123456789abcdef01234567 would discard or mix with it:
				  ?? extra.go
				artifacts/boringssl has no commit, which git stash needs, so move the listed files out of it and unstage any staged ones; then fetch again with dotnet run --project eng/Bogo -- fetch.
				""".ReplaceLineEndings("\n"));
			await Assert.That((await File.ReadAllTextAsync(extra, cancellationToken)).ReplaceLineEndings("\n")).IsEqualTo("package extra\n");
		}
		finally
		{
			Delete(root);
		}
	}

	[Test]
	public async Task Fetch_OfAnotherCommitAsItIs_ChecksOutThePinnedCommit(CancellationToken cancellationToken)
	{
		(string upstream, string root, _, string second) = await CreateCheckoutOfAnOlderCommitAsync(cancellationToken);
		try
		{
			BogoPaths paths = new(root, BogoProtocol.Dtls);

			await BogoRun.FetchAsync(paths, new BoringSslLock(upstream, "main", second), cancellationToken);

			await Assert.That(await HeadAsync(paths.Checkout, cancellationToken)).IsEqualTo(second);
			await Assert.That((await File.ReadAllTextAsync(Path.Combine(paths.Checkout, "runner.go"), cancellationToken)).ReplaceLineEndings("\n")).IsEqualTo("package runner\n// Second.\n");
		}
		finally
		{
			Delete(upstream);
			Delete(root);
		}
	}

	[Test]
	public async Task Fetch_IntoALinkedWorktree_ChecksOutThePinnedCommit(CancellationToken cancellationToken)
	{
		(string upstream, string root, string first, string second) = await CreateCheckoutOfAnOlderCommitAsync(cancellationToken);
		string linkedRoot = Path.Combine(TestsDirectory, Guid.NewGuid().ToString("N"));
		try
		{
			// A worktree of the repository can have artifacts/boringssl as a linked worktree of another checkout, whose .git is a file.
			BogoPaths paths = new(linkedRoot, BogoProtocol.Dtls);
			await ChildProcess.ReadAsync("git", ["-C", new BogoPaths(root, BogoProtocol.Dtls).Checkout, "worktree", "add", "--quiet", "--detach", paths.Checkout, first], cancellationToken: cancellationToken);

			await BogoRun.FetchAsync(paths, new BoringSslLock(upstream, "main", second), cancellationToken);

			await Assert.That(await HeadAsync(paths.Checkout, cancellationToken)).IsEqualTo(second);
		}
		finally
		{
			Delete(upstream);
			Delete(root);
			Delete(linkedRoot);
		}
	}

	[Test]
	public async Task RunnerEnvironment_LeavesOutTheVariablesThatRunOneShardOfTheTests()
	{
		// Inherited, they would have both passes run one shard, and check take the tests of the other shards for unselected.
		Dictionary<string, string?> environment = new(StringComparer.OrdinalIgnoreCase)
		{
			["PATH"] = "bin",
			["TEST_TOTAL_SHARDS"] = "2",
			["TEST_SHARD_INDEX"] = "1",
			["TEST_SHARD_STATUS_FILE"] = "status",
			["RUNNER_TEST_TOTAL_SHARDS"] = "2",
			["RUNNER_TEST_SHARD_INDEX"] = "1",
			["RUNNER_TEST_SHARD_STATUS_FILE"] = "status"
		};

		BogoRun.SetRunnerEnvironment(environment, "tmp");

		await Assert.That(string.Join(";", environment.OrderBy(static pair => pair.Key, StringComparer.Ordinal).Select(static pair => $"{pair.Key}={pair.Value}"))).IsEqualTo("PATH=bin;TEMP=tmp;TMP=tmp;TMPDIR=tmp");
	}

	/// <summary>
	/// A bare upstream with two commits on main, and a root whose artifacts/boringssl holds the first as a run fetches it, as after the lock file moved on to the second.
	/// </summary>
	/// <remarks>
	/// The upstream is a local path, so nothing goes over the network, and bare, as a remote is.
	/// The checkout holds the first commit alone, as a fetched one does; a clone of both would already hold the second.
	/// </remarks>
	private static async Task<(string Upstream, string Root, string First, string Second)> CreateCheckoutOfAnOlderCommitAsync(CancellationToken cancellationToken)
	{
		string work = await CreateCheckoutAsync(cancellationToken);
		string upstream = Path.Combine(TestsDirectory, Guid.NewGuid().ToString("N"));
		string root = Path.Combine(TestsDirectory, Guid.NewGuid().ToString("N"));
		try
		{
			await ChildProcess.ReadAsync("git", ["-C", work, "branch", "--quiet", "-M", "main"], cancellationToken: cancellationToken);
			string first = await HeadAsync(work, cancellationToken);
			await File.AppendAllTextAsync(Path.Combine(work, "runner.go"), "// Second.\n", cancellationToken);
			await CommitAsync(work, ["-a", "-m", "Second"], cancellationToken);
			string second = await HeadAsync(work, cancellationToken);
			await ChildProcess.ReadAsync("git", ["clone", "--quiet", "--bare", "--no-local", work, upstream], cancellationToken: cancellationToken);
			await BogoRun.FetchAsync(new BogoPaths(root, BogoProtocol.Dtls), new BoringSslLock(upstream, "main", first), cancellationToken);
			Delete(work);
			return (upstream, root, first, second);
		}
		catch
		{
			TryDelete(work, upstream, root);
			throw;
		}
	}

	private static async Task<string> CreateCheckoutAsync(CancellationToken cancellationToken)
	{
		string checkout = Path.Combine(TestsDirectory, Guid.NewGuid().ToString("N"));
		Directory.CreateDirectory(checkout);
		try
		{
			await File.WriteAllTextAsync(Path.Combine(checkout, "runner.go"), "package runner\n", cancellationToken);
			await ChildProcess.ReadAsync("git", ["-C", checkout, "init", "--quiet"], cancellationToken: cancellationToken);
			await ChildProcess.ReadAsync("git", ["-C", checkout, "add", "runner.go"], cancellationToken: cancellationToken);
			await CommitAsync(checkout, ["-m", "Pinned"], cancellationToken);
			return checkout;
		}
		catch
		{
			TryDelete(checkout);
			throw;
		}
	}

	/// <summary>Deletes what a fixture made before it failed, so that it throws its own failure rather than one of the cleanup.</summary>
	private static void TryDelete(params string[] directories)
	{
		foreach (string directory in directories)
		{
			try
			{
				Delete(directory);
			}
			catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
			{
				// A git that a cancellation killed can still hold a file; what is left stays in the temporary directory.
			}
		}
	}

	private static Task CommitAsync(string repository, string[] arguments, CancellationToken cancellationToken)
	{
		return ChildProcess.ReadAsync("git", ["-C", repository, "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=no-hooks", "commit", "--quiet", .. arguments], cancellationToken: cancellationToken);
	}

	private static Task<string> HeadAsync(string repository, CancellationToken cancellationToken)
	{
		return ChildProcess.ReadAsync("git", ["-C", repository, "rev-parse", "HEAD"], cancellationToken: cancellationToken);
	}

	private static void Delete(string directory)
	{
		if (!Directory.Exists(directory))
		{
			return;
		}

		// Windows requires clearing read-only attributes on Git objects before recursive deletion.
		foreach (string file in Directory.EnumerateFiles(directory, "*", SearchOption.AllDirectories))
		{
			File.SetAttributes(file, FileAttributes.Normal);
		}

		Directory.Delete(directory, recursive: true);
	}
}
