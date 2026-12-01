using System.Diagnostics;
using System.Formats.Tar;
using System.Text;

namespace RfcTrace.Changes;

internal sealed class GitException(string message) : Exception(message);

/// <summary>Runs the git command line in a repository; no library, so that what it sees is what git sees.</summary>
internal static class Git
{
	/// <summary>The top-level directories that the tool reads and a snapshot copies: the code, the tests and the requirement files.</summary>
	public static readonly IReadOnlyList<string> SnapshotDirectories = ["src", "tests", Workspace.DataDirectory];

	/// <exception cref="GitException">git exits with an error or cannot be started.</exception>
	public static async Task<string> RunAsync(string root, params IReadOnlyList<string> arguments)
	{
		using Process process = Start(root, arguments, redirectInput: false);
		Task<string> output = process.StandardOutput.ReadToEndAsync();
		Task<string> error = process.StandardError.ReadToEndAsync();
		await process.WaitForExitAsync();
		await Task.WhenAll(output, error);
		if (process.ExitCode is not 0)
		{
			throw new GitException($"git {string.Join(' ', arguments)} failed: {(await error).Trim()}");
		}

		return await output;
	}

	/// <summary>Resolves a revision to the SHA of a commit, or returns null when it names none.</summary>
	public static async Task<string?> TryResolveCommitAsync(string root, string revision)
	{
		try
		{
			return (await RunAsync(root, "rev-parse", "--verify", "--quiet", revision + "^{commit}")).Trim();
		}
		catch (GitException)
		{
			return null;
		}
	}

	/// <summary>
	/// Resolves the base of impact and diff: the merge base of <paramref name="revision"/> and HEAD.
	/// With <paramref name="fallBack"/>, an unresolved revision is retried under origin/.
	/// </summary>
	/// <returns>The SHA of the merge base and a description of it for the output.</returns>
	public static async Task<(string Commit, string Description)> ResolveBaseAsync(string root, string revision, bool fallBack)
	{
		string name = revision;
		string? commit = await TryResolveCommitAsync(root, revision);
		if (commit is null && fallBack)
		{
			name = "origin/" + revision;
			commit = await TryResolveCommitAsync(root, name);
		}

		if (commit is null)
		{
			throw new GitException($"{revision} names no commit.");
		}

		string head = await TryResolveCommitAsync(root, "HEAD") ?? throw new GitException("HEAD names no commit.");
		string mergeBase = (await RunAsync(root, "merge-base", commit, head)).Trim();
		return (mergeBase, mergeBase == commit ? $"{name} ({Short(mergeBase)})" : $"the merge base of {name} and HEAD ({Short(mergeBase)})");
	}

	public static string Short(string sha)
	{
		return sha.Length > 12 ? sha[..12] : sha;
	}

	/// <summary>Writes <see cref="SnapshotDirectories"/> as a commit has them to a directory, with git archive.</summary>
	public static async Task ExtractCommitAsync(string root, string commit, string directory)
	{
		string names = await RunAsync(root, "ls-tree", "--name-only", "-z", commit);
		List<string> present = [.. names.Split('\0', StringSplitOptions.RemoveEmptyEntries).Where(SnapshotDirectories.Contains)];
		Directory.CreateDirectory(directory);
		if (present.Count is 0)
		{
			return;
		}

		using Process process = Start(root, ["archive", "--format=tar", commit, "--", .. present], redirectInput: false);
		Task<string> error = process.StandardError.ReadToEndAsync();
		try
		{
			await TarFile.ExtractToDirectoryAsync(process.StandardOutput.BaseStream, directory, overwriteFiles: true);

			// The reader stops at the end-of-archive marker, but git still writes the padding of the last record and blocks until it is read.
			await process.StandardOutput.BaseStream.CopyToAsync(Stream.Null);
		}
		catch (Exception exception) when (exception is InvalidDataException or IOException)
		{
			process.Kill(true);
			await process.WaitForExitAsync();
			throw new GitException($"git archive {commit} failed: {(await error).Trim()} {exception.Message}".Trim());
		}

		await process.WaitForExitAsync();
		if (process.ExitCode is not 0)
		{
			throw new GitException($"git archive {commit} failed: {(await error).Trim()}");
		}
	}

	/// <summary>Writes <see cref="SnapshotDirectories"/> as the index has them to a directory, with git checkout-index.</summary>
	public static async Task ExtractIndexAsync(string root, string directory)
	{
		Directory.CreateDirectory(directory);
		string files = await RunAsync(root, ["ls-files", "-z", "--", .. SnapshotDirectories]);
		if (files.Length is 0)
		{
			return;
		}

		string prefix = Path.GetFullPath(directory).Replace('\\', '/').TrimEnd('/') + "/";
		using Process process = Start(root, ["checkout-index", "-z", "--stdin", "--prefix=" + prefix], redirectInput: true);
		Task<string> error = process.StandardError.ReadToEndAsync();
		Task<string> output = process.StandardOutput.ReadToEndAsync();
		await process.StandardInput.WriteAsync(files);
		process.StandardInput.Close();
		await process.WaitForExitAsync();
		await output;
		if (process.ExitCode is not 0)
		{
			throw new GitException($"git checkout-index failed: {(await error).Trim()}");
		}
	}

	private static Process Start(string root, IReadOnlyList<string> arguments, bool redirectInput)
	{
		ProcessStartInfo start = new("git")
		{
			RedirectStandardOutput = true,
			RedirectStandardError = true,
			RedirectStandardInput = redirectInput,
			StandardOutputEncoding = Encoding.UTF8,
			StandardErrorEncoding = Encoding.UTF8,
			UseShellExecute = false,
			CreateNoWindow = true
		};
		if (redirectInput)
		{
			start.StandardInputEncoding = new UTF8Encoding(false);
		}

		start.ArgumentList.Add("-C");
		start.ArgumentList.Add(root);
		foreach (string argument in arguments)
		{
			start.ArgumentList.Add(argument);
		}

		try
		{
			return Process.Start(start) ?? throw new GitException("git could not be started.");
		}
		catch (System.ComponentModel.Win32Exception exception)
		{
			throw new GitException($"git could not be started: {exception.Message}");
		}
	}
}

/// <summary>A version of the repository in a directory: the working tree itself, or a temporary copy of a commit or the index.</summary>
/// <remarks>Disposing deletes a temporary copy, never the working tree.</remarks>
internal sealed class Snapshot : IDisposable
{
	private readonly string? _temporary;

	private Snapshot(string root, string description, string? temporary)
	{
		Root = root;
		Description = description;
		this._temporary = temporary;
	}

	public string Root { get; }

	/// <summary>What the snapshot is, for the output: "the working tree", "the index", "HEAD (1a2b3c4d5e6f)", "the merge base of main and HEAD (1a2b3c4d5e6f)".</summary>
	public string Description { get; }

	/// <summary>Fails every download: impact and diff do not read RFC texts, so a snapshot without them in its cache stays off the network.</summary>
	public static Task<byte[]> Offline(Uri _1, CancellationToken _2)
	{
		return Task.FromException<byte[]>(new HttpRequestException("Not downloaded: impact and diff do not read RFC texts."));
	}

	public static Snapshot WorkingTree(string root)
	{
		return new Snapshot(root, "the working tree", null);
	}

	public static Task<Snapshot> CommitAsync(string root, string commit, string description)
	{
		return ExtractAsync(description, directory => Git.ExtractCommitAsync(root, commit, directory));
	}

	public static Task<Snapshot> IndexAsync(string root)
	{
		return ExtractAsync("the index", directory => Git.ExtractIndexAsync(root, directory));
	}

	/// <summary>A snapshot of what is extracted to a new temporary directory, which does not outlive a failure to extract.</summary>
	private static async Task<Snapshot> ExtractAsync(string description, Func<string, Task> extract)
	{
		string directory = Path.Combine(Path.GetTempPath(), "rfc-snapshot-" + Guid.NewGuid().ToString("N"));
		Directory.CreateDirectory(directory);
		try
		{
			await extract(directory);
			return new Snapshot(directory, description, directory);
		}
		catch
		{
			Delete(directory);
			throw;
		}
	}

	public void Dispose()
	{
		if (_temporary is not null)
		{
			Delete(_temporary);
		}
	}

	private static void Delete(string directory)
	{
		if (!Directory.Exists(directory))
		{
			return;
		}

		foreach (string file in Directory.EnumerateFiles(directory, "*", SearchOption.AllDirectories))
		{
			File.SetAttributes(file, FileAttributes.Normal);
		}

		Directory.Delete(directory, true);
	}
}
