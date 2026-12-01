using RfcTrace.Changes;

namespace RfcTrace.Tests.Changes;

/// <summary>A <see cref="TestRepository"/> that is also a git repository, on branch main.</summary>
internal sealed class GitRepository : IDisposable
{
	private GitRepository(TestRepository repository)
	{
		Repository = repository;
	}

	public TestRepository Repository { get; }

	public string Root => Repository.Root;

	public static async Task<GitRepository> CreateAsync()
	{
		GitRepository git = new(new TestRepository());
		await git.RunAsync("init", "--quiet", "--initial-branch=main");
		await git.RunAsync("config", "user.name", "Test");
		await git.RunAsync("config", "user.email", "test@example.invalid");
		await git.RunAsync("config", "commit.gpgsign", "false");
		await git.RunAsync("config", "core.autocrlf", "false");
		await git.RunAsync("config", "core.hooksPath", "no-hooks");
		return git;
	}

	public GitRepository Write(string path, string text)
	{
		Repository.Write(path, text);
		return this;
	}

	/// <summary>Commits all changes and returns the commit ID.</summary>
	public async Task<string> CommitAsync(string message)
	{
		await RunAsync("add", "--all");
		await RunAsync("commit", "--quiet", "--allow-empty", "--message", message);
		return (await RunAsync("rev-parse", "HEAD")).Trim();
	}

	public Task<string> RunAsync(params string[] arguments)
	{
		return Git.RunAsync(Root, arguments);
	}

	/// <summary>Clears read-only attributes on Git objects before deleting the repository.</summary>
	public void Dispose()
	{
		foreach (string file in Directory.EnumerateFiles(Root, "*", SearchOption.AllDirectories))
		{
			File.SetAttributes(file, FileAttributes.Normal);
		}

		Repository.Dispose();
	}
}
