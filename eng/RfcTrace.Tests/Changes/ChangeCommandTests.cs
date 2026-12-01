using RfcTrace.Changes;
using RfcTrace.Commands;
using RfcTrace.Model;

namespace RfcTrace.Tests.Changes;

public class ChangeCommandTests
{
	private sealed record Result(int Exit, string Output, string Error);

	private static async Task<Result> RunAsync(string command, GitRepository git, params string[] arguments)
	{
		Func<string, IReadOnlyList<string>, TextWriter, TextWriter, string?, Task<int>> run = command switch
		{
			"impact" => ImpactCommand.RunAsync,
			"diff" => DiffCommand.RunAsync,
			_ => throw new ArgumentOutOfRangeException(nameof(command), command, null)
		};
		StringWriter output = new();
		StringWriter error = new();
		int exit = await run(git.Root, arguments, output, error, null);
		return new Result(exit, output.ToString(), error.ToString());
	}

	private static async Task<GitRepository> FixtureAsync()
	{
		GitRepository git = await GitRepository.CreateAsync();
		git.Repository.Write(ChangeFixture.File());
		git.Write(ChangeFixture.SourcePath, ChangeFixture.Source).Write(ChangeFixture.TestsPath, ChangeFixture.Tests);
		await git.CommitAsync("Base");
		return git;
	}

	private static string Change(string find, string replace)
	{
		return ChangeFixture.Replace(ChangeFixture.Source, find, replace);
	}

	[Test]
	public async Task Impact_ComparesTheMergeBaseWithTheWorkingTree()
	{
		using GitRepository git = await FixtureAsync();
		await git.RunAsync("switch", "--quiet", "--create", "feature");
		git.Write(ChangeFixture.SourcePath, Change("Write(0);", "Write(10);"));
		await git.CommitAsync("Pad differently");
		await git.RunAsync("switch", "--quiet", "main");
		git.Write(ChangeFixture.SourcePath, Change("Write(count);", "Write(count * 2);"));
		await git.CommitAsync("Send differently on main");
		await git.RunAsync("switch", "--quiet", "feature");
		git.Write(ChangeFixture.SourcePath, Change("Write(0);", "Write(10);").Replace("Write(1);", "Write(11);", StringComparison.Ordinal));

		Result result = await RunAsync("impact", git);

		await Assert.That(result.Exit).IsEqualTo(0);
		await Assert.That(result.Error).IsEmpty();
		await Assert.That(result.Output).Contains("Compares the code of the merge base of main and HEAD (");
		await Assert.That(result.Output).Contains("2 requirements are affected: 2 to review, 0 for information.");
		await Assert.That(result.Output).Contains("#### 9999-4-1");
		await Assert.That(result.Output).Contains("#### 9999-4.2.1-1");
		await Assert.That(result.Output).DoesNotContain("#### 9999-1-1");
		await Assert.That(result.Output).Contains("""
			- The code an anchor marks changed: `Session.Pad` (src/Tls/Session.cs:14)

			```diff
			 public void Pad()
			 {
			-	Write(0);
			+	Write(10);
			 }
			```
			""".ReplaceLineEndings("\n"));
		await Assert.That(result.Output).Contains("- A member the text mentions changed: `Session.Helper` (src/Tls/Session.cs:19)");
	}

	[Test]
	public async Task Impact_Staged_ComparesHeadWithTheIndex()
	{
		using GitRepository git = await FixtureAsync();
		git.Write(ChangeFixture.SourcePath, Change("Write(0);", "Write(10);"));
		await git.RunAsync("add", ChangeFixture.SourcePath);
		git.Write(ChangeFixture.SourcePath, Change("Write(0);", "Write(10);").Replace("Write(count);", "Write(count * 2);", StringComparison.Ordinal));

		Result result = await RunAsync("impact", git, "--staged");

		await Assert.That(result.Exit).IsEqualTo(0);
		await Assert.That(result.Output).Contains("Compares the code of HEAD (");
		await Assert.That(result.Output).Contains("with the index.");
		await Assert.That(result.Output).Contains("#### 9999-4-1");
		await Assert.That(result.Output).DoesNotContain("#### 9999-1-1");
	}

	[Test]
	public async Task Impact_TestedConformingRequirement_IsForInformation()
	{
		using GitRepository git = await FixtureAsync();
		Requirement sending = ChangeFixture.Sending();
		sending.Sections = ["1", "A.1", "rfc8446#4.1 table 2"];
		git.Repository.Write(TestRepository.File9999(sending, ChangeFixture.Padding(), ChangeFixture.Buffering()));
		git.Write(ChangeFixture.SourcePath, Change("Write(count);", "Write(count * 2);"));

		Result result = await RunAsync("impact", git, "--base", "HEAD");

		await Assert.That(result.Output).Contains("1 requirement is affected: 0 to review, 1 for information.");
		await Assert.That(result.Output).Contains("""
			### For information

			These are conforming and have direct tests over each protocol that they concern, which fail if the behavior regresses.

			#### 9999-1-1

			- RFC 9999, §1, Appendix A.1, RFC 8446 §4.1 table 2, MUST NOT, applies to both
			- Status: conforming (from an anchor)
			- Tests: `SessionTests.Sends`

			> Senders MUST NOT change handshake message bytes upon retransmission.
			""".ReplaceLineEndings("\n"));
	}

	[Test]
	public async Task Impact_CommentOnly_AffectsNothing()
	{
		using GitRepository git = await FixtureAsync();
		git.Write(ChangeFixture.SourcePath, Change("// Writes the count.", "// Writes the count, unchanged."));

		Result result = await RunAsync("impact", git, "--base", "HEAD");

		await Assert.That(result.Output).Contains("No change of code affects a requirement.");
	}

	[Test]
	public async Task Impact_WritesToAFileAndTheJobSummary()
	{
		using GitRepository git = await FixtureAsync();
		git.Write(ChangeFixture.SourcePath, Change("Write(0);", "Write(10);"));
		string file = Path.Combine(git.Root, "impact.md");
		string summary = Path.Combine(git.Root, "summary.md");
		await File.WriteAllTextAsync(summary, "Before.\n");
		StringWriter output = new();

		int exit = await ImpactCommand.RunAsync(git.Root, ["--base", "HEAD", "--output", file], output, new StringWriter(), summary);

		await Assert.That(exit).IsEqualTo(0);
		await Assert.That(output.ToString()).IsEqualTo($"Wrote {file}.{Environment.NewLine}");
		string written = await File.ReadAllTextAsync(file);
		await Assert.That(written).Contains("#### 9999-4-1");
		await Assert.That(await File.ReadAllTextAsync(summary)).IsEqualTo("Before.\n" + written + "\n");
	}

	[Test]
	[Arguments("--base no-such-branch")]
	[Arguments("--staged --base main")]
	[Arguments("--unknown")]
	public async Task Impact_Errors_FailWithoutOutput(string arguments)
	{
		using GitRepository git = await FixtureAsync();

		Result result = await RunAsync("impact", git, arguments.Split(' '));

		await Assert.That(result.Exit).IsEqualTo(2);
		await Assert.That(result.Output).IsEmpty();
		await Assert.That(result.Error).IsNotEmpty();
	}

	[Test]
	[Arguments("impact")]
	[Arguments("diff")]
	public async Task WorkingTreeWhoseRequirementFileDoesNotParse_FailsAndSaysWhere(string command)
	{
		using GitRepository git = await FixtureAsync();
		git.Write(ChangeFixture.SourcePath, Change("Write(0);", "Write(10);"));
		git.Write("rfc/rfc9999.json", "{");

		Result result = await RunAsync(command, git, "--base", "HEAD");

		// Without the working-tree file, impact would report 9999-4-1, whose anchored Pad changed, as removed.
		// Unlike a base file, which may be of an older model, a working-tree file is of this version's model and so is to be fixed.
		await Assert.That(result.Exit).IsEqualTo(1);
		await Assert.That(result.Output).IsEmpty();
		await Assert.That(result.Error).StartsWith($"{command}: the requirement files of the working tree do not parse; fix them:\n  rfc/rfc9999.json line ".ReplaceLineEndings());
	}

	[Test]
	public async Task Impact_IndexWhoseRequirementFileDoesNotParse_FailsAndSaysWhere()
	{
		using GitRepository git = await FixtureAsync();
		git.Write("rfc/rfc9999.json", "{");
		await git.RunAsync("add", "rfc/rfc9999.json");

		Result result = await RunAsync("impact", git, "--staged");

		await Assert.That(result.Exit).IsEqualTo(1);
		await Assert.That(result.Error).StartsWith("impact: the requirement files of the index do not parse; fix them:\n  rfc/rfc9999.json line ".ReplaceLineEndings());
	}

	[Test]
	public async Task Impact_BaseWhoseRequirementFileTheModelCannotRead_FailsAndSaysSo()
	{
		using GitRepository git = await FixtureAsync();
		string current = git.Repository.Read("rfc/rfc9999.json");
		git.Write("rfc/rfc9999.json", """{ "rfc": "9999", "requirements": 3 }""");
		await git.CommitAsync("Old format");
		git.Write("rfc/rfc9999.json", current);
		git.Write(ChangeFixture.SourcePath, Change("Write(0);", "Write(10);"));

		Result result = await RunAsync("impact", git, "--base", "HEAD");

		// Without the base file, the requirements that only the base had, and those whose text mentions a changed member, would go unlisted.
		await Assert.That(result.Exit).IsEqualTo(1);
		await Assert.That(result.Output).IsEmpty();
		await Assert.That(result.Error).StartsWith("impact: this version of the tool cannot read the requirement files of HEAD (");
		await Assert.That(result.Error).Contains("), which may be of an older model than it reads; compare with a later base:\n  rfc/rfc9999.json ".ReplaceLineEndings());
	}

	[Test]
	[Arguments("impact", "#### 9999-4-1")]
	[Arguments("diff", "## Conformance report diff")]
	public async Task BaseWhoseLockFileTheModelCannotRead_StillCompares(string command, string expected)
	{
		using GitRepository git = await FixtureAsync();
		string current = git.Repository.Read("rfc/upstream.lock.json");
		git.Write("rfc/upstream.lock.json", """{ "rfcs": 3 }""");
		await git.CommitAsync("Old lock format");
		git.Write("rfc/upstream.lock.json", current);
		git.Write(ChangeFixture.SourcePath, Change("Write(0);", "Write(10);"));

		Result result = await RunAsync(command, git, "--base", "HEAD");

		// Neither command reads RFC text, so neither needs the lock file.
		await Assert.That(result.Exit).IsEqualTo(0);
		await Assert.That(result.Output).DoesNotContain("The base has no report");
		await Assert.That(result.Output).Contains(expected);
	}

	[Test]
	public async Task Snapshots_AreDeleted()
	{
		using GitRepository git = await FixtureAsync();
		string commit = (await git.RunAsync("rev-parse", "HEAD")).Trim();
		string root;
		using (Snapshot snapshot = await Snapshot.CommitAsync(git.Root, commit, "test"))
		{
			root = snapshot.Root;
			await Assert.That(File.Exists(Path.Combine(root, ChangeFixture.SourcePath))).IsTrue();
			await Assert.That(File.Exists(Path.Combine(root, "artifacts/rfc/rfc9999.txt"))).IsFalse();
		}

		await Assert.That(Directory.Exists(root)).IsFalse();
	}

	[Test]
	public async Task Diff_BaseWithoutRequirementFiles_SaysSo()
	{
		using GitRepository git = await GitRepository.CreateAsync();
		git.Write(ChangeFixture.SourcePath, ChangeFixture.Source);
		await git.CommitAsync("Code only");
		git.Repository.Write(ChangeFixture.File());

		Result result = await RunAsync("diff", git, "--base", "HEAD");

		await Assert.That(result.Exit).IsEqualTo(0);
		await Assert.That(result.Output).Contains("The base has no report: it has no requirement files in rfc/. There is nothing to compare with: 3 requirements are new.");
	}

	[Test]
	public async Task Diff_BaseThatTheModelCannotRead_SaysSo()
	{
		using GitRepository git = await FixtureAsync();
		string current = git.Repository.Read("rfc/rfc9999.json");
		git.Write("rfc/rfc9999.json", """{ "rfc": "9999", "requirements": 3 }""");
		await git.CommitAsync("Old format");
		git.Write("rfc/rfc9999.json", current);

		Result result = await RunAsync("diff", git, "--base", "HEAD");

		await Assert.That(result.Exit).IsEqualTo(0);
		await Assert.That(result.Output).Contains("The base has no report: this version of the tool cannot read rfc/rfc9999.json (");
		await Assert.That(result.Output).Contains("), which may be of an older model than it reads.");
	}

	[Test]
	public async Task Diff_TestThatNowRunsAnotherProtocol_LosesTheLastTestOfTheFirst()
	{
		using GitRepository git = await FixtureAsync();
		git.Write(ChangeFixture.TestsPath, ChangeFixture.DtlsTests);
		await git.CommitAsync("Over DTLS alone");
		git.Write(ChangeFixture.TestsPath, ChangeFixture.DtlsTests.Replace("[Covers(\"9999-1-1\")]", "[RunsTls]\n\t[Covers(\"9999-1-1\")]", StringComparison.Ordinal));

		Result result = await RunAsync("diff", git, "--base", "HEAD");

		await Assert.That(result.Output).Contains("""
			### Lost their last direct test (1)

			- 9999-1-1: no direct test over DTLS left; its first direct test over TLS

			""".ReplaceLineEndings("\n"));
		await Assert.That(result.Output).DoesNotContain("9999-4.2.1-1");
	}

	[Test]
	public async Task Diff_ListsAddedRemovedAndChangedRequirements()
	{
		using GitRepository git = await FixtureAsync();
		Requirement added = TestRepository.Valid("9999-A-1");
		added.Sections = ["A"];
		added.Quote = "The appendix MAY say something.";
		added.Level = "MAY";
		Requirement sending = ChangeFixture.Sending();
		sending.Note = ["Now with a note."];
		Requirement buffering = ChangeFixture.Buffering();
		buffering.Status = null;
		buffering.Reason = null;
		buffering.Severity = null;
		buffering.Fix = null;
		git.Repository.Write(TestRepository.File9999(sending, buffering, added));
		git.Write(ChangeFixture.SourcePath, Change("//= 9999-1-1", "//= 9999-1-1 9999-4.2.1-1"));
		git.Write(ChangeFixture.TestsPath, ChangeFixture.Tests.Replace("[Covers(\"9999-1-1\")]", "[CoversIndirectly(\"9999-1-1\")]", StringComparison.Ordinal));

		Result result = await RunAsync("diff", git, "--base", "HEAD");

		await Assert.That(result.Exit).IsEqualTo(0);
		await Assert.That(result.Output).IsEqualTo("""
			## Conformance report diff

			Compares the report of HEAD (COMMIT) with that of the working tree.

			| Protocol | Status | Base | Current | Change |
			| --- | --- | ---: | ---: | ---: |
			| TLS | conforming | 2 | 3 | +1 |
			| TLS | partial | 1 | 0 | -1 |
			| TLS | total | 3 | 3 |  |
			| DTLS | conforming | 2 | 3 | +1 |
			| DTLS | partial | 1 | 0 | -1 |
			| DTLS | total | 3 | 3 |  |

			### Lost their last direct test (1)

			- 9999-1-1: tests −`SessionTests.Sends`; indirect tests +`SessionTests.Sends`; no direct test left; field note changed

			### Status changed (1)

			- 9999-4.2.1-1: status partial (written) → conforming (anchor); implementation +`Session.Send`; fields status, reason, severity, fix changed

			### Added (1)

			- 9999-A-1: conforming (basis); no direct test

			### Removed (1)

			- 9999-4-1: was conforming (anchor); no direct test

			""".ReplaceLineEndings("\n").Replace("COMMIT", Git.Short((await git.RunAsync("rev-parse", "HEAD")).Trim()), StringComparison.Ordinal));
	}
}
