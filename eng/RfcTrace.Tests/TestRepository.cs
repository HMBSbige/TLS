using RfcTrace.Checking;
using RfcTrace.Model;
using RfcTrace.Text;
using System.Security.Cryptography;
using System.Text;

namespace RfcTrace.Tests;

/// <summary>A repository in a temporary directory, with RFC 9999 cached and locked by hash, and no network.</summary>
internal sealed class TestRepository : IDisposable
{
	/// <summary>Sample RFC with a page boundary, a table, a quotation, appendix sections and line breaks after hyphens and slashes.</summary>
	public const string Rfc9999 = """
		RFC 9999                     Test Protocol                 November 2026


		Status of This Memo

		   This text is before the first section.

		1.  Introduction

		   Senders MUST NOT change handshake message bytes upon
		   retransmission.  An implementation SHOULD use pre-
		   shared keys and “curly” quotes.

		Smith                        Standards Track                   [Page 1]
		RFC 9999                     Test Protocol                 November 2026


		   This paragraph continues Section 1 on the next page.

		4.  Records

		   Records MAY be padded.

		4.2.1.  Buffering

		   When DTLS is used over reliable transports (e.g., SCTP [RFC4960]),
		   they SHOULD be buffered and processed once the handshake completes.

		   +-------+--------+
		   | Value | Name   |
		   +-------+--------+
		   | 1     | first  |
		   +-------+--------+

		   |  Quoted text from another RFC MUST be kept.

		Appendix A.  Extra

		   The appendix MAY say something.

		A.1.  Sub

		   Implementations MUST support the hash/
		   signature pairs.

		""";

	private readonly UpstreamLock _upstreamLock = new() { TextUrl = "https://example.invalid/rfc{0}.txt" };

	public TestRepository()
	{
		Root = Path.Combine(Path.GetTempPath(), "rfc-tests", Guid.NewGuid().ToString("N"));
		Directory.CreateDirectory(Root);
		AddRfc(9999, Rfc9999.Replace("Smith                        Standards Track                   [Page 1]\n", "Smith                        Standards Track                   [Page 1]\n\f", StringComparison.Ordinal));
	}

	public string Root { get; }

	/// <summary>Caches the text of an RFC and records its hash in the lock file.</summary>
	public TestRepository AddRfc(int number, string text)
	{
		byte[] bytes = Encoding.UTF8.GetBytes(text.ReplaceLineEndings("\n"));
		Directory.CreateDirectory(Path.Combine(Root, RfcLibrary.CacheDirectory));
		File.WriteAllBytes(Path.Combine(Root, RfcLibrary.CacheDirectory, $"rfc{number}.txt"), bytes);
		_upstreamLock.Rfcs[number] = new LockedRfc { Sha256 = Convert.ToHexStringLower(SHA256.HashData(bytes)) };
		return Write($"rfc/{RfcJson.LockFileName}", RfcJson.Serialize(_upstreamLock));
	}

	/// <summary>Updates an existing RFC entry in the lock file.</summary>
	public TestRepository Upstream(int number, Action<LockedRfc> change)
	{
		change(_upstreamLock.Rfcs[number]);
		return Write($"rfc/{RfcJson.LockFileName}", RfcJson.Serialize(_upstreamLock));
	}

	/// <summary>Records a hash in the lock file without caching the text.</summary>
	public TestRepository LockOnly(int number, string sha256)
	{
		_upstreamLock.Rfcs[number] = new LockedRfc { Sha256 = sha256 };
		return Write($"rfc/{RfcJson.LockFileName}", RfcJson.Serialize(_upstreamLock));
	}

	public TestRepository Write(string path, string text)
	{
		string full = Path.Combine(Root, path);
		Directory.CreateDirectory(Path.GetDirectoryName(full) ?? Root);
		File.WriteAllText(full, text.ReplaceLineEndings("\n"));
		return this;
	}

	/// <summary>Writes canonical JSON to rfc/rfcNNNN.json.</summary>
	public TestRepository Write(RequirementFile file)
	{
		file.Schema = RfcJson.RequirementsSchema;
		return Write($"rfc/{file.Rfc.FileStem}.json", RfcJson.Serialize(file));
	}

	public string Read(string path)
	{
		return File.ReadAllText(Path.Combine(Root, path));
	}

	public Task<Workspace> LoadAsync()
	{
		return Workspace.LoadAsync(Root, Offline);
	}

	public async Task<Problems> CheckAsync()
	{
		Workspace workspace = await LoadAsync();
		new Checker(workspace).Run();
		return workspace.Problems;
	}

	public static Task<byte[]> Offline(Uri url, CancellationToken cancellationToken)
	{
		throw new HttpRequestException("offline");
	}

	public void Dispose()
	{
		Directory.Delete(Root, true);
	}

	/// <summary>A requirement of RFC 9999 that check accepts: in section 1, quoted, with a level and a basis instead of an anchor.</summary>
	public static Requirement Valid(string id = "9999-1-1")
	{
		return new Requirement
		{
			Id = id,
			Sections = ["1"],
			Quote = "Senders MUST NOT change handshake message bytes upon retransmission.",
			Level = "MUST NOT",
			Applies = Applicability.Both,
			Basis = ["The library never changes them."]
		};
	}

	public static RequirementFile File9999(params Requirement[] requirements)
	{
		return new RequirementFile { Rfc = 9999, Title = "Test Protocol", Requirements = [.. requirements] };
	}
}

internal static class ProblemsExtensions
{
	/// <summary>The messages of a category, each prefixed with its place: "rfc/rfc9999.json 9999-1-1: message".</summary>
	public static List<string> Messages(this Problems problems, ProblemCategory category)
	{
		return [.. problems.In(category).Select(problem => $"{problem.File}{(problem.Where is null ? "" : " " + problem.Where)}: {problem.Message}")];
	}

	/// <summary>The messages of a category, one on each line.</summary>
	public static string Text(this Problems problems, ProblemCategory category)
	{
		return string.Join("\n", problems.Messages(category));
	}
}
