using RfcTrace.Checking;
using RfcTrace.Commands;
using RfcTrace.Model;

namespace RfcTrace.Tests.Commands;

public class FormatCommandTests
{
	[Test]
	public async Task Format_RewritesEveryFileInItsCanonicalForm()
	{
		using TestRepository repository = new();
		string lockFile = repository.Read("rfc/upstream.lock.json");
		repository.Write("rfc/upstream.lock.json", lockFile.Replace("\t", "    ", StringComparison.Ordinal));
		repository.Write("rfc/index.json", """{ "title": "Conformance", "prose": [{ "body": ["One line."] }] }""");
		repository.Write("rfc/rfc9999.json", """
			{
			  "requirements": [{ "note": ["Only one."], "sections": ["1"], "id": "9999-1-1", "level": "MUST NOT", "quote": "Senders MUST NOT change handshake message bytes upon retransmission.", "basis": "Never.", "summary": [] }],
			  "title": "Test Protocol", "rfc": 9999
			}
			""");
		repository.Write("tests/Tls.Tests/SessionTests.cs", """
			namespace Tls.Tests;

			[RunsTls]
			[RunsDtls]
			public class SessionTests
			{
				[Test]
				[Covers("9999-1-1")]
				public void Runs() { }
			}
			""");
		Problems before = await repository.CheckAsync();
		StringWriter output = new();

		int exit = FormatCommand.Run(repository.Root, output);
		Problems after = await repository.CheckAsync();

		await Assert.That(before.Messages(ProblemCategory.Format)).Count().IsEqualTo(3);
		await Assert.That(exit).IsEqualTo(0);
		await Assert.That(output.ToString().Trim()).IsEqualTo("Formatted index.json, rfc9999.json, upstream.lock.json.");
		await Assert.That(after.Count).IsEqualTo(0);
		await Assert.That(repository.Read("rfc/upstream.lock.json")).IsEqualTo(lockFile);
		await Assert.That(repository.Read("rfc/index.json")).IsEqualTo("""
			{
				"$schema": "../eng/RfcTrace/index.schema.json",
				"title": "Conformance",
				"prose": [
					{
						"body": "One line."
					}
				]
			}

			""".ReplaceLineEndings("\n"));
		await Assert.That(repository.Read("rfc/rfc9999.json")).IsEqualTo("""
			{
				"$schema": "../eng/RfcTrace/requirements.schema.json",
				"rfc": 9999,
				"title": "Test Protocol",
				"requirements": [
					{
						"id": "9999-1-1",
						"sections": [
							"1"
						],
						"quote": "Senders MUST NOT change handshake message bytes upon retransmission.",
						"summary": [],
						"level": "MUST NOT",
						"basis": "Never.",
						"note": "Only one."
					}
				]
			}

			""".ReplaceLineEndings("\n"));
	}

	[Test]
	public async Task Format_LeavesAFileThatDoesNotParse()
	{
		using TestRepository repository = new();
		repository.Write("rfc/rfc9999.json", "{ \"rfc\": 9999 ");
		StringWriter output = new();

		int exit = FormatCommand.Run(repository.Root, output);

		await Assert.That(exit).IsEqualTo(1);
		await Assert.That(output.ToString()).StartsWith("rfc/rfc9999.json: ");
		await Assert.That(output.ToString()).DoesNotContain("Every file was formatted already.");
		await Assert.That(repository.Read("rfc/rfc9999.json")).IsEqualTo("{ \"rfc\": 9999 ");
	}

	[Test]
	public async Task Format_OfACanonicalFile_ChangesNothing()
	{
		using TestRepository repository = new();
		repository.Write(TestRepository.File9999(TestRepository.Valid()));
		string before = repository.Read("rfc/rfc9999.json");
		StringWriter output = new();

		FormatCommand.Run(repository.Root, output);

		await Assert.That(output.ToString().Trim()).IsEqualTo("Every file was formatted already.");
		await Assert.That(repository.Read("rfc/rfc9999.json")).IsEqualTo(before);
		await Assert.That(RfcJson.Canonicalize("rfc9999.json", before)).IsEqualTo(before);
	}
}
