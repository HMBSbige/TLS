using RfcTrace.Checking;
using RfcTrace.Commands;
using RfcTrace.Model;
using RfcTrace.Tests.Text;
using RfcTrace.Text;
using System.Security.Cryptography;
using System.Text;

namespace RfcTrace.Tests.Commands;

public class ExtractCommandTests
{
	private static Requirement Covered(string id, string quote)
	{
		return new Requirement { Id = id, Sections = [id.Split('-')[1]], Quote = quote, Level = "MUST", Basis = ["Test."] };
	}

	private static async Task<(int Exit, string Output)> ExtractAsync(TestRepository repository, string argument, RfcDownloader? download = null)
	{
		StringWriter output = new();
		int exit = await ExtractCommand.RunAsync(repository.Root, [argument], download ?? TestRepository.Offline, output);
		return (exit, output.ToString());
	}

	[Test]
	public async Task Drafts_AreAppended_NumberedAfterTheHighestOfTheirSection()
	{
		using TestRepository repository = new();
		repository.AddRfc(9998, NormativeTextTests.Rfc9998);
		repository.Write(new RequirementFile
		{
			Rfc = 9998,
			Title = "Test Protocol",
			Scope = new Scope { Include = ["2"] },
			Requirements = [Covered("9998-2-7", "Clients MUST send a hello"), Covered("9998-2.1-1", "A MUST be sent")]
		});

		(int exit, string output) = await ExtractAsync(repository, "rfc9998");
		RequirementFile file = RfcJson.ParseRequirements(repository.Read("rfc/rfc9998.json"));

		await Assert.That(exit).IsEqualTo(0);
		await Assert.That(string.Join("\n", file.Requirements.Select(requirement => $"{requirement.Id} {string.Join(',', requirement.Sections)} {requirement.Level} {requirement.Status?.ToString() ?? "-"}: {requirement.Quote}"))).IsEqualTo("""
			9998-2-7 2 MUST -: Clients MUST send a hello
			9998-2.1-1 2.1 MUST -: A MUST be sent
			9998-2-8 2 SHOULD -: Servers SHOULD reply and MAY add data.
			9998-2-9 2 MUST NOT -: Records MUST NOT be empty.
			9998-2-10 2 SHOULD -: Records SHOULD be padded, and lengths MUST be checked before use.
			9998-2-11 2 MUST -: Senders MUST retransmit lost flights.
			9998-2.1-2 2.1 MAY -: B MAY be sent
			""");
		await Assert.That(output).Contains("Drafted 5 requirements at the end of rfc/rfc9998.json:");
		await Assert.That(output).Contains("  9998-2-9 (MUST NOT): Records MUST NOT be empty.");
	}

	[Test]
	public async Task LowercaseKeywords_AreDraftedAsConventions_NumberedAfterTheHighestConventionOfTheirSection()
	{
		using TestRepository repository = new();
		repository.AddRfc(9997, NormativeTextTests.Rfc9997);
		repository.Write(new RequirementFile
		{
			Rfc = 9997,
			Title = "Old Protocol",
			Scope = new Scope { Include = ["2"] },
			Requirements = [Covered("9997-2-4", "Clients MUST send a hello"), new Requirement { Id = "9997-2-C2", Kind = RequirementKind.Convention, Sections = ["2"], Quote = "Data may be sent.", Basis = ["Test."] }]
		});

		(int exit, string output) = await ExtractAsync(repository, "rfc9997");
		RequirementFile file = RfcJson.ParseRequirements(repository.Read("rfc/rfc9997.json"));

		await Assert.That(exit).IsEqualTo(0);
		await Assert.That(string.Join("\n", file.Requirements.Select(requirement => $"{requirement.Id} {requirement.Kind?.ToString() ?? "-"} {requirement.Level ?? "-"}: {requirement.Quote}"))).IsEqualTo("""
			9997-2-4 - MUST: Clients MUST send a hello
			9997-2-C2 Convention -: Data may be sent.
			9997-2-C3 Convention -: Flights should be viewed as monolithic.
			9997-2-C4 Convention -: Senders must not resend them early, and receivers shall wait.
			""");
		await Assert.That(output).Contains("  9997-2-C3 (convention): Flights should be viewed as monolithic.");
	}

	[Test]
	public async Task AfterExtracting_CheckFindsEverySentenceCovered_ButTheStatusesUndetermined()
	{
		using TestRepository repository = new();
		repository.AddRfc(9998, NormativeTextTests.Rfc9998);
		repository.Write(new RequirementFile { Rfc = 9998, Title = "Test Protocol", Scope = new Scope { Include = ["1-3"] } });

		await ExtractAsync(repository, "9998");
		Problems problems = await repository.CheckAsync();

		await Assert.That(problems.Messages(ProblemCategory.Completeness)).IsEmpty();
		await Assert.That(problems.Messages(ProblemCategory.Quote)).IsEmpty();
		await Assert.That(problems.Messages(ProblemCategory.Status)).Count().IsEqualTo(7);
	}

	[Test]
	public async Task FileThatDoesNotExist_IsCreated_WithTheTitleAndAScopeOfTheWholeRfc()
	{
		using TestRepository repository = new();
		repository.AddRfc(9998, NormativeTextTests.Rfc9998);

		(int exit, _) = await ExtractAsync(repository, "rfc9998");
		RequirementFile file = RfcJson.ParseRequirements(repository.Read("rfc/rfc9998.json"));

		await Assert.That(exit).IsEqualTo(0);
		await Assert.That(file.Title).IsEqualTo("Test Protocol");
		await Assert.That(file.Scope?.Include.Single()).IsEqualTo("1-3");
		await Assert.That(file.Requirements).Count().IsEqualTo(7);
		await Assert.That(file.Schema).IsEqualTo(RfcJson.RequirementsSchema);
	}

	[Test]
	public async Task RfcThatIsNotLocked_IsDownloadedCachedAndLocked()
	{
		using TestRepository repository = new();
		byte[] bytes = Encoding.UTF8.GetBytes(NormativeTextTests.Rfc9998);
		List<Uri> requested = [];

		(int exit, string output) = await ExtractAsync(repository, "rfc9998", (url, _) =>
		{
			requested.Add(url);
			return Task.FromResult(bytes);
		});
		UpstreamLock upstreamLock = RfcJson.ParseLock(repository.Read("rfc/upstream.lock.json"));

		await Assert.That(exit).IsEqualTo(0);
		await Assert.That(string.Join(' ', requested)).IsEqualTo("https://example.invalid/rfc9998.txt");
		await Assert.That(upstreamLock.Rfcs[9998].Sha256).IsEqualTo(Convert.ToHexStringLower(SHA256.HashData(bytes)));
		await Assert.That(upstreamLock.Rfcs.ContainsKey(9999)).IsTrue();
		await Assert.That(File.Exists(Path.Combine(repository.Root, "artifacts/rfc/rfc9998.txt"))).IsTrue();
		await Assert.That(output).Contains("Added RFC 9998 to rfc/upstream.lock.json");
	}

	[Test]
	public async Task PinnedDraft_IsExtractedByRevision_AndRecheckedOffline()
	{
		using TestRepository repository = new();
		const string draft = "draft-ietf-tls-example-07";
		string text = NormativeTextTests.Rfc9998.Replace("RFC 9998", "Internet-Draft").Replace("Abstract", $"    {draft}\n\nAbstract");
		byte[] bytes = Encoding.UTF8.GetBytes(text);
		List<Uri> requested = [];

		(int exit, _) = await ExtractAsync(repository, draft, (url, _) =>
		{
			requested.Add(url);
			return Task.FromResult(bytes);
		});

		await Assert.That(exit).IsEqualTo(0);
		await Assert.That(string.Join(' ', requested)).IsEqualTo($"https://www.ietf.org/archive/id/{draft}.txt");
		RequirementFile file = RfcJson.ParseRequirements(repository.Read($"rfc/{draft}.json"));
		await Assert.That(file.Title).IsEqualTo("Test Protocol");
		await Assert.That(file.Rfc.Draft).IsEqualTo(draft);
		await Assert.That(file.Requirements[^1].Id).IsEqualTo($"{draft}-2.1-2");
		await Assert.That(file.Requirements[^3].Quote).IsEqualTo("Senders MUST retransmit lost flights.");
		await Assert.That((await ExtractAsync(repository, draft)).Output).Contains("is covered");

		repository.Write($"artifacts/rfc/{draft}.txt", text + "changed");
		(int failed, string output) = await ExtractAsync(repository, draft);
		await Assert.That(failed).IsEqualTo(1);
		await Assert.That(output).Contains("SHA-256");
	}

	[Test]
	[Arguments("draft-example-00", """{"textUrl":"https://example.invalid/rfc{0}.txt","drafts":{"draft-example-00":{"stages":{}}}}""")]
	[Arguments("rfc9998", """{"textUrl":"not a URL/{0}"}""")]
	[Arguments("rfc9998", """{"textUrl":"https://example.invalid/rfc.txt"}""")]
	[Arguments("rfc9998", """{"textUrl":"https://example.invalid/rfc{0}-{1}.txt"}""")]
	public async Task InvalidLock_LeavesTheLockUntouched(string document, string invalid)
	{
		using TestRepository repository = new();
		repository.Write("rfc/upstream.lock.json", invalid);

		(int exit, string output) = await ExtractAsync(repository, document);

		await Assert.That(exit).IsEqualTo(2);
		await Assert.That(output).Contains("Could not read rfc/upstream.lock.json");
		await Assert.That(repository.Read("rfc/upstream.lock.json")).IsEqualTo(invalid);
	}

	[Test]
	public async Task DownloadThatFails_IsAnError()
	{
		using TestRepository repository = new();

		(int exit, string output) = await ExtractAsync(repository, "rfc9998");

		await Assert.That(exit).IsEqualTo(2);
		await Assert.That(output).Contains("downloading https://example.invalid/rfc9998.txt failed: offline");
		await Assert.That(File.Exists(Path.Combine(repository.Root, "rfc/rfc9998.json"))).IsFalse();
	}

	[Test]
	public async Task FileWithoutScope_IsLeftAsItIs()
	{
		using TestRepository repository = new();
		repository.AddRfc(9998, NormativeTextTests.Rfc9998);
		repository.Write(new RequirementFile { Rfc = 9998, Title = "Test Protocol" });
		string before = repository.Read("rfc/rfc9998.json");

		(int exit, string output) = await ExtractAsync(repository, "rfc9998");

		await Assert.That(exit).IsEqualTo(2);
		await Assert.That(output).Contains("has no scope");
		await Assert.That(repository.Read("rfc/rfc9998.json")).IsEqualTo(before);
	}

	[Test]
	[Arguments("draft-ietf-tls-example")]
	[Arguments("draft-ietf-tls-example-1")]
	[Arguments("draft-../outside-01")]
	[Arguments("9147-5")]
	[Arguments("rfc")]
	public async Task ArgumentThatIsNotAnRfc_IsAnError(string argument)
	{
		using TestRepository repository = new();

		(int exit, string output) = await ExtractAsync(repository, argument);

		await Assert.That(exit).IsEqualTo(2);
		await Assert.That(output).Contains("Usage: extract rfcNNNN");
	}

	[Test]
	public async Task Title_IsTheIndentedLinesBeforeTheAbstract()
	{
		const string text = """
			Internet Engineering Task Force (IETF)                       E. Rescorla
			Request for Comments: 9147                                       Mozilla
			ISSN: 2070-1721                                               April 2022


			     The Datagram Transport Layer Security (DTLS) Protocol Version 1.3

			Abstract

			   This document specifies version 1.3.
			""";

		await Assert.That(ExtractCommand.FindTitle(text)).IsEqualTo("The Datagram Transport Layer Security (DTLS) Protocol Version 1.3");
		await Assert.That(ExtractCommand.FindTitle(NormativeTextTests.Rfc9998)).IsEqualTo("Test Protocol");
	}
}
