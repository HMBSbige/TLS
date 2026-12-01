using RfcTrace.Checking;
using RfcTrace.Model;
using RfcTrace.Tests.Text;

namespace RfcTrace.Tests.Checking;

public class CompletenessTests
{
	private static Requirement Quoting(string id, string quote, string? section = null)
	{
		return new Requirement
		{
			Id = id,
			Sections = [section ?? id.Split('-')[1]],
			Quote = quote,
			Level = "MUST",
			Basis = ["Test."]
		};
	}

	/// <summary>Requirements that cover every keyword of RFC 9998 outside figures, IANA tables and the boilerplate, those of the rules table included.</summary>
	private static List<Requirement> Covering()
	{
		return
		[
			// The first quote spans two sentences and the second covers the remaining keyword.
			Quoting("9998-2-1", "Clients MUST send a hello (e.g. Hello) first. Servers SHOULD reply"),
			Quoting("9998-2-2", "MAY add data"),
			Quoting("9998-2-3", "Records MUST NOT be empty."),
			Quoting("9998-2-4", "Records SHOULD be padded, and lengths MUST be checked ... use."),
			Quoting("9998-2-5", "Senders MUST retransmit lost flights."),
			Quoting("9998-2.1-1", "A MUST be sent"),
			Quoting("9998-2.1-2", "B MAY be sent")
		];
	}

	private static async Task<List<string>> CheckAsync(Scope scope, List<Requirement> requirements)
	{
		using TestRepository repository = new();
		repository.AddRfc(9998, NormativeTextTests.Rfc9998);
		repository.Write(new RequirementFile { Rfc = 9998, Title = "Test Protocol", Scope = scope, Requirements = requirements });
		Problems problems = await repository.CheckAsync();
		return problems.Messages(ProblemCategory.Completeness);
	}

	[Test]
	public async Task EverySentenceCovered_HasNoProblems()
	{
		List<string> problems = await CheckAsync(new Scope { Include = ["1-3"] }, Covering());

		await Assert.That(problems).IsEmpty();
	}

	[Test]
	public async Task SentenceThatNoQuoteHas_IsReportedWithItsSection()
	{
		List<Requirement> requirements = Covering();
		requirements.RemoveAll(requirement => requirement.Id == "9998-2.1-2");

		List<string> problems = await CheckAsync(new Scope { Include = ["1-3"] }, requirements);

		await Assert.That(string.Join('\n', problems)).IsEqualTo("rfc/rfc9998.json §2.1: No requirement quotes \"B MAY be sent\"; run extract rfc9998 to draft one, or exclude it in the scope.");
	}

	[Test]
	public async Task KeywordOutsideTheQuotes_LeavesItsSentenceUncovered()
	{
		List<Requirement> requirements = Covering();
		requirements.RemoveAll(requirement => requirement.Id == "9998-2-2");

		List<string> problems = await CheckAsync(new Scope { Include = ["2"] }, requirements);

		await Assert.That(problems.Single()).Contains("\"Servers SHOULD reply and MAY add data.\"");
	}

	[Test]
	public async Task QuoteOfARequirementInAnotherFile_CoversToo()
	{
		using TestRepository repository = new();
		repository.AddRfc(9998, NormativeTextTests.Rfc9998);
		repository.Write(new RequirementFile { Rfc = 9998, Title = "Test Protocol", Scope = new Scope { Include = ["2.1"] }, Requirements = [Quoting("9998-2.1-1", "A MUST be sent")] });
		repository.Write(TestRepository.File9999(TestRepository.Valid(), Quoting("9999-1-2", "B MAY be sent", "rfc9998#2.1")));

		Problems problems = await repository.CheckAsync();

		await Assert.That(problems.Messages(ProblemCategory.Completeness)).IsEmpty();
	}

	[Test]
	public async Task ExcludedSectionsAndQuotes_NeedNoRequirement()
	{
		Scope scope = new()
		{
			Include = ["1-3"],
			Exclude =
			[
				new ScopeExclusion { Sections = ["2.1"], Reason = ["Tables."] },
				new ScopeExclusion { Quotes = ["Senders MUST retransmit"], Reason = ["Retransmission."] }
			]
		};
		List<Requirement> requirements = [.. Covering().Where(requirement => requirement.Id is not ("9998-2.1-1" or "9998-2.1-2" or "9998-2-5"))];

		List<string> problems = await CheckAsync(scope, requirements);

		await Assert.That(problems).IsEmpty();
	}

	[Test]
	public async Task RangeEnd_HasItsSubsections()
	{
		List<Requirement> requirements = [.. Covering().Where(requirement => requirement.Id is not "9998-2.1-1")];

		List<string> withSubsections = await CheckAsync(new Scope { Include = ["1-2"] }, requirements);
		List<string> without = await CheckAsync(new Scope { Include = ["1"] }, requirements);

		await Assert.That(withSubsections.Single()).StartsWith("rfc/rfc9998.json §2.1: No requirement quotes \"A MUST be sent\"");
		await Assert.That(without).IsEmpty();
	}

	[Test]
	public async Task LowercaseKeywordsOfAnRfcThatCitesRfc2119Alone_AreReportedAsSuch()
	{
		using TestRepository repository = new();
		repository.AddRfc(9997, NormativeTextTests.Rfc9997);
		repository.Write(new RequirementFile { Rfc = 9997, Title = "Old Protocol", Scope = new Scope { Include = ["2"] }, Requirements = [Quoting("9997-2-1", "Clients MUST send a hello")] });

		Problems problems = await repository.CheckAsync();

		await Assert.That(string.Join('\n', problems.Messages(ProblemCategory.Completeness))).IsEqualTo("""
			rfc/rfc9997.json §2: No requirement quotes "Flights should be viewed as monolithic.", whose lowercase "should" may be meant as a keyword, since RFC 9997 cites RFC 2119 alone; run extract rfc9997 to draft a convention, or exclude it in the scope.
			rfc/rfc9997.json §2: No requirement quotes "Senders must not resend them early, and receivers shall wait.", whose lowercase "must not" may be meant as a keyword, since RFC 9997 cites RFC 2119 alone; run extract rfc9997 to draft a convention, or exclude it in the scope.
			""");
	}

	[Test]
	public async Task LowercaseKeywords_AreCoveredByConventionsAndExclusions()
	{
		using TestRepository repository = new();
		repository.AddRfc(9997, NormativeTextTests.Rfc9997);
		Requirement convention = new() { Id = "9997-2-C1", Kind = RequirementKind.Convention, Sections = ["2"], Quote = "Flights should be viewed as monolithic.", Basis = ["Test."] };
		Scope scope = new() { Include = ["2"], Exclude = [new ScopeExclusion { Quotes = ["Senders must not resend them early, and receivers shall wait."], Reason = ["Test."] }] };
		repository.Write(new RequirementFile { Rfc = 9997, Title = "Old Protocol", Scope = scope, Requirements = [Quoting("9997-2-1", "Clients MUST send a hello"), convention] });

		Problems problems = await repository.CheckAsync();

		await Assert.That(problems.Messages(ProblemCategory.Completeness)).IsEmpty();
	}

	[Test]
	public async Task UnknownSectionsAndUnmatchedExclusions_AreReported()
	{
		Scope scope = new()
		{
			Include = ["1-7"],
			Exclude = [new ScopeExclusion { Quotes = ["Nothing like this MUST appear."], Reason = ["None."] }]
		};

		List<string> problems = await CheckAsync(scope, Covering());

		await Assert.That(string.Join('\n', problems)).IsEqualTo("""
			rfc/rfc9998.json scope: RFC 9998 has no §7.
			rfc/rfc9998.json scope: No section in scope has the excluded quote "Nothing like this MUST appear.".
			""");
	}
}
