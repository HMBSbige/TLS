using RfcTrace.Checking;
using RfcTrace.Commands;
using RfcTrace.Model;

namespace RfcTrace.Tests.Checking;

public class CheckerTests
{
	private const string Source = """
		namespace Tls;

		/// <summary>See RFC 9999 §4.2.1.</summary>
		internal sealed class Session
		{
			public void Run(bool fast)
			{
				//= 9999-4-1
				if (fast)
				{
					return;
				}
			}
		}
		""";

	private const string Tests = """
		namespace Tls.Tests;

		[RunsTls]
		[RunsDtls]
		public class SessionTests
		{
			[Test]
			[Covers("9999-1-1")]
			[CoversIndirectly("9999-4-1")]
			public async Task Runs() { }

			[Test]
			[Covers("9999-4-1")]
			public async Task Pads() { }
		}
		""";

	/// <summary>A repository that check accepts, with <paramref name="more"/> added to its requirements.</summary>
	private static TestRepository Clean(params Requirement[] more)
	{
		Requirement anchored = new()
		{
			Id = "9999-4-1",
			Sections = ["4"],
			Quote = "Records MAY be padded.",
			Level = "MAY",
			Note = ["`Session.Run` pads them; see Section 4.2.1, RFC 9999 §A.1 and 9999-1-1 in Session.cs."]
		};
		return new TestRepository()
			.Write(TestRepository.File9999([TestRepository.Valid(), anchored, .. more]))
			.Write("src/Tls/Session.cs", Source)
			.Write("tests/Tls.Tests/SessionTests.cs", Tests)
			.Write("docs/design.md", "RFC 9999 §4.2.1 says so; see 9999-4-1.\n")
			.Write("README.md", "See RFC 9999, Section 1.\n");
	}

	[Test]
	public async Task CleanRepository_HasNoProblems()
	{
		using TestRepository repository = Clean();
		StringWriter output = new();

		int exit = await CheckCommand.RunAsync(repository.Root, TestRepository.Offline, output);

		await Assert.That(output.ToString()).Contains("No problems.");
		await Assert.That(exit).IsEqualTo(0);
	}

	[Test]
	public async Task Problems_FailTheCommand_AndArePrintedByCategory()
	{
		using TestRepository repository = Clean(new Requirement { Id = "9999-1-2", Sections = ["1"], Quote = "Senders MUST NOT", Level = "MUST" });
		StringWriter output = new();

		int exit = await CheckCommand.RunAsync(repository.Root, TestRepository.Offline, output);

		await Assert.That(exit).IsEqualTo(1);
		await Assert.That(output.ToString()).Contains("== Statuses: 1 problem\n  rfc/rfc9999.json 9999-1-2: Undetermined: no status, no anchor in src and no basis.".ReplaceLineEndings());
	}

	[Test]
	public async Task Json_UnknownPropertyOrSyntax_IsReportedWithItsLine()
	{
		using TestRepository repository = Clean();
		repository.Write("rfc/rfc9999.json", """
			{
				"rfc": 9999,
				"title": "T",
				"requirements": [{ "id": "9999-1-1", "staus": "partial" }]
			}
			""");
		repository.Write("rfc/rfc9998.json", """
			{
				"rfc": 9998,
				"title": "T",
			}
			""");

		Problems problems = await repository.CheckAsync();

		await Assert.That(problems.Messages(ProblemCategory.Json)).Count().IsEqualTo(2);
		await Assert.That(problems.Messages(ProblemCategory.Json)[0]).StartsWith("rfc/rfc9998.json line 4: ");
		await Assert.That(problems.Messages(ProblemCategory.Json)[1]).StartsWith("rfc/rfc9999.json line 5 ($.requirements[0].staus): ");
		await Assert.That(problems.Messages(ProblemCategory.Json)[1]).Contains("staus");
	}

	[Test]
	public async Task Format_NonCanonicalFilesAndAWrongSchema_AreReported()
	{
		using TestRepository repository = Clean();
		string canonical = repository.Read("rfc/rfc9999.json");
		repository.Write("rfc/rfc9999.json", canonical.Replace("\t", "  ", StringComparison.Ordinal));
		repository.Write("rfc/index.json", """
			{
				"title": "Conformance"
			}
			""");

		Problems problems = await repository.CheckAsync();

		await Assert.That(problems.Text(ProblemCategory.Format)).IsEqualTo("rfc/index.json line 2: Not in its canonical form; run format.\nrfc/rfc9999.json line 2: Not in its canonical form; run format.");
	}

	[Test]
	public async Task Ids_Format_Rfc_Uniqueness_AndSection()
	{
		Requirement malformed = TestRepository.Valid("9999-1");
		Requirement otherRfc = TestRepository.Valid("9998-1-1");
		Requirement twice = TestRepository.Valid();
		Requirement wrongSection = TestRepository.Valid("9999-4-2");
		Requirement noSection = TestRepository.Valid("9999-C1");
		using TestRepository repository = Clean(malformed, otherRfc, twice, wrongSection, noSection);

		Problems problems = await repository.CheckAsync();

		await Assert.That(problems.Text(ProblemCategory.Id)).IsEqualTo("""
			rfc/rfc9999.json 9999-1: Not written RFC-section-number, RFC-section-Cnumber, RFC-Cnumber or RFC-Dnumber.
			rfc/rfc9999.json 9998-1-1: The ID is not of RFC 9999, the document of the file.
			rfc/rfc9999.json 9999-1-1: The ID is used twice in the file.
			rfc/rfc9999.json 9999-4-2: The first of the sections must be 4, the section of the ID.
			""".ReplaceLineEndings("\n"));
	}

	[Test]
	public async Task Ids_UsedInTwoFiles_AreReported()
	{
		using TestRepository repository = Clean();
		repository.AddRfc(9998, TestRepository.Rfc9999);
		RequirementFile other = new() { Rfc = 9998, Title = "Other", Requirements = [TestRepository.Valid()] };
		repository.Write(other);

		Problems problems = await repository.CheckAsync();

		await Assert.That(problems.Messages(ProblemCategory.Id)).Contains("rfc/rfc9999.json 9999-1-1: The ID is also used in rfc/rfc9998.json.");
	}

	[Test]
	public async Task Sections_MustBeWellFormed_Exist_AndBeOfLockedRfcs()
	{
		Requirement requirement = TestRepository.Valid("9999-1-2");
		requirement.Sections = ["1", "§4", "9", "rfc8446#4.1", "rfc9999#A.1 table 2"];
		using TestRepository repository = Clean(requirement);

		Problems problems = await repository.CheckAsync();

		await Assert.That(problems.Text(ProblemCategory.Section)).IsEqualTo("""
			rfc/rfc9999.json 9999-1-2: "§4" is not written 4.2.1, A.1 or rfc9846#4.3, optionally followed by " table N".
			rfc/rfc9999.json 9999-1-2: RFC 9999 has no §9.
			rfc/rfc9999.json 9999-1-2: RFC 8446 is not in rfc/upstream.lock.json.
			""".ReplaceLineEndings("\n"));
	}

	[Test]
	public async Task Quotes_NotInTheirSections_WithChinese_OrWithoutText_AreReported()
	{
		Requirement elsewhere = TestRepository.Valid("9999-4-2");
		elsewhere.Sections = ["4"];
		Requirement missing = TestRepository.Valid("9999-1-2");
		missing.Quote = "Senders MUST change bytes.";
		Requirement chinese = TestRepository.Valid("9999-1-3");
		chinese.Quote = "Senders MUST NOT（重传时）";
		Requirement omissions = TestRepository.Valid("9999-1-4");
		omissions.Quote = "...";
		Requirement acrossSections = TestRepository.Valid("9999-4-3");
		acrossSections.Sections = ["4", "A.1"];
		acrossSections.Quote = "Records MAY be padded. ... MUST support the hash/signature pairs";
		using TestRepository repository = Clean(elsewhere, missing, chinese, omissions, acrossSections);

		Problems problems = await repository.CheckAsync();

		await Assert.That(problems.Text(ProblemCategory.Quote)).IsEqualTo("""
			rfc/rfc9999.json 9999-4-2: The quote is in RFC 9999 §1, not in its sections.
			rfc/rfc9999.json 9999-1-2: Its sections do not have the quote.
			rfc/rfc9999.json 9999-1-3: The quote has Chinese text or full-width punctuation; notes go in note.
			rfc/rfc9999.json 9999-1-4: The quote has no text outside omission markers.
			""".ReplaceLineEndings("\n"));
	}

	[Test]
	public async Task Fields_ThatTheKindAndStatusRequire()
	{
		Requirement noLevel = TestRepository.Valid("9999-1-2");
		noLevel.Level = null;
		Requirement convention = TestRepository.Valid("9999-1-C1");
		convention.Kind = RequirementKind.Convention;
		convention.Level = null;
		Requirement badLevel = TestRepository.Valid("9999-1-3");
		badLevel.Level = "MUST/SHOULD";
		Requirement notApplicable = TestRepository.Valid("9999-1-4");
		notApplicable.Status = RequirementStatus.NotApplicable;
		Requirement partial = TestRepository.Valid("9999-1-5");
		partial.Status = RequirementStatus.Partial;
		partial.Reason = ["Half of it."];
		Requirement superseded = TestRepository.Valid("9999-1-6");
		superseded.Status = RequirementStatus.Superseded;
		superseded.Reason = ["Erratum."];
		Requirement withChildren = TestRepository.Valid("9999-1-7");
		withChildren.Children = ["9999-1-1"];
		Requirement childless = TestRepository.Valid("9999-1-8");
		childless.Kind = RequirementKind.Rollup;
		childless.Children = [];
		Requirement severe = TestRepository.Valid("9999-1-9");
		severe.Severity = Severity.Low;
		severe.SupersededBy = ["RFC 1"];
		Requirement bare = TestRepository.Valid("9999-1-10");
		bare.Quote = null;
		Requirement summarized = TestRepository.Valid("9999-1-11");
		summarized.Quote = null;
		summarized.Summary = ["Bytes stay the same."];
		using TestRepository repository = Clean(noLevel, convention, badLevel, notApplicable, partial, superseded, withChildren, childless, severe, bare, summarized);

		Problems problems = await repository.CheckAsync();

		await Assert.That(problems.Text(ProblemCategory.Field)).IsEqualTo("""
			rfc/rfc9999.json 9999-1-2: No level; only a convention may go without one.
			rfc/rfc9999.json 9999-1-3: The level "MUST/SHOULD" is not one of MUST, MUST NOT, REQUIRED, SHALL, SHALL NOT, SHOULD, SHOULD NOT, RECOMMENDED, NOT RECOMMENDED, MAY, OPTIONAL.
			rfc/rfc9999.json 9999-1-4: A not-applicable requirement needs a reason.
			rfc/rfc9999.json 9999-1-5: A partial requirement needs a severity.
			rfc/rfc9999.json 9999-1-5: A partial requirement needs a fix.
			rfc/rfc9999.json 9999-1-6: A superseded requirement needs supersededBy.
			rfc/rfc9999.json 9999-1-7: Only a rollup has children.
			rfc/rfc9999.json 9999-1-8: A rollup needs children.
			rfc/rfc9999.json 9999-1-9: Only a partial, deviation or unimplemented requirement has a severity and a fix.
			rfc/rfc9999.json 9999-1-9: Only a superseded requirement has supersededBy.
			rfc/rfc9999.json 9999-1-10: Neither a quote nor a summary.
			""".ReplaceLineEndings("\n"));
		await Assert.That(problems.Messages(ProblemCategory.Status)).Contains("rfc/rfc9999.json 9999-1-8: Undetermined: the rollup has no children.");
	}

	[Test]
	public async Task Protocols_AreSomeOfThoseOfTheFile_EachOnce_AndAssessmentsAreForOneOfTwo()
	{
		Requirement outside = TestRepository.Valid("9999-1-2");
		outside.Protocols = [Protocol.Tls];
		Requirement same = TestRepository.Valid("9999-1-3");
		same.Protocols = [Protocol.Dtls];
		Requirement empty = TestRepository.Valid("9999-1-4");
		empty.Protocols = [];
		Requirement twice = TestRepository.Valid("9999-1-5");
		twice.Protocols = [Protocol.Dtls, Protocol.Dtls];
		Requirement notConcerned = TestRepository.Valid("9999-1-6");
		notConcerned.Tls = new Assessment { Basis = ["Holds."] };
		Requirement alone = TestRepository.Valid("9999-1-7");
		alone.Dtls = new Assessment { Basis = ["Holds."] };
		using TestRepository repository = Clean(outside, same, empty, twice, notConcerned, alone);
		RequirementFile file = RfcJson.ParseRequirements(repository.Read("rfc/rfc9999.json"));
		file.Protocols = [Protocol.Dtls];
		repository.Write(file);
		repository.AddRfc(9998, TestRepository.Rfc9999);
		Requirement both = TestRepository.Valid("9998-1-1");
		both.Tls = new Assessment { Basis = ["Holds."] };
		both.Dtls = new Assessment { Basis = ["Holds too."] };
		repository.Write(new RequirementFile { Rfc = 9998, Title = "Other", Protocols = [Protocol.Tls, Protocol.Dtls], Requirements = [both] });

		Problems problems = await repository.CheckAsync();

		await Assert.That(problems.Text(ProblemCategory.Field)).IsEqualTo("""
			rfc/rfc9998.json protocols: protocols lists both TLS and DTLS, which is what no protocols means; remove it.
			rfc/rfc9998.json 9998-1-1: Both protocols have an assessment of their own, so no protocol takes the main fields; move one of them to the main fields.
			rfc/rfc9999.json 9999-1-2: protocols has tls, which the file does not concern.
			rfc/rfc9999.json 9999-1-3: protocols lists the protocols of the file, which is what no protocols means; remove it.
			rfc/rfc9999.json 9999-1-4: protocols is empty; remove it, and the requirement concerns the protocols of its file.
			rfc/rfc9999.json 9999-1-5: protocols lists dtls more than once.
			rfc/rfc9999.json 9999-1-6: The requirement does not concern TLS, so it has no tls assessment.
			rfc/rfc9999.json 9999-1-7: The requirement concerns DTLS alone, so its assessment goes in the main fields, not in dtls.
			""".ReplaceLineEndings("\n"));
	}

	[Test]
	public async Task Protocols_WithAnUnknownName_DoNotParse()
	{
		using TestRepository repository = Clean();
		repository.Write("rfc/rfc9998.json", """
			{
				"rfc": 9998,
				"title": "T",
				"protocols": ["quic"]
			}
			""");
		repository.Write("rfc/rfc9997.json", """
			{
				"rfc": 9997,
				"title": "T",
				"requirements": [{ "id": "9997-1-1", "tls": { "status": "fine" } }]
			}
			""");

		Problems problems = await repository.CheckAsync();

		await Assert.That(problems.Messages(ProblemCategory.Json)).Count().IsEqualTo(2);
		await Assert.That(problems.Messages(ProblemCategory.Json)[0]).StartsWith("rfc/rfc9997.json line ");
		await Assert.That(problems.Messages(ProblemCategory.Json)[0]).Contains(" ($.requirements[0].tls.status): ");
		await Assert.That(problems.Messages(ProblemCategory.Json)[1]).StartsWith("rfc/rfc9998.json line ");
		await Assert.That(problems.Messages(ProblemCategory.Json)[1]).Contains(" ($.protocols[0]): ");
	}

	[Test]
	public async Task Assessments_OfAProtocol_AreCheckedAsTheMainOnes()
	{
		Requirement notApplicable = TestRepository.Valid("9999-1-2");
		notApplicable.Tls = new Assessment { Status = RequirementStatus.NotApplicable };
		Requirement partial = TestRepository.Valid("9999-1-3");
		partial.Tls = new Assessment { Status = RequirementStatus.Partial, Reason = ["Half of it."] };
		Requirement superseded = TestRepository.Valid("9999-1-4");
		superseded.Tls = new Assessment { Status = RequirementStatus.Superseded, Reason = ["Erratum."], Severity = Severity.Low };
		Requirement undetermined = TestRepository.Valid("9999-1-5");
		undetermined.Tls = new Assessment { Note = ["No basis of its own."] };
		Requirement untestable = TestRepository.Valid("9999-1-6");
		untestable.Tls = new Assessment { Status = RequirementStatus.NotApplicable, Reason = ["Not in TLS."], Untestable = ["Unseen."] };
		Requirement references = TestRepository.Valid("9999-1-7");
		references.Tls = new Assessment { Basis = ["`Session.Missing` does it, as 9999-1-99 and RFC 9999 §9 say."] };
		using TestRepository repository = Clean(notApplicable, partial, superseded, undetermined, untestable, references);

		Problems problems = await repository.CheckAsync();

		await Assert.That(problems.Text(ProblemCategory.Field)).IsEqualTo("""
			rfc/rfc9999.json 9999-1-2 tls: A not-applicable requirement needs a reason.
			rfc/rfc9999.json 9999-1-3 tls: A partial requirement needs a severity.
			rfc/rfc9999.json 9999-1-3 tls: A partial requirement needs a fix.
			rfc/rfc9999.json 9999-1-4 tls: Only a partial, deviation or unimplemented requirement has a severity and a fix.
			rfc/rfc9999.json 9999-1-4 tls: A superseded requirement needs supersededBy.
			rfc/rfc9999.json 9999-1-6 tls: Only a conforming or partial requirement is untestable; a not-applicable one needs no test, so remove untestable.
			""".ReplaceLineEndings("\n"));
		await Assert.That(problems.Text(ProblemCategory.Status)).IsEqualTo("rfc/rfc9999.json 9999-1-5 tls: Undetermined: no status, no anchor in src and no basis.");
		await Assert.That(problems.Text(ProblemCategory.CodeReference)).IsEqualTo("rfc/rfc9999.json 9999-1-7 tls.basis: No member Session.Missing in src or tests/Tls.Tests.");
		await Assert.That(problems.Text(ProblemCategory.IdReference)).IsEqualTo("rfc/rfc9999.json 9999-1-7 tls.basis: No requirement 9999-1-99.");
		await Assert.That(problems.Text(ProblemCategory.SectionReference)).IsEqualTo("rfc/rfc9999.json 9999-1-7 tls.basis: RFC 9999 has no §9.");
	}

	[Test]
	public async Task Assessments_OfAProtocol_DeclaredUntestable_ConflictWithADirectTestThatRunsIt()
	{
		Requirement requirement = TestRepository.Valid();
		requirement.Tls = new Assessment { Basis = ["Holds."], Untestable = ["Unseen in TLS."] };
		using TestRepository repository = new TestRepository()
			.Write(TestRepository.File9999(requirement))
			.Write("tests/Tls.Tests/SessionTests.cs", """
				namespace Tls.Tests;

				public class SessionTests
				{
					[Test]
					[RunsTls]
					[Covers("9999-1-1")]
					public void OverTls() { }

					[Test]
					[Covers("9999-1-1")]
					public void OverDtls() { }
				}
				""");

		Problems problems = await repository.CheckAsync();

		await Assert.That(problems.Text(ProblemCategory.TestTag)).IsEqualTo("tests/Tls.Tests/SessionTests.cs line 7: SessionTests.OverTls covers 9999-1-1 directly, which is declared untestable for TLS; if the test verifies it, remove untestable from 9999-1-1, and otherwise tag the test [CoversIndirectly(\"9999-1-1\")].");
	}

	[Test]
	public async Task Untestable_NeedsText_AndOnlyAConformingOrPartialRequirementThatIsNotARollup()
	{
		Requirement empty = TestRepository.Valid("9999-1-2");
		empty.Untestable = [" "];
		Requirement rollup = TestRepository.Valid("9999-1-3");
		rollup.Kind = RequirementKind.Rollup;
		rollup.Basis = null;
		rollup.Children = ["9999-1-1"];
		rollup.Untestable = ["Its children say."];
		Requirement notApplicable = TestRepository.Valid("9999-1-4");
		notApplicable.Status = RequirementStatus.NotApplicable;
		notApplicable.Reason = ["Not here."];
		notApplicable.Untestable = ["Nothing to see."];
		Requirement partial = TestRepository.Valid("9999-1-5");
		partial.Status = RequirementStatus.Partial;
		partial.Reason = ["Half of it."];
		partial.Severity = Severity.Low;
		partial.Fix = ["The rest."];
		partial.Untestable = ["It takes 2^48 steps."];
		Requirement conforming = TestRepository.Valid("9999-1-6");
		conforming.Untestable = ["It cannot be seen from outside."];
		using TestRepository repository = Clean(empty, rollup, notApplicable, partial, conforming);

		Problems problems = await repository.CheckAsync();

		await Assert.That(problems.Text(ProblemCategory.Field)).IsEqualTo("""
			rfc/rfc9999.json 9999-1-2: untestable is empty; say why no test can verify the requirement, or remove it.
			rfc/rfc9999.json 9999-1-3: A rollup is not untestable; its children are tested or untestable one by one.
			rfc/rfc9999.json 9999-1-4: Only a conforming or partial requirement is untestable; a not-applicable one needs no test, so remove untestable.
			""".ReplaceLineEndings("\n"));
	}

	[Test]
	public async Task Untestable_WithADirectTest_IsReportedAtTheTag()
	{
		Requirement untestable = TestRepository.Valid("9999-1-2");
		untestable.Untestable = ["It cannot be seen from outside."];
		using TestRepository repository = Clean(untestable);
		repository.Write("tests/Tls.Tests/MoreTests.cs", """
			namespace Tls.Tests;

			public class MoreTests
			{
				[Test]
				[Covers("9999-1-2")]
				public void Direct() { }

				[Test]
				[CoversIndirectly("9999-1-2")]
				public void PassesBy() { }
			}
			""");

		Problems problems = await repository.CheckAsync();

		await Assert.That(problems.Text(ProblemCategory.TestTag)).IsEqualTo("""
			tests/Tls.Tests/MoreTests.cs line 6: MoreTests.Direct covers 9999-1-2 directly, which is declared untestable; if the test verifies it, remove untestable from 9999-1-2, and otherwise tag the test [CoversIndirectly("9999-1-2")].
			""".ReplaceLineEndings("\n"));
		await Assert.That(problems.Count).IsEqualTo(1);
	}

	[Test]
	public async Task Untestable_IsCheckedForReferences_LikeTheOtherTexts()
	{
		Requirement requirement = TestRepository.Valid("9999-1-2");
		requirement.Untestable = ["`Session.Missing` would have to run 2^48 times; see 9999-1-99 and RFC 9999 §9."];
		using TestRepository repository = Clean(requirement);

		Problems problems = await repository.CheckAsync();

		await Assert.That(problems.Text(ProblemCategory.CodeReference)).IsEqualTo("rfc/rfc9999.json 9999-1-2 untestable: No member Session.Missing in src or tests/Tls.Tests.");
		await Assert.That(problems.Text(ProblemCategory.IdReference)).IsEqualTo("rfc/rfc9999.json 9999-1-2 untestable: No requirement 9999-1-99.");
		await Assert.That(problems.Text(ProblemCategory.SectionReference)).IsEqualTo("rfc/rfc9999.json 9999-1-2 untestable: RFC 9999 has no §9.");
	}

	[Test]
	public async Task TestNames_OutsideBackticks_AreReported()
	{
		Requirement requirement = TestRepository.Valid("9999-1-2");
		requirement.Note = ["SessionTests.Runs checks it, as `SessionTests.Runs` would, unlike `SessionTests.Gone` and `RenamedTests.Runs`; SessionTests, Tls.Tests and ClientHello.random in tests/Tls.Tests/SessionTests.cs pass."];
		requirement.Untestable = ["It cannot be seen from outside."];
		using TestRepository repository = Clean(requirement);

		Problems problems = await repository.CheckAsync();

		await Assert.That(problems.Text(ProblemCategory.CodeReference)).IsEqualTo("""
			rfc/rfc9999.json 9999-1-2 note: No member SessionTests.Gone in src or tests/Tls.Tests.
			rfc/rfc9999.json 9999-1-2 note: No member RenamedTests.Runs in src or tests/Tls.Tests.
			rfc/rfc9999.json 9999-1-2 note: SessionTests.Runs is outside backticks; write `SessionTests.Runs` so that the test is checked.
			""".ReplaceLineEndings("\n"));
		await Assert.That(problems.Count).IsEqualTo(3);
	}

	[Test]
	public async Task Statuses_ThatCannotBeDerived_AreReported()
	{
		Requirement undetermined = TestRepository.Valid("9999-1-2");
		undetermined.Basis = null;
		Requirement rollup = TestRepository.Valid("9999-1-3");
		rollup.Kind = RequirementKind.Rollup;
		rollup.Basis = null;
		rollup.Children = ["9999-1-1", "9999-1-4"];
		using TestRepository repository = Clean(undetermined, rollup);

		Problems problems = await repository.CheckAsync();

		await Assert.That(problems.Text(ProblemCategory.Status)).IsEqualTo("""
			rfc/rfc9999.json 9999-1-2: Undetermined: no status, no anchor in src and no basis.
			rfc/rfc9999.json 9999-1-3: Undetermined: the child 9999-1-4 does not exist.
			""".ReplaceLineEndings("\n"));
	}

	[Test]
	public async Task Anchors_Malformed_Unknown_OrOutsideSrc()
	{
		using TestRepository repository = Clean();
		repository.Write("src/Tls/Other.cs", """
			namespace Tls;

			internal static class Other
			{
				//= 9999-1-1 9999-9-9
				public static void A() { }

				public static void B() { } //= 9999-1-1
			}
			""");
		repository.Write("tests/Tls.Tests/Helper.cs", """
			namespace Tls.Tests;

			//= 9999-1-1
			internal static class Helper;
			""");

		Problems problems = await repository.CheckAsync();

		await Assert.That(problems.Text(ProblemCategory.Anchor)).IsEqualTo("""
			src/Tls/Other.cs line 5: No requirement 9999-9-9.
			src/Tls/Other.cs line 8: An anchor goes on a line of its own, right before the code it marks.
			tests/Tls.Tests/Helper.cs line 3: Anchors go in src only; tests name requirements with [Covers].
			""".ReplaceLineEndings("\n"));
	}

	[Test]
	public async Task TestTags_UnknownIds_AndTagsOffTests()
	{
		using TestRepository repository = Clean();
		repository.Write("tests/Tls.Tests/MoreTests.cs", """
			namespace Tls.Tests;

			public class MoreTests
			{
				[Test]
				[Covers("9999-9-9")]
				public void Unknown() { }

				[Covers("9999-1-1")]
				public void Helper() { }
			}
			""");

		Problems problems = await repository.CheckAsync();

		await Assert.That(problems.Text(ProblemCategory.TestTag)).IsEqualTo("""
			tests/Tls.Tests/MoreTests.cs line 6: MoreTests.Unknown names 9999-9-9, which no requirement file has.
			tests/Tls.Tests/MoreTests.cs line 9: [Covers] is on method Helper, which has no [Test]; it goes on a [Test] method.
			""".ReplaceLineEndings("\n"));
	}

	[Test]
	public async Task Tests_ThatTheSourceNamesAlike_AreReported_UnlessAliasesTellThemApart()
	{
		using TestRepository repository = Clean(TestRepository.Valid("9999-1-2"));
		repository.Write("tests/Tls.Tests/MoreTests.A.cs", """
			using Tls.Tests.First;
			using Value = System.Int32;

			namespace Tls.Tests;

			[RunsTls]
			[RunsDtls]
			public partial class MoreTests
			{
				[Test]
				[Covers("9999-1-1")]
				public void Run(Thing thing) { }

				[Test]
				[Covers("9999-1-1")]
				public void Read(Value value) { }
			}
			""");
		repository.Write("tests/Tls.Tests/MoreTests.B.cs", """
			using Tls.Tests.Second;
			using Value = System.Int64;

			namespace Tls.Tests;

			public partial class MoreTests
			{
				[Test]
				[Covers("9999-1-2")]
				public void Run(Thing thing) { }

				[Test]
				[Covers("9999-1-2")]
				public void Read(Value value) { }
			}
			""");

		Problems problems = await repository.CheckAsync();

		// Aliases distinguish the Read overloads; the Run overloads differ only through imports, which the source cannot resolve, so check reports them rather than take the tags of one for the other's.
		await Assert.That(problems.Text(ProblemCategory.TestTag)).IsEqualTo("tests/Tls.Tests/MoreTests.B.cs line 10: The source names this test Tls.Tests.MoreTests.Run(Thing), as it names the test at tests/Tls.Tests/MoreTests.A.cs line 12, whose parameter types are written alike but are other types, as through the imports of their files; write those of one so that they differ, as with their namespaces, or give it another name.");
		await Assert.That(problems.Messages(ProblemCategory.Coverage)).IsEmpty();
	}

	[Test]
	public async Task TestTags_ForNoProtocolOfTheRequirement_AreReported()
	{
		RequirementFile file = TestRepository.File9999(TestRepository.Valid(), TestRepository.Valid("9999-1-2"));
		file.Requirements[1].Protocols = [Protocol.Dtls];
		using TestRepository repository = new TestRepository().Write(file);
		repository.Write("tests/Tls.Tests/MoreTests.cs", """
			namespace Tls.Tests;

			[RunsTls]
			public class MoreTests
			{
				[Test]
				[Covers("9999-1-1")]
				[CoversIndirectly("9999-1-2")]
				public void OverTls() { }

				[Test]
				[RunsTls]
				[RunsDtls]
				[Covers("9999-1-1")]
				[Covers("9999-1-2")]
				public void OverBoth() { }
			}
			""");

		Problems problems = await repository.CheckAsync();

		await Assert.That(problems.Text(ProblemCategory.TestTag)).IsEqualTo("tests/Tls.Tests/MoreTests.cs line 8: MoreTests.OverTls runs TLS, and 9999-1-2 concerns DTLS only, so [CoversIndirectly] counts for no protocol; tag the test with the protocols it runs ([RunsTls], [RunsDtls]), or remove [CoversIndirectly].");
		await Assert.That(problems.Count).IsEqualTo(1);
	}

	[Test]
	public async Task Coverage_EachProtocolOfAConformingOrPartialRequirement_NeedsADirectTestThatRunsIt()
	{
		Requirement overDtls = TestRepository.Valid("9999-1-2");
		Requirement untested = TestRepository.Valid("9999-1-3");
		Requirement indirect = TestRepository.Valid("9999-1-4");
		indirect.Status = RequirementStatus.Partial;
		indirect.Reason = ["Half of it."];
		indirect.Severity = Severity.Low;
		indirect.Fix = ["The rest."];
		Requirement untestableOverTls = TestRepository.Valid("9999-1-5");
		untestableOverTls.Tls = new Assessment { Basis = ["Holds."], Untestable = ["Unseen in TLS."] };
		Requirement notApplicable = TestRepository.Valid("9999-1-6");
		notApplicable.Status = RequirementStatus.NotApplicable;
		notApplicable.Reason = ["Not here."];
		Requirement rollup = TestRepository.Valid("9999-1-7");
		rollup.Kind = RequirementKind.Rollup;
		rollup.Basis = null;
		rollup.Children = ["9999-1-2"];
		Requirement dtlsOnly = TestRepository.Valid("9999-1-8");
		dtlsOnly.Protocols = [Protocol.Dtls];
		Requirement manyOverTls = TestRepository.Valid("9999-1-9");
		using TestRepository repository = Clean(overDtls, untested, indirect, untestableOverTls, notApplicable, rollup, dtlsOnly, manyOverTls);
		repository.Write("tests/Tls.Tests/MoreTests.cs", """
			namespace Tls.Tests;

			public class MoreTests
			{
				[Test]
				[Covers("9999-1-2")]
				[CoversIndirectly("9999-1-4")]
				[Covers("9999-1-5")]
				[Covers("9999-1-8")]
				public void OverDtls() { }
			}

			[RunsTls]
			public class StreamTests
			{
				[Test]
				[Covers("9999-1-9")]
				public void A() { }

				[Test]
				[Covers("9999-1-9")]
				public void B() { }

				[Test]
				[Covers("9999-1-9")]
				public void C() { }

				[Test]
				[Covers("9999-1-9")]
				public void D() { }
			}
			""");
		StringWriter output = new();

		int exit = await CheckCommand.RunAsync(repository.Root, TestRepository.Offline, output);
		Problems problems = await repository.CheckAsync();

		await Assert.That(exit).IsEqualTo(1);
		await Assert.That(output.ToString()).Contains("== Test coverage: 6 problems");
		await Assert.That(problems.Text(ProblemCategory.Coverage)).IsEqualTo("""
			rfc/rfc9999.json 9999-1-2 tls: Only tests over DTLS cover it directly (MoreTests.OverDtls); tag a test that runs TLS with [Covers("9999-1-2")], or say in untestable why no test can verify it over TLS.
			rfc/rfc9999.json 9999-1-3 tls: No test covers it directly; tag a test that runs TLS with [Covers("9999-1-3")], or say in untestable why no test can verify it over TLS.
			rfc/rfc9999.json 9999-1-3 dtls: No test covers it directly; tag a test that runs DTLS with [Covers("9999-1-3")], or say in untestable why no test can verify it over DTLS.
			rfc/rfc9999.json 9999-1-4 tls: No test covers it directly; tag a test that runs TLS with [Covers("9999-1-4")], or say in untestable why no test can verify it over TLS.
			rfc/rfc9999.json 9999-1-4 dtls: No test covers it directly; tag a test that runs DTLS with [Covers("9999-1-4")], or say in untestable why no test can verify it over DTLS.
			rfc/rfc9999.json 9999-1-9 dtls: Only tests over TLS cover it directly (StreamTests.A, StreamTests.B, StreamTests.C and 1 more); tag a test that runs DTLS with [Covers("9999-1-9")], or say in untestable why no test can verify it over DTLS.
			""".ReplaceLineEndings("\n"));
		await Assert.That(problems.Count).IsEqualTo(6);
	}

	[Test]
	public async Task ProtocolArguments_CountForTheirProtocols_AndTagsBesideThem_UnknownValues_AndUnseenValues_AreReported()
	{
		using TestRepository repository = Clean(TestRepository.Valid("9999-1-2"));
		repository.Write("tests/Tls.Tests/MoreTests.cs", """
			namespace Tls.Tests;

			public class MoreTests
			{
				[Test]
				[Arguments(TestProtocol.Tls13)]
				[Arguments(TestProtocol.Dtls12)]
				[Covers("9999-1-2")]
				public void OverBoth(TestProtocol protocol) { }

				[Test]
				[Arguments(TestProtocol.Dtls)]
				[RunsDtls]
				public void Tagged(TestProtocol protocol) { }

				[Test]
				[Arguments(TestProtocol.Quic)]
				[RunsTls]
				public void Unknown(TestProtocol protocol) { }

				[Test]
				[MethodDataSource(nameof(Protocols))]
				public void Unseen(TestProtocol protocol) { }
			}
			""");

		Problems problems = await repository.CheckAsync();

		await Assert.That(problems.Text(ProblemCategory.TestTag)).IsEqualTo("""
			tests/Tls.Tests/MoreTests.cs line 13: [RunsDtls] is on MoreTests.Tagged, whose TestProtocol arguments give the protocols it runs; remove the tag.
			tests/Tls.Tests/MoreTests.cs line 17: TestProtocol.Quic starts with neither Tls nor Dtls, so it gives no protocol for the test to count for.
			tests/Tls.Tests/MoreTests.cs line 23: MoreTests.Unseen takes a TestProtocol that neither its [Arguments] nor the [Matrix] of its parameters give, so the protocols it runs are unknown; give the values there, or tag the test [RunsTls] or [RunsDtls].
			""".ReplaceLineEndings("\n"));
		await Assert.That(problems.Messages(ProblemCategory.Coverage)).IsEmpty();
	}

	[Test]
	public async Task ProtocolArguments_ThatAreNoValueOfTestProtocol_AreReported_AndCountForNoProtocol()
	{
		using TestRepository repository = Clean(TestRepository.Valid("9999-1-2"));
		repository.Write("tests/Tls.Tests/MoreTests.cs", """
			namespace Tls.Tests;

			[Arguments(nameof(TestProtocol.Tls))]
			public class MoreTests(string name)
			{
				[Test, Arguments(true ? TestProtocol.Dtls13 : TestProtocol.Tls13)]
				[Covers("9999-1-2")]
				public void Conditional(TestProtocol protocol) { }

				[Test, Arguments(new[] { TestProtocol.Tls12, TestProtocol.Dtls12 })]
				public void InAnArray(TestProtocol[] protocols) { }
			}
			""");

		Problems problems = await repository.CheckAsync();

		await Assert.That(problems.Text(ProblemCategory.TestTag)).IsEqualTo("""
			tests/Tls.Tests/MoreTests.cs line 3: The argument nameof(TestProtocol.Tls) of type MoreTests names TestProtocol without being a value of it, so the protocol it gives cannot be read and counts for none; write each value as TestProtocol.Name, alone or in an array.
			tests/Tls.Tests/MoreTests.cs line 6: The argument true ? TestProtocol.Dtls13 : TestProtocol.Tls13 of MoreTests.Conditional names TestProtocol without being a value of it, so the protocol it gives cannot be read and counts for none; write each value as TestProtocol.Name, alone or in an array.
			tests/Tls.Tests/MoreTests.cs line 8: MoreTests.Conditional takes a TestProtocol that neither its [Arguments] nor the [Matrix] of its parameters give, so the protocols it runs are unknown; give the values there, or tag the test [RunsTls] or [RunsDtls].
			""".ReplaceLineEndings("\n"));
		await Assert.That(problems.Text(ProblemCategory.Coverage)).IsEqualTo("""
			rfc/rfc9999.json 9999-1-2 tls: Only tests over DTLS cover it directly (MoreTests.Conditional); tag a test that runs TLS with [Covers("9999-1-2")], or say in untestable why no test can verify it over TLS.
			""".ReplaceLineEndings("\n"));
	}

	[Test]
	public async Task ProtocolTags_OffTestsAndTheirClasses_AreReported()
	{
		using TestRepository repository = Clean();
		repository.Write("tests/Tls.Tests/MoreTests.cs", """
			namespace Tls.Tests;

			[RunsTls]
			public abstract class OverTlsBase
			{
				protected void Connect() { }
			}

			[global::Tls.Tests.RunsDtlsAttribute]
			public class MoreTests : OverTlsBase
			{
				[Test]
				[RunsTls]
				public void Runs() { }

				[RunsTls]
				public void Helper() { }
			}
			""");

		Problems problems = await repository.CheckAsync();

		await Assert.That(problems.Text(ProblemCategory.TestTag)).IsEqualTo("""
			tests/Tls.Tests/MoreTests.cs line 3: [RunsTls] is on type OverTlsBase, which declares no [Test] method; the tag of a class counts only for the tests that it declares, not for those of derived or nested classes.
			tests/Tls.Tests/MoreTests.cs line 16: [RunsTls] is on method Helper, which has no [Test]; it goes on a [Test] method or on the class that declares the tests.
			""".ReplaceLineEndings("\n"));
	}

	[Test]
	public async Task SkippedTests_CountForNoCoverage_AndThoseThatMayBeSkipped_AreReported()
	{
		using TestRepository repository = Clean(TestRepository.Valid("9999-1-2"), TestRepository.Valid("9999-1-3"), TestRepository.Valid("9999-1-4"));
		repository.Write("tests/Tls.Tests/MoreTests.cs", """
			namespace Tls.Tests;

			[Skip("Never on this base")]
			public abstract class SkippedBase
			{
			}

			[RunsTls]
			[RunsDtls]
			public class MoreTests : SkippedBase
			{
				[Test]
				[Skip("Disabled indefinitely")]
				[Covers("9999-1-2")]
				public void NeverRuns() { }

				[Test]
				[RunOn(OS.Windows)]
				[Covers("9999-1-3")]
				public void OnWindows() { }

				[Test]
				[NotInParallel("sockets")]
				[Covers("9999-1-4")]
				public void Binds() { }
			}
			""");

		Problems problems = await repository.CheckAsync();

		// The test that [Skip] skips is no tag problem, but the requirement that it alone tags has no test.
		await Assert.That(problems.Text(ProblemCategory.TestTag)).IsEqualTo("""
			tests/Tls.Tests/MoreTests.cs line 20: MoreTests.OnWindows may be skipped by [RunOn(OS.Windows)] (tests/Tls.Tests/MoreTests.cs line 18) or not, which the source does not tell, so its tags count for no coverage; skip it with [Skip] wherever it runs, or not at all, or tag a test that always runs.
			tests/Tls.Tests/MoreTests.cs line 3: [Skip("Never on this base")] is on type SkippedBase, which declares no [Test] method; the tool reads a skip on a test, on a class that declares tests or on the assembly, and does not follow it to the tests of derived or nested classes, which would count although it may skip them.
			""".ReplaceLineEndings("\n"));
		await Assert.That(problems.Text(ProblemCategory.Coverage)).IsEqualTo("""
			rfc/rfc9999.json 9999-1-2 tls: No test covers it directly; tag a test that runs TLS with [Covers("9999-1-2")], or say in untestable why no test can verify it over TLS.
			rfc/rfc9999.json 9999-1-2 dtls: No test covers it directly; tag a test that runs DTLS with [Covers("9999-1-2")], or say in untestable why no test can verify it over DTLS.
			rfc/rfc9999.json 9999-1-3 tls: No test covers it directly; tag a test that runs TLS with [Covers("9999-1-3")], or say in untestable why no test can verify it over TLS.
			rfc/rfc9999.json 9999-1-3 dtls: No test covers it directly; tag a test that runs DTLS with [Covers("9999-1-3")], or say in untestable why no test can verify it over DTLS.
			""".ReplaceLineEndings("\n"));
	}

	[Test]
	public async Task References_InRequirementsProseDocsAndComments()
	{
		Requirement requirement = TestRepository.Valid("9999-1-2");
		requirement.Note = ["`Session.Missing` and `Session` in `src/Tls/Gone.cs`, Session.cs:12, §9 (TLS 1.3 §9 is fine), 9999-1-99 and 2026-10-30."];
		using TestRepository repository = Clean(requirement);
		RequirementFile file = RfcJson.ParseRequirements(repository.Read("rfc/rfc9999.json"));
		file.Prose = [new ProseSection { Heading = "How it applies", Body = ["RFC 9999 §8 and 9999-7-7."] }];
		repository.Write(file);
		repository.Write("docs/design.md", "RFC 9999 §4.2.2 says so; see 9999-4-9.\n");
		repository.Write("src/Tls/Comments.cs", """
			namespace Tls;

			// RFC 9999, Section 7
			internal static class Comments
			{
				/// <summary>
				/// RFC 9999 Appendix B
				/// </summary>
				public const string Text = "RFC 9999 §8";
			}
			""");

		Problems problems = await repository.CheckAsync();

		await Assert.That(problems.Text(ProblemCategory.CodeReference)).IsEqualTo("""
			rfc/rfc9999.json 9999-1-2 note: No member Session.Missing in src or tests/Tls.Tests.
			rfc/rfc9999.json 9999-1-2 note: No file src/Tls/Gone.cs.
			rfc/rfc9999.json 9999-1-2 note: Session.cs has a line number; name the member instead.
			""".ReplaceLineEndings("\n"));
		await Assert.That(problems.Text(ProblemCategory.SectionReference)).IsEqualTo("""
			rfc/rfc9999.json 9999-1-2 note: RFC 9999 has no §9.
			rfc/rfc9999.json prose "How it applies": RFC 9999 has no §8.
			docs/design.md line 1: RFC 9999 has no §4.2.2.
			src/Tls/Comments.cs line 3: RFC 9999 has no §7.
			src/Tls/Comments.cs line 7: RFC 9999 has no Appendix B.
			""".ReplaceLineEndings("\n"));
		await Assert.That(problems.Text(ProblemCategory.IdReference)).IsEqualTo("""
			rfc/rfc9999.json 9999-1-2 note: No requirement 9999-1-99.
			rfc/rfc9999.json prose "How it applies": No requirement 9999-7-7.
			docs/design.md line 1: No requirement 9999-4-9.
			""".ReplaceLineEndings("\n"));
	}

	[Test]
	public async Task References_InTheBogoShimConfig()
	{
		using TestRepository repository = Clean();
		repository.Write(Checker.BogoConfigPath, """
			{
			  "DisabledTests": { "Old-*": "RFC 9999 §8 retires it." },
			  "ExpectedFailures": {
			    "timing": {
			      "Kind": "bogo-specific",
			      "Requirements": ["9999-4-1", "9999-4-9"],
			      "Reason": "`Session.Missing` waits, as RFC 9999, Section 4.2.1 and 9999-7-7 allow.",
			      "Tests": ["Retransmit-*"]
			    }
			  },
			  "Notes": { "MaxACKBuffer": "See `Session.Run` and RFC 9999 §A.2." }
			}
			""");

		Problems problems = await repository.CheckAsync();

		await Assert.That(problems.Text(ProblemCategory.CodeReference)).IsEqualTo("tests/Tls.BogoShim/bogo_config.json ExpectedFailures.timing: No member Session.Missing in src or tests/Tls.Tests.");
		await Assert.That(problems.Text(ProblemCategory.SectionReference)).IsEqualTo("""
			tests/Tls.BogoShim/bogo_config.json DisabledTests Old-*: RFC 9999 has no §8.
			tests/Tls.BogoShim/bogo_config.json Notes.MaxACKBuffer: RFC 9999 has no Appendix A.2.
			""".ReplaceLineEndings("\n"));
		await Assert.That(problems.Text(ProblemCategory.IdReference)).IsEqualTo("""
			tests/Tls.BogoShim/bogo_config.json ExpectedFailures.timing: No requirement 9999-7-7.
			tests/Tls.BogoShim/bogo_config.json ExpectedFailures.timing: No requirement 9999-4-9.
			""".ReplaceLineEndings("\n"));
	}

	[Test]
	public async Task References_InTheBogoShimConfigOfTls_MustConcernTls()
	{
		Requirement dtlsOnly = TestRepository.Valid("9999-1-2");
		dtlsOnly.Protocols = [Protocol.Dtls];
		Requirement tlsOnly = TestRepository.Valid("9999-1-3");
		tlsOnly.Protocols = [Protocol.Tls];
		using TestRepository repository = Clean(dtlsOnly, tlsOnly);
		repository.Write(Checker.BogoTlsConfigPath, """
			{
			  "DisabledTests": { "Old-*": "RFC 9999 §8 retires it." },
			  "ExpectedFailures": {
			    "choice": { "Requirements": ["9999-1-1", "9999-1-2", "9999-1-3", "9999-9-9"], "Reason": "See `Session.Missing`.", "Tests": ["A-*"] }
			  }
			}
			""");
		repository.Write(Checker.BogoConfigPath, """
			{ "ExpectedFailures": { "choice": { "Requirements": ["9999-1-2", "9999-1-3"], "Tests": ["A-*"] } } }
			""");

		Problems problems = await repository.CheckAsync();

		await Assert.That(problems.Text(ProblemCategory.IdReference)).IsEqualTo("""
			tests/Tls.BogoShim/bogo_config.json ExpectedFailures.choice: 9999-1-3 does not concern DTLS, whose tests the file configures.
			tests/Tls.BogoShim/bogo_config_tls.json ExpectedFailures.choice: 9999-1-2 does not concern TLS, whose tests the file configures.
			tests/Tls.BogoShim/bogo_config_tls.json ExpectedFailures.choice: No requirement 9999-9-9.
			""".ReplaceLineEndings("\n"));
		await Assert.That(problems.Text(ProblemCategory.CodeReference)).IsEqualTo("tests/Tls.BogoShim/bogo_config_tls.json ExpectedFailures.choice: No member Session.Missing in src or tests/Tls.Tests.");
		await Assert.That(problems.Text(ProblemCategory.SectionReference)).IsEqualTo("tests/Tls.BogoShim/bogo_config_tls.json DisabledTests Old-*: RFC 9999 has no §8.");
	}

	[Test]
	public async Task BogoShimConfigs_ThatAreAbsent_AreNotChecked()
	{
		using TestRepository repository = Clean();
		repository.Write(Checker.BogoTlsConfigPath, "{ \"ExpectedFailures\": { \"x\": { \"Requirements\": [\"9999-1-1\"] } } }");

		Problems tlsOnly = await repository.CheckAsync();
		File.Delete(Path.Combine(repository.Root, Checker.BogoTlsConfigPath));
		Problems neither = await repository.CheckAsync();

		await Assert.That(tlsOnly.Count).IsEqualTo(0);
		await Assert.That(neither.Count).IsEqualTo(0);
	}

	[Test]
	public async Task ReportLayout_Parts_Prose_AndRelatedViews()
	{
		Requirement appendix = TestRepository.Valid("9999-A.1-1");
		appendix.Sections = ["A.1"];
		appendix.Quote = "Implementations MUST support the hash/signature pairs.";
		appendix.Level = "MUST";
		using TestRepository repository = Clean(appendix);
		RequirementFile file = RfcJson.ParseRequirements(repository.Read("rfc/rfc9999.json"));
		file.Reports =
		[
			new ReportPart { Name = "rfc9999-part1", Title = "Part 1", Sections = ["1-4.2", "x"], Related = [new RelatedView { Heading = "Elsewhere", Ids = ["9999-1-1", "9147-1-1"], Notes = [new RelatedNote { Id = "9999-1-1", Note = ["Fine."] }, new RelatedNote { Id = "9999-4-1", Note = ["Not listed."] }, new RelatedNote { Id = "9999-1-1", Note = ["Twice."] }] }] },
			new ReportPart { Name = "rfc9999-part2", Title = "Part 2", Sections = ["B-C"], Prose = [new ProseSection { Section = "1", Body = ["Before §1."] }] }
		];
		file.Prose = [new ProseSection { Section = "4.2", Body = ["Nothing there."] }, new ProseSection { Section = "4", Body = ["Fine."] }];
		repository.Write(file);

		Problems problems = await repository.CheckAsync();

		await Assert.That(problems.Text(ProblemCategory.Report)).IsEqualTo("""
			rfc/rfc9999.json rfc9999-part1: Sections "x" is not a section or a range such as 1-5.7.
			rfc/rfc9999.json rfc9999-part1: The related view "Elsewhere" lists 9147-1-1, which no requirement file has.
			rfc/rfc9999.json rfc9999-part1: The related view "Elsewhere" has a note on 9999-4-1, which it does not list.
			rfc/rfc9999.json rfc9999-part1: The related view "Elsewhere" has more than one note on 9999-1-1.
			rfc/rfc9999.json 9999-A.1-1: No report has the section of the requirement.
			rfc/rfc9999.json prose: No requirement in §4.2 to place the prose before.
			rfc/rfc9999.json rfc9999-part2 prose: No requirement in §1 to place the prose before.
			""".ReplaceLineEndings("\n"));
	}

	[Test]
	public async Task Prose_BeforeTheConventions_NeedsConventionsAndNoOtherPlace()
	{
		using TestRepository repository = Clean();
		RequirementFile file = RfcJson.ParseRequirements(repository.Read("rfc/rfc9999.json"));
		file.Prose =
		[
			new ProseSection { Heading = "Constants", BeforeConventions = true, Body = ["No conventions here."] },
			new ProseSection { Heading = "Twice", Section = "4", AtEnd = true, Body = ["Here and there."] },
			new ProseSection { Heading = "Thrice", Section = "4", BeforeConventions = true, AtEnd = true, Body = ["Everywhere."] }
		];
		repository.Write(file);
		repository.Write("rfc/index.json", RfcJson.Serialize(new IndexFile { Schema = RfcJson.IndexSchema, Title = "Conformance", Prose = [new ProseSection { BeforeConventions = true, Body = ["Intro."] }] }));

		Problems problems = await repository.CheckAsync();

		await Assert.That(problems.Text(ProblemCategory.Report)).IsEqualTo("""
			rfc/rfc9999.json prose "Constants": No convention to place the prose before.
			rfc/rfc9999.json prose "Twice": Prose goes before a section, before the conventions or at the end, only one of them.
			rfc/rfc9999.json prose "Thrice": Prose goes before a section, before the conventions or at the end, only one of them.
			rfc/rfc9999.json rfc9999: More than one prose goes before the conventions.
			rfc/index.json prose: The prose of the index has no section or conventions to go before.
			""".ReplaceLineEndings("\n"));
	}

	[Test]
	public async Task Prose_BeforeTheConventions_OfAReportWithConventions_IsFine()
	{
		Requirement convention = TestRepository.Valid("9999-1-C1");
		convention.Kind = RequirementKind.Convention;
		convention.Level = null;
		using TestRepository repository = Clean(convention);
		RequirementFile file = RfcJson.ParseRequirements(repository.Read("rfc/rfc9999.json"));
		file.Prose = [new ProseSection { Heading = "Constants", BeforeConventions = true, Body = ["These have no keywords."] }];
		repository.Write(file);

		Problems problems = await repository.CheckAsync();

		await Assert.That(problems.Messages(ProblemCategory.Report)).IsEmpty();
	}

	[Test]
	public async Task RfcTexts_ThatDoNotMatchOrCannotBeDownloaded_AreReported()
	{
		using TestRepository repository = Clean();
		repository.LockOnly(9998, new string('0', 64));
		repository.AddRfc(9997, "text");
		repository.LockOnly(9997, new string('1', 64));

		Problems problems = await repository.CheckAsync();

		await Assert.That(problems.Text(ProblemCategory.RfcText)).IsEqualTo("""
			artifacts/rfc/rfc9997.txt: The SHA-256 is 982d9e3eb996f559e633f4d194def3761d909f5a3b647d1a851fead67c32c9d1; rfc/upstream.lock.json has 1111111111111111111111111111111111111111111111111111111111111111. Delete the cached file to download it again.
			artifacts/rfc/rfc9998.txt: Not in artifacts/rfc, and downloading https://example.invalid/rfc9998.txt failed: offline
			""".ReplaceLineEndings("\n"));
	}

	[Test]
	public async Task RfcText_Downloaded_IsCachedWhenItMatches()
	{
		using TestRepository repository = new();
		repository.LockOnly(9998, "982d9e3eb996f559e633f4d194def3761d909f5a3b647d1a851fead67c32c9d1");
		List<Uri> downloads = [];

		Workspace workspace = await Workspace.LoadAsync(repository.Root, (url, _) =>
		{
			downloads.Add(url);
			return Task.FromResult("text"u8.ToArray());
		});

		await Assert.That(workspace.Problems.Count).IsEqualTo(0);
		await Assert.That(downloads.Single().ToString()).IsEqualTo("https://example.invalid/rfc9998.txt");
		await Assert.That(repository.Read("artifacts/rfc/rfc9998.txt")).IsEqualTo("text");
	}

	[Test]
	public async Task WithoutRequirementFiles_IdsOfAnchorsTagsBogoConfigsAndDocumentsAreNotChecked()
	{
		using TestRepository repository = new();
		repository.Write("src/Tls/Session.cs", Source).Write("tests/Tls.Tests/SessionTests.cs", Tests);
		repository.Write(Checker.BogoConfigPath, """
			{ "ExpectedFailures": { "timing": { "Requirements": ["9999-9-9"], "Reason": "Waits, as 9999-9-8 allows.", "Tests": ["Retransmit-*"] } } }
			""");
		repository.Write("docs/design.md", "See 9999-9-7.\n");
		StringWriter output = new();

		int exit = await CheckCommand.RunAsync(repository.Root, TestRepository.Offline, output);

		await Assert.That(exit).IsEqualTo(0);
		await Assert.That(output.ToString()).Contains("No requirement files in rfc/, so the IDs in anchors, test tags, BoGo configurations, README.md and docs/*.md were not checked against them.");
	}
}
