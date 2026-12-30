using RfcTrace.Anchors;
using RfcTrace.Commands;
using RfcTrace.Model;
using RfcTrace.Reporting;

namespace RfcTrace.Tests.Reporting;

public class ReportTests
{
	private const string Source = """
		namespace Tls;

		internal sealed class Session
		{
			public Session()
			{
				//= 9999-4-1
				Run(true);
			}

			//= 9999-4-1
			public void Run(bool fast) { }
		}
		""";

	private const string Alpha = """
		namespace Tls;

		internal static class Alpha
		{
			//= 9999-4-1 9999-4.2.1-1
			public static void Pad() { }
		}
		""";

	private const string Tests = """
		namespace Tls.Tests;

		public class SessionTests
		{
			[Test]
			[Covers("9999-1-1")]
			[CoversIndirectly("9999-4-1")]
			public async Task Runs() { }

			[Test]
			[Explicit]
			[CoversIndirectly("9999-4-1")]
			[Covers("9999-1-1")]
			public async Task Interop() { }
		}

		public class AlphaTests
		{
			[Test]
			[Covers("9999-1-1")]
			public async Task Pads() { }
		}
		""";

	private static TestRepository Repository(Action<RequirementFile>? change = null)
	{
		Requirement partial = new()
		{
			Id = "9999-4.2.1-1",
			Sections = ["4.2.1"],
			Quote = "they SHOULD be buffered | kept",
			Level = "SHOULD",
			Applies = Applicability.Server,
			Status = RequirementStatus.Partial,
			Reason = ["Only some.", "The rest later."],
			Severity = Severity.Low,
			Fix = ["Buffer all."]
		};
		Requirement superseded = new()
		{
			Id = "9999-A-1",
			Sections = ["A"],
			Quote = "The appendix MAY say something.",
			Level = "MAY",
			Status = RequirementStatus.Superseded,
			Reason = ["Errata."],
			SupersededBy = ["Erratum 1234."]
		};
		Requirement convention = new()
		{
			Id = "9999-1-C1",
			Kind = RequirementKind.Convention,
			Sections = ["1", "rfc9999#A.1 table 2"],
			Summary = ["Bytes are bytes."],
			Basis = ["Always."]
		};
		Requirement rollup = new()
		{
			Id = "9999-1-2",
			Kind = RequirementKind.Rollup,
			Sections = ["1"],
			Quote = "Senders MUST NOT change handshake message bytes",
			Level = "MUST NOT",
			Children = ["9999-1-1", "9999-4.2.1-1"]
		};
		Requirement anchored = new() { Id = "9999-4-1", Sections = ["4"], Quote = "Records MAY be padded.", Level = "MAY", Note = ["See `Session.Run`."] };
		RequirementFile file = TestRepository.File9999(TestRepository.Valid(), rollup, convention, anchored, partial, superseded);
		file.Prose =
		[
			new ProseSection { Heading = "How it applies", Body = ["Line one.", "Line two."] },
			new ProseSection { Heading = "Records", Section = "4", Body = ["About records."] },
			new ProseSection { Heading = "History", AtEnd = true, Body = ["Long ago."] }
		];
		change?.Invoke(file);
		return new TestRepository()
			.Write(file)
			.Write("rfc/index.json", RfcJson.Serialize(new IndexFile { Title = "Conformance", Prose = [new ProseSection { Body = ["Intro."] }] }))
			.Write("src/Tls/Session.cs", Source)
			.Write("src/Tls/Alpha.cs", Alpha)
			.Write("tests/Tls.Tests/SessionTests.cs", Tests);
	}

	private static Task<int> ReportAsync(TestRepository repository)
	{
		return ReportCommand.RunAsync(repository.Root, TestRepository.Offline, new StringWriter());
	}

	[Test]
	public async Task SingleReport_HasMetadataProseSummaryAndTables()
	{
		using TestRepository repository = Repository();

		int exit = await ReportAsync(repository);
		string report = repository.Read("artifacts/rfc-reports/rfc9999.md");

		await Assert.That(exit).IsEqualTo(0);
		await Assert.That(report).StartsWith("""
			# RFC 9999: Test Protocol

			- **RFC**: RFC 9999, Test Protocol
			- **Text**: <https://example.invalid/rfc9999.txt>, SHA-256 `
			""".ReplaceLineEndings("\n"));
		await Assert.That(report).Contains("""

			## How it applies

			Line one.
			Line two.

			## Summary

			| Status | TLS requirements | TLS conventions | DTLS requirements | DTLS conventions |
			| --- | ---: | ---: | ---: | ---: |
			| conforming | 2 | 1 | 2 | 1 |
			| partial | 2 | 0 | 2 | 0 |
			| deviation | 0 | 0 | 0 | 0 |
			| unimplemented | 0 | 0 | 0 | 0 |
			| not-applicable | 0 | 0 | 0 | 0 |
			| optional-unimplemented | 0 | 0 | 0 | 0 |
			| superseded | 1 | 0 | 1 | 0 |
			| **Total** | 5 | 1 | 5 | 1 |

			### Nonconforming

			| ID | Protocols | Status | Severity | Fix |
			| --- | --- | --- | --- | --- |
			| 9999-1-2 | TLS, DTLS | partial | — | See 9999-1-1, 9999-4.2.1-1 |
			| 9999-4.2.1-1 | TLS, DTLS | partial | low | Buffer all. |

			### Superseded

			| ID | Protocols | Superseded by |
			| --- | --- | --- |
			| 9999-A-1 | TLS, DTLS | Erratum 1234. |

			### Untested

			3 conforming or partial requirements have no direct test: 9999-1-C1, 9999-4-1, 9999-4.2.1-1.

			### Tested over DTLS only

			For TLS, 1 conforming or partial requirement has direct tests over DTLS only: 9999-1-1.

			### Tested over TLS only

			For DTLS, no conforming or partial requirement has direct tests over TLS only.

			### Untestable

			No conforming or partial requirement is declared untestable.

			## Requirements

			| ID | Sections | Quote | Level | Applies | TLS status | DTLS status | Implementation | Tests | Notes |
			| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
			| 9999-1-1 | §1 | Senders MUST NOT change handshake message bytes upon retransmission. | MUST NOT | both | conforming | conforming | — | AlphaTests.Pads (over DTLS)<br>SessionTests.Interop (over DTLS, explicit)<br>SessionTests.Runs (over DTLS) | **Basis:** The library never changes them. |
			| 9999-1-2 | §1 | Senders MUST NOT change handshake message bytes | MUST NOT | — | partial | partial | — | — | **Rollup of:** 9999-1-1, 9999-4.2.1-1 |

			### Records

			About records.

			| ID | Sections | Quote | Level | Applies | TLS status | DTLS status | Implementation | Tests | Notes |
			| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
			| 9999-4-1 | §4 | Records MAY be padded. | MAY | — | conforming | conforming | `Alpha.Pad`<br>`Session.Session`<br>`Session.Run` | SessionTests.Interop (over DTLS, indirect, explicit)<br>SessionTests.Runs (over DTLS, indirect) | **Note:** See `Session.Run`. |
			| 9999-4.2.1-1 | §4.2.1 | they SHOULD be buffered \| kept | SHOULD | server | partial | partial | `Alpha.Pad` | — | **Reason:** Only some. The rest later.<br>**Severity:** low<br>**Fix:** Buffer all. |
			| 9999-A-1 | Appendix A | The appendix MAY say something. | MAY | — | superseded | superseded | — | — | **Reason:** Errata.<br>**Superseded by:** Erratum 1234. |

			## Conventions

			| ID | Sections | Quote | Level | Applies | TLS status | DTLS status | Implementation | Tests | Notes |
			| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
			| 9999-1-C1 | §1, Appendix A.1 table 2 | Bytes are bytes. | — | — | conforming | conforming | — | — | **Basis:** Always. |

			## History

			Long ago.

			""".ReplaceLineEndings("\n"));
	}

	[Test]
	public async Task DraftMetadata_UsesOnlyTheStagesInTheLock()
	{
		const string pin = "draft-ietf-tls-example-07";
		using TestRepository repository = Repository();
		UpstreamLock locked = RfcJson.ParseLock(repository.Read("rfc/upstream.lock.json"));
		locked.Drafts = new(StringComparer.Ordinal)
		{
			[pin] = new LockedDraft { Sha256 = locked.Rfcs[9999].Sha256, Stages = new DraftStages("In WG Last Call", "I-D Exists", null) }
		};
		repository.Write("rfc/upstream.lock.json", RfcJson.Serialize(locked));
		repository.Write($"artifacts/rfc/{pin}.txt", repository.Read("artifacts/rfc/rfc9999.txt"));
		repository.Write(new RequirementFile { Rfc = DocumentId.FromDraft(pin), Title = "Test draft", Requirements = [TestRepository.Valid($"{pin}-1-1")] });

		await Assert.That(await ReportAsync(repository)).IsEqualTo(0);
		await Assert.That(repository.Read($"artifacts/rfc-reports/{pin}.md")).Contains("- **Upstream**: WG: In WG Last Call; IESG: I-D Exists; RFC Editor: (none), as rfc/upstream.lock.json records them\n");
	}

	[Test]
	public async Task Metadata_GivesTheUpstreamStateThatTheLockFileRecords()
	{
		using TestRepository repository = Repository().Upstream(9999, static rfc =>
		{
			rfc.CurrentStatus = "HISTORIC";
			rfc.UpdatedBy = [9998];
			rfc.Errata = new SortedDictionary<int, LockedErratum>
			{
				[101] = new() { Status = "Verified", Type = "Technical" },
				[102] = new() { Status = "Reported", Type = "Editorial" },
				[103] = new() { Status = "Reported", Type = "Technical" }
			};
		});

		await ReportAsync(repository);

		await Assert.That(repository.Read("artifacts/rfc-reports/rfc9999.md")).Contains("- **Upstream**: Current Status: HISTORIC; updated by RFC 9998; obsoleted by none; errata: 3 (2 Reported, 1 Verified), as rfc/upstream.lock.json records them\n");
	}

	[Test]
	[Arguments("Constants", "## Constants")]
	[Arguments(null, "## Conventions")]
	public async Task ProseBeforeTheConventions_IsTheHeadingAndIntroductionOfTheirTable(string? heading, string expected)
	{
		using TestRepository repository = Repository(file => file.Prose = [.. file.Prose ?? [], new ProseSection { Heading = heading, BeforeConventions = true, Body = ["These have no keywords.", "They count apart."] }]);

		await ReportAsync(repository);
		string report = repository.Read("artifacts/rfc-reports/rfc9999.md");

		await Assert.That(report).Contains($"""

			{expected}

			These have no keywords.
			They count apart.

			| ID | Sections | Quote | Level | Applies | TLS status | DTLS status | Implementation | Tests | Notes |
			| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
			| 9999-1-C1 |
			""".ReplaceLineEndings("\n"));
		await Assert.That(report.Split("These have no keywords.")).Count().IsEqualTo(2);
		await Assert.That(report.Contains("## Conventions", StringComparison.Ordinal)).IsEqualTo(heading is null);
	}

	[Test]
	public async Task PipesInNotes_AreEscaped()
	{
		using TestRepository repository = Repository(file => file.Requirements.Single(requirement => requirement.Id == "9999-4-1").Note = ["Its label is \"tls\" || 0x00."]);

		await ReportAsync(repository);
		string report = repository.Read("artifacts/rfc-reports/rfc9999.md");

		await Assert.That(report).Contains("| **Note:** Its label is \"tls\" \\|\\| 0x00. |\n");
	}

	[Test]
	public async Task Parts_SplitTheRequirements_AndListRelatedRequirements()
	{
		using TestRepository repository = Repository(file => file.Reports =
		[
			new ReportPart { Name = "rfc9999-part1", Title = "Part 1: Sections 1-4.1", Sections = ["1-4.1"], Related = [new RelatedView { Heading = "From the appendix", Intro = ["Listed here too."], Ids = ["9999-A-1"], Notes = [new RelatedNote { Id = "9999-A-1", Note = ["Matches 9999-4-1."] }] }] },
			new ReportPart { Name = "rfc9999-part2", Title = "Part 2: Section 4.2 to the appendices", Sections = ["4.2-A"], Prose = [new ProseSection { Heading = "Part 2 only", Body = ["Hello."] }] }
		]);

		await ReportAsync(repository);
		string part1 = repository.Read("artifacts/rfc-reports/rfc9999-part1.md");
		string part2 = repository.Read("artifacts/rfc-reports/rfc9999-part2.md");

		await Assert.That(part1).StartsWith("# RFC 9999 Part 1: Sections 1-4.1\n");
		await Assert.That(part1).Contains("- **Sections of this report**: 1-4.1\n");
		await Assert.That(part1).Contains("| 9999-4-1 |");
		await Assert.That(part1).DoesNotContain("| 9999-4.2.1-1 |");
		await Assert.That(part1).Contains("## From the appendix\n\nListed here too.\n\n| ID | Sections |");
		await Assert.That(part1).Contains("| 9999-A-1 | Appendix A |");
		await Assert.That(part1).Contains("**In this report:** Matches 9999-4-1. |");
		await Assert.That(part1).DoesNotContain("Part 2 only");
		await Assert.That(part1).Contains("### Records");
		await Assert.That(part2).Contains("## Part 2 only\n\nHello.\n");
		await Assert.That(part2).DoesNotContain("### Records");
		await Assert.That(part2).Contains("| 9999-4.2.1-1 |");
		await Assert.That(part2).Contains("| 9999-A-1 |");
		await Assert.That(part2).DoesNotContain("Matches 9999-4-1.");
		await Assert.That(File.Exists(Path.Combine(repository.Root, "artifacts/rfc-reports/rfc9999.md"))).IsFalse();
	}

	[Test]
	public async Task Index_HasAStatisticRowPerReport_AndTheListsOfAllReports()
	{
		using TestRepository repository = Repository();

		await ReportAsync(repository);
		string index = repository.Read("artifacts/rfc-reports/index.md");

		await Assert.That(index).IsEqualTo("""
			# Conformance

			Intro.

			## Reports

			### TLS

			| Report | Document | conforming | partial | deviation | unimplemented | not-applicable | optional-unimplemented | superseded | Total | Conventions |
			| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
			| [rfc9999](rfc9999.md) | 9999 | 2 | 2 | 0 | 0 | 0 | 0 | 1 | 5 | 1 |
			| **Total** | | 2 | 2 | 0 | 0 | 0 | 0 | 1 | 5 | 1 |

			### DTLS

			| Report | Document | conforming | partial | deviation | unimplemented | not-applicable | optional-unimplemented | superseded | Total | Conventions |
			| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
			| [rfc9999](rfc9999.md) | 9999 | 2 | 2 | 0 | 0 | 0 | 0 | 1 | 5 | 1 |
			| **Total** | | 2 | 2 | 0 | 0 | 0 | 0 | 1 | 5 | 1 |

			## Nonconforming

			- TLS: 2 in all: partial 2, deviation 0, unimplemented 0.
			- DTLS: 2 in all: partial 2, deviation 0, unimplemented 0.

			| ID | Report | Protocols | Status | Severity | Fix |
			| --- | --- | --- | --- | --- | --- |
			| 9999-1-2 | [rfc9999](rfc9999.md) | TLS, DTLS | partial | — | See 9999-1-1, 9999-4.2.1-1 |
			| 9999-4.2.1-1 | [rfc9999](rfc9999.md) | TLS, DTLS | partial | low | Buffer all. |

			## Superseded

			- TLS: 1 in all.
			- DTLS: 1 in all.

			| ID | Report | Protocols | Superseded by |
			| --- | --- | --- | --- |
			| 9999-A-1 | [rfc9999](rfc9999.md) | TLS, DTLS | Erratum 1234. |

			## Tests

			### TLS

			| Report | Document | tested | tested over DTLS only | untested | untestable | Total |
			| --- | --- | ---: | ---: | ---: | ---: | ---: |
			| [rfc9999](rfc9999.md) | 9999 | 0 | 1 | 3 | 0 | 4 |
			| **Total** | | 0 | 1 | 3 | 0 | 4 |

			### DTLS

			| Report | Document | tested | tested over TLS only | untested | untestable | Total |
			| --- | --- | ---: | ---: | ---: | ---: | ---: |
			| [rfc9999](rfc9999.md) | 9999 | 1 | 0 | 3 | 0 | 4 |
			| **Total** | | 1 | 0 | 3 | 0 | 4 |

			## Untested

			- TLS: 3 in all, 0 of them MUST, SHALL or REQUIRED.
			- DTLS: 3 in all, 0 of them MUST, SHALL or REQUIRED.

			| ID | Report | Protocols | Level | Status |
			| --- | --- | --- | --- | --- |
			| 9999-1-C1 | [rfc9999](rfc9999.md) | TLS, DTLS | — | conforming |
			| 9999-4-1 | [rfc9999](rfc9999.md) | TLS, DTLS | MAY | conforming |
			| 9999-4.2.1-1 | [rfc9999](rfc9999.md) | TLS, DTLS | SHOULD | partial |

			## Untestable

			- TLS: 0 in all, 0 of them MUST, SHALL or REQUIRED.
			- DTLS: 0 in all, 0 of them MUST, SHALL or REQUIRED.

			""".ReplaceLineEndings("\n"));
	}

	private static TestRepository WithProtocols()
	{
		return Repository(file =>
		{
			file.Requirements.Single(requirement => requirement.Id == "9999-4-1").Protocols = [Protocol.Tls];
			Requirement partial = file.Requirements.Single(requirement => requirement.Id == "9999-4.2.1-1");
			partial.Note = ["Shared."];
			partial.Tls = new Assessment { Status = RequirementStatus.Conforming, Note = ["TLS buffers them all."] };
		});
	}

	[Test]
	public async Task Protocols_CountApart_AndLabelTheNotesOfTheirOwnAssessments()
	{
		using TestRepository repository = WithProtocols();

		await ReportAsync(repository);
		string report = repository.Read("artifacts/rfc-reports/rfc9999.md");

		await Assert.That(report).Contains("""
			| Status | TLS requirements | TLS conventions | DTLS requirements | DTLS conventions |
			| --- | ---: | ---: | ---: | ---: |
			| conforming | 4 | 1 | 1 | 1 |
			| partial | 0 | 0 | 2 | 0 |
			""".ReplaceLineEndings("\n"));
		await Assert.That(report).Contains("| **Total** | 5 | 1 | 4 | 1 |\n");
		await Assert.That(report).Contains("""
			| ID | Protocols | Status | Severity | Fix |
			| --- | --- | --- | --- | --- |
			| 9999-1-2 | DTLS | partial | — | See 9999-1-1, 9999-4.2.1-1 |
			| 9999-4.2.1-1 | DTLS | partial | low | Buffer all. |
			""".ReplaceLineEndings("\n"));
		await Assert.That(report).Contains("3 conforming or partial requirements have no direct test: 9999-1-C1, 9999-4-1 (TLS), 9999-4.2.1-1.");
		await Assert.That(report).Contains("| 9999-4-1 | §4 | Records MAY be padded. | MAY | — | conforming | — | `Alpha.Pad`");
		await Assert.That(report).Contains("| SHOULD | server | conforming | partial | `Alpha.Pad` | — | **Reason (DTLS):** Only some. The rest later.<br>**Severity (DTLS):** low<br>**Fix (DTLS):** Buffer all.<br>**Note (DTLS):** Shared.<br>**Note (TLS):** TLS buffers them all. |\n");
	}

	[Test]
	public async Task Protocols_OfAFile_AreItsColumns_AndTheIndexListsEachProtocol()
	{
		using TestRepository repository = Repository(file => file.Protocols = [Protocol.Dtls]);

		await ReportAsync(repository);
		string report = repository.Read("artifacts/rfc-reports/rfc9999.md");
		string index = repository.Read("artifacts/rfc-reports/index.md");

		await Assert.That(report).Contains("- **Protocols**: DTLS\n");
		await Assert.That(report).Contains("| Status | DTLS requirements | DTLS conventions |\n");
		await Assert.That(report).Contains("| ID | Status | Severity | Fix |\n| --- | --- | --- | --- |\n| 9999-1-2 | partial |");
		await Assert.That(report).Contains("| ID | Sections | Quote | Level | Applies | DTLS status | Implementation | Tests | Notes |\n");
		await Assert.That(index).Contains("### TLS\n\n| Report | Document | conforming | partial | deviation | unimplemented | not-applicable | optional-unimplemented | superseded | Total | Conventions |\n| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |\n| **Total** | | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |\n");
		await Assert.That(index).Contains("- TLS: 0 in all: partial 0, deviation 0, unimplemented 0.\n- DTLS: 2 in all: partial 2, deviation 0, unimplemented 0.\n");
		await Assert.That(index).Contains("| 9999-1-2 | [rfc9999](rfc9999.md) | DTLS | partial |");
	}

	[Test]
	public async Task Json_GivesEachProtocolItsStatusAndLists()
	{
		using TestRepository repository = WithProtocols();

		await ReportAsync(repository);
		ReportDocument document = ReportJson.Parse(repository.Read("artifacts/rfc-reports/report.json"));
		string Describe(string id)
		{
			ReportedRequirement requirement = document.Requirements.Single(requirement => requirement.Id == id);
			return $"{id}: " + string.Join(", ", requirement.Protocols.Select(pair => $"{pair.Key} {pair.Value.Status} {pair.Value.StatusSource} untested {pair.Value.Untested}"));
		}

		await Assert.That(document.Reports.Single().Protocols).IsSequenceEqualTo(["tls", "dtls"]);
		await Assert.That(document.Reports.Single().Requirements["tls"]["conforming"]).IsEqualTo(4);
		await Assert.That(document.Reports.Single().Requirements["dtls"]["conforming"]).IsEqualTo(1);
		await Assert.That(document.Requirements.Single(requirement => requirement.Id == "9999-4.2.1-1").Requirement.Tls?.Status).IsEqualTo(RequirementStatus.Conforming);
		await Assert.That(string.Join("\n", ((string[])["9999-4-1", "9999-4.2.1-1", "9999-1-2"]).Select(Describe))).IsEqualTo("""
			9999-4-1: tls conforming anchor untested True
			9999-4.2.1-1: tls conforming written untested True, dtls partial written untested True
			9999-1-2: tls conforming rollup untested False, dtls partial rollup untested False
			""".ReplaceLineEndings("\n"));
	}

	/// <summary>The fixture with 9999-1-1 tested over TLS only, 9999-4-1 over both, and 9999-4.2.1-1 and 9999-1-C1 over DTLS only, 9999-1-C1 being untestable for TLS.</summary>
	private static TestRepository WithTestsOfEachProtocol()
	{
		TestRepository repository = Repository(file => file.Requirements.Single(requirement => requirement.Id == "9999-1-C1").Tls = new Assessment { Basis = ["Always."], Untestable = ["TLS hides it."] });
		return repository.Write("tests/Tls.Tests/SessionTests.cs", """
			namespace Tls.Tests;

			[RunsTls]
			public class StreamTests
			{
				[Test]
				[Covers("9999-1-1")]
				public async Task Sends() { }

				[Test]
				[RunsTls]
				[RunsDtls]
				[Covers("9999-4-1")]
				public async Task Pads() { }
			}

			public class DatagramTests
			{
				[Test]
				[Covers("9999-4.2.1-1")]
				[Covers("9999-1-C1")]
				public async Task Buffers() { }
			}
			""");
	}

	[Test]
	public async Task Tests_CountForTheProtocolsTheyRun_InTheListsOfTheReport()
	{
		using TestRepository repository = WithTestsOfEachProtocol();

		await ReportAsync(repository);
		string report = repository.Read("artifacts/rfc-reports/rfc9999.md");

		await Assert.That(report).Contains("""
			### Untested

			Every conforming or partial requirement has a direct test or is declared untestable.

			### Tested over DTLS only

			For TLS, 1 conforming or partial requirement has direct tests over DTLS only: 9999-4.2.1-1.

			### Tested over TLS only

			For DTLS, 1 conforming or partial requirement has direct tests over TLS only: 9999-1-1.

			### Untestable

			1 conforming or partial requirement is declared untestable: 9999-1-C1 (TLS).

			""".ReplaceLineEndings("\n"));
		await Assert.That(report).Contains("| conforming | conforming | — | StreamTests.Sends (over TLS) | **Basis:**");
		await Assert.That(report).Contains("| `Alpha.Pad`<br>`Session.Session`<br>`Session.Run` | StreamTests.Pads | **Note:**");
		await Assert.That(report).Contains("| `Alpha.Pad` | DatagramTests.Buffers (over DTLS) | **Reason:**");
	}

	[Test]
	public async Task Tests_OfEachProtocol_AreCountedInTheIndex()
	{
		using TestRepository repository = WithTestsOfEachProtocol();

		await ReportAsync(repository);
		string index = repository.Read("artifacts/rfc-reports/index.md");

		await Assert.That(index).Contains("""
			## Tests

			### TLS

			| Report | Document | tested | tested over DTLS only | untested | untestable | Total |
			| --- | --- | ---: | ---: | ---: | ---: | ---: |
			| [rfc9999](rfc9999.md) | 9999 | 2 | 1 | 0 | 1 | 4 |
			| **Total** | | 2 | 1 | 0 | 1 | 4 |

			### DTLS

			| Report | Document | tested | tested over TLS only | untested | untestable | Total |
			| --- | --- | ---: | ---: | ---: | ---: | ---: |
			| [rfc9999](rfc9999.md) | 9999 | 3 | 1 | 0 | 0 | 4 |
			| **Total** | | 3 | 1 | 0 | 0 | 4 |

			## Untested
			""".ReplaceLineEndings("\n"));
		await Assert.That(index).Contains("## Untestable\n\n- TLS: 1 in all, 0 of them MUST, SHALL or REQUIRED.\n- DTLS: 0 in all, 0 of them MUST, SHALL or REQUIRED.\n");
	}

	[Test]
	public async Task Tests_OfEachProtocol_AreInTheJson()
	{
		using TestRepository repository = WithTestsOfEachProtocol();

		await ReportAsync(repository);
		ReportDocument document = ReportJson.Parse(repository.Read("artifacts/rfc-reports/report.json"));
		string Describe(string id)
		{
			ReportedRequirement requirement = document.Requirements.Single(requirement => requirement.Id == id);
			IEnumerable<string> lists = requirement.Protocols.Select(pair => $"{pair.Key} {(pair.Value.Untested ? "untested" : pair.Value.TestedOverOtherProtocolOnly ? "over-other-only" : pair.Value.Untestable ? "untestable" : "-")}");
			IEnumerable<string> tests = requirement.Tests.Select(test => $"{test.Name} ({string.Join(" ", test.Protocols)})");
			return $"{id}: {string.Join(", ", lists)}; {string.Join(", ", tests)}";
		}

		await Assert.That(string.Join("\n", ((string[])["9999-1-1", "9999-1-C1", "9999-4-1", "9999-4.2.1-1"]).Select(Describe))).IsEqualTo("""
			9999-1-1: tls -, dtls over-other-only; StreamTests.Sends (tls)
			9999-1-C1: tls untestable, dtls -; DatagramTests.Buffers (dtls)
			9999-4-1: tls -, dtls -; StreamTests.Pads (tls dtls)
			9999-4.2.1-1: tls over-other-only, dtls -; DatagramTests.Buffers (dtls)
			""".ReplaceLineEndings("\n"));
		Dictionary<string, Dictionary<string, int>> tests = document.Reports.Single().Tests;
		await Assert.That(tests["tls"]).IsSequenceEqualTo([KeyValuePair.Create("tested", 2), new("testedOverOtherProtocolOnly", 1), new("untested", 0), new("untestable", 1)]);
		await Assert.That(tests["dtls"]).IsSequenceEqualTo([KeyValuePair.Create("tested", 3), new("testedOverOtherProtocolOnly", 1), new("untested", 0), new("untestable", 0)]);
	}

	[Test]
	public async Task Json_HasEveryFieldAndWhatIsDerived()
	{
		using TestRepository repository = Repository();

		await ReportAsync(repository);
		ReportDocument document = ReportJson.Parse(repository.Read("artifacts/rfc-reports/report.json"));
		ReportedRequirement anchored = document.Requirements.Single(requirement => requirement.Id == "9999-4-1");
		ReportedRequirement tested = document.Requirements.Single(requirement => requirement.Id == "9999-1-1");

		await Assert.That(document.Reports.Single().Requirements["tls"]["partial"]).IsEqualTo(2);
		await Assert.That(document.Reports.Single().Conventions["dtls"]["conforming"]).IsEqualTo(1);
		await Assert.That(anchored.Protocols["tls"].Status).IsEqualTo("conforming");
		await Assert.That(anchored.Protocols["dtls"].StatusSource).IsEqualTo("anchor");
		await Assert.That(anchored.Report).IsEqualTo("rfc9999");
		await Assert.That(anchored.Requirement.Note?.Single()).IsEqualTo("See `Session.Run`.");
		await Assert.That(anchored.Implementation).IsSequenceEqualTo(["Alpha.Pad", "Session.Session", "Session.Run"]);
		await Assert.That(anchored.IndirectTests.Select(static test => (test.Name, test.Explicit))).IsSequenceEqualTo([("SessionTests.Interop", true), ("SessionTests.Runs", false)]);
		await Assert.That(tested.Tests.Select(static test => test.Name)).IsSequenceEqualTo(["AlphaTests.Pads", "SessionTests.Interop", "SessionTests.Runs"]);
		await Assert.That(tested.IndirectTests).IsEmpty();
	}

	[Test]
	public async Task SkippedTests_AreListedWithTheirReason_AndCountForNoCoverage()
	{
		using TestRepository repository = Repository();
		repository.Write("tests/Tls.Tests/SkippedTests.cs", """
			namespace Tls.Tests;

			public class SkippedTests
			{
				[Test]
				[Skip("Disabled | for now")]
				[Covers("9999-4-1")]
				public async Task Pads() { }
			}
			""");

		await ReportAsync(repository);
		ReportedRequirement anchored = ReportJson.Parse(repository.Read("artifacts/rfc-reports/report.json")).Requirements.Single(requirement => requirement.Id == "9999-4-1");
		string report = repository.Read("artifacts/rfc-reports/rfc9999.md");

		await Assert.That(anchored.Tests).IsEmpty();
		await Assert.That(string.Join(" ", anchored.SkippedTests.Select(test => $"{test.Name}:{test.SkippedBy}:{test.SkipReason}"))).IsEqualTo("SkippedTests.Pads:[Skip(\"Disabled | for now\")]:Disabled | for now");
		await Assert.That(anchored.Protocols["dtls"].Untested).IsTrue();
		await Assert.That(report).Contains("SkippedTests.Pads (over DTLS, skipped: Disabled \\| for now)");
	}

	private static TestRepository WithUntestable()
	{
		return Repository(file => file.Requirements.Single(requirement => requirement.Id == "9999-4-1").Untestable = ["Padding 2^48 records takes too long.", "Its size | shape cannot be seen."]);
	}

	[Test]
	public async Task Untestable_LeavesTheUntestedList_ForItsOwn_AndShowsInTheNotes()
	{
		using TestRepository repository = WithUntestable();

		await ReportAsync(repository);
		string report = repository.Read("artifacts/rfc-reports/rfc9999.md");

		await Assert.That(report).Contains("""
			### Untested

			2 conforming or partial requirements have no direct test: 9999-1-C1, 9999-4.2.1-1.

			### Tested over DTLS only

			For TLS, 1 conforming or partial requirement has direct tests over DTLS only: 9999-1-1.

			### Tested over TLS only

			For DTLS, no conforming or partial requirement has direct tests over TLS only.

			### Untestable

			1 conforming or partial requirement is declared untestable: 9999-4-1.

			## Requirements
			""".ReplaceLineEndings("\n"));
		await Assert.That(report).Contains("| SessionTests.Interop (over DTLS, indirect, explicit)<br>SessionTests.Runs (over DTLS, indirect) | **Untestable:** Padding 2^48 records takes too long. Its size \\| shape cannot be seen.<br>**Note:** See `Session.Run`. |\n");
	}

	[Test]
	public async Task Untestable_HasATableInTheIndex_AfterTheUntestedOne()
	{
		using TestRepository repository = WithUntestable();

		await ReportAsync(repository);
		string index = repository.Read("artifacts/rfc-reports/index.md");

		await Assert.That(index).EndsWith("""
			## Untested

			- TLS: 2 in all, 0 of them MUST, SHALL or REQUIRED.
			- DTLS: 2 in all, 0 of them MUST, SHALL or REQUIRED.

			| ID | Report | Protocols | Level | Status |
			| --- | --- | --- | --- | --- |
			| 9999-1-C1 | [rfc9999](rfc9999.md) | TLS, DTLS | — | conforming |
			| 9999-4.2.1-1 | [rfc9999](rfc9999.md) | TLS, DTLS | SHOULD | partial |

			## Untestable

			- TLS: 1 in all, 0 of them MUST, SHALL or REQUIRED.
			- DTLS: 1 in all, 0 of them MUST, SHALL or REQUIRED.

			| ID | Report | Protocols | Level | Status | Why untestable |
			| --- | --- | --- | --- | --- | --- |
			| 9999-4-1 | [rfc9999](rfc9999.md) | TLS, DTLS | MAY | conforming | Padding 2^48 records takes too long. Its size \| shape cannot be seen. |

			""".ReplaceLineEndings("\n"));
	}

	[Test]
	public async Task Untestable_IsInTheJson_WithTheListsThatHaveTheRequirement()
	{
		using TestRepository repository = WithUntestable();

		await ReportAsync(repository);
		ReportDocument document = ReportJson.Parse(repository.Read("artifacts/rfc-reports/report.json"));
		string Lists(string id)
		{
			ReportedRequirement requirement = document.Requirements.Single(requirement => requirement.Id == id);
			return $"{id}: untested {requirement.Protocols["tls"].Untested}, untestable {requirement.Protocols["tls"].Untestable}";
		}

		await Assert.That(document.Requirements.Single(static requirement => requirement.Id == "9999-4-1").Requirement.Untestable ?? []).IsSequenceEqualTo(["Padding 2^48 records takes too long.", "Its size | shape cannot be seen."]);
		await Assert.That(string.Join("\n", ((string[])["9999-4-1", "9999-4.2.1-1", "9999-1-1", "9999-1-2"]).Select(Lists))).IsEqualTo("""
			9999-4-1: untested False, untestable True
			9999-4.2.1-1: untested True, untestable False
			9999-1-1: untested False, untestable False
			9999-1-2: untested False, untestable False
			""".ReplaceLineEndings("\n"));
	}

	[Test]
	public async Task UnreadableFile_WritesNoReport()
	{
		using TestRepository repository = Repository();
		repository.Write("rfc/rfc9998.json", "{");
		StringWriter output = new();

		int exit = await ReportCommand.RunAsync(repository.Root, TestRepository.Offline, output);

		await Assert.That(exit).IsEqualTo(1);
		await Assert.That(output.ToString()).Contains("No report written");
		await Assert.That(Directory.Exists(Path.Combine(repository.Root, ReportCommand.OutputDirectory))).IsFalse();
	}
}
