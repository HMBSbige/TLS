using RfcTrace.Changes;
using RfcTrace.Commands;
using RfcTrace.Model;
using RfcTrace.Reporting;

namespace RfcTrace.Tests.Changes;

public class ReportComparisonTests
{
	private static Requirement Untestable(string id, string? untestable)
	{
		Requirement requirement = TestRepository.Valid(id);
		requirement.Untestable = untestable is null ? null : [untestable];
		return requirement;
	}

	private static async Task<ReportDocument> BuildAsync(params Requirement[] requirements)
	{
		using TestRepository repository = new();
		repository.Write(TestRepository.File9999(requirements));
		return ReportCommand.BuildDocument(await repository.LoadAsync());
	}

	[Test]
	public async Task Untestable_DeclaredChangedOrDropped_ShowsItsText()
	{
		ReportDocument before = await BuildAsync(Untestable("9999-1-1", null), Untestable("9999-1-2", "Old."), Untestable("9999-1-3", "Gone."), Untestable("9999-1-5", "Was."));
		ReportDocument after = await BuildAsync(Untestable("9999-1-1", "Takes 2^48 steps."), Untestable("9999-1-2", "New."), Untestable("9999-1-3", null), Untestable("9999-1-4", "Fresh."));

		string markdown = ReportComparisonMarkdown.Write(ReportComparison.Compare(before, after), before, after, "the base", "the working tree");

		await Assert.That(markdown).IsEqualTo("""
			## Conformance report diff

			Compares the report of the base with that of the working tree.

			| Protocol | Status | Base | Current | Change |
			| --- | --- | ---: | ---: | ---: |
			| TLS | conforming | 4 | 4 |  |
			| TLS | total | 4 | 4 |  |
			| DTLS | conforming | 4 | 4 |  |
			| DTLS | total | 4 | 4 |  |

			### Declared untestable (1)

			- 9999-1-1: declared untestable: "Takes 2^48 steps."

			### Added (1)

			- 9999-1-4: conforming (basis); no direct test; declared untestable: "Fresh."

			### Removed (1)

			- 9999-1-5: was conforming (basis); no direct test; declared untestable: "Was."

			### Other changes (2)

			- 9999-1-2: why untestable changed: was "Old.", now "New."
			- 9999-1-3: no longer declared untestable (was "Gone.")

			""".ReplaceLineEndings("\n"));
	}

	[Test]
	public async Task Untestable_WithOtherFields_ListsThemApart()
	{
		Requirement changed = Untestable("9999-1-1", "Takes 2^48 steps.");
		changed.Note = ["A note."];
		ReportDocument before = await BuildAsync(Untestable("9999-1-1", null));
		ReportDocument after = await BuildAsync(changed);

		ReportComparison comparison = ReportComparison.Compare(before, after);
		string markdown = ReportComparisonMarkdown.Write(comparison, before, after, "the base", "the working tree");

		await Assert.That(string.Join(" ", comparison.Changed.Single().Fields)).IsEqualTo("untestable note");
		await Assert.That(markdown).Contains("- 9999-1-1: declared untestable: \"Takes 2^48 steps.\"; field note changed\n");
	}

	[Test]
	public async Task Protocols_ThatChangeApart_AreNamed()
	{
		Requirement split = TestRepository.Valid("9999-1-1");
		split.Tls = new Assessment { Status = RequirementStatus.NotApplicable, Reason = ["Not in TLS."] };
		Requirement narrowed = TestRepository.Valid("9999-1-2");
		narrowed.Protocols = [Protocol.Dtls];
		Requirement untestable = TestRepository.Valid("9999-1-3");
		untestable.Tls = new Assessment { Basis = ["Holds."], Untestable = ["Cannot be seen."] };
		ReportDocument before = await BuildAsync(TestRepository.Valid("9999-1-1"), TestRepository.Valid("9999-1-2"), TestRepository.Valid("9999-1-3"));
		ReportDocument after = await BuildAsync(split, narrowed, untestable);

		string markdown = ReportComparisonMarkdown.Write(ReportComparison.Compare(before, after), before, after, "the base", "the working tree");

		await Assert.That(markdown).IsEqualTo("""
			## Conformance report diff

			Compares the report of the base with that of the working tree.

			| Protocol | Status | Base | Current | Change |
			| --- | --- | ---: | ---: | ---: |
			| TLS | conforming | 3 | 1 | -2 |
			| TLS | not-applicable | 0 | 1 | +1 |
			| TLS | total | 3 | 2 | -1 |
			| DTLS | conforming | 3 | 3 |  |
			| DTLS | total | 3 | 3 |  |

			### Status changed (2)

			- 9999-1-1: TLS status conforming (basis) → not-applicable (written); fields tls.status, tls.reason changed
			- 9999-1-2: TLS status conforming (basis) → not concerned; field protocols changed

			### Declared untestable (1)

			- 9999-1-3: declared untestable for TLS: "Cannot be seen."; field tls.basis changed

			""".ReplaceLineEndings("\n"));
	}
}
