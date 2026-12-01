using RfcTrace.Changes;
using RfcTrace.Model;

namespace RfcTrace.Tests.Changes;

public class ImpactAnalysisTests
{
	private static async Task<List<AffectedRequirement>> CompareAsync(TestRepository before, TestRepository after)
	{
		return ImpactAnalysis.Compare(await before.LoadAsync(), await after.LoadAsync());
	}

	private static string ShowChanges(AffectedRequirement affected)
	{
		return $"{affected.Id}: {string.Join(", ", affected.Changes.Select(change => $"{change.Kind} {change.Member}"))}";
	}

	private static string Show(AffectedRequirement affected)
	{
		return $"{ShowChanges(affected)}; {(affected.NeedsReview ? "review: " + string.Join(", ", affected.ReviewReasons) : "information")}";
	}

	private static string Show(List<AffectedRequirement> affected)
	{
		return string.Join("\n", affected.Select(Show));
	}

	[Test]
	public async Task CommentsWhitespaceAndDocumentation_AreNoChange()
	{
		using TestRepository before = ChangeFixture.Repository();
		using TestRepository after = ChangeFixture.Repository("""
				/// <summary>Sends.</summary>
				//= 9999-1-1
				public void Send(int count)
				{
					// Writes the count.
					Write(count);
				}
			""", """
				/// <summary>Sends the count.</summary>
				//= 9999-1-1
				public  void Send( int count ) {
					/* Another comment. */   Write(count);   // Trailing.

				}
			""");

		List<AffectedRequirement> affected = await CompareAsync(before, after);

		await Assert.That(affected).IsEmpty();
	}

	[Test]
	public async Task ChangedStatement_OfTestedConformingRequirement_IsForInformation()
	{
		using TestRepository before = ChangeFixture.Repository();
		using TestRepository after = ChangeFixture.Repository("Write(count);", "Write(count + 1);");

		List<AffectedRequirement> affected = await CompareAsync(before, after);

		await Assert.That(Show(affected)).IsEqualTo("9999-1-1: TargetChanged Session.Send; information");
		CodeChange change = affected[0].Changes[0];
		await Assert.That(change.Before).IsEqualTo(new CodeLocation(ChangeFixture.SourcePath, 7));
		await Assert.That(change.AfterText).Contains("Write(count + 1);");
	}

	[Test]
	public async Task ChangedStatement_WithoutDirectTest_NeedsReview()
	{
		using TestRepository before = ChangeFixture.Repository();
		using TestRepository after = ChangeFixture.Repository("Write(0);", "Write(0);\n\t\tWrite(0);");

		List<AffectedRequirement> affected = await CompareAsync(before, after);

		await Assert.That(Show(affected)).IsEqualTo("9999-4-1: TargetChanged Session.Pad; review: no test covers it directly");
		await Assert.That(string.Join("\n", affected[0].IndirectTests.Select(test => test.Name))).IsEqualTo("SessionTests.Buffers");
	}

	[Test]
	public async Task AnchorsAddedAndRemoved_AffectTheirRequirements()
	{
		using TestRepository before = ChangeFixture.Repository();
		string source = ChangeFixture.Replace(ChangeFixture.Source, "\t//= 9999-4-1\n", "");
		source = ChangeFixture.Replace(source, "//= 9999-1-1", "//= 9999-1-1 9999-4.2.1-1");
		using TestRepository after = ChangeFixture.Repository().Write(ChangeFixture.SourcePath, source);

		List<AffectedRequirement> affected = await CompareAsync(before, after);

		await Assert.That(Show(affected)).IsEqualTo("""
			9999-4-1: AnchorRemoved Session.Pad; review: its status is undetermined, no test covers it directly
			9999-4.2.1-1: AnchorAdded Session.Send; review: its status is partial
			""".ReplaceLineEndings("\n"));
	}

	[Test]
	public async Task AnchorMovedToAnotherMember_IsRemovedThereAndAddedHere()
	{
		using TestRepository before = ChangeFixture.Repository();
		string source = ChangeFixture.Replace(ChangeFixture.Source, "\t//= 9999-4-1\n", "");
		source = ChangeFixture.Replace(source, "\tpublic void Helper()", "\t//= 9999-4-1\n\tpublic void Helper()");
		using TestRepository after = ChangeFixture.Repository().Write(ChangeFixture.SourcePath, source);

		List<AffectedRequirement> affected = await CompareAsync(before, after);

		await Assert.That(Show(affected)).IsEqualTo("9999-4-1: AnchorAdded Session.Helper, AnchorRemoved Session.Pad; review: no test covers it directly");
	}

	[Test]
	public async Task MentionedMemberChanged_AffectsTheRequirementWhoseTextMentionsIt()
	{
		using TestRepository before = ChangeFixture.Repository();
		using TestRepository after = ChangeFixture.Repository("Write(1);", "Write(2);");

		List<AffectedRequirement> affected = await CompareAsync(before, after);

		await Assert.That(Show(affected)).IsEqualTo("9999-4.2.1-1: MentionChanged Session.Helper; review: its status is partial");
		await Assert.That(string.Join("\n", affected[0].Tests.Select(test => test.Name))).IsEqualTo("SessionTests.Buffers");
	}

	[Test]
	public async Task MentionedMemberCommentChanged_IsNoChange()
	{
		using TestRepository before = ChangeFixture.Repository();
		using TestRepository after = ChangeFixture.Repository("Write(1);", "Write(1); // One.");

		List<AffectedRequirement> affected = await CompareAsync(before, after);

		await Assert.That(affected).IsEmpty();
	}

	[Test]
	public async Task RemovedRequirement_NeedsReview()
	{
		using TestRepository before = ChangeFixture.Repository();
		using TestRepository after = ChangeFixture.Repository("\t//= 9999-4-1\n", "")
			.Write(TestRepository.File9999(ChangeFixture.Sending(), ChangeFixture.Buffering()));

		List<AffectedRequirement> affected = await CompareAsync(before, after);

		await Assert.That(Show(affected)).IsEqualTo("9999-4-1: AnchorRemoved Session.Pad; review: it is no longer in the requirement files");
		await Assert.That(affected[0].Removed).IsTrue();
		await Assert.That(affected[0].Requirement?.Requirement.Quote).IsEqualTo("Records MAY be padded.");
	}

	[Test]
	public async Task UnknownId_NeedsReview()
	{
		using TestRepository before = ChangeFixture.Repository();
		using TestRepository after = ChangeFixture.Repository("//= 9999-4-1", "//= 9999-4-1 9999-4-9");

		List<AffectedRequirement> affected = await CompareAsync(before, after);

		await Assert.That(Show(affected)).IsEqualTo("9999-4-9: AnchorAdded Session.Pad; review: no requirement has this ID");
	}

	[Test]
	public async Task Untestable_NeedsReviewOfItsReason()
	{
		RequirementFile file = ChangeFixture.File();
		file.Requirements[1].Untestable = ["Padding cannot be seen from outside `Session.Helper`."];
		using TestRepository before = ChangeFixture.Repository().Write(file);
		using TestRepository after = ChangeFixture.Repository("Write(0);", "Write(-1);").Write(file);

		List<AffectedRequirement> affected = await CompareAsync(before, after);
		string markdown = ImpactMarkdown.Write(affected, "the base", "the working tree");

		await Assert.That(Show(affected)).IsEqualTo("9999-4-1: TargetChanged Session.Pad; review: it is declared untestable, so no test covers it directly; confirm that the reason still holds for the changed code: Padding cannot be seen from outside `Session.Helper`.");
		await Assert.That(markdown).Contains("- Review because it is declared untestable, so no test covers it directly; confirm that the reason still holds for the changed code: Padding cannot be seen from outside `Session.Helper`.\n");
		await Assert.That(markdown).Contains("\n> Records MAY be padded.\n\nUntestable: Padding cannot be seen from outside `Session.Helper`.\n");
	}

	[Test]
	public async Task Untestable_MentioningAChangedMember_AffectsTheRequirement()
	{
		RequirementFile file = ChangeFixture.File();
		file.Requirements[1].Untestable = ["Padding cannot be seen from outside `Session.Helper`."];
		using TestRepository before = ChangeFixture.Repository().Write(file);
		using TestRepository after = ChangeFixture.Repository("Write(1);", "Write(2);").Write(file);

		List<AffectedRequirement> affected = await CompareAsync(before, after);

		await Assert.That(string.Join("\n", affected.Select(ShowChanges))).IsEqualTo("""
			9999-4-1: MentionChanged Session.Helper
			9999-4.2.1-1: MentionChanged Session.Helper
			""".ReplaceLineEndings("\n"));
	}

	[Test]
	public async Task NotConformingButTested_NeedsReview()
	{
		using TestRepository before = ChangeFixture.Repository();
		RequirementFile file = ChangeFixture.File();
		file.Requirements[0].Status = RequirementStatus.Deviation;
		file.Requirements[0].Reason = ["Differs."];
		using TestRepository after = ChangeFixture.Repository("Write(count);", "Write(-count);").Write(file);

		List<AffectedRequirement> affected = await CompareAsync(before, after);

		await Assert.That(Show(affected)).IsEqualTo("9999-1-1: TargetChanged Session.Send; review: its status is deviation");
	}

	[Test]
	public async Task NotConformingForOneProtocol_NamesIt()
	{
		using TestRepository before = ChangeFixture.Repository();
		RequirementFile file = ChangeFixture.File();
		file.Requirements[0].Tls = new Assessment { Status = RequirementStatus.Unimplemented, Reason = ["Missing in TLS."], Severity = Severity.Low, Fix = ["Add it."] };
		using TestRepository after = ChangeFixture.Repository("Write(count);", "Write(-count);").Write(file);

		List<AffectedRequirement> affected = await CompareAsync(before, after);

		await Assert.That(Show(affected)).IsEqualTo("9999-1-1: TargetChanged Session.Send; review: its status for TLS is unimplemented");
	}

	[Test]
	public async Task TestedOverAnotherProtocolOnly_NeedsReviewForTheUntestedProtocol()
	{
		using TestRepository before = ChangeFixture.Repository().Write(ChangeFixture.TestsPath, ChangeFixture.DtlsTests);
		using TestRepository after = ChangeFixture.Repository("Write(count);", "Write(-count);").Write(ChangeFixture.TestsPath, ChangeFixture.DtlsTests);

		List<AffectedRequirement> affected = await CompareAsync(before, after);

		await Assert.That(Show(affected)).IsEqualTo("9999-1-1: TargetChanged Session.Send; review: for TLS, no test covers it directly");
	}

	[Test]
	public async Task TestedOverAnotherProtocolOnly_NeedsReviewOfTheReasonThatTheUntestedProtocolGives()
	{
		RequirementFile file = ChangeFixture.File();
		file.Requirements[0].Tls = new Assessment { Untestable = ["TLS sends no such bytes again."] };
		using TestRepository before = ChangeFixture.Repository().Write(ChangeFixture.TestsPath, ChangeFixture.DtlsTests).Write(file);
		using TestRepository after = ChangeFixture.Repository("Write(count);", "Write(-count);").Write(ChangeFixture.TestsPath, ChangeFixture.DtlsTests).Write(file);

		List<AffectedRequirement> affected = await CompareAsync(before, after);

		await Assert.That(Show(affected)).IsEqualTo("9999-1-1: TargetChanged Session.Send; review: for TLS, it is declared untestable, so no test covers it directly; confirm that the reason still holds for the changed code: TLS sends no such bytes again.");
	}
}
