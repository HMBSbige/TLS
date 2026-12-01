using RfcTrace.Model;

namespace RfcTrace.Tests;

public class StatusResolverTests
{
	[Test]
	[Arguments("", null)]
	[Arguments("conforming", "conforming")]
	[Arguments("conforming partial", "partial")]
	[Arguments("partial deviation conforming", "deviation")]
	[Arguments("deviation unimplemented partial", "unimplemented")]
	[Arguments("not-applicable partial", "partial")]
	[Arguments("not-applicable conforming superseded", "conforming")]
	[Arguments("not-applicable not-applicable", "not-applicable")]
	[Arguments("superseded superseded", "superseded")]
	[Arguments("optional-unimplemented optional-unimplemented", "optional-unimplemented")]
	[Arguments("optional-unimplemented superseded", "not-applicable")]
	[Arguments("superseded not-applicable", "not-applicable")]
	public async Task Rollup(string children, string? expected)
	{
		Dictionary<string, RequirementStatus> byName = Enum.GetValues<RequirementStatus>().ToDictionary(Names.Of);
		RequirementStatus? status = StatusResolver.Rollup(children.Split(' ', StringSplitOptions.RemoveEmptyEntries).Select(name => byName[name]));

		await Assert.That(status is RequirementStatus value ? Names.Of(value) : null).IsEqualTo(expected);
	}

	[Test]
	public async Task Plain_FromStatusAnchorOrBasis()
	{
		Requirement written = Plain("9999-1-1", RequirementStatus.Partial);
		Requirement anchored = Plain("9999-1-2");
		Requirement basis = Plain("9999-1-3");
		basis.Basis = ["Never done."];
		Requirement neither = Plain("9999-1-4");
		Requirement writtenAndAnchored = Plain("9999-1-5", RequirementStatus.NotApplicable);
		StatusResolver resolver = Resolver([written, anchored, basis, neither, writtenAndAnchored], "9999-1-2", "9999-1-5");

		await Assert.That(resolver.Resolve(Locate(written), Protocol.Tls)).IsEqualTo(new DerivedStatus(RequirementStatus.Partial, StatusSource.Written));
		await Assert.That(resolver.Resolve(Locate(anchored), Protocol.Tls)).IsEqualTo(new DerivedStatus(RequirementStatus.Conforming, StatusSource.Anchor));
		await Assert.That(resolver.Resolve(Locate(basis), Protocol.Tls)).IsEqualTo(new DerivedStatus(RequirementStatus.Conforming, StatusSource.Basis));
		await Assert.That(resolver.Resolve(Locate(neither), Protocol.Tls).Status).IsNull();
		await Assert.That(resolver.Resolve(Locate(neither), Protocol.Tls).Source).IsEqualTo(StatusSource.Undetermined);
		await Assert.That(resolver.Resolve(Locate(writtenAndAnchored), Protocol.Tls).Status).IsEqualTo(RequirementStatus.NotApplicable);
	}

	[Test]
	public async Task Rollup_OfRollups_AcrossFiles()
	{
		Requirement top = NewRollup("9846-9.2-8", "9846-9.2-9", "9147-4-1");
		Requirement middle = NewRollup("9846-9.2-9", "9846-9.2-10", "9846-9.2-11");
		StatusResolver resolver = Resolver([top, middle, Plain("9846-9.2-10", RequirementStatus.Superseded), Plain("9846-9.2-11", RequirementStatus.Superseded), Plain("9147-4-1")], "9147-4-1");

		await Assert.That(resolver.Resolve(Locate(middle), Protocol.Tls).Status).IsEqualTo(RequirementStatus.Superseded);
		await Assert.That(resolver.Resolve(Locate(top), Protocol.Tls)).IsEqualTo(new DerivedStatus(RequirementStatus.Conforming, StatusSource.Rollup));
	}

	[Test]
	public async Task Rollup_WithAWrittenStatus_KeepsIt()
	{
		Requirement top = NewRollup("9999-1-1", "9999-1-2");
		top.Status = RequirementStatus.Partial;
		StatusResolver resolver = Resolver([top, Plain("9999-1-2", RequirementStatus.Conforming)]);

		await Assert.That(resolver.Resolve(Locate(top), Protocol.Tls).Status).IsEqualTo(RequirementStatus.Partial);
	}

	[Test]
	public async Task Rollup_WithAnUnknownOrUndeterminedChild_IsUndetermined()
	{
		Requirement unknown = NewRollup("9999-1-1", "9999-1-9");
		Requirement undetermined = NewRollup("9999-1-2", "9999-1-3");
		Requirement empty = NewRollup("9999-1-4");
		StatusResolver resolver = Resolver([unknown, undetermined, Plain("9999-1-3"), empty]);

		await Assert.That(resolver.Resolve(Locate(unknown), Protocol.Tls).Problem).Contains("9999-1-9 does not exist");
		await Assert.That(resolver.Resolve(Locate(undetermined), Protocol.Tls).Problem).Contains("9999-1-3 has no status");
		await Assert.That(resolver.Resolve(Locate(empty), Protocol.Tls).Problem).Contains("no children");
	}

	[Test]
	public async Task Rollup_InACycle_IsReported()
	{
		Requirement a = NewRollup("9999-1-1", "9999-1-2");
		Requirement b = NewRollup("9999-1-2", "9999-1-1");
		Requirement self = NewRollup("9999-1-3", "9999-1-3");
		StatusResolver resolver = Resolver([a, b, self]);

		await Assert.That(resolver.Resolve(Locate(a), Protocol.Tls).Problem).IsEqualTo("The rollups form a cycle: 9999-1-1 -> 9999-1-2 -> 9999-1-1.");
		await Assert.That(resolver.Resolve(Locate(b), Protocol.Tls).Problem).IsEqualTo("The rollups form a cycle: 9999-1-1 -> 9999-1-2 -> 9999-1-1.");
		await Assert.That(resolver.Resolve(Locate(self), Protocol.Tls).Problem).IsEqualTo("The rollups form a cycle: 9999-1-3 -> 9999-1-3.");
	}

	[Test]
	public async Task OwnAssessment_ReplacesTheMainOne_ForItsProtocolOnly()
	{
		Requirement requirement = Plain("9999-1-1", RequirementStatus.Partial);
		requirement.Reason = ["DTLS lacks it."];
		requirement.Severity = Severity.Low;
		requirement.Fix = ["Add it."];
		requirement.Note = ["Shared."];
		requirement.Tls = new Assessment { Basis = ["TLS has it."] };
		StatusResolver resolver = Resolver([requirement]);

		await Assert.That(resolver.Resolve(Locate(requirement), Protocol.Tls)).IsEqualTo(new DerivedStatus(RequirementStatus.Conforming, StatusSource.Basis));
		await Assert.That(resolver.Resolve(Locate(requirement), Protocol.Dtls)).IsEqualTo(new DerivedStatus(RequirementStatus.Partial, StatusSource.Written));
		await Assert.That(requirement.AssessmentFor(Protocol.Tls).Severity).IsNull();
		await Assert.That(requirement.AssessmentFor(Protocol.Tls).Reason).IsNull();
		await Assert.That(string.Join(" ", requirement.AssessmentFor(Protocol.Tls).Note ?? [])).IsEqualTo("Shared.");
		await Assert.That(ReferenceEquals(requirement.AssessmentFor(Protocol.Dtls), requirement)).IsTrue();
	}

	[Test]
	public async Task OwnAssessment_WithoutAStatus_DerivesItFromTheAnchors()
	{
		Requirement requirement = Plain("9999-1-1", RequirementStatus.NotApplicable);
		requirement.Tls = new Assessment { Note = ["Its own note."] };
		StatusResolver resolver = Resolver([requirement], "9999-1-1");

		await Assert.That(resolver.Resolve(Locate(requirement), Protocol.Tls)).IsEqualTo(new DerivedStatus(RequirementStatus.Conforming, StatusSource.Anchor));
		await Assert.That(resolver.Resolve(Locate(requirement), Protocol.Dtls).Status).IsEqualTo(RequirementStatus.NotApplicable);
		await Assert.That(string.Join(" ", requirement.AssessmentFor(Protocol.Tls).Note ?? [])).IsEqualTo("Its own note.");
	}

	[Test]
	public async Task Protocols_OfTheRequirement_ThenOfItsFile()
	{
		Requirement both = Plain("9999-1-1", RequirementStatus.Conforming);
		Requirement tls = Plain("9999-1-2", RequirementStatus.Conforming);
		tls.Protocols = [Protocol.Tls];
		RequirementFile dtlsFile = new() { Rfc = 9999, Title = "T", Protocols = [Protocol.Dtls] };
		StatusResolver resolver = Resolver([both, tls]);

		await Assert.That(Protocols.Display(Locate(both).Protocols)).IsEqualTo("TLS, DTLS");
		await Assert.That(Protocols.Display(Locate(tls).Protocols)).IsEqualTo("TLS");
		await Assert.That(Protocols.Display(new LocatedRequirement(new LoadedFile("rfc/rfc9999.json", dtlsFile), both).Protocols)).IsEqualTo("DTLS");
		await Assert.That(resolver.Resolve(Locate(tls), Protocol.Dtls).Problem).IsEqualTo("Undetermined: the requirement does not concern DTLS.");
		await Assert.That(string.Join(" ", resolver.ResolveAll(Locate(tls)).Select(status => status.Protocol))).IsEqualTo("Tls");
	}

	[Test]
	public async Task Rollup_ForAProtocol_TakesTheChildrenThatConcernIt()
	{
		Requirement top = NewRollup("9999-1-1", "9999-1-2", "9999-1-3");
		Requirement onlyDtls = NewRollup("9999-1-4", "9999-1-3");
		Requirement tls = Plain("9999-1-2", RequirementStatus.Conforming);
		tls.Protocols = [Protocol.Tls];
		Requirement dtls = Plain("9999-1-3", RequirementStatus.Partial);
		dtls.Protocols = [Protocol.Dtls];
		StatusResolver resolver = Resolver([top, onlyDtls, tls, dtls]);

		await Assert.That(resolver.Resolve(Locate(top), Protocol.Tls).Status).IsEqualTo(RequirementStatus.Conforming);
		await Assert.That(resolver.Resolve(Locate(top), Protocol.Dtls).Status).IsEqualTo(RequirementStatus.Partial);
		await Assert.That(resolver.Resolve(Locate(onlyDtls), Protocol.Tls).Problem).IsEqualTo("Undetermined: no child concerns TLS.");
	}

	private static readonly LoadedFile File = new("rfc/rfc9999.json", new RequirementFile { Rfc = 9999, Title = "T" });

	private static LocatedRequirement Locate(Requirement requirement)
	{
		return new LocatedRequirement(File, requirement);
	}

	private static StatusResolver Resolver(IEnumerable<Requirement> requirements, params string[] anchored)
	{
		Dictionary<string, LocatedRequirement> byId = requirements.ToDictionary(requirement => requirement.Id, Locate);
		return new StatusResolver(byId.GetValueOrDefault, anchored.Contains);
	}

	private static Requirement Plain(string id, RequirementStatus? status = null)
	{
		return new Requirement { Id = id, Status = status };
	}

	private static Requirement NewRollup(string id, params string[] children)
	{
		return new Requirement { Id = id, Kind = RequirementKind.Rollup, Children = [.. children] };
	}
}
