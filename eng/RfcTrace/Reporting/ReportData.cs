using RfcTrace.Anchors;
using RfcTrace.Code;
using RfcTrace.Model;

namespace RfcTrace.Reporting;

/// <summary>A test that covers a requirement, or would but is skipped.</summary>
/// <param name="Name">The name that messages and reports give the test (<see cref="TestMethod.Name"/>).</param>
/// <param name="Explicit">Whether the test runs only when selected (<see cref="TestMethod.Explicit"/>).</param>
/// <param name="Protocols">The protocols the test runs (<see cref="TestMethod.Protocols"/>).</param>
/// <param name="Skip">What skips the test, or may (<see cref="TestMethod.Skip"/>); null for a test that counts.</param>
internal sealed record CoveringTest(string Name, bool Explicit, IReadOnlyList<Protocol> Protocols, TestSkip? Skip = null)
{
	/// <summary>The tests of a coverage (<see cref="TestIndex.GetCoverage"/>) that cover directly, or those that cover only indirectly.</summary>
	public static List<CoveringTest> Of(IEnumerable<(TestMethod Test, bool Indirect)> coverage, bool indirect)
	{
		return [.. coverage.Where(test => test.Indirect == indirect).Select(test => new CoveringTest(test.Test.Name, test.Test.Explicit, test.Test.Protocols, test.Test.Skip))];
	}

	/// <summary>What a list says of the test after its name, in parentheses: its protocols, indirect, explicit or skipped; empty when none applies.</summary>
	/// <param name="concerned">The protocols of the requirement; the test is marked with those it runs when they are not all of them.</param>
	/// <param name="indirect">Whether the test covers the requirement only indirectly, which the marks then say.</param>
	public string Marks(IReadOnlyList<Protocol> concerned, bool indirect = false)
	{
		List<string> marks = [];
		if (!concerned.All(Protocols.Contains))
		{
			marks.Add($"over {Model.Protocols.Display(Protocols)}");
		}

		if (indirect)
		{
			marks.Add("indirect");
		}

		if (Explicit)
		{
			marks.Add("explicit");
		}

		if (Skip is { } skip)
		{
			marks.Add(skip.Reason is { } reason ? $"skipped: {reason}" : $"may be skipped by {skip.By}");
		}

		return marks.Count is 0 ? "" : $" ({string.Join(", ", marks)})";
	}
}

/// <summary>Where a conforming or partial requirement stands on tests for one protocol: tested, or which of the lists of the reports has it.</summary>
internal enum TestStanding
{
	/// <summary>It does not stand on tests: it is not conforming or partial, or it is a rollup.</summary>
	None,

	/// <summary>A test that runs the protocol covers it directly.</summary>
	Tested,

	/// <summary>No test covers it directly, and it is not declared untestable.</summary>
	Untested,

	/// <summary>Only tests that run the other protocol cover it directly, and it is not declared untestable for this one.</summary>
	TestedOverOtherProtocolOnly,

	/// <summary>No test that runs the protocol covers it directly, and it is declared untestable for the protocol.</summary>
	Untestable
}

/// <summary>
/// What a requirement is for one protocol that it concerns.
/// <paramref name="Assessment"/> is the assessment of the protocol (<see cref="Requirement.AssessmentFor"/>), and <paramref name="Own"/> tells whether it is one of the protocol's own rather than the main fields.
/// </summary>
internal sealed record ProtocolEntry(Protocol Protocol, IAssessment Assessment, bool Own, DerivedStatus Status);

/// <summary>A requirement with what the report shows of it besides its fields.</summary>
/// <param name="Located">The requirement with the file it is in.</param>
/// <param name="Report">The report the requirement is listed in, or null when no part has its section.</param>
/// <param name="Protocols">The protocols it concerns, in the order of <see cref="Model.Protocols.All"/>, each with its assessment and status.</param>
/// <param name="Implementation">The members its anchors are in, without repeats, in the order of the source: by file, then position.</param>
/// <param name="Tests">The tests that cover it directly, in ordinal order of their names, each with the protocols it runs.</param>
/// <param name="IndirectTests">The tests that cover it only indirectly, in ordinal order of their names.</param>
/// <param name="SkippedTests">
/// The tests tagged with it that are skipped, or may be, in ordinal order of their names, those of [CoversIndirectly] included, which count for no coverage (<see cref="TestIndex.GetSkippedCoverage"/>).
/// </param>
internal sealed record ReportEntry(LocatedRequirement Located, ReportDefinition? Report, IReadOnlyList<ProtocolEntry> Protocols, IReadOnlyList<string> Implementation, IReadOnlyList<CoveringTest> Tests, IReadOnlyList<CoveringTest> IndirectTests, IReadOnlyList<CoveringTest> SkippedTests)
{
	public Requirement Requirement => Located.Requirement;

	public string Id => Located.Id;

	public bool IsConvention => Requirement.Kind is RequirementKind.Convention;

	/// <summary>What the requirement is for a protocol, or null when it does not concern it.</summary>
	public ProtocolEntry? For(Protocol protocol)
	{
		return Protocols.FirstOrDefault(entry => entry.Protocol == protocol);
	}

	public bool HasOwnAssessment => Protocols.Any(entry => entry.Own);

	public IEnumerable<CoveringTest> TestsOver(Protocol protocol)
	{
		return Tests.Where(test => test.Protocols.Contains(protocol));
	}

	/// <summary>Where it stands on tests for the protocol: tested, or which list of the protocol has it.</summary>
	public TestStanding GetTestStanding(ProtocolEntry protocol)
	{
		if (protocol.Status.Status is not (RequirementStatus.Conforming or RequirementStatus.Partial) || Requirement.Kind is RequirementKind.Rollup)
		{
			return TestStanding.None;
		}

		if (TestsOver(protocol.Protocol).Any())
		{
			return TestStanding.Tested;
		}

		if (protocol.Assessment.Untestable is { Count: > 0 })
		{
			return TestStanding.Untestable;
		}

		return Tests.Count > 0 ? TestStanding.TestedOverOtherProtocolOnly : TestStanding.Untested;
	}

	/// <summary>Where the conforming or partial entries that concern a protocol, rollups aside, stand on tests for it.</summary>
	public static List<TestStanding> GetTestStandings(IEnumerable<ReportEntry> entries, Protocol protocol)
	{
		return [.. entries.Select(entry => entry.For(protocol) is ProtocolEntry found ? entry.GetTestStanding(found) : TestStanding.None).Where(standing => standing is not TestStanding.None)];
	}

	public bool IsUntested(ProtocolEntry protocol)
	{
		return GetTestStanding(protocol) is TestStanding.Untested;
	}

	public bool IsTestedOverOtherProtocolOnly(ProtocolEntry protocol)
	{
		return GetTestStanding(protocol) is TestStanding.TestedOverOtherProtocolOnly;
	}

	public bool IsUntestable(ProtocolEntry protocol)
	{
		return GetTestStanding(protocol) is TestStanding.Untestable;
	}
}

internal sealed class ReportData
{
	private ReportData(List<ReportDefinition> reports, List<ReportEntry> entries)
	{
		Reports = reports;
		Entries = entries;
		ById = entries.ToDictionary(entry => entry.Id, StringComparer.Ordinal);
	}

	/// <summary>The reports, in ordinal order of their files and then in the order each file declares them.</summary>
	public IReadOnlyList<ReportDefinition> Reports { get; }

	/// <summary>Every requirement, in ordinal order of their files and then in the order of each file; of an ID used twice, the first.</summary>
	public IReadOnlyList<ReportEntry> Entries { get; }

	public IReadOnlyDictionary<string, ReportEntry> ById { get; }

	public IEnumerable<ReportEntry> In(ReportDefinition report)
	{
		return Entries.Where(entry => entry.Report == report);
	}

	public static ReportData Build(Workspace workspace)
	{
		Dictionary<string, List<(string File, int Position, string Member)>> anchors = new(StringComparer.Ordinal);
		foreach ((SourceFile file, Anchor anchor) in workspace.Code.Anchors)
		{
			if (anchor is not { Target: not null, Member: string member })
			{
				continue;
			}

			foreach (string id in anchor.Ids)
			{
				anchors.GetOrAdd(id).Add((file.Path, anchor.TargetSpan.Start, member));
			}
		}

		List<ReportDefinition> reports = [];
		List<ReportEntry> entries = [];
		foreach (LoadedFile file in workspace.Files)
		{
			List<ReportDefinition> fileReports = ReportLayout.GetReports(file);
			reports.AddRange(fileReports);
			foreach (Requirement requirement in file.Content.Requirements)
			{
				if (!ReferenceEquals(workspace.Requirements.GetValueOrDefault(requirement.Id)?.Requirement, requirement))
				{
					continue;
				}

				List<string> implementation = [.. (anchors.GetValueOrDefault(requirement.Id) ?? [])
					.OrderBy(anchor => anchor.File, StringComparer.Ordinal).ThenBy(anchor => anchor.Position)
					.Select(anchor => anchor.Member).Distinct(StringComparer.Ordinal)];
				IReadOnlyList<(TestMethod Test, bool Indirect)> coverage = workspace.Code.Tests.GetCoverage(requirement.Id);
				IReadOnlyList<(TestMethod Test, bool Indirect)> skipped = workspace.Code.Tests.GetSkippedCoverage(requirement.Id);
				LocatedRequirement located = new(file, requirement);
				entries.Add(new ReportEntry(
					located,
					ReportLayout.Place(fileReports, requirement),
					[.. workspace.Statuses.ResolveAll(located).Select(status => new ProtocolEntry(status.Protocol, requirement.AssessmentFor(status.Protocol), requirement.OwnAssessment(status.Protocol) is not null, status.Status))],
					implementation,
					CoveringTest.Of(coverage, indirect: false),
					CoveringTest.Of(coverage, indirect: true),
					[.. CoveringTest.Of(skipped, indirect: false), .. CoveringTest.Of(skipped, indirect: true)]));
			}
		}

		return new ReportData(reports, entries);
	}
}
