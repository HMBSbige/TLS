using RfcTrace.Anchors;
using RfcTrace.Model;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace RfcTrace.Reporting;

/// <summary>artifacts/rfc-reports/report.json: what the Markdown reports show, for diff and other tools.</summary>
internal sealed class ReportDocument
{
	public List<ReportSummary> Reports { get; set; } = [];

	/// <summary>Every requirement, in ordinal order of their files and then in the order of each file.</summary>
	public List<ReportedRequirement> Requirements { get; set; } = [];
}

internal sealed class ReportSummary
{
	public required string Name { get; set; }

	public required string Title { get; set; }

	[JsonConverter(typeof(DocumentIdConverter))]
	public required DocumentId Rfc { get; set; }

	/// <summary>The requirement file, relative to the root.</summary>
	public required string File { get; set; }

	/// <summary>The protocols the file concerns: tls, dtls.</summary>
	public List<string> Protocols { get; set; } = [];

	/// <summary>For each protocol of the file, the number of the requirements (conventions aside) that concern it by status; undetermined counts those without one.</summary>
	public Dictionary<string, Dictionary<string, int>> Requirements { get; set; } = [];

	/// <summary>For each protocol of the file, the number of the conventions that concern it by status.</summary>
	public Dictionary<string, Dictionary<string, int>> Conventions { get; set; } = [];

	/// <summary>
	/// For each protocol of the file, the number of the conforming or partial requirements and conventions (rollups aside) that concern it, by where they stand on tests: tested (a test that runs the protocol covers them directly), testedOverOtherProtocolOnly, untested and untestable.
	/// </summary>
	public Dictionary<string, Dictionary<string, int>> Tests { get; set; } = [];

	/// <summary>Requirement IDs listed in the report's related views.</summary>
	public List<string>? Related { get; set; }
}

internal sealed class ReportedRequirement
{
	public string Id => Requirement.Id;

	/// <summary>The requirement file, relative to the root.</summary>
	public required string File { get; set; }

	/// <summary>The report that lists it, or null when no part has its section.</summary>
	public string? Report { get; set; }

	/// <summary>Every field as the requirement file has it.</summary>
	public required Requirement Requirement { get; set; }

	/// <summary>What the report derives for each protocol that the requirement concerns, by tls and dtls; a protocol it does not concern is absent.</summary>
	public Dictionary<string, ReportedStatus> Protocols { get; set; } = [];

	/// <summary>The members its anchors are in, in the order of the source.</summary>
	public List<string> Implementation { get; set; } = [];

	/// <summary>The tests that cover it directly, each with the protocols it runs, for which it counts.</summary>
	public List<ReportedTest> Tests { get; set; } = [];

	public List<ReportedTest> IndirectTests { get; set; } = [];

	/// <summary>The tests tagged with it that are skipped, or may be, which count for no coverage, those of [CoversIndirectly] included.</summary>
	public List<ReportedTest> SkippedTests { get; set; } = [];
}

internal sealed class ReportedStatus
{
	/// <summary>The derived status, or undetermined.</summary>
	public required string Status { get; set; }

	/// <summary>Where the status comes from: written, anchor, basis, rollup or undetermined.</summary>
	public required string StatusSource { get; set; }

	/// <summary>Whether the untested list of the protocol has it (<see cref="TestStanding.Untested"/>).</summary>
	public bool Untested { get; set; }

	/// <summary>Whether the protocol lists it as tested over the other protocol only (<see cref="TestStanding.TestedOverOtherProtocolOnly"/>).</summary>
	public bool TestedOverOtherProtocolOnly { get; set; }

	/// <summary>Whether the untestable list of the protocol has it (<see cref="TestStanding.Untestable"/>).</summary>
	public bool Untestable { get; set; }
}

internal sealed class ReportedTest
{
	public required string Name { get; set; }

	public bool Explicit { get; set; }

	/// <summary>The protocols the test runs: tls, dtls.</summary>
	public List<string> Protocols { get; set; } = [];

	/// <summary>What skips the test as written, or may; null for a test that counts.</summary>
	public string? SkippedBy { get; set; }

	/// <summary>Reason for an unconditional [Skip] or Skip.Test call, or null for conditional skips and tests that count.</summary>
	public string? SkipReason { get; set; }
}

[JsonSourceGenerationOptions(
	PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
	DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
	WriteIndented = true,
	IndentCharacter = '\t',
	IndentSize = 1,
	NewLine = "\n")]
[JsonSerializable(typeof(ReportDocument))]
internal sealed partial class ReportJsonContext : JsonSerializerContext;

internal static class ReportJson
{
	private static readonly ReportJsonContext Context = new(new JsonSerializerOptions(ReportJsonContext.Default.Options) { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping });

	public static ReportDocument Build(Workspace workspace)
	{
		return Build(ReportData.Build(workspace));
	}

	public static ReportDocument Build(ReportData data)
	{
		ReportDocument document = new();
		foreach (ReportDefinition report in data.Reports)
		{
			List<ReportEntry> entries = [.. data.In(report)];
			IReadOnlyList<Protocol> protocols = Model.Protocols.Of(report.File.Content);
			document.Reports.Add(new ReportSummary
			{
				Name = report.Name,
				Title = report.Title,
				Rfc = report.File.Content.Rfc,
				File = report.File.Path,
				Protocols = [.. protocols.Select(Names.Of)],
				Requirements = protocols.ToDictionary(Names.Of, protocol => Count(entries.Where(entry => !entry.IsConvention), protocol)),
				Conventions = protocols.ToDictionary(Names.Of, protocol => Count(entries.Where(entry => entry.IsConvention), protocol)),
				Tests = protocols.ToDictionary(Names.Of, protocol => CountTests(entries, protocol)),
				Related = report.Related.Count is 0 ? null : [.. report.Related.SelectMany(view => view.Ids)]
			});
		}

		foreach (ReportEntry entry in data.Entries)
		{
			document.Requirements.Add(new ReportedRequirement
			{
				File = entry.Located.File.Path,
				Report = entry.Report?.Name,
				Requirement = entry.Requirement,
				Protocols = entry.Protocols.ToDictionary(protocol => Names.Of(protocol.Protocol), protocol => new ReportedStatus
				{
					Status = Names.Of(protocol.Status.Status),
					StatusSource = protocol.Status.Source.ToString().ToLowerInvariant(),
					Untested = entry.IsUntested(protocol),
					TestedOverOtherProtocolOnly = entry.IsTestedOverOtherProtocolOnly(protocol),
					Untestable = entry.IsUntestable(protocol)
				}),
				Implementation = [.. entry.Implementation],
				Tests = [.. entry.Tests.Select(ToReported)],
				IndirectTests = [.. entry.IndirectTests.Select(ToReported)],
				SkippedTests = [.. entry.SkippedTests.Select(ToReported)]
			});
		}

		return document;
	}

	public static string Serialize(ReportDocument document)
	{
		return JsonSerializer.Serialize(document, Context.ReportDocument) + "\n";
	}

	/// <summary>A requirement as report.json writes it, to compare its fields.</summary>
	public static JsonElement ToElement(Requirement requirement)
	{
		return JsonSerializer.SerializeToElement(requirement, Context.Requirement);
	}

	public static ReportDocument Parse(string json)
	{
		return JsonSerializer.Deserialize(json, Context.ReportDocument) ?? throw new JsonException("The report is null.");
	}

	private static ReportedTest ToReported(CoveringTest test)
	{
		return new ReportedTest { Name = test.Name, Explicit = test.Explicit, Protocols = [.. test.Protocols.Select(Names.Of)], SkippedBy = test.Skip?.By, SkipReason = test.Skip?.Reason };
	}

	/// <summary>The number of the conforming or partial entries (rollups aside) that concern a protocol, by where they stand on tests for it.</summary>
	private static Dictionary<string, int> CountTests(IEnumerable<ReportEntry> entries, Protocol protocol)
	{
		Dictionary<string, int> counts = new(StringComparer.Ordinal) { ["tested"] = 0, ["testedOverOtherProtocolOnly"] = 0, ["untested"] = 0, ["untestable"] = 0 };
		foreach (TestStanding standing in ReportEntry.GetTestStandings(entries, protocol))
		{
			string key = standing switch
			{
				TestStanding.Untested => "untested",
				TestStanding.TestedOverOtherProtocolOnly => "testedOverOtherProtocolOnly",
				TestStanding.Untestable => "untestable",
				_ => "tested"
			};
			counts[key]++;
		}

		return counts;
	}

	/// <summary>The number of the entries that concern a protocol, by their status for it.</summary>
	private static Dictionary<string, int> Count(IEnumerable<ReportEntry> entries, Protocol protocol)
	{
		List<ProtocolEntry> list = [.. entries.Select(entry => entry.For(protocol)).OfType<ProtocolEntry>()];
		Dictionary<string, int> counts = [];
		foreach (RequirementStatus status in MarkdownReport.StatusOrder)
		{
			counts.Add(Names.Of(status), list.Count(entry => entry.Status.Status == status));
		}

		int undetermined = list.Count(entry => entry.Status.Status is null);
		if (undetermined > 0)
		{
			counts.Add(Names.Undetermined, undetermined);
		}

		return counts;
	}
}
