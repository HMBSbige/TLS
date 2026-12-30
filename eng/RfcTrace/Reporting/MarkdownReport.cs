using RfcTrace.Anchors;
using RfcTrace.Model;
using RfcTrace.Text;
using System.Text;
using System.Text.RegularExpressions;

namespace RfcTrace.Reporting;

/// <summary>Writes the Markdown of the reports and of the index.</summary>
/// <remarks>
/// <para>
/// A report has the metadata of its RFC, the prose without a section, a summary (counts by status for each protocol of the file, for requirements and conventions apart; the nonconforming, superseded, untested and untestable lists, with the protocols of each entry when the file concerns both; and for each protocol the requirements tested over the other protocol only), the tables of requirements and of conventions, the related views, and the prose at the end.
/// Prose with a section splits the table of requirements, or failing that of conventions, right before the first requirement in that section or its subsections.
/// Prose before the conventions gives the table of conventions its heading, if it has one, and its introduction.
/// </para>
/// <para>
/// The columns are ID, Sections, Quote (the summary for a requirement without a quote), Level, Applies, a status for each protocol of the file (— for one that the requirement does not concern), Implementation, Tests and Notes.
/// A test is marked with the protocols it runs when they are not all those of the requirement.
/// Notes joins the summary (when there is a quote), reason, basis, severity, fix, superseded-by, children, untestable and note, each labelled; when a protocol has its own assessment, its fields are labelled with it, and the main fields with the protocols that take them.
/// In a related view, the statuses are those of the protocols of the requirements it lists, and the notes end with the note of the view.
/// </para>
/// </remarks>
internal static partial class MarkdownReport
{
	/// <summary>The statuses in the order of the summaries.</summary>
	public static readonly IReadOnlyList<RequirementStatus> StatusOrder =
	[
		RequirementStatus.Conforming, RequirementStatus.Partial, RequirementStatus.Deviation, RequirementStatus.Unimplemented,
		RequirementStatus.NotApplicable, RequirementStatus.OptionalUnimplemented, RequirementStatus.Superseded
	];

	private static readonly SummaryList Nonconforming = new("Status | Severity | Fix", static (_, protocol) => Names.IsNonconforming(protocol.Status.Status), static (entry, protocol) => $"{Names.Of(protocol.Status.Status)} | {Severity(protocol)} | {Fix(entry, protocol)}");

	private static readonly SummaryList Superseded = new("Superseded by", static (_, protocol) => protocol.Status.Status is RequirementStatus.Superseded, static (_, protocol) => Cell(JoinSentences(protocol.Assessment.SupersededBy) ?? "—"));

	private static readonly SummaryList Untested = new("Level | Status", static (entry, protocol) => entry.IsUntested(protocol), static (entry, protocol) => $"{entry.Requirement.Level ?? "—"} | {Names.Of(protocol.Status.Status)}");

	private static readonly SummaryList Untestable = new("Level | Status | Why untestable", static (entry, protocol) => entry.IsUntestable(protocol), static (entry, protocol) => $"{Untested.Cells(entry, protocol)} | {Cell(JoinSentences(protocol.Assessment.Untestable) ?? "—")}");

	public static string Write(ReportData data, ReportDefinition report, UpstreamLock? upstreamLock)
	{
		RequirementFile file = report.File.Content;
		IReadOnlyList<Protocol> protocols = Protocols.Of(file);
		List<ReportEntry> entries = [.. data.In(report)];
		StringBuilder markdown = new();
		markdown.Append("# ").AppendLine(report.Title).AppendLine();
		markdown.AppendLine($"- **{(file.Rfc.Draft is null ? "RFC" : "Internet-Draft")}**: {file.Rfc.Display}, {file.Title}");
		if (upstreamLock?.Hash(file.Rfc) is string hash)
		{
			markdown.AppendLine($"- **Text**: <{upstreamLock.GetTextUrl(file.Rfc)}>, SHA-256 `{hash}`");
			string? metadata = file.Rfc.Number is int number
				? DescribeUpstream(upstreamLock.Rfcs[number])
				: upstreamLock.Drafts?[file.Rfc.Draft!].Stages?.ToString();
			if (metadata is not null)
			{
				markdown.AppendLine($"- **Upstream**: {metadata}, as rfc/upstream.lock.json records them");
			}
		}
		else
		{
			markdown.AppendLine("- **Text**: not in rfc/upstream.lock.json");
		}

		markdown.AppendLine($"- **Requirement file**: {report.File.Path}");
		markdown.AppendLine($"- **Protocols**: {Protocols.Display(protocols)}");
		if (report.Part?.Sections is { Count: > 0 } ranges)
		{
			markdown.AppendLine($"- **Sections of this report**: {string.Join(", ", ranges)}");
		}

		if (file.Scope is Scope scope)
		{
			string excluded = scope.Exclude is { Count: > 0 } exclusions
				? "; excluded: " + string.Join("; ", exclusions.Select(exclusion => $"{string.Join(", ", (exclusion.Sections ?? []).Concat(exclusion.Quotes?.Select(quote => $"\"{quote}\"") ?? []))} ({JoinSentences(exclusion.Reason)})"))
				: "";
			markdown.AppendLine($"- **Scope**: {string.Join(", ", scope.Include)}{excluded}");
		}

		List<ProseSection> prose = [.. report.Prose];
		WriteProse(markdown, prose.Where(section => section is { Section: null, BeforeConventions: not true, AtEnd: not true }), "##");
		markdown.AppendLine().AppendLine("## Summary").AppendLine();
		WriteCounts(markdown, entries, protocols);
		WriteLists(markdown, entries, protocols);

		// Prose of the file goes to the report with the first requirement of its section, prose of a part to the part.
		IReadOnlyList<ProseSection> partProse = report.Part?.Prose ?? [];
		List<ProseSection> splitting = [.. prose.Where(section => section is { Section: string placing, BeforeConventions: not true, AtEnd: not true } && (partProse.Contains(section) || FirstIn(data, report.File, placing)?.Report == report))];
		List<ReportEntry> requirements = [.. entries.Where(entry => !entry.IsConvention)];
		List<ReportEntry> conventions = [.. entries.Where(entry => entry.IsConvention)];
		Dictionary<ReportEntry, List<ProseSection>> before = PlaceProse(splitting, requirements, conventions, file.Rfc);
		WriteTable(markdown, "Requirements", null, requirements, before, protocols);
		WriteTable(markdown, "Conventions", prose.FirstOrDefault(section => section is { BeforeConventions: true, AtEnd: not true }), conventions, before, protocols);
		foreach (RelatedView view in report.Related)
		{
			markdown.AppendLine().Append("## ").AppendLine(view.Heading).AppendLine();
			if (view.Intro is { Count: > 0 } intro)
			{
				markdown.AppendLine(string.Join('\n', intro)).AppendLine();
			}

			List<ReportEntry> listed = [.. view.Ids.Select(id => data.ById.GetValueOrDefault(id)).OfType<ReportEntry>()];
			List<Protocol> viewProtocols = [.. Protocols.All.Where(protocol => listed.Any(entry => entry.For(protocol) is not null))];
			IReadOnlyList<Protocol> columns = viewProtocols.Count > 0 ? viewProtocols : protocols;
			markdown.AppendLine(Header(columns));
			foreach (ReportEntry entry in listed)
			{
				WriteRow(markdown, entry, columns, view.Notes?.FirstOrDefault(note => note.Id == entry.Id)?.Note);
			}
		}

		WriteProse(markdown, prose.Where(section => section.AtEnd is true), "##");
		return markdown.ToString().ReplaceLineEndings("\n");
	}

	public static string WriteIndex(ReportData data, IndexFile? index)
	{
		StringBuilder markdown = new();
		markdown.Append("# ").AppendLine(index?.Title ?? "RFC conformance");
		List<ProseSection> prose = index?.Prose ?? [];
		WriteProse(markdown, prose.Where(section => section.AtEnd is not true), "##");
		List<ReportEntry> listed = [.. data.Entries.Where(entry => entry.Report is not null)];
		markdown.AppendLine().AppendLine("## Reports");
		foreach (Protocol protocol in Protocols.All)
		{
			List<RequirementStatus?> columns = Columns(listed.Select(entry => entry.For(protocol)).OfType<ProtocolEntry>());
			WriteReportCounts(markdown, data, listed, protocol, [.. columns.Select(Names.Of), "Total", "Conventions"], entries => CountRow(entries, protocol, columns));
		}

		WriteIndexLists(markdown, data, listed);
		WriteProse(markdown, prose.Where(section => section.AtEnd is true), "##");
		return markdown.ToString().ReplaceLineEndings("\n");
	}

	/// <summary>
	/// A table of counts for a protocol in the index: a row for each report whose file concerns the protocol, and one for all of them.
	/// <paramref name="counts"/> gives the cells of a row under <paramref name="columns"/>, for the entries that it counts.
	/// </summary>
	private static void WriteReportCounts(StringBuilder markdown, ReportData data, List<ReportEntry> listed, Protocol protocol, IReadOnlyList<string> columns, Func<IEnumerable<ReportEntry>, string> counts)
	{
		markdown.AppendLine().Append("### ").AppendLine(Names.Display(protocol)).AppendLine();
		markdown.AppendLine($"| Report | Document | {string.Join(" | ", columns)} |");
		markdown.AppendLine($"| --- | --- |{string.Concat(columns.Select(_ => " ---: |"))}");
		foreach (ReportDefinition report in data.Reports.Where(report => Protocols.Of(report.File.Content).Contains(protocol)))
		{
			markdown.AppendLine($"| {Link(report)} | {report.File.Content.Rfc} | {counts(data.In(report))} |");
		}

		markdown.AppendLine($"| **Total** | | {counts(listed)} |");
	}

	/// <summary>The metadata of an RFC as of the last upstream --update.</summary>
	private static string DescribeUpstream(LockedRfc rfc)
	{
		string status = rfc.CurrentStatus is null ? "" : $"Current Status: {rfc.CurrentStatus}; ";
		string updatedBy = rfc.UpdatedBy is { Count: > 0 } updates ? string.Join(", ", updates.Select(static number => $"RFC {number}")) : "none";
		string obsoletedBy = rfc.ObsoletedBy is { Count: > 0 } obsoletions ? string.Join(", ", obsoletions.Select(static number => $"RFC {number}")) : "none";
		string errata = rfc.Errata is { Count: > 0 } all
			? $"{all.Count} ({string.Join(", ", all.Values.GroupBy(static erratum => erratum.Status).OrderBy(static group => group.Key, StringComparer.Ordinal).Select(static group => $"{group.Count()} {group.Key}"))})"
			: "none";
		return $"{status}updated by {updatedBy}; obsoleted by {obsoletedBy}; errata: {errata}";
	}

	/// <summary>The counts of a row of the index: the requirements that concern a protocol by status, their total, and the conventions.</summary>
	private static string CountRow(IEnumerable<ReportEntry> entries, Protocol protocol, List<RequirementStatus?> columns)
	{
		List<ReportEntry> list = [.. entries.Where(entry => entry.For(protocol) is not null)];
		List<ProtocolEntry> requirements = [.. list.Where(entry => !entry.IsConvention).Select(entry => entry.For(protocol)).OfType<ProtocolEntry>()];
		IEnumerable<int> counts = columns.Select(status => requirements.Count(entry => entry.Status.Status == status));
		return $"{string.Join(" | ", counts)} | {requirements.Count} | {list.Count - requirements.Count}";
	}

	/// <summary>The statuses that the summaries count: all of them, and undetermined when some requirement is.</summary>
	private static List<RequirementStatus?> Columns(IEnumerable<ProtocolEntry> entries)
	{
		List<RequirementStatus?> columns = [.. StatusOrder.Select(status => (RequirementStatus?)status)];
		if (entries.Any(entry => entry.Status.Status is null))
		{
			columns.Add(null);
		}

		return columns;
	}

	private static void WriteCounts(StringBuilder markdown, List<ReportEntry> entries, IReadOnlyList<Protocol> protocols)
	{
		markdown.Append("| Status |");
		foreach (Protocol protocol in protocols)
		{
			markdown.Append($" {Names.Display(protocol)} requirements | {Names.Display(protocol)} conventions |");
		}

		markdown.AppendLine().Append("| --- |").AppendLine(string.Concat(protocols.Select(_ => " ---: | ---: |")));
		foreach (RequirementStatus? status in Columns(entries.SelectMany(entry => entry.Protocols)))
		{
			WriteRow(Names.Of(status), protocol => protocol.Status.Status == status);
		}

		WriteRow("**Total**", static _ => true);

		// For each protocol, how many of the requirements and of the conventions that concern it the row counts.
		void WriteRow(string name, Func<ProtocolEntry, bool> counted)
		{
			markdown.Append($"| {name} |");
			foreach (Protocol protocol in protocols)
			{
				List<ReportEntry> matching = [.. entries.Where(entry => entry.For(protocol) is ProtocolEntry found && counted(found))];
				int conventions = matching.Count(entry => entry.IsConvention);
				markdown.Append($" {matching.Count - conventions} | {conventions} |");
			}

			markdown.AppendLine();
		}
	}

	/// <summary>A list of the summaries, of a report or of the index: the protocols of an entry that it has, and what it shows of each.</summary>
	/// <param name="Columns">The headers of its columns, joined as the cells of a row are.</param>
	/// <param name="Has">Whether the list has an entry for a protocol.</param>
	/// <param name="Cells">The cells of an entry for a protocol under <paramref name="Columns"/>; the protocols whose cells are the same share a row.</param>
	private sealed record SummaryList(string Columns, Func<ReportEntry, ProtocolEntry, bool> Has, Func<ReportEntry, ProtocolEntry, string> Cells)
	{
		public IEnumerable<ReportEntry> In(IEnumerable<ReportEntry> entries, Protocol protocol)
		{
			return entries.Where(entry => entry.For(protocol) is ProtocolEntry found && Has(entry, found));
		}
	}

	/// <summary>
	/// The table of a list, or null when it has no rows: for each entry, a row for each group of its protocols that the list has and shows alike.
	/// <paramref name="leadColumns"/> are the headers of the columns before those of the list, and <paramref name="lead"/> gives the cells of a row in those columns, for its entry and its protocols.
	/// </summary>
	private static string? Table(SummaryList list, IEnumerable<ReportEntry> entries, string leadColumns, Func<ReportEntry, List<Protocol>, string> lead)
	{
		List<string> rows = [];
		foreach (ReportEntry entry in entries)
		{
			IEnumerable<(Protocol, string)> cells = entry.Protocols.Where(protocol => list.Has(entry, protocol)).Select(protocol => (protocol.Protocol, list.Cells(entry, protocol)));
			rows.AddRange(Protocols.Group(cells).Select(group => $"| {lead(entry, group.Protocols)} | {group.Value} |"));
		}

		if (rows.Count is 0)
		{
			return null;
		}

		string columns = $"{leadColumns} | {list.Columns}";
		return string.Join('\n', [$"| {columns} |", $"|{string.Concat(columns.Split(" | ").Select(_ => " --- |"))}", .. rows]);
	}

	private static void WriteLists(StringBuilder markdown, List<ReportEntry> entries, IReadOnlyList<Protocol> protocols)
	{
		// The protocols of an entry show where the file has more than one.
		bool several = protocols.Count > 1;
		string leadColumns = several ? "ID | Protocols" : "ID";
		markdown.AppendLine().AppendLine("### Nonconforming").AppendLine();
		markdown.AppendLine(Table(Nonconforming, entries, leadColumns, Lead) ?? "No requirement is partial, deviation or unimplemented.");
		markdown.AppendLine().AppendLine("### Superseded").AppendLine();
		markdown.AppendLine(Table(Superseded, entries, leadColumns, Lead) ?? "No requirement is superseded.");
		markdown.AppendLine().AppendLine("### Untested").AppendLine();
		List<string> untested = ListIds(entries, protocols, Untested);
		markdown.AppendLine(untested.Count is 0
			? "Every conforming or partial requirement has a direct test or is declared untestable."
			: $"{untested.Count} conforming or partial {(untested.Count is 1 ? "requirement has" : "requirements have")} no direct test: {string.Join(", ", untested)}.");

		foreach (Protocol protocol in Protocols.All)
		{
			List<string> overOther = [.. entries.Where(entry => entry.For(protocol) is ProtocolEntry found && entry.IsTestedOverOtherProtocolOnly(found)).Select(entry => entry.Id)];
			if (!protocols.Contains(protocol) || !several && overOther.Count is 0)
			{
				continue;
			}

			markdown.AppendLine().AppendLine($"### Tested over {OtherProtocols(protocol)} only").AppendLine();
			markdown.AppendLine(overOther.Count is 0
				? $"For {Names.Display(protocol)}, no conforming or partial requirement has direct tests over {OtherProtocols(protocol)} only."
				: $"For {Names.Display(protocol)}, {overOther.Count} conforming or partial {(overOther.Count is 1 ? "requirement has" : "requirements have")} direct tests over {OtherProtocols(protocol)} only: {string.Join(", ", overOther)}.");
		}

		markdown.AppendLine().AppendLine("### Untestable").AppendLine();
		List<string> untestable = ListIds(entries, protocols, Untestable);
		markdown.AppendLine(untestable.Count is 0
			? "No conforming or partial requirement is declared untestable."
			: $"{untestable.Count} conforming or partial {(untestable.Count is 1 ? "requirement is" : "requirements are")} declared untestable: {string.Join(", ", untestable)}.");

		string Lead(ReportEntry entry, List<Protocol> rowProtocols)
		{
			return several ? $"{entry.Id} | {Protocols.Display(rowProtocols)}" : entry.Id;
		}
	}

	/// <summary>The protocols other than one, as the reports write them: DTLS for TLS.</summary>
	private static string OtherProtocols(Protocol protocol)
	{
		return Protocols.Display(Protocols.All.Where(other => other != protocol));
	}

	/// <summary>The IDs of the entries that a list has for some protocol, each followed by those protocols when they are not all those of the file.</summary>
	private static List<string> ListIds(List<ReportEntry> entries, IReadOnlyList<Protocol> protocols, SummaryList list)
	{
		List<string> ids = [];
		foreach (ReportEntry entry in entries)
		{
			List<Protocol> matching = [.. entry.Protocols.Where(protocol => list.Has(entry, protocol)).Select(protocol => protocol.Protocol)];
			if (matching.Count > 0)
			{
				ids.Add(matching.SequenceEqual(protocols) ? entry.Id : $"{entry.Id} ({Protocols.Display(matching)})");
			}
		}

		return ids;
	}

	private static void WriteIndexLists(StringBuilder markdown, ReportData data, List<ReportEntry> entries)
	{
		markdown.AppendLine().AppendLine("## Nonconforming").AppendLine();
		foreach (Protocol protocol in Protocols.All)
		{
			List<RequirementStatus?> nonconforming = [.. Nonconforming.In(entries, protocol).Select(entry => entry.For(protocol)?.Status.Status)];
			string byStatus = string.Join(", ", ((RequirementStatus[])[RequirementStatus.Partial, RequirementStatus.Deviation, RequirementStatus.Unimplemented]).Select(status => $"{Names.Of(status)} {nonconforming.Count(found => found == status)}"));
			markdown.AppendLine($"- {Names.Display(protocol)}: {nonconforming.Count} in all: {byStatus}.");
		}

		WriteIndexTable(markdown, Nonconforming, entries);
		markdown.AppendLine().AppendLine("## Superseded").AppendLine();
		foreach (Protocol protocol in Protocols.All)
		{
			markdown.AppendLine($"- {Names.Display(protocol)}: {Superseded.In(entries, protocol).Count()} in all.");
		}

		WriteIndexTable(markdown, Superseded, entries);
		markdown.AppendLine().AppendLine("## Tests");
		foreach (Protocol protocol in Protocols.All)
		{
			WriteReportCounts(markdown, data, entries, protocol, ["tested", $"tested over {OtherProtocols(protocol)} only", "untested", "untestable", "Total"], counted => TestCountRow(counted, protocol));
		}

		markdown.AppendLine().AppendLine("## Untested").AppendLine();
		WriteLevelCounts(markdown, entries, Untested);
		WriteIndexTable(markdown, Untested, entries);
		markdown.AppendLine().AppendLine("## Untestable").AppendLine();
		WriteLevelCounts(markdown, entries, Untestable);
		WriteIndexTable(markdown, Untestable, entries);
	}

	/// <summary>The table of a list in the index, after a blank line, if it has rows: each with its report and the protocols of the row.</summary>
	private static void WriteIndexTable(StringBuilder markdown, SummaryList list, List<ReportEntry> entries)
	{
		if (Table(list, entries, "ID | Report | Protocols", static (entry, protocols) => $"{entry.Id} | {Link(entry)} | {Protocols.Display(protocols)}") is string table)
		{
			markdown.AppendLine().AppendLine(table);
		}
	}

	/// <summary>The counts of a row of the tests of the index: the conforming or partial entries that concern a protocol (rollups aside) by where they stand on tests, and their total.</summary>
	private static string TestCountRow(IEnumerable<ReportEntry> entries, Protocol protocol)
	{
		List<TestStanding> standings = ReportEntry.GetTestStandings(entries, protocol);
		IEnumerable<int> counts = ((TestStanding[])[TestStanding.Tested, TestStanding.TestedOverOtherProtocolOnly, TestStanding.Untested, TestStanding.Untestable]).Select(standing => standings.Count(found => found == standing));
		return $"{string.Join(" | ", counts)} | {standings.Count}";
	}

	/// <summary>For each protocol, how many requirements a list has, and how many of them are MUST, SHALL or REQUIRED.</summary>
	private static void WriteLevelCounts(StringBuilder markdown, List<ReportEntry> entries, SummaryList list)
	{
		foreach (Protocol protocol in Protocols.All)
		{
			List<ReportEntry> matching = [.. list.In(entries, protocol)];
			int strict = matching.Count(entry => entry.Requirement.Level is string level && StrictLevel.IsMatch(level));
			markdown.AppendLine($"- {Names.Display(protocol)}: {matching.Count} in all, {strict} of them MUST, SHALL or REQUIRED.");
		}
	}

	private static string Link(ReportEntry entry)
	{
		return entry.Report is ReportDefinition report ? Link(report) : "—";
	}

	private static string Link(ReportDefinition report)
	{
		return $"[{report.Name}]({report.Name}.md)";
	}

	private static string Severity(ProtocolEntry protocol)
	{
		return protocol.Assessment.Severity is Severity severity ? Names.Of(severity) : "—";
	}

	private static string Fix(ReportEntry entry, ProtocolEntry protocol)
	{
		if (JoinSentences(protocol.Assessment.Fix) is string fix)
		{
			return Cell(fix);
		}

		return entry.Requirement.Children is { Count: > 0 } children ? "See " + string.Join(", ", children) : "—";
	}

	/// <summary>The first requirement of a file in a section or its subsections.</summary>
	private static ReportEntry? FirstIn(ReportData data, LoadedFile file, string section)
	{
		return data.Entries.FirstOrDefault(entry => entry.Located.File == file && ReportLayout.GetPlacingSection(entry.Requirement, file.Content.Rfc) is string placing && Sections.IsUnder(placing, section));
	}

	/// <summary>Finds where prose with a section goes: before the first requirement in the section, else the first convention.</summary>
	private static Dictionary<ReportEntry, List<ProseSection>> PlaceProse(List<ProseSection> prose, List<ReportEntry> requirements, List<ReportEntry> conventions, DocumentId rfc)
	{
		Dictionary<ReportEntry, List<ProseSection>> before = [];
		foreach (ProseSection section in prose)
		{
			ReportEntry? first = requirements.Concat(conventions).FirstOrDefault(entry => ReportLayout.GetPlacingSection(entry.Requirement, rfc) is string placing && section.Section is string target && Sections.IsUnder(placing, target));
			if (first is not null)
			{
				before.GetOrAdd(first).Add(section);
			}
		}

		return before;
	}

	private static string Header(IReadOnlyList<Protocol> protocols)
	{
		string statuses = string.Concat(protocols.Select(protocol => $" {Names.Display(protocol)} status |"));
		string rules = string.Concat(protocols.Select(_ => " --- |"));
		return $"| ID | Sections | Quote | Level | Applies |{statuses} Implementation | Tests | Notes |\n| --- | --- | --- | --- | --- |{rules} --- | --- | --- |";
	}

	/// <summary>
	/// Writes the table of <paramref name="entries"/> under a heading, or nothing when there are none.
	/// <paramref name="intro"/> is prose that gives the table its heading, if it has one, and its introduction.
	/// </summary>
	private static void WriteTable(StringBuilder markdown, string heading, ProseSection? intro, List<ReportEntry> entries, Dictionary<ReportEntry, List<ProseSection>> before, IReadOnlyList<Protocol> protocols)
	{
		if (entries.Count is 0)
		{
			return;
		}

		markdown.AppendLine().Append("## ").AppendLine(intro?.Heading ?? heading);
		if (intro is not null)
		{
			markdown.AppendLine().AppendLine(string.Join('\n', intro.Body));
		}

		bool open = false;
		foreach (ReportEntry entry in entries)
		{
			if (before.TryGetValue(entry, out List<ProseSection>? prose))
			{
				WriteProse(markdown, prose, "###");
				open = false;
			}

			if (!open)
			{
				markdown.AppendLine().AppendLine(Header(protocols));
				open = true;
			}

			WriteRow(markdown, entry, protocols);
		}
	}

	private static void WriteProse(StringBuilder markdown, IEnumerable<ProseSection> prose, string level)
	{
		foreach (ProseSection section in prose)
		{
			markdown.AppendLine();
			if (section.Heading is string heading)
			{
				markdown.Append(level).Append(' ').AppendLine(heading).AppendLine();
			}

			markdown.AppendLine(string.Join('\n', section.Body));
		}
	}

	/// <summary>
	/// Writes the row of a requirement, with a status column for each of <paramref name="protocols"/>.
	/// <paramref name="viewNote"/> is the note of a related view on the requirement, which goes last in its notes.
	/// </summary>
	private static void WriteRow(StringBuilder markdown, ReportEntry entry, IReadOnlyList<Protocol> protocols, List<string>? viewNote = null)
	{
		Requirement requirement = entry.Requirement;
		DocumentId rfc = entry.Located.File.Content.Rfc;
		string sections = string.Join(", ", requirement.Sections.Select(text => FormatSection(text, rfc)));
		string quote = requirement.Quote is string text ? EscapeQuote(text) : Cell(JoinSentences(requirement.Summary) ?? "—");
		string implementation = entry.Implementation.Count is 0 ? "—" : string.Join("<br>", entry.Implementation.Select(member => $"`{member}`"));
		IReadOnlyList<Protocol> concerned = entry.Located.Protocols;
		IEnumerable<string> tests = entry.Tests.Select(test => test.Name + test.Marks(concerned))
			.Concat(entry.IndirectTests.Select(test => test.Name + test.Marks(concerned, indirect: true)))
			.Concat(entry.SkippedTests.Select(test => Cell(test.Name + test.Marks(concerned))));
		string testCell = entry.Tests.Count + entry.IndirectTests.Count + entry.SkippedTests.Count is 0 ? "—" : string.Join("<br>", tests);
		List<string> cells =
		[
			entry.Id,
			sections,
			quote,
			requirement.Level ?? "—",
			requirement.Applies is Applicability applies ? Names.Of(applies) : "—",
			.. protocols.Select(protocol => entry.For(protocol) is ProtocolEntry found ? Names.Of(found.Status.Status) : "—"),
			implementation,
			testCell,
			Notes(entry, viewNote)
		];
		markdown.Append("| ").AppendJoin(" | ", cells).AppendLine(" |");
	}

	/// <summary>Joins the notes of a requirement, each labelled with its kind, and with the protocols it is for where they differ.</summary>
	private static string Notes(ReportEntry entry, List<string>? viewNote)
	{
		Requirement requirement = entry.Requirement;
		List<string> notes = [];
		Add("Summary", "", requirement.Quote is null ? null : requirement.Summary);

		string main = entry.HasOwnAssessment ? $" ({Label(entry.Protocols.Where(protocol => !protocol.Own))})" : "";
		AddAssessment(requirement, main);
		if (requirement.Children is { Count: > 0 } children)
		{
			notes.Add($"**Rollup of:** {string.Join(", ", children)}");
		}

		Add("Untestable", main, requirement.Untestable);
		List<ProtocolEntry> mainNote = [.. entry.Protocols.Where(protocol => !protocol.Own || protocol.Assessment.Note == requirement.Note)];
		Add("Note", mainNote.Count == entry.Protocols.Count ? "" : $" ({Label(mainNote)})", requirement.Note);
		foreach ((Protocol protocol, Assessment own) in requirement.OwnAssessments().Where(own => entry.For(own.Protocol) is not null))
		{
			string label = $" ({Names.Display(protocol)})";
			AddAssessment(own, label);
			Add("Untestable", label, own.Untestable);
			Add("Note", label, own.Note);
		}

		Add("In this report", "", viewNote);
		return notes.Count is 0 ? "—" : string.Join("<br>", notes);

		void AddAssessment(IAssessment assessment, string label)
		{
			Add("Reason", label, assessment.Reason);
			Add("Basis", label, assessment.Basis);
			if (assessment.Severity is Severity severity)
			{
				notes.Add($"**Severity{label}:** {Names.Of(severity)}");
			}

			Add("Fix", label, assessment.Fix);
			Add("Superseded by", label, assessment.SupersededBy);
		}

		void Add(string name, string label, List<string>? text)
		{
			if (JoinSentences(text) is string joined)
			{
				notes.Add($"**{name}{label}:** {Cell(joined)}");
			}
		}
	}

	/// <summary>The protocols of some entries for a label, or "none".</summary>
	private static string Label(IEnumerable<ProtocolEntry> protocols)
	{
		List<Protocol> list = [.. protocols.Select(protocol => protocol.Protocol)];
		return list.Count is 0 ? "none" : Protocols.Display(list);
	}

	/// <summary>A section of a requirement of RFC <paramref name="rfc" /> for people: §4.2.1, Appendix A.1 table 2, RFC 8446 §4.1.</summary>
	public static string FormatSection(string text, DocumentId rfc)
	{
		if (SectionRef.Parse(text) is not SectionRef section)
		{
			return Cell(text);
		}

		string name = Sections.Format(section.Section);
		string inRfc = section.RfcOr(rfc) == rfc ? name : $"RFC {section.Rfc} {name}";
		return section.Table is int table ? $"{inRfc} table {table}" : inRfc;
	}

	public static string? JoinSentences(List<string>? sentences)
	{
		return sentences is { Count: > 0 } ? string.Join(' ', sentences) : null;
	}

	/// <summary>Text written in Markdown, made fit for a table cell.</summary>
	private static string Cell(string text)
	{
		return text.Replace("|", "\\|", StringComparison.Ordinal).ReplaceLineEndings("<br>");
	}

	/// <summary>A quote of the RFC, which is not Markdown: its punctuation escaped so that it shows as written.</summary>
	private static string EscapeQuote(string quote)
	{
		return MarkdownPunctuation.Replace(quote, @"\$0").ReplaceLineEndings(" ");
	}

	[GeneratedRegex(@"[\\`*_\[\]<>|#]")]
	private static partial Regex MarkdownPunctuation { get; }

	[GeneratedRegex("^(?:MUST|SHALL|REQUIRED)(?: NOT)?$")]
	private static partial Regex StrictLevel { get; }
}
