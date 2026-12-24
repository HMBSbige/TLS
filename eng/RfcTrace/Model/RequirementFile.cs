using RfcTrace.Anchors;
using System.Text.Json.Serialization;

namespace RfcTrace.Model;

/// <summary>A requirement file: the requirements of one RFC or pinned Internet-Draft, their scope and how its report is laid out.</summary>
/// <remarks>
/// Every requirement in the file has an ID that starts with the RFC number or versioned draft name.
/// Fields that hold text written by hand are a string or an array of strings (<see cref="TextConverter"/>): in requirements one sentence per element, joined with a space; in prose one Markdown line per element, joined with a line break.
/// </remarks>
internal sealed class RequirementFile
{
	[JsonPropertyName("$schema")]
	public string? Schema { get; set; }

	[JsonConverter(typeof(DocumentIdConverter))]
	public required DocumentId Rfc { get; set; }

	/// <summary>The title of the source document.</summary>
	public required string Title { get; set; }

	/// <summary>The protocols that the requirements concern unless they say otherwise; none means both.</summary>
	public List<Protocol>? Protocols { get; set; }

	/// <summary>The sections whose sentences with BCP 14 keywords the requirements must cover; none means that completeness is not checked.</summary>
	public Scope? Scope { get; set; }

	/// <summary>The reports the requirements are split into; none means a single report named after the source.</summary>
	public List<ReportPart>? Reports { get; set; }

	/// <summary>File-level report prose, with section-specific prose placed in the matching part.</summary>
	public List<ProseSection>? Prose { get; set; }

	public List<Requirement> Requirements { get; set; } = [];
}

internal sealed class Scope
{
	/// <summary>Sections and ranges of sections: "4.2.1", "1-14", "A-D".</summary>
	public List<string> Include { get; set; } = [];

	public List<ScopeExclusion>? Exclude { get; set; }
}

/// <summary>Sections or sentences of the scope that need no requirement, with the reason.</summary>
internal sealed class ScopeExclusion
{
	public List<string>? Sections { get; set; }

	/// <summary>Sentences, quoted as in <see cref="Requirement.Quote"/>.</summary>
	public List<string>? Quotes { get; set; }

	[JsonConverter(typeof(TextConverter))]
	public required List<string> Reason { get; set; }
}

/// <summary>A report of part of a requirement file.</summary>
internal sealed class ReportPart
{
	/// <summary>The file name of the report, without .md: "rfc9147-part1".</summary>
	public required string Name { get; set; }

	public required string Title { get; set; }

	/// <summary>Sections and ranges of sections whose requirements the report lists; none means all.</summary>
	public List<string>? Sections { get; set; }

	/// <summary>Prose of this report only, after that of the file.</summary>
	public List<ProseSection>? Prose { get; set; }

	/// <summary>Requirements of other RFCs that the report lists as well.</summary>
	public List<RelatedView>? Related { get; set; }
}

/// <summary>Requirements of other RFCs listed in a report, such as the RFC 9147 rules that a part of RFC 9846 relies on.</summary>
internal sealed class RelatedView
{
	public required string Heading { get; set; }

	/// <summary>Markdown lines before the table.</summary>
	[JsonConverter(typeof(TextConverter))]
	public List<string>? Intro { get; set; }

	public List<string> Ids { get; set; } = [];

	/// <summary>Notes on some of the requirements, which the report adds to their notes in this view only.</summary>
	public List<RelatedNote>? Notes { get; set; }
}

/// <summary>A note on a requirement of a related view: how it relates to the report that lists it, such as the requirements of the RFC it matches.</summary>
internal sealed class RelatedNote
{
	/// <summary>One of the IDs of the view.</summary>
	public required string Id { get; set; }

	[JsonConverter(typeof(TextConverter))]
	public required List<string> Note { get; set; }
}

/// <summary>A section of hand-written Markdown in a report.</summary>
internal sealed class ProseSection
{
	/// <summary>The heading; none continues the text under the title or the previous heading.</summary>
	public string? Heading { get; set; }

	/// <summary>
	/// Places the prose right before the requirements of this section, which splits the table there; none of <see cref="Section"/>, <see cref="BeforeConventions"/> and <see cref="AtEnd"/> places it before the summary.
	/// </summary>
	public string? Section { get; set; }

	/// <summary>Places the prose before the table of conventions, as its heading (which replaces "Conventions") and introduction.</summary>
	public bool? BeforeConventions { get; set; }

	/// <summary>Places the prose after the tables.</summary>
	public bool? AtEnd { get; set; }

	/// <summary>Markdown lines, joined with line breaks.</summary>
	[JsonConverter(typeof(TextConverter))]
	public List<string> Body { get; set; } = [];
}
