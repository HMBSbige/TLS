using RfcTrace.Anchors;
using RfcTrace.Model;
using RfcTrace.Text;

namespace RfcTrace.Reporting;

/// <summary>A report: a requirement file or part of one.</summary>
/// <param name="File">The requirement file, which the report is all or part of.</param>
/// <param name="Name">The name of its Markdown file without .md: rfcNNNN, or the name of the part.</param>
/// <param name="Title">Its heading: RFC NNNN and the title of the RFC, or RFC NNNN and the title of the part.</param>
/// <param name="Part">The part as the file declares it, or null for the single report of a file without parts.</param>
internal sealed record ReportDefinition(LoadedFile File, string Name, string Title, ReportPart? Part)
{
	public IReadOnlyList<ProseSection> Prose => [.. File.Content.Prose ?? [], .. Part?.Prose ?? []];

	public IReadOnlyList<RelatedView> Related => Part?.Related ?? [];
}

internal static class ReportLayout
{
	/// <summary>The reports of a file: one per part, or a single one named rfcNNNN.</summary>
	public static List<ReportDefinition> GetReports(LoadedFile file)
	{
		RequirementFile content = file.Content;
		if (content.Reports is not { Count: > 0 } parts)
		{
			return [new ReportDefinition(file, content.Rfc.FileStem, $"{content.Rfc.Display}: {content.Title}", null)];
		}

		return [.. parts.Select(part => new ReportDefinition(file, part.Name, $"{content.Rfc.Display} {part.Title}", part))];
	}

	/// <summary>The section of its own RFC that places a requirement in a report: the first of its sections in that RFC, else that of its ID.</summary>
	public static string? GetPlacingSection(Requirement requirement, DocumentId rfc)
	{
		foreach (string text in requirement.Sections)
		{
			if (SectionRef.Parse(text) is SectionRef section && section.RfcOr(rfc) == rfc)
			{
				return section.Section;
			}
		}

		return RequirementId.Parse(requirement.Id)?.Section;
	}

	/// <summary>The report of a requirement among those of its file: the first part whose sections have it, or null for none.</summary>
	public static ReportDefinition? Place(IReadOnlyList<ReportDefinition> reports, Requirement requirement)
	{
		if (reports is [{ Part: null } single])
		{
			return single;
		}

		string? section = GetPlacingSection(requirement, reports[0].File.Content.Rfc);
		foreach (ReportDefinition report in reports)
		{
			if (report.Part?.Sections is not { Count: > 0 } ranges || section is not null && Sections.InAnyRange(section, ranges.Where(Sections.IsRange)))
			{
				return report;
			}
		}

		return null;
	}
}
