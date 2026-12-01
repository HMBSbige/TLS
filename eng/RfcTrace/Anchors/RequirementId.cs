using System.Globalization;
using System.Text.RegularExpressions;

namespace RfcTrace.Anchors;

/// <summary>The parts of a requirement ID: 9147-5.5-5, 9147-5.1-C4, 7250-C1 or 9847-D1.</summary>
/// <remarks>Shared with the analyzer, as <see cref="Anchor"/> is.</remarks>
internal sealed class RequirementId
{
	/// <summary>
	/// Matches a numbered section or an appendix, including subsections such as 4.2.1 and A.1.
	/// No RFC has a hundred sections, so the first number has at most two digits, which keeps years and port numbers out.
	/// </summary>
	public const string SectionNumber = @"(?:\d{1,2}(?:\.\d+)*|[A-Z](?:\.\d+)*)";

	/// <summary>Matches <see cref="SectionNumber"/> where no letter, digit or underscore follows it.</summary>
	public const string SectionPattern = SectionNumber + @"(?![\w])";

	private static readonly Regex Pattern = new(@"^(?<rfc>\d{4,5})-(?:(?<section>" + SectionNumber + @")-(?<c>C)?(?<number>\d+)|(?<letter>[CD])(?<number>\d+))$", RegexOptions.CultureInvariant);

	private RequirementId(int rfc, string? section, char? letter)
	{
		Rfc = rfc;
		Section = section;
		Letter = letter;
	}

	public int Rfc { get; }

	/// <summary>The section the ID names, or none for RFC-C1 and RFC-D1.</summary>
	public string? Section { get; }

	/// <summary>C for a convention (9147-5.1-C4, 7250-C1), D for an item of an attached table (9847-D1), or none.</summary>
	public char? Letter { get; }

	/// <summary>Parses an ID, or returns null when it is not written RFC-section-number, RFC-section-Cnumber, RFC-Cnumber or RFC-Dnumber.</summary>
	public static RequirementId? Parse(string text)
	{
		Match match = Pattern.Match(text);
		if (!match.Success)
		{
			return null;
		}

		Group section = match.Groups["section"];
		Group letter = match.Groups["letter"];
		char? mark = letter.Success ? letter.Value[0] : match.Groups["c"].Success ? 'C' : null;
		return new RequirementId(int.Parse(match.Groups["rfc"].Value, CultureInfo.InvariantCulture), section.Success ? section.Value : null, mark);
	}
}
