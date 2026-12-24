using RfcTrace.Anchors;
using System.Globalization;
using System.Text.RegularExpressions;

namespace RfcTrace.Text;

/// <summary>A section a requirement names: "4.2.1", "A.1", "rfc9846#4.3", optionally followed by " table N".</summary>
internal sealed record SectionRef(DocumentId? Rfc, string Section, int? Table)
{
	/// <summary>Parses an element of <see cref="Model.Requirement.Sections"/>, or returns null when it is not written as above.</summary>
	public static SectionRef? Parse(string text)
	{
		Match match = Sections.SectionRefPattern.Match(text);
		if (!match.Success)
		{
			return null;
		}

		Group rfc = match.Groups["rfc"];
		Group table = match.Groups["table"];
		return new SectionRef(rfc.Success ? int.Parse(rfc.Value, CultureInfo.InvariantCulture) : null, match.Groups["section"].Value, table.Success ? int.Parse(table.Value, CultureInfo.InvariantCulture) : null);
	}

	public DocumentId RfcOr(DocumentId defaultRfc)
	{
		return Rfc ?? defaultRfc;
	}
}

/// <summary>The order of sections, and ranges of them: "1-5.7", "5.8-D", "4.2.1".</summary>
internal static partial class Sections
{
	/// <summary>Compares sections in the order of an RFC: numbered sections before appendices, then each part as a number.</summary>
	public static int Compare(string a, string b)
	{
		string[] left = a.Split('.');
		string[] right = b.Split('.');
		for (int i = 0; i < Math.Min(left.Length, right.Length); ++i)
		{
			int order = ComparePart(left[i], right[i]);
			if (order is not 0)
			{
				return order;
			}
		}

		return left.Length.CompareTo(right.Length);
	}

	/// <summary>Whether a section is the other or one of its subsections: 5.7.1 is under 5.7.</summary>
	public static bool IsUnder(string section, string parent)
	{
		return section == parent || section.StartsWith(parent + ".", StringComparison.Ordinal);
	}

	/// <summary>Whether a range is written as a section or as two joined by -.</summary>
	public static bool IsRange(string range)
	{
		return RangePattern.IsMatch(range);
	}

	/// <summary>Whether a section is in a range: "1-5.7" has 1, 3.2 and 5.7.4; "4.2" has 4.2 and its subsections.</summary>
	public static bool InRange(string section, string range)
	{
		int dash = range.IndexOf('-', StringComparison.Ordinal);
		string low = dash < 0 ? range : range[..dash];
		string high = dash < 0 ? range : range[(dash + 1)..];
		return Compare(section, low) >= 0 && (Compare(section, high) <= 0 || IsUnder(section, high));
	}

	public static bool InAnyRange(string section, IEnumerable<string> ranges)
	{
		return ranges.Any(range => InRange(section, range));
	}

	/// <summary>A section for people: §4.2.1, or Appendix A.1.</summary>
	public static string Format(string section)
	{
		return char.IsAsciiLetter(section[0]) ? "Appendix " + section : "§" + section;
	}

	private static int ComparePart(string a, string b)
	{
		bool aNumber = int.TryParse(a, NumberStyles.None, CultureInfo.InvariantCulture, out int x);
		bool bNumber = int.TryParse(b, NumberStyles.None, CultureInfo.InvariantCulture, out int y);
		return (aNumber, bNumber) switch
		{
			(true, true) => x.CompareTo(y),
			(true, _) => -1,
			(_, true) => 1,
			_ => string.CompareOrdinal(a, b)
		};
	}

	[GeneratedRegex(@"^(?:rfc(?<rfc>\d{4,5})#)?(?<section>" + RequirementId.SectionNumber + @")(?: table (?<table>\d{1,3}))?$")]
	internal static partial Regex SectionRefPattern { get; }

	[GeneratedRegex(@"^" + RequirementId.SectionPattern + @"(?:-" + RequirementId.SectionPattern + ")?$")]
	private static partial Regex RangePattern { get; }
}
