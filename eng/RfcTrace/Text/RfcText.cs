using RfcTrace.Anchors;
using System.Text;
using System.Text.RegularExpressions;

namespace RfcTrace.Text;

/// <summary>The text of an RFC split into sections, each normalized for matching quotes (<see cref="Normalize"/>).</summary>
/// <remarks>
/// A section runs from its heading ("4.2.1. Title", "Appendix A. Title", "A.1. Title", starting in the first column) to the next heading.
/// Page footers ([Page N]) and headers (RFC NNNN at the start of a line), form feeds, and the bars of tables and of quoted text (|  text) are left out; the text before the first heading belongs to no section.
/// </remarks>
internal sealed partial class RfcText
{
	private readonly Dictionary<string, string> _sections;

	private readonly Lazy<NormativeText> _normative;

	private RfcText(DocumentId number, List<string> order, Dictionary<string, string> sections, string text)
	{
		Number = number;
		Sections = order;
		this._sections = sections;
		_normative = new Lazy<NormativeText>(() => NormativeText.Parse(text));
	}

	public DocumentId Number { get; }

	/// <summary>The sections in the order of the text: "1", "4.2.1", "A", "A.1".</summary>
	public IReadOnlyList<string> Sections { get; }

	/// <summary>The sentences with BCP 14 keywords, for the completeness check and extract.</summary>
	public NormativeText Normative => _normative.Value;

	public bool HasSection(string section)
	{
		return _sections.ContainsKey(section);
	}

	/// <summary>The normalized text of a section, heading included.</summary>
	public string? GetSection(string section)
	{
		return _sections.GetValueOrDefault(section);
	}

	public static RfcText Parse(DocumentId number, string text)
	{
		List<string> order = [];
		Dictionary<string, StringBuilder> builders = new(StringComparer.Ordinal);
		StringBuilder? current = null;
		using StringReader reader = new(text);
		while (reader.ReadLine() is string raw)
		{
			if (IsPageBreak(raw))
			{
				continue;
			}

			string line = raw.Replace("\f", "", StringComparison.Ordinal);
			if (GetHeading(line) is string section && !builders.TryGetValue(section, out current))
			{
				current = new StringBuilder();
				builders.Add(section, current);
				order.Add(section);
			}

			current?.AppendLine(RemoveBars(line));
		}

		return new RfcText(number, order, builders.ToDictionary(pair => pair.Key, pair => Normalize(pair.Value.ToString()), StringComparer.Ordinal), text);
	}

	internal static bool IsPageBreak(string line)
	{
		return PageFooter.IsMatch(line) || PageHeader.IsMatch(line);
	}

	/// <summary>The section that a line starts, if it is a heading.</summary>
	internal static string? GetHeading(string line)
	{
		Match heading = Heading.Match(line);
		return heading.Success ? heading.Groups["n"].Value : null;
	}

	/// <summary>A line without the bars of tables and of the block quotes of v3-format RFCs (|  text), which are not text.</summary>
	internal static string RemoveBars(string line)
	{
		return InnerBar.Replace(OuterBar.Replace(line, " "), " ");
	}

	/// <summary>
	/// The text that quotes are matched in: straight quotes for curly ones, a line break after a hyphen or slash joined (pre-\n   shared, hash/\n signature), whitespace collapsed.
	/// </summary>
	public static string Normalize(string text)
	{
		string straight = text.Replace('“', '"').Replace('”', '"').Replace('‘', '\'').Replace('’', '\'');
		return Whitespace.Replace(BrokenAfterHyphen.Replace(straight, "$1"), " ").Trim();
	}

	/// <summary>A section heading starts in the first column; other lines there (figures, Authors' Addresses) belong to the section they are in.</summary>
	[GeneratedRegex(@"^(?:Appendix\s+(?<n>[A-Z](?:\.\d+)*)|(?<n>\d+(?:\.\d+)*|[A-Z](?:\.\d+)+))\.?(?:\s+\S|$)")]
	private static partial Regex Heading { get; }

	[GeneratedRegex(@"\[Page \d+\]\s*$", RegexOptions.IgnoreCase)]
	private static partial Regex PageFooter { get; }

	[GeneratedRegex(@"^\f?(?:RFC \d+ |Internet-Draft\s{2,})", RegexOptions.IgnoreCase)]
	private static partial Regex PageHeader { get; }

	[GeneratedRegex(@"^\s*\|\s?|\s\|\s*$")]
	private static partial Regex OuterBar { get; }

	[GeneratedRegex(@"\s\|(?=\s)")]
	private static partial Regex InnerBar { get; }

	[GeneratedRegex(@"([-/])\s+")]
	private static partial Regex BrokenAfterHyphen { get; }

	[GeneratedRegex(@"\s+")]
	private static partial Regex Whitespace { get; }
}
