using System.Text;
using System.Text.RegularExpressions;

namespace RfcTrace.Text;

/// <summary>Why a sentence with a BCP 14 keyword needs no requirement, whatever the scope says.</summary>
internal enum SentenceExclusion
{
	None,

	/// <summary>In a figure: a structure, a message flow, a diagram of bits.</summary>
	Figure,

	/// <summary>In a table of an IANA section: a section whose heading, or that of a section it is in, has IANA.</summary>
	IanaTable,

	/// <summary>The BCP 14 boilerplate, which says how the keywords are to be read.</summary>
	Boilerplate
}

/// <summary>A BCP 14 keyword at [<paramref name="Start"/>, <see cref="End"/>) of the text of its section: MUST NOT, SHOULD and so on.</summary>
internal readonly record struct Keyword(string Value, int Start)
{
	public int End => Start + Value.Length;
}

/// <summary>A sentence with BCP 14 keywords, at [<paramref name="Start"/>, <paramref name="End"/>) of the text of its section.</summary>
/// <remarks>
/// <paramref name="Keywords"/> are in the order of the sentence.
/// <paramref name="Lowercase"/> tells whether the keywords are must, should or shall in lowercase, which count only in an RFC that cites RFC 2119 alone (<see cref="NormativeText.CountsLowercase"/>).
/// </remarks>
internal sealed record KeywordSentence(string Section, int Start, int End, string Text, IReadOnlyList<Keyword> Keywords, SentenceExclusion Exclusion, bool Lowercase = false);

/// <summary>A section: its text, normalized as quotes are, and its sentences with BCP 14 keywords.</summary>
internal sealed record NormativeSection(string Section, string Text, IReadOnlyList<KeywordSentence> Sentences);

/// <summary>The text of an RFC split into sections, paragraphs and sentences, with the sentences that have BCP 14 keywords.</summary>
/// <remarks>
/// <para>
/// Keywords are the BCP 14 words in capitals (MUST, MUST NOT, REQUIRED, SHALL, SHALL NOT, SHOULD, SHOULD NOT, RECOMMENDED, NOT RECOMMENDED, MAY, OPTIONAL) as whole words; lowercase ones are not keywords (RFC 8174), except some in an older RFC, as below.
/// For the RFCs with a v3 XML source, these are the words that the XML marks with &lt;bcp14&gt;, apart from table cells, so the plain text serves every RFC alike.
/// </para>
/// <para>
/// A page break is left out with the blank lines around it; the paragraph before it goes on after it unless its last line ends with . or :, or the next line is indented differently.
/// A paragraph is a run of lines without a blank one; a line that starts a list item (-, *, +, o or 1. followed by two spaces, or (a) followed by a space) starts a new one.
/// A paragraph with a line of a table (| a | b |, +---+---+, columns underlined with ---) is a table; one with a line of a figure (struct {, } Name;, opaque or uintN fields, ASN.1 ::=, arrows such as ----> or &lt;---, a diagram of bits +-+-+) is a figure.
/// Figures and the tables of IANA sections are left out (<see cref="SentenceExclusion"/>); other tables are text, such as the certificate rules of RFC 8422, Section 5.3, with a paragraph for each run of lines between two borders.
/// Sentences end at . ! or ? (and closing quotes or brackets) followed by space and a capital or digit, which an opening quote or bracket may precede, except after e.g., i.e., cf., vs., et al., Fig., Sec. and No.; a paragraph always ends one.
/// The boilerplate is a sentence that has "key words" and names BCP 14 or RFC 2119, or says they "are to be interpreted as described in" a reference.
/// </para>
/// <para>
/// An RFC whose boilerplate cites RFC 2119 alone, written before RFC 8174 said that only capitals count, may mean the words in lowercase as keywords too, since RFC 2119 says only that they "are often capitalized".
/// RFC 6347, Section 4.2.4, for one, says that the messages of a flight "should be viewed as monolithic for the purpose of timeout and retransmission".
/// In such an RFC, a sentence without keywords that has must, should or shall in lowercase (with not after it, as must not) is a sentence with keywords as well, marked <see cref="KeywordSentence.Lowercase"/>; one with keywords has only those.
/// May and optional in lowercase are left out, since they only permit, and so are required and recommended, which are mostly plain adjectives there ("as many bytes as required", "a recommended ticket format").
/// An RFC without the boilerplate does not use BCP 14, so its lowercase words do not count either.
/// </para>
/// <para>
/// The text of a section is the text of its paragraphs, each normalized by <see cref="RfcText.Normalize"/>, joined with a space; it is the text of <see cref="RfcText.GetSection"/> except that a line break after - or / is not joined across paragraphs.
/// </para>
/// </remarks>
internal sealed partial class NormativeText
{
	private readonly Dictionary<string, NormativeSection> _sections;

	private NormativeText(List<NormativeSection> order, bool countsLowercase)
	{
		Sections = order;
		CountsLowercase = countsLowercase;
		_sections = order.ToDictionary(section => section.Section, StringComparer.Ordinal);
	}

	/// <summary>The sections in the order of the text.</summary>
	public IReadOnlyList<NormativeSection> Sections { get; }

	/// <summary>Whether the boilerplate cites RFC 2119 alone, naming neither RFC 8174 nor "all capitals", so that must, should and shall count in lowercase too.</summary>
	public bool CountsLowercase { get; }

	public NormativeSection? Get(string section)
	{
		return _sections.GetValueOrDefault(section);
	}

	public static NormativeText Parse(string text)
	{
		List<string> order = [];
		Dictionary<string, string> headings = new(StringComparer.Ordinal);
		Dictionary<string, List<List<string>>> blocks = new(StringComparer.Ordinal);
		List<List<string>>? current = null;
		List<string> block = [];
		foreach (string line in RemovePageBreaks(text))
		{
			if (RfcText.GetHeading(line) is string heading)
			{
				Flush();
				if (!blocks.TryGetValue(heading, out current))
				{
					current = [];
					blocks.Add(heading, current);
					headings.Add(heading, line);
					order.Add(heading);
				}

				current.Add([line]);
				continue;
			}

			if (string.IsNullOrWhiteSpace(line))
			{
				Flush();
			}
			else
			{
				block.Add(line);
			}
		}

		Flush();
		List<NormativeSection> built = [.. order.Select(section => Build(section, blocks[section], IsIana(section)))];
		List<KeywordSentence> boilerplate = [.. built.SelectMany(section => section.Sentences).Where(sentence => sentence.Exclusion is SentenceExclusion.Boilerplate)];
		bool countsLowercase = boilerplate.Count > 0 && !boilerplate.Any(sentence => CapitalsOnly.IsMatch(sentence.Text));
		return new NormativeText(countsLowercase ? built : [.. built.Select(section => section with { Sentences = [.. section.Sentences.Where(sentence => !sentence.Lowercase)] })], countsLowercase);

		bool IsIana(string section)
		{
			string[] parts = section.Split('.');
			return Enumerable.Range(1, parts.Length).Any(length => headings.GetValueOrDefault(string.Join('.', parts[..length]))?.Contains("IANA", StringComparison.Ordinal) is true);
		}

		void Flush()
		{
			if (block.Count > 0)
			{
				current?.Add(block);
				block = [];
			}
		}
	}

	/// <summary>The keywords of a text, in order, at their offsets plus <paramref name="offset"/>.</summary>
	public static List<Keyword> FindKeywords(string text, int offset = 0)
	{
		return [.. KeywordPattern.Matches(text).Select(match => new Keyword(match.Value, offset + match.Index))];
	}

	private static NormativeSection Build(string section, List<List<string>> blocks, bool iana)
	{
		StringBuilder text = new();
		List<KeywordSentence> sentences = [];
		foreach (List<string> block in blocks)
		{
			(SentenceExclusion kind, List<List<string>> items) = Classify(block) switch
			{
				BlockKind.Figure => (SentenceExclusion.Figure, [block]),
				BlockKind.Table when iana => (SentenceExclusion.IanaTable, [block]),
				BlockKind.Table => (SentenceExclusion.None, SplitRows(block)),
				_ => (SentenceExclusion.None, SplitItems(block))
			};
			foreach (List<string> item in items)
			{
				string itemText = RfcText.Normalize(string.Join('\n', item.Select(RfcText.RemoveBars)));
				if (itemText.Length is 0)
				{
					continue;
				}

				if (text.Length > 0)
				{
					text.Append(' ');
				}

				int offset = text.Length;
				text.Append(itemText);
				// Normalizing joins a - to the word after it, as a line break after a hyphen.
				int start = ListItem.IsMatch(item[0]) ? NormalizedMarker.Match(itemText).Length : 0;
				foreach ((int from, int to) in SplitSentences(itemText, start))
				{
					string sentence = itemText[from..to];
					List<Keyword> keywords = FindKeywords(sentence, offset + from);
					bool lowercase = keywords.Count is 0;
					if (lowercase)
					{
						keywords = [.. LowercaseKeywordPattern.Matches(sentence).Select(match => new Keyword(match.Value, offset + from + match.Index))];
					}

					if (keywords.Count is 0)
					{
						continue;
					}

					SentenceExclusion exclusion = kind is not SentenceExclusion.None ? kind : IsBoilerplate(sentence) ? SentenceExclusion.Boilerplate : SentenceExclusion.None;
					sentences.Add(new KeywordSentence(section, offset + from, offset + to, sentence, keywords, exclusion, lowercase));
				}
			}
		}

		return new NormativeSection(section, text.ToString(), sentences);
	}

	/// <summary>The lines without page footers and headers, and without the blank lines around them unless a paragraph ends there.</summary>
	private static List<string> RemovePageBreaks(string text)
	{
		List<string> lines = [];
		bool broken = false;
		foreach (string raw in text.ReplaceLineEndings("\n").Split('\n'))
		{
			if (RfcText.IsPageBreak(raw))
			{
				while (lines.Count > 0 && string.IsNullOrWhiteSpace(lines[^1]))
				{
					lines.RemoveAt(lines.Count - 1);
				}

				broken = lines.Count > 0;
				continue;
			}

			string line = raw.Replace("\f", "", StringComparison.Ordinal);
			if (broken)
			{
				if (string.IsNullOrWhiteSpace(line))
				{
					continue;
				}

				broken = false;
				string last = lines[^1];
				if (last.TrimEnd() is [.., '.' or ':'] || Indentation(last) != Indentation(line))
				{
					lines.Add("");
				}
			}

			lines.Add(line);
		}

		return lines;
	}

	private static int Indentation(string line)
	{
		return line.Length - line.TrimStart().Length;
	}

	private static BlockKind Classify(List<string> block)
	{
		return block.Any(FigureLine.IsMatch) ? BlockKind.Figure : block.Any(TableLine.IsMatch) ? BlockKind.Table : BlockKind.Prose;
	}

	/// <summary>Splits a table at its borders, each border a paragraph of its own.</summary>
	private static List<List<string>> SplitRows(List<string> block)
	{
		List<List<string>> rows = [];
		foreach (string line in block)
		{
			if (TableBorder.IsMatch(line) || rows.Count is 0 || TableBorder.IsMatch(rows[^1][^1]))
			{
				rows.Add([line]);
			}
			else
			{
				rows[^1].Add(line);
			}
		}

		return rows;
	}

	/// <summary>Splits a paragraph at the lines that start a list item.</summary>
	private static List<List<string>> SplitItems(List<string> block)
	{
		List<List<string>> items = [[block[0]]];
		foreach (string line in block.Skip(1))
		{
			if (ListItem.IsMatch(line))
			{
				items.Add([line]);
			}
			else
			{
				items[^1].Add(line);
			}
		}

		return items;
	}

	private static IEnumerable<(int From, int To)> SplitSentences(string text, int start)
	{
		foreach (Match end in SentenceEnd.Matches(text, start))
		{
			Match word = WordBefore.Match(text, 0, end.Index);
			if (word.Success && Abbreviations.Contains(word.Value))
			{
				continue;
			}

			int to = end.Index + end.Groups["mark"].Length;
			yield return (start, to);
			start = end.Index + end.Length;
		}

		if (start < text.Length)
		{
			yield return (start, text.Length);
		}
	}

	private static bool IsBoilerplate(string sentence)
	{
		return sentence.Contains("key words", StringComparison.OrdinalIgnoreCase) && BoilerplateReference.IsMatch(sentence);
	}

	private static readonly HashSet<string> Abbreviations = new(StringComparer.Ordinal) { "e.g", "i.e", "cf", "vs", "al", "Fig", "Sec", "No" };

	[GeneratedRegex(@"\b(?:MUST NOT|MUST|SHALL NOT|SHALL|SHOULD NOT|SHOULD|NOT RECOMMENDED|RECOMMENDED|REQUIRED|MAY|OPTIONAL)\b")]
	private static partial Regex KeywordPattern { get; }

	[GeneratedRegex(@"\b(?:must not|must|shall not|shall|should not|should)\b")]
	private static partial Regex LowercaseKeywordPattern { get; }

	/// <summary>The boilerplate of RFC 8174, which cites it and says that the words count "when, and only when, they appear in all capitals".</summary>
	[GeneratedRegex(@"RFC\s?8174|all capitals")]
	private static partial Regex CapitalsOnly { get; }

	[GeneratedRegex(@"^\s*(?:[-*o+]\s{2,}|\d{1,2}\.\s{2,}|\([a-z0-9]{1,3}\)\s+)\S")]
	private static partial Regex ListItem { get; }

	[GeneratedRegex(@"^\s*\+(?:[-=]{3,}\+)+\s*$")]
	private static partial Regex TableBorder { get; }

	[GeneratedRegex(@"^(?:[-*+o]|\d{1,2}\.|\([a-z0-9]{1,3}\))\s?")]
	private static partial Regex NormalizedMarker { get; }

	/// <summary>A row of a table with bars, a border of one with + at the joins, or two or more columns underlined with dashes.</summary>
	[GeneratedRegex(@"^\s*(?:\|.*\|\s*|\+(?:[-=]{3,}\+)+\s*|-{3,}(?:\s+-{3,})+\s*)$")]
	private static partial Regex TableLine { get; }

	[GeneratedRegex(@"^\s*(?:struct\s*\{|enum\s*\{|select\s*\(|case\s+\w+\s*:|\}\s*\w*\s*;|opaque\s+\w|uint(?:8|16|24|32|64)\s+\w)|::=|-{3,}>|<-{3,}|\+(?:-\+){2,}")]
	private static partial Regex FigureLine { get; }

	[GeneratedRegex(@"(?<mark>[.!?][""')\]]*)\s+(?=[""'(\[]?[A-Z0-9])")]
	private static partial Regex SentenceEnd { get; }

	[GeneratedRegex(@"[\w.]+$")]
	private static partial Regex WordBefore { get; }

	[GeneratedRegex(@"BCP\s?14|RFC\s?2119|are to be interpreted as described in")]
	private static partial Regex BoilerplateReference { get; }

	private enum BlockKind
	{
		Prose,
		Table,
		Figure
	}
}
