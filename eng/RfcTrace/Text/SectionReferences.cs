using RfcTrace.Anchors;
using System.Globalization;
using System.Text.RegularExpressions;

namespace RfcTrace.Text;

internal readonly record struct SectionReference(DocumentId Rfc, string Section);

/// <summary>Finds the references to sections of RFCs in text, written in Chinese or in English.</summary>
/// <remarks>
/// <para>
/// A section is written §4.2, 附录 A.1 or 第 4.2 节; or Section 4.2, Sections 4 and 5, Sections 4.1, 4.2 and 4.3, Section 4 to 6, Appendix A, Appendices A and B.
/// After RFC NNNN, the sections that follow with only a connector between them refer to that RFC (RFC 9846 §4.7.1、§4.3.11; RFC 9147, Sections 4 and 5).
/// Section 4.2 of RFC 8446 names its RFC, and Section 4.2 of anything else (of this document, of FIPS 203) names none.
/// </para>
/// <para>
/// Outside a chain, a section refers to the default RFC, if there is one, unless a name stands right before it: TLS 1.3 §4.1.4, FIPS 203 §7.2, TLS 1.3 Section 4.1.4, [TLS13] Section 4.
/// For text without a default RFC, only RFC NNNN opens a reference.
/// </para>
/// </remarks>
internal static partial class SectionReferences
{
	public static List<SectionReference> Find(string text, DocumentId? defaultRfc)
	{
		List<SectionReference> references = [];
		DocumentId? current = null;
		int end = 0;
		foreach (Match match in Reference.Matches(text))
		{
			string gap = text[end..match.Index];
			end = match.Index + match.Length;
			if (match.Groups["rfc"].Success)
			{
				current = int.Parse(match.Groups["number"].Value, CultureInfo.InvariantCulture);
				continue;
			}

			bool english = match.Groups["english"].Success;
			DocumentId? rfc = match.Groups["of"].Success ? int.Parse(match.Groups["of"].Value, CultureInfo.InvariantCulture)
				: match.Groups["ofOther"].Success ? null
				: current is not null && Connector.IsMatch(gap) ? current
				: (english ? NameBeforeEnglish : NameBefore).IsMatch(gap) ? null
				: defaultRfc;
			current = rfc;
			if (rfc is not DocumentId number)
			{
				continue;
			}

			foreach (Capture capture in match.Groups["s"].Captures)
			{
				references.Add(new SectionReference(number, capture.Value));
			}
		}

		return references;
	}

	private const string Section = RequirementId.SectionPattern;

	[GeneratedRegex(@"(?<rfc>RFC ?(?<number>\d{4,5}))"
		+ @"|§\s?(?<s>" + Section + @")|附录\s?(?<s>" + Section + @")|第\s?(?<s>\d+(?:\.\d+)*)\s?节"
		+ @"|(?<english>(?:Sections?|Appendix|Appendices)\s(?<s>" + Section + @")(?:(?:,\s(?:and\s)?|\s(?:and|to|or)\s)(?:Appendix\s|Section\s)?(?<s>" + Section + @"))*)"
		+ @"(?:\s+of\s+(?:\[?RFC ?(?<of>\d{4,5})\]?|(?<ofOther>\S)))?")]
	private static partial Regex Reference { get; }

	[GeneratedRegex(@"^\s*(?:[,、]|和|与|及|或|至|到|–|—|-|and|or|to)?\s*$")]
	private static partial Regex Connector { get; }

	/// <summary>A § or 附录 right after another name (TLS 1.3 §4.1.4, FIPS 203 §7.2) is not of the default RFC.</summary>
	[GeneratedRegex(@"[A-Za-z0-9\]]\s?$")]
	private static partial Regex NameBefore { get; }

	/// <summary>In English a word always stands before Section, so only a version, a closing bracket or an acronym before it (TLS 1.3, [TLS13], TLS) is a name.</summary>
	[GeneratedRegex(@"(?:[0-9\]]|\b[A-Z][A-Z0-9]+)\s?$")]
	private static partial Regex NameBeforeEnglish { get; }
}
