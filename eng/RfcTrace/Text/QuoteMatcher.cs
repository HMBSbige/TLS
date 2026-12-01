using System.Collections.Concurrent;
using System.Text.RegularExpressions;

namespace RfcTrace.Text;

/// <summary>Finds a quote in the text of an RFC.</summary>
/// <remarks>
/// A quote is the original text, optionally in "".
/// The omission markers ..., …, [...] and […] separate fragments that must appear in order.
/// Other square brackets are the RFC's own ([RFC5226], [early_]exporter_secret).
/// Whitespace, a line break after - or /, and curly against straight quotes do not count (<see cref="RfcText.Normalize"/>).
/// A quote has no Chinese text or full-width punctuation.
/// </remarks>
internal static partial class QuoteMatcher
{
	public static bool HasCjk(string text)
	{
		return Cjk.IsMatch(text);
	}

	/// <summary>Whether a quote has text outside its omission markers and quotation marks; one without is nowhere.</summary>
	public static bool HasText(string quote)
	{
		return ToPattern(Unwrap(quote)) is not null;
	}

	/// <summary>Whether a quote is in a text normalized by <see cref="RfcText.Normalize"/>.</summary>
	public static bool IsIn(string quote, string text)
	{
		string normalized = Unwrap(quote);
		return ToPattern(normalized) is { } pattern && (text.Contains(normalized, StringComparison.Ordinal) || pattern.IsMatch(text));
	}

	/// <summary>Returns half-open spans of matched fragments for non-overlapping occurrences in text normalized by <see cref="RfcText.Normalize"/>.</summary>
	/// <remarks>
	/// Of the occurrences that end at the same place, the one that starts last is taken: "A ... B" in "A x A y B" is the second A and the B, not the first A, which may belong to another sentence.
	/// </remarks>
	public static List<(int Start, int End)> Find(string quote, string text)
	{
		string normalized = Unwrap(quote);
		List<(int Start, int End)> spans = [];
		if (ToPattern(normalized) is not { } pattern)
		{
			return spans;
		}

		for (Match match = pattern.Match(text); match.Success; match = pattern.Match(text, match.Index + Math.Max(match.Length, 1)))
		{
			for (Match tighter = pattern.Match(text, match.Index + 1); tighter.Success && tighter.Index + tighter.Length == match.Index + match.Length; tighter = pattern.Match(text, tighter.Index + 1))
			{
				match = tighter;
			}

			for (int group = 1; group < match.Groups.Count; ++group)
			{
				Group part = match.Groups[group];
				spans.Add((part.Index, part.Index + part.Length));
			}
		}

		if (spans.Count is 0)
		{
			for (int index = text.IndexOf(normalized, StringComparison.Ordinal); index >= 0 && normalized.Length > 0; index = text.IndexOf(normalized, index + normalized.Length, StringComparison.Ordinal))
			{
				spans.Add((index, index + normalized.Length));
			}
		}

		return spans;
	}

	private static string Unwrap(string quote)
	{
		string normalized = RfcText.Normalize(quote);
		Match wrapped = Wrapped.Match(normalized);
		return wrapped.Success ? wrapped.Groups["q"].Value : normalized;
	}

	/// <summary>The parts between omissions, each a group, joined by the shortest run of anything; null without any part.</summary>
	/// <remarks>
	/// Kept per quote, as check matches the quotes of the exclusions in every section in scope and a misplaced quote in every section.
	/// An empty pattern would match everywhere, the end of the text included, past which <see cref="Find"/> would then search.
	/// </remarks>
	private static Regex? ToPattern(string quote)
	{
		return Patterns.GetOrAdd(quote, static quote =>
		{
			List<string> parts = [.. Omission.Split(quote).Select(part => part.Trim('"', ' ')).Where(part => part.Length > 0).Select(part => "(" + Regex.Escape(part) + ")")];
			return parts.Count is 0 ? null : new Regex(string.Join(".*?", parts), RegexOptions.Singleline | RegexOptions.CultureInvariant);
		});
	}

	private static readonly ConcurrentDictionary<string, Regex?> Patterns = new(StringComparer.Ordinal);

	[GeneratedRegex(@"[\p{IsCJKUnifiedIdeographs}\p{IsCJKSymbolsandPunctuation}\p{IsHalfwidthandFullwidthForms}]")]
	private static partial Regex Cjk { get; }

	[GeneratedRegex("^\"(?<q>[^\"]*)\"$")]
	private static partial Regex Wrapped { get; }

	[GeneratedRegex(@"\s*(?:\[(?:\.\.\.|…)\]|\.\.\.|…)\s*")]
	private static partial Regex Omission { get; }
}
