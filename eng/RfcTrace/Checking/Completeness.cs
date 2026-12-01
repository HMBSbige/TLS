using RfcTrace.Model;
using RfcTrace.Text;

namespace RfcTrace.Checking;

/// <summary>What the completeness check finds for the scope of a requirement file.</summary>
/// <param name="Uncovered">Sentences with at least one uncovered keyword, in source order.</param>
/// <param name="UnknownSections">The sections that the scope names and the RFC does not have.</param>
/// <param name="UnmatchedQuotes">The quotes of the exclusions that no section in scope has.</param>
internal sealed record CompletenessResult(List<KeywordSentence> Uncovered, List<string> UnknownSections, List<string> UnmatchedQuotes);

/// <summary>Finds the sentences with BCP 14 keywords in the scope of a requirement file that no requirement covers.</summary>
/// <remarks>
/// <para>
/// The keywords are those of <see cref="NormativeText"/>: in an RFC whose boilerplate cites RFC 2119 alone, also lowercase must, should and shall in sentences without uppercase keywords (<see cref="NormativeText.CountsLowercase"/>).
/// </para>
/// <para>
/// A section is in scope when a range of <see cref="Scope.Include"/> has it and no section of <see cref="Scope.Exclude"/> does; the end of a range has its subsections, so 1-14 has 14.3 and 4.2 has 4.2.1.
/// </para>
/// <para>
/// Every keyword in a covered sentence falls within a matched quote or exclusion.
/// Different requirements can cover different keywords in one sentence, and one quote can span several sentences.
/// Only the matched parts of each non-overlapping occurrence cover keywords.
/// The quotes counted are those of requirements in any file that name a section of this RFC (4.2.1 in its own file, rfc9846#4.2.1 in another), matched in that section.
/// The quotes of the exclusions take keywords out in the same way, in any section in scope.
/// Figures, IANA tables and BCP 14 boilerplate are excluded (<see cref="SentenceExclusion"/>).
/// </para>
/// </remarks>
internal static class Completeness
{
	public static CompletenessResult Find(RfcText text, Scope scope, IEnumerable<LocatedRequirement> requirements)
	{
		NormativeText normative = text.Normative;
		List<string> excludedSections = [.. (scope.Exclude ?? []).SelectMany(exclusion => exclusion.Sections ?? [])];
		List<string> unknown = [];
		foreach (string range in scope.Include.Concat(excludedSections).Where(Sections.IsRange))
		{
			unknown.AddRange(range.Split('-').Where(section => normative.Get(section) is null));
		}

		List<NormativeSection> inScope = [.. normative.Sections.Where(section => Sections.InAnyRange(section.Section, scope.Include) && !Sections.InAnyRange(section.Section, excludedSections))];
		Dictionary<string, List<(int Start, int End)>> covered = new(StringComparer.Ordinal);
		foreach (LocatedRequirement located in requirements)
		{
			if (located.Requirement.Quote is not string quote)
			{
				continue;
			}

			foreach (string section in located.SectionsIn(text.Number))
			{
				if (normative.Get(section) is NormativeSection target)
				{
					covered.GetOrAdd(target.Section).AddRange(QuoteMatcher.Find(quote, target.Text));
				}
			}
		}

		List<string> unmatched = [];
		foreach (string quote in (scope.Exclude ?? []).SelectMany(exclusion => exclusion.Quotes ?? []))
		{
			bool found = false;
			foreach (NormativeSection section in inScope)
			{
				List<(int Start, int End)> spans = QuoteMatcher.Find(quote, section.Text);
				found |= spans.Count > 0;
				covered.GetOrAdd(section.Section).AddRange(spans);
			}

			if (!found)
			{
				unmatched.Add(quote);
			}
		}

		List<KeywordSentence> uncovered = [];
		foreach (NormativeSection section in inScope)
		{
			List<(int Start, int End)> spans = covered.GetValueOrDefault(section.Section) ?? [];
			uncovered.AddRange(section.Sentences.Where(sentence => sentence.Exclusion is SentenceExclusion.None && !sentence.Keywords.All(keyword => spans.Any(span => span.Start <= keyword.Start && keyword.End <= span.End))));
		}

		return new CompletenessResult(uncovered, [.. unknown.Distinct(StringComparer.Ordinal)], unmatched);
	}
}
