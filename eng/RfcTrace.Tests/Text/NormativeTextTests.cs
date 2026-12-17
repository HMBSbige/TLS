using RfcTrace.Text;

namespace RfcTrace.Tests.Text;

public class NormativeTextTests
{
	internal const string Rfc9998 = """
		RFC 9998                     Test Protocol                 November 2026


		                             Test Protocol

		Abstract

		   This document MUST NOT be read before the first section.

		1.  Introduction

		   The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT",
		   "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and
		   "OPTIONAL" in this document are to be interpreted as described in
		   BCP 14 [RFC2119] [RFC8174] when, and only when, they appear in all
		   capitals, as shown here.

		2.  Protocol

		   Clients MUST send a hello (e.g. Hello) first.  Servers SHOULD reply
		   and MAY add data.  Nothing here is required.

		   Rules for records:

		   -  Records MUST NOT be empty.

		   -  Records SHOULD be padded, and lengths MUST be checked
		      before use.

		         struct {
		             opaque data<0..2^16-1>;   /* MUST be set */
		         } Record;

		   The paragraph before the page break ends here.  Senders MUST

		Smith                        Standards Track                   [Page 1]
		RFC 9998                     Test Protocol                 November 2026


		   retransmit lost flights.

		2.1.  Rules

		   +=======+==============+
		   | Kind  | Rule         |
		   +=======+==============+
		   | A     | MUST be sent |
		   +-------+--------------+
		   | B     | MAY be sent  |
		   +-------+--------------+

		3.  IANA Considerations

		   +=======+==========+
		   | Value | Note     |
		   +=======+==========+
		   | 1     | MUST NOT |
		   +-------+----------+

		""";

	/// <summary>An RFC whose boilerplate cites RFC 2119 alone, as before RFC 8174, with must, should and shall in lowercase.</summary>
	internal const string Rfc9997 = """
		RFC 9997                     Old Protocol                   January 2012


		1.  Introduction

		   The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT",
		   "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this
		   document are to be interpreted as described in RFC 2119 [REQ].

		2.  Protocol

		   Flights should be viewed as monolithic.  Senders must not resend
		   them early, and receivers shall wait.  Clients MUST send a hello and
		   should wait.  Data may be sent.  Nothing here is required.

		      struct {
		          opaque data<0..2^16-1>;   /* must be set */
		      } Record;

		""";

	private static readonly NormativeText Text = NormativeText.Parse(Rfc9998.Replace("[Page 1]\n", "[Page 1]\n\f", StringComparison.Ordinal));

	private static string Describe(KeywordSentence sentence)
	{
		return $"{sentence.Text} [{string.Join(", ", sentence.Keywords.Select(keyword => keyword.Value))}]{(sentence.Lowercase ? " lowercase" : "")}{(sentence.Exclusion is SentenceExclusion.None ? "" : $" {sentence.Exclusion}")}";
	}

	private static List<KeywordSentence> Sentences(string section)
	{
		return [.. Text.Get(section)?.Sentences ?? []];
	}

	[Test]
	public async Task Sentences_AreSplitAtTheirEnds_ButNotAfterAbbreviations_InListItemsAndAcrossPageBreaks()
	{
		await Assert.That(string.Join('\n', Sentences("2").Select(Describe))).IsEqualTo("""
			Clients MUST send a hello (e.g. Hello) first. [MUST]
			Servers SHOULD reply and MAY add data. [SHOULD, MAY]
			Records MUST NOT be empty. [MUST NOT]
			Records SHOULD be padded, and lengths MUST be checked before use. [SHOULD, MUST]
			struct { opaque data<0..2^16-1>; /* MUST be set */} Record; [MUST] Figure
			Senders MUST retransmit lost flights. [MUST]
			""");
	}

	[Test]
	public async Task Keywords_AreListedInOrder_AtTheirPlaceInTheSectionText()
	{
		NormativeSection section = Text.Get("2") ?? throw new InvalidOperationException("No section 2.");
		KeywordSentence sentence = section.Sentences[1];

		await Assert.That(sentence.Keywords.Select(static keyword => keyword.Value)).IsSequenceEqualTo(["SHOULD", "MAY"]);
		await Assert.That(sentence.Keywords).All(keyword => section.Text[keyword.Start..keyword.End] == keyword.Value);
		await Assert.That(section.Text[sentence.Start..sentence.End]).IsEqualTo(sentence.Text);
	}

	[Test]
	public async Task FiguresIanaTablesAndTheBoilerplate_AreExcluded()
	{
		await Assert.That(Sentences("2").Single(sentence => sentence.Text.Contains("MUST be set", StringComparison.Ordinal)).Exclusion).IsEqualTo(SentenceExclusion.Figure);
		await Assert.That(Sentences("3").Single().Exclusion).IsEqualTo(SentenceExclusion.IanaTable);
		await Assert.That(Sentences("1").Single().Exclusion).IsEqualTo(SentenceExclusion.Boilerplate);
	}

	[Test]
	public async Task OtherTables_AreCheckedRowByRow()
	{
		List<KeywordSentence> rows = Sentences("2.1");

		await Assert.That(rows.Select(static row => (row.Text, row.Exclusion))).IsSequenceEqualTo([("A MUST be sent", SentenceExclusion.None), ("B MAY be sent", SentenceExclusion.None)]);
	}

	[Test]
	public async Task TextBeforeTheFirstSection_IsLeftOut()
	{
		await Assert.That(Text.Sections.Select(static section => section.Section)).IsSequenceEqualTo(["1", "2", "2.1", "3"]);
	}

	[Test]
	public async Task SectionText_MatchesThatOfRfcText()
	{
		RfcText text = RfcText.Parse(9998, Rfc9998);

		await Assert.That(text.Normative.Get("2.1")?.Text).IsEqualTo(text.GetSection("2.1"));
	}

	[Test]
	public async Task LowercaseMustShouldAndShall_AreKeywords_WhereTheBoilerplateCitesRfc2119Alone()
	{
		NormativeText text = NormativeText.Parse(Rfc9997);

		// Lowercase "may" and "required" are ordinary words here, and a sentence with uppercase keywords has only those.
		await Assert.That(text.CountsLowercase).IsTrue();
		await Assert.That(string.Join("\n", (text.Get("2")?.Sentences ?? []).Select(Describe))).IsEqualTo("""
			Flights should be viewed as monolithic. [should] lowercase
			Senders must not resend them early, and receivers shall wait. [must not, shall] lowercase
			Clients MUST send a hello and should wait. [MUST]
			struct { opaque data<0..2^16-1>; /* must be set */} Record; [must] lowercase Figure
			""");
	}

	[Test]
	[Arguments("described in RFC 2119 [REQ].", "described in BCP 14 [RFC2119] [RFC8174] when, and only when, they appear in all capitals, as shown here.")]
	[Arguments("The key words", "The words")]
	public async Task LowercaseKeywords_DoNotCount_WhereTheBoilerplateCitesRfc8174OrIsMissing(string boilerplate, string replacement)
	{
		NormativeText text = NormativeText.Parse(Rfc9997.Replace(boilerplate, replacement, StringComparison.Ordinal));

		await Assert.That(text.CountsLowercase).IsFalse();
		await Assert.That((text.Get("2")?.Sentences ?? []).Select(Describe)).IsSequenceEqualTo(["Clients MUST send a hello and should wait. [MUST]"]);
	}
}
