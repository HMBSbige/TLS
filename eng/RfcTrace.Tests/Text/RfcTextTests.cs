using RfcTrace.Text;

namespace RfcTrace.Tests.Text;

public class RfcTextTests
{
	private static readonly RfcText Text = RfcText.Parse(9999, TestRepository.Rfc9999.Replace("[Page 1]\n", "[Page 1]\n\f", StringComparison.Ordinal));

	[Test]
	public async Task Sections_StartAtHeadingsInTheFirstColumn()
	{
		await Assert.That(Text.Sections).IsSequenceEqualTo(["1", "4", "4.2.1", "A", "A.1"]);
	}

	[Test]
	public async Task PageBreaks_AreLeftOut()
	{
		string section = Text.GetSection("1") ?? "";

		await Assert.That(section).DoesNotContain("Page 1");
		await Assert.That(section).DoesNotContain("November 2026");
		await Assert.That(section).Contains("shared keys and \"curly\" quotes. This paragraph continues Section 1 on the next page.");
	}

	[Test]
	public async Task TextBeforeTheFirstHeading_BelongsToNoSection()
	{
		await Assert.That(string.Join(" ", Text.Sections.Select(Text.GetSection))).DoesNotContain("before the first section");
	}

	[Test]
	public async Task BarsOfTablesAndQuotedText_AreLeftOut()
	{
		string section = Text.GetSection("4.2.1") ?? "";

		await Assert.That(section).Contains("Value Name");
		await Assert.That(section).Contains("1 first");
		await Assert.That(section).Contains("Quoted text from another RFC MUST be kept.");
		await Assert.That(section).DoesNotContain("|");
	}

	[Test]
	public async Task Normalize_JoinsBreaksAfterHyphenAndSlash_StraightensQuotes_CollapsesWhitespace()
	{
		await Assert.That(RfcText.Normalize("  pre-\n   shared hash/\n  signature “a” ‘b’\t\tc  ")).IsEqualTo("pre-shared hash/signature \"a\" 'b' c");
	}

	[Test]
	public async Task Headings_IncludeAppendicesAndNumberedSections()
	{
		await Assert.That(Text.HasSection("A.1")).IsTrue();
		await Assert.That(Text.HasSection("2")).IsFalse();
		await Assert.That(Text.GetSection("A.1")).IsEqualTo("A.1. Sub Implementations MUST support the hash/signature pairs.");
	}
}
