using RfcTrace.Text;

namespace RfcTrace.Tests.Text;

public class QuoteMatcherTests
{
	private static readonly RfcText Text = RfcText.Parse(9999, TestRepository.Rfc9999);

	private static string Section(string section)
	{
		return Text.GetSection(section) ?? "";
	}

	[Test]
	[Arguments("Senders MUST NOT change handshake message bytes upon retransmission.")]
	[Arguments("An implementation SHOULD use pre-shared keys and \"curly\" quotes.")]
	[Arguments("An implementation SHOULD use pre-shared keys and “curly” quotes.")]
	[Arguments("\"Senders MUST NOT change handshake message bytes\"")]
	[Arguments("Senders MUST NOT ... upon retransmission.")]
	[Arguments("Senders MUST NOT … upon retransmission.")]
	[Arguments("Senders [...] change handshake message bytes ... retransmission")]
	public async Task Quote_IsFound(string quote)
	{
		await Assert.That(QuoteMatcher.IsIn(quote, Section("1"))).IsTrue();
	}

	[Test]
	[Arguments("Senders MUST change handshake message bytes.")]
	[Arguments("upon retransmission ... Senders MUST NOT")]
	[Arguments("Records MAY be padded.")]
	public async Task Quote_IsNotFound(string quote)
	{
		await Assert.That(QuoteMatcher.IsIn(quote, Section("1"))).IsFalse();
	}

	[Test]
	[Arguments("")]
	[Arguments("...")]
	[Arguments("…")]
	[Arguments("[...]")]
	[Arguments("\"\"")]
	[Arguments("\" ... \"")]
	public async Task QuoteOfOmissionsAlone_IsNowhere(string quote)
	{
		await Assert.That(QuoteMatcher.HasText(quote)).IsFalse();
		await Assert.That(QuoteMatcher.IsIn(quote, Section("1"))).IsFalse();
		await Assert.That(QuoteMatcher.Find(quote, Section("1"))).IsEmpty();
	}

	[Test]
	public async Task Quote_InSeveralSections_MatchesTheirJoinedText()
	{
		string joined = Section("4") + " " + Section("A.1");

		await Assert.That(QuoteMatcher.IsIn("Records MAY be padded. ... Implementations MUST support the hash/signature pairs.", joined)).IsTrue();
	}

	[Test]
	public async Task Find_GivesThePartsOfEveryOccurrence()
	{
		const string text = "A MUST x. B y. A MUST x. C z.";

		List<(int Start, int End)> spans = QuoteMatcher.Find("\"A MUST ... x.\"", text);

		await Assert.That(string.Join(" | ", spans.Select(span => text[span.Start..span.End]))).IsEqualTo("A MUST | x. | A MUST | x.");
		await Assert.That(spans[2].Start).IsEqualTo(15);
	}

	[Test]
	public async Task Find_TakesTheOccurrenceThatStartsLast_OfThoseEndingAtTheSamePlace()
	{
		const string text = "RSA key; MUST allow the RSA_PSK key for encryption. DHE_RSA RSA key; MUST allow the ECDHE_RSA key for signing.";

		List<(int Start, int End)> spans = QuoteMatcher.Find("RSA key; MUST allow the ... key for signing", text);

		await Assert.That(spans[0].Start).IsEqualTo(text.IndexOf("RSA key; MUST allow the ECDHE_RSA", StringComparison.Ordinal));
	}

	[Test]
	[Arguments("必须", true)]
	[Arguments("MUST，", true)]
	[Arguments("MUST (", false)]
	public async Task Cjk_IsDetected(string text, bool expected)
	{
		await Assert.That(QuoteMatcher.HasCjk(text)).IsEqualTo(expected);
	}
}
