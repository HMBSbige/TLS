using RfcTrace.Text;

namespace RfcTrace.Tests.Text;

public class SectionReferencesTests
{
	private static string Find(string text, int? defaultRfc)
	{
		return string.Join(" ", SectionReferences.Find(text, defaultRfc).Select(reference => $"{reference.Rfc}:{reference.Section}"));
	}

	[Test]
	[Arguments("见 §4.2。", "9147:4.2")]
	[Arguments("见附录 A.1。", "9147:A.1")]
	[Arguments("见第 4.2 节。", "9147:4.2")]
	[Arguments("RFC 9846 §4.7.1、§4.3.11", "9846:4.7.1 9846:4.3.11")]
	[Arguments("RFC 5246 附录 E.1", "5246:E.1")]
	[Arguments("TLS 1.3 §4.1.4 和 FIPS 203 §7.2", "")]
	[Arguments("RFC 9147 和 RFC 8446 §4", "8446:4")]
	[Arguments("See Section 4.2.", "9147:4.2")]
	[Arguments("See Sections 4 and 5.", "9147:4 9147:5")]
	[Arguments("See Sections 4.1, 4.2 and 4.3.", "9147:4.1 9147:4.2 9147:4.3")]
	[Arguments("See Appendix A and the rest.", "9147:A")]
	[Arguments("RFC 9147, Sections 4 and 5", "9147:4 9147:5")]
	[Arguments("as Section 4.2 of RFC 8446 says", "8446:4.2")]
	[Arguments("as Section 4.2 of [RFC8446] says", "8446:4.2")]
	[Arguments("Section 4 of this document", "")]
	[Arguments("TLS 1.3 Section 4.1.4", "")]
	[Arguments("[TLS13] Section 4", "")]
	[Arguments("RFC 9147 Section 4.2", "9147:4.2")]
	[Arguments("port 1024 on 2026-10-30", "")]
	public async Task References_WithADefaultRfc(string text, string expected)
	{
		await Assert.That(Find(text, 9147)).IsEqualTo(expected);
	}

	[Test]
	[Arguments("§4.2 and Section 4.2", "")]
	[Arguments("RFC 9147 §4.2", "9147:4.2")]
	[Arguments("RFC 9147 §4.2、§5", "9147:4.2 9147:5")]
	[Arguments("RFC 9147 §4.2, then §5", "9147:4.2")]
	[Arguments("RFC 9147 §4.2; later, §5", "9147:4.2")]
	public async Task References_WithoutADefaultRfc_NeedRfcNnnn(string text, string expected)
	{
		await Assert.That(Find(text, null)).IsEqualTo(expected);
	}
}
