namespace Bogo.Tests;

public class GoGlobTests
{
	/// <summary>The table of matchTests in Go's src/path/match_test.go, which the runner's filepath.Match follows on Unix.</summary>
	[Test]
	[Arguments("abc", "abc", true)]
	[Arguments("*", "abc", true)]
	[Arguments("*c", "abc", true)]
	[Arguments("a*", "a", true)]
	[Arguments("a*", "abc", true)]
	[Arguments("a*", "ab/c", false)]
	[Arguments("a*/b", "abc/b", true)]
	[Arguments("a*/b", "a/c/b", false)]
	[Arguments("a*b*c*d*e*/f", "axbxcxdxe/f", true)]
	[Arguments("a*b*c*d*e*/f", "axbxcxdxexxx/f", true)]
	[Arguments("a*b*c*d*e*/f", "axbxcxdxe/xxx/f", false)]
	[Arguments("a*b*c*d*e*/f", "axbxcxdxexxx/fff", false)]
	[Arguments("a*b?c*x", "abxbbxdbxebxczzx", true)]
	[Arguments("a*b?c*x", "abxbbxdbxebxczzy", false)]
	[Arguments("ab[c]", "abc", true)]
	[Arguments("ab[b-d]", "abc", true)]
	[Arguments("ab[e-g]", "abc", false)]
	[Arguments("ab[^c]", "abc", false)]
	[Arguments("ab[^b-d]", "abc", false)]
	[Arguments("ab[^e-g]", "abc", true)]
	[Arguments("a\\*b", "a*b", true)]
	[Arguments("a\\*b", "ab", false)]
	[Arguments("a?b", "a☺b", true)]
	[Arguments("a[^a]b", "a☺b", true)]
	[Arguments("a???b", "a☺b", false)]
	[Arguments("a[^a][^a][^a]b", "a☺b", false)]
	[Arguments("[a-ζ]*", "α", true)]
	[Arguments("*[a-ζ]", "A", false)]
	[Arguments("a?b", "a/b", false)]
	[Arguments("a*b", "a/b", false)]
	[Arguments("[\\]a]", "]", true)]
	[Arguments("[\\-]", "-", true)]
	[Arguments("[x\\-]", "x", true)]
	[Arguments("[x\\-]", "-", true)]
	[Arguments("[x\\-]", "z", false)]
	[Arguments("[\\-x]", "x", true)]
	[Arguments("[\\-x]", "-", true)]
	[Arguments("[\\-x]", "a", false)]
	[Arguments("*x", "xxx", true)]
	// Patterns of bogo_config.json, among them the class that keeps MinimumVersion-* out of the disabled DTLS 1.0 tests.
	[Arguments("[^M]*-TLS1-*", "Resume-Client-TLS1-TLS12-DTLS", true)]
	[Arguments("[^M]*-TLS1-*", "MinimumVersion-Client-TLS1-TLS12-DTLS", false)]
	[Arguments("[^M]*-TLS1", "CertificateSelection-Client-CheckIssuer-MatchFirst-DTLS-TLS1", true)]
	[Arguments("*_CBC_*", "DTLS-TLS12-ECDHE_RSA_WITH_AES_128_CBC_SHA-server", true)]
	[Arguments("*-Server-TLS13-*-SplitHandshakeRecords", "ClientAuth-Server-TLS13-DTLS-Sync-SplitHandshakeRecords", true)]
	[Arguments("*-Server-TLS13-*-SplitHandshakeRecords", "ClientAuth-Server-TLS13-DTLS-Sync", false)]
	public async Task Matches_AsPathMatchDoes(string pattern, string name, bool expected)
	{
		bool valid = GoGlob.TryMatch(pattern, name, out bool matched);

		await Assert.That(valid).IsTrue();
		await Assert.That(matched).IsEqualTo(expected);
	}

	/// <summary>Malformed patterns from the same Go table return ErrBadPattern regardless of the name.</summary>
	[Test]
	[Arguments("[]a]", "]")]
	[Arguments("[-]", "-")]
	[Arguments("[x-]", "x")]
	[Arguments("[x-]", "-")]
	[Arguments("[x-]", "z")]
	[Arguments("[-x]", "x")]
	[Arguments("[-x]", "-")]
	[Arguments("[-x]", "a")]
	[Arguments("\\", "a")]
	[Arguments("[a-b-c]", "a")]
	[Arguments("[", "a")]
	[Arguments("[^", "a")]
	[Arguments("[^bc", "a")]
	[Arguments("a[", "a")]
	[Arguments("a[", "ab")]
	[Arguments("a[", "x")]
	[Arguments("a/b[", "x")]
	public async Task Malformed_IsReported(string pattern, string name)
	{
		await Assert.That(GoGlob.TryMatch(pattern, name, out _)).IsFalse();
		await Assert.That(GoGlob.IsValid(pattern)).IsFalse();
	}

	[Test]
	[Arguments("Basic-*", true)]
	[Arguments("Basic-Client-DTLS-TLS13", false)]
	[Arguments("ab[c]", true)]
	[Arguments("a?b", true)]
	public async Task IsPattern_TellsGlobsFromNames(string text, bool expected)
	{
		await Assert.That(GoGlob.IsPattern(text)).IsEqualTo(expected);
	}
}
