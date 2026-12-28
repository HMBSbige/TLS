using CryptoBase.Abstractions.Signatures;
using CryptoBase.Signatures.Ecdsa;
using CryptoBase.X509;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Tls.Engine;
using Tls.Protocol;

namespace Tls.Tests;

/// <summary>
/// The properties of a certification path, and the PEM texts that credentials with them come from (draft-ietf-tls-trust-anchor-ids-08, Section 7).
/// The credentials serve TLS and DTLS alike.
/// </summary>
[RunsTls]
[RunsDtls]
public sealed class CertificatePropertyListTests : IDisposable
{
	/// <summary>The properties of the example of Section 7.3 of the draft: the ID 32473.1 and the groups 2187.2.{100-200} and 32473.3.{42-}.{100-200}.</summary>
	private const string ExampleProperties = """
		-----BEGIN CERTIFICATE PROPERTIES-----
		ACYAAAAEgf1ZAQABABoAGAmRC5ELAgJkgUgNgf1Zgf1ZAwMqgGSBSA==
		-----END CERTIFICATE PROPERTIES-----
		""";

	/// <summary>The certificates of the same example.</summary>
	private const string ExampleCertificates = """
		-----BEGIN CERTIFICATE-----
		MIIBVzCB/6ADAgECAgkAh7Uv5X8pplkwCgYIKoZIzj0EAwIwGjEYMBYGA1UEAwwP
		SW50ZXJtZWRpYXRlIENBMB4XDTI2MDUwNTIxMzg1NVoXDTI3MDUwNTIxMzg1NVow
		FjEUMBIGA1UEAwwLZXhhbXBsZS5jb20wWTATBgcqhkjOPQIBBggqhkjOPQMBBwNC
		AAT5mg5z0464cE7rtEpTeSPFNlRUBjxqycdb4rvNkG3Fbd1R2IRo7zYOi5SP3S7L
		C4r5Hw+IiDq5X2nQT1w5ympeozIwMDAJBgNVHRMEAjAAMAsGA1UdDwQEAwIHgDAW
		BgNVHREEDzANggtleGFtcGxlLmNvbTAKBggqhkjOPQQDAgNHADBEAiBRdPrVpQtJ
		s+J9DFhT1Db6QmIZFfjFFKQ88B0gFezyfAIgSwIxntwrPFYagfK6vPcRpDxG2oLV
		LkfnP5v1SPjOsMY=
		-----END CERTIFICATE-----
		-----BEGIN CERTIFICATE-----
		MIIBRTCB7KADAgECAgkAkaBeQj6ZErAwCgYIKoZIzj0EAwIwEjEQMA4GA1UEAwwH
		Um9vdCBDQTAeFw0yNjA1MDUyMTM4MzJaFw0zMTA1MDQyMTM4MzJaMBoxGDAWBgNV
		BAMMD0ludGVybWVkaWF0ZSBDQTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABJEH
		0D77iyFv01I/4sEqUaoUel50BBwsWSYrH/LtO6cdGI28NyzMyFuYrE6UCRusgAKo
		XBmWjHEGJmoDPoAy2t+jIzAhMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQD
		AgEGMAoGCCqGSM49BAMCA0gAMEUCIBWtPiDwXXEvbgy2+nu/w4MRBNsQ3hbVWyJT
		ITN+1R6WAiEA2AfGBy3Hz8oYY5wPldIndrXjntCzzSEduB6pEvYQZWo=
		-----END CERTIFICATE-----
		""";

	/// <summary>The properties that a path without any starts with (Section 7.3).</summary>
	private const string NoProperties = """
		-----BEGIN CERTIFICATE PROPERTIES-----
		AAA=
		-----END CERTIFICATE PROPERTIES-----
		""";

	private readonly EcdsaP256 _key = EcdsaP256.GenerateKey();
	private readonly EcdsaP256 _rootKey = EcdsaP256.GenerateKey();
	private readonly Certificate _root;
	private readonly Certificate _intermediate;
	private readonly Certificate _leaf;

	public CertificatePropertyListTests()
	{
		using EcdsaP256 intermediateKey = EcdsaP256.GenerateKey();
		_root = TestCertificateFactory.CreateRoot(_rootKey, SignatureAlgorithm.EcdsaSha256);
		_intermediate = TestCertificateFactory.CreateIntermediate(_root, _rootKey, SignatureAlgorithm.EcdsaSha256, intermediateKey);
		_leaf = TestCertificateFactory.CreateLeaf(_intermediate, intermediateKey, SignatureAlgorithm.EcdsaSha256, _key);
	}

	public void Dispose()
	{
		_rootKey.Dispose();
		_key.Dispose();
	}

	[Test]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-7-1")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-7.1-C1")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-7.2-C1")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-7.3-1")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-7.3-C1")]
	public async Task ExampleOfTheDraft_GivesItsPropertiesAndItsCertificates()
	{
		List<(CertificatePropertyList? Properties, List<Certificate> Chain)> paths = PemCredentialList.Read($"{ExampleProperties}\n{ExampleCertificates}");

		await Assert.That(paths).HasSingleItem();
		await Assert.That(paths[0].Properties?.TrustAnchorId?.ToString()).IsEqualTo("32473.1");
		await Assert.That(string.Join(' ', paths[0].Properties?.TrustAnchorGroups ?? [])).IsEqualTo("2187.2.{100-200} 32473.3.{42-}.{100-200}");
		await Assert.That(paths[0].Chain.Select(static certificate => new X500DistinguishedName(certificate.Subject.Span).Name)).IsSequenceEqualTo(["CN=example.com", "CN=Intermediate CA"]);
	}

	[Test]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.3.1-1")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-7-6")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-7.1-C1")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-7.2-C1")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-8-1")]
	[Arguments("0000", null, null)]
	[Arguments("000e" + "0000000101" + "000100050003020101", "1", "1")]
	// Type 2, which older versions of the draft defined, and the last type.
	[Arguments("0010" + "0000000101" + "00020000" + "ffff0003010203", "1", null)]
	// 2^224-1, and 2^64+1 to 2^64+3.
	[Arguments("0045" + "00000020ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f" + "0001001d001b1a81fd5981fd598280808080808080800182808080808080808003", "26959946667150639794667015087019630673637144422540572481103610249215", "32473.{18446744073709551617-18446744073709551619}")]
	// TrustAnchorIDPattern<0..2^8-1>: the pattern of no component, which contains no ID.
	[Arguments("0007" + "00010003000100", null, "")]
	public async Task Properties_GiveTheIdAndTheGroups_AndIgnoreOtherTypes(string hex, string? id, string? groups)
	{
		CertificatePropertyList properties = CertificatePropertyList.Parse(Convert.FromHexString(hex));

		await Assert.That(properties.TrustAnchorId?.ToString()).IsEqualTo(id);
		await Assert.That(properties.TrustAnchorGroups is { } patterns ? string.Join(' ', patterns) : null).IsEqualTo(groups);
	}

	[Test]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-7-2")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-7-3")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-7-7")]
	[Arguments("types out of order", "000e" + "000100050003020101" + "0000000101")]
	[Arguments("a type twice", "000a" + "0000000101" + "0000000101")]
	[Arguments("an unknown type twice", "0008" + "00020000" + "00020000")]
	[Arguments("no data", "")]
	[Arguments("a list shorter than its length", "0005" + "00000001")]
	[Arguments("a byte after the list", "0005" + "0000000101" + "00")]
	[Arguments("a property shorter than its length", "0004" + "00000001")]
	[Arguments("an empty ID", "0004" + "00000000")]
	[Arguments("no pattern", "0006" + "000100020000")]
	[Arguments("a byte after the patterns", "000a" + "00010006000302010100")]
	[Arguments("a pattern that lacks an upper bound", "0008" + "0001000400020101")]
	public async Task MalformedProperties_AreRefusedWithDecodeError(string fault, string hex)
	{
		AlertException? refusal = await Assert.That(() => CertificatePropertyList.Parse(Convert.FromHexString(hex))).Throws<AlertException>().Because(fault);

		await Assert.That(refusal?.Alert).IsEqualTo(TlsAlertDescription.DecodeError);
	}

	[Test]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-7.3-2")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-7.3-3")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-7.3-6")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-7.5-1")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-7.5-2")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-7.5-3")]
	public async Task PemCredentialList_GivesACredentialForEachPath_InTheOrderOfTheText()
	{
		Certificate alone = TestCertificateFactory.CreateLeaf(_root, _rootKey, SignatureAlgorithm.EcdsaSha256, _key);
		using TestMerkleTreeAuthority authority = new("32473.7");
		Certificate standalone = authority.Issue(_leaf).Standalone;

		TlsCertificateContext[] contexts = TlsCertificateContext.CreateAllFromPem(Text(ExampleProperties, Pem(_leaf), Pem(_intermediate), NoProperties, Pem(alone), NoProperties, Pem(standalone)), _key);

		// The ID of a standalone Merkle Tree certificate is in the name of its issuer, so a path without properties has it too.
		await Assert.That(contexts.Select(Describe)).IsSequenceEqualTo([Describe("32473.1", _leaf, _intermediate), Describe(null, alone), Describe("32473.7", standalone)]);
		// An ID of the group 2187.2.{100-200}.
		await Assert.That(contexts.Select(static context => context.MatchesTrustAnchorIds([TrustAnchorId.Parse("2187.2.150")]))).IsSequenceEqualTo([true, false, false]);
	}

	[Test]
	public async Task PlainChain_IsOnePathWithoutAnId()
	{
		TlsCertificateContext[] contexts = TlsCertificateContext.CreateAllFromPem(Text(Pem(_leaf), Pem(_intermediate)), _key, requireAcceptableIssuer: true);

		// An ACME server may answer with application/pem-certificate-chain, even where the client asks for the properties (Section 7.4).
		await Assert.That(contexts.Select(Describe)).IsSequenceEqualTo([Describe(null, _leaf, _intermediate)]);
		await Assert.That(contexts).All(static context => context.RequiresAcceptableIssuer);
	}

	[Test]
	public async Task BlocksOfOtherLabels_AndTextOutsideTheBlocks_AreIgnored()
	{
		// PemEncoding passes over the old form of an encrypted private key, as the headers in it (RFC 1421) are no base64, and the label of a request starts like that of a certificate: neither is a certificate cut off or damaged.
		string privateKey = PemEncoding.WriteString("PRIVATE KEY", [1, 2, 3]);
		string encryptedKey = PemEncoding.WriteString("RSA PRIVATE KEY", [1, 2, 3]).Replace("\nAQID", "\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,000102030405060708090A0B0C0D0E0F\n\nAQID");
		string request = PemEncoding.WriteString("CERTIFICATE REQUEST", [1, 2, 3]);

		TlsCertificateContext[] contexts = TlsCertificateContext.CreateAllFromPem(Text("subject=CN=localhost", ExampleProperties, privateKey, Pem(_leaf), "issuer=CN=Test", encryptedKey, Pem(_intermediate), request, "end"), _key);

		await Assert.That(contexts.Select(Describe)).IsSequenceEqualTo([Describe("32473.1", _leaf, _intermediate)]);
	}

	[Test]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-7.3-2")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-7.3-3")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-7.3-7")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-7.5-1")]
	[Arguments("no certificate", "holds no certificate")]
	[Arguments("a certificate ahead of the first properties", "ahead of its first CERTIFICATE PROPERTIES block")]
	[Arguments("a first path without a certificate", "that no certificate follows")]
	[Arguments("a last path without a certificate", "that no certificate follows")]
	[Arguments("properties that do not decode", "A CERTIFICATE PROPERTIES block of the PEM text does not decode")]
	[Arguments("a certificate in BER", "A CERTIFICATE block of the PEM text does not decode")]
	[Arguments("damaged properties", "cut off or damaged")]
	[Arguments("a damaged intermediate", "cut off or damaged")]
	[Arguments("an intermediate without its first line", "cut off or damaged")]
	[Arguments("an intermediate without its last line", "cut off or damaged")]
	[Arguments("an intermediate cut off within its first line", "cut off or damaged")]
	[Arguments("two certificates without a line break between them", "cut off or damaged")]
	public async Task FaultyPemText_IsRefused_InsteadOfReadWithoutTheFaultyBlock(string fault, string message)
	{
		string leaf = Pem(_leaf);
		string intermediate = Pem(_intermediate);
		string text = fault switch
		{
			"no certificate" => PemEncoding.WriteString("PRIVATE KEY", [1, 2, 3]),
			"a certificate ahead of the first properties" => Text(leaf, intermediate, ExampleProperties, leaf, intermediate),
			"a first path without a certificate" => Text(NoProperties, ExampleProperties, leaf, intermediate),
			"a last path without a certificate" => Text(ExampleProperties, leaf, intermediate, NoProperties),
			"properties that do not decode" => Text(PemEncoding.WriteString("CERTIFICATE PROPERTIES", [0, 0, 0]), leaf, intermediate),
			// The length of the outer SEQUENCE in three bytes, where DER takes the fewest, two.
			"a certificate in BER" => Text(ExampleProperties, leaf, PemEncoding.WriteString("CERTIFICATE", [0x30, 0x83, 0, .. _intermediate.Encoded.Span.Slice(2)])),
			"damaged properties" => Text(ExampleProperties.Replace('=', '!'), leaf, intermediate),
			"a damaged intermediate" => Text(ExampleProperties, leaf, intermediate.Insert(intermediate.Length / 2, "!")),
			"an intermediate without its first line" => Text(ExampleProperties, leaf, intermediate.Substring(intermediate.IndexOf('\n') + 1)),
			"an intermediate without its last line" => Text(ExampleProperties, leaf, intermediate.Substring(0, intermediate.LastIndexOf('\n'))),
			"an intermediate cut off within its first line" => Text(ExampleProperties, leaf, intermediate.Substring(0, "-----BEGIN CERTIFICAT".Length)),
			_ => Text(ExampleProperties, leaf + intermediate)
		};

		await Assert.That(() => TlsCertificateContext.CreateAllFromPem(text, _key)).ThrowsExactly<ArgumentException>().WithParameterName("pem").And.WithMessageContaining(message);
	}

	private static string Pem(Certificate certificate)
	{
		return PemEncoding.WriteString("CERTIFICATE", certificate.Encoded.Span);
	}

	private static string Text(params ReadOnlySpan<string> parts)
	{
		return string.Join('\n', parts);
	}

	private static string Describe(TlsCertificateContext context)
	{
		return Describe(context.TrustAnchorId?.ToString(), [context.TargetCertificate, .. context.IntermediateCertificates]);
	}

	private static string Describe(string? id, params IEnumerable<Certificate> chain)
	{
		return $"{id ?? "no ID"}: {string.Join(' ', chain.Select(static certificate => certificate.Thumbprint))}";
	}
}
