using CryptoBase.Abstractions.Signatures;
using CryptoBase.Signatures.EdDsa;
using CryptoBase.X509;
using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Tls.Crypto;
using Tls.Engine;
using Tls.Protocol;

namespace Tls.Tests;

/// <summary>
/// The signature schemes that keys make and take in each version (RFC 9846, Section 4.3.3; RFC 5246, Section 7.4.1.4.1; RFC 9155), and the keys a peer's certificate may hold.
/// </summary>
// Apart from the two tests that take a TestProtocol, these call code that takes a Versions, V12 or V13 for TLS and DTLS alike, and no protocol.
// They pass Dtls12 or Dtls13 cast to Versions; the handshakes of both protocols offer and request the same scheme lists.
[RunsTls]
[RunsDtls]
public class SignatureSchemeTests : DtlsTestBase
{
	private const string Sha1Oid = "1.3.14.3.2.26";
	private const string Sha256Oid = "2.16.840.1.101.3.4.2.1";
	private const string Sha384Oid = "2.16.840.1.101.3.4.2.2";
	private const string EcPublicKeyOid = "1.2.840.10045.2.1";

	// Base-point orders for P-256, P-384 and P-521 (SEC 2 v2.0, Sections 2.4.2, 2.5.1 and 2.6.1).
	private const string P256Order = "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551";
	private const string P384Order = "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973";
	private const string P521Order = "01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409";

	// The DER SubjectPublicKeyInfo of an Ed25519 and an Ed448 key up to the key, whose AlgorithmIdentifier has no parameters (RFC 8410, Section 4).
	private const string Ed25519KeyPrefix = "302A300506032B6570032100";
	private const string Ed448KeyPrefix = "3043300506032B6571033A00";

	private static readonly byte[] Content = "content"u8.ToArray();

	/// <summary>The schemes a ClientHello that offers 1.2 lists, which every handshake signature these tests verify may use but for the version.</summary>
	private static readonly ushort[] Offered = SignatureSchemes.Codes12;

	private readonly X509Certificate2 _rsaCertificate = TestCertificateFactory.CreateRsaSelfSigned();

	[After(Test)]
	public void DisposeRsaCertificate()
	{
		_rsaCertificate.Dispose();
	}

	[Test]
	[Covers("5246-7.4.3-4")]
	[Covers("9325-4.5-4")]
	[Covers("9846-4.5.1.2-2")]
	[Arguments(DtlsProtocols.Dtls12, new ushort[] { 0x0401, 0x0804 }, (ushort)0x0804)]
	[Arguments(DtlsProtocols.Dtls12, new ushort[] { 0x0601, 0x0501, 0x0401 }, (ushort)0x0401)]
	[Arguments(DtlsProtocols.Dtls12, new ushort[] { 0x0201, 0x0203 }, (ushort)0)]
	[Arguments(DtlsProtocols.Dtls12, new ushort[] { 0x0809, 0x0403 }, (ushort)0)]
	[Arguments(DtlsProtocols.Dtls13, new ushort[] { 0x0806, 0x0805 }, (ushort)0x0805)]
	[Arguments(DtlsProtocols.Dtls13, new ushort[] { 0x0401, 0x0501, 0x0601 }, (ushort)0)]
	[Arguments(DtlsProtocols.Dtls13, new ushort[] { 0x0809, 0x080a, 0x080b }, (ushort)0)]
	public async Task RsaKey_SignsWithItsPreferredSchemeThePeerLists(DtlsProtocols protocol, ushort[] peerSchemes, ushort expected)
	{
		CertificateKey key = TestCredentials.Context(_rsaCertificate).Identity.Key;

		// RSASSA-PSS before the rsa_pkcs1_* schemes, which 1.3 handshakes do not take, and never SHA-1 (RFC 9155) or the schemes of another key type.
		await Assert.That((ushort?)SignatureSchemes.Select(peerSchemes, key, (Versions)protocol) ?? 0).IsEqualTo(expected);
	}

	[Test]
	[Covers("8422-2.1-2")]
	[Covers("9846-4.3.3-22")]
	[Covers("9846-4.5.2-6")]
	[Arguments(DtlsProtocols.Dtls12, new ushort[] { 0x0403, 0x0503 }, (ushort)0x0503)]
	[Arguments(DtlsProtocols.Dtls12, new ushort[] { 0x0603, 0x0403 }, (ushort)0x0403)]
	[Arguments(DtlsProtocols.Dtls13, new ushort[] { 0x0403, 0x0603 }, (ushort)0)]
	[Arguments(DtlsProtocols.Dtls13, new ushort[] { 0x0804, 0x0401 }, (ushort)0)]
	public async Task EcdsaP384Key_SignsWithTheHashOfItsCurveFirst(DtlsProtocols protocol, ushort[] peerSchemes, ushort expected)
	{
		using ECDsa ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP384);
		CertificateRequest request = new("CN=localhost", ecdsa, HashAlgorithmName.SHA384);
		using X509Certificate2 certificate = TestCertificateFactory.CreateSelfSigned(request, ecdsa, TimeSpan.FromDays(1));
		CertificateKey key = TestCredentials.Context(certificate).Identity.Key;

		// 1.3 binds the scheme to the curve; a 1.2 scheme names only the hash (RFC 9846, Section 4.3.3).
		await Assert.That((ushort?)SignatureSchemes.Select(peerSchemes, key, (Versions)protocol) ?? 0).IsEqualTo(expected);
	}

	[Test]
	[Covers("9846-4.3.3-8")]
	[Covers("9846-4.5.2-6")]
	[Covers("9846-9.1-5")]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task RsaEncryptionKey_TakesRsaPssRsaeButNotRsaPssPss(DtlsProtocols protocol)
	{
		using RSA rsa = TestCertificateFactory.PrivateRsaKey(_rsaCertificate) ?? throw new InvalidOperationException("No private key.");
		using CertificateKey key = PeerKey(_rsaCertificate);
		byte[] signature = rsa.SignData(Content, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);

		HandshakeContext.VerifySignature(key, new SignedData((ushort)SignatureScheme.RsaPssRsaeSha256, signature), Content, (Versions)protocol, Offered);

		// RFC 9846, Section 4.3.3: rsa_pss_pss_* needs an id-RSASSA-PSS key, although the signature is the same.
		await Assert.That(Refusal(key, new SignedData((ushort)SignatureScheme.RsaPssPssSha256, signature), protocol)).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Covers("5246-7.4.3-5")]
	[Covers("9846-4.3.3-10")]
	[Covers("9846-4.3.3-12")]
	[Arguments(DtlsProtocols.Dtls12, true)]
	[Arguments(DtlsProtocols.Dtls12, false)]
	[Arguments(DtlsProtocols.Dtls13, true)]
	[Arguments(DtlsProtocols.Dtls13, false)]
	public async Task PssKey_TakesOnlyTheRsaPssPssSchemesItsParametersAllow(DtlsProtocols protocol, bool withParameters)
	{
		using X509Certificate2 root = TestCertificateFactory.CreateEcdsaRoot();
		using RSA rsa = TestCertificateFactory.PrivateRsaKey(_rsaCertificate) ?? throw new InvalidOperationException("No private key.");
		using X509Certificate2 certificate = TestCertificateFactory.CreatePssCertificate(rsa, withParameters ? TestCertificateFactory.PssParameters(Sha256Oid, Sha256Oid, 32) : null, root);
		using CertificateKey key = PeerKey(certificate);
		byte[] pssSha256 = rsa.SignData(Content, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
		byte[] pssSha384 = rsa.SignData(Content, HashAlgorithmName.SHA384, RSASignaturePadding.Pss);

		HandshakeContext.VerifySignature(key, new SignedData((ushort)SignatureScheme.RsaPssPssSha256, pssSha256), Content, (Versions)protocol, Offered);

		// Parameters that name SHA-256 allow no other hash; without them the key takes any (RFC 9846, Section 4.3.3; RFC 4055, Section 3.1).
		await Assert.That(Refusal(key, new SignedData((ushort)SignatureScheme.RsaPssPssSha384, pssSha384), protocol)).IsEqualTo(withParameters ? TlsAlertDescription.IllegalParameter : null);
		// rsa_pss_rsae_* needs an rsaEncryption key, and an id-RSASSA-PSS key signs with RSASSA-PSS alone.
		await Assert.That(Refusal(key, new SignedData((ushort)SignatureScheme.RsaPssRsaeSha256, pssSha256), protocol)).IsEqualTo(TlsAlertDescription.IllegalParameter);
		await Assert.That(Refusal(key, new SignedData((ushort)SignatureScheme.RsaPkcs1Sha256, rsa.SignData(Content, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)), protocol)).IsEqualTo(TlsAlertDescription.IllegalParameter);
		await Assert.That(key.Type).IsEqualTo(CertificateKeyType.RsaPss);
	}

	[Test]
	[Covers("9846-4.3.3-10")]
	[Covers("9846-4.3.3-12")]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task LocalPssKey_MakesOnlyTheRsaPssPssSchemeItsParametersAllow(DtlsProtocols protocol)
	{
		using RSA rsa = RSA.Create(2048);
		// An application's key that reports every RSA algorithm, as the rsaEncryption key it signs with does, for an id-RSASSA-PSS key whose parameters name SHA-384.
		using ApplicationPssKey application = new(TestCredentials.Key(rsa), TestCertificateFactory.PssSubjectPublicKeyInfo(rsa, TestCertificateFactory.PssParameters(Sha384Oid, Sha384Oid, 48)));
		using CertificateKey key = CertificateKey.FromLocalKey(application, "key", "The");
		SignatureScheme[] schemes = [.. SignatureSchemes.Handshake12, .. SignatureSchemes.Legacy];

		// RFC 9846, Section 4.3.3: rsa_pss_pss_* with the hash of the parameters alone, and neither rsa_pss_rsae_* nor RSASSA-PKCS1-v1_5, whatever the key reports.
		await Assert.That(string.Join(",", schemes.Where(scheme => SignatureSchemes.Fits(scheme, key, (Versions)protocol)))).IsEqualTo(nameof(SignatureScheme.RsaPssPssSha384));
		await Assert.That(SignatureSchemes.Select([(ushort)SignatureScheme.RsaPssPssSha256, (ushort)SignatureScheme.RsaPssRsaeSha384, (ushort)SignatureScheme.RsaPkcs1Sha384], key, (Versions)protocol)).IsNull();
		await Assert.That(SignatureSchemes.SelectRsaPkcs1([(ushort)SignatureScheme.RsaPkcs1Sha256, (ushort)SignatureScheme.RsaPkcs1Sha256Legacy], key, (Versions)protocol)).IsNull();
	}

	[Test]
	[Covers("9963-3-4")]
	[Arguments((ushort)0x0420)]
	[Arguments((ushort)0x0520)]
	[Arguments((ushort)0x0620)]
	public async Task LegacyRsaPkcs1Signature_IsTakenOnlyInDtls13WhenOffered(ushort scheme)
	{
		using RSA rsa = TestCertificateFactory.PrivateRsaKey(_rsaCertificate) ?? throw new InvalidOperationException("No private key.");
		using CertificateKey key = PeerKey(_rsaCertificate);
		HashAlgorithmName hash = scheme switch { 0x0420 => HashAlgorithmName.SHA256, 0x0520 => HashAlgorithmName.SHA384, _ => HashAlgorithmName.SHA512 };
		SignedData signature = new(scheme, rsa.SignData(Content, hash, RSASignaturePadding.Pkcs1));
		ushort[] offered = SignatureSchemes.CertificateRequestCodes13(legacy: true);

		HandshakeContext.VerifySignature(key, signature, Content, Versions.V13, offered);

		// RFC 9963, Section 3: "Servers MUST NOT accept these code points if not offered in the CertificateRequest message", and they are defined for TLS 1.3 alone, so a 1.2 handshake refuses them even when listed.
		await Assert.That(Refusal(key, signature, DtlsProtocols.Dtls13, SignatureSchemes.CertificateRequestCodes13(legacy: false))).IsEqualTo(TlsAlertDescription.IllegalParameter);
		await Assert.That(Refusal(key, signature, DtlsProtocols.Dtls12, offered)).IsEqualTo(TlsAlertDescription.IllegalParameter);
		await Assert.That(SignatureSchemes.CertificateRequestCodes13(legacy: false)).IsSameReferenceAs(SignatureSchemes.Codes13);
	}

	[Test]
	[Covers("8422-5.10-4")]
	[Covers("8701-3.1-17")]
	[Covers("8701-3.1-18")]
	[CoversIndirectly("8701-4.1-5")]
	[CoversIndirectly("8701-4.1-7")]
	[Covers("9155-1-1")]
	[Covers("9155-4-2")]
	[Covers("9155-5-2")]
	[Covers("9325-4.5-5")]
	[Covers("9846-4.3.3-14")]
	[Covers("9846-4.5.1.3-6")]
	[Covers("9846-4.5.2-7")]
	[Covers("9847-D7")]
	[Arguments((ushort)0x0101)]
	[Arguments((ushort)0x0103)]
	[Arguments((ushort)0x0201)]
	[Arguments((ushort)0x0203)]
	public async Task Md5OrSha1Signature_IsRefusedWithIllegalParameter(ushort scheme)
	{
		using CertificateKey key = PeerKey(_rsaCertificate);

		// RFC 9155, Sections 4 and 5: rsa_pkcs1_md5, ecdsa_md5, rsa_pkcs1_sha1 and ecdsa_sha1, of the TLS 1.2 HashAlgorithm md5 (1) and sha1 (2).
		await Assert.That(Refusal(key, new SignedData(scheme, new byte[256]), DtlsProtocols.Dtls12)).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Covers("9846-4.5.2-8")]
	[Covers("9846-4.5.2-9")]
	public async Task InvalidRsaSignature_IsRefusedWithDecryptError()
	{
		using CertificateKey key = PeerKey(_rsaCertificate);

		// RFC 9846, Section 4.5.2.
		await Assert.That(Refusal(key, new SignedData((ushort)SignatureScheme.RsaPssRsaeSha256, new byte[256]), DtlsProtocols.Dtls13)).IsEqualTo(TlsAlertDescription.DecryptError);
	}

	[Test]
	[Covers("8422-5.10-3")]
	[Covers("9846-4.5.2-8")]
	[Covers("9846-4.5.2-9")]
	[Arguments(256)]
	[Arguments(384)]
	[Arguments(521)]
	public async Task MalformedEcdsaSignature_IsRefusedWithDecryptError(int curve)
	{
		using X509Certificate2 certificate = CreateEcdsaCertificate(curve);
		using ECDsa signer = TestCertificateFactory.PrivateEcdsaKey(certificate) ?? throw new InvalidOperationException("No private key.");
		using CertificateKey key = PeerKey(certificate);
		(SignatureScheme scheme, HashAlgorithmName hash, string order) = curve switch
		{
			256 => (SignatureScheme.EcdsaSecp256r1Sha256, HashAlgorithmName.SHA256, P256Order),
			384 => (SignatureScheme.EcdsaSecp384r1Sha384, HashAlgorithmName.SHA384, P384Order),
			_ => (SignatureScheme.EcdsaSecp521r1Sha512, HashAlgorithmName.SHA512, P521Order)
		};
		byte[] signature = signer.SignData(Content, hash, DSASignatureFormat.Rfc3279DerSequence);
		AsnDecoder.ReadSequence(signature, AsnEncodingRules.DER, out int offset, out int length, out _);
		ReadOnlySpan<byte> contents = signature.AsSpan(offset, length);
		byte[] r = AsnDecoder.ReadIntegerBytes(contents, AsnEncodingRules.DER, out int consumed).ToArray();
		byte[] s = AsnDecoder.ReadIntegerBytes(contents.Slice(consumed), AsnEncodingRules.DER, out _).ToArray();
		// The minimal INTEGER contents of n, so that only the range check refuses it.
		byte[] n = Convert.FromHexString(order);
		n = n[0] >= 0x80 ? [0, .. n] : n;
		byte[] negative = r is [0, ..] ? r.AsSpan(1).ToArray() : [(byte)(r[0] | 0x80), .. r.AsSpan(1)];
		byte[] body = [.. Tlv(0x02, r), .. Tlv(0x02, s)];
		Dictionary<string, byte[]> invalid = new()
		{
			["empty"] = [],
			["empty sequence"] = [0x30, 0x00],
			["r || s"] = signer.SignData(Content, hash, DSASignatureFormat.IeeeP1363FixedFieldConcatenation),
			["trailing byte"] = [.. signature, 0],
			["long-form length"] = [0x30, 0x82, (byte)(body.Length >> 8), (byte)body.Length, .. body],
			["indefinite length"] = [0x30, 0x80, .. body, 0, 0],
			["set"] = Tlv(0x31, body),
			["padded r"] = Tlv(0x30, [.. Tlv(0x02, [0, .. r]), .. Tlv(0x02, s)]),
			["negative r"] = Tlv(0x30, [.. Tlv(0x02, negative), .. Tlv(0x02, s)]),
			["zero r"] = Tlv(0x30, [.. Tlv(0x02, [0]), .. Tlv(0x02, s)]),
			["r = n"] = Tlv(0x30, [.. Tlv(0x02, n), .. Tlv(0x02, s)]),
			["s = n"] = Tlv(0x30, [.. Tlv(0x02, r), .. Tlv(0x02, n)]),
			["r as an OCTET STRING"] = Tlv(0x30, [.. Tlv(0x04, r), .. Tlv(0x02, s)]),
			["three integers"] = Tlv(0x30, [.. body, .. Tlv(0x02, [1])]),
			["swapped"] = Tlv(0x30, [.. Tlv(0x02, s), .. Tlv(0x02, r)])
		};

		// The BCL's DER signature (ANSI X9.62, RFC 8422, Section 5.10) verifies; any other encoding of it, an r or s outside [1, n − 1], and a signature that does not verify are refused without an exception (RFC 9846, Section 4.5.2).
		await Assert.That(Refusal(key, new SignedData((ushort)scheme, signature), DtlsProtocols.Dtls13)).IsNull();

		foreach ((string name, byte[] variant) in invalid)
		{
			await Assert.That(Refusal(key, new SignedData((ushort)scheme, variant), DtlsProtocols.Dtls13)).IsEqualTo(TlsAlertDescription.DecryptError).Because(name);
		}
	}

	[Test]
	[Covers("8422-5.3-1")]
	[Covers("8422-5.9-1")]
	[Arguments(256, "off the curve")]
	[Arguments(384, "off the curve")]
	[Arguments(521, "off the curve")]
	[Arguments(256, "compressed")]
	[Arguments(256, "hybrid")]
	[Arguments(256, "infinity")]
	[Arguments(256, "one byte")]
	[Arguments(256, "a P-384 point")]
	[Arguments(521, "a P-256 point")]
	public async Task EcdsaKeyThatIsNotAnUncompressedPointOnItsCurve_IsABadCertificate(int curve, string change)
	{
		using X509Certificate2 root = TestCertificateFactory.CreateEcdsaRoot();
		(ECCurve named, string curveOid) = curve switch
		{
			256 => (ECCurve.NamedCurves.nistP256, "1.2.840.10045.3.1.7"),
			384 => (ECCurve.NamedCurves.nistP384, "1.3.132.0.34"),
			_ => (ECCurve.NamedCurves.nistP521, "1.3.132.0.35")
		};
		using ECDsa ecdsa = ECDsa.Create(named);
		using ECDsa other = ECDsa.Create(change is "a P-384 point" ? ECCurve.NamedCurves.nistP384 : ECCurve.NamedCurves.nistP256);
		byte[] point = UncompressedPoint(ecdsa);
		byte[] offCurve = point.ToArray();
		offCurve[^1] ^= 1;
		byte[] infinity = new byte[point.Length];
		infinity[0] = 0x04;
		byte[] changed = change switch
		{
			"off the curve" => offCurve,
			"compressed" => [(byte)(2 + (point[^1] & 1)), .. point.AsSpan(1, (point.Length - 1) / 2)],
			"hybrid" => [(byte)(6 + (point[^1] & 1)), .. point.AsSpan(1)],
			"infinity" => infinity,
			"one byte" => [0x00],
			_ => UncompressedPoint(other)
		};
		// SubjectPublicKeyInfo of id-ecPublicKey with the curve of the key (RFC 5480, Section 2).
		AsnWriter writer = new(AsnEncodingRules.DER);
		using (writer.PushSequence())
		{
			using (writer.PushSequence())
			{
				writer.WriteObjectIdentifier(EcPublicKeyOid);
				writer.WriteObjectIdentifier(curveOid);
			}

			writer.WriteBitString(changed);
		}

		using X509Certificate2 certificate = TestCertificateFactory.CreateCertificate(writer.Encode(), root);

		// RFC 8422, Sections 5.3 and 5.9 (RFC 5480): the key of id-ecPublicKey with a named curve is an uncompressed point on that curve; the peer's certificate is refused otherwise.
		await Assert.That(LoadRefusal(certificate)).IsEqualTo(TlsAlertDescription.BadCertificate);
	}

	[Test]
	[Arguments(Sha256Oid, Sha256Oid, 20)]
	[Arguments(Sha256Oid, Sha1Oid, 32)]
	[Arguments(Sha1Oid, Sha1Oid, 20)]
	[Arguments(Sha384Oid, Sha256Oid, 48)]
	public async Task PssKeyWithParametersThatTlsDoesNotAllow_IsABadCertificate(string hash, string mgfHash, int saltLength)
	{
		using X509Certificate2 root = TestCertificateFactory.CreateEcdsaRoot();
		using RSA rsa = RSA.Create(2048);
		using X509Certificate2 certificate = TestCertificateFactory.CreatePssCertificate(rsa, TestCertificateFactory.PssParameters(hash, mgfHash, saltLength), root);

		// RFC 9846, Section 4.3.3: MGF1 with the hash, and a salt as long as the hash.
		await Assert.That(LoadRefusal(certificate)).IsEqualTo(TlsAlertDescription.BadCertificate);
	}

	[Test]
	[Covers("8422-5.3-1")]
	[Covers("8422-5.9-2")]
	[Covers("8422-5.9-6")]
	[Arguments("3045300706032B65710500033A005FD7449B59B461FD2CE787EC616AD46A1DA1342485A70E1F8A0EA75D80E96778EDF124769B46C7061BD6783DF1E50F6CD1FA1ABEAFE8256180")]
	[Arguments("302C300706032B65700500032100D75A980182B10AB7D54BFED3C964073A0EE172F3DAA62325AF021A68F707511A")]
	[Arguments("3056301006072A8648CE3D020106052B8104000A0342000479BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8")]
	public async Task KeyOfAnotherAlgorithmOrCurve_IsUnsupported(string subjectPublicKeyInfo)
	{
		// Ed448 and Ed25519 with NULL parameters, which RFC 8410, Section 3 leaves absent; and ECDSA on secp256k1.
		using X509Certificate2 root = TestCertificateFactory.CreateEcdsaRoot();
		using X509Certificate2 certificate = TestCertificateFactory.CreateCertificate(Convert.FromHexString(subjectPublicKeyInfo), root);

		await Assert.That(LoadRefusal(certificate)).IsEqualTo(TlsAlertDescription.UnsupportedCertificate);
	}

	[Test]
	[Covers("8422-5.9-4")]
	[Covers("8422-5.9-5")]
	[Covers("8422-5.9-6")]
	[MatrixDataSource]
	public async Task EdDsaKey_TakesItsOwnSchemeAlone([Matrix(DtlsProtocols.Dtls12, DtlsProtocols.Dtls13)] DtlsProtocols protocol, [Matrix(true, false)] bool ed25519)
	{
		using CertificateKey key = ed25519
			? Ed25519PeerKey("D75A980182B10AB7D54BFED3C964073A0EE172F3DAA62325AF021A68F707511A")
			: Ed448PeerKey("5fd7449b59b461fd2ce787ec616ad46a1da1342485a70e1f8a0ea75d80e96778edf124769b46c7061bd6783df1e50f6cd1fa1abeafe8256180");
		(SignatureScheme own, SignatureScheme other) = ed25519 ? (SignatureScheme.Ed25519, SignatureScheme.Ed448) : (SignatureScheme.Ed448, SignatureScheme.Ed25519);
		List<ushort> fitting = [.. Offered.Where(scheme => SignatureSchemes.Fits((SignatureScheme)scheme, key, (Versions)protocol))];

		// RFC 8422, Section 5.9: an EdDSA key signs with its own scheme alone, and with neither the other EdDSA scheme nor an ECDSA one, though 1.2 takes those with a key on any curve.
		await Assert.That(key.Type).IsEqualTo(ed25519 ? CertificateKeyType.Ed25519 : CertificateKeyType.Ed448);
		await Assert.That(key.Curve).IsNull();
		await Assert.That(Codes(fitting)).IsEqualTo($"{(ushort)own:X4}");
		await Assert.That(SignatureSchemes.Select(Offered, key, (Versions)protocol)).IsEqualTo(own);
		await Assert.That(SignatureSchemes.Select([0x0403, 0x0503, 0x0603, (ushort)other], key, (Versions)protocol)).IsNull();
	}

	[Test]
	[Covers("8422-5.10-5")]
	[Arguments(true, "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "", "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")]
	[Arguments(true, "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb", "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72", "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00")]
	[Arguments(true, "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7", "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "af82", "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a")]
	[Arguments(false, "6c82a562cb808d10d632be89c8513ebf6c929f34ddfa8c9f63c9960ef6e348a3528c8a3fcc2f044e39a3fc5b94492f8f032e7549a20098f95b", "5fd7449b59b461fd2ce787ec616ad46a1da1342485a70e1f8a0ea75d80e96778edf124769b46c7061bd6783df1e50f6cd1fa1abeafe8256180", "", "533a37f6bbe457251f023c0d88f976ae2dfb504a843e34d2074fd823d41a591f2b233f034f628281f2fd7a22ddd47d7828c59bd0a21bfd3980ff0d2028d4b18a9df63e006c5d1c2d345b925d8dc00b4104852db99ac5c7cdda8530a113a0f4dbb61149f05a7363268c71d95808ff2e652600")]
	[Arguments(false, "c4eab05d357007c632f3dbb48489924d552b08fe0c353a0d4a1f00acda2c463afbea67c5e8d2877c5e3bc397a659949ef8021e954e0a12274e", "43ba28f430cdff456ae531545f7ecd0ac834a55d9358c0372bfa0c6c6798c0866aea01eb00742802b8438ea4cb82169c235160627b4c3a9480", "03", "26b8f91727bd62897af15e41eb43c377efb9c610d48f2335cb0bd0087810f4352541b143c4b981b7e18f62de8ccdf633fc1bf037ab7cd779805e0dbcc0aae1cbcee1afb2e027df36bc04dcecbf154336c19f0af7e0a6472905e799f1953d2a0ff3348ab21aa4adafd1d234441cf807c03a00")]
	public async Task EdDsaSignature_MatchesRfc8032(bool ed25519, string secretKey, string publicKey, string message, string signature)
	{
		// RFC 8032, Section 7.1, TESTs 1 to 3, and Section 7.4, -----Blank and -----1 octet: ed25519 and ed448 are PureEdDSA, ed448 with the empty context, which signs the message whole and always the same way (RFC 8422, Section 5.10).
		byte[] privateKey = Convert.FromHexString(secretKey);
		using ISignatureKey signer = ed25519 ? Ed25519.ImportPrivateKey(privateKey) : Ed448.ImportPrivateKey(privateKey);
		using CertificateKey local = CertificateKey.FromLocalKey(signer, "key", "The");
		using CertificateKey peer = ed25519 ? Ed25519PeerKey(publicKey) : Ed448PeerKey(publicKey);
		SignatureScheme scheme = ed25519 ? SignatureScheme.Ed25519 : SignatureScheme.Ed448;
		byte[] content = Convert.FromHexString(message);
		byte[] expected = Convert.FromHexString(signature);
		byte[] tampered = [.. expected];
		tampered[0] ^= 1;

		await Assert.That(Convert.ToHexStringLower(local.Sign(scheme, content))).IsEqualTo(signature);
		await Assert.That(peer.Verify(scheme, content, expected)).IsTrue();
		await Assert.That(peer.Verify(scheme, content, tampered)).IsFalse();
	}

	[Test]
	[Covers("8422-5.10-6")]
	public async Task Ed448SignatureWithAContext_IsNoEd448Signature()
	{
		// RFC 8032, Section 7.4, -----1 octet (with context): the key and the message of -----1 octet, signed with the context "foo".
		// ed448 takes the empty context (RFC 8422, Section 5.10), so this signature does not verify, while that of -----1 octet does.
		using CertificateKey peer = Ed448PeerKey("43ba28f430cdff456ae531545f7ecd0ac834a55d9358c0372bfa0c6c6798c0866aea01eb00742802b8438ea4cb82169c235160627b4c3a9480");

		await Assert.That(peer.Verify(SignatureScheme.Ed448, Convert.FromHexString("03"), Convert.FromHexString("d4f8f6131770dd46f40867d6fd5d5055de43541f8c5e35abbcd001b32a89f7d2151f7647f11d8ca2ae279fb842d607217fce6e042f6815ea000c85741de5c8da1144a6a1aba7f96de42505d7a7298524fda538fccbbb754f578c1cad10d54d0d5428407e85dcbc98a49155c13764e66c3c00"))).IsFalse();
		await Assert.That(peer.Verify(SignatureScheme.Ed448, Convert.FromHexString("03"), Convert.FromHexString("26b8f91727bd62897af15e41eb43c377efb9c610d48f2335cb0bd0087810f4352541b143c4b981b7e18f62de8ccdf633fc1bf037ab7cd779805e0dbcc0aae1cbcee1afb2e027df36bc04dcecbf154336c19f0af7e0a6472905e799f1953d2a0ff3348ab21aa4adafd1d234441cf807c03a00"))).IsTrue();
	}

	[Test]
	[Covers("9846-4.5.2-8")]
	[Covers("9846-4.5.2-9")]
	[MatrixDataSource]
	public async Task InvalidEdDsaSignature_IsRefusedWithDecryptError([Matrix(DtlsProtocols.Dtls12, DtlsProtocols.Dtls13)] DtlsProtocols protocol, [Matrix(true, false)] bool ed25519)
	{
		using ISignatureKey signer = ed25519 ? Ed25519.GenerateKey() : Ed448.GenerateKey();
		using CertificateKey local = CertificateKey.FromLocalKey(signer, "key", "The");
		byte[] publicKeyInfo = new byte[signer.SubjectPublicKeyInfoLength];
		signer.ExportSubjectPublicKeyInfo(publicKeyInfo);
		using CertificateKey key = PeerKey(publicKeyInfo);
		SignatureScheme scheme = ed25519 ? SignatureScheme.Ed25519 : SignatureScheme.Ed448;
		byte[] signature = local.Sign(scheme, Content);
		byte[] tampered = [.. signature];
		tampered[0] ^= 1;
		byte[] beyondTheOrder = [.. signature];
		// S takes the second half: the top bits of the last byte of Ed25519's, or the low bit of the 57th byte of Ed448's, put it at or beyond the order of the group, which RFC 8032, Sections 5.1.7 and 5.2.7 refuse.
		beyondTheOrder[^1] |= ed25519 ? (byte)0xF0 : (byte)0x01;
		Dictionary<string, byte[]> invalid = new()
		{
			["empty"] = [],
			["tampered"] = tampered,
			["S beyond the order"] = beyondTheOrder,
			["short"] = signature.AsSpan(0, signature.Length - 1).ToArray(),
			["long"] = [.. signature, 0]
		};

		// RFC 9846, Section 4.5.2: a signature that does not verify gets decrypt_error.
		await Assert.That(Refusal(key, new SignedData((ushort)scheme, signature), protocol)).IsNull();

		foreach ((string name, byte[] variant) in invalid)
		{
			await Assert.That(Refusal(key, new SignedData((ushort)scheme, variant), protocol)).IsEqualTo(TlsAlertDescription.DecryptError).Because(name);
		}
	}

	[Test]
	[Covers("8422-5.9-2")]
	public async Task Ed25519KeyThatIsNoCanonicalPoint_IsABadCertificate()
	{
		// RFC 8032, Section 5.1.3: y = p is not the canonical encoding of any point, so no key decodes from it (RFC 8410, Section 4).
		using X509Certificate2 root = TestCertificateFactory.CreateEcdsaRoot();
		using X509Certificate2 certificate = TestCertificateFactory.CreateCertificate(Convert.FromHexString(Ed25519KeyPrefix + "EDFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF7F"), root);

		await Assert.That(LoadRefusal(certificate)).IsEqualTo(TlsAlertDescription.BadCertificate);
	}

	[Test]
	[Covers("9325-4.2-3")]
	[Covers("9846-9.1-6")]
	[Arguments(256, nameof(CertificateKeyType.EcdsaP256))]
	[Arguments(384, nameof(CertificateKeyType.EcdsaP384))]
	[Arguments(521, nameof(CertificateKeyType.EcdsaP521))]
	[Arguments(2048, nameof(CertificateKeyType.Rsa))]
	public async Task SupportedKey_IsLoaded(int size, string expected)
	{
		using X509Certificate2 certificate = size is 2048 ? TestCertificateFactory.CreateRsaSelfSigned() : CreateEcdsaCertificate(size);
		using CertificateKey key = PeerKey(certificate);

		await Assert.That(key.Type.ToString()).IsEqualTo(expected);
	}

	[Test]
	[Covers("5246-7.4.1.4.1-1")]
	[Covers("5246-7.4.1.4.1-3")]
	[Covers("7925-5-1")]
	[Covers("9155-2-1")]
	[Covers("9155-2-2")]
	[Covers("9325-4.5-6")]
	[Covers("9846-4.3.3-2")]
	[Covers("9846-4.3.3-6")]
	[Covers("9846-4.3.3-13")]
	[Covers("9846-4.3.3-19")]
	[Covers("9846-4.3.3-20")]
	[Covers("9846-9.2-3")]
	[Covers("9846-9.3-4")]
	[Covers("9847-D7")]
	[Covers("9963-3-1")]
	[Covers("9963-3-7")]
	[Arguments(TestProtocol.Tls13, false)]
	[Arguments(TestProtocol.Tls, true)]
	[Arguments(TestProtocol.Tls12, true)]
	[Arguments(TestProtocol.Dtls13, false)]
	[Arguments(TestProtocol.Dtls, true)]
	[Arguments(TestProtocol.Dtls12, true)]
	public async Task ClientHello_ListsRsaPkcs1ForHandshakesOnlyWith12(TestProtocol protocol, bool pkcs1)
	{
		ClientHello hello = Conformance.ConformanceHandshake.FirstClientHello(protocol, ClientOptions(protocol));
		List<ushort> handshake = ExtensionCodec.ParseUInt16List(hello.FindExtension(ExtensionType.SignatureAlgorithms) ?? []);
		List<ushort> certificates = ExtensionCodec.ParseUInt16List(hello.FindExtension(ExtensionType.SignatureAlgorithmsCert) ?? []);

		// RFC 9846, Section 4.3.3: the rsa_pkcs1_* schemes sign 1.3 certificates but not handshakes, and both kinds of RSASSA-PSS go before them.
		// SHA-1 is left out (RFC 9155).
		await Assert.That(Codes(handshake)).IsEqualTo(pkcs1 ? "0403,0503,0603,0807,0808,0804,0805,0806,0809,080A,080B,0401,0501,0601" : "0403,0503,0603,0807,0808,0804,0805,0806,0809,080A,080B");
		await Assert.That(Codes(certificates)).IsEqualTo("0403,0503,0603,0807,0808,0804,0805,0806,0809,080A,080B,0401,0501,0601");
	}

	[Test]
	[Covers("9155-3-1")]
	[Covers("9846-4.4.2-6")]
	[Covers("9847-D9")]
	[Covers("9963-3-7")]
	[Covers("10015-2-6")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task CertificateRequest_TakesRsaAndEcdsaKeys(TestProtocol protocol)
	{
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		using ProtocolPeers peers = new(protocol, ClientOptionsWithCertificate(clientCertificate, protocol), ServerOptionsTrusting(clientCertificate, required: true));
		byte[]? body = null;
		peers.Server.Core.OutgoingMessageFilter = (type, message) =>
		{
			if (type is HandshakeType.CertificateRequest)
			{
				body = message;
			}

			return message;
		};

		peers.Handshake();
		byte[] received = body ?? throw new InvalidOperationException("No CertificateRequest.");
		bool version12 = protocol.Versions is DtlsProtocols.Dtls12;
		CertificateRequestMessage request = version12 ? CertificateRequestMessage.Parse12(received) : CertificateRequestMessage.Parse13(received);

		// RFC 5246, Section 7.4.4 and RFC 8422, Section 5.5: rsa_sign and ecdsa_sign.
		// Only the version 1.2 request lists rsa_pkcs1_sha256 for CertificateVerify (RFC 9846, Section 4.3.3).
		await Assert.That(Convert.ToHexString(request.CertificateTypes ?? [])).IsEqualTo(version12 ? "0140" : "");
		await Assert.That(request.SignatureSchemes.Contains((ushort)SignatureScheme.RsaPssRsaeSha256) && request.SignatureSchemes.Contains((ushort)SignatureScheme.RsaPssPssSha256)).IsTrue();
		await Assert.That(request.SignatureSchemes.Contains((ushort)SignatureScheme.RsaPkcs1Sha256)).IsEqualTo(version12);
		await Assert.That(request.SignatureSchemes.Contains(0x0201) || request.SignatureSchemes.Contains(0x0203)).IsFalse();
		// RFC 9963, Section 3: the rsa_pkcs1_*_legacy code points are off by default, in signature_algorithms_cert too.
		byte[]? certificateSchemes = version12 ? null : Extension.Find(Conformance.HandshakeEdits.ExtensionsOf(HandshakeType.CertificateRequest, received), ExtensionType.SignatureAlgorithmsCert);
		List<ushort> listed = [.. request.SignatureSchemes, .. certificateSchemes is null ? [] : ExtensionCodec.ParseUInt16List(certificateSchemes)];
		await Assert.That(version12 || certificateSchemes is not null).IsTrue();
		await Assert.That(listed.Intersect([(ushort)0x0420, (ushort)0x0520, (ushort)0x0620])).IsEmpty();
	}

	private static string Codes(IEnumerable<ushort> schemes)
	{
		return string.Join(",", schemes.Select(static scheme => $"{scheme:X4}"));
	}

	private static CertificateKey PeerKey(X509Certificate2 certificate)
	{
		(_, CertificateKey key) = HandshakeContext.LoadChain([certificate.RawData]);
		return key;
	}

	private static CertificateKey PeerKey(byte[] subjectPublicKeyInfo)
	{
		return CertificateKey.FromSubjectPublicKeyInfo(SubjectPublicKeyInfo.Decode(subjectPublicKeyInfo)) ?? throw new InvalidOperationException("The key is not supported.");
	}

	private static CertificateKey Ed25519PeerKey(string publicKey)
	{
		return PeerKey(Convert.FromHexString(Ed25519KeyPrefix + publicKey));
	}

	private static CertificateKey Ed448PeerKey(string publicKey)
	{
		return PeerKey(Convert.FromHexString(Ed448KeyPrefix + publicKey));
	}

	private static TlsAlertDescription? LoadRefusal(X509Certificate2 certificate)
	{
		try
		{
			PeerKey(certificate).Dispose();
			return null;
		}
		catch (AlertException exception)
		{
			return exception.Alert;
		}
	}

	private static TlsAlertDescription? Refusal(CertificateKey key, SignedData signature, DtlsProtocols protocol, IReadOnlyList<ushort>? offered = null)
	{
		try
		{
			HandshakeContext.VerifySignature(key, signature, Content, (Versions)protocol, offered ?? Offered);
			return null;
		}
		catch (AlertException exception)
		{
			return exception.Alert;
		}
	}

	private static byte[] UncompressedPoint(ECDsa key)
	{
		ECParameters parameters = key.ExportParameters(false);
		return [0x04, .. parameters.Q.X ?? [], .. parameters.Q.Y ?? []];
	}

	private static byte[] Tlv(byte tag, ReadOnlySpan<byte> contents)
	{
		byte[] length = contents.Length < 0x80 ? [(byte)contents.Length] : [0x81, (byte)contents.Length];
		return [tag, .. length, .. contents];
	}

	private static X509Certificate2 CreateEcdsaCertificate(int size)
	{
		using ECDsa ecdsa = ECDsa.Create(size switch
		{
			256 => ECCurve.NamedCurves.nistP256,
			384 => ECCurve.NamedCurves.nistP384,
			_ => ECCurve.NamedCurves.nistP521
		});
		CertificateRequest request = new("CN=localhost", ecdsa, HashAlgorithmName.SHA256);
		return TestCertificateFactory.CreateSelfSigned(request, ecdsa, TimeSpan.FromDays(1));
	}
}
