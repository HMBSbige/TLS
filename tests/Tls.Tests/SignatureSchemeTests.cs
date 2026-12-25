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
public class SignatureSchemeTests : RsaTestBase
{
	private const string Sha1Oid = "1.3.14.3.2.26";
	private const string Sha256Oid = "2.16.840.1.101.3.4.2.1";
	private const string Sha384Oid = "2.16.840.1.101.3.4.2.2";
	private const string EcPublicKeyOid = "1.2.840.10045.2.1";

	// Base-point orders for P-256, P-384 and P-521 (SEC 2 v2.0, Sections 2.4.2, 2.5.1 and 2.6.1).
	private const string P256Order = "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551";
	private const string P384Order = "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973";
	private const string P521Order = "01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409";

	// The DER SubjectPublicKeyInfo of an Ed25519 key up to the key, whose AlgorithmIdentifier has no parameters (RFC 8410, Section 4).
	private const string Ed25519KeyPrefix = "302A300506032B6570032100";

	private static readonly byte[] Content = "content"u8.ToArray();

	/// <summary>The schemes a ClientHello that offers both versions lists, which every handshake signature these tests verify may use but for the version.</summary>
	private static readonly TlsSignatureScheme[] Offered = SignatureSchemes.Codes;

	// The library's defaults: the schemes that sign the handshakes of both versions, those of 1.2 handshakes and of certificates alone, and those of 1.3 alone, in this order.
	private static readonly ushort[] SharedDefaults = [0x0403, 0x0503, 0x0603, 0x0807, 0x0808, 0x0804, 0x0805, 0x0806, 0x0809, 0x080A, 0x080B];
	private static readonly ushort[] Pkcs1Defaults = [0x0401, 0x0501, 0x0601];
	private static readonly ushort[] MLDsaDefaults = [0x0904, 0x0905, 0x0906];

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
		CertificateKey key = TestCredentials.Context(RsaCertificate).Identity.Key;

		// RSASSA-PSS before the rsa_pkcs1_* schemes, which 1.3 handshakes do not take, and never SHA-1 (RFC 9155) or the schemes of another key type.
		await Assert.That(Selected(key, peerSchemes, protocol)).IsEqualTo(expected);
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
		await Assert.That(Selected(key, peerSchemes, protocol)).IsEqualTo(expected);
	}

	[Test]
	[Covers("9846-4.3.3-8")]
	[Covers("9846-4.5.2-6")]
	[Covers("9846-9.1-5")]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task RsaEncryptionKey_TakesRsaPssRsaeButNotRsaPssPss(DtlsProtocols protocol)
	{
		using RSA rsa = TestCertificateFactory.PrivateRsaKey(RsaCertificate) ?? throw new InvalidOperationException("No private key.");
		using CertificateKey key = PeerKey(RsaCertificate);
		byte[] signature = rsa.SignData(Content, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);

		HandshakeContext.VerifySignature(key, new SignedData((ushort)TlsSignatureScheme.RsaPssRsaeSha256, signature), Content, (Versions)protocol, Offered);

		// RFC 9846, Section 4.3.3: rsa_pss_pss_* needs an id-RSASSA-PSS key, although the signature is the same.
		await Assert.That(Refusal(key, new SignedData((ushort)TlsSignatureScheme.RsaPssPssSha256, signature), protocol)).IsEqualTo(TlsAlertDescription.IllegalParameter);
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
		using RSA rsa = RSA.Create(2048);
		using X509Certificate2 certificate = TestCertificateFactory.CreatePssCertificate(rsa, withParameters ? TestCertificateFactory.PssParameters(Sha256Oid, Sha256Oid, 32) : null, root);
		using CertificateKey key = PeerKey(certificate);
		byte[] pssSha256 = rsa.SignData(Content, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
		byte[] pssSha384 = rsa.SignData(Content, HashAlgorithmName.SHA384, RSASignaturePadding.Pss);

		HandshakeContext.VerifySignature(key, new SignedData((ushort)TlsSignatureScheme.RsaPssPssSha256, pssSha256), Content, (Versions)protocol, Offered);

		// Parameters that name SHA-256 allow no other hash; without them the key takes any (RFC 9846, Section 4.3.3; RFC 4055, Section 3.1).
		await Assert.That(Refusal(key, new SignedData((ushort)TlsSignatureScheme.RsaPssPssSha384, pssSha384), protocol)).IsEqualTo(withParameters ? TlsAlertDescription.IllegalParameter : null);
		// rsa_pss_rsae_* needs an rsaEncryption key, and an id-RSASSA-PSS key signs with RSASSA-PSS alone.
		await Assert.That(Refusal(key, new SignedData((ushort)TlsSignatureScheme.RsaPssRsaeSha256, pssSha256), protocol)).IsEqualTo(TlsAlertDescription.IllegalParameter);
		await Assert.That(Refusal(key, new SignedData((ushort)TlsSignatureScheme.RsaPkcs1Sha256, rsa.SignData(Content, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)), protocol)).IsEqualTo(TlsAlertDescription.IllegalParameter);
		await Assert.That(key.KeyAlgorithm).IsEqualTo(PublicKeyAlgorithm.RsaPss);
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
		using CertificateKey key = CertificateKey.FromLocalRawKey(application, nameof(application)).Key;
		TlsSignatureScheme[] schemes = Enum.GetValues<TlsSignatureScheme>();

		// RFC 9846, Section 4.3.3: rsa_pss_pss_* with the hash of the parameters alone, and neither rsa_pss_rsae_* nor RSASSA-PKCS1-v1_5, whatever the key reports.
		await Assert.That(schemes.Where(scheme => SignatureSchemes.Fits(scheme, key, (Versions)protocol))).IsSequenceEqualTo([TlsSignatureScheme.RsaPssPssSha384]);
		await Assert.That(SignatureSchemes.Select(schemes, [.. schemes.Except([TlsSignatureScheme.RsaPssPssSha384])], key, (Versions)protocol)).IsNull();
	}

	[Test]
	[Covers("9963-3-4")]
	[Arguments((ushort)0x0420)]
	[Arguments((ushort)0x0520)]
	[Arguments((ushort)0x0620)]
	public async Task LegacyRsaPkcs1Signature_IsTakenOnlyInDtls13WhenOffered(ushort scheme)
	{
		using RSA rsa = TestCertificateFactory.PrivateRsaKey(RsaCertificate) ?? throw new InvalidOperationException("No private key.");
		using CertificateKey key = PeerKey(RsaCertificate);
		HashAlgorithmName hash = scheme switch { 0x0420 => HashAlgorithmName.SHA256, 0x0520 => HashAlgorithmName.SHA384, _ => HashAlgorithmName.SHA512 };
		SignedData signature = new(scheme, rsa.SignData(Content, hash, RSASignaturePadding.Pkcs1));
		TlsSignatureScheme[] offered = [.. SignatureSchemes.Codes13, .. SignatureSchemes.LegacyCodes];

		HandshakeContext.VerifySignature(key, signature, Content, Versions.V13, offered);

		// RFC 9963, Section 3: "Servers MUST NOT accept these code points if not offered in the CertificateRequest message", and they are defined for TLS 1.3 alone, so a 1.2 handshake refuses them even when listed.
		await Assert.That(Refusal(key, signature, DtlsProtocols.Dtls13, SignatureSchemes.Codes13)).IsEqualTo(TlsAlertDescription.IllegalParameter);
		await Assert.That(Refusal(key, signature, DtlsProtocols.Dtls12, offered)).IsEqualTo(TlsAlertDescription.IllegalParameter);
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
		using CertificateKey key = PeerKey(RsaCertificate);

		// RFC 9155, Sections 4 and 5: rsa_pkcs1_md5, ecdsa_md5, rsa_pkcs1_sha1 and ecdsa_sha1, of the TLS 1.2 HashAlgorithm md5 (1) and sha1 (2).
		await Assert.That(Refusal(key, new SignedData(scheme, new byte[256]), DtlsProtocols.Dtls12)).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Covers("9846-4.5.2-8")]
	[Covers("9846-4.5.2-9")]
	public async Task InvalidRsaSignature_IsRefusedWithDecryptError()
	{
		using CertificateKey key = PeerKey(RsaCertificate);

		// RFC 9846, Section 4.5.2.
		await Assert.That(Refusal(key, new SignedData((ushort)TlsSignatureScheme.RsaPssRsaeSha256, new byte[256]), DtlsProtocols.Dtls13)).IsEqualTo(TlsAlertDescription.DecryptError);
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
		(TlsSignatureScheme scheme, HashAlgorithmName hash, string order) = curve switch
		{
			256 => (TlsSignatureScheme.EcdsaSecp256r1Sha256, HashAlgorithmName.SHA256, P256Order),
			384 => (TlsSignatureScheme.EcdsaSecp384r1Sha384, HashAlgorithmName.SHA384, P384Order),
			_ => (TlsSignatureScheme.EcdsaSecp521r1Sha512, HashAlgorithmName.SHA512, P521Order)
		};
		byte[] signature = signer.SignData(Content, hash, DSASignatureFormat.Rfc3279DerSequence);
		AsnDecoder.ReadSequence(signature, AsnEncodingRules.DER, out int offset, out int length, out _);
		ReadOnlySpan<byte> contents = signature.AsSpan(offset, length);
		ReadOnlySpan<byte> r = AsnDecoder.ReadIntegerBytes(contents, AsnEncodingRules.DER, out int consumed);
		ReadOnlySpan<byte> encodedS = contents.Slice(consumed);
		// The minimal INTEGER contents of n, so that only the range check refuses it.
		byte[] n = Convert.FromHexString(order);
		n = n[0] >= 0x80 ? [0, .. n] : n;
		ReadOnlySpan<byte> negative = r is [0, ..] ? r.Slice(1) : [(byte)(r[0] | 0x80), .. r.Slice(1)];
		ReadOnlySpan<byte> encodedR = contents.Slice(0, consumed);
		Dictionary<string, byte[]> invalid = new()
		{
			["empty"] = [],
			["empty sequence"] = [0x30, 0x00],
			["r || s"] = signer.SignData(Content, hash, DSASignatureFormat.IeeeP1363FixedFieldConcatenation),
			["trailing byte"] = [.. signature, 0],
			["long-form length"] = [0x30, 0x82, (byte)(contents.Length >> 8), (byte)contents.Length, .. contents],
			["indefinite length"] = [0x30, 0x80, .. contents, 0, 0],
			["set"] = Tlv(0x31, contents),
			["padded r"] = Tlv(0x30, [.. Tlv(0x02, [0, .. r]), .. encodedS]),
			["negative r"] = Tlv(0x30, [.. Tlv(0x02, negative), .. encodedS]),
			["zero r"] = Tlv(0x30, [.. Tlv(0x02, [0]), .. encodedS]),
			["r = n"] = Tlv(0x30, [.. Tlv(0x02, n), .. encodedS]),
			["s = n"] = Tlv(0x30, [.. encodedR, .. Tlv(0x02, n)]),
			["r as an OCTET STRING"] = Tlv(0x30, [.. Tlv(0x04, r), .. encodedS]),
			["three integers"] = Tlv(0x30, [.. contents, .. Tlv(0x02, [1])]),
			["swapped"] = Tlv(0x30, [.. encodedS, .. encodedR])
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
		byte[] offCurve = [.. point];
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
	[Arguments("302A300506032B656E0321000900000000000000000000000000000000000000000000000000000000000000")]
	public async Task KeyOfAnotherAlgorithmOrCurve_IsUnsupported(string subjectPublicKeyInfo)
	{
		// Ed448 and Ed25519 with NULL parameters, which RFC 8410, Section 3 leaves absent; ECDSA on secp256k1; and X25519, which signs nothing.
		using X509Certificate2 root = TestCertificateFactory.CreateEcdsaRoot();
		using X509Certificate2 certificate = TestCertificateFactory.CreateCertificate(Convert.FromHexString(subjectPublicKeyInfo), root);

		await Assert.That(LoadRefusal(certificate)).IsEqualTo(TlsAlertDescription.UnsupportedCertificate);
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
	[Arguments(256, nameof(PublicKeyAlgorithm.EcP256))]
	[Arguments(384, nameof(PublicKeyAlgorithm.EcP384))]
	[Arguments(521, nameof(PublicKeyAlgorithm.EcP521))]
	[Arguments(2048, nameof(PublicKeyAlgorithm.Rsa))]
	public async Task SupportedKey_IsLoaded(int size, string expected)
	{
		using X509Certificate2 certificate = size is 2048 ? TestCertificateFactory.CreateRsaSelfSigned() : CreateEcdsaCertificate(size);
		using CertificateKey key = PeerKey(certificate);

		await Assert.That(key.KeyAlgorithm.ToString()).IsEqualTo(expected);
	}

	[Test]
	public async Task OnlyTheAlgorithmsOfHandshakeKeys_Sign()
	{
		PublicKeyAlgorithm[] expected =
		[
			PublicKeyAlgorithm.Rsa, PublicKeyAlgorithm.RsaPss, PublicKeyAlgorithm.EcP256, PublicKeyAlgorithm.EcP384, PublicKeyAlgorithm.EcP521, PublicKeyAlgorithm.SM2,
			PublicKeyAlgorithm.Ed25519, PublicKeyAlgorithm.Ed448, PublicKeyAlgorithm.MLDsa44, PublicKeyAlgorithm.MLDsa65, PublicKeyAlgorithm.MLDsa87
		];

		await Assert.That(Enum.GetValues<PublicKeyAlgorithm>().Where(SignatureSchemes.IsHandshakeKey)).IsSequenceEqualTo(expected);
	}

	[Test]
	public async Task EveryScheme_SignsSomeHandshakes()
	{
		// A scheme without a rule would be refused, and its signature with it, without a word from the compiler.
		foreach (TlsSignatureScheme scheme in Enum.GetValues<TlsSignatureScheme>())
		{
			await Assert.That(SignatureSchemes.SignsHandshakes(scheme, Versions.V12) || SignatureSchemes.SignsHandshakes(scheme, Versions.V13)).IsTrue().Because(scheme.ToString());
		}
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
	[Covers("draft-ietf-tls-mldsa-06-3-C1")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls13)]
	[Arguments(TestProtocol.Dtls)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task ClientHello_ListsTheSchemesOfTheVersionsItOffers(TestProtocol protocol)
	{
		ClientHello hello = Conformance.ConformanceHandshake.FirstClientHello(protocol, ClientOptions(protocol));
		List<ushort> handshake = ExtensionCodec.ParseUInt16List(hello.FindExtension(ExtensionType.SignatureAlgorithms) ?? []);
		List<ushort> certificates = ExtensionCodec.ParseUInt16List(hello.FindExtension(ExtensionType.SignatureAlgorithmsCert) ?? []);

		// RFC 9846, Section 4.3.3: the rsa_pkcs1_* schemes sign 1.3 certificates but not handshakes, and both kinds of RSASSA-PSS go before them.
		// The ML-DSA schemes are of 1.3 alone (draft-ietf-tls-mldsa-06), so a client of 1.2 alone lists them for nothing.
		// SHA-1 is left out (RFC 9155).
		ushort[] pkcs1 = protocol.Versions.HasFlag(DtlsProtocols.Dtls12) ? Pkcs1Defaults : [];
		ushort[] mlDsa = protocol.Versions.HasFlag(DtlsProtocols.Dtls13) ? MLDsaDefaults : [];
		await Assert.That(handshake).IsSequenceEqualTo([.. SharedDefaults, .. pkcs1, .. mlDsa]);
		await Assert.That(certificates).IsSequenceEqualTo([.. SharedDefaults, .. Pkcs1Defaults, .. mlDsa]);
	}

	[Test]
	[Covers("9155-3-1")]
	[Covers("9846-4.4.2-6")]
	[Covers("9847-D9")]
	[Covers("9963-3-7")]
	[Covers("10015-2-6")]
	[Covers("draft-ietf-tls-mldsa-06-3-C1")]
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
		byte[] expectedTypes = version12 ? [0x01, 0x40] : [];
		await Assert.That(request.CertificateTypes ?? []).IsSequenceEqualTo(expectedTypes);
		// Only the version 1.2 request lists the rsa_pkcs1_* schemes for CertificateVerify (RFC 9846, Section 4.3.3), and only that of 1.3 the ML-DSA ones.
		// Neither lists SHA-1 (RFC 9155) or, by default, the rsa_pkcs1_*_legacy code points (RFC 9963, Section 3).
		await Assert.That(request.SignatureSchemes.Select(static scheme => (ushort)scheme)).IsSequenceEqualTo([.. SharedDefaults, .. version12 ? Pkcs1Defaults : MLDsaDefaults]);
		ushort[] expectedCertificateSchemes = version12 ? [] : [.. SharedDefaults, .. Pkcs1Defaults, .. MLDsaDefaults];
		await Assert.That((request.CertificateSignatureSchemes ?? []).Select(static scheme => (ushort)scheme)).IsSequenceEqualTo(expectedCertificateSchemes);
	}

	/// <summary>The code point that <paramref name="key" /> signs with by default for a peer that lists <paramref name="peerSchemes" />; 0 for none.</summary>
	private static ushort Selected(CertificateKey key, ushort[] peerSchemes, DtlsProtocols protocol)
	{
		return (ushort)(SignatureSchemes.Select(SignatureSchemes.PreferencesOf(key.KeyAlgorithm), [.. peerSchemes.Select(static code => (TlsSignatureScheme)code)], key, (Versions)protocol)?.Scheme ?? 0);
	}

	private static CertificateKey PeerKey(X509Certificate2 certificate)
	{
		return HandshakeContext.LoadChain([certificate.RawData]).Key;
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

	private static TlsAlertDescription? Refusal(CertificateKey key, SignedData signature, DtlsProtocols protocol, IReadOnlyList<TlsSignatureScheme>? offered = null)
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
