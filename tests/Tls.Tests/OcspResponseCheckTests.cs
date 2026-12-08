using CryptoBase.Abstractions.Signatures;
using CryptoBase.Signatures.Ecdsa;
using CryptoBase.Signatures.MLDsa;
using CryptoBase.X509;
using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Tls.Tests;

/// <summary>
/// What <see cref="TlsCertificateContext.UpdateOcspResponse" /> takes as the response that a server staples: one that a client which asked for it would take (RFC 6960, Sections 3.2, 4.2.2.1 and 4.2.2.2; RFC 6066, Section 8), and nothing else; <see cref="TlsCertificateContext.UpdateOcspResponseUnchecked" /> takes any bytes.
/// </summary>
public sealed class OcspResponseCheckTests : IDisposable
{
	private const string ServerAuthOid = "1.3.6.1.5.5.7.3.1";

	private const string OcspSigningOid = "1.3.6.1.5.5.7.3.9";

	/// <summary>A private-enterprise OID unrecognized by the OCSP validator.</summary>
	private const string UnknownExtensionOid = "1.3.6.1.4.1.55555.99";

	/// <summary>The allowance for the clocks of responders and clients, by which a server stops stapling a response before its nextUpdate.</summary>
	private static readonly TimeSpan FiveMinutes = TimeSpan.FromMinutes(5);

	private readonly X509Certificate2 _root = TestCertificateFactory.CreateEcdsaRoot();
	private readonly X509Certificate2 _otherRoot = TestCertificateFactory.CreateEcdsaRoot();
	private readonly ECDsa _rootKey;
	private readonly ECDsa _otherRootKey;
	private readonly ECDsa _responderKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
	private readonly X509Certificate2 _leaf;
	private readonly X509Certificate2 _otherLeaf;

	public OcspResponseCheckTests()
	{
		_rootKey = TestCertificateFactory.PrivateEcdsaKey(_root) ?? throw new InvalidOperationException();
		_otherRootKey = TestCertificateFactory.PrivateEcdsaKey(_otherRoot) ?? throw new InvalidOperationException();
		_leaf = Issue(_root, _rootKey);
		_otherLeaf = Issue(_root, _rootKey);
	}

	public void Dispose()
	{
		_root.Dispose();
		_otherRoot.Dispose();
		_rootKey.Dispose();
		_otherRootKey.Dispose();
		_responderKey.Dispose();
		_leaf.Dispose();
		_otherLeaf.Dispose();
	}

	[Test]
	[Arguments(false)]
	[Arguments(true)]
	public async Task ResponseOfTheIssuer_IsTaken_UntilFiveMinutesBeforeItsNextUpdate(bool responderByKey)
	{
		TlsCertificateContext context = TestCredentials.Context(_leaf, [_root]);
		TestOcspResponse template = new() { ResponderByKey = responderByKey };
		byte[] response = template.Encode(_leaf, _root, _root, _rootKey);

		context.UpdateOcspResponse(response);

		// The issuing CA signs the response and identifies itself by subject name or public key hash (RFC 6960, Section 4.2.2.2).
		// Stapling stops five minutes before nextUpdate to allow for client clock skew.
		await Assert.That(Convert.ToHexString(context.OcspResponse.Span)).IsEqualTo(Convert.ToHexString(response));
		await Assert.That(context.OcspResponseExpiration).IsEqualTo(Seconds(template.NextUpdate) - FiveMinutes);
	}

	[Test]
	[Arguments(false)]
	[Arguments(true)]
	public async Task ResponseOfADelegatedResponder_IsTaken_UntilTheResponderCertificateExpires(bool responderByKey)
	{
		TlsCertificateContext context = TestCredentials.Context(_leaf, [_root]);
		using X509Certificate2 responder = TestOcspResponse.CreateResponder(_responderKey, _root, _rootKey, validity: TimeSpan.FromMinutes(30));
		using X509Certificate2 unrelated = TestCertificateFactory.CreateEcdsaSelfSigned();
		byte[] response = new TestOcspResponse { ResponderByKey = responderByKey, Certificates = [unrelated, responder] }.Encode(_leaf, _root, responder, _responderKey);

		context.UpdateOcspResponse(response);

		// RFC 6960, Section 4.2.2.2: a responder whose certificate the CA issued with id-kp-OCSPSigning signs for it, and the response carries that certificate, here after one that has nothing to do with it.
		// A client refuses the response once that certificate has expired, which here comes before the nextUpdate, so the server stops stapling it 5 minutes before then.
		await Assert.That(Convert.ToHexString(context.OcspResponse.Span)).IsEqualTo(Convert.ToHexString(response));
		await Assert.That(context.OcspResponseExpiration).IsEqualTo(new DateTimeOffset(responder.NotAfter.ToUniversalTime()) - FiveMinutes);
	}

	[Test]
	public async Task ResponseOfAnRsaIssuer_IsTaken()
	{
		using X509Certificate2 root = TestCertificateFactory.CreateRsaRoot();
		using RSA rootKey = TestCertificateFactory.PrivateRsaKey(root) ?? throw new InvalidOperationException();
		using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		using X509Certificate2 issued = TestCertificateFactory.Create("CN=localhost", new PublicKey(key), root.SubjectName, X509SignatureGenerator.CreateForRSA(rootKey, RSASignaturePadding.Pkcs1));
		using X509Certificate2 leaf = TestCertificateFactory.WithPrivateKey(issued, key);
		TlsCertificateContext context = TestCredentials.Context(leaf, [root]);
		byte[] response = new TestOcspResponse().Encode(leaf, root, root, rootKey);

		context.UpdateOcspResponse(response);

		// The issuer signs this response with sha256WithRSAEncryption.
		await Assert.That(Convert.ToHexString(context.OcspResponse.Span)).IsEqualTo(Convert.ToHexString(response));
		await Assert.That(() => context.UpdateOcspResponse(new TestOcspResponse { BadSignature = true }.Encode(leaf, root, root, rootKey))).Throws<ArgumentException>().WithMessageContaining("not signed by an authorized responder");
	}

	[Test]
	public async Task ResponseWithoutNextUpdate_IsRefused_ButGoesUnchecked()
	{
		TlsCertificateContext context = TestCredentials.Context(_leaf, [_root]);
		byte[] response = new TestOcspResponse { NextUpdate = null }.Encode(_leaf, _root, _root, _rootKey);

		// RFC 6960, Section 4.2.2.1 allows it: "If nextUpdate is not set, the responder is indicating that newer revocation information is available all the time."
		// But a client of RFC 5019 or RFC 9919 must reject it, and the others take it for as long as they each see fit, so there is no time until which a server could staple it; the message points to the method that sets it all the same.
		await Assert.That(() => context.UpdateOcspResponse(response)).Throws<ArgumentException>().WithParameterName("ocspResponse").And.WithMessageContaining(nameof(TlsCertificateContext.UpdateOcspResponseUnchecked));
		await Assert.That(context.OcspResponse.IsEmpty).IsTrue();

		context.UpdateOcspResponseUnchecked(response);

		await Assert.That(Convert.ToHexString(context.OcspResponse.Span)).IsEqualTo(Convert.ToHexString(response));
		await Assert.That(context.OcspResponseExpiration).IsNull();
	}

	[Test]
	public async Task ThisUpdate_IsTakenUpToFiveMinutesAhead()
	{
		TlsCertificateContext context = TestCredentials.Context(_leaf, [_root]);
		ManualTimeProvider time = WholeSecondClock();
		DateTimeOffset now = time.GetUtcNow();
		byte[] withinSkew = new TestOcspResponse { ThisUpdate = now + new TimeSpan(0, 4, 59), NextUpdate = now.AddHours(1) }.Encode(_leaf, _root, _root, _rootKey);
		byte[] beyondSkew = new TestOcspResponse { ThisUpdate = now + new TimeSpan(0, 5, 1), NextUpdate = now.AddHours(1) }.Encode(_leaf, _root, _root, _rootKey);

		// The fixed clock distinguishes responses one second inside and outside the five-minute skew allowance.
		await Assert.That(() => context.UpdateOcspResponse(beyondSkew, timeProvider: time)).Throws<ArgumentException>().WithMessageContaining("yet to come");

		context.UpdateOcspResponse(withinSkew, timeProvider: time);

		await Assert.That(Convert.ToHexString(context.OcspResponse.Span)).IsEqualTo(Convert.ToHexString(withinSkew));
		await Assert.That(context.OcspResponseExpiration).IsEqualTo(now.AddHours(1) - FiveMinutes);
	}

	[Test]
	public async Task NextUpdate_IsTakenOnlyAtLeastFiveMinutesAhead()
	{
		TlsCertificateContext context = TestCredentials.Context(_leaf, [_root]);
		ManualTimeProvider time = WholeSecondClock();
		DateTimeOffset now = time.GetUtcNow();
		byte[] tooSoon = new TestOcspResponse { NextUpdate = now + new TimeSpan(0, 4, 59) }.Encode(_leaf, _root, _root, _rootKey);
		byte[] longEnough = new TestOcspResponse { NextUpdate = now + new TimeSpan(0, 5, 1) }.Encode(_leaf, _root, _root, _rootKey);

		// A server stops stapling a response 5 minutes before its nextUpdate, so one that has less than that left would go no more.
		await Assert.That(() => context.UpdateOcspResponse(tooSoon, timeProvider: time)).Throws<ArgumentException>().WithMessageContaining("expires too soon");

		context.UpdateOcspResponse(longEnough, timeProvider: time);

		await Assert.That(context.OcspResponseExpiration).IsEqualTo(now.AddSeconds(1));
	}

	[Test]
	public async Task DelegatedResponderCertificate_IsTakenUpToFiveMinutesBeforeItsNotBefore_AndUntilFiveMinutesBeforeItsNotAfter()
	{
		TlsCertificateContext context = TestCredentials.Context(_leaf, [_root]);
		ManualTimeProvider time = WholeSecondClock();
		DateTimeOffset now = time.GetUtcNow();
		using X509Certificate2 withinSkew = TestOcspResponse.CreateResponder(_responderKey, _root, _rootKey, notBefore: now + new TimeSpan(0, 4, 59));
		using X509Certificate2 beyondSkew = TestOcspResponse.CreateResponder(_responderKey, _root, _rootKey, notBefore: now + new TimeSpan(0, 5, 1));
		using X509Certificate2 shortLived = TestOcspResponse.CreateResponder(_responderKey, _root, _rootKey, validity: TimeSpan.FromMinutes(4));
		byte[] early = new TestOcspResponse { Certificates = [beyondSkew] }.Encode(_leaf, _root, beyondSkew, _responderKey);
		byte[] expiring = new TestOcspResponse { Certificates = [shortLived] }.Encode(_leaf, _root, shortLived, _responderKey);
		byte[] taken = new TestOcspResponse { Certificates = [withinSkew] }.Encode(_leaf, _root, withinSkew, _responderKey);

		// A certificate that would do but for its validity says so, rather than that no authorized responder signed the response.
		await Assert.That(() => context.UpdateOcspResponse(early, timeProvider: time)).Throws<ArgumentException>().WithMessageContaining("valid only from");
		await Assert.That(() => context.UpdateOcspResponse(expiring, timeProvider: time)).Throws<ArgumentException>().WithMessageContaining("expires too soon");

		context.UpdateOcspResponse(taken, timeProvider: time);

		await Assert.That(Convert.ToHexString(context.OcspResponse.Span)).IsEqualTo(Convert.ToHexString(taken));
	}

	[Test]
	[Arguments("random bytes", "not a DER OCSPResponse")]
	[Arguments("data after the response", "not a DER OCSPResponse")]
	[Arguments("tryLater", "status TryLater")]
	[Arguments("another response type", "not id-pkix-ocsp-basic")]
	[Arguments("another certificate of the issuer", "no status for the certificate")]
	[Arguments("the serial number under another issuer", "no status for the certificate")]
	[Arguments("revoked", "status Revoked")]
	[Arguments("unknown", "status Unknown")]
	[Arguments("expired", "has expired")]
	[Arguments("expiring within five minutes", "expires too soon")]
	[Arguments("thisUpdate to come", "yet to come")]
	[Arguments("nextUpdate before thisUpdate", "before its thisUpdate")]
	[Arguments("never current long enough", "would never be stapled")]
	[Arguments("signature of other bytes", "not signed by an authorized responder")]
	[Arguments("signature of another key in the name of the issuer", "not signed by an authorized responder")]
	[Arguments("responder without an extended key usage", "not signed by an authorized responder")]
	[Arguments("responder for serverAuth", "not signed by an authorized responder")]
	[Arguments("responder of another CA", "not signed by an authorized responder")]
	[Arguments("responder that the issuer did not sign", "not signed by an authorized responder")]
	[Arguments("responder that has expired", "certificate a client would not take at this time: it has expired")]
	[Arguments("responder that has expired and that the issuer did not sign", "not signed by an authorized responder")]
	[Arguments("responder whose certificate is left out", "not signed by an authorized responder")]
	[Arguments("responder whose key the library does not verify", "The responder's key cannot be imported")]
	[Arguments("responder with a critical extension that the library does not know", "critical extension 1.3.6.1.4.1.55555.99")]
	[Arguments("responder with a critical extension that does not decode", "has an extension that does not decode")]
	[Arguments("responder with a critical basic constraints that encodes the default cA", "has an extension that does not decode")]
	[Arguments("responder with a critical extension that the library does not know and that has expired", "critical extension 1.3.6.1.4.1.55555.99")]
	[Arguments("responder with a critical extension that the library does not know and that the issuer did not sign", "not signed by an authorized responder")]
	public async Task UnsatisfactoryResponse_IsRefused_AndLeavesTheOneBeforeIt(string kind, string message)
	{
		if (kind is "responder with a critical extension that does not decode" && OperatingSystem.IsMacOS())
		{
			Skip.Test("macOS loads no certificate whose basicConstraints does not decode, so the test cannot make the responder.");
		}

		TlsCertificateContext context = TestCredentials.Context(_leaf, [_root]);
		byte[] before = new TestOcspResponse().Encode(_leaf, _root, _root, _rootKey);
		context.UpdateOcspResponse(before);
		DateTimeOffset now = DateTimeOffset.UtcNow;
		TimeSpan expired = TimeSpan.FromSeconds(-30);
		X509Extension unknownCritical = new(UnknownExtensionOid, [0x05, 0x00], critical: true);
		byte[] response = kind switch
		{
			"random bytes" => RandomNumberGenerator.GetBytes(48),
			"data after the response" => [.. before, 0],
			"tryLater" => new TestOcspResponse { Status = OcspResponseStatus.TryLater }.Encode(_leaf, _root, _root, _rootKey),
			"another response type" => new TestOcspResponse { ResponseType = "1.3.6.1.5.5.7.48.1.99" }.Encode(_leaf, _root, _root, _rootKey),
			"another certificate of the issuer" => new TestOcspResponse().Encode(_otherLeaf, _root, _root, _rootKey),
			// The CertID has the serial number of the leaf, and the hashes of a CA that did not issue it; the leaf's CA signs it all the same.
			"the serial number under another issuer" => new TestOcspResponse().Encode(_leaf, _otherRoot, _root, _rootKey),
			"revoked" => new TestOcspResponse { CertificateStatus = TestOcspResponse.CertStatus.Revoked }.Encode(_leaf, _root, _root, _rootKey),
			"unknown" => new TestOcspResponse { CertificateStatus = TestOcspResponse.CertStatus.Unknown }.Encode(_leaf, _root, _root, _rootKey),
			"expired" => new TestOcspResponse { ThisUpdate = now.AddHours(-2), NextUpdate = now.AddMinutes(-1) }.Encode(_leaf, _root, _root, _rootKey),
			"expiring within five minutes" => new TestOcspResponse { NextUpdate = now.AddMinutes(4) }.Encode(_leaf, _root, _root, _rootKey),
			"thisUpdate to come" => new TestOcspResponse { ThisUpdate = now.AddMinutes(10), NextUpdate = now.AddHours(2) }.Encode(_leaf, _root, _root, _rootKey),
			"nextUpdate before thisUpdate" => new TestOcspResponse { ThisUpdate = now.AddMinutes(4), NextUpdate = now.AddMinutes(2) }.Encode(_leaf, _root, _root, _rootKey),
			// Both times are within the skew allowance, but the five-minute margin ends stapling before thisUpdate.
			"never current long enough" => new TestOcspResponse { ThisUpdate = now.AddMinutes(4), NextUpdate = now.AddMinutes(8) }.Encode(_leaf, _root, _root, _rootKey),
			"signature of other bytes" => new TestOcspResponse { BadSignature = true }.Encode(_leaf, _root, _root, _rootKey),
			"signature of another key in the name of the issuer" => new TestOcspResponse().Encode(_leaf, _root, _root, _responderKey),
			"responder without an extended key usage" => SignedBy(TestOcspResponse.CreateResponder(_responderKey, _root, _rootKey, usage: null)),
			"responder for serverAuth" => SignedBy(TestOcspResponse.CreateResponder(_responderKey, _root, _rootKey, ServerAuthOid)),
			"responder of another CA" => SignedBy(TestOcspResponse.CreateResponder(_responderKey, _otherRoot, _otherRootKey)),
			// Issued in the name of the leaf's CA, but with the key of another.
			"responder that the issuer did not sign" => SignedBy(TestOcspResponse.CreateResponder(_responderKey, _root, _otherRootKey)),
			"responder that has expired" => SignedBy(TestOcspResponse.CreateResponder(_responderKey, _root, _rootKey, validity: expired)),
			// Its validity is not told unless it is otherwise an authorized responder.
			"responder that has expired and that the issuer did not sign" => SignedBy(TestOcspResponse.CreateResponder(_responderKey, _root, _otherRootKey, validity: expired)),
			"responder whose certificate is left out" => SignedWithoutTheResponderCertificate(),
			// The response is signed with an algorithm that the library verifies, and by another key: the responder's own is refused on import, before it could be tried.
			"responder whose key the library does not verify" => SignedBy(TestOcspResponse.CreateResponder(UnknownPublicKey(), _root, _rootKey)),
			// RFC 5280, Section 4.2: "A certificate-using system MUST reject the certificate if it encounters a critical extension it does not recognize or a critical extension that contains information that it cannot process."
			// Either is told only of a certificate that is otherwise a responder.
			"responder with a critical extension that the library does not know" => SignedBy(TestOcspResponse.CreateResponder(_responderKey, _root, _rootKey, extensions: [unknownCritical])),
			// The basicConstraints value is an INTEGER where its SEQUENCE belongs.
			"responder with a critical extension that does not decode" => SignedBy(TestOcspResponse.CreateResponder(_responderKey, _root, _rootKey, extensions: [new X509Extension("2.5.29.19", [0x02, 0x01, 0x00], critical: true)])),
			// The basicConstraints value explicitly encodes the default cA FALSE, which DER omits (X.690, Section 11.5).
			"responder with a critical basic constraints that encodes the default cA" => SignedBy(TestOcspResponse.CreateResponder(_responderKey, _root, _rootKey, extensions: [new X509Extension("2.5.29.19", [0x30, 0x03, 0x01, 0x01, 0x00], critical: true)])),
			"responder with a critical extension that the library does not know and that has expired" => SignedBy(TestOcspResponse.CreateResponder(_responderKey, _root, _rootKey, validity: expired, extensions: [unknownCritical])),
			"responder with a critical extension that the library does not know and that the issuer did not sign" => SignedBy(TestOcspResponse.CreateResponder(_responderKey, _root, _otherRootKey, extensions: [unknownCritical])),
			_ => throw new ArgumentOutOfRangeException(nameof(kind))
		};

		// A client that asked for the response would fail the handshake over each of these (RFC 6066, Section 8), so the context refuses them, says why, and keeps stapling the response it had.
		await Assert.That(() => context.UpdateOcspResponse(response)).Throws<ArgumentException>().WithParameterName("ocspResponse").And.WithMessageContaining(message);
		await Assert.That(Convert.ToHexString(context.OcspResponse.Span)).IsEqualTo(Convert.ToHexString(before));

		byte[] SignedBy(X509Certificate2 responder)
		{
			using (responder)
			{
				return new TestOcspResponse { Certificates = [responder] }.Encode(_leaf, _root, responder, _responderKey);
			}
		}

		byte[] SignedWithoutTheResponderCertificate()
		{
			using X509Certificate2 selfSigned = TestCertificateFactory.CreateEcdsaSelfSigned();
			using X509Certificate2 responder = TestOcspResponse.CreateResponder(_responderKey, _root, _rootKey);
			return new TestOcspResponse { Certificates = [selfSigned] }.Encode(_leaf, _root, responder, _responderKey);
		}
	}

	[Test]
	[Covers("6066-8-4")]
	// The context checks the response alike for both protocols, which staple the same bytes.
	[RunsTls]
	[RunsDtls]
	[Arguments("unknown extension in the responseExtensions", "critical extension 1.3.6.1.4.1.55555.99 in its responseExtensions")]
	[Arguments("nonce in the responseExtensions", "critical extension 1.3.6.1.5.5.7.48.1.2 in its responseExtensions")]
	[Arguments("unknown extension in the SingleResponse of the certificate", "critical extension 1.3.6.1.4.1.55555.99 in the singleExtensions of a SingleResponse")]
	[Arguments("unknown extension in the SingleResponse of another certificate", "critical extension 1.3.6.1.4.1.55555.99 in the singleExtensions of a SingleResponse")]
	[Arguments("unknown extension in the SingleResponse of a revoked certificate", "status Revoked")]
	public async Task ResponseWithACriticalExtensionOfItsOwn_IsRefused_AndLeavesTheOneBeforeIt(string kind, string message)
	{
		TlsCertificateContext context = TestCredentials.Context(_leaf, [_root]);
		byte[] before = new TestOcspResponse().Encode(_leaf, _root, _root, _rootKey);
		context.UpdateOcspResponse(before);
		X509Extension[] unknown = [new X509Extension(UnknownExtensionOid, [0x05, 0x00], critical: true)];
		byte[] response = kind switch
		{
			"unknown extension in the responseExtensions" => new TestOcspResponse { ResponseExtensions = unknown }.Encode(_leaf, _root, _root, _rootKey),
			// id-pkix-ocsp-nonce (RFC 6960, Section 4.4.1), which binds a response to the request of one client and so to none whose handshake staples it.
			"nonce in the responseExtensions" => new TestOcspResponse { ResponseExtensions = [Nonce(critical: true)] }.Encode(_leaf, _root, _root, _rootKey),
			"unknown extension in the SingleResponse of the certificate" => new TestOcspResponse { SingleExtensions = unknown }.Encode(_leaf, _root, _root, _rootKey),
			"unknown extension in the SingleResponse of another certificate" => new TestOcspResponse { OtherResponses = [(_otherLeaf, unknown)] }.Encode(_leaf, _root, _root, _rootKey),
			"unknown extension in the SingleResponse of a revoked certificate" => new TestOcspResponse { CertificateStatus = TestOcspResponse.CertStatus.Revoked, SingleExtensions = unknown }.Encode(_leaf, _root, _root, _rootKey),
			_ => throw new ArgumentOutOfRangeException(nameof(kind))
		};

		// RFC 6960, Section 4.4 applies the X.509 critical-extension rule (RFC 5280, Section 4.2) to OCSP responses.
		// An unprocessed critical extension invalidates the response even when it appears in a different SingleResponse.
		// The context processes no response extension itself, so it refuses every critical one and says where it is.
		// The revocation of the certificate is told first, as the application has to learn of it whatever else the response holds.
		await Assert.That(() => context.UpdateOcspResponse(response)).Throws<ArgumentException>().WithParameterName("ocspResponse").And.WithMessageContaining(message);
		await Assert.That(Convert.ToHexString(context.OcspResponse.Span)).IsEqualTo(Convert.ToHexString(before));
	}

	[Test]
	[Covers("6066-8-4")]
	[RunsTls]
	[RunsDtls]
	public async Task ResponseWithExtensionsThatAreNotCritical_IsTaken()
	{
		TlsCertificateContext context = TestCredentials.Context(_leaf, [_root]);
		X509Extension[] unknown = [new X509Extension(UnknownExtensionOid, [0x05, 0x00], critical: false)];
		byte[] response = new TestOcspResponse { ResponseExtensions = [Nonce(critical: false)], SingleExtensions = unknown, OtherResponses = [(_otherLeaf, unknown)] }.Encode(_leaf, _root, _root, _rootKey);

		context.UpdateOcspResponse(response);

		// A client ignores an extension that it does not recognize unless it is critical (RFC 6960, Sections 4.1.2 and 4.4), so a nonce and an extension that the library does not know, each non-critical, leave the response one that it takes.
		await Assert.That(Convert.ToHexString(context.OcspResponse.Span)).IsEqualTo(Convert.ToHexString(response));
	}

	[Test]
	[Arguments(null, "")]
	[Arguments(X509RevocationReason.KeyCompromise, " for KeyCompromise")]
	public async Task RevokedResponse_IsRefused_WithTheTimeAndReasonOfTheRevocation(X509RevocationReason? reason, string suffix)
	{
		TlsCertificateContext context = TestCredentials.Context(_leaf, [_root]);
		TestOcspResponse template = new() { CertificateStatus = TestOcspResponse.CertStatus.Revoked, RevocationReason = reason };
		byte[] response = template.Encode(_leaf, _root, _root, _rootKey);

		// The exception is how the application learns of the revocation, so it reports the revocation time and reason from the response.
		await Assert.That(() => context.UpdateOcspResponse(response)).Throws<ArgumentException>().WithMessageContaining($"status Revoked at {Seconds(template.ThisUpdate):u}{suffix}, with which");
	}

	[Test]
	[Arguments(false)]
	[Arguments(true)]
	public async Task ResponseUnderAnIssuerThatDidNotSignTheCertificate_IsRefused(bool delegated)
	{
		// A CA of the name of the leaf's CA, with another key, as an application may hold after its CA moved to a new key: the chain names the old CA by its name alone, and the response, which it or its delegated responder signs, gives the leaf's status under that CA's name and key.
		using X509Certificate2 namesake = SelfSigned(_otherRootKey, _root.SubjectName);
		using X509Certificate2 responder = TestOcspResponse.CreateResponder(_responderKey, namesake, _otherRootKey);
		TlsCertificateContext context = TestCredentials.Context(_leaf, [namesake]);
		byte[] before = new TestOcspResponse().Encode(_leaf, _root, _root, _rootKey);
		context.UpdateOcspResponse(before, TestCredentials.Decode(_root));
		byte[] response = delegated
			? new TestOcspResponse { Certificates = [responder] }.Encode(_leaf, namesake, responder, _responderKey)
			: new TestOcspResponse().Encode(_leaf, namesake, namesake, _otherRootKey);

		// RFC 6960, Section 4.2.2.2: a delegation counts "only if the delegation certificate and the certificate being checked for revocation were signed by the same key", and the CA's own response answers for what it signed.
		// A client takes the CA whose key verifies the leaf, whose CertID is not this one.
		await Assert.That(() => context.UpdateOcspResponse(response)).Throws<ArgumentException>().WithParameterName("ocspResponse").And.WithMessageContaining("did not sign the certificate");
		await Assert.That(Convert.ToHexString(context.OcspResponse.Span)).IsEqualTo(Convert.ToHexString(before));
	}

	[Test]
	public async Task ResponseUnderAnIssuerWhoseKeySignsNoHandshake_IsTaken()
	{
		using MLDsa65 rootKey = MLDsa65.GenerateKey();
		using EcdsaP256 leafKey = EcdsaP256.GenerateKey();
		Certificate root = TestCertificateFactory.CreateRoot(rootKey, SignatureAlgorithm.MLDsa65);
		Certificate leaf = TestCertificateFactory.CreateLeaf(root, rootKey, SignatureAlgorithm.MLDsa65, leafKey);
		// A delegated responder with an ECDSA key, as TestOcspResponse signs with platform keys alone.
		CertificateBuilder builder = new(new X500DistinguishedName("CN=Test Responder").RawData);
		X509EnhancedKeyUsageExtension usage = new([new Oid(OcspSigningOid)], false);
		builder.Extensions.Add(new CertificateExtension("2.5.29.37", usage.Critical, usage.RawData));
		Certificate responder = builder.CreateSigned(root, rootKey, SignatureAlgorithm.MLDsa65, SubjectPublicKeyInfo.Decode(_responderKey.ExportSubjectPublicKeyInfo()), DateTimeOffset.UtcNow.AddMinutes(-1), root.NotAfter);
		using X509Certificate2 platformLeaf = X509CertificateLoader.LoadCertificate(leaf.Encoded.Span);
		using X509Certificate2 platformRoot = X509CertificateLoader.LoadCertificate(root.Encoded.Span);
		using X509Certificate2 platformResponder = X509CertificateLoader.LoadCertificate(responder.Encoded.Span);
		byte[] response = new TestOcspResponse { Certificates = [platformResponder] }.Encode(platformLeaf, platformRoot, platformResponder, _responderKey);
		TlsCertificateContext context = TlsCertificateContext.Create([leaf, root], leafKey);

		context.UpdateOcspResponse(response);

		// The CA's ML-DSA key signs certificates, among them the responder's, but no handshake, and a client's validator verifies with any key that CryptoBase takes.
		await Assert.That(Convert.ToHexString(context.OcspResponse.Span)).IsEqualTo(Convert.ToHexString(response));
	}

	[Test]
	public async Task ResponseWithTimestampsThatDoNotDecode_IsRefused()
	{
		TlsCertificateContext context = TestCredentials.Context(_leaf, [_root]);
		byte[] before = new TestOcspResponse().Encode(_leaf, _root, _root, _rootKey);
		context.UpdateOcspResponse(before);
		byte[] response = new TestOcspResponse { SingleExtensions = [new X509Extension(TestLog.OcspExtensionOid, TestLog.ExtensionValue([0, 0]), critical: false)] }.Encode(_leaf, _root, _root, _rootKey);

		// A client that asks for signed certificate timestamps refuses a response whose list for its certificate does not decode (RFC 6962, Section 3.3; RFC 6066, Section 8), even with timestamps from elsewhere.
		await Assert.That(() => context.UpdateOcspResponse(response)).Throws<ArgumentException>().WithParameterName("ocspResponse").And.WithMessageContaining("signed certificate timestamps");
		await Assert.That(Convert.ToHexString(context.OcspResponse.Span)).IsEqualTo(Convert.ToHexString(before));
	}

	[Test]
	public async Task ResponseUnderAnIssuerOfAnotherName_IsRefused()
	{
		// A certificate of the key of the leaf's CA under another name, as a renamed CA may hold: its key verifies the leaf and signs the response, but a client finds the issuer by the leaf's issuer name, and so neither this certificate nor the responder that the response names by its name.
		using X509Certificate2 renamed = SelfSigned(_rootKey, new X500DistinguishedName("CN=Test Renamed Root"));
		TlsCertificateContext context = TestCredentials.Context(_leaf, [_root]);
		byte[] response = new TestOcspResponse().Encode(_leaf, renamed, renamed, _rootKey);

		await Assert.That(() => context.UpdateOcspResponse(response, TestCredentials.Decode(renamed))).Throws<ArgumentException>().WithParameterName("ocspResponse").And.WithMessageContaining("not the certificate's issuer name");
		await Assert.That(context.OcspResponse.IsEmpty).IsTrue();
	}

	[Test]
	public async Task LeafThatIsNotSelfSigned_IsNotItsOwnIssuer()
	{
		using ECDsa leafKey = TestCertificateFactory.PrivateEcdsaKey(_leaf) ?? throw new InvalidOperationException("No ECDSA key.");
		TlsCertificateContext context = TestCredentials.Context(_leaf, [_root]);
		byte[] response = new TestOcspResponse().Encode(_leaf, _leaf, _leaf, leafKey);

		// The leaf did not sign itself, so a status under its own name and key, which it signs as its own responder, is none that a client finds for it (RFC 6960, Section 4.1.1).
		await Assert.That(() => context.UpdateOcspResponse(response, TestCredentials.Decode(_leaf))).Throws<ArgumentException>().WithParameterName("ocspResponse").And.WithMessageContaining("did not sign the certificate");
	}

	[Test]
	public async Task SelfIssuedLeafThatTheLibraryCannotVerify_IsNotTakenForSelfSigned()
	{
		using ECDsa leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		X500DistinguishedName name = new("CN=Test Self-Issued");
		// Its issuer is its subject and it has no authority key identifier, as a self-signed certificate may, but another key signed it, with ECDSA and SHA-1, which the library does not verify.
		TestCertificateFactory.SignatureGenerator generator = new(_otherRootKey, TestCertificateFactory.AlgorithmIdentifier("1.2.840.10045.4.1", nullParameters: false), data => _otherRootKey.SignData(data, HashAlgorithmName.SHA1, DSASignatureFormat.Rfc3279DerSequence));
		using X509Certificate2 issued = TestCertificateFactory.Create(name.Name, new PublicKey(leafKey), name, generator);
		using X509Certificate2 leaf = TestCertificateFactory.WithPrivateKey(issued, leafKey);
		TlsCertificateContext context = TestCredentials.Context(leaf);
		byte[] response = new TestOcspResponse().Encode(leaf, leaf, leaf, leafKey);

		// Names and key identifiers alone do not tell a self-signed leaf from one that another key signed, so the check verifies the leaf's signature, which it cannot.
		await Assert.That(() => context.UpdateOcspResponse(response)).Throws<NotSupportedException>();
		await Assert.That(() => context.UpdateOcspResponse(response, TestCredentials.Decode(leaf))).Throws<NotSupportedException>();
		await Assert.That(context.OcspResponse.IsEmpty).IsTrue();
	}

	[Test]
	public async Task DelegatedResponder_WithCriticalExtensionsThatTheCheckProcesses_IsTaken()
	{
		TlsCertificateContext context = TestCredentials.Context(_leaf, [_root]);
		SubjectAlternativeNameBuilder names = new();
		names.AddDnsName("ocsp.example");
		X509Extension[] extensions =
		[
			new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.9")], critical: true),
			new X509BasicConstraintsExtension(false, false, 0, critical: true),
			names.Build(critical: true),
			// id-pkix-ocsp-nocheck, which RFC 6960, Section 4.2.2.2.1 asks to be non-critical, but which a client recognizes either way.
			new X509Extension("1.3.6.1.5.5.7.48.1.5", [0x05, 0x00], critical: true),
			// An extension that the library does not know, which a client may ignore as it is not critical.
			new X509Extension("1.3.6.1.4.1.55555.99", [0x05, 0x00], critical: false)
		];
		using X509Certificate2 responder = TestOcspResponse.CreateResponder(_responderKey, _root, _rootKey, usage: null, extensions: extensions);
		byte[] response = new TestOcspResponse { Certificates = [responder] }.Encode(_leaf, _root, responder, _responderKey);

		context.UpdateOcspResponse(response);

		// RFC 5280, Section 4.2: the critical extensions are the key usage and the extended key usage, which the check reads, basic constraints, which ask nothing of a certificate that issues none, a subject alternative name, of whose names the check uses none, and id-pkix-ocsp-nocheck, which asks what the check does anyway: not to check the revocation of the responder.
		await Assert.That(Convert.ToHexString(context.OcspResponse.Span)).IsEqualTo(Convert.ToHexString(response));
	}

	[Test]
	public async Task ResponseSignedWithAnAlgorithmThatTheLibraryDoesNotVerify_IsRefusedAsNotSupported()
	{
		TlsCertificateContext context = TestCredentials.Context(_leaf, [_root]);
		// id-dsa-with-sha256, which the library verifies nothing with.
		byte[] response = new TestOcspResponse { SignatureAlgorithmOid = "2.16.840.1.101.3.4.3.2" }.Encode(_leaf, _root, _root, _rootKey);

		await Assert.That(() => context.UpdateOcspResponse(response)).Throws<NotSupportedException>().WithMessageContaining("2.16.840.1.101.3.4.3.2");
		await Assert.That(context.OcspResponse.IsEmpty).IsTrue();
	}

	[Test]
	public async Task LeafThatIsAloneInItsChain_NeedsItsIssuer_WhichTheCallerGives()
	{
		TlsCertificateContext context = TestCredentials.Context(_leaf);
		byte[] response = new TestOcspResponse().Encode(_leaf, _root, _root, _rootKey);

		// Checking the CertID issuer key hash and the signature on the response or delegated responder certificate requires the issuer.
		await Assert.That(() => context.UpdateOcspResponse(response)).Throws<ArgumentException>().WithParameterName("issuer").And.WithMessageContaining(nameof(TlsCertificateContext.UpdateOcspResponseUnchecked));
		await Assert.That(context.OcspResponse.IsEmpty).IsTrue();
		await Assert.That(() => context.UpdateOcspResponse(response, TestCredentials.Decode(_otherRoot))).Throws<ArgumentException>().WithMessageContaining("no status for the certificate");

		context.UpdateOcspResponse(response, TestCredentials.Decode(_root));

		await Assert.That(Convert.ToHexString(context.OcspResponse.Span)).IsEqualTo(Convert.ToHexString(response));
	}

	[Test]
	public async Task LeafOfItsIssuersNameThatIsAloneInItsChain_NeedsItsIssuer()
	{
		// A leaf in the name of its CA, without key identifiers, which its names alone would take for self-signed: its own key does not verify its signature, so it is not its own issuer.
		using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		CertificateRequest request = new(_root.SubjectName, key, HashAlgorithmName.SHA256);
		DateTimeOffset now = DateTimeOffset.UtcNow;
		using X509Certificate2 issued = request.Create(_root.SubjectName, X509SignatureGenerator.CreateForECDsa(_rootKey), now.AddMinutes(-1), now.AddDays(1), [1, 2, 3, 4]);
		using X509Certificate2 leaf = TestCertificateFactory.WithPrivateKey(issued, key);
		TlsCertificateContext context = TestCredentials.Context(leaf);
		byte[] response = new TestOcspResponse().Encode(leaf, _root, _root, _rootKey);

		await Assert.That(() => context.UpdateOcspResponse(response)).Throws<ArgumentException>().WithParameterName("issuer");

		context.UpdateOcspResponse(response, TestCredentials.Decode(_root));

		await Assert.That(Convert.ToHexString(context.OcspResponse.Span)).IsEqualTo(Convert.ToHexString(response));
	}

	[Test]
	public async Task IssuerThatTheCallerGives_ComesBeforeTheChain()
	{
		// The certificate after the leaf in the chain is the issuer that the CertID names, but the caller names another, which the context goes by.
		TlsCertificateContext context = TestCredentials.Context(_leaf, [_root]);
		byte[] response = new TestOcspResponse().Encode(_leaf, _root, _root, _rootKey);

		await Assert.That(() => context.UpdateOcspResponse(response, TestCredentials.Decode(_otherRoot))).Throws<ArgumentException>().WithMessageContaining("no status for the certificate");
		await Assert.That(context.OcspResponse.IsEmpty).IsTrue();
	}

	[Test]
	public async Task Response_IsCheckedByTheClockThatTheCallerGives()
	{
		TlsCertificateContext context = TestCredentials.Context(_leaf, [_root]);
		byte[] response = new TestOcspResponse().Encode(_leaf, _root, _root, _rootKey);
		ManualTimeProvider time = new();
		// Past the nextUpdate of the response, an hour from now.
		time.Advance(TimeSpan.FromHours(2));

		// The response is current by the system clock, which the context goes by unless the caller gives another, as that of its engines.
		await Assert.That(() => context.UpdateOcspResponse(response, timeProvider: time)).Throws<ArgumentException>().WithMessageContaining("has expired");
		await Assert.That(context.OcspResponse.IsEmpty).IsTrue();

		context.UpdateOcspResponse(response);

		await Assert.That(Convert.ToHexString(context.OcspResponse.Span)).IsEqualTo(Convert.ToHexString(response));
	}

	[Test]
	public async Task UpdateOcspResponseUnchecked_TakesAnyBytes_WithNoExpiration()
	{
		TlsCertificateContext context = TestCredentials.Context(_leaf, [_root]);
		byte[] expired = new TestOcspResponse { ThisUpdate = DateTimeOffset.UtcNow.AddHours(-2), NextUpdate = DateTimeOffset.UtcNow.AddMinutes(-1) }.Encode(_leaf, _root, _root, _rootKey);
		byte[] random = RandomNumberGenerator.GetBytes(48);

		context.UpdateOcspResponseUnchecked(expired);

		await Assert.That(Convert.ToHexString(context.OcspResponse.Span)).IsEqualTo(Convert.ToHexString(expired));
		await Assert.That(context.OcspResponseExpiration).IsNull();

		byte[] given = [.. random];
		context.UpdateOcspResponseUnchecked(given);
		given[0] ^= 1;

		await Assert.That(Convert.ToHexString(context.OcspResponse.Span)).IsEqualTo(Convert.ToHexString(random));
		await Assert.That(() => context.UpdateOcspResponseUnchecked(new byte[TlsCertificateContext.MaxOcspResponseLength + 1])).Throws<ArgumentException>().WithParameterName("ocspResponse");
		await Assert.That(Convert.ToHexString(context.OcspResponse.Span)).IsEqualTo(Convert.ToHexString(random));

		context.UpdateOcspResponseUnchecked([]);

		await Assert.That(context.OcspResponse.IsEmpty).IsTrue();
	}

	/// <summary>A localhost certificate with its private key that <paramref name="issuer" /> issues.</summary>
	private static X509Certificate2 Issue(X509Certificate2 issuer, ECDsa issuerKey)
	{
		using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		using X509Certificate2 issued = TestCertificateFactory.Create("CN=localhost", new PublicKey(key), issuer.SubjectName, X509SignatureGenerator.CreateForECDsa(issuerKey));
		return TestCertificateFactory.WithPrivateKey(issued, key);
	}

	/// <summary>An id-pkix-ocsp-nonce extension (RFC 6960, Section 4.4.1) of 16 random bytes, as the responseExtensions carry it.</summary>
	private static X509Extension Nonce(bool critical)
	{
		AsnWriter writer = new(AsnEncodingRules.DER);
		writer.WriteOctetString(RandomNumberGenerator.GetBytes(16));
		return new X509Extension("1.3.6.1.5.5.7.48.1.2", writer.Encode(), critical);
	}

	/// <summary>A public key of an algorithm that neither the library nor CryptoBase knows, of random bytes.</summary>
	private static PublicKey UnknownPublicKey()
	{
		AsnWriter writer = new(AsnEncodingRules.DER);
		using (writer.PushSequence())
		{
			using (writer.PushSequence())
			{
				writer.WriteObjectIdentifier("1.3.6.1.4.1.55555.1");
			}

			writer.WriteBitString(RandomNumberGenerator.GetBytes(64));
		}

		return PublicKey.CreateFromSubjectPublicKeyInfo(writer.Encode(), out _);
	}

	/// <summary>A CA certificate for <paramref name="key" /> that signs itself in the name of <paramref name="subject" />.</summary>
	private static X509Certificate2 SelfSigned(ECDsa key, X500DistinguishedName subject)
	{
		CertificateRequest request = new(subject, key, HashAlgorithmName.SHA256);
		request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
		DateTimeOffset now = DateTimeOffset.UtcNow;
		return request.CreateSelfSigned(now.AddMinutes(-1), now.AddDays(1));
	}

	/// <summary>A clock that does not move unless told to, set to a whole second, so that the times of a response and of a certificate, which carry none of its fraction, are those that a test gives.</summary>
	private static ManualTimeProvider WholeSecondClock()
	{
		ManualTimeProvider time = new();
		long fraction = time.GetUtcNow().Ticks % TimeSpan.TicksPerSecond;
		time.Advance(TimeSpan.FromTicks(fraction is 0 ? 0 : TimeSpan.TicksPerSecond - fraction));
		return time;
	}

	/// <summary>A time as a GeneralizedTime of an OCSP response carries it, without the fraction of its second.</summary>
	private static DateTimeOffset? Seconds(DateTimeOffset? time)
	{
		return time is { } value ? new DateTimeOffset(value.Ticks - (value.Ticks % TimeSpan.TicksPerSecond), value.Offset) : null;
	}
}
