using System.Buffers.Binary;
using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Tls.Crypto;
using Tls.Protocol;

namespace Tls.Tests.Conformance;

/// <summary>
/// RFC 9963: rsa_pkcs1_sha256_legacy, rsa_pkcs1_sha384_legacy and rsa_pkcs1_sha512_legacy let a 1.3 client whose key makes RSASSA-PKCS1-v1_5 signatures alone, as some TPMs and smart cards do, sign its CertificateVerify, when both sides allow them; over TLS and DTLS.
/// </summary>
public class Rfc9963LegacyRsaPkcs1Tests : DtlsTestBase
{
	private static readonly TlsSignatureScheme[] LegacyCodes = [(TlsSignatureScheme)0x0420, (TlsSignatureScheme)0x0520, (TlsSignatureScheme)0x0620];

	private readonly X509Certificate2 _clientCertificate = TestCertificateFactory.CreateRsaSelfSigned();

	[After(Test)]
	public void DisposeClientCertificate()
	{
		_clientCertificate.Dispose();
	}

	[Test]
	[Covers("9963-3-3")]
	[Covers("9963-3-5")]
	[Covers("9963-4-1")]
	[Covers("9963-4-2")]
	[MatrixDataSource]
	public async Task Pkcs1OnlyClientKey_AuthenticatesWithTheLegacyCodePoints([Matrix(TestProtocol.Tls13, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix] bool failsOnlyWhenSigning)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol, allowed: true, key: LegacyDeviceKey.ForCertificate(_clientCertificate, failsOnlyWhenSigning)), ServerOptions(allowed: true, required: true));
		List<byte[]> requests = Record(peers.Server, HandshakeType.CertificateRequest);
		List<byte[]> verifies = Record(peers.Client, HandshakeType.CertificateVerify);

		peers.Handshake();

		// RFC 9963, Section 3: the server MAY offer them in signature_algorithms, here after the schemes of 1.3, and not for certificates, which the rsa_pkcs1_* code points name; the client with a legacy key MAY use them, and the server accepts them.
		// A device that advertises PSS support reveals its restriction only when signing.
		// A device that rejects PSS up front skips the attempt.
		CertificateRequestMessage request = CertificateRequestMessage.Parse13(requests.Single());
		await Assert.That(request.SignatureSchemes).IsSequenceEqualTo([.. SignatureSchemes.Codes13, .. LegacyCodes]);
		await Assert.That(CertificateSignatureSchemes(requests.Single()).Intersect(LegacyCodes)).IsEmpty();
		await Assert.That(BinaryPrimitives.ReadUInt16BigEndian(verifies.Single())).IsEqualTo((ushort)0x0420);
		// RFC 9963, Section 4: "clients MUST include the mandatory NULL parameter in the DigestInfo structure and produce a valid DER [X690] encoding": the encoded message (RFC 8017, Section 9.2) ends in the SHA-256 DigestInfo with NULL parameters and the 32-byte digest.
		string encoded = Convert.ToHexString(Recover(verifies.Single()));
		string padding = encoded.Substring(0, encoded.Length - 2 * (19 + 32));
		await Assert.That(padding).IsEqualTo("0001" + new string('F', padding.Length - 6) + "00");
		await Assert.That(encoded.Substring(padding.Length, 2 * 19)).IsEqualTo("3031300D060960864801650304020105000420");
		await Assert.That(peers.Server.GetRemoteCertificate()?.Thumbprint).IsEqualTo(_clientCertificate.Thumbprint);
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("9963-3-3")]
	[Covers("9963-3-5")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task Pkcs1OnlyClientKey_AuthenticatesAfterTheHandshake(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol, allowed: true, key: LegacyDeviceKey.ForCertificate(_clientCertificate, failsOnlyWhenSigning: true)), ServerOptions(allowed: true, required: false));
		peers.Handshake();
		List<byte[]> requests = Record(peers.Server, HandshakeType.CertificateRequest);
		List<byte[]> verifies = Record(peers.Client, HandshakeType.CertificateVerify);

		peers.Server.RequestClientCertificate();
		peers.DeliverPending();

		// The request after the handshake offers them too, and the server takes them as one it listed in that request.
		await Assert.That(CertificateRequestMessage.Parse13(requests.Single()).SignatureSchemes.Intersect(LegacyCodes)).IsSequenceEqualTo(LegacyCodes);
		await Assert.That(BinaryPrimitives.ReadUInt16BigEndian(verifies.Single())).IsEqualTo((ushort)0x0420);
		await Assert.That(peers.Server.GetRemoteCertificate()?.Thumbprint).IsEqualTo(_clientCertificate.Thumbprint);
	}

	[Test]
	[Covers("9963-3-6")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task KeyThatSignsWithPss_KeepsToPss(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol, allowed: true), ServerOptions(allowed: true, required: true));
		List<byte[]> verifies = Record(peers.Client, HandshakeType.CertificateVerify);

		peers.Handshake();

		// RFC 9963, Section 3: "Clients SHOULD NOT negotiate the use of these signature algorithms with keys that support RSASSA-PSS".
		await Assert.That(BinaryPrimitives.ReadUInt16BigEndian(verifies.Single())).IsEqualTo((ushort)0x0804);
	}

	[Test]
	[Covers("9846-4.5.2-5")]
	[Covers("9963-3-6")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task KeyThatSignsWithPss_DoesNotTurnToThemWhenTheServerListsNoPss(TestProtocol protocol)
	{
		DtlsServerOptions serverOptions = ServerOptionsTrusting(_clientCertificate, required: false);
		serverOptions.ClientCertificateRequested = true;
		serverOptions.AllowLegacyRsaPkcs1ClientSignatures = true;
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol, allowed: true), serverOptions);
		// The request lists ECDSA and the legacy code points, and no RSASSA-PSS.
		peers.Server.Core.OutgoingMessageFilter = static (type, body) =>
		{
			if (type is not HandshakeType.CertificateRequest)
			{
				return body;
			}

			CertificateRequestMessage request = CertificateRequestMessage.Parse13(body);
			return new CertificateRequestMessage { Context = request.Context, SignatureSchemes = [TlsSignatureScheme.EcdsaSecp256r1Sha256, .. LegacyCodes], CertificateSignatureSchemes = SignatureSchemes.Codes, TrustAnchors = request.TrustAnchors, CompressionAlgorithms = request.CompressionAlgorithms }.Encode13();
		};
		List<int> sentChains = [];
		List<byte[]> verifies = [];
		peers.Client.Core.OutgoingMessageFilter = (type, body) =>
		{
			if (type is HandshakeType.Certificate)
			{
				sentChains.Add(CertificateMessage.Parse13(body, []).Chain.Count);
			}
			else if (type is HandshakeType.CertificateVerify)
			{
				verifies.Add(body);
			}

			return body;
		};

		peers.Handshake();

		// RFC 9963, Section 3: "Clients SHOULD NOT negotiate the use of these signature algorithms with keys that support RSASSA-PSS".
		// The key fits no scheme the server lists, so the client sends no certificate, and this server goes on without one (RFC 9846, Section 4.5.1.3).
		await Assert.That(sentChains).IsSequenceEqualTo([0]);
		await Assert.That(verifies).IsEmpty();
		await Assert.That(peers.Server.GetRemoteCertificate()).IsNull();
	}

	[Test]
	[Covers("9963-3-5")]
	[Covers("9963-3-7")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ClientThatDoesNotAllowThem_DoesNotSignWithThem(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol, allowed: false, key: LegacyDeviceKey.ForCertificate(_clientCertificate, failsOnlyWhenSigning: false)), ServerOptions(allowed: true, required: true));
		List<byte[]> verifies = Record(peers.Client, HandshakeType.CertificateVerify);

		TlsAlertDescription? alert = ConformanceHandshake.Refusal(peers.Handshake);

		// RFC 9963, Section 3: "TLS implementations SHOULD disable these code points by default".
		// The key fits no other scheme the server lists, so the client sends no certificate, which this server requires (RFC 9846, Section 4.5.1.3).
		await Assert.That(verifies).IsEmpty();
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.CertificateRequired);
	}

	[Test]
	[Covers("9963-3-3")]
	[Covers("9963-3-5")]
	[Covers("9963-3-6")]
	[Arguments(TestProtocol.Tls13, true, new[] { TlsSignatureScheme.RsaPkcs1Sha384Legacy, TlsSignatureScheme.RsaPkcs1Sha256Legacy }, (ushort)0x0520)]
	[Arguments(TestProtocol.Tls13, false, new[] { TlsSignatureScheme.RsaPkcs1Sha256Legacy }, (ushort)0x0420)]
	[Arguments(TestProtocol.Tls13, false, new[] { TlsSignatureScheme.RsaPkcs1Sha256Legacy, TlsSignatureScheme.RsaPssRsaeSha256 }, (ushort)0x0804)]
	[Arguments(TestProtocol.Dtls13, true, new[] { TlsSignatureScheme.RsaPkcs1Sha384Legacy, TlsSignatureScheme.RsaPkcs1Sha256Legacy }, (ushort)0x0520)]
	[Arguments(TestProtocol.Dtls13, false, new[] { TlsSignatureScheme.RsaPkcs1Sha256Legacy }, (ushort)0x0420)]
	[Arguments(TestProtocol.Dtls13, false, new[] { TlsSignatureScheme.RsaPkcs1Sha256Legacy, TlsSignatureScheme.RsaPssRsaeSha256 }, (ushort)0x0804)]
	public async Task ListsThatNameThem_AllowThemWithoutTheSwitch(TestProtocol protocol, bool pkcs1Only, TlsSignatureScheme[] listed, ushort expected)
	{
		DtlsClientOptions clientOptions = ClientOptions(protocol, allowed: false, key: pkcs1Only ? LegacyDeviceKey.ForCertificate(_clientCertificate, failsOnlyWhenSigning: false) : null);
		clientOptions.LocalSignatureAlgorithms = [.. listed];
		DtlsServerOptions serverOptions = ServerOptions(allowed: false, required: true);
		serverOptions.AcceptedSignatureAlgorithms = [TlsSignatureScheme.RsaPssRsaeSha256, .. LegacyCodes];
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		List<byte[]> verifies = Record(peers.Client, HandshakeType.CertificateVerify);

		peers.Handshake();

		// The client takes them in the order of its own list, not the server's, but only for a key that makes no RSASSA-PSS scheme of the list, wherever the list has it (RFC 9963, Section 3).
		// Without any RSASSA-PSS in its list, a client asks for them outright.
		await Assert.That(BinaryPrimitives.ReadUInt16BigEndian(verifies.Single())).IsEqualTo(expected);
		await Assert.That(peers.Server.GetRemoteCertificate()?.Thumbprint).IsEqualTo(_clientCertificate.Thumbprint);
	}

	[Test]
	[Covers("9963-3-6")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ListWithPssToo_DoesNotTurnToThemWhenTheServerListsNoPss(TestProtocol protocol)
	{
		DtlsClientOptions clientOptions = ClientOptions(protocol, allowed: false);
		clientOptions.LocalSignatureAlgorithms = [TlsSignatureScheme.RsaPkcs1Sha256Legacy, TlsSignatureScheme.RsaPssRsaeSha256];
		DtlsServerOptions serverOptions = ServerOptions(allowed: false, required: true);
		serverOptions.AcceptedSignatureAlgorithms = [TlsSignatureScheme.EcdsaSecp256r1Sha256, .. LegacyCodes];
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		List<byte[]> verifies = Record(peers.Client, HandshakeType.CertificateVerify);

		TlsAlertDescription? alert = ConformanceHandshake.Refusal(peers, peers.Server);

		// The key makes the RSASSA-PSS scheme of the list, so the client sends no certificate, which this server requires, rather than a legacy signature that both lists name.
		await Assert.That(verifies).IsEmpty();
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.CertificateRequired);
	}

	[Test]
	[Covers("9963-3-4")]
	[Covers("9963-3-7")]
	[MatrixDataSource]
	public async Task ServerThatDidNotOfferThem_RefusesThem([Matrix(TestProtocol.Tls13, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix] bool postHandshake)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol, allowed: true, key: LegacyDeviceKey.ForCertificate(_clientCertificate, failsOnlyWhenSigning: true)), ServerOptions(allowed: false, required: !postHandshake));
		if (postHandshake)
		{
			peers.Handshake();
		}

		// The filter appends legacy schemes to the outgoing CertificateRequest so the client uses a scheme the server did not offer.
		List<byte[]> requests = [];
		peers.Server.Core.OutgoingMessageFilter = (type, body) =>
		{
			if (type is not HandshakeType.CertificateRequest)
			{
				return body;
			}

			requests.Add(body);
			CertificateRequestMessage request = CertificateRequestMessage.Parse13(body);
			return new CertificateRequestMessage { Context = request.Context, SignatureSchemes = [.. request.SignatureSchemes, .. LegacyCodes], CertificateSignatureSchemes = SignatureSchemes.Codes, TrustAnchors = request.TrustAnchors, CompressionAlgorithms = request.CompressionAlgorithms }.Encode13();
		};
		List<byte[]> verifies = Record(peers.Client, HandshakeType.CertificateVerify);

		TlsAlertDescription? alert = postHandshake ? ConformanceHandshake.Refusal(() => { peers.Server.RequestClientCertificate(); peers.DeliverPending(); }) : ConformanceHandshake.Refusal(peers.Handshake);

		// RFC 9963, Section 3: "Servers MUST NOT accept these code points if not offered in the CertificateRequest message".
		// By default the request leaves them out, and the signature, which verifies, is refused for its scheme.
		await Assert.That(CertificateRequestMessage.Parse13(requests.Single()).SignatureSchemes.Intersect(LegacyCodes)).IsEmpty();
		await Assert.That(BinaryPrimitives.ReadUInt16BigEndian(verifies.Single())).IsEqualTo((ushort)0x0420);
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Covers("9963-4-3")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task SignatureWithoutTheNullParameters_IsRefused(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol, allowed: true, key: LegacyDeviceKey.ForCertificate(_clientCertificate, failsOnlyWhenSigning: true, withoutNullParameters: true)), ServerOptions(allowed: true, required: true));
		List<byte[]> verifies = Record(peers.Client, HandshakeType.CertificateVerify);

		TlsAlertDescription? alert = ConformanceHandshake.Refusal(peers.Handshake);

		// RFC 9963, Section 4: "clients MUST include the mandatory NULL parameter in the DigestInfo structure", and "Servers MUST reject signatures which do not meet these requirements", which 1.2 accepts for rsa_pkcs1_* (RFC 5246, Section 4.7).
		// A signature that does not verify is decrypt_error (RFC 9846, Section 4.5.2).
		await Assert.That(BinaryPrimitives.ReadUInt16BigEndian(verifies.Single())).IsEqualTo((ushort)0x0420);
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.DecryptError);
	}

	[Test]
	[Covers("9963-3-1")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task ClientHello_DoesNotListThem(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol, allowed: true), ServerOptions(allowed: true, required: true));
		List<byte[]> hellos = Record(peers.Client, HandshakeType.ClientHello);

		peers.Handshake();

		// RFC 9963, Section 3: "Clients MUST NOT advertise these values in the signature_algorithms extension of the ClientHello".
		ClientHello hello = ClientHello.Parse(hellos[0], protocol.IsStream);
		await Assert.That(ExtensionCodec.ParseCodePoints<TlsSignatureScheme>(hello.FindExtension(ExtensionType.SignatureAlgorithms) ?? throw new InvalidOperationException()).Intersect(LegacyCodes)).IsEmpty();
		await Assert.That(ExtensionCodec.ParseCodePoints<TlsSignatureScheme>(hello.FindExtension(ExtensionType.SignatureAlgorithmsCert) ?? throw new InvalidOperationException()).Intersect(LegacyCodes)).IsEmpty();
	}

	[Test]
	[Covers("9963-3-3")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task CertificateRequestOf12_DoesNotListThem(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol, allowed: true), ServerOptions(allowed: true, required: true));
		List<byte[]> requests = Record(peers.Server, HandshakeType.CertificateRequest);
		List<byte[]> verifies = Record(peers.Client, HandshakeType.CertificateVerify);

		peers.Handshake();

		// RFC 9963, Section 3 defines them for TLS 1.3; 1.2 signs with rsa_pkcs1_* (RFC 5246, Section 7.4.1.4.1), so its request is as before.
		await Assert.That(CertificateRequestMessage.Parse12(requests.Single()).SignatureSchemes).IsSequenceEqualTo(SignatureSchemes.Codes12);
		await Assert.That(BinaryPrimitives.ReadUInt16BigEndian(verifies.Single())).IsEqualTo((ushort)0x0804);
	}

	/// <summary>
	/// Options of a client of <paramref name="protocol" /> with the RSA certificate, which may use the legacy code points when <paramref name="allowed" />.
	/// <paramref name="key" /> signs for the client certificate in place of its own key, such as a key on a device that makes RSASSA-PKCS1-v1_5 alone.
	/// </summary>
	private DtlsClientOptions ClientOptions(TestProtocol protocol, bool allowed, LegacyDeviceKey? key = null)
	{
		DtlsClientOptions options = ClientOptionsWithCertificate(_clientCertificate, protocol);
		options.AllowLegacyRsaPkcs1ClientSignatures = allowed;
		if (key is not null)
		{
			options.ClientCertificateContexts = [key.CreateContext(_clientCertificate)];
		}

		return options;
	}

	/// <summary>Options of a server that trusts the RSA client certificate, and offers the legacy code points when <paramref name="allowed" />.</summary>
	private DtlsServerOptions ServerOptions(bool allowed, bool required)
	{
		DtlsServerOptions options = ServerOptionsTrusting(_clientCertificate, required);
		options.AllowLegacyRsaPkcs1ClientSignatures = allowed;
		return options;
	}

	/// <summary>Records the body of each message of <paramref name="type" /> that <paramref name="session" /> sends.</summary>
	private static List<byte[]> Record(TlsEngineBase session, HandshakeType type)
	{
		List<byte[]> bodies = [];
		session.Core.OutgoingMessageFilter = (sent, body) =>
		{
			if (sent == type)
			{
				bodies.Add(body);
			}

			return body;
		};
		return bodies;
	}

	/// <summary>Undoes the signature of a CertificateVerify with the client certificate's public key: s^e mod n (RFC 8017, Section 5.2.2).</summary>
	private byte[] Recover(byte[] certificateVerify)
	{
		ReadOnlySpan<byte> signature = certificateVerify.AsSpan(4, BinaryPrimitives.ReadUInt16BigEndian(certificateVerify.AsSpan(2)));
		using RSA key = _clientCertificate.GetRSAPublicKey() ?? throw new InvalidOperationException("Not an RSA certificate.");
		RSAParameters parameters = key.ExportParameters(includePrivateParameters: false);
		byte[] modulus = parameters.Modulus ?? throw new InvalidOperationException();
		BigInteger n = new(modulus, isUnsigned: true, isBigEndian: true);
		BigInteger e = new(parameters.Exponent, isUnsigned: true, isBigEndian: true);
		BigInteger m = BigInteger.ModPow(new BigInteger(signature, isUnsigned: true, isBigEndian: true), e, n);
		byte[] encoded = new byte[modulus.Length];
		m.TryWriteBytes(encoded.AsSpan(encoded.Length - m.GetByteCount(isUnsigned: true)), out _, isUnsigned: true, isBigEndian: true);
		return encoded;
	}

	/// <summary>The signature_algorithms_cert of a 1.3 CertificateRequest.</summary>
	private static IReadOnlyList<TlsSignatureScheme> CertificateSignatureSchemes(byte[] request)
	{
		BufferReader reader = new(request);
		reader.ReadVector8();
		return ExtensionCodec.ParseCodePoints<TlsSignatureScheme>(Extension.Find(Extension.ParseList(reader.ReadVector16()), ExtensionType.SignatureAlgorithmsCert) ?? throw new InvalidOperationException("No signature_algorithms_cert."));
	}
}
