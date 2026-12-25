using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Tls.Engine;
using Tls.Protocol;
using static Tls.Tests.Conformance.ConformanceHandshake;
using static Tls.Tests.Conformance.HandshakeEdits;

namespace Tls.Tests.Conformance;

/// <summary>
/// TLS 1.2 and DTLS 1.2 handshake signatures with MD5 or SHA-1 (RFC 9155, Sections 4 and 5), in a whole handshake.
/// Each signature verifies with its declared hash, isolating the prohibited hash as the cause of rejection.
/// </summary>
public class Rfc9155SignatureHashTests : ProtocolTestBase
{
	private readonly X509Certificate2 _rsaCertificate = TestCertificateFactory.CreateRsaSelfSigned();

	[After(Test)]
	public void DisposeRsaCertificate()
	{
		_rsaCertificate.Dispose();
	}

	[Test]
	[Covers("9155-1-1")]
	[Covers("9155-4-2")]
	[Covers("9847-D7")]
	[MatrixDataSource]
	public async Task ServerKeyExchangeSignedWithMd5OrSha1_IsRefusedWithIllegalParameter([Matrix(TestProtocol.Tls12, TestProtocol.Dtls12)] TestProtocol protocol, [Matrix((ushort)0x0101, (ushort)0x0201, (ushort)0x0103, (ushort)0x0203)] ushort scheme)
	{
		X509Certificate2 certificate = (scheme & 0xFF) is 1 ? _rsaCertificate : Cert;
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.CertificateValidator = Trusting(certificate);
		DtlsServerOptions serverOptions = new() { ServerCertificateContexts = [TestCredentials.Context(certificate)] };
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		peers.Server.Core.OutgoingMessageFilter = (type, body) =>
		{
			if (type is not HandshakeType.ServerKeyExchange)
			{
				return body;
			}

			// The signature covers client_random, server_random and ServerECDHParams (RFC 8422, Section 5.4).
			HandshakeContext context = HandshakeContextOf(peers.Server);
			byte[] parameters = KeyExchangeMessages.ParseServerKeyExchange(body, psk: false).Parameters;
			return KeyExchangeMessages.EncodeEcdheServerKeyExchange(parameters, Sign(certificate, scheme, [.. context.ClientRandom, .. context.ServerRandom, .. parameters]));
		};

		TlsAlertDescription? alert = Refusal(peers, peers.Client);

		// 9155-4-2: "If the client receives a ServerKeyExchange message indicating MD5 or SHA-1, then it MUST abort the connection with an illegal_parameter alert."
		// 9155-1-1: "MD5 and SHA-1 MUST NOT be used for digital signatures".
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Covers("9155-1-1")]
	[Covers("9155-5-2")]
	[Covers("9847-D7")]
	[MatrixDataSource]
	public async Task CertificateVerifySignedWithMd5OrSha1_IsRefusedWithIllegalParameter([Matrix(TestProtocol.Tls12, TestProtocol.Dtls12)] TestProtocol protocol, [Matrix((ushort)0x0101, (ushort)0x0201, (ushort)0x0103, (ushort)0x0203)] ushort scheme)
	{
		X509Certificate2 certificate = (scheme & 0xFF) is 1 ? _rsaCertificate : Cert;
		using ProtocolPeers peers = new(protocol, ClientOptionsWithCertificate(certificate, protocol), ServerOptionsTrusting(certificate, required: true));
		// A 1.2 CertificateVerify signs the handshake messages so far (RFC 5246, Section 7.4.8), which DTLS 1.2 gives with its own message headers.
		peers.Client.Core.OutgoingMessageFilter = (type, body) => type is HandshakeType.CertificateVerify ? Sign(certificate, scheme, HandshakeContextOf(peers.Client).Transcript.GetBytes((Versions)protocol.Versions).ToArray()).Encode() : body;

		TlsAlertDescription? alert = Refusal(peers, peers.Server);

		// 9155-5-2: "If a server receives a CertificateVerify message with MD5 or SHA-1, it MUST abort the connection with an illegal_parameter alert."
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Covers("9155-4-1")]
	[MatrixDataSource]
	public async Task ServerOfferedMd5AndSha1First_SignsTheServerKeyExchangeWithoutThem([Matrix(TestProtocol.Tls12, TestProtocol.Dtls12)] TestProtocol protocol, [Matrix] bool rsa, [Matrix] bool sha256Offered)
	{
		X509Certificate2 certificate = rsa ? _rsaCertificate : Cert;
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.CertificateValidator = Trusting(certificate);
		DtlsServerOptions serverOptions = new() { ServerCertificateContexts = [TestCredentials.Context(certificate)] };
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		// signature_algorithms lists the MD5 and SHA-1 schemes first, then rsa_pkcs1_sha256 and ecdsa_secp256r1_sha256, or nothing else.
		Extension offered = new(ExtensionType.SignatureAlgorithms, ExtensionCodec.WriteUInt16List([.. Md5AndSha1Schemes, .. sha256Offered ? [0x0401, 0x0403] : Array.Empty<ushort>()]));
		peers.Client.Core.OutgoingMessageFilter = EditClientHelloExtensions(extensions => Replace(extensions, offered), protocol.IsStream);
		List<ushort> signed = [];
		peers.Server.Core.OutgoingMessageFilter = (type, body) =>
		{
			if (type is HandshakeType.ServerKeyExchange && KeyExchangeMessages.ParseServerKeyExchange(body, psk: false).Signature is { } signature)
			{
				signed.Add(signature.Scheme);
			}

			return body;
		};

		TlsAlertDescription? alert = Refusal(peers, peers.Server);

		// 9155-4-1: "Servers MUST NOT include MD5 and SHA-1 in ServerKeyExchange messages": the server signs with SHA-256, and with only MD5 and SHA-1 to choose from, it signs nothing and ends the handshake.
		ushort[] expected = sha256Offered ? [rsa ? (ushort)0x0401 : (ushort)0x0403] : [];
		await Assert.That(signed).IsSequenceEqualTo(expected);
		await Assert.That(alert is null).IsEqualTo(sha256Offered);
	}

	[Test]
	[Covers("9155-5-1")]
	[MatrixDataSource]
	public async Task ClientAskedForMd5AndSha1First_SignsTheCertificateVerifyWithoutThem([Matrix(TestProtocol.Tls12, TestProtocol.Dtls12)] TestProtocol protocol, [Matrix] bool rsa, [Matrix] bool sha256Listed)
	{
		X509Certificate2 certificate = rsa ? _rsaCertificate : Cert;
		DtlsServerOptions serverOptions = ServerOptionsTrusting(certificate, required: false);
		serverOptions.ClientCertificateRequested = true;
		using ProtocolPeers peers = new(protocol, ClientOptionsWithCertificate(certificate, protocol), serverOptions);
		// The CertificateRequest lists the MD5 and SHA-1 schemes first, then rsa_pkcs1_sha256 and ecdsa_secp256r1_sha256, or nothing else.
		List<TlsSignatureScheme> requested = [.. Md5AndSha1Schemes.Select(static code => (TlsSignatureScheme)code), .. sha256Listed ? [TlsSignatureScheme.RsaPkcs1Sha256, TlsSignatureScheme.EcdsaSecp256r1Sha256] : Array.Empty<TlsSignatureScheme>()];
		peers.Server.Core.OutgoingMessageFilter = (type, body) => type is HandshakeType.CertificateRequest ? new CertificateRequestMessage { SignatureSchemes = requested }.Encode12() : body;
		List<ushort> signed = [];
		List<int> certificates = [];
		peers.Client.Core.OutgoingMessageFilter = (type, body) =>
		{
			if (type is HandshakeType.CertificateVerify)
			{
				signed.Add(SignedData.Parse(body).Scheme);
			}
			else if (type is HandshakeType.Certificate)
			{
				certificates.Add(CertificateMessage.Parse12(body).Count);
			}

			return body;
		};

		peers.Handshake();

		// 9155-5-1: "Clients MUST NOT include MD5 and SHA-1 in CertificateVerify messages": the client signs with SHA-256, and with only MD5 and SHA-1 to choose from, it sends an empty Certificate and no CertificateVerify (RFC 5246, Section 7.4.6).
		ushort[] expected = sha256Listed ? [rsa ? (ushort)0x0401 : (ushort)0x0403] : [];
		await Assert.That(signed).IsSequenceEqualTo(expected);
		await Assert.That(certificates.Single()).IsEqualTo(sha256Listed ? 1 : 0);
		await Assert.That(peers.Server.GetRemoteCertificate() is not null).IsEqualTo(sha256Listed);
	}

	/// <summary>rsa_pkcs1_md5, rsa_pkcs1_sha1, ecdsa_md5 and ecdsa_sha1 (RFC 9155, Section 2).</summary>
	private static ushort[] Md5AndSha1Schemes => [0x0101, 0x0201, 0x0103, 0x0203];

	/// <summary>Signs with the certificate's key: RSASSA-PKCS1-v1_5 for a code point ending in 1, DER ECDSA for one ending in 3, with the hash it names.</summary>
	private static SignedData Sign(X509Certificate2 certificate, ushort scheme, byte[] content)
	{
		HashAlgorithmName hash = scheme >> 8 is 1 ? HashAlgorithmName.MD5 : HashAlgorithmName.SHA1;
		if ((scheme & 0xFF) is 1)
		{
			using RSA rsa = TestCertificateFactory.PrivateRsaKey(certificate) ?? throw new InvalidOperationException("No RSA key.");
			return new SignedData(scheme, rsa.SignData(content, hash, RSASignaturePadding.Pkcs1));
		}

		using ECDsa ecdsa = TestCertificateFactory.PrivateEcdsaKey(certificate) ?? throw new InvalidOperationException("No ECDSA key.");
		return new SignedData(scheme, ecdsa.SignData(content, hash, DSASignatureFormat.Rfc3279DerSequence));
	}
}
