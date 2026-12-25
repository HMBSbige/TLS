using CryptoBase.Abstractions.Signatures;
using System.Net.Security;
using System.Security.Cryptography;
using Tls.Crypto;
using Tls.Engine;
using Tls.Protocol;
using Tls.Tests.Conformance;
using static Tls.Tests.Conformance.ConformanceHandshake;
using static Tls.Tests.Conformance.HandshakeEdits;

namespace Tls.Tests;

/// <summary>
/// The signature schemes that either side signs handshakes with when LocalSignatureAlgorithms lists them, those that it offers and accepts when AcceptedSignatureAlgorithms and AcceptedCertificateSignatureAlgorithms do (RFC 9846, Section 4.3.3), and the lists that creating a configuration refuses, over TLS and DTLS.
/// How AcceptedCertificateSignatureAlgorithms holds the peer's path to it is in CertificateSelectionTests and CertificateValidationTests.
/// </summary>
public class SignatureAlgorithmOptionTests : RsaTestBase
{
	/// <summary>Schemes in a non-default order, the last of which the server's P-256 key signs with; it includes the SHA-256 that 1.2 needs.</summary>
	private static readonly List<TlsSignatureScheme> Listed = [TlsSignatureScheme.RsaPssRsaeSha256, TlsSignatureScheme.Ed25519, TlsSignatureScheme.EcdsaSecp256r1Sha256];

	[Test]
	[Covers("9846-4.3.3-2")]
	[Covers("5246-7.4.1.4.1-3")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task AcceptedSignatureAlgorithms_GoInTheClientHelloAsListed_AndTheServerSignsWithOne(TestProtocol protocol)
	{
		DtlsClientOptions options = ClientOptions(protocol);
		options.AcceptedSignatureAlgorithms = Listed;
		ClientHello hello = FirstClientHello(protocol, options);
		using ProtocolPeers peers = new(protocol, options, ServerOptions());

		peers.Handshake();

		// The list goes in its order, as each of its schemes signs the handshakes of every version, and signature_algorithms_cert keeps the library's list for the versions offered.
		await Assert.That(Schemes(hello, ExtensionType.SignatureAlgorithms)).IsSequenceEqualTo((ushort[])[0x0804, 0x0807, 0x0403]);
		await Assert.That(Schemes(hello, ExtensionType.SignatureAlgorithmsCert)).IsSequenceEqualTo((protocol.Versions is DtlsProtocols.Dtls12 ? SignatureSchemes.Codes12 : SignatureSchemes.Codes).Select(static scheme => (ushort)scheme));
		await Assert.That(peers.Client.IsHandshakeComplete).IsTrue();
	}

	[Test]
	[Covers("5246-7.4.3-2")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task ServerKeyExchangeSignedWithASchemeTheListLeavesOut_IsRefusedWithIllegalParameter(TestProtocol protocol)
	{
		// The list leaves out ecdsa_secp256r1_sha256, which the server's P-256 key signs with by default.
		// A (D)TLS 1.2 ECDSA scheme names the hash alone, so the server signs with ecdsa_secp384r1_sha384 instead.
		DtlsClientOptions options = ClientOptions(protocol);
		options.AcceptedSignatureAlgorithms = [TlsSignatureScheme.EcdsaSecp384r1Sha384, TlsSignatureScheme.RsaPssRsaeSha256];
		ushort signed;
		using (ProtocolPeers listed = new(protocol, options, ServerOptions()))
		{
			List<(HandshakeType Type, byte[] Body)> sent = RecordMessages(listed.Server);
			listed.Handshake();
			signed = KeyExchangeMessages.ParseServerKeyExchange(Single(sent, HandshakeType.ServerKeyExchange), psk: false).Signature?.Scheme ?? 0;
		}

		using ProtocolPeers peers = new(protocol, options, ServerOptions());
		peers.Server.Core.OutgoingMessageFilter = (type, body) =>
		{
			if (type is not HandshakeType.ServerKeyExchange)
			{
				return body;
			}

			// A valid signature of client_random, server_random and ServerECDHParams (RFC 8422, Section 5.4) with the scheme that the list leaves out.
			HandshakeContext context = HandshakeContextOf(peers.Server);
			byte[] parameters = KeyExchangeMessages.ParseServerKeyExchange(body, psk: false).Parameters;
			using ECDsa key = TestCertificateFactory.PrivateEcdsaKey(Cert) ?? throw new InvalidOperationException("No ECDSA key.");
			byte[] signature = key.SignData([.. context.ClientRandom, .. context.ServerRandom, .. parameters], HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
			return KeyExchangeMessages.EncodeEcdheServerKeyExchange(parameters, new SignedData((ushort)TlsSignatureScheme.EcdsaSecp256r1Sha256, signature));
		};

		TlsAlertDescription? alert = Refusal(peers, peers.Client);

		// RFC 5246, Section 7.4.3: the pair "MUST be a pair listed in that extension", which is the list the client was given.
		await Assert.That(signed).IsEqualTo((ushort)TlsSignatureScheme.EcdsaSecp384r1Sha384);
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Covers("9846-4.5.2-4")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ServerWhoseKeySignsNoListedScheme_FailsTheHandshake(TestProtocol protocol)
	{
		// (D)TLS 1.3 binds an ECDSA scheme to the curve, so the server's P-256 key signs ecdsa_secp256r1_sha256 alone, which the list leaves out.
		DtlsClientOptions options = ClientOptions(protocol);
		options.AcceptedSignatureAlgorithms = [TlsSignatureScheme.EcdsaSecp384r1Sha384, TlsSignatureScheme.RsaPssRsaeSha256];
		using ProtocolPeers peers = new(protocol, options, ServerOptions());

		TlsAlertDescription? alert = Refusal(peers, peers.Server);

		// RFC 9846, Section 4.5.2: the server's CertificateVerify "MUST be one offered in the client's "signature_algorithms" extension", and the server has no chain whose key could sign one.
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.HandshakeFailure);
	}

	[Test]
	[Covers("9846-4.3.3-5")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task EmptyAcceptedCertificateSignatureAlgorithms_SendNoSignatureAlgorithmsCert(TestProtocol protocol)
	{
		DtlsClientOptions options = ClientOptions(protocol);
		options.AcceptedSignatureAlgorithms = Listed;
		options.AcceptedCertificateSignatureAlgorithms = [];
		ClientHello hello = FirstClientHello(protocol, options);
		using ProtocolPeers peers = new(protocol, options, ServerOptions());

		peers.Handshake();

		// RFC 9846, Section 4.3.3: "Implementations which have the same policy in both cases MAY omit the "signature_algorithms_cert" extension", and the server then holds its certificates to signature_algorithms; its self-signed ECDSA certificate fits the list.
		await Assert.That(hello.FindExtension(ExtensionType.SignatureAlgorithmsCert)).IsNull();
		await Assert.That(Schemes(hello, ExtensionType.SignatureAlgorithms)).IsSequenceEqualTo((ushort[])[0x0804, 0x0807, 0x0403]);
		await Assert.That(peers.Client.IsHandshakeComplete).IsTrue();
	}

	[Test]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task AcceptedCertificateSignatureAlgorithms_GoInSignatureAlgorithmsCertAsListed(TestProtocol protocol)
	{
		DtlsClientOptions options = ClientOptions(protocol);
		options.AcceptedCertificateSignatureAlgorithms = [TlsSignatureScheme.EcdsaSecp384r1Sha384, TlsSignatureScheme.EcdsaSecp256r1Sha256];
		ClientHello hello = FirstClientHello(protocol, options);
		using ProtocolPeers peers = new(protocol, options, ServerOptions());

		peers.Handshake();

		// signature_algorithms keeps the library's list for the versions offered.
		await Assert.That(Schemes(hello, ExtensionType.SignatureAlgorithmsCert)).IsSequenceEqualTo((ushort[])[0x0503, 0x0403]);
		await Assert.That(Schemes(hello, ExtensionType.SignatureAlgorithms)).IsSequenceEqualTo(SignatureSchemes.Codes.Select(static scheme => (ushort)scheme));
		await Assert.That(peers.Client.IsHandshakeComplete).IsTrue();
	}

	[Test]
	[MatrixDataSource]
	public async Task ListOfVersion12Alone_LeavesOutTheSchemesThatSign13Alone([Matrix(TestProtocol.Tls, TestProtocol.Dtls)] TestProtocol protocol, [Matrix] bool narrowedBySuites)
	{
		// The client offers 1.2 alone because it enables 1.2 alone, or because its suites are all of 1.2.
		// draft-ietf-tls-mldsa defines the ML-DSA schemes for TLS 1.3, so they authenticate nothing of 1.2, in signature_algorithms or in signature_algorithms_cert.
		DtlsClientOptions options = ClientOptions(narrowedBySuites ? protocol : protocol.WithVersions(DtlsProtocols.Dtls12));
		options.CipherSuites = narrowedBySuites ? [TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256] : null;
		options.AcceptedSignatureAlgorithms = [TlsSignatureScheme.MLDsa65, TlsSignatureScheme.EcdsaSecp256r1Sha256, TlsSignatureScheme.MLDsa44];
		options.AcceptedCertificateSignatureAlgorithms = [TlsSignatureScheme.RsaPkcs1Sha256, TlsSignatureScheme.MLDsa87, TlsSignatureScheme.EcdsaSecp256r1Sha256];
		ClientHello hello = FirstClientHello(protocol, options);
		using ProtocolPeers peers = new(protocol, options, ServerOptions());

		peers.Handshake();

		await Assert.That(Schemes(hello, ExtensionType.SignatureAlgorithms)).IsSequenceEqualTo((ushort[])[0x0403]);
		await Assert.That(Schemes(hello, ExtensionType.SignatureAlgorithmsCert)).IsSequenceEqualTo((ushort[])[0x0401, 0x0403]);
		await Assert.That(peers.Client.NegotiatedProtocol).IsEqualTo(protocol.WithVersions(DtlsProtocols.Dtls12));
	}

	[Test]
	[Covers("5246-7.4.3-2")]
	[Covers("5246-7.4.8-2")]
	[Covers("9846-4.5.2-4")]
	[Covers("9846-4.5.2-5")]
	[MatrixDataSource]
	public async Task LocalSignatureAlgorithms_DecideTheSchemeInTheirOrder([Matrix(TestProtocol.Tls12, TestProtocol.Tls13, TestProtocol.Dtls12, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix] bool peerTakesSha256Alone)
	{
		(DtlsClientOptions clientOptions, DtlsServerOptions serverOptions) = MutualRsa(protocol);
		clientOptions.LocalSignatureAlgorithms = serverOptions.LocalSignatureAlgorithms = [TlsSignatureScheme.RsaPssRsaeSha512, TlsSignatureScheme.RsaPssRsaeSha256];
		if (peerTakesSha256Alone)
		{
			clientOptions.AcceptedSignatureAlgorithms = serverOptions.AcceptedSignatureAlgorithms = [TlsSignatureScheme.RsaPkcs1Sha256, TlsSignatureScheme.RsaPssRsaeSha256];
		}

		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);

		peers.Handshake();

		// By default the key signs with rsa_pss_rsae_sha256 first, which the lists turn around.
		// They pass over what the peer does not accept, and leave out the rsa_pkcs1_sha256 that it prefers and that the key makes in 1.2.
		TlsSignatureScheme expected = peerTakesSha256Alone ? TlsSignatureScheme.RsaPssRsaeSha256 : TlsSignatureScheme.RsaPssRsaeSha512;
		await Assert.That(AuthenticationSchemes.Of(peers)).IsEqualTo(AuthenticationSchemes.Signed(client: expected, server: expected));
	}

	[Test]
	[Covers("9846-4.5.2-5")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task LocalSignatureAlgorithms_DecideTheSchemeAfterTheHandshakeToo(TestProtocol protocol)
	{
		(DtlsClientOptions clientOptions, DtlsServerOptions serverOptions) = MutualRsa(protocol);
		clientOptions.LocalSignatureAlgorithms = [TlsSignatureScheme.RsaPssRsaeSha512, TlsSignatureScheme.RsaPssRsaeSha256];
		serverOptions.ClientCertificateRequired = false;
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		peers.Handshake();

		peers.Server.RequestClientCertificate();
		peers.DeliverPending();

		await Assert.That(AuthenticationSchemes.Of(peers)).IsEqualTo(AuthenticationSchemes.Signed(client: TlsSignatureScheme.RsaPssRsaeSha512, server: TlsSignatureScheme.RsaPssRsaeSha256));
	}

	[Test]
	[Covers("5246-7.4.3-2")]
	[Covers("9846-4.5.2-4")]
	[MatrixDataSource]
	public async Task LocalSignatureAlgorithms_OfAServer_WithNoneThatTheClientAccepts_FailTheHandshake([Matrix(TestProtocol.Tls12, TestProtocol.Tls13, TestProtocol.Dtls12, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix] bool rawPublicKey)
	{
		using RSA key = RSA.Create(2048);
		(DtlsClientOptions clientOptions, DtlsServerOptions serverOptions) = MutualRsa(protocol);
		clientOptions.AcceptedSignatureAlgorithms = [TlsSignatureScheme.RsaPkcs1Sha256, TlsSignatureScheme.RsaPssRsaeSha256];
		serverOptions.LocalSignatureAlgorithms = [TlsSignatureScheme.RsaPssRsaeSha512];
		if (rawPublicKey)
		{
			clientOptions.AcceptedCertificateTypes = [TlsCertificateType.RawPublicKey];
			clientOptions.RawPublicKeyValidationCallback = static (_, _) => true;
			serverOptions.ServerCertificateContexts = null;
			serverOptions.ServerRawPublicKeys = [TestCredentials.Key(key)];
		}

		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		List<ushort> signed = RecordSchemes(peers.Server);

		TlsAlertDescription? alert = Refusal(peers, peers.Server);

		// The key makes both schemes of the client, but the server's list has neither, and the error blames the schemes, not the cipher suites, which the sides share.
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.HandshakeFailure);
		await Assert.That(peers.Server.Core.Failure?.Message ?? "").Contains("The client accepts no signature scheme");
		await Assert.That(signed).IsEmpty();
	}

	[Test]
	[Covers("5246-7.4.3-2")]
	[Covers("5246-7.4.8-2")]
	[Covers("9846-4.3.3-18")]
	[Covers("9963-3-5")]
	[MatrixDataSource]
	public async Task LocalSignatureAlgorithms_LimitTheFallbackOfAKeyThatFailsToMakePss([Matrix(TestProtocol.Tls12, TestProtocol.Tls13, TestProtocol.Dtls12, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix] bool ofTheClient, [Matrix] bool pssAlone)
	{
		// The device tells only as it signs that it makes no RSASSA-PSS, which both lists put first; the peer accepts every other RSA scheme that the version has.
		using LegacyDeviceKey device = LegacyDeviceKey.ForCertificate(RsaCertificate, failsOnlyWhenSigning: true);
		(DtlsClientOptions clientOptions, DtlsServerOptions serverOptions) = MutualRsa(protocol);
		serverOptions.AllowLegacyRsaPkcs1ClientSignatures = true;
		if (ofTheClient)
		{
			clientOptions.ClientCertificateContexts = [device.CreateContext(RsaCertificate)];
			clientOptions.LocalSignatureAlgorithms = pssAlone ? [TlsSignatureScheme.RsaPssRsaeSha256] : [TlsSignatureScheme.RsaPssRsaeSha256, TlsSignatureScheme.RsaPkcs1Sha384, TlsSignatureScheme.RsaPkcs1Sha256, TlsSignatureScheme.RsaPkcs1Sha384Legacy, TlsSignatureScheme.RsaPkcs1Sha256Legacy];
		}
		else
		{
			serverOptions.ServerCertificateContexts = [device.CreateContext(RsaCertificate)];
			serverOptions.LocalSignatureAlgorithms = pssAlone ? [TlsSignatureScheme.RsaPssRsaeSha256] : [TlsSignatureScheme.RsaPssRsaeSha256, TlsSignatureScheme.RsaPkcs1Sha384, TlsSignatureScheme.RsaPkcs1Sha256];
		}

		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		TlsEngineBase signer = ofTheClient ? peers.Client : peers.Server;
		List<ushort> signed = RecordSchemes(signer);

		TlsAlertDescription? alert = Refusal(peers, signer);

		// The fallback is the first PKCS#1 v1.5 scheme of the list, not the one with SHA-256 that the library would take, and there is none outside the list.
		// (D)TLS 1.3 has them for a client's CertificateVerify alone (RFC 9963, Section 3).
		TlsSignatureScheme? fallback = pssAlone ? null : protocol.Versions is DtlsProtocols.Dtls12 ? TlsSignatureScheme.RsaPkcs1Sha384 : ofTheClient ? TlsSignatureScheme.RsaPkcs1Sha384Legacy : null;
		await Assert.That(signed).IsSequenceEqualTo((ushort[])(fallback is { } scheme ? [(ushort)scheme] : []));
		await Assert.That(alert).IsEqualTo(fallback is null ? TlsAlertDescription.InternalError : null);
		await Assert.That(signer.LocalSignatureScheme).IsEqualTo(fallback);
		await Assert.That(device.PssAttempts).IsEqualTo(1);
	}

	[Test]
	[Covers("9846-4.5.1-3")]
	[MatrixDataSource]
	public async Task LocalSignatureAlgorithms_LimitACertificateGivenAtCertificateRequested([Matrix(TestProtocol.Tls12, TestProtocol.Tls13, TestProtocol.Dtls12, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix] bool signs)
	{
		(DtlsClientOptions clientOptions, DtlsServerOptions serverOptions) = MutualRsa(protocol);
		clientOptions.ClientCertificateContexts = null;
		clientOptions.LocalSignatureAlgorithms = signs ? [TlsSignatureScheme.EcdsaSecp256r1Sha256, TlsSignatureScheme.RsaPssRsaeSha512] : [TlsSignatureScheme.EcdsaSecp256r1Sha256];
		(serverOptions.ClientCertificateRequested, serverOptions.ClientCertificateRequired) = (true, false);
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions) { ClientCertificate = TestCredentials.Context(RsaCertificate) };

		peers.Handshake();

		// The server accepts every scheme that the given key makes, so only the client's own list keeps the certificate back.
		await Assert.That(peers.Client.LocalCertificate?.Thumbprint).IsEqualTo(signs ? RsaCertificate.Thumbprint : null);
		await Assert.That(peers.Server.GetRemoteCertificate()?.Thumbprint).IsEqualTo(signs ? RsaCertificate.Thumbprint : null);
		await Assert.That((peers.Client.LocalSignatureScheme, peers.Server.RemoteSignatureScheme)).IsEqualTo(signs ? (TlsSignatureScheme.RsaPssRsaeSha512, TlsSignatureScheme.RsaPssRsaeSha512) : (null, null));
	}

	[Test]
	[Covers("5246-7.4.3-2")]
	[Covers("9846-4.5.2-4")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task Lists_OfTheConfigurationSelected_DecideItsHandshake(TestProtocol protocol)
	{
		(DtlsClientOptions clientOptions, DtlsServerOptions selectedOptions) = MutualRsa(protocol);
		selectedOptions.LocalSignatureAlgorithms = [TlsSignatureScheme.RsaPssRsaeSha384];
		selectedOptions.AcceptedSignatureAlgorithms = [TlsSignatureScheme.RsaPssRsaeSha512];
		using TlsConfigurationBase selected = ProtocolPeers.CreateServerConfiguration(protocol, selectedOptions);
		using ProtocolPeers peers = new(protocol, clientOptions, new DtlsServerOptions()) { SelectedConfiguration = selected };

		peers.Handshake();

		// The configuration that the server starts with has no credential, and none of the lists.
		await Assert.That(AuthenticationSchemes.Of(peers)).IsEqualTo(AuthenticationSchemes.Signed(client: TlsSignatureScheme.RsaPssRsaeSha512, server: TlsSignatureScheme.RsaPssRsaeSha384));
	}

	[Test]
	[Covers("9963-3-3")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task AcceptedSignatureAlgorithms_OfAServer_GoInItsCertificateRequestAsListed(TestProtocol protocol)
	{
		(DtlsClientOptions clientOptions, DtlsServerOptions serverOptions) = MutualRsa(protocol);
		serverOptions.AcceptedSignatureAlgorithms = [TlsSignatureScheme.MLDsa65, TlsSignatureScheme.RsaPkcs1Sha256Legacy, TlsSignatureScheme.RsaPssRsaeSha384, TlsSignatureScheme.EcdsaSecp256r1Sha256, TlsSignatureScheme.RsaPkcs1Sha256];
		serverOptions.AcceptedCertificateSignatureAlgorithms = [TlsSignatureScheme.RsaPkcs1Sha256, TlsSignatureScheme.RsaPssRsaeSha256];
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		List<(HandshakeType Type, byte[] Body)> sent = RecordMessages(peers.Server);

		peers.Handshake();

		bool version12 = protocol.Versions is DtlsProtocols.Dtls12;
		byte[] body = Single(sent, HandshakeType.CertificateRequest);
		CertificateRequestMessage request = version12 ? CertificateRequestMessage.Parse12(body) : CertificateRequestMessage.Parse13(body);
		// (D)TLS 1.2 signs with neither ML-DSA nor the code points of RFC 9963, and its request has no list for certificates; (D)TLS 1.3 carries both lists as they are.
		List<TlsSignatureScheme> expected = version12 ? [TlsSignatureScheme.RsaPssRsaeSha384, TlsSignatureScheme.EcdsaSecp256r1Sha256, TlsSignatureScheme.RsaPkcs1Sha256] : serverOptions.AcceptedSignatureAlgorithms;
		await Assert.That(request.SignatureSchemes).IsSequenceEqualTo(expected);
		await Assert.That(request.CertificateSignatureSchemes ?? []).IsSequenceEqualTo(version12 ? [] : serverOptions.AcceptedCertificateSignatureAlgorithms);
		await Assert.That(peers.Server.RemoteSignatureScheme).IsEqualTo(TlsSignatureScheme.RsaPssRsaeSha384);
	}

	[Test]
	[Covers("5246-7.4.8-2")]
	[Covers("9846-4.5.2-5")]
	[MatrixDataSource]
	[MatrixExclusion(TestProtocol.Tls12, true, false)]
	[MatrixExclusion(TestProtocol.Tls12, true, true)]
	[MatrixExclusion(TestProtocol.Dtls12, true, false)]
	[MatrixExclusion(TestProtocol.Dtls12, true, true)]
	public async Task AcceptedSignatureAlgorithms_OfAServer_RefuseAClientThatSignsWithAnother([Matrix(TestProtocol.Tls12, TestProtocol.Tls13, TestProtocol.Dtls12, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix] bool postHandshake, [Matrix] bool altered)
	{
		(DtlsClientOptions clientOptions, DtlsServerOptions serverOptions) = MutualRsa(protocol);
		serverOptions.ClientCertificateRequired = !postHandshake;
		serverOptions.AcceptedSignatureAlgorithms = [TlsSignatureScheme.RsaPssRsaeSha384, TlsSignatureScheme.RsaPssRsaeSha256];
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		if (altered)
		{
			// The request that the client sees lists rsa_pss_rsae_sha512 alone, which the server left out of its own.
			peers.Server.Core.OutgoingMessageFilter = (type, body) => type is not HandshakeType.CertificateRequest
				? body
				: protocol.Versions is DtlsProtocols.Dtls12
					? new CertificateRequestMessage { SignatureSchemes = [TlsSignatureScheme.RsaPssRsaeSha512] }.Encode12()
					: new CertificateRequestMessage { Context = CertificateRequestMessage.Parse13(body).Context, SignatureSchemes = [TlsSignatureScheme.RsaPssRsaeSha512] }.Encode13();
		}

		TlsAlertDescription? alert = Refusal(() =>
		{
			peers.Handshake();
			if (postHandshake)
			{
				peers.Server.RequestClientCertificate();
				peers.DeliverPending();
			}
		});

		// The signature verifies either way, so its scheme alone is refused.
		// Without a list of its own the client signs by the library's order, SHA-256 first, not by the server's.
		TlsSignatureScheme signed = altered ? TlsSignatureScheme.RsaPssRsaeSha512 : TlsSignatureScheme.RsaPssRsaeSha256;
		await Assert.That(alert).IsEqualTo(altered ? TlsAlertDescription.IllegalParameter : null);
		await Assert.That((peers.Client.LocalSignatureScheme, peers.Server.RemoteSignatureScheme)).IsEqualTo((signed, altered ? null : signed));
	}

	[Test]
	[Covers("7250-4.1-1")]
	[Covers("9155-2-1")]
	[Covers("9155-2-2")]
	[Covers("9325-4.5-6")]
	[Covers("9846-4.3.3-2")]
	[Covers("9846-4.3.3-6")]
	[Covers("9963-3-1")]
	[MatrixDataSource]
	public async Task ListThatCouldNeverServe_IsRefused([Matrix(TestProtocol.Tls, TestProtocol.Dtls)] TestProtocol protocol, [Matrix] bool isServer)
	{
		const string local = nameof(TlsOptionsBase.LocalSignatureAlgorithms), accepted = nameof(TlsOptionsBase.AcceptedSignatureAlgorithms), inCertificates = nameof(TlsOptionsBase.AcceptedCertificateSignatureAlgorithms);
		const string localTypes = nameof(TlsOptionsBase.LocalCertificateTypes), acceptedTypes = nameof(TlsOptionsBase.AcceptedCertificateTypes);
		const DtlsProtocols both = DtlsProtocols.Dtls12 | DtlsProtocols.Dtls13, v12 = DtlsProtocols.Dtls12, v13 = DtlsProtocols.Dtls13;
		const TlsSignatureScheme pss = TlsSignatureScheme.RsaPssRsaeSha256, pss512 = TlsSignatureScheme.RsaPssRsaeSha512, pkcs1 = TlsSignatureScheme.RsaPkcs1Sha256, pkcs1Sha384 = TlsSignatureScheme.RsaPkcs1Sha384, legacy = TlsSignatureScheme.RsaPkcs1Sha256Legacy;
		const TlsSignatureScheme p256 = TlsSignatureScheme.EcdsaSecp256r1Sha256, p384 = TlsSignatureScheme.EcdsaSecp384r1Sha384, ed25519 = TlsSignatureScheme.Ed25519, mlDsa44 = TlsSignatureScheme.MLDsa44, mlDsa65 = TlsSignatureScheme.MLDsa65, sm2 = TlsSignatureScheme.Sm2SigSm3;
		// rsa_pkcs1_sha1 and ecdsa_sha1, which RFC 9155, Section 2 has no client include ("Clients MUST NOT include MD5 and SHA-1 in this extension"), have no value of the enum.
		const TlsSignatureScheme rsaSha1 = (TlsSignatureScheme)0x0201, ecdsaSha1 = (TlsSignatureScheme)0x0203;
		const TlsCertificateType x509 = TlsCertificateType.X509, raw = TlsCertificateType.RawPublicKey, openPgp = (TlsCertificateType)1;
		using ECDsa ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		ISignatureKey key = TestCredentials.Key(ecdsa);
		TlsCertificateContext rsaCertificate = TestCredentials.Context(RsaCertificate);
		TlsCertificateContext p256Certificate = TestCredentials.Context(Cert);
		Type invalid = typeof(ArgumentException);
		Type undefined = typeof(ArgumentOutOfRangeException);

		// What each option refuses, beside what differs from it by one step and is taken, which has no exception.
		// Unless the case says otherwise, the configuration has an RSA certificate alone.
		(string Case, string Option, Type? Exception, DtlsProtocols Versions, Action<TlsOptionsBase> Edit)[] cases =
		[
			("two schemes", local, null, both, static o => o.LocalSignatureAlgorithms = [pss, p256]),
			("two schemes", accepted, null, both, static o => o.AcceptedSignatureAlgorithms = [pss, p256]),
			("two schemes", inCertificates, null, both, static o => o.AcceptedCertificateSignatureAlgorithms = [pss, p256]),
			("rsa_pkcs1_sha1", local, undefined, both, static o => o.LocalSignatureAlgorithms = [pss, rsaSha1]),
			("rsa_pkcs1_sha1", accepted, undefined, both, static o => o.AcceptedSignatureAlgorithms = [pss, rsaSha1]),
			("rsa_pkcs1_sha1", inCertificates, undefined, both, static o => o.AcceptedCertificateSignatureAlgorithms = [pss, rsaSha1]),
			("ecdsa_sha1", local, undefined, both, static o => o.LocalSignatureAlgorithms = [pss, ecdsaSha1]),
			("ecdsa_sha1", accepted, undefined, both, static o => o.AcceptedSignatureAlgorithms = [pss, ecdsaSha1]),
			("ecdsa_sha1", inCertificates, undefined, both, static o => o.AcceptedCertificateSignatureAlgorithms = [pss, ecdsaSha1]),
			("a scheme twice", local, invalid, both, static o => o.LocalSignatureAlgorithms = [pss, p256, pss]),
			("a scheme twice", accepted, invalid, both, static o => o.AcceptedSignatureAlgorithms = [pss, p256, pss]),
			("a scheme twice", inCertificates, invalid, both, static o => o.AcceptedCertificateSignatureAlgorithms = [pss, p256, pss]),

			// A ClientHello and a CertificateRequest always carry signature_algorithms, and may leave signature_algorithms_cert out (RFC 9846, Sections 4.3.3 and 4.4.2).
			("empty", local, invalid, both, static o => o.LocalSignatureAlgorithms = []),
			("empty", accepted, invalid, both, static o => o.AcceptedSignatureAlgorithms = []),
			("empty, without 1.3", accepted, invalid, v12, static o => o.AcceptedSignatureAlgorithms = []),
			("empty", inCertificates, null, both, static o => o.AcceptedCertificateSignatureAlgorithms = []),

			// RFC 8998 defines sm2sig_sm3 for TLS alone.
			("sm2sig_sm3", local, protocol.IsStream ? null : invalid, both, static o => o.LocalSignatureAlgorithms = [pss, sm2]),
			("sm2sig_sm3", accepted, protocol.IsStream ? null : invalid, both, static o => o.AcceptedSignatureAlgorithms = [pss, sm2]),
			("sm2sig_sm3", inCertificates, protocol.IsStream ? null : invalid, both, static o => o.AcceptedCertificateSignatureAlgorithms = [pss, sm2]),

			// RFC 9963, Section 3: "Clients MUST NOT advertise these values in the signature_algorithms extension of the ClientHello", and they "are only defined for signatures in the client CertificateVerify message", so they name no certificate signature either.
			// The switch, which extends the default list of the client's signatures, does not change that, and contradicts a list of them.
			.. SignatureSchemes.LegacyCodes.SelectMany(scheme => ((string, string, Type?, DtlsProtocols, Action<TlsOptionsBase>)[])
			[
				($"{scheme}", local, isServer ? invalid : null, both, o => o.LocalSignatureAlgorithms = [pss, scheme]),
				($"{scheme}", accepted, isServer ? null : invalid, both, o => o.AcceptedSignatureAlgorithms = [pss, scheme]),
				($"{scheme}", inCertificates, invalid, both, o => o.AcceptedCertificateSignatureAlgorithms = [pss, scheme]),
				($"{scheme} and the switch", accepted, invalid, both, o => (o.AllowLegacyRsaPkcs1ClientSignatures, o.AcceptedSignatureAlgorithms) = (true, [pss, scheme])),
				($"{scheme} and the switch", inCertificates, invalid, both, o => (o.AllowLegacyRsaPkcs1ClientSignatures, o.AcceptedCertificateSignatureAlgorithms) = (true, [pss, scheme]))
			]),
			("the switch", local, isServer ? null : invalid, both, static o => (o.AllowLegacyRsaPkcs1ClientSignatures, o.LocalSignatureAlgorithms) = (true, [pss])),
			("the switch", accepted, isServer ? invalid : null, both, static o => (o.AllowLegacyRsaPkcs1ClientSignatures, o.AcceptedSignatureAlgorithms) = (true, [pss])),

			// RFC 9846, Section 4.3.3: the rsa_pkcs1_* schemes "MAY appear in "signature_algorithms"", for certificates, but sign no TLS 1.3 handshake message, so a list of them alone leaves a TLS 1.3 peer nothing to sign its CertificateVerify with.
			("rsa_pkcs1_* alone", accepted, invalid, both, static o => o.AcceptedSignatureAlgorithms = [pkcs1, pkcs1Sha384]),
			("rsa_pkcs1_* alone, without 1.2", accepted, invalid, v13, static o => o.AcceptedSignatureAlgorithms = [pkcs1, pkcs1Sha384]),
			("rsa_pkcs1_* alone, without 1.3", accepted, null, v12, static o => o.AcceptedSignatureAlgorithms = [pkcs1, pkcs1Sha384]),
			// A server would take 1.3 with every client that offers it, and then have nothing to sign with, unless a PSK authenticates the handshake; a client may meet a (D)TLS 1.2 server.
			("rsa_pkcs1_* alone", local, isServer ? invalid : null, both, static o => o.LocalSignatureAlgorithms = [pkcs1]),
			("rsa_pkcs1_* alone, with external PSKs", local, null, both, static o => ResolvePsks(o).LocalSignatureAlgorithms = [pkcs1]),
			("rsa_pkcs1_* alone, without 1.3", local, null, v12, static o => o.LocalSignatureAlgorithms = [pkcs1]),
			("rsa_pkcs1_* alone, without 1.2", local, invalid, v13, static o => o.LocalSignatureAlgorithms = [pkcs1]),
			("rsa_pkcs1_sha256_legacy alone", local, isServer ? invalid : null, both, static o => o.LocalSignatureAlgorithms = [legacy]),
			("rsa_pkcs1_sha256_legacy alone, without 1.3", local, invalid, v12, static o => o.LocalSignatureAlgorithms = [legacy]),

			// RFC 9325, Section 4.5: "Clients MUST indicate to servers that they request SHA-256 by using the "Signature Algorithms" extension defined in TLS 1.2".
			("no SHA-256", accepted, isServer ? null : invalid, both, static o => o.AcceptedSignatureAlgorithms = [p384, ed25519, pss512]),
			("no SHA-256, without 1.3", accepted, isServer ? null : invalid, v12, static o => o.AcceptedSignatureAlgorithms = [p384, ed25519, pss512]),
			("no SHA-256, without 1.2", accepted, null, v13, static o => o.AcceptedSignatureAlgorithms = [p384, ed25519, pss512]),
			.. new[] { p256, pss, TlsSignatureScheme.RsaPssPssSha256, pkcs1 }.Select(static scheme => ($"{scheme} for SHA-256", accepted, (Type?)null, both, (Action<TlsOptionsBase>)(o => o.AcceptedSignatureAlgorithms = [p384, scheme]))),

			// draft-ietf-tls-mldsa defines the ML-DSA schemes for TLS 1.3, so with 1.2 alone nothing of such a list is left to send, which must not widen to the defaults or to no extension.
			("ML-DSA alone, without 1.3", accepted, isServer ? null : invalid, v12, static o => o.AcceptedSignatureAlgorithms = [mlDsa44, mlDsa65]),
			("ML-DSA alone, without 1.3", inCertificates, invalid, v12, static o => o.AcceptedCertificateSignatureAlgorithms = [mlDsa44]),
			("ML-DSA alone", inCertificates, null, both, static o => o.AcceptedCertificateSignatureAlgorithms = [mlDsa44]),
			// A (D)TLS 1.2 server that asks for certificates in its handshakes needs a scheme that signs them; one that does not may still ask after a 1.3 handshake.
			("ML-DSA alone, asking for certificates", accepted, invalid, both, static o => Ask(o, required: false).AcceptedSignatureAlgorithms = [mlDsa44, mlDsa65]),
			("ML-DSA alone, requiring certificates", accepted, invalid, both, static o => Ask(o, required: true).AcceptedSignatureAlgorithms = [mlDsa44, mlDsa65]),
			("ML-DSA alone, asking for no certificates", accepted, isServer ? null : invalid, both, static o => o.AcceptedSignatureAlgorithms = [mlDsa44, mlDsa65]),
			("ML-DSA alone, requiring certificates without 1.2", accepted, null, v13, static o => Ask(o, required: true).AcceptedSignatureAlgorithms = [mlDsa44, mlDsa65]),
			("ML-DSA and ECDSA, requiring certificates", accepted, null, both, static o => Ask(o, required: true).AcceptedSignatureAlgorithms = [mlDsa44, p256]),

			// Some credential signs with something of the list, in some version.
			("ECDSA alone", local, invalid, both, static o => o.LocalSignatureAlgorithms = [p256]),
			("ECDSA alone, with a P-256 certificate too", local, null, both, o => Authenticate(o, [rsaCertificate, p256Certificate]).LocalSignatureAlgorithms = [p256]),
			// An ECDSA scheme names the hash alone in (D)TLS 1.2, and the curve too in 1.3 (RFC 9846, Section 4.3.3).
			("P-384 alone, with a P-256 certificate, without 1.3", local, null, v12, o => Authenticate(o, [p256Certificate]).LocalSignatureAlgorithms = [p384]),
			("P-384 alone, with a P-256 certificate, without 1.2", local, invalid, v13, o => Authenticate(o, [p256Certificate]).LocalSignatureAlgorithms = [p384]),

			("X.509", localTypes, null, both, static o => o.LocalCertificateTypes = [x509]),
			("X.509 twice", localTypes, null, both, static o => o.LocalCertificateTypes = [x509, x509]),
			("OpenPGP", localTypes, undefined, both, static o => o.LocalCertificateTypes = [x509, openPgp]),
			("empty", localTypes, invalid, both, static o => o.LocalCertificateTypes = []),
			("a raw public key without one", localTypes, invalid, both, static o => o.LocalCertificateTypes = [x509, raw]),
			("a raw public key with one", localTypes, null, both, o => Authenticate(o, [rsaCertificate], key).LocalCertificateTypes = [x509, raw]),
			("X.509 without a certificate", localTypes, invalid, both, o => Authenticate(o, null, key).LocalCertificateTypes = [raw, x509]),
			("a raw public key alone", localTypes, null, both, o => Authenticate(o, null, key).LocalCertificateTypes = [raw]),
			("X.509", acceptedTypes, null, both, static o => o.AcceptedCertificateTypes = [x509]),
			("X.509 twice", acceptedTypes, null, both, static o => o.AcceptedCertificateTypes = [x509, x509]),
			("OpenPGP", acceptedTypes, undefined, both, static o => o.AcceptedCertificateTypes = [x509, openPgp]),
			("empty", acceptedTypes, invalid, both, static o => o.AcceptedCertificateTypes = []),
			("raw public keys without a callback", acceptedTypes, invalid, both, static o => o.AcceptedCertificateTypes = [x509, raw]),
			("raw public keys with a callback", acceptedTypes, null, both, static o => (o.AcceptedCertificateTypes, o.RawPublicKeyValidationCallback) = ([x509, raw], static (_, _) => true))
		];

		foreach ((string name, string option, Type? exception, DtlsProtocols versions, Action<TlsOptionsBase> edit) in cases)
		{
			DtlsClientOptions clientOptions = new() { EnabledProtocols = versions, ClientCertificateContexts = [rsaCertificate] };
			DtlsServerOptions serverOptions = new() { EnabledProtocols = versions, ServerCertificateContexts = [rsaCertificate] };
			edit(isServer ? serverOptions : clientOptions);

			(Type, string?)? refused = isServer ? Refused(protocol, serverOptions) : Refused(protocol, clientOptions);

			await Assert.That((option, name, refused)).IsEqualTo((option, name, exception is null ? null : (exception, option)));
		}

		// Has a server ask for the client's certificate; a client asks for the server's in any case.
		static TlsOptionsBase Ask(TlsOptionsBase options, bool required)
		{
			if (options is TlsServerOptionsBase server)
			{
				(server.ClientCertificateRequested, server.ClientCertificateRequired) = (!required, required);
			}

			return options;
		}

		static TlsOptionsBase ResolvePsks(TlsOptionsBase options)
		{
			if (options is TlsServerOptionsBase server)
			{
				server.PskKeyResolver = static (_, _) => ValueTask.FromResult<ReadOnlyMemory<byte>?>(null);
			}

			return options;
		}

		static TlsOptionsBase Authenticate(TlsOptionsBase options, List<TlsCertificateContext>? certificates, params List<ISignatureKey> rawPublicKeys)
		{
			if (options is TlsServerOptionsBase server)
			{
				(server.ServerCertificateContexts, server.ServerRawPublicKeys) = (certificates, rawPublicKeys);
			}
			else if (options is TlsClientOptionsBase client)
			{
				(client.ClientCertificateContexts, client.ClientRawPublicKeys) = (certificates, rawPublicKeys);
			}

			return options;
		}
	}

	[Test]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task LocalSignatureAlgorithms_OfAClientWithoutCredentials_AreTaken(TestProtocol protocol)
	{
		DtlsClientOptions options = ClientOptions(protocol);
		options.LocalSignatureAlgorithms = [TlsSignatureScheme.EcdsaSecp256r1Sha256];
		DtlsClientOptions unusable = ClientOptions(protocol);
		unusable.LocalSignatureAlgorithms = [TlsSignatureScheme.RsaPkcs1Sha256];

		// The certificate may come at CertificateRequested, but none signs a 1.3 handshake with rsa_pkcs1_sha256.
		await Assert.That(Refused(protocol, options)).IsNull();
		await Assert.That(Refused(protocol, unusable)).IsEqualTo((typeof(ArgumentException), nameof(DtlsClientOptions.LocalSignatureAlgorithms)));
	}

	internal static List<ushort> Schemes(ClientHello hello, ExtensionType type)
	{
		return ExtensionCodec.ParseUInt16List(hello.FindExtension(type) ?? []);
	}

	/// <summary>The type and parameter name of what creating a client configuration of <paramref name="protocol" /> throws, or null when it succeeds.</summary>
	internal static (Type Type, string? ParameterName)? Refused(TestProtocol protocol, DtlsClientOptions options)
	{
		return Refused(() => ProtocolPeers.CreateClientConfiguration(protocol, options));
	}

	/// <summary>The type and parameter name of what creating a server configuration of <paramref name="protocol" /> throws, or null when it succeeds.</summary>
	internal static (Type Type, string? ParameterName)? Refused(TestProtocol protocol, DtlsServerOptions options)
	{
		return Refused(() => ProtocolPeers.CreateServerConfiguration(protocol, options));
	}

	private static (Type Type, string? ParameterName)? Refused(Func<TlsConfigurationBase> create)
	{
		try
		{
			create().Dispose();
			return null;
		}
		catch (ArgumentException exception)
		{
			return (exception.GetType(), exception.ParamName);
		}
	}

	/// <summary>A client of <paramref name="protocol" /> and a server that requires its certificate, both with <see cref="RsaTestBase.RsaCertificate" />, whose key makes every rsa_pss_rsae_* and rsa_pkcs1_* scheme.</summary>
	private (DtlsClientOptions Client, DtlsServerOptions Server) MutualRsa(TestProtocol protocol)
	{
		DtlsClientOptions client = ClientOptionsWithCertificate(RsaCertificate, protocol);
		client.CertificateValidator = Trusting(RsaCertificate);
		DtlsServerOptions server = ServerOptionsTrusting(RsaCertificate, required: true);
		server.ServerCertificateContexts = [TestCredentials.Context(RsaCertificate)];
		return (client, server);
	}
}

/// <summary>The signature schemes of the ClientHelloInner of Encrypted Client Hello, which AcceptedSignatureAlgorithms lists as it does those of every ClientHello.</summary>
public class SignatureAlgorithmOptionEchTests : EncryptedClientHelloTestBase
{
	[Test]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task ClientHelloInner_CarriesTheList(TestProtocol protocol)
	{
		// A list goes in both ClientHellos as it is, RSASSA-PKCS1-v1_5 included, though the ClientHelloInner offers (D)TLS 1.3 alone.
		DtlsClientOptions options = ClientOptions(ConfigList, protocol);
		options.AcceptedSignatureAlgorithms = [TlsSignatureScheme.EcdsaSecp256r1Sha256, TlsSignatureScheme.RsaPkcs1Sha256, TlsSignatureScheme.RsaPssRsaeSha256];
		(ClientHello outer, byte[] body) = ReadClientHelloWithBody(protocol, ProtocolPeers.FirstFlight(protocol, options).Single());
		(ClientHello inner, _, TestHpkeContext context) = Open(outer, body);
		context.Dispose();
		using ProtocolPeers peers = Peers(protocol, options, ServerOptions(protocol, cookieRequired: false));

		peers.Handshake();

		await Assert.That(SignatureAlgorithmOptionTests.Schemes(inner, ExtensionType.SignatureAlgorithms)).IsSequenceEqualTo((ushort[])[0x0403, 0x0401, 0x0804]);
		await Assert.That(SignatureAlgorithmOptionTests.Schemes(outer, ExtensionType.SignatureAlgorithms)).IsSequenceEqualTo((ushort[])[0x0403, 0x0401, 0x0804]);
		await Assert.That(peers.Client.IsEncryptedClientHelloAccepted).IsTrue();
	}

	[Test]
	[Covers("9849-5.1-2")]
	[Covers("9849-10.5-7")]
	[MatrixDataSource]
	public async Task DefaultList_IsThatOfTheClientHelloOuterAndCompressed([Matrix(TestProtocol.Tls, TestProtocol.Dtls)] TestProtocol protocol, [Matrix] bool grease)
	{
		// By default signature_algorithms goes by the versions that the client offers, not by those of each ClientHello: the ClientHelloInner, which offers (D)TLS 1.3 alone, lists what the ClientHelloOuter lists, RSASSA-PKCS1-v1_5 and the GREASE value included, so ech_outer_extensions references it (RFC 9849, Section 5.1).
		// The rsa_pkcs1_* schemes still sign no 1.3 handshake message (RFC 9846, Section 4.3.3).
		DtlsClientOptions options = ClientOptions(ConfigList, protocol);
		options.UseGrease = grease;
		(ClientHello outer, byte[] body) = ReadClientHelloWithBody(protocol, ProtocolPeers.FirstFlight(protocol, options).Single());
		(ClientHello inner, byte[] encoded, TestHpkeContext context) = Open(outer, body);
		context.Dispose();
		ClientHello encodedHello = ClientHello.Parse(encoded, out _, protocol.IsStream);
		using ProtocolPeers peers = Peers(protocol, options, ServerOptions(protocol, cookieRequired: false));

		peers.Handshake();

		byte[] algorithms = inner.FindExtension(ExtensionType.SignatureAlgorithms) ?? [];
		List<ushort> innerSchemes = ExtensionCodec.ParseUInt16List(algorithms);
		await Assert.That(algorithms).IsSequenceEqualTo(outer.FindExtension(ExtensionType.SignatureAlgorithms) ?? []);
		await Assert.That(innerSchemes.Where(static scheme => !Grease.IsReserved(scheme))).IsSequenceEqualTo(SignatureSchemes.Codes.Select(static scheme => (ushort)scheme));
		await Assert.That(innerSchemes.Exists(static scheme => Grease.IsReserved(scheme))).IsEqualTo(grease);
		await Assert.That(innerSchemes).Contains((ushort)TlsSignatureScheme.RsaPkcs1Sha256);
		await Assert.That(innerSchemes).Contains((ushort)TlsSignatureScheme.RsaPkcs1Sha384);
		await Assert.That(innerSchemes).Contains((ushort)TlsSignatureScheme.RsaPkcs1Sha512);
		await Assert.That(encodedHello.FindExtension(ExtensionType.SignatureAlgorithms)).IsNull();
		await Assert.That(EchClientHello.ParseOuterExtensions(encodedHello.FindExtension(ExtensionType.EchOuterExtensions) ?? [])).Contains((ushort)ExtensionType.SignatureAlgorithms);
		List<ushort> innerVersions = ExtensionCodec.ParseUInt16List(inner.FindExtension(ExtensionType.SupportedVersions) ?? [], lengthSize: 1);
		await Assert.That(innerVersions.Where(static version => !Grease.IsReserved(version))).IsSequenceEqualTo([ProtocolVersion.Version13(protocol.IsStream)]);
		await Assert.That(peers.Client.IsEncryptedClientHelloAccepted).IsTrue();
	}
}
