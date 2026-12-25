using CryptoBase.Abstractions.Signatures;
using CryptoBase.Rsa;
using CryptoBase.Signatures.Ecdsa;
using CryptoBase.Signatures.EdDsa;
using CryptoBase.Signatures.MLDsa;
using CryptoBase.SM2;
using CryptoBase.X509;
using System.Net.Security;
using System.Security.Cryptography;
using Tls.Protocol;
using Tls.Tests.Conformance;

namespace Tls.Tests;

/// <summary>The signature schemes that both sides give for the credentials they authenticated with, in this handshake or in the one that the session resumes.</summary>
public class AuthenticationSchemeTests : RsaTestBase
{
	private const string Sha256Oid = "2.16.840.1.101.3.4.2.1";

	/// <summary>A key of each kind that signs the handshakes of a protocol, as the scheme that it signs them with.</summary>
	public static IEnumerable<(TestProtocol Protocol, TlsSignatureScheme Scheme)> KeysOfEachProtocol()
	{
		TlsSignatureScheme[] schemes = [TlsSignatureScheme.EcdsaSecp256r1Sha256, TlsSignatureScheme.EcdsaSecp384r1Sha384, TlsSignatureScheme.EcdsaSecp521r1Sha512, TlsSignatureScheme.Ed25519, TlsSignatureScheme.Ed448, TlsSignatureScheme.RsaPssRsaeSha256, TlsSignatureScheme.RsaPssPssSha256];
		TlsSignatureScheme[] schemesOf13 = [.. schemes, TlsSignatureScheme.MLDsa44, TlsSignatureScheme.MLDsa65, TlsSignatureScheme.MLDsa87];
		return
		[
			.. schemes.Select(static scheme => (TestProtocol.Tls12, scheme)),
			.. schemes.Select(static scheme => (TestProtocol.Dtls12, scheme)),
			// RFC 8998 defines sm2sig_sm3 for TLS alone.
			.. schemesOf13.Append(TlsSignatureScheme.Sm2SigSm3).Select(static scheme => (TestProtocol.Tls13, scheme)),
			.. schemesOf13.Select(static scheme => (TestProtocol.Dtls13, scheme))
		];
	}

	[Test]
	[RunsTls]
	[RunsDtls]
	[MethodDataSource(nameof(KeysOfEachProtocol))]
	public async Task RawPublicKeys_GiveTheSchemesOfTheirSignatures(TestProtocol protocol, TlsSignatureScheme scheme)
	{
		using ISignatureKey clientKey = CreateKey(scheme);
		using ISignatureKey serverKey = CreateKey(scheme);
		List<TlsCipherSuite>? suites = scheme is TlsSignatureScheme.Sm2SigSm3 ? [TlsCipherSuites.TLS_SM4_GCM_SM3] : null;
		DtlsClientOptions clientOptions = new()
		{
			TargetHost = "localhost",
			EnabledProtocols = protocol.Versions,
			CipherSuites = suites,
			AcceptedCertificateTypes = [TlsCertificateType.RawPublicKey],
			RawPublicKeyValidationCallback = static (_, _) => true,
			ClientRawPublicKeys = [clientKey]
		};
		DtlsServerOptions serverOptions = new()
		{
			EnabledProtocols = protocol.Versions,
			CipherSuites = suites,
			ServerRawPublicKeys = [serverKey],
			ClientCertificateRequired = true,
			AcceptedCertificateTypes = [TlsCertificateType.RawPublicKey],
			RawPublicKeyValidationCallback = static (_, _) => true
		};
		using ProtocolEndpoints endpoints = new(protocol, clientOptions, serverOptions);

		await AssertSchemesAsync(endpoints, client: scheme, server: scheme);
	}

	[Test]
	[MatrixDataSource]
	public async Task MLDsaCertificates_GiveTheSchemesOfTheirSignatures([Matrix(TestProtocol.Tls13, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix(TlsSignatureScheme.MLDsa44, TlsSignatureScheme.MLDsa65, TlsSignatureScheme.MLDsa87)] TlsSignatureScheme scheme)
	{
		// The ECDSA signature of the root on both leaves is not what a side authenticated with.
		using EcdsaP256 rootKey = EcdsaP256.GenerateKey();
		using ISignatureKey clientKey = CreateKey(scheme);
		using ISignatureKey serverKey = CreateKey(scheme);
		Certificate root = TestCertificateFactory.CreateRoot(rootKey, SignatureAlgorithm.EcdsaSha256);
		ICertificateValidator validator = TestValidators.TrustAnchor(root);
		DtlsClientOptions clientOptions = new()
		{
			TargetHost = "localhost",
			EnabledProtocols = protocol.Versions,
			CertificateValidator = validator,
			ClientCertificateContexts = [TlsCertificateContext.Create([TestCertificateFactory.CreateLeaf(root, rootKey, SignatureAlgorithm.EcdsaSha256, clientKey)], clientKey)]
		};
		DtlsServerOptions serverOptions = new()
		{
			CertificateValidator = validator,
			ClientCertificateRequired = true,
			ServerCertificateContexts = [TlsCertificateContext.Create([TestCertificateFactory.CreateLeaf(root, rootKey, SignatureAlgorithm.EcdsaSha256, serverKey)], serverKey)]
		};
		using ProtocolEndpoints endpoints = new(protocol, clientOptions, serverOptions);

		await AssertSchemesAsync(endpoints, client: scheme, server: scheme);
	}

	[Test]
	[Arguments(TestProtocol.Tls12, true)]
	[Arguments(TestProtocol.Tls12, false)]
	[Arguments(TestProtocol.Dtls12, true)]
	[Arguments(TestProtocol.Dtls12, false)]
	[Arguments(TestProtocol.Tls13, true)]
	[Arguments(TestProtocol.Dtls13, true)]
	public async Task KeyThatFailsToMakeRsaPss_GivesTheSchemeThatItSignedWithInstead(TestProtocol protocol, bool tickets)
	{
		// The device tells only as it signs that it makes no RSASSA-PSS, so the scheme selected for it is not the one that goes out.
		// 1.2 has rsa_pkcs1_sha256 for both sides; 1.3 has the code point of RFC 9963 for the client alone (Section 3).
		using LegacyDeviceKey device = LegacyDeviceKey.ForCertificate(RsaCertificate, failsOnlyWhenSigning: true);
		bool version12 = protocol.Versions is DtlsProtocols.Dtls12;
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.ClientCertificateContexts = [device.CreateContext(RsaCertificate)];
		clientOptions.AllowLegacyRsaPkcs1ClientSignatures = true;
		DtlsServerOptions serverOptions = ServerOptionsTrusting(RsaCertificate, required: true);
		serverOptions.AllowLegacyRsaPkcs1ClientSignatures = true;
		serverOptions.TicketsPerHandshake = tickets ? 2 : 0;
		if (version12)
		{
			clientOptions.CertificateValidator = Trusting(RsaCertificate);
			serverOptions.ServerCertificateContexts = [device.CreateContext(RsaCertificate)];
		}

		using ProtocolEndpoints endpoints = new(protocol, clientOptions, serverOptions);

		await AssertSchemesAsync(endpoints, client: version12 ? TlsSignatureScheme.RsaPkcs1Sha256 : TlsSignatureScheme.RsaPkcs1Sha256Legacy, server: version12 ? TlsSignatureScheme.RsaPkcs1Sha256 : TlsSignatureScheme.EcdsaSecp256r1Sha256);
	}

	[Test]
	[Arguments(TestProtocol.Tls12, TlsCipherSuite.TLS_PSK_WITH_AES_128_GCM_SHA256)]
	[Arguments(TestProtocol.Tls12, TlsCipherSuite.TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256)]
	[Arguments(TestProtocol.Dtls12, TlsCipherSuite.TLS_PSK_WITH_AES_128_GCM_SHA256)]
	[Arguments(TestProtocol.Dtls12, TlsCipherSuite.TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256)]
	[Arguments(TestProtocol.Tls13, TlsCipherSuite.TLS_AES_128_GCM_SHA256)]
	[Arguments(TestProtocol.Dtls13, TlsCipherSuite.TLS_AES_128_GCM_SHA256)]
	public async Task ExternalPsk_GivesNoScheme(TestProtocol protocol, TlsCipherSuite suite)
	{
		using ProtocolEndpoints endpoints = new(protocol, PskClientOptions(protocol, suite), PskServerOptions(suite));
		using ProtocolPeers peers = endpoints.Connect();
		using ProtocolPeers resumed = endpoints.Connect();

		await Assert.That(AuthenticationSchemes.Of(peers)).IsEqualTo(default);
		await Assert.That(AuthenticationSchemes.Of(resumed)).IsEqualTo(default);
	}

	[Test]
	[MatrixDataSource]
	public async Task KeyThatFailsToSign_LeavesNoLocalCredential([Matrix(TestProtocol.Tls12, TestProtocol.Tls13, TestProtocol.Dtls12, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix] bool ofTheClient)
	{
		// The peer lists none of the PKCS#1 v1.5 schemes that the device could make instead.
		using LegacyDeviceKey device = LegacyDeviceKey.ForCertificate(RsaCertificate, failsOnlyWhenSigning: true);
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		DtlsServerOptions serverOptions = ServerOptionsTrusting(RsaCertificate, required: ofTheClient);
		if (ofTheClient)
		{
			clientOptions.ClientCertificateContexts = [device.CreateContext(RsaCertificate)];
		}
		else
		{
			clientOptions.CertificateValidator = Trusting(RsaCertificate);
			clientOptions.AcceptedSignatureAlgorithms = [TlsSignatureScheme.RsaPssRsaeSha256];
			serverOptions.ServerCertificateContexts = [device.CreateContext(RsaCertificate)];
		}

		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		peers.Server.Core.OutgoingMessageFilter = (type, body) => type is HandshakeType.CertificateRequest && protocol.Versions is DtlsProtocols.Dtls12 ? new CertificateRequestMessage { SignatureSchemes = [TlsSignatureScheme.RsaPssRsaeSha256] }.Encode12() : body;
		TlsEngineBase signer = ofTheClient ? peers.Client : peers.Server;
		TlsAlertDescription? alert = ConformanceHandshake.Refusal(peers, signer);

		await Assert.That(alert).IsEqualTo(TlsAlertDescription.InternalError);
		await Assert.That(signer.LocalCertificate).IsNull();
		await Assert.That(signer.LocalSignatureScheme).IsNull();
	}

	[Test]
	[MatrixDataSource]
	public async Task SignatureThatDoesNotVerify_LeavesNoRemoteCredential([Matrix(TestProtocol.Tls12, TestProtocol.Tls13, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix] bool ofTheClient)
	{
		// DTLS 1.2 drops the unprotected message with such a signature, and awaits a sound one (UnprotectedContentTests).
		using ProtocolPeers peers = new(protocol, ClientOptionsWithCertificate(RsaCertificate, protocol), ServerOptionsTrusting(RsaCertificate, required: true));
		(TlsEngineBase signer, TlsEngineBase verifier) = ofTheClient ? (peers.Client, peers.Server) : (peers.Server, peers.Client);
		signer.Core.OutgoingMessageFilter = static (type, body) => type is HandshakeType.ServerKeyExchange or HandshakeType.CertificateVerify ? [.. body[..^1], (byte)~body[^1]] : body;
		TlsAlertDescription? alert = ConformanceHandshake.Refusal(peers, verifier);

		await Assert.That(alert).IsEqualTo(TlsAlertDescription.DecryptError);
		await Assert.That(verifier.GetRemoteCertificates()).IsNull();
		await Assert.That(verifier.RemoteSignatureScheme).IsNull();
	}

	/// <summary>Connects three times, the last two resuming, and checks what each side gives against the signatures that it sent.</summary>
	private static async Task AssertSchemesAsync(ProtocolEndpoints endpoints, TlsSignatureScheme client, TlsSignatureScheme server)
	{
		List<ushort> clientSigned = [];
		List<ushort> serverSigned = [];
		List<AuthenticationSchemes> given = [];
		for (int i = 0; i < 3; ++i)
		{
			using ProtocolPeers peers = endpoints.CreatePeers(new DtlsEngineOptions { TimeProvider = new ManualTimeProvider() });
			List<ushort> byTheClient = HandshakeEdits.RecordSchemes(peers.Client);
			List<ushort> byTheServer = HandshakeEdits.RecordSchemes(peers.Server);
			peers.Handshake();
			clientSigned.AddRange(byTheClient);
			serverSigned.AddRange(byTheServer);
			given.Add(AuthenticationSchemes.Of(peers));
		}

		// Only the first handshake signs, so only there is a scheme the side's own; the peer's stays that of the credential.
		await Assert.That(clientSigned).IsSequenceEqualTo([(ushort)client]);
		await Assert.That(serverSigned).IsSequenceEqualTo([(ushort)server]);
		await Assert.That(given).IsSequenceEqualTo([AuthenticationSchemes.Signed(client, server), AuthenticationSchemes.Resumed(client, server), AuthenticationSchemes.Resumed(client, server)]);
	}

	private static ISignatureKey CreateKey(TlsSignatureScheme scheme)
	{
		return scheme switch
		{
			TlsSignatureScheme.EcdsaSecp256r1Sha256 => EcdsaP256.GenerateKey(),
			TlsSignatureScheme.EcdsaSecp384r1Sha384 => EcdsaP384.GenerateKey(),
			TlsSignatureScheme.EcdsaSecp521r1Sha512 => EcdsaP521.GenerateKey(),
			TlsSignatureScheme.Ed25519 => Ed25519.GenerateKey(),
			TlsSignatureScheme.Ed448 => Ed448.GenerateKey(),
			TlsSignatureScheme.MLDsa44 => MLDsa44.GenerateKey(),
			TlsSignatureScheme.MLDsa65 => MLDsa65.GenerateKey(),
			TlsSignatureScheme.MLDsa87 => MLDsa87.GenerateKey(),
			TlsSignatureScheme.Sm2SigSm3 => SM2Key.GenerateKey(),
			TlsSignatureScheme.RsaPssRsaeSha256 => RsaKey.GenerateKey(2048),
			TlsSignatureScheme.RsaPssPssSha256 => CreatePssKey(),
			_ => throw new ArgumentOutOfRangeException(nameof(scheme))
		};
	}

	private static ISignatureKey CreatePssKey()
	{
		using RSA key = RSA.Create(2048);
		return TestCredentials.PssKey(key, TestCertificateFactory.PssParameters(Sha256Oid, Sha256Oid, 32));
	}
}
