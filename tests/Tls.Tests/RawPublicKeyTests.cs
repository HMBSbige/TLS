using CryptoBase.Abstractions.Signatures;
using CryptoBase.Signatures;
using CryptoBase.Signatures.MLDsa;
using CryptoBase.X509;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Tls.Engine;
using Tls.Protocol;
using Tls.Tests.Conformance;

namespace Tls.Tests;

/// <summary>
/// Raw public keys (RFC 7250): the certificate type extensions, the Certificate that carries a SubjectPublicKeyInfo, and the application's confirmation, over TLS and DTLS.
/// </summary>
public class RawPublicKeyTests : DtlsTestBase
{
	private const string Sha384Oid = "2.16.840.1.101.3.4.2.2";
	private const string RsassaPssOid = "1.2.840.113549.1.1.10";

	private readonly ECDsa _serverKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
	private readonly ECDsa _clientKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);

	[After(Test)]
	public void DisposeKeys()
	{
		_serverKey.Dispose();
		_clientKey.Dispose();
	}

	/// <summary>A callback that takes <paramref name="expected" /> alone, as a client or server that pins its peer's key does.</summary>
	private static TlsRawPublicKeyValidationCallback Pin(AsymmetricAlgorithm expected)
	{
		byte[] pinned = expected.ExportSubjectPublicKeyInfo();
		return (key, _) => key.Encoded.Span.SequenceEqual(pinned);
	}

	/// <summary>A callback that takes the SubjectPublicKeyInfo that <paramref name="expected" /> exports alone, such as that of an id-RSASSA-PSS key.</summary>
	private static TlsRawPublicKeyValidationCallback Pin(ISignatureKey expected)
	{
		byte[] pinned = new byte[expected.SubjectPublicKeyInfoLength];
		_ = expected.ExportSubjectPublicKeyInfo(pinned);
		return (key, _) => key.Encoded.Span.SequenceEqual(pinned);
	}

	/// <summary>Client options of either protocol that take the server's raw public key alone and pin it.</summary>
	private static DtlsClientOptions RpkClientOptions(AsymmetricAlgorithm serverKey, TestProtocol protocol = TestProtocol.Dtls)
	{
		return new DtlsClientOptions
		{
			EnabledProtocols = protocol.Versions,
			AcceptedCertificateTypes = [TlsCertificateType.RawPublicKey],
			RawPublicKeyValidationCallback = Pin(serverKey)
		};
	}

	/// <summary>Server options with a raw public key and no certificate.</summary>
	private static DtlsServerOptions RpkServerOptions(AsymmetricAlgorithm serverKey)
	{
		return new DtlsServerOptions { ServerRawPublicKeys = [TestCredentials.Key(serverKey)] };
	}

	/// <summary>Server options that require the client's raw public key and pin it.</summary>
	private static DtlsServerOptions RpkServerOptionsRequiring(AsymmetricAlgorithm serverKey, AsymmetricAlgorithm clientKey)
	{
		DtlsServerOptions options = RpkServerOptions(serverKey);
		options.ClientCertificateRequired = true;
		options.AcceptedCertificateTypes = [TlsCertificateType.RawPublicKey];
		options.RawPublicKeyValidationCallback = Pin(clientKey);
		return options;
	}

	private static AsymmetricAlgorithm CreateKey(string type)
	{
		return type switch
		{
			"P-256" => ECDsa.Create(ECCurve.NamedCurves.nistP256),
			"P-384" => ECDsa.Create(ECCurve.NamedCurves.nistP384),
			"P-521" => ECDsa.Create(ECCurve.NamedCurves.nistP521),
			_ => RSA.Create(2048)
		};
	}

	/// <summary>The certificate type extensions of the first ClientHello of a client of a protocol with these options.</summary>
	private static (byte[]? Client, byte[]? Server) OfferedTypes(TestProtocol protocol, DtlsClientOptions options)
	{
		ClientHello hello = ConformanceHandshake.FirstClientHello(protocol, options);
		return (hello.FindExtension(ExtensionType.ClientCertificateType), hello.FindExtension(ExtensionType.ServerCertificateType));
	}

	[Test]
	[Covers("7250-4.2-5")]
	[Covers("9846-4.5.1-14")]
	[MatrixDataSource]
	public async Task BothSides_AuthenticateWithRawPublicKeys([Matrix(TestProtocol.Tls12, TestProtocol.Tls13, TestProtocol.Dtls12, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix("P-256", "P-384", "P-521", "RSA")] string keyType)
	{
		using AsymmetricAlgorithm serverKey = CreateKey(keyType);
		using AsymmetricAlgorithm clientKey = CreateKey(keyType);
		DtlsClientOptions clientOptions = RpkClientOptions(serverKey, protocol);
		clientOptions.ClientRawPublicKeys = [TestCredentials.Key(clientKey)];
		using ProtocolPeers peers = new(protocol, clientOptions, RpkServerOptionsRequiring(serverKey, clientKey));

		peers.Handshake();

		await Assert.That(peers.Client.NegotiatedProtocol).IsEqualTo(protocol);
		await Assert.That(Hex(peers.Client.GetRemoteRawPublicKey())).IsEqualTo(Hex(serverKey));
		await Assert.That(Hex(peers.Server.GetRemoteRawPublicKey())).IsEqualTo(Hex(clientKey));
		await Assert.That(Hex(peers.Client.LocalRawPublicKey)).IsEqualTo(Hex(clientKey));
		await Assert.That(Hex(peers.Server.LocalRawPublicKey)).IsEqualTo(Hex(serverKey));
		await Assert.That(peers.Client.GetRemoteCertificate()).IsNull();
		await Assert.That(peers.Server.GetRemoteCertificate()).IsNull();
		await Assert.That(peers.Client.LocalCertificate).IsNull();
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("7925-4.3-1")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task Rfc7925Profile_Ccm8WithRawPublicKeys(TestProtocol protocol)
	{
		// RFC 7925, Section 4.3: raw public keys with TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8, the CoAP suite, in 1.2.
		DtlsClientOptions clientOptions = RpkClientOptions(_serverKey, protocol);
		clientOptions.ClientRawPublicKeys = [TestCredentials.Key(_clientKey)];
		clientOptions.CipherSuites = [TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8];
		DtlsServerOptions serverOptions = RpkServerOptionsRequiring(_serverKey, _clientKey);
		serverOptions.CipherSuites = [TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8];
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);

		peers.Handshake();

		await Assert.That(peers.Client.NegotiatedCipherSuite).IsEqualTo(TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8);
		await Assert.That(peers.Server.GetRemoteRawPublicKey()).IsNotNull();
		await Assert.That(peers.Client.GetRemoteRawPublicKey()).IsNotNull();
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("7250-C7")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task CallerConfirmsTheKey_AtNeedsCertificateValidation(TestProtocol protocol)
	{
		// The callback refuses every key; a caller that confirms the key itself, as SetRemoteCertificateValidationResult lets it, decides instead.
		DtlsClientOptions clientOptions = RpkClientOptions(_serverKey, protocol);
		clientOptions.RawPublicKeyValidationCallback = static (_, _) => false;
		using ProtocolPeers peers = new(protocol, clientOptions, RpkServerOptions(_serverKey)) { ValidationResult = CertificateValidationResult.Valid };

		peers.Handshake();

		await Assert.That(Hex(peers.Client.GetRemoteRawPublicKey())).IsEqualTo(Hex(_serverKey));
	}

	[Test]
	[Covers("7250-C7")]
	[Covers("7250-C8")]
	[Covers("7925-6-2")]
	[Covers("7925-6-3")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task KeyTheCallbackRefuses_FailsWithCertificateUnknown(TestProtocol protocol)
	{
		using ECDsa other = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		using ProtocolPeers peers = new(protocol, RpkClientOptions(other, protocol), RpkServerOptions(_serverKey));

		TlsAlertDescription? alert = ConformanceHandshake.Refusal(peers, peers.Client);

		await Assert.That(alert).IsEqualTo(TlsAlertDescription.CertificateUnknown);
	}

	[Test]
	[Covers("7250-C7")]
	public async Task Transport_ConfirmsTheKey_WithTheCallback(CancellationToken cancellationToken)
	{
		int confirmations = 0;
		string? confirmedFor = null;
		DtlsClientOptions clientOptions = RpkClientOptions(_serverKey);
		clientOptions.TargetHost = "rpk.example";
		TlsRawPublicKeyValidationCallback pin = Pin(_serverKey);
		clientOptions.RawPublicKeyValidationCallback = (key, hostName) =>
		{
			Interlocked.Increment(ref confirmations);
			confirmedFor = hostName;
			return pin(key, hostName);
		};
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(clientOptions);
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(RpkServerOptions(_serverKey));

		(DtlsTransport client, DtlsTransport server) = await ConnectAsync(clientContext, serverContext, cancellationToken);
		await using (client)
		await using (server)
		{
			// The callback gets the name that the server authenticates for, so that one configuration can pin a key per server.
			await Assert.That(confirmations).IsEqualTo(1);
			await Assert.That(confirmedFor).IsEqualTo("rpk.example");
			await Assert.That(Hex(client.ConnectionInfo?.RemoteRawPublicKey)).IsEqualTo(Hex(_serverKey));
			await Assert.That(client.ConnectionInfo?.RemoteCertificate).IsNull();
			await AssertRoundTripAsync(client, server, cancellationToken);
		}
	}

	[Test]
	[Covers("7250-4.1-3")]
	[Covers("7250-C7")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task RawPublicKeyType_WithoutCallback_IsRefused(TestProtocol protocol)
	{
		DtlsClientOptions clientOptions = new() { AcceptedCertificateTypes = [TlsCertificateType.RawPublicKey] };
		DtlsServerOptions serverOptions = new() { ServerRawPublicKeys = [TestCredentials.Key(_serverKey)], AcceptedCertificateTypes = [TlsCertificateType.X509, TlsCertificateType.RawPublicKey] };

		await Assert.That(() => ProtocolPeers.CreateClientConfiguration(protocol, clientOptions)).Throws<ArgumentException>();
		await Assert.That(() => ProtocolPeers.CreateServerConfiguration(protocol, serverOptions)).Throws<ArgumentException>();
	}

	[Test]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task UnsupportedKeys_AreRefused(TestProtocol protocol)
	{
		using RSA shortRsa = RSA.Create(1024);
		using ISignatureKey publicOnly = SignatureKey.ImportSubjectPublicKeyInfo(_serverKey.ExportSubjectPublicKeyInfo());
		using RSA pssRsa = RSA.Create(2048);
		// TLS 1.3 forbids a PSS salt shorter than the hash (RFC 9846, Section 4.3.3).
		using ISignatureKey shortSalt = TestCredentials.PssKey(pssRsa, TestCertificateFactory.PssParameters("2.16.840.1.101.3.4.2.1", "2.16.840.1.101.3.4.2.1", 20));

		await Assert.That(() => ProtocolPeers.CreateServerConfiguration(protocol, RpkServerOptions(shortRsa))).Throws<NotSupportedException>();
		await Assert.That(() => ProtocolPeers.CreateClientConfiguration(protocol, new DtlsClientOptions { ClientRawPublicKeys = [publicOnly] })).Throws<ArgumentException>().WithMessageContaining("needs its private key");
		await Assert.That(() => ProtocolPeers.CreateServerConfiguration(protocol, new DtlsServerOptions { ServerRawPublicKeys = [shortSalt] })).Throws<NotSupportedException>().WithMessageContaining("id-RSASSA-PSS");
	}

	[Test]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task LocalKeyOnAnotherCurve_IsRefused(TestProtocol protocol)
	{
		using ForeignCurveKey brainpool = new(BrainpoolSubjectPublicKeyInfo);

		await Assert.That(() => ProtocolPeers.CreateServerConfiguration(protocol, new DtlsServerOptions { ServerRawPublicKeys = [brainpool] })).Throws<NotSupportedException>();
	}

	[Test]
	[Covers("7250-4.1-2")]
	[Covers("7250-4.1-4")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task DefaultClientHello_OffersNoCertificateType(TestProtocol protocol)
	{
		(byte[]? client, byte[]? server) = OfferedTypes(protocol, ClientOptions(protocol));

		await Assert.That(client).IsNull();
		await Assert.That(server).IsNull();
	}

	[Test]
	[Covers("7250-4.1-2")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task CertificateOnlyClient_OffersNoClientCertificateType(TestProtocol protocol)
	{
		// RFC 7250, Section 4.1: with X.509 alone left, the client omits client_certificate_type.
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		DtlsClientOptions options = ClientOptionsWithCertificate(clientCertificate, protocol);
		options.AcceptedCertificateTypes = [TlsCertificateType.RawPublicKey];
		options.RawPublicKeyValidationCallback = Pin(_serverKey);

		(byte[]? client, byte[]? server) = OfferedTypes(protocol, options);

		await Assert.That(client).IsNull();
		await Assert.That(Hex(server)).IsEqualTo("0102");
	}

	[Test]
	[Covers("7250-4.1-1")]
	[Covers("7250-4.1-3")]
	[Covers("7250-4.1-4")]
	[Covers("7250-C1")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task ClientHello_ListsTheTypesTheClientHas_RawPublicKeyFirst(TestProtocol protocol)
	{
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		DtlsClientOptions both = ClientOptionsWithCertificate(clientCertificate, protocol);
		both.ClientRawPublicKeys = [TestCredentials.Key(_clientKey)];
		both.AcceptedCertificateTypes = [TlsCertificateType.X509, TlsCertificateType.RawPublicKey];
		both.RawPublicKeyValidationCallback = Pin(_serverKey);
		DtlsClientOptions rawPublicKeyOnly = ClientOptions(protocol);
		rawPublicKeyOnly.ClientRawPublicKeys = [TestCredentials.Key(_clientKey)];
		rawPublicKeyOnly.AcceptedCertificateTypes = [TlsCertificateType.X509];

		(byte[]? bothClient, byte[]? bothServer) = OfferedTypes(protocol, both);
		(byte[]? onlyClient, byte[]? onlyServer) = OfferedTypes(protocol, rawPublicKeyOnly);

		await Assert.That(Hex(bothClient)).IsEqualTo("020200");
		// The server's list goes in the configured order.
		await Assert.That(Hex(bothServer)).IsEqualTo("020002");
		await Assert.That(Hex(onlyClient)).IsEqualTo("0102");
		// X.509 alone leaves server_certificate_type out (RFC 7250, Section 4.1).
		await Assert.That(onlyServer).IsNull();
	}

	[Test]
	[Covers("7250-4.1-1")]
	[Covers("7250-4.1-2")]
	[MatrixDataSource]
	public async Task ClientOf12_LeavesOutTheTypeOfAKeyThatSigns13Alone([Matrix(TestProtocol.Tls12, TestProtocol.Dtls12)] TestProtocol protocol, [Matrix] bool rawPublicKeySigns12)
	{
		// RFC 7250, Section 4.1: the client omits a type without a raw public key or certificate "that it can provide to the server when requested using a certificate_request message", and ML-DSA signs no 1.2 handshake.
		// The server prefers the type of the ML-DSA credential: were that type in the client's list, it would ask for it, and the credential that does authenticate the client would never go.
		using ISignatureKey mlDsa = MLDsa65.GenerateKey();
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.ClientRawPublicKeys = [rawPublicKeySigns12 ? TestCredentials.Key(_clientKey) : mlDsa];
		clientOptions.ClientCertificateContexts = [rawPublicKeySigns12 ? TlsCertificateContext.Create([TestCertificateFactory.CreateSelfSigned(mlDsa, SignatureAlgorithm.MLDsa65)], mlDsa) : TestCredentials.Context(Cert)];
		DtlsServerOptions serverOptions = ServerOptionsTrusting(Cert, required: true);
		serverOptions.AcceptedCertificateTypes = rawPublicKeySigns12 ? [TlsCertificateType.X509, TlsCertificateType.RawPublicKey] : [TlsCertificateType.RawPublicKey, TlsCertificateType.X509];
		serverOptions.RawPublicKeyValidationCallback = Pin(_clientKey);
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);

		peers.Handshake();

		await Assert.That(Hex(OfferedTypes(protocol, clientOptions).Client)).IsEqualTo(rawPublicKeySigns12 ? "0102" : null);
		await Assert.That(Hex(peers.Server.GetRemoteRawPublicKey())).IsEqualTo(rawPublicKeySigns12 ? Hex(_clientKey) : null);
		await Assert.That(peers.Server.GetRemoteCertificate()?.Thumbprint).IsEqualTo(rawPublicKeySigns12 ? null : Cert.Thumbprint);
	}

	[Test]
	[Covers("7250-4.1-1")]
	[Covers("7250-4.1-2")]
	[Covers("7250-C3")]
	[MatrixDataSource]
	public async Task LocalCertificateTypes_OrderAndLimitWhatAClientOffers([Matrix(TestProtocol.Tls12, TestProtocol.Tls13, TestProtocol.Dtls12, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix("default", "X.509 first", "RPK alone", "X.509 alone")] string types)
	{
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		using ISignatureKey clientKey = TestCredentials.Key(_clientKey);
		DtlsClientOptions clientOptions = ClientOptionsWithCertificate(clientCertificate, protocol);
		clientOptions.ClientRawPublicKeys = [clientKey];
		(clientOptions.LocalCertificateTypes, string? offered) = types switch
		{
			"X.509 first" => ([TlsCertificateType.X509, TlsCertificateType.RawPublicKey], "020002"),
			"RPK alone" => ([TlsCertificateType.RawPublicKey], "0102"),
			"X.509 alone" => ([TlsCertificateType.X509], null),
			_ => ((List<TlsCertificateType>?)null, "020200")
		};
		if (types is "X.509 alone")
		{
			// The key of a type left out is not used at all, not even for the test signature of a configuration, for which a smart card may ask the user: a disposed key would throw there.
			clientKey.Dispose();
		}

		// A server that knows X.509 alone, and so answers no client_certificate_type.
		DtlsServerOptions serverOptions = ServerOptionsTrusting(clientCertificate, required: false);
		serverOptions.ClientCertificateRequested = true;
		// What a client that stopped at CertificateRequested would send.
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions) { ClientCertificate = TestCredentials.Context(clientCertificate) };
		List<(HandshakeType Type, byte[] Body)> sent = HandshakeEdits.RecordMessages(peers.Client);

		peers.Handshake();

		await Assert.That(Hex(HandshakeEdits.ClientHellos(protocol, sent)[0].FindExtension(ExtensionType.ClientCertificateType))).IsEqualTo(offered);
		// The client answers the request either way: with its certificate, or with an empty Certificate when its list leaves certificates out, rather than ask for one or send its raw public key.
		await Assert.That(sent).Contains(static message => message.Type is HandshakeType.Certificate or HandshakeType.CompressedCertificate);
		await Assert.That(peers.Server.GetRemoteCertificate()?.Thumbprint).IsEqualTo(types is "RPK alone" ? null : clientCertificate.Thumbprint);
		await Assert.That(peers.Client.LocalCertificate?.Thumbprint).IsEqualTo(types is "RPK alone" ? null : clientCertificate.Thumbprint);
		await Assert.That(peers.Client.LocalRawPublicKey).IsNull();
	}

	[Test]
	[Covers("7250-C2")]
	[Covers("7250-C3")]
	[Covers("7250-C6")]
	[MatrixDataSource]
	public async Task ServerWithBoth_FollowsTheClientsPreference([Matrix(TestProtocol.Tls12, TestProtocol.Tls13, TestProtocol.Dtls12, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix(TlsCertificateType.X509, TlsCertificateType.RawPublicKey)] TlsCertificateType preferred)
	{
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.AcceptedCertificateTypes = preferred is TlsCertificateType.X509 ? [TlsCertificateType.X509, TlsCertificateType.RawPublicKey] : [TlsCertificateType.RawPublicKey, TlsCertificateType.X509];
		clientOptions.RawPublicKeyValidationCallback = Pin(_serverKey);
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.ServerRawPublicKeys = [TestCredentials.Key(_serverKey)];
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		List<Extension> answered = ConformanceHandshake.CaptureServerExtensions(peers.Server);

		peers.Handshake();

		await Assert.That(Hex(Extension.Find(answered, ExtensionType.ServerCertificateType))).IsEqualTo($"{(byte)preferred:X2}");
		await Assert.That(peers.Client.GetRemoteRawPublicKey() is not null).IsEqualTo(preferred is TlsCertificateType.RawPublicKey);
		await Assert.That(peers.Client.GetRemoteCertificate()?.Thumbprint).IsEqualTo(preferred is TlsCertificateType.X509 ? Cert.Thumbprint : null);
	}

	[Test]
	[Covers("7250-4.2-2")]
	[Covers("7250-C3")]
	[MatrixDataSource]
	public async Task LocalCertificateTypes_OrderWhatAServerAnswers(
		[Matrix(TestProtocol.Tls12, TestProtocol.Tls13, TestProtocol.Dtls12, TestProtocol.Dtls13)] TestProtocol protocol,
		[Matrix(TlsCertificateType.X509, TlsCertificateType.RawPublicKey)] TlsCertificateType first,
		[Matrix] bool alone)
	{
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		TlsCertificateType second = first is TlsCertificateType.X509 ? TlsCertificateType.RawPublicKey : TlsCertificateType.X509;
		DtlsServerOptions serverOptions = ServerOptionsTrusting(clientCertificate, required: true);
		serverOptions.ServerRawPublicKeys = [TestCredentials.Key(_serverKey)];
		serverOptions.LocalCertificateTypes = alone ? [first] : [first, second];
		// The server asks the client for the other type, so that neither side's type can pass for the other's.
		serverOptions.AcceptedCertificateTypes = [second, first];
		serverOptions.RawPublicKeyValidationCallback = Pin(_clientKey);
		// The client prefers the opposite in both directions.
		DtlsClientOptions clientOptions = ClientOptionsWithCertificate(clientCertificate, protocol);
		clientOptions.ClientRawPublicKeys = [TestCredentials.Key(_clientKey)];
		clientOptions.LocalCertificateTypes = [first, second];
		clientOptions.AcceptedCertificateTypes = [second, first];
		clientOptions.RawPublicKeyValidationCallback = Pin(_serverKey);
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		List<Extension> answered = ConformanceHandshake.CaptureServerExtensions(peers.Server);

		peers.Handshake();

		// A server whose list leaves its raw public key out is one without it, which does not answer server_certificate_type (7250-C4).
		await Assert.That(Hex(Extension.Find(answered, ExtensionType.ServerCertificateType))).IsEqualTo(alone && first is TlsCertificateType.X509 ? null : $"{(byte)first:X2}");
		await Assert.That(peers.Client.GetRemoteCertificate()?.Thumbprint).IsEqualTo(first is TlsCertificateType.X509 ? Cert.Thumbprint : null);
		await Assert.That(Hex(peers.Client.GetRemoteRawPublicKey())).IsEqualTo(first is TlsCertificateType.X509 ? null : Hex(_serverKey));
		await Assert.That(Hex(Extension.Find(answered, ExtensionType.ClientCertificateType))).IsEqualTo($"{(byte)second:X2}");
		await Assert.That(peers.Server.GetRemoteCertificate()?.Thumbprint).IsEqualTo(second is TlsCertificateType.X509 ? clientCertificate.Thumbprint : null);
		await Assert.That(Hex(peers.Server.GetRemoteRawPublicKey())).IsEqualTo(second is TlsCertificateType.X509 ? null : Hex(_clientKey));
	}

	[Test]
	[Covers("7250-C3")]
	[Covers("7250-C6")]
	[MatrixDataSource]
	public async Task ServerWithBoth_TakesTheNextTypeWhenTheClientCannotTakeItsRawPublicKey([Matrix(TestProtocol.Tls12, TestProtocol.Tls13, TestProtocol.Dtls12, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix] bool withRawPublicKey)
	{
		// A device of RFC 7925 that verifies ecdsa_secp256r1_sha256 alone prefers raw public keys and takes certificates too.
		// The server's raw public key is RSA, which it cannot verify, and its certificate ECDSA: adding the raw public key leaves the certificate the credential that authenticates.
		using RSA rsa = RSA.Create(2048);
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.AcceptedSignatureAlgorithms = [TlsSignatureScheme.EcdsaSecp256r1Sha256];
		clientOptions.AcceptedCertificateTypes = [TlsCertificateType.RawPublicKey, TlsCertificateType.X509];
		clientOptions.RawPublicKeyValidationCallback = static (_, _) => false;
		DtlsServerOptions serverOptions = ServerOptions();
		if (withRawPublicKey)
		{
			serverOptions.ServerRawPublicKeys = [TestCredentials.Key(rsa)];
		}

		using ProtocolEndpoints endpoints = new(protocol, clientOptions, serverOptions);
		byte[]? full;
		using (ProtocolPeers first = endpoints.CreatePeers())
		{
			full = AnsweredServerCertificateType(HandshakeRecordingServer(first));
			await Assert.That(first.Client.GetRemoteCertificate()?.Thumbprint).IsEqualTo(Cert.Thumbprint);
			await Assert.That(first.Server.LocalRawPublicKey).IsNull();
		}

		using ProtocolPeers peers = endpoints.CreatePeers();
		List<(HandshakeType Type, byte[] Body)> resumed = HandshakeRecordingServer(peers);

		// A server without raw public keys ignores server_certificate_type (7250-C4); one with them answers the type it authenticated with, X.509, in the resumption too, which sends no Certificate.
		string? expected = withRawPublicKey ? "00" : null;
		await Assert.That(Hex(full)).IsEqualTo(expected);
		await Assert.That(peers.Server.IsResumed).IsTrue();
		await Assert.That(Hex(AnsweredServerCertificateType(resumed))).IsEqualTo(expected);
		await Assert.That(peers.Client.GetRemoteCertificate()?.Thumbprint).IsEqualTo(Cert.Thumbprint);
	}

	[Test]
	[Covers("7250-C3")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ServerWithBoth_TakesTheRawPublicKeyWhenTheClientCannotTakeItsCertificate(TestProtocol protocol)
	{
		// The other way round: the client prefers certificates and verifies ecdsa_secp256r1_sha256 alone, the server's certificate is RSA and its raw public key ECDSA.
		using X509Certificate2 rsaCertificate = TestCertificateFactory.CreateRsaSelfSigned();
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.AcceptedSignatureAlgorithms = [TlsSignatureScheme.EcdsaSecp256r1Sha256];
		clientOptions.AcceptedCertificateTypes = [TlsCertificateType.X509, TlsCertificateType.RawPublicKey];
		clientOptions.RawPublicKeyValidationCallback = Pin(_serverKey);
		DtlsServerOptions serverOptions = new() { ServerCertificateContexts = [TestCredentials.Context(rsaCertificate)], ServerRawPublicKeys = [TestCredentials.Key(_serverKey)] };
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		List<Extension> answered = ConformanceHandshake.CaptureServerExtensions(peers.Server);

		peers.Handshake();

		await Assert.That(Hex(Extension.Find(answered, ExtensionType.ServerCertificateType))).IsEqualTo("02");
		await Assert.That(Hex(peers.Client.GetRemoteRawPublicKey())).IsEqualTo(Hex(_serverKey));
		await Assert.That(peers.Client.GetRemoteCertificate()).IsNull();
	}

	[Test]
	[Covers("7250-C3")]
	[MatrixDataSource]
	public async Task ServerWithBoth_FailsWithTheReasonOfTheClientsFirstType_WhenNoTypeCanAuthenticate([Matrix(TestProtocol.Tls12, TestProtocol.Tls13, TestProtocol.Dtls12, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix("RPK first", "X.509 first")] string order)
	{
		// Neither credential is usable: the raw key is RSA and the certificate does not match the host name.
		// The preferred credential type determines the alert: handshake_failure for the raw key or unrecognized_name for the certificate.
		using RSA rsa = RSA.Create(2048);
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.TargetHost = "other.example";
		clientOptions.AcceptedSignatureAlgorithms = [TlsSignatureScheme.EcdsaSecp256r1Sha256];
		clientOptions.AcceptedCertificateTypes = order is "RPK first" ? [TlsCertificateType.RawPublicKey, TlsCertificateType.X509] : [TlsCertificateType.X509, TlsCertificateType.RawPublicKey];
		clientOptions.RawPublicKeyValidationCallback = static (_, _) => false;
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.ServerRawPublicKeys = [TestCredentials.Key(rsa)];
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);

		TlsAlertDescription? alert = ConformanceHandshake.Refusal(peers, peers.Server);

		await Assert.That(alert).IsEqualTo(order is "RPK first" ? TlsAlertDescription.HandshakeFailure : TlsAlertDescription.UnrecognizedName);
	}

	[Test]
	[Covers("7250-C4")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ServerWithoutRawPublicKey_IgnoresTheExtensions_InTheFullHandshakeAndTheResumption(TestProtocol protocol)
	{
		// The server has a certificate and no raw public key: it answers neither extension and presents its certificate.
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.AcceptedCertificateTypes = [TlsCertificateType.RawPublicKey, TlsCertificateType.X509];
		clientOptions.RawPublicKeyValidationCallback = Pin(_serverKey);
		clientOptions.ClientRawPublicKeys = [TestCredentials.Key(_clientKey)];
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.ClientCertificateRequested = true;
		using ProtocolEndpoints endpoints = new(protocol, clientOptions, serverOptions);
		foreach (bool resumption in (bool[])[false, true])
		{
			using ProtocolPeers peers = endpoints.CreatePeers();
			List<Extension> answered = ConformanceHandshake.CaptureServerExtensions(peers.Server);

			peers.Handshake();

			await Assert.That(peers.Client.IsResumed).IsEqualTo(resumption);
			await Assert.That(answered).DoesNotContain(static extension => extension.Type is (ushort)ExtensionType.ClientCertificateType or (ushort)ExtensionType.ServerCertificateType);
			await Assert.That(peers.Client.GetRemoteCertificate()?.Thumbprint).IsEqualTo(Cert.Thumbprint);
			// The client has no certificate for the X.509 request, so it sends none.
			await Assert.That(peers.Server.GetRemoteRawPublicKey()).IsNull();
			await Assert.That(peers.Client.LocalRawPublicKey).IsNull();
		}
	}

	[Test]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task RawPublicKeyOnlyClient_RefusesAServerCertificate(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, RpkClientOptions(_serverKey, protocol), ServerOptions());

		TlsAlertDescription? alert = ConformanceHandshake.Refusal(peers, peers.Client);

		await Assert.That(alert).IsEqualTo(TlsAlertDescription.UnsupportedCertificate);
	}

	[Test]
	[Covers("7250-C5")]
	[Covers("7925-6-3")]
	[Covers("9846-4.5.1-15")]
	[MatrixDataSource]
	public async Task RawPublicKeyOnlyServer_RefusesAClientThatTakesNone([Matrix(TestProtocol.Tls12, TestProtocol.Tls13, TestProtocol.Dtls12, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix] bool listsTypes, [Matrix] bool withCertificate)
	{
		DtlsServerOptions serverOptions = RpkServerOptions(_serverKey);
		if (withCertificate)
		{
			// The client would take this certificate, which LocalCertificateTypes keeps from it.
			serverOptions.ServerCertificateContexts = [TestCredentials.Context(Cert)];
			serverOptions.LocalCertificateTypes = [TlsCertificateType.RawPublicKey];
		}

		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), serverOptions);
		if (listsTypes)
		{
			// A list of a type the server does not know: RFC 7250, Section 4.2 ends the handshake when no type is in common.
			peers.Client.Core.OutgoingMessageFilter = ConformanceHandshake.EditClientHelloExtensions(extensions => [.. extensions, new Extension(ExtensionType.ServerCertificateType, [1, 99])], protocol.IsStream);
		}

		TlsAlertDescription? alert = ConformanceHandshake.Refusal(peers, peers.Server);

		await Assert.That(alert).IsEqualTo(listsTypes ? TlsAlertDescription.UnsupportedCertificate : TlsAlertDescription.HandshakeFailure);
	}

	[Test]
	[Covers("7250-C1")]
	[Covers("7250-C6")]
	[Covers("9846-4.5.1-15")]
	[MatrixDataSource]
	public async Task ServerAnswer_OfATypeThatTheClientDidNotOffer_OrOfTwoTypes_IsRefused([Matrix(TestProtocol.Tls12, TestProtocol.Tls13, TestProtocol.Dtls12, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix("server X.509", "client X.509", "two server types")] string answer)
	{
		// X.509, which the client did not list, or two types, where RFC 7250, Section 4.2 has "only a single value is permitted in the server_certificate_type extension when carried in the server hello".
		(Extension forged, TlsAlertDescription expected) = answer switch
		{
			"server X.509" => (new Extension(ExtensionType.ServerCertificateType, [0]), TlsAlertDescription.UnsupportedCertificate),
			"client X.509" => (new Extension(ExtensionType.ClientCertificateType, [0]), TlsAlertDescription.UnsupportedCertificate),
			_ => (new Extension(ExtensionType.ServerCertificateType, [2, 2]), TlsAlertDescription.DecodeError)
		};
		DtlsClientOptions clientOptions = RpkClientOptions(_serverKey, protocol);
		clientOptions.ClientRawPublicKeys = [TestCredentials.Key(_clientKey)];
		using ProtocolPeers peers = new(protocol, clientOptions, RpkServerOptionsRequiring(_serverKey, _clientKey));
		peers.Server.Core.OutgoingMessageFilter = ConformanceHandshake.EditAnswer(extensions => HandshakeEdits.Replace(extensions, forged));

		TlsAlertDescription? alert = ConformanceHandshake.Refusal(peers, peers.Client);

		await Assert.That(alert).IsEqualTo(expected);
	}

	[Test]
	[Covers("7250-C2")]
	[CoversIndirectly("8701-3.1-14")]
	[CoversIndirectly("8701-3.1-15")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task UnsolicitedCertificateTypeAnswer_IsUnsupportedExtension(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptions());
		peers.Server.Core.OutgoingMessageFilter = ConformanceHandshake.EditAnswer(static extensions => [.. extensions, new Extension(ExtensionType.ServerCertificateType, [2])]);

		TlsAlertDescription? alert = ConformanceHandshake.Refusal(peers, peers.Client);

		await Assert.That(alert).IsEqualTo(TlsAlertDescription.UnsupportedExtension);
	}

	[Test]
	[Covers("7250-C2")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ServerHelloOf13_CarryingACertificateType_IsIllegalParameter(TestProtocol protocol)
	{
		// RFC 9846, Section 4.3, Table 1: in 1.3 the answer belongs in EncryptedExtensions, not in the ServerHello.
		using ProtocolPeers peers = new(protocol, RpkClientOptions(_serverKey, protocol), RpkServerOptions(_serverKey));
		peers.Server.Core.OutgoingMessageFilter = ConformanceHandshake.EditServerHelloExtensions(extensions => [.. extensions, new Extension(ExtensionType.ServerCertificateType, [2])]);

		TlsAlertDescription? alert = ConformanceHandshake.Refusal(peers, peers.Client);

		await Assert.That(alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Covers("7250-4.2-1")]
	[Covers("7250-4.2-2")]
	[Covers("7250-4.2-3")]
	[MatrixDataSource]
	public async Task ServerRequestingRawPublicKey_AnswersClientCertificateType([Matrix(TestProtocol.Tls12, TestProtocol.Tls13, TestProtocol.Dtls12, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix] bool rawPublicKeyFirst)
	{
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		DtlsClientOptions clientOptions = ClientOptionsWithCertificate(clientCertificate, protocol);
		clientOptions.ClientRawPublicKeys = [TestCredentials.Key(_clientKey)];
		DtlsServerOptions serverOptions = ServerOptionsTrusting(clientCertificate, required: true);
		serverOptions.AcceptedCertificateTypes = rawPublicKeyFirst ? [TlsCertificateType.RawPublicKey, TlsCertificateType.X509] : [TlsCertificateType.X509, TlsCertificateType.RawPublicKey];
		serverOptions.RawPublicKeyValidationCallback = Pin(_clientKey);
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		List<Extension> answered = ConformanceHandshake.CaptureServerExtensions(peers.Server);

		peers.Handshake();

		// The client lists its raw public key first, and the server takes the first of its own types that the client lists.
		await Assert.That(Hex(Extension.Find(answered, ExtensionType.ClientCertificateType))).IsEqualTo(rawPublicKeyFirst ? "02" : "00");
		await Assert.That(Extension.Find(answered, ExtensionType.ServerCertificateType)).IsNull();
		await Assert.That(peers.Server.GetRemoteRawPublicKey() is { } key ? Hex(key) : null).IsEqualTo(rawPublicKeyFirst ? Hex(_clientKey) : null);
		await Assert.That(peers.Server.GetRemoteCertificate()?.Thumbprint).IsEqualTo(rawPublicKeyFirst ? null : clientCertificate.Thumbprint);
		await Assert.That((peers.Client.LocalRawPublicKey is not null, peers.Client.LocalCertificate is not null)).IsEqualTo((rawPublicKeyFirst, !rawPublicKeyFirst));
	}

	[Test]
	[Covers("7250-4.2-3")]
	[Covers("7250-4.2-4")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ServerThatRequestsNoCertificate_AnswersNoClientCertificateType(TestProtocol protocol)
	{
		DtlsClientOptions clientOptions = RpkClientOptions(_serverKey, protocol);
		clientOptions.ClientRawPublicKeys = [TestCredentials.Key(_clientKey)];
		DtlsServerOptions serverOptions = RpkServerOptions(_serverKey);
		serverOptions.AcceptedCertificateTypes = [TlsCertificateType.RawPublicKey];
		serverOptions.RawPublicKeyValidationCallback = Pin(_clientKey);
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		List<Extension> answered = ConformanceHandshake.CaptureServerExtensions(peers.Server);

		peers.Handshake();

		// RFC 7250, Section 4.2: without a CertificateRequest, client_certificate_type MUST be omitted.
		await Assert.That(Extension.Find(answered, ExtensionType.ClientCertificateType)).IsNull();
		await Assert.That(Hex(Extension.Find(answered, ExtensionType.ServerCertificateType))).IsEqualTo("02");
		await Assert.That(peers.Server.GetRemoteRawPublicKey()).IsNull();
	}

	[Test]
	[Covers("7250-4.2-1")]
	[Covers("7250-4.2-4")]
	[Covers("7250-C5")]
	[MatrixDataSource]
	public async Task ServerWithoutATypeInCommon_EndsTheHandshakeOrAsksForNoCertificate([Matrix(TestProtocol.Tls12, TestProtocol.Tls13, TestProtocol.Dtls12, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix] bool listsTypes, [Matrix] bool required)
	{
		// The client has a certificate alone, and the server takes a raw public key alone.
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		DtlsServerOptions serverOptions = ServerOptionsTrusting(clientCertificate, required);
		serverOptions.ClientCertificateRequested = true;
		serverOptions.AcceptedCertificateTypes = [TlsCertificateType.RawPublicKey];
		serverOptions.RawPublicKeyValidationCallback = Pin(_clientKey);
		using ProtocolPeers peers = new(protocol, ClientOptionsWithCertificate(clientCertificate, protocol), serverOptions);
		if (listsTypes)
		{
			// X.509 and OpenPGP (RFC 6091); a client with X.509 alone, as the library's is here, leaves the list out.
			peers.Client.Core.OutgoingMessageFilter = ConformanceHandshake.EditClientHelloExtensions(static extensions => [.. extensions, new Extension(ExtensionType.ClientCertificateType, [2, 0, 1])], protocol.IsStream);
		}

		List<(HandshakeType Type, byte[] Body)> sent = HandshakeEdits.RecordMessages(peers.Server);

		TlsAlertDescription? alert = ConformanceHandshake.Refusal(peers, peers.Server);

		// RFC 7250, Section 4.2: a list without a type in common ends the handshake, whether the server requires a certificate or only requests one.
		// A client without the list knows nothing of the types, so a server that only requests a certificate goes on without one.
		// Either is settled ahead of the ServerHello, and never by asking for a certificate that the server would refuse, which 1.2 would send in the clear.
		bool refused = listsTypes || required;
		await Assert.That(alert).IsEqualTo(refused ? TlsAlertDescription.UnsupportedCertificate : null);
		await Assert.That(sent.Exists(static message => message.Type is HandshakeType.ServerHello)).IsEqualTo(!refused);
		await Assert.That(sent).DoesNotContain(static message => message.Type is HandshakeType.CertificateRequest);
		await Assert.That(sent.Where(static message => message.Type is HandshakeType.ServerHello or HandshakeType.EncryptedExtensions).SelectMany(message => HandshakeEdits.ExtensionsOf(message.Type, message.Body, protocol.IsStream))).DoesNotContain(static extension => extension.Type is (ushort)ExtensionType.ClientCertificateType);
		if (!refused)
		{
			await Assert.That(peers.Server.GetRemoteCertificate()).IsNull();
			await Assert.That(peers.Client.LocalCertificate).IsNull();
			await AssertRoundTripAsync(peers);
		}
	}

	[Test]
	[Covers("7250-4.2-1")]
	[Covers("7250-C10")]
	[MatrixDataSource]
	public async Task RequestClientCertificate_WithoutANegotiatedRawPublicKey_IsRefused([Matrix(TestProtocol.Tls13, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix("no request in the handshake", "no list from the client", "resumption")] string reason)
	{
		// The client offers post-handshake authentication, and a certificate that it would answer with, which the server does not take.
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		DtlsClientOptions clientOptions = ClientOptionsWithCertificate(clientCertificate, protocol);
		clientOptions.ClientRawPublicKeys = reason is "no list from the client" ? null : [TestCredentials.Key(_clientKey)];
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.ClientCertificateRequested = reason is not "no request in the handshake";
		serverOptions.AcceptedCertificateTypes = [TlsCertificateType.RawPublicKey];
		serverOptions.RawPublicKeyValidationCallback = Pin(_clientKey);
		using ProtocolEndpoints endpoints = new(protocol, clientOptions, serverOptions);
		if (reason is "resumption")
		{
			endpoints.Connect().Dispose();
		}

		using ProtocolPeers peers = endpoints.Connect();
		List<(HandshakeType Type, byte[] Body)> sent = HandshakeEdits.RecordMessages(peers.Server);

		// Only a request of the handshake negotiates the type of a client's credential, so one after it could only bring the X.509 certificate that this server would refuse, and with it the connection.
		await Assert.That(peers.Server.IsResumed).IsEqualTo(reason is "resumption");
		await Assert.That(peers.Server.RequestClientCertificate).Throws<InvalidOperationException>().WithMessageContaining("raw public keys alone");
		await Assert.That(sent).IsEmpty();
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ClientThatCannotSign_SendsNoRawPublicKey(TestProtocol protocol)
	{
		// The client's ECDSA key makes no scheme the server's CertificateRequest lists once it lists RSASSA-PSS alone.
		using ECDsa clientKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		DtlsClientOptions clientOptions = RpkClientOptions(_serverKey, protocol);
		clientOptions.ClientRawPublicKeys = [TestCredentials.Key(clientKey)];
		DtlsServerOptions serverOptions = RpkServerOptionsRequiring(_serverKey, clientKey);
		serverOptions.ClientCertificateRequired = false;
		serverOptions.ClientCertificateRequested = true;
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		peers.Server.Core.OutgoingMessageFilter = (type, body) => type is HandshakeType.CertificateRequest ? RestrictToRsaPss(body, protocol.Versions) : body;

		peers.Handshake();

		await Assert.That(peers.Server.GetRemoteRawPublicKey()).IsNull();
		await Assert.That(peers.Client.LocalRawPublicKey).IsNull();
	}

	[Test]
	[Covers("7250-C10")]
	[Covers("9846-4.7.2-3")]
	[MatrixDataSource]
	public async Task PostHandshakeRequest_IsAnsweredWithTheNegotiatedType([Matrix(TestProtocol.Tls13, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix] bool withCertificate)
	{
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		DtlsClientOptions clientOptions = withCertificate ? ClientOptionsWithCertificate(clientCertificate, protocol) : ClientOptions(protocol);
		clientOptions.ClientRawPublicKeys = [TestCredentials.Key(_clientKey)];
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.ClientCertificateRequested = true;
		serverOptions.AcceptedCertificateTypes = [TlsCertificateType.RawPublicKey];
		int confirmations = 0;
		TlsRawPublicKeyValidationCallback pin = Pin(_clientKey);
		bool named = false;
		serverOptions.RawPublicKeyValidationCallback = (key, hostName) =>
		{
			++confirmations;
			named |= hostName is not null;
			return pin(key, hostName);
		};
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		peers.Handshake();

		peers.Server.RequestClientCertificate();
		peers.DeliverPending();

		// A client supporting post-handshake authentication advertises post_handshake_auth with either credential type (RFC 9846, Section 4.3.6).
		// Its later Certificate uses the negotiated client_certificate_type (Section 4.5.1).
		await Assert.That(confirmations).IsEqualTo(2);
		// A client identifies no host, so a server's callback gets no name.
		await Assert.That(named).IsFalse();
		await Assert.That(Hex(peers.Server.GetRemoteRawPublicKey())).IsEqualTo(Hex(_clientKey));
		await Assert.That(peers.Server.GetRemoteCertificate()).IsNull();
		await Assert.That(peers.Client.LocalRawPublicKey).IsNotNull();
	}

	[Test]
	[Covers("7250-3-1")]
	[Covers("7250-4.2-5")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task CertificateOf12_IsTheSubjectPublicKeyInfoAlone(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, RpkClientOptions(_serverKey, protocol), RpkServerOptions(_serverKey));
		peers.Handshake();

		// RFC 7250, Section 3: opaque ASN.1_subjectPublicKeyInfo<1..2^24-1>, not a certificate_list.
		byte[] subjectPublicKeyInfo = _serverKey.ExportSubjectPublicKeyInfo();
		byte[] expected = [(byte)(subjectPublicKeyInfo.Length >> 16), (byte)(subjectPublicKeyInfo.Length >> 8), (byte)subjectPublicKeyInfo.Length, .. subjectPublicKeyInfo];
		await Assert.That(Hex(ConformanceHandshake.PlaintextMessages(protocol, peers.ServerSent).FindLast(static message => message.Type is HandshakeType.Certificate)?.Body)).IsEqualTo(Hex(expected));
	}

	[Test]
	[Covers("7250-3-1")]
	[Covers("7250-C10")]
	[Covers("7925-6-3")]
	[Covers("9846-4.5.1-14")]
	[MatrixDataSource]
	// A 1.2 Certificate holds one key, so two entries are 1.3 alone.
	[MatrixExclusion(TestProtocol.Tls12, "TwoEntries")]
	[MatrixExclusion(TestProtocol.Dtls12, "TwoEntries")]
	public async Task MalformedRawPublicKey_IsRefused(
		[Matrix(TestProtocol.Tls12, TestProtocol.Tls13, TestProtocol.Dtls12, TestProtocol.Dtls13)] TestProtocol protocol,
		[Matrix("BER", "Garbage", "Empty", "TwoEntries", "Trailing", "Brainpool", "Rsa504", "Rsa1024")] string edit)
	{
		using ProtocolPeers peers = new(protocol, RpkClientOptions(_serverKey, protocol), RpkServerOptions(_serverKey));
		byte[] subjectPublicKeyInfo = _serverKey.ExportSubjectPublicKeyInfo();
		(byte[][] entries, TlsAlertDescription expected) = edit switch
		{
			// The same key with a long-form length, which BER allows and DER does not (RFC 7250, Section 3).
			"BER" => ([[0x30, 0x81, (byte)(subjectPublicKeyInfo.Length - 2), .. subjectPublicKeyInfo.AsSpan(2)]], TlsAlertDescription.DecodeError),
			"Garbage" => ([[0x30, 0x03, 0x02, 0x01, 0x00]], TlsAlertDescription.DecodeError),
			"Empty" => ([], TlsAlertDescription.DecodeError),
			"TwoEntries" => ([subjectPublicKeyInfo, subjectPublicKeyInfo], TlsAlertDescription.IllegalParameter),
			"Trailing" => ([[.. subjectPublicKeyInfo, 0]], TlsAlertDescription.DecodeError),
			"Brainpool" => ([BrainpoolSubjectPublicKeyInfo], TlsAlertDescription.UnsupportedCertificate),
			"Rsa504" => ([Rsa504SubjectPublicKeyInfo], TlsAlertDescription.BadCertificate),
			_ => ((byte[][])[ExportSubjectPublicKeyInfo(RSA.Create(1024))], TlsAlertDescription.BadCertificate)
		};
		peers.Server.Core.OutgoingMessageFilter = (type, body) => type is not HandshakeType.Certificate ? body
			: protocol.Versions is DtlsProtocols.Dtls12 ? CertificateTypeExtension.EncodeRawPublicKey12(entries is [var only] ? only : [])
			: EncodeCertificate13(entries);

		TlsAlertDescription? alert = ConformanceHandshake.Refusal(peers, peers.Client);

		await Assert.That(alert).IsEqualTo(expected);
	}

	[Test]
	[Covers("7250-C9")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ForgedKey_FailsTheSignatureCheck(TestProtocol protocol)
	{
		// The client pins the substituted key, so only signature verification can detect the mismatch with the server's signing key.
		using ECDsa forged = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		using ProtocolPeers peers = new(protocol, RpkClientOptions(forged, protocol), RpkServerOptions(_serverKey));
		byte[] forgedKey = forged.ExportSubjectPublicKeyInfo();
		peers.Server.Core.OutgoingMessageFilter = (type, body) => type is not HandshakeType.Certificate ? body
			: protocol.Versions is DtlsProtocols.Dtls12 ? CertificateTypeExtension.EncodeRawPublicKey12(forgedKey)
			: EncodeCertificate13([forgedKey]);

		TlsAlertDescription? alert = ConformanceHandshake.Refusal(peers, peers.Client);

		await Assert.That(alert).IsEqualTo(TlsAlertDescription.DecryptError);
		await Assert.That(peers.Client.GetRemoteRawPublicKey()).IsNull();
	}

	[Test]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task NonExportableCngKey_SignsThroughPlatformEcdsaKey(TestProtocol protocol)
	{
		if (!OperatingSystem.IsWindows())
		{
			Skip.Test("CNG is Windows-only.");
			return;
		}

		using CngKey key = CngKey.Create(CngAlgorithm.ECDsaP256, null, new CngKeyCreationParameters { ExportPolicy = CngExportPolicies.None });
		using ECDsaCng serverKey = new(key);
		// PlatformEcdsaKey takes a handle of its own: the constructor of ECDsaCng duplicates it.
		using PlatformEcdsaKey platformKey = new(new ECDsaCng(key));
		using ProtocolPeers peers = new(protocol, RpkClientOptions(serverKey), new DtlsServerOptions { ServerRawPublicKeys = [platformKey] });

		peers.Handshake();

		await Assert.That(Hex(peers.Client.GetRemoteRawPublicKey())).IsEqualTo(Hex(serverKey));
		await AssertRoundTripAsync(peers);
	}

	[Test]
	public async Task CallersKey_IsKeptByReference_AndDisposingItFailsTheHandshake()
	{
		ISignatureKey serverKey = TestCredentials.Key(_serverKey);
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(RpkClientOptions(_serverKey));
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(new DtlsServerOptions { ServerRawPublicKeys = [serverKey] });
		ContextSettings settings = serverContext.AcquireSettings();
		try
		{
			// The context neither copies the key nor disposes it.
			await Assert.That(ReferenceEquals(settings.RawPublicKeys is [var rawPublicKey] ? rawPublicKey.Key.Key : null, serverKey)).IsTrue();
		}
		finally
		{
			settings.Release();
		}

		// The key is the caller's to keep alive; once it is disposed, the next handshake signature throws, and the handshake fails.
		serverKey.Dispose();
		using DtlsEngine client = new(clientContext);
		using DtlsEngine server = new(serverContext);

		await Assert.That(() => new SessionPump(client, server).Handshake()).Throws<ObjectDisposedException>();
		await Assert.That(server.IsHandshakeComplete).IsFalse();
	}

	[Test]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task BothSides_AuthenticateWithPssRawPublicKeys(TestProtocol protocol)
	{
		using RSA serverRsa = RSA.Create(2048);
		using RSA clientRsa = RSA.Create(2048);
		// The parameters of the server's id-RSASSA-PSS key name SHA-384; the client's key has none, which allows every hash.
		using ISignatureKey serverKey = TestCredentials.PssKey(serverRsa, TestCertificateFactory.PssParameters(Sha384Oid, Sha384Oid, 48));
		using ISignatureKey clientKey = TestCredentials.PssKey(clientRsa, null);
		DtlsClientOptions clientOptions = new() { EnabledProtocols = protocol.Versions, AcceptedCertificateTypes = [TlsCertificateType.RawPublicKey], RawPublicKeyValidationCallback = Pin(serverKey), ClientRawPublicKeys = [clientKey] };
		DtlsServerOptions serverOptions = new() { ServerRawPublicKeys = [serverKey], ClientCertificateRequired = true, AcceptedCertificateTypes = [TlsCertificateType.RawPublicKey], RawPublicKeyValidationCallback = Pin(clientKey) };
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		List<ushort> serverSchemes = HandshakeEdits.RecordSchemes(peers.Server);
		List<ushort> clientSchemes = HandshakeEdits.RecordSchemes(peers.Client);

		peers.Handshake();

		// As with a certificate that holds such a key: rsa_pss_pss_* with the hash of the parameters, and SHA-256, the first, without them (RFC 9846, Section 4.3.3).
		await Assert.That(serverSchemes).IsSequenceEqualTo([(ushort)TlsSignatureScheme.RsaPssPssSha384]);
		await Assert.That(clientSchemes).IsSequenceEqualTo([(ushort)TlsSignatureScheme.RsaPssPssSha256]);
		await Assert.That(peers.Client.GetRemoteRawPublicKey()?.Algorithm.Oid).IsEqualTo(RsassaPssOid);
		await Assert.That(peers.Server.GetRemoteRawPublicKey()?.Algorithm.Oid).IsEqualTo(RsassaPssOid);
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("7250-C10")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ResumedSessionOfARawPublicKey_TakesTheX509CertificateThatAnswersALaterRequest(TestProtocol protocol)
	{
		// The session's client authenticated with its raw public key, which the resumption restores.
		// A resumption negotiates no certificate type, so the Certificate that answers a request after it carries X.509 (RFC 9846, Section 4.5.1), which a server that takes both types takes.
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		DtlsClientOptions clientOptions = ClientOptionsWithCertificate(clientCertificate, protocol);
		clientOptions.ClientRawPublicKeys = [TestCredentials.Key(_clientKey)];
		DtlsServerOptions serverOptions = ServerOptionsTrusting(clientCertificate, required: true);
		serverOptions.AcceptedCertificateTypes = [TlsCertificateType.RawPublicKey, TlsCertificateType.X509];
		serverOptions.RawPublicKeyValidationCallback = Pin(_clientKey);
		using ProtocolEndpoints endpoints = new(protocol, clientOptions, serverOptions);
		using (ProtocolPeers first = endpoints.Connect())
		{
			await Assert.That(Hex(first.Server.GetRemoteRawPublicKey())).IsEqualTo(Hex(_clientKey));
		}

		using ProtocolPeers peers = endpoints.Connect();
		await Assert.That(peers.Server.IsResumed).IsTrue();
		await Assert.That(Hex(peers.Server.GetRemoteRawPublicKey())).IsEqualTo(Hex(_clientKey));
		await Assert.That(peers.Server.GetRemoteCertificate()).IsNull();

		peers.Server.RequestClientCertificate();
		peers.DeliverPending();

		await Assert.That(peers.Server.GetRemoteCertificate()?.Thumbprint).IsEqualTo(clientCertificate.Thumbprint);
		await Assert.That(peers.Server.GetRemoteCertificates()?.Count).IsEqualTo(1);
		await Assert.That(peers.Server.GetRemoteRawPublicKey()).IsNull();
		await Assert.That(peers.Client.LocalCertificate?.Thumbprint).IsEqualTo(clientCertificate.Thumbprint);
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("7250-C8")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ResumptionOfAResumedSession_KeepsTheRawPublicKeys(TestProtocol protocol)
	{
		// The tickets that a resumed connection issues and keeps record the type of the credentials that the session restored, which its own handshake negotiated no type for, so that the next resumption restores raw public keys again.
		DtlsClientOptions clientOptions = RpkClientOptions(_serverKey, protocol);
		clientOptions.ClientRawPublicKeys = [TestCredentials.Key(_clientKey)];
		clientOptions.TargetHost = "localhost";
		using ProtocolEndpoints endpoints = new(protocol, clientOptions, RpkServerOptionsRequiring(_serverKey, _clientKey));
		endpoints.Connect().Dispose();
		using (ProtocolPeers resumed = endpoints.Connect())
		{
			await Assert.That(resumed.Server.IsResumed).IsTrue();
			await Assert.That(Hex(resumed.Client.GetRemoteRawPublicKey())).IsEqualTo(Hex(_serverKey));
			await Assert.That(Hex(resumed.Server.GetRemoteRawPublicKey())).IsEqualTo(Hex(_clientKey));
		}

		using ProtocolPeers peers = endpoints.Connect();

		await Assert.That(peers.Client.IsResumed).IsTrue();
		await Assert.That(peers.Server.IsResumed).IsTrue();
		await Assert.That(Hex(peers.Client.GetRemoteRawPublicKey())).IsEqualTo(Hex(_serverKey));
		await Assert.That(Hex(peers.Server.GetRemoteRawPublicKey())).IsEqualTo(Hex(_clientKey));
		await Assert.That(peers.Server.GetRemoteCertificate()).IsNull();
	}

	[Test]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task PskHandshake_AnswersNoCertificateType(TestProtocol protocol)
	{
		// The client offers both extensions to a server that would answer each in a certificate handshake.
		DtlsClientOptions clientOptions = PskRpkClientOptions(protocol);
		clientOptions.ClientRawPublicKeys = [TestCredentials.Key(_clientKey)];
		DtlsServerOptions serverOptions = PskServerOptions();
		serverOptions.ServerRawPublicKeys = [TestCredentials.Key(_serverKey)];
		serverOptions.ClientCertificateRequested = true;
		serverOptions.AcceptedCertificateTypes = [TlsCertificateType.RawPublicKey];
		serverOptions.RawPublicKeyValidationCallback = Pin(_clientKey);
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		List<Extension> answered = ConformanceHandshake.CaptureServerExtensions(peers.Server);

		peers.Handshake();

		await Assert.That(answered).DoesNotContain(static extension => extension.Type is (ushort)ExtensionType.ClientCertificateType or (ushort)ExtensionType.ServerCertificateType);
		await Assert.That(peers.Client.GetRemoteRawPublicKey()).IsNull();
		await Assert.That(peers.Client.LocalRawPublicKey).IsNull();
		await Assert.That(peers.Server.LocalRawPublicKey).IsNull();
	}

	[Test]
	[Covers("7925-6-2")]
	[Covers("7925-6-3")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task PskHandshake_ServerAnswerThatTheClientDidNotOffer_IsUnsupportedCertificate(TestProtocol protocol)
	{
		// The one certificate alert of a PSK handshake: the server selects the PSK and still answers server_certificate_type with X.509, which the client did not list.
		using ProtocolPeers peers = new(protocol, PskRpkClientOptions(protocol), PskServerOptions());
		peers.Server.Core.OutgoingMessageFilter = ConformanceHandshake.EditAnswer(static extensions => [.. extensions, new Extension(ExtensionType.ServerCertificateType, [0])]);

		TlsAlertDescription? alert = ConformanceHandshake.Refusal(peers, peers.Client);

		await Assert.That(alert).IsEqualTo(TlsAlertDescription.UnsupportedCertificate);
	}

	[Test]
	[Covers("7250-C6")]
	[MatrixDataSource]
	public async Task Resumption_AnswersTheServerCertificateTypeOfTheFullHandshake([Matrix(TestProtocol.Tls12, TestProtocol.Tls13, TestProtocol.Dtls12, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix] bool withCertificate)
	{
		// A server with a raw public key alone, to a client that takes raw public keys alone; or one with a certificate too, to a client that lists X.509 first.
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.AcceptedCertificateTypes = withCertificate ? [TlsCertificateType.X509, TlsCertificateType.RawPublicKey] : [TlsCertificateType.RawPublicKey];
		clientOptions.RawPublicKeyValidationCallback = Pin(_serverKey);
		DtlsServerOptions serverOptions = withCertificate ? ServerOptions() : new DtlsServerOptions();
		serverOptions.ServerRawPublicKeys = [TestCredentials.Key(_serverKey)];
		string expected = withCertificate ? "00" : "02";
		using ProtocolEndpoints endpoints = new(protocol, clientOptions, serverOptions);
		byte[]? full;
		using (ProtocolPeers first = endpoints.CreatePeers())
		{
			full = AnsweredServerCertificateType(HandshakeRecordingServer(first));
		}

		using ProtocolPeers peers = endpoints.CreatePeers();
		List<(HandshakeType Type, byte[] Body)> resumed = HandshakeRecordingServer(peers);

		await Assert.That(Hex(full)).IsEqualTo(expected);
		await Assert.That(peers.Client.IsResumed).IsTrue();
		await Assert.That(peers.Server.IsResumed).IsTrue();
		await Assert.That(resumed).DoesNotContain(static message => message.Type is HandshakeType.Certificate or HandshakeType.CompressedCertificate);
		await Assert.That(Hex(AnsweredServerCertificateType(resumed))).IsEqualTo(expected);
		// The answer changes nothing that the session restored: the client has the server's credential of the full handshake, and the server, which sent no Certificate, reports no local credential.
		await Assert.That(peers.Client.GetRemoteCertificate()?.Thumbprint).IsEqualTo(withCertificate ? Cert.Thumbprint : null);
		await Assert.That(Hex(peers.Client.GetRemoteRawPublicKey())).IsEqualTo(withCertificate ? null : Hex(_serverKey));
		await Assert.That(peers.Server.LocalCertificate).IsNull();
		await Assert.That(peers.Server.LocalRawPublicKey).IsNull();
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("7250-C6")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task ResumptionOfAPskSession12_AnswersNoServerCertificateType(TestProtocol protocol)
	{
		// The server has a raw public key, which the client takes, and selects a PSK suite: the full handshake uses no server credential, and so answers no server_certificate_type, and neither does the resumption of its session.
		// A 1.3 session of an external PSK gets no ticket.
		DtlsClientOptions clientOptions = PskRpkClientOptions(protocol);
		// The client keeps sessions by server name.
		clientOptions.TargetHost = "localhost";
		DtlsServerOptions serverOptions = PskServerOptions();
		serverOptions.ServerRawPublicKeys = [TestCredentials.Key(_serverKey)];
		using ProtocolEndpoints endpoints = new(protocol, clientOptions, serverOptions);
		byte[]? full;
		using (ProtocolPeers first = endpoints.CreatePeers())
		{
			full = AnsweredServerCertificateType(HandshakeRecordingServer(first));
		}

		using ProtocolPeers peers = endpoints.CreatePeers();
		List<(HandshakeType Type, byte[] Body)> resumed = HandshakeRecordingServer(peers);

		await Assert.That(full).IsNull();
		await Assert.That(peers.Client.IsResumed).IsTrue();
		await Assert.That(peers.Server.IsResumed).IsTrue();
		await Assert.That(AnsweredServerCertificateType(resumed)).IsNull();
		await Assert.That(peers.Server.Core.PskIdentity.GetValueOrDefault().Span.SequenceEqual("device-1"u8)).IsTrue();
		await Assert.That(peers.Client.GetRemoteRawPublicKey()).IsNull();
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("7250-C6")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task Resumption_WithNoCommonServerCertificateType_AnswersNoneAndResumes(TestProtocol protocol)
	{
		// The full handshake would refuse the resumption's list, of an unknown type alone, with unsupported_certificate.
		DtlsClientOptions clientOptions = RpkClientOptions(_serverKey, protocol);
		clientOptions.TargetHost = "localhost";
		// Offering only secp256r1 and asking for no cookie avoids a HelloRetryRequest, whose transcript the 1.3 binders would cover too.
		clientOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.Secp256r1];
		using ProtocolEndpoints endpoints = new(protocol, clientOptions, WithCookie(protocol, RpkServerOptions(_serverKey), cookieRequired: false));
		endpoints.Connect().Dispose();
		List<ClientTicket> tickets = KeptTickets(endpoints.ClientConfiguration);
		using ProtocolPeers peers = endpoints.CreatePeers();
		Func<HandshakeType, byte[], byte[]> edit = ConformanceHandshake.EditClientHelloExtensions(static extensions => HandshakeEdits.Replace(extensions, new Extension(ExtensionType.ServerCertificateType, [1, 99])), protocol.IsStream);
		peers.Client.Core.OutgoingMessageFilter = protocol.Versions is DtlsProtocols.Dtls13
			? (type, body) => type is HandshakeType.ClientHello ? HandshakeEdits.RebindResumptionPsks(edit(type, body), tickets, protocol.IsStream) : body
			: edit;
		List<Extension> answered = ConformanceHandshake.CaptureServerExtensions(peers.Server);

		peers.Handshake();

		await Assert.That(peers.Client.IsResumed).IsTrue();
		await Assert.That(peers.Server.IsResumed).IsTrue();
		await Assert.That(Extension.Find(answered, ExtensionType.ServerCertificateType)).IsNull();
		await Assert.That(Hex(peers.Client.GetRemoteRawPublicKey())).IsEqualTo(Hex(_serverKey));
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("7250-C6")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ClientResuming_KeepsTheTypeOfTheSessionsServerCredential(TestProtocol protocol)
	{
		// The session's server authenticated with a certificate; the resumption answers server_certificate_type with a raw public key, which the client lists, as a server that took a raw public key since would.
		// The tickets of the resumed connection keep the certificate as a certificate.
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.AcceptedCertificateTypes = [TlsCertificateType.X509, TlsCertificateType.RawPublicKey];
		clientOptions.RawPublicKeyValidationCallback = Pin(_serverKey);
		using ProtocolEndpoints endpoints = new(protocol, clientOptions, ServerOptions());
		endpoints.Connect().Dispose();
		using ProtocolPeers peers = endpoints.CreatePeers();
		peers.Server.Core.OutgoingMessageFilter = ConformanceHandshake.EditAnswer(static extensions => [.. extensions, new Extension(ExtensionType.ServerCertificateType, [(byte)TlsCertificateType.RawPublicKey])]);

		peers.Handshake();
		List<ClientTicket> tickets = KeptTickets(endpoints.ClientConfiguration);

		await Assert.That(peers.Client.IsResumed).IsTrue();
		await Assert.That(peers.Client.GetRemoteCertificate()?.Thumbprint).IsEqualTo(Cert.Thumbprint);
		await Assert.That(peers.Client.GetRemoteRawPublicKey()).IsNull();
		await Assert.That(tickets).IsNotEmpty();
		await Assert.That(tickets).All(static ticket => ticket.Peer?.Type is TlsCertificateType.X509);
	}

	/// <summary>The server_certificate_type of the ServerHello or EncryptedExtensions among the messages a server sent, or null.</summary>
	private static byte[]? AnsweredServerCertificateType(List<(HandshakeType Type, byte[] Body)> sent)
	{
		List<Extension> extensions = [];
		foreach ((HandshakeType type, byte[] body) in sent)
		{
			if (type is HandshakeType.ServerHello)
			{
				extensions.AddRange(ServerHello.Parse(body).Extensions);
			}
			else if (type is HandshakeType.EncryptedExtensions)
			{
				extensions.AddRange(Extension.ParseList(body.AsSpan(2)));
			}
		}

		return Extension.Find(extensions, ExtensionType.ServerCertificateType);
	}

	/// <summary>The sessions that a client configuration keeps for localhost, newest first, which it goes on keeping.</summary>
	private static List<ClientTicket> KeptTickets(TlsConfigurationBase clientConfiguration)
	{
		ContextSettings settings = clientConfiguration.AcquireSettings();
		try
		{
			ResumptionCache cache = settings.ClientTickets ?? throw new InvalidOperationException("No ticket cache.");
			List<ClientTicket> tickets = [];
			while (cache.Take("localhost", DateTimeOffset.UtcNow) is { } ticket)
			{
				tickets.Add(ticket);
			}

			// Oldest first, as the cache keeps them.
			for (int index = tickets.Count - 1; index >= 0; --index)
			{
				cache.Add("localhost", tickets[index], TimeProvider.System);
			}

			return tickets;
		}
		finally
		{
			settings.Release();
		}
	}

	private static string? Hex(byte[]? bytes)
	{
		return bytes is null ? null : Convert.ToHexString(bytes);
	}

	private static string? Hex(SubjectPublicKeyInfo? key)
	{
		return key is { } info ? Convert.ToHexString(info.Encoded.Span) : null;
	}

	private static string Hex(AsymmetricAlgorithm key)
	{
		return Convert.ToHexString(key.ExportSubjectPublicKeyInfo());
	}

	/// <summary>Runs the handshake of <paramref name="peers" />, and returns the messages that the server sent.</summary>
	private static List<(HandshakeType Type, byte[] Body)> HandshakeRecordingServer(ProtocolPeers peers)
	{
		List<(HandshakeType Type, byte[] Body)> sent = HandshakeEdits.RecordMessages(peers.Server);
		peers.Handshake();
		return sent;
	}

	/// <summary>Options of a PSK client of <paramref name="protocol" /> that takes the server's raw public key alone and pins it.</summary>
	private DtlsClientOptions PskRpkClientOptions(TestProtocol protocol)
	{
		DtlsClientOptions options = PskClientOptions(protocol);
		options.AcceptedCertificateTypes = [TlsCertificateType.RawPublicKey];
		options.RawPublicKeyValidationCallback = Pin(_serverKey);
		return options;
	}

	private static byte[] EncodeCertificate13(byte[][] entries)
	{
		// CertificateMessage refuses empty entries, so the empty case writes an empty entry by hand.
		if (entries.Length is 0)
		{
			return [0, 0, 0, 5, 0, 0, 0, 0, 0];
		}

		return CertificateMessage.Encode13([], entries);
	}

	/// <summary>
	/// The base point of brainpoolP256r1 (RFC 5639, Section 3.4) as an id-ecPublicKey SubjectPublicKeyInfo.
	/// It is written out because macOS creates no brainpool key, while a peer's key is only bytes.
	/// </summary>
	private static byte[] BrainpoolSubjectPublicKeyInfo => Convert.FromHexString(
		"305a301406072a8648ce3d020106092b240303020801010703420004"
		+ "8bd2aeb9cb7e57cb2c4b482ffc81b7afb9de27e1e3bd23c23a4453bd9ace3262"
		+ "547ef835c3dac4fd97f8461a14611dc9c27745132ded8e545c1d54c72f046997");

	/// <summary>An rsaEncryption key with a modulus of 504 bits, shorter than RSA.Create makes and than the library verifies with.</summary>
	private static byte[] Rsa504SubjectPublicKeyInfo => [.. Convert.FromHexString("305b300d06092a864886f70d0101010500034a0030470240"), 0, 0xFF, .. new byte[61], 1, 2, 3, 1, 0, 1];

	/// <summary>A key whose SubjectPublicKeyInfo names a curve the library does not take, and that signs nothing.</summary>
	private sealed class ForeignCurveKey(byte[] subjectPublicKeyInfo) : ISignatureKey
	{
		public bool HasPrivateKey => true;

		public int SubjectPublicKeyInfoLength => subjectPublicKeyInfo.Length;

		public int Pkcs8PrivateKeyLength => throw new InvalidOperationException();

		public bool Supports(SignatureAlgorithm algorithm)
		{
			return false;
		}

		public int GetMaxSignatureLength(SignatureAlgorithm algorithm)
		{
			throw new ArgumentException("Unsupported.", nameof(algorithm));
		}

		public int Sign(SignatureAlgorithm algorithm, ReadOnlySpan<byte> message, Span<byte> destination)
		{
			throw new ArgumentException("Unsupported.", nameof(algorithm));
		}

		public bool Verify(SignatureAlgorithm algorithm, ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature)
		{
			return false;
		}

		public int ExportSubjectPublicKeyInfo(Span<byte> destination)
		{
			subjectPublicKeyInfo.CopyTo(destination);
			return subjectPublicKeyInfo.Length;
		}

		public int ExportPkcs8PrivateKey(Span<byte> destination)
		{
			throw new InvalidOperationException();
		}

		public void Dispose()
		{
		}
	}

	private static byte[] ExportSubjectPublicKeyInfo(AsymmetricAlgorithm key)
	{
		using (key)
		{
			return key.ExportSubjectPublicKeyInfo();
		}
	}

	/// <summary>Rewrites a CertificateRequest to list rsa_pss_rsae_sha256 alone.</summary>
	private static byte[] RestrictToRsaPss(byte[] body, DtlsProtocols protocol)
	{
		if (protocol is DtlsProtocols.Dtls12)
		{
			CertificateRequestMessage request = CertificateRequestMessage.Parse12(body);
			return new CertificateRequestMessage { CertificateTypes = request.CertificateTypes, SignatureSchemes = [TlsSignatureScheme.RsaPssRsaeSha256] }.Encode12();
		}

		CertificateRequestMessage request13 = CertificateRequestMessage.Parse13(body);
		return new CertificateRequestMessage { Context = request13.Context, SignatureSchemes = [TlsSignatureScheme.RsaPssRsaeSha256], CertificateSignatureSchemes = request13.CertificateSignatureSchemes, TrustAnchors = request13.TrustAnchors }.Encode13();
	}
}
