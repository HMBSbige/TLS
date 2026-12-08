using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using Tls.Protocol;
using TUnit.Assertions.Enums;
using static Tls.Tests.Conformance.HandshakeEdits;

namespace Tls.Tests.Conformance;

/// <summary>What sessions put in their handshake messages (RFC 9846, Sections 4.2 and 4.3; RFC 9147, Section 5).</summary>
/// <remarks>
/// <see cref="Retrying" /> triggers a HelloRetryRequest with a missing secp256r1 key share in TLS or a cookie request in DTLS.
/// </remarks>
public class Rfc9846HandshakeContentTests : DtlsTestBase
{
	private static ReadOnlySpan<byte> DowngradeSentinel => [0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x44, 0x01];

	[Test]
	[Covers("9846-4.2.3-3")]
	[Covers("9846-4.2.3-13")]
	[Covers("9846-4.2.3-14")]
	[Arguments(TestProtocol.Tls12, false)]
	[Arguments(TestProtocol.Tls12, true)]
	[Arguments(TestProtocol.Dtls12, false)]
	[Arguments(TestProtocol.Dtls12, true)]
	public async Task ServerHelloOf12FromAServerOf13_EndsWithTheDowngradeSentinel(TestProtocol protocol, bool resumed)
	{
		using ProtocolEndpoints endpoints = new(protocol, ClientOptions(protocol), ServerOptions());
		if (resumed)
		{
			endpoints.Connect().Dispose();
		}

		using ProtocolPeers peers = endpoints.CreatePeers();
		List<(HandshakeType Type, byte[] Body)> sent = RecordMessages(peers.Server);
		peers.Handshake();
		byte[] random = ServerHello.Parse(Single(sent, HandshakeType.ServerHello)).Random;

		// 9846-4.2.3-3, -13 and -14: "If negotiating TLS 1.2, TLS 1.3 servers MUST set the last 8 bytes of their Random value to the bytes: 44 4F 57 4E 47 52 44 01", in a full handshake and a resumption alike.
		await Assert.That(peers.Server.NegotiatedProtocol).IsEqualTo(protocol);
		await Assert.That(peers.Server.IsResumed).IsEqualTo(resumed);
		await Assert.That(random.AsMemory(24)).IsEquivalentTo(DowngradeSentinel.ToArray(), EqualityComparer<byte>.Default, CollectionOrdering.Matching);
	}

	[Test]
	[Covers("9846-4.2.3-4")]
	[Covers("9846-4.2.3-5")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ServerRandom_IsFreshForTheSameClientHello(TestProtocol protocol)
	{
		// One ClientHello answered by two servers that need no cookie; a random of 1.2 ends with the sentinel, so its first 24 bytes count.
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.Secp256r1];
		List<byte[]> flight = ProtocolPeers.FirstFlight(protocol, clientOptions);
		byte[] clientRandom = ConformanceHandshake.ClientHelloIn(protocol, flight).Random;
		int length = protocol.Versions is DtlsProtocols.Dtls12 ? 24 : 32;

		byte[] first = Answer(protocol, flight).Random.AsSpan(0, length).ToArray();
		byte[] second = Answer(protocol, flight).Random.AsSpan(0, length).ToArray();

		// 9846-4.2.3-4 and -5: the bytes that are not the sentinel "MUST be random", and the Random "MUST be generated independently of the ClientHello.random".
		await Assert.That(first).IsNotEquivalentTo(second, EqualityComparer<byte>.Default, CollectionOrdering.Matching);
		await Assert.That(first).IsNotEquivalentTo(clientRandom.AsSpan(0, length).ToArray(), EqualityComparer<byte>.Default, CollectionOrdering.Matching);
		await Assert.That(first.AsSpan().ContainsAnyExcept((byte)0)).IsTrue();
	}

	[Test]
	[Covers("9846-4.2.3-C1")]
	[Arguments(TestProtocol.Tls13, false)]
	[Arguments(TestProtocol.Tls13, true)]
	[Arguments(TestProtocol.Dtls13, false)]
	[Arguments(TestProtocol.Dtls13, true)]
	public async Task Server13_TakesTheFirstSuiteOfItsOrderThatTheClientOffers(TestProtocol protocol, bool explicitOrder)
	{
		// The client puts TLS_CHACHA20_POLY1305_SHA256 first, which the default order of the server puts behind TLS_AES_256_GCM_SHA384; the explicit order puts first TLS_AES_256_GCM_SHA384, which the client offers last.
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.CipherSuites = explicitOrder
			? [TlsCipherSuite.TLS_CHACHA20_POLY1305_SHA256, TlsCipherSuite.TLS_AES_128_GCM_SHA256, TlsCipherSuite.TLS_AES_256_GCM_SHA384]
			: [TlsCipherSuite.TLS_CHACHA20_POLY1305_SHA256, TlsCipherSuite.TLS_AES_256_GCM_SHA384];
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.CipherSuites = explicitOrder ? [TlsCipherSuite.TLS_AES_256_GCM_SHA384, TlsCipherSuite.TLS_AES_128_GCM_SHA256, TlsCipherSuite.TLS_CHACHA20_POLY1305_SHA256] : null;
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		List<(HandshakeType Type, byte[] Body)> sent = RecordMessages(peers.Server);

		peers.Handshake();

		// 9846-4.2.3-C1: the cipher_suite is "The single cipher suite selected by the server from the ClientHello.cipher_suites list", here the first of the server's order that the client offers.
		await Assert.That(peers.Server.NegotiatedProtocol).IsEqualTo(protocol);
		await Assert.That((TlsCipherSuite)ServerHello.Parse(Single(sent, HandshakeType.ServerHello)).CipherSuite).IsEqualTo(TlsCipherSuite.TLS_AES_256_GCM_SHA384);
		await Assert.That(peers.Client.NegotiatedCipherSuite).IsEqualTo(TlsCipherSuite.TLS_AES_256_GCM_SHA384);
	}

	[Test]
	[Covers("9846-4.3.8-8")]
	[Covers("9846-4.3.8-12")]
	[Covers("9954-3.2-3")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task KeyShares_AreGeneratedForEachConnection(TestProtocol protocol)
	{
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.Secp256r1];
		using TlsConfigurationBase clientConfiguration = ProtocolPeers.CreateClientConfiguration(protocol, clientOptions);
		List<byte[]> flight = ProtocolPeers.FirstFlight(clientConfiguration);
		byte[] clientShare = ClientShare(protocol, flight);
		byte[] otherClientShare = ClientShare(protocol, ProtocolPeers.FirstFlight(clientConfiguration));

		// The same ClientHello to two servers.
		byte[] serverShare = ServerShare(protocol, flight);
		byte[] otherServerShare = ServerShare(protocol, flight);

		// 9846-4.3.8-8: "The key_exchange values for each KeyShareEntry MUST be generated independently."
		// 9846-4.3.8-12: "Clients and Servers MUST NOT reuse a key share for multiple connections."
		await Assert.That(clientShare).IsNotEmpty();
		await Assert.That(clientShare).IsNotEquivalentTo(otherClientShare, EqualityComparer<byte>.Default, CollectionOrdering.Matching);
		await Assert.That(serverShare).IsNotEmpty();
		await Assert.That(serverShare).IsNotEquivalentTo(otherServerShare, EqualityComparer<byte>.Default, CollectionOrdering.Matching);
	}

	[Test]
	[Covers("9846-4.3.7-1")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task RepeatedKeyExchangeGroup_IsListedOnce(TestProtocol protocol)
	{
		DtlsClientOptions options = ClientOptions(protocol);
		options.KeyExchangeGroups = [TlsKeyExchangeGroup.Secp256r1, TlsKeyExchangeGroup.X25519, TlsKeyExchangeGroup.Secp256r1];

		List<ushort> groups = ExtensionCodec.ParseUInt16List(ConformanceHandshake.FirstClientHello(protocol, options).FindExtension(ExtensionType.SupportedGroups) ?? []);

		// 9846-4.3.7-1: "The "named_group_list" MUST NOT contain any duplicate entries."
		await Assert.That(string.Join(",", groups)).IsEqualTo($"{(ushort)TlsKeyExchangeGroup.Secp256r1},{(ushort)TlsKeyExchangeGroup.X25519}");
	}

	[Test]
	[Covers("9846-4.3.2-3")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task LaterConnection_StartsWithoutTheCookieOfAnEarlierOne(TestProtocol protocol)
	{
		DtlsClientOptions options = ClientOptions(protocol);
		if (!protocol.IsStream)
		{
			// A P-256 share keeps the second ClientHello in one record.
			options.KeyExchangeGroups = [TlsKeyExchangeGroup.Secp256r1];
		}

		using ProtocolEndpoints endpoints = new(protocol, options, Retrying(protocol, ServerOptions()));
		using (ProtocolPeers first = endpoints.CreatePeers())
		{
			List<(HandshakeType Type, byte[] Body)> sent = RecordMessages(first.Client);
			first.Handshake();
			List<ClientHello> hellos = ClientHellos(protocol, sent);
			// The first connection answered a HelloRetryRequest with a cookie.
			await Assert.That(hellos).Count().IsEqualTo(2);
			await Assert.That(hellos[1].FindExtension(ExtensionType.Cookie)).IsNotNull();
		}

		ClientHello later = ConformanceHandshake.ClientHelloIn(protocol, ProtocolPeers.FirstFlight(endpoints.ClientConfiguration));

		// 9846-4.3.2-3: "Clients MUST NOT use cookies in their initial ClientHello in subsequent connections."
		await Assert.That(later.FindExtension(ExtensionType.Cookie)).IsNull();
	}

	[Test]
	[Covers("9846-4.3.6-2")]
	[Covers("9846-4.3.9-6")]
	[Covers("9846-4.3.10-11")]
	[Covers("9846-4.5.1.1-3")]
	[Arguments(TestProtocol.Tls13, "certificate")]
	[Arguments(TestProtocol.Tls13, "external PSK")]
	[Arguments(TestProtocol.Tls13, "resumption")]
	[Arguments(TestProtocol.Dtls13, "certificate")]
	[Arguments(TestProtocol.Dtls13, "external PSK")]
	[Arguments(TestProtocol.Dtls13, "resumption")]
	public async Task Server_SendsNoExtensionThatOnlyClientsSend(TestProtocol protocol, string handshake)
	{
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		DtlsClientOptions clientOptions = handshake is "external PSK" ? PskClientOptions(protocol) : ClientOptionsWithCertificate(clientCertificate, protocol);
		DtlsServerOptions serverOptions = handshake is "external PSK" ? PskServerOptions() : ServerOptionsTrusting(clientCertificate, required: true);
		using ProtocolEndpoints endpoints = new(protocol, clientOptions, serverOptions);
		if (handshake is "resumption")
		{
			endpoints.Connect().Dispose();
		}

		using ProtocolPeers peers = endpoints.CreatePeers();
		List<(HandshakeType Type, byte[] Body)> sent = RecordMessages(peers.Server);
		peers.Handshake();
		List<ushort> types = [.. sent.SelectMany(static message => ExtensionsOf(message.Type, message.Body)).Select(static extension => extension.Type)];

		// 9846-4.3.6-2: post_handshake_auth (49): "Servers MUST NOT send this extension."
		// 9846-4.3.9-6: "The server MUST NOT send a "psk_key_exchange_modes" extension" (45).
		// 9846-4.3.10-11: a server that does not accept early_data (42) does not respond with it.
		// 9846-4.5.1.1-3: no status_request_v2 (17) in the EncryptedExtensions, CertificateRequest or Certificate.
		await Assert.That(peers.Server.IsResumed).IsEqualTo(handshake is "resumption");
		await Assert.That(sent).Any(static message => message.Type is HandshakeType.EncryptedExtensions);
		await Assert.That(types.Intersect([(ushort)49, (ushort)45, (ushort)42, (ushort)17])).IsEmpty();
	}

	[Test]
	[Covers("9846-4.5.1-15")]
	[Covers("9846-E.5-12")]
	[Covers("9846-F.5-3")]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	[Arguments(AllProtocols)]
	public async Task ClientHello_OffersNeitherOpenPgpNorTruncatedHmacNorEarlyData(DtlsProtocols protocols)
	{
		using DtlsEngine client = ClientEngine(protocols);
		client.Handshake([], out _);

		List<Extension> extensions = ReadClientHello(SessionPump.Drain(client)[0]).Extensions;

		// 9846-4.5.1-15: "The OpenPGP certificate type [RFC6091] MUST NOT be used with TLS 1.3", so no cert_type (9), client_certificate_type (19) or server_certificate_type (20) that could select it.
		// 9846-E.5-12: "Implementations MUST NOT use the Truncated HMAC extension" (4).
		// 9846-F.5-3: "TLS implementations MUST NOT enable 0-RTT ... unless specifically requested by the application", and there is no option to request it, so no early_data (42).
		await Assert.That(extensions.Select(static extension => extension.Type).Intersect([(ushort)9, (ushort)19, (ushort)20, (ushort)4, (ushort)42])).IsEmpty();
	}

	[Test]
	[Covers("9846-B-1")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task Handshake13_SendsNoReservedCodePoint(TestProtocol protocol)
	{
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		// Each side also takes the other's raw public key (RFC 7250) and has its certificate's key as one, so that the client lists certificate types for both sides and the server selects one for each.
		byte[] clientPublicKey = clientCertificate.PublicKey.ExportSubjectPublicKeyInfo();
		byte[] serverPublicKey = Cert.PublicKey.ExportSubjectPublicKeyInfo();
		DtlsClientOptions clientOptions = ClientOptionsWithCertificate(clientCertificate, protocol);
		clientOptions.ClientRawPublicKeys = [TestCredentials.PrivateKey(clientCertificate)];
		clientOptions.ServerCertificateTypes = [TlsCertificateType.X509, TlsCertificateType.RawPublicKey];
		clientOptions.RawPublicKeyValidationCallback = (key, _) => key.Encoded.Span.SequenceEqual(serverPublicKey);
		DtlsServerOptions serverOptions = ServerOptionsTrusting(clientCertificate, required: true);
		serverOptions.ServerRawPublicKeys = [TestCredentials.PrivateKey(Cert)];
		serverOptions.ClientCertificateTypes = [TlsCertificateType.X509, TlsCertificateType.RawPublicKey];
		serverOptions.RawPublicKeyValidationCallback = (key, _) => key.Encoded.Span.SequenceEqual(clientPublicKey);
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		List<(HandshakeType Type, byte[] Body)> clientMessages = RecordMessages(peers.Client);
		List<(HandshakeType Type, byte[] Body)> serverMessages = RecordMessages(peers.Server);
		peers.Handshake();
		List<(HandshakeType Type, byte[] Body)> messages = [.. clientMessages, .. serverMessages];
		List<Extension> extensions = [.. messages.SelectMany(message => ExtensionsOf(message.Type, message.Body, protocol.IsStream))];
		List<ushort> schemes = [.. extensions.Where(static extension => extension.Type is (ushort)ExtensionType.SignatureAlgorithms or (ushort)ExtensionType.SignatureAlgorithmsCert).SelectMany(static extension => ExtensionCodec.ParseUInt16List(extension.Data))];
		List<ushort> signedWith = [.. messages.Where(static message => message.Type is HandshakeType.CertificateVerify).Select(static message => SignedData.Parse(message.Body).Scheme)];
		List<ushort> groups = [.. extensions.Where(static extension => extension.Type is (ushort)ExtensionType.SupportedGroups).SelectMany(static extension => ExtensionCodec.ParseUInt16List(extension.Data))];
		List<ushort> sharedGroups = [.. messages.SelectMany(message => KeyShareGroups(message.Type, message.Body, protocol.IsStream))];
		List<byte> listedTypes = [.. CertificateTypes(clientMessages, HandshakeType.ClientHello, protocol.IsStream).SelectMany(static data => ExtensionCodec.ParseByteList(data))];
		List<byte> selectedTypes = [.. CertificateTypes(serverMessages, HandshakeType.EncryptedExtensions, protocol.IsStream).Select(static data => CertificateTypeExtension.Parse(data))];

		// 9846-B-1: values listed as "_RESERVED" were used in previous versions of TLS, and "TLS 1.3 implementations MUST NOT send them": the handshake types hello_request, hello_verify_request, hello_retry_request, server_key_exchange, server_hello_done, client_key_exchange, certificate_url, certificate_status and supplemental_data, the signature schemes obsolete_RESERVED and dsa_*_RESERVED, the groups 0x0000..0x0016, 0x001A..0x001C and 0xFF01..0xFF02, and the certificate type OpenPGP_RESERVED (1).
		// The reserved signature schemes (RFC 9846, Appendix B.3.1.3) are every value up to 0x06FF but rsa_pkcs1_* and ecdsa_* at 0x0201, 0x0203, 0x0401, 0x0403, 0x0501, 0x0503, 0x0601 and 0x0603.
		// RFC 9963 assigns 0x0420, 0x0520 and 0x0620, which fall in a reserved range, to legacy RSASSA-PKCS1-v1_5 client signatures, which a server lists in its CertificateRequest when it allows them; this test runs the default configuration, which does not.
		// Of the reserved alerts of Appendix B.2 (21, 30, 41, 60, 100, 111 and 114), the library defines only no_renegotiation (100), and sends it only in (D)TLS 1.2.
		await Assert.That(peers.Server.NegotiatedProtocol).IsEqualTo(protocol);
		await Assert.That(messages.Select(static message => (byte)message.Type).Intersect([(byte)0, (byte)3, (byte)6, (byte)12, (byte)14, (byte)16, (byte)21, (byte)22, (byte)23])).IsEmpty();
		await Assert.That(schemes).IsNotEmpty();
		await Assert.That(schemes.Where(IsReservedScheme)).IsEmpty();
		await Assert.That(signedWith).Count().IsEqualTo(2);
		await Assert.That(signedWith.Where(IsReservedScheme)).IsEmpty();
		await Assert.That(groups).IsNotEmpty();
		await Assert.That(sharedGroups).IsNotEmpty();
		await Assert.That(groups.Concat(sharedGroups).Where(static group => group is <= 0x0016 or (>= 0x001a and <= 0x001c) or 0xff01 or 0xff02)).IsEmpty();
		await Assert.That(listedTypes).IsNotEmpty();
		await Assert.That(selectedTypes).Count().IsEqualTo(2);
		await Assert.That(listedTypes.Concat(selectedTypes)).DoesNotContain(1);

		static bool IsReservedScheme(ushort scheme)
		{
			return scheme is <= 0x0200 or 0x0202 or (>= 0x0204 and <= 0x0400) or 0x0402 or (>= 0x0404 and <= 0x0500) or 0x0502 or (>= 0x0504 and <= 0x0600) or 0x0602 or (>= 0x0604 and <= 0x06ff);
		}

		// The groups of the key_share of a ClientHello, ServerHello or HelloRetryRequest (RFC 9846, Section 4.3.8).
		static List<ushort> KeyShareGroups(HandshakeType type, byte[] body, bool stream)
		{
			return type switch
			{
				HandshakeType.ClientHello when ClientHello.Parse(body, stream).FindExtension(ExtensionType.KeyShare) is { } shares => [.. ExtensionCodec.ParseClientKeyShares(shares).Select(static share => share.Group)],
				HandshakeType.ServerHello when ServerHello.Parse(body) is { } hello && hello.FindExtension(ExtensionType.KeyShare) is { } share => [hello.IsHelloRetryRequest ? ExtensionCodec.ParseUInt16(share) : ExtensionCodec.ParseServerKeyShare(share).Group],
				_ => []
			};
		}

		// The data of client_certificate_type and server_certificate_type in the messages of a type: a list in a ClientHello, a selected value in EncryptedExtensions (RFC 7250, Section 4).
		static IEnumerable<byte[]> CertificateTypes(List<(HandshakeType Type, byte[] Body)> messages, HandshakeType type, bool stream)
		{
			return messages.Where(message => message.Type == type).SelectMany(message => ExtensionsOf(type, message.Body, stream)).Where(static extension => extension.Type is (ushort)ExtensionType.ClientCertificateType or (ushort)ExtensionType.ServerCertificateType).Select(static extension => extension.Data);
		}
	}

	[Test]
	[Covers("9846-4.3.11-1")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ExternalPsk_IsOfferedWithAnObfuscatedTicketAgeOfZero(TestProtocol protocol)
	{
		ClientHello hello = ConformanceHandshake.FirstClientHello(protocol, PskClientOptions(protocol));

		(List<PskIdentity> identities, _, _) = ExtensionCodec.ParseClientPreSharedKey(hello.FindExtension(ExtensionType.PreSharedKey) ?? []);

		// 9846-4.3.11-1: "For identities established externally, an obfuscated_ticket_age of 0 SHOULD be used".
		await Assert.That(identities.Single().ObfuscatedTicketAge).IsEqualTo(0u);
	}

	[Test]
	[Covers("9846-E.5-2")]
	[Covers("9846-E.5-3")]
	[MatrixDataSource]
	public async Task WeakCipherSuite_CannotBeEnabled(
		[Matrix(TestProtocol.Tls12, TestProtocol.Dtls12)] TestProtocol protocol,
		[Matrix((TlsCipherSuite)0x0005, (TlsCipherSuite)0xC011, (TlsCipherSuite)0x0009, (TlsCipherSuite)0x0003, (TlsCipherSuite)0x003B)] TlsCipherSuite suite)
	{
		// TLS_RSA_WITH_RC4_128_SHA, TLS_ECDHE_RSA_WITH_RC4_128_SHA, TLS_RSA_WITH_DES_CBC_SHA (56 bits), TLS_RSA_EXPORT_WITH_RC4_40_MD5 and TLS_RSA_WITH_NULL_SHA256.
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.CipherSuites = [suite];
		DtlsServerOptions serverOptions = ServerOptions(DtlsProtocols.Dtls12);
		serverOptions.CipherSuites = [suite];

		// 9846-E.5-2: "Implementations MUST NOT offer or negotiate RC4 cipher suites"; 9846-E.5-3: "Ciphers with a strength less than 112 bits MUST NOT be offered or negotiated".
		// The library accepts only AEAD suites.
		await Assert.That(() => ProtocolPeers.CreateClientConfiguration(protocol, clientOptions)).Throws<NotSupportedException>();
		await Assert.That(() => ProtocolPeers.CreateServerConfiguration(protocol, serverOptions)).Throws<NotSupportedException>();
	}

	[Test]
	[Covers("9846-E.5-2")]
	[Covers("9846-E.5-3")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task DefaultClientHello_OffersOnlyAeadSuitesOfAtLeast128Bits(TestProtocol protocol)
	{
		List<string> suites = [.. ConformanceHandshake.FirstClientHello(protocol, ClientOptions(protocol)).CipherSuites.Select(static id => ((TlsCipherSuite)id).ToString())];

		// The default offer excludes RC4 and cipher suites below 112 bits of strength (RFC 9846, Appendix E.5).
		await Assert.That(suites).IsNotEmpty();
		await Assert.That(suites).All(static name => name.Contains("_GCM_") || name.Contains("_CHACHA20_POLY1305_") || name.Contains("_CCM"));
		await Assert.That(suites).DoesNotContain(static name => name.Contains("RC4") || name.Contains("DES") || name.Contains("NULL") || name.Contains("EXPORT"));
	}

	[Test]
	[Covers("5246-7.4.1.2-7")]
	[Covers("9846-4.2.2-15")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	[Arguments(TestProtocol.Dtls)]
	public async Task ClientHello_OffersTheNullCompressionMethodAlone(TestProtocol protocol)
	{
		ClientHello hello = ConformanceHandshake.FirstClientHello(protocol, ClientOptions(protocol));

		// 5246-7.4.1.2-7: the compression methods "MUST contain ... CompressionMethod.null"; 9846-4.2.2-15: "For every TLS 1.3 ClientHello, this list MUST contain exactly one byte, set to zero".
		await Assert.That(Convert.ToHexString(hello.CompressionMethods)).IsEqualTo("00");
	}

	[Test]
	[Covers("9846-4.2.3-1")]
	[Covers("9846-4.2.3-8")]
	[Covers("9846-4.2.3-10")]
	[Covers("9846-4.2.3-11")]
	[Covers("9846-4.3.1-14")]
	[Arguments(TestProtocol.Tls, false)]
	[Arguments(TestProtocol.Tls, true)]
	[Arguments(TestProtocol.Dtls, false)]
	[Arguments(TestProtocol.Dtls, true)]
	public async Task ServerHelloOf13_Says12AndCarriesOnlyTheVersionAndKeyExchange(TestProtocol protocol, bool psk)
	{
		DtlsClientOptions clientOptions = psk ? PskClientOptions(protocol) : ClientOptions(protocol);
		DtlsServerOptions serverOptions = psk ? PskServerOptions() : ServerOptions();
		using ProtocolEndpoints endpoints = new(protocol, WithNegotiatedExtensions(protocol, clientOptions), WithNegotiatedExtensions(protocol, serverOptions));
		using ProtocolPeers peers = endpoints.CreatePeers(ConnectionIds(protocol, [1, 2, 3]), ConnectionIds(protocol, [4, 5, 6]));
		List<(HandshakeType Type, byte[] Body)> sent = RecordMessages(peers.Server);

		peers.Handshake();
		ServerHello hello = ServerHello.Parse(Single(sent, HandshakeType.ServerHello));
		List<ushort> encrypted = [.. ParseEncryptedExtensions(Single(sent, HandshakeType.EncryptedExtensions)).Select(static extension => extension.Type)];
		List<ushort> types = [.. hello.Extensions.Select(static extension => extension.Type)];

		// 9846-4.2.3-1 and 9846-4.3.1-14: legacy_version is TLS 1.2, which is {254, 253} in DTLS (RFC 9147, Section 5.4); 9846-4.2.3-11: "All TLS 1.3 ServerHello messages MUST contain the "supported_versions" extension", which selects 1.3, {3, 4} or {254, 252} in DTLS; 9846-4.2.3-8: legacy_compression_method is "A single byte which MUST have the value 0".
		await Assert.That(peers.Server.NegotiatedProtocol).IsEqualTo(protocol.WithVersions(DtlsProtocols.Dtls13));
		await Assert.That(hello.LegacyVersion).IsEqualTo(ProtocolVersion.Version12(protocol.IsStream));
		await Assert.That(Convert.ToHexString(hello.FindExtension(ExtensionType.SupportedVersions) ?? [])).IsEqualTo($"{ProtocolVersion.Version13(protocol.IsStream):X4}");
		await Assert.That(hello.CompressionMethod).IsEqualTo((byte)0);
		// 9846-4.2.3-10: "The ServerHello MUST only include extensions which are required to establish the cryptographic context and negotiate the protocol version": supported_versions, key_share and pre_shared_key, and in DTLS connection_id with rrc, which RFC 9146, Section 10.2 and RFC 9853, Section 3 put there.
		// ALPN, record_size_limit and in DTLS use_srtp, which the server answers too, go in EncryptedExtensions.
		await Assert.That(types.Contains((ushort)ExtensionType.ConnectionId)).IsEqualTo(!protocol.IsStream);
		await Assert.That(types.Contains((ushort)ExtensionType.PreSharedKey)).IsEqualTo(psk);
		await Assert.That(types.Except([(ushort)ExtensionType.SupportedVersions, (ushort)ExtensionType.KeyShare, (ushort)ExtensionType.PreSharedKey, (ushort)ExtensionType.ConnectionId, (ushort)ExtensionType.ReturnRoutabilityCheck])).IsEmpty();
		await Assert.That(encrypted).Contains((ushort)ExtensionType.ApplicationLayerProtocolNegotiation).And.Contains((ushort)ExtensionType.RecordSizeLimit);
		await Assert.That(encrypted.Contains((ushort)ExtensionType.UseSrtp)).IsEqualTo(!protocol.IsStream);
	}

	[Test]
	[Covers("9846-4.3-5")]
	[Arguments(TestProtocol.Tls13, (ushort)16)]
	[Arguments(TestProtocol.Tls13, (ushort)28)]
	[Arguments(TestProtocol.Dtls13, (ushort)16)]
	[Arguments(TestProtocol.Dtls13, (ushort)14)]
	[Arguments(TestProtocol.Dtls13, (ushort)28)]
	[Arguments(TestProtocol.Dtls13, (ushort)54)]
	public async Task Server13_AnswersOnlyExtensionsTheClientSent(TestProtocol protocol, ushort omitted)
	{
		// ALPN and record_size_limit, and in DTLS use_srtp and connection_id.
		List<ushort> answered = Answers13(protocol, omitted: null, out _);
		List<ushort> answeredWithout = Answers13(protocol, omitted, out List<ushort> offered);

		// 9846-4.3-5: "Implementations MUST NOT send extension responses (i.e., in the ServerHello, EncryptedExtensions, HelloRetryRequest, and Certificate messages) if the remote endpoint did not send the corresponding extension requests".
		// The server answers each of these when the client sends it, and leaves it out when the client does not.
		await Assert.That(answered).Contains(omitted);
		await Assert.That(offered).DoesNotContain(omitted);
		await Assert.That(answeredWithout.Except(offered)).IsEmpty();
	}

	[Test]
	[Covers("9846-4.2.4-1")]
	[Covers("9846-4.2.4-3")]
	[Covers("9846-4.2.4-12")]
	[Covers("9846-4.3-5")]
	[Arguments(TestProtocol.Tls, true)]
	[Arguments(TestProtocol.Dtls, false)]
	[Arguments(TestProtocol.Dtls, true)]
	public async Task HelloRetryRequest_Selects13AndAnswersOnlyWhatTheClientOffered(TestProtocol protocol, bool groupRequested)
	{
		// The client sends an x25519 share; a server that prefers secp256r1 asks for a share in it, beside the cookie that a DTLS server asks for in any case, and that a TLS server, which asks only for the group, keeps its state in.
		DtlsClientOptions clientOptions = WithNegotiatedExtensions(protocol, ClientOptions(protocol));
		clientOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.X25519, TlsKeyExchangeGroup.Secp256r1];
		DtlsServerOptions serverOptions = WithNegotiatedExtensions(protocol, ServerOptions());
		serverOptions.KeyExchangeGroups = groupRequested ? [TlsKeyExchangeGroup.Secp256r1, TlsKeyExchangeGroup.X25519] : [TlsKeyExchangeGroup.X25519, TlsKeyExchangeGroup.Secp256r1];
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		List<(HandshakeType Type, byte[] Body)> clientSent = RecordMessages(peers.Client);
		List<(HandshakeType Type, byte[] Body)> serverSent = RecordMessages(peers.Server);

		peers.Handshake();
		// The stateless HelloRetryRequest goes out unfiltered, at the start of what the server sent first.
		ServerHello retry = ConformanceHandshake.ReadServerHello(protocol, peers.ServerSent[0]) ?? throw new InvalidOperationException("No HelloRetryRequest.");
		List<ushort> offered = [.. ClientHello.Parse(clientSent[0].Body, protocol.IsStream).Extensions.Select(static extension => extension.Type)];
		ServerHello hello = ServerHello.Parse(Single(serverSent, HandshakeType.ServerHello));
		string version13 = $"{ProtocolVersion.Version13(protocol.IsStream):X4}";

		// 9846-4.2.4-1: "The server's extensions MUST contain "supported_versions""; 9846-4.2.4-3 and 9846-4.3-5: no extension the ClientHello did not offer, but for the cookie; 9846-4.2.4-12: "The value of selected_version in the HelloRetryRequest "supported_versions" extension MUST be retained in the ServerHello".
		await Assert.That(retry.IsHelloRetryRequest).IsTrue();
		await Assert.That(Convert.ToHexString(retry.FindExtension(ExtensionType.SupportedVersions) ?? [])).IsEqualTo(version13);
		await Assert.That(retry.FindExtension(ExtensionType.KeyShare) is not null).IsEqualTo(groupRequested);
		await Assert.That(retry.Extensions.Select(static extension => extension.Type).Except([.. offered, (ushort)ExtensionType.Cookie])).IsEmpty();
		await Assert.That(Convert.ToHexString(hello.FindExtension(ExtensionType.SupportedVersions) ?? [])).IsEqualTo(version13);
	}

	[Test]
	[Covers("9846-4.2.4-9")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ClientHelloAfterAHelloRetryRequest_GetsTheSuiteOfTheHelloRetryRequest(TestProtocol protocol)
	{
		// A server with an external PSK, which hashes with SHA-256 (RFC 9846, Section 4.3.11), answers a ClientHello that offers a PSK in a SHA-256 suite, and any other in its preferred AES-256-GCM-SHA384.
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.CipherSuites = [TlsCipherSuite.TLS_AES_256_GCM_SHA384, TlsCipherSuite.TLS_AES_128_GCM_SHA256];
		if (!protocol.IsStream)
		{
			clientOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.X25519];
		}

		DtlsServerOptions serverOptions = Retrying(protocol, ServerOptions(), clientOptions);
		serverOptions.CipherSuites = [TlsCipherSuite.TLS_AES_256_GCM_SHA384, TlsCipherSuite.TLS_AES_128_GCM_SHA256];
		serverOptions.PskKeyResolver = PskServerOptions().PskKeyResolver;
		using ProtocolEndpoints endpoints = new(protocol, clientOptions, serverOptions);
		TlsCipherSuite first;
		using (ProtocolPeers firstPeers = endpoints.Connect())
		{
			first = firstPeers.Server.NegotiatedCipherSuite;
		}

		// The next ClientHello offers the SHA-384 ticket, so the HelloRetryRequest picks AES-128-GCM-SHA256; the client then drops the ticket, which that suite cannot resume (RFC 9846, Section 4.2.2), and its second ClientHello offers no PSK.
		using ProtocolPeers peers = endpoints.CreatePeers();
		List<(HandshakeType Type, byte[] Body)> clientSent = RecordMessages(peers.Client);
		peers.Handshake();
		ServerHello retry = ConformanceHandshake.ReadServerHello(protocol, peers.ServerSent[0]) ?? throw new InvalidOperationException("No HelloRetryRequest.");
		List<ClientHello> hellos = ClientHellos(protocol, clientSent);

		// 9846-4.2.4-9: "Servers MUST ensure that they negotiate the same cipher suite when receiving a conformant updated ClientHello", though the second ClientHello alone would get AES-256-GCM-SHA384.
		await Assert.That(first).IsEqualTo(TlsCipherSuite.TLS_AES_256_GCM_SHA384);
		await Assert.That(string.Join(",", hellos.Select(static hello => hello.FindExtension(ExtensionType.PreSharedKey) is not null))).IsEqualTo("True,False");
		await Assert.That(retry.IsHelloRetryRequest).IsTrue();
		await Assert.That(retry.CipherSuite).IsEqualTo((ushort)TlsCipherSuite.TLS_AES_128_GCM_SHA256);
		await Assert.That(peers.Server.NegotiatedCipherSuite).IsEqualTo(TlsCipherSuite.TLS_AES_128_GCM_SHA256);
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("9846-4-1")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task Handshake13_SendsItsMessagesInTheOrderOfSection4_1(TestProtocol protocol)
	{
		// Without certificate compression, which sends a CompressedCertificate in place of the Certificate (RFC 8879, Section 4).
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		DtlsClientOptions clientOptions = ClientOptionsWithCertificate(clientCertificate, protocol);
		clientOptions.CertificateCompressionAlgorithms = [];
		DtlsServerOptions serverOptions = Retrying(protocol, ServerOptionsTrusting(clientCertificate, required: true));
		serverOptions.CertificateCompressionAlgorithms = [];
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		List<(HandshakeType Type, byte[] Body)> clientSent = RecordMessages(peers.Client);
		List<(HandshakeType Type, byte[] Body)> serverSent = RecordMessages(peers.Server);

		peers.Handshake();
		ServerHello retry = ConformanceHandshake.ReadServerHello(protocol, peers.ServerSent[0]) ?? throw new InvalidOperationException("No HelloRetryRequest.");

		// 9846-4-1 requires the handshake order in Sections 2 and 4.1.
		// After HelloRetryRequest, the server sends ServerHello, EncryptedExtensions, CertificateRequest, Certificate, CertificateVerify and Finished.
		// The client replies with Certificate, CertificateVerify and Finished.
		// Tickets follow the handshake (Section 4.7.1).
		await Assert.That(retry.IsHelloRetryRequest).IsTrue();
		await Assert.That(string.Join(",", clientSent.Select(static message => message.Type))).IsEqualTo("ClientHello,ClientHello,Certificate,CertificateVerify,Finished");
		await Assert.That(string.Join(",", serverSent.Select(static message => message.Type).Where(static type => type is not HandshakeType.NewSessionTicket))).IsEqualTo("ServerHello,EncryptedExtensions,CertificateRequest,Certificate,CertificateVerify,Finished");
		await Assert.That(serverSent.Take(6).Select(static message => message.Type)).DoesNotContain(HandshakeType.NewSessionTicket);
	}

	[Test]
	[Covers("9846-4.3-1")]
	[Arguments(TestProtocol.Tls12, false)]
	[Arguments(TestProtocol.Tls12, true)]
	[Arguments(TestProtocol.Tls13, false)]
	[Arguments(TestProtocol.Tls13, true)]
	[Arguments(TestProtocol.Dtls12, false)]
	[Arguments(TestProtocol.Dtls12, true)]
	[Arguments(TestProtocol.Dtls13, false)]
	[Arguments(TestProtocol.Dtls13, true)]
	public async Task Extensions_EndWhereTheirStructureEnds(TestProtocol protocol, bool resumed)
	{
		// Each extension either side sends in a handshake with a HelloRetryRequest in 1.3, client authentication, ALPN, record_size_limit, and in DTLS a cookie, DTLS-SRTP and connection IDs, and in the resumption that follows it.
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		DtlsClientOptions clientOptions = WithNegotiatedExtensions(protocol, ClientOptionsWithCertificate(clientCertificate, protocol));
		DtlsServerOptions serverOptions = Retrying(protocol, WithNegotiatedExtensions(protocol, ServerOptionsTrusting(clientCertificate, required: true)), clientOptions);
		using ProtocolEndpoints endpoints = new(protocol, clientOptions, serverOptions);
		if (resumed)
		{
			endpoints.Connect().Dispose();
		}

		using ProtocolPeers peers = endpoints.CreatePeers(ConnectionIds(protocol, [1, 2, 3]), ConnectionIds(protocol, [4, 5, 6]));
		List<(HandshakeType Type, byte[] Body)> clientSent = RecordMessages(peers.Client);
		List<(HandshakeType Type, byte[] Body)> serverSent = RecordMessages(peers.Server);
		peers.Handshake();
		peers.DeliverPending();
		// The stateless HelloRetryRequest or HelloVerifyRequest goes out unfiltered.
		ServerHello? retry = ConformanceHandshake.ReadServerHello(protocol, peers.ServerSent[0]) is { IsHelloRetryRequest: true } request ? request : null;
		// In 1.2 only the hellos carry extensions.
		bool version13 = protocol.Versions is DtlsProtocols.Dtls13;
		bool stream = protocol.IsStream;
		List<(HandshakeType Type, bool FromClient, Extension Extension)> extensions =
		[
			.. clientSent.Where(message => version13 || message.Type is HandshakeType.ClientHello or HandshakeType.ServerHello).SelectMany(message => ExtensionsOf(message.Type, message.Body, stream).Select(extension => (message.Type, true, extension))),
			.. serverSent.Where(message => version13 || message.Type is HandshakeType.ClientHello or HandshakeType.ServerHello).SelectMany(static message => ExtensionsOf(message.Type, message.Body).Select(extension => (message.Type, false, extension))),
			.. retry?.Extensions.Select(static extension => (HandshakeType.ServerHello, false, extension)) ?? []
		];
		List<string> overlong = [.. extensions.Where(static item => StructureLength(item.Type, item.FromClient, item.Extension) != item.Extension.Data.Length).Select(static item => $"{item.Type}:{item.Extension.Type}")];

		// 9846-4.3-1: "senders MUST NOT include data after the structure in the "extension_data" field".
		// The length each structure takes is read from its own fields, as RFC 9846 and the RFC that defines the extension lay it out.
		await Assert.That(peers.Server.IsResumed).IsEqualTo(resumed);
		await Assert.That(retry is not null).IsEqualTo(version13);
		await Assert.That(extensions).Count().IsGreaterThan(stream ? 15 : 20);
		await Assert.That(overlong).IsEmpty();
	}

	/// <summary>The extension types a 1.3 server answers in its ServerHello, EncryptedExtensions and Certificate, with one left out of each ClientHello.</summary>
	private List<ushort> Answers13(TestProtocol protocol, ushort? omitted, out List<ushort> offered)
	{
		using ProtocolEndpoints endpoints = new(protocol, WithNegotiatedExtensions(protocol, ClientOptions(protocol)), WithNegotiatedExtensions(protocol, ServerOptions()));
		using ProtocolPeers peers = endpoints.CreatePeers(ConnectionIds(protocol, [1, 2, 3]), ConnectionIds(protocol, [4, 5, 6]));
		List<ClientHello> sent = [];
		peers.Client.Core.OutgoingMessageFilter = (type, body) =>
		{
			if (type is not HandshakeType.ClientHello)
			{
				return body;
			}

			ClientHello hello = ClientHello.Parse(body, protocol.IsStream);
			sent.Add(omitted is { } left ? With(hello, extensions: [.. hello.Extensions.Where(extension => extension.Type != left)]) : hello);
			return sent[^1].Encode();
		};
		List<(HandshakeType Type, byte[] Body)> answers = RecordMessages(peers.Server);

		peers.Handshake();
		offered = [.. sent[^1].Extensions.Select(static extension => extension.Type)];
		return [.. answers.Where(static message => message.Type is HandshakeType.ServerHello or HandshakeType.EncryptedExtensions or HandshakeType.Certificate).SelectMany(static message => ExtensionsOf(message.Type, message.Body)).Select(static extension => extension.Type)];
	}

	/// <summary>
	/// Options that negotiate ALPN, and in DTLS DTLS-SRTP, on top of the record_size_limit that sessions always offer and answer, and in DTLS the connection_id.
	/// </summary>
	private static DtlsClientOptions WithNegotiatedExtensions(TestProtocol protocol, DtlsClientOptions options)
	{
		options.ApplicationProtocols = [new SslApplicationProtocol("coap")];
		if (!protocol.IsStream)
		{
			options.SrtpProfiles = [DtlsSrtpProfile.AeadAes128Gcm];
		}

		return options;
	}

	private static DtlsServerOptions WithNegotiatedExtensions(TestProtocol protocol, DtlsServerOptions options)
	{
		options.ApplicationProtocols = [new SslApplicationProtocol("coap")];
		if (!protocol.IsStream)
		{
			options.SrtpProfiles = [DtlsSrtpProfile.AeadAes128Gcm];
		}

		return options;
	}

	/// <summary>Engine options that ask for <paramref name="connectionId" /> in DTLS; none in TLS, which has no connection IDs.</summary>
	private static DtlsEngineOptions? ConnectionIds(TestProtocol protocol, byte[] connectionId)
	{
		return protocol.IsStream ? null : new DtlsEngineOptions { ConnectionId = connectionId };
	}

	/// <summary>
	/// Triggers a HelloRetryRequest with the default DTLS cookie requirement or a missing secp256r1 share in TLS.
	/// </summary>
	/// <remarks>
	/// <paramref name="clientOptions" /> are the options of a client that connects more than once, which in TLS forgets the group of the server, so that the ClientHello of each connection gets a HelloRetryRequest, where a client that remembered secp256r1 would send its key share at once (RFC 9846, Section 4.3.7).
	/// </remarks>
	private static DtlsServerOptions Retrying(TestProtocol protocol, DtlsServerOptions options, DtlsClientOptions? clientOptions = null)
	{
		if (protocol.IsStream)
		{
			options.KeyExchangeGroups = [TlsKeyExchangeGroup.Secp256r1];
			clientOptions?.RememberKeyExchangeGroups = false;
		}

		return options;
	}

	/// <summary>The length the structure of <paramref name="extension" /> takes, read from its length fields; -1 for a type this test does not know.</summary>
	/// <remarks>
	/// <paramref name="message" /> is the message that carries it; a HelloRetryRequest counts as a ServerHello.
	/// <paramref name="fromClient" /> tells whether the client sent it, in a ClientHello or a Certificate; the server's answers take other forms.
	/// </remarks>
	private static int StructureLength(HandshakeType message, bool fromClient, Extension extension)
	{
		byte[] data = extension.Data;
		return (ExtensionType)extension.Type switch
		{
			// Empty: extended_master_secret (RFC 7627, Section 5.1), post_handshake_auth (RFC 9846, Section 4.3.6), rrc (RFC 9853, Section 3) and the acknowledgements of server_name (RFC 6066, Section 3) and session_ticket (RFC 5077, Section 3.2).
			ExtensionType.ExtendedMasterSecret or ExtensionType.PostHandshakeAuth or ExtensionType.ReturnRoutabilityCheck => 0,
			ExtensionType.ServerName or ExtensionType.SessionTicket when !fromClient => 0,
			// A ticket is opaque to the client and fills the extension (RFC 5077, Section 3.2).
			ExtensionType.SessionTicket => data.Length,
			ExtensionType.ServerName or ExtensionType.SupportedGroups or ExtensionType.SignatureAlgorithms or ExtensionType.SignatureAlgorithmsCert
				or ExtensionType.ApplicationLayerProtocolNegotiation or ExtensionType.Cookie or ExtensionType.CertificateAuthorities => Vector(data, 0, 2),
			ExtensionType.EcPointFormats or ExtensionType.PskKeyExchangeModes or ExtensionType.RenegotiationInfo or ExtensionType.ConnectionId
				or ExtensionType.CompressCertificate => Vector(data, 0, 1),
			ExtensionType.ClientCertificateType or ExtensionType.ServerCertificateType => fromClient ? Vector(data, 0, 1) : 1,
			ExtensionType.MaxFragmentLength => 1,
			ExtensionType.RecordSizeLimit => 2,
			// supported_versions: a list in the ClientHello, selected_version in the ServerHello (RFC 9846, Section 4.3.1).
			ExtensionType.SupportedVersions => fromClient ? Vector(data, 0, 1) : 2,
			// key_share: client_shares, a KeyShareEntry, or selected_group in a HelloRetryRequest (RFC 9846, Section 4.3.8).
			ExtensionType.KeyShare => fromClient ? Vector(data, 0, 2) : data.Length is 2 ? 2 : 2 + Vector(data, 2, 2),
			// pre_shared_key: identities then binders from the client, selected_identity from the server (RFC 9846, Section 4.3.11).
			ExtensionType.PreSharedKey => fromClient ? Vector(data, 0, 2) is var identities and > 0 ? identities + Vector(data, identities, 2) : -1 : 2,
			// use_srtp: the profiles, then the MKI (RFC 5764, Section 4.1.1).
			ExtensionType.UseSrtp => Vector(data, 0, 2) is var profiles and > 0 ? profiles + Vector(data, profiles, 1) : -1,
			// encrypted_client_hello (RFC 9849, Sections 5 and 7): the outer form with cipher_suite, config_id, enc and payload, or the inner form's type alone; from the server, the confirmation of a HelloRetryRequest or the retry_configs of EncryptedExtensions.
			ExtensionType.EncryptedClientHello when fromClient => data is [0, ..] && Vector(data, 6, 2) is var enc and > 0 ? 6 + enc + Vector(data, 6 + enc, 2) : data is [1, ..] ? 1 : -1,
			ExtensionType.EncryptedClientHello => message is HandshakeType.ServerHello ? 8 : Vector(data, 0, 2),
			_ => -1
		};
	}

	/// <summary>The length of the vector at <paramref name="offset" />, its length field included; -1 when the data ends inside the field.</summary>
	private static int Vector(byte[] data, int offset, int lengthSize)
	{
		return data.Length < offset + lengthSize ? -1 : lengthSize + (lengthSize is 1 ? data[offset] : data[offset] << 8 | data[offset + 1]);
	}

	/// <summary>The ServerHello that a new server of <paramref name="protocol" />, which needs no cookie, answers a client's first flight with.</summary>
	private ServerHello Answer(TestProtocol protocol, List<byte[]> flight)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), WithCookie(protocol, ServerOptions(), cookieRequired: false));
		return ConformanceHandshake.ReadServerHello(protocol, peers.DeliverTo(peers.Server, flight)[0]) ?? throw new InvalidOperationException("No ServerHello.");
	}

	/// <summary>The key_exchange of the server share that a new server of <paramref name="protocol" />, which needs no cookie, answers a client's first flight with.</summary>
	private byte[] ServerShare(TestProtocol protocol, List<byte[]> flight)
	{
		return ExtensionCodec.ParseServerKeyShare(Answer(protocol, flight).FindExtension(ExtensionType.KeyShare) ?? []).KeyExchange.ToArray();
	}

	private static byte[] ClientShare(TestProtocol protocol, List<byte[]> flight)
	{
		return ExtensionCodec.ParseClientKeyShares(ConformanceHandshake.ClientHelloIn(protocol, flight).FindExtension(ExtensionType.KeyShare) ?? []).Single().KeyExchange.ToArray();
	}
}
