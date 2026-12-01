using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using Tls.Protocol;
using TUnit.Assertions.Enums;
using static Tls.Tests.Conformance.ConformanceHandshake;
using static Tls.Tests.Conformance.HandshakeEdits;

namespace Tls.Tests.Conformance;

/// <summary>The GREASE values a client offers with UseGrease (RFC 8701, Sections 3.1 and 5), and its refusal of a server that selects one, over TLS and DTLS.</summary>
public class Rfc8701GreaseTests : DtlsTestBase
{
	private static readonly SslApplicationProtocol Coap = new("coap"u8.ToArray());

	private static readonly byte[] PskModes = [0x0B, 0x2A, 0x49, 0x68, 0x87, 0xA6, 0xC5, 0xE4];

	[Test]
	[Covers("8701-3.1-1")]
	[Covers("8701-3.1-2")]
	[Covers("8701-3.1-3")]
	[Covers("8701-3.1-4")]
	[Covers("8701-3.1-5")]
	[Covers("8701-3.1-6")]
	[Covers("8701-3.1-7")]
	[Covers("8701-3.1-8")]
	[Covers("8701-3.1-9")]
	[Covers("8701-3.1-10")]
	[Covers("8701-5-2")]
	[Covers("8701-5-3")]
	[Covers("9846-4.3.8-3")]
	[Covers("9846-4.3.8-4")]
	[Covers("9846-4.3-10")]
	[Covers("9846-4.3.11-19")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task GreasedClientHello_CarriesAReservedValueInEachList(TestProtocol protocol)
	{
		// An external PSK client, so that psk_key_exchange_modes and pre_shared_key go too, with ALPN; both versions are offered.
		ClientHello hello = FirstClientHello(protocol, GreasedPskOptions(protocol));
		List<ushort> types = [.. hello.Extensions.Select(static extension => extension.Type)];
		ushort group = ExtensionCodec.ParseUInt16List(hello.FindExtension(ExtensionType.SupportedGroups) ?? [])[0];

		// 8701-3.1-2: a reserved cipher suite, ahead of the real ones.
		await Assert.That(hello.CipherSuites.Count(Grease.IsReserved)).IsEqualTo(1);
		await Assert.That(Grease.IsReserved(hello.CipherSuites[0])).IsTrue();
		// 8701-3.1-3 and 8701-5-2: two reserved extensions, an empty one first and one with a byte of data right ahead of pre_shared_key, which stays last (9846-4.3.11-19, RFC 9846, Section 4.3.11); no type is listed twice (RFC 9846, Section 4.3).
		await Assert.That(types.Count(Grease.IsReserved)).IsEqualTo(2);
		await Assert.That(types.Distinct()).Count().IsEqualTo(types.Count);
		await Assert.That((Grease.IsReserved(types[0]), hello.Extensions[0].Data.Length)).IsEqualTo((true, 0));
		await Assert.That((Grease.IsReserved(types[^2]), Convert.ToHexString(hello.Extensions[^2].Data))).IsEqualTo((true, "00"));
		await Assert.That(types[^1]).IsEqualTo((ushort)ExtensionType.PreSharedKey);
		// 8701-3.1-4, -5 and -6: a reserved group leads supported_groups, and the key share for it, ahead of the others, has one byte, the least key_exchange<1..2^16-1> takes (RFC 9846, Section 4.3.8).
		// The others are the X25519 share, and in TLS, which no datagram limits, the X25519MLKEM768 share ahead of it.
		await Assert.That(Grease.IsReserved(group)).IsTrue();
		await Assert.That(Describe(hello)).IsEqualTo(protocol.IsStream ? $"{group:X4}:1,X25519MLKEM768:1216,X25519:32" : $"{group:X4}:1,X25519:32");
		// 8701-3.1-7: signature_algorithms and signature_algorithms_cert.
		await Assert.That(Grease.IsReserved(ExtensionCodec.ParseUInt16List(hello.FindExtension(ExtensionType.SignatureAlgorithms) ?? [])[0])).IsTrue();
		await Assert.That(Grease.IsReserved(ExtensionCodec.ParseUInt16List(hello.FindExtension(ExtensionType.SignatureAlgorithmsCert) ?? [])[0])).IsTrue();
		// 8701-3.1-8: supported_versions, ahead of 1.3 and 1.2 of the protocol.
		List<ushort> versions = ExtensionCodec.ParseUInt16List(hello.FindExtension(ExtensionType.SupportedVersions) ?? [], lengthSize: 1);
		await Assert.That((Grease.IsReserved(versions[0]), versions.Skip(1).SequenceEqual([ProtocolVersion.Version13(protocol.IsStream), ProtocolVersion.Version12(protocol.IsStream)]))).IsEqualTo((true, true));
		// 8701-3.1-9: one of the eight reserved PskKeyExchangeModes, ahead of psk_dhe_ke.
		byte[] modes = ExtensionCodec.ParseByteList(hello.FindExtension(ExtensionType.PskKeyExchangeModes) ?? []);
		await Assert.That(PskModes).Contains(modes[0]);
		await Assert.That(Convert.ToHexString(modes.AsSpan(1))).IsEqualTo("01");
		// 8701-3.1-10: a reserved two-byte ALPN identifier, ahead of the configured protocol.
		List<SslApplicationProtocol> protocols = ExtensionCodec.ParseApplicationProtocols(hello.FindExtension(ExtensionType.ApplicationLayerProtocolNegotiation) ?? []);
		await Assert.That((Grease.IsReserved(protocols[0].Protocol.Span), protocols[1])).IsEqualTo((true, Coap));
	}

	[Test]
	[Covers("8701-3.1-1")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task DefaultClientHello_CarriesNoReservedValue(TestProtocol protocol)
	{
		DtlsClientOptions options = ClientOptions(protocol);
		options.ApplicationProtocols = [Coap];
		ClientHello hello = FirstClientHello(protocol, options);

		// UseGrease is off by default: none of the lists holds a reserved value.
		await Assert.That(hello.CipherSuites.Concat(hello.Extensions.Select(static extension => extension.Type))).DoesNotContain(Grease.IsReserved);
		await Assert.That(ExtensionCodec.ParseUInt16List(hello.FindExtension(ExtensionType.SupportedGroups) ?? [0, 0])).DoesNotContain(Grease.IsReserved);
		await Assert.That(ExtensionCodec.ParseUInt16List(hello.FindExtension(ExtensionType.SignatureAlgorithms) ?? [0, 0])).DoesNotContain(Grease.IsReserved);
		await Assert.That(ExtensionCodec.ParseApplicationProtocols(hello.FindExtension(ExtensionType.ApplicationLayerProtocolNegotiation) ?? []).Single()).IsEqualTo(Coap);
	}

	[Test]
	[Covers("8701-3.1-3")]
	[Covers("8701-3.1-10")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task GreasedClientHello_WithoutAlpn_SendsNoAlpnExtension(TestProtocol protocol)
	{
		ClientHello hello = FirstClientHello(protocol, GreasedOptions(protocol));

		// 8701-3.1-10: GREASE ALPN identifiers go into the extension "if sent", and a client without protocols sends none.
		await Assert.That(hello.FindExtension(ExtensionType.ApplicationLayerProtocolNegotiation)).IsNull();
		await Assert.That(hello.Extensions.Count(static extension => Grease.IsReserved(extension.Type))).IsEqualTo(2);
	}

	[Test]
	[Covers("8701-7-1")]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task FailedGreasedHandshake_IsNotRetriedWithoutGrease(TestProtocol protocol, CancellationToken cancellationToken)
	{
		// A server with no application protocol in common refuses the ClientHello with no_application_protocol (RFC 7301, Section 3.2).
		// With x25519 and secp256r1 alone each ClientHello fits in one record, as there is no hybrid share for a HelloRetryRequest to ask for.
		DtlsClientOptions clientOptions = GreasedOptions(protocol);
		clientOptions.ApplicationProtocols = [Coap];
		clientOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.X25519, TlsKeyExchangeGroup.Secp256r1];
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.ApplicationProtocols = [new SslApplicationProtocol("other")];
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(clientOptions);
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(serverOptions);
		(IDatagramTransport clientTransport, IDatagramTransport serverTransport) = ChannelDatagramTransport.CreatePair();
		RecordingTransport recording = new(clientTransport);
		await using DtlsTransport client = new(recording, clientContext);
		await using DtlsTransport server = new(serverTransport, serverContext);
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(10), cancellationToken);

		Task serverHandshake = server.HandshakeAsync(timeout.Token).AsTask();
		Exception? failure = await Assert.That(async () => await client.HandshakeAsync(timeout.Token)).Throws<Exception>();
		await Assert.That(async () => await serverHandshake).Throws<Exception>();
		await Assert.That(async () => await client.HandshakeAsync(timeout.Token)).Throws<InvalidOperationException>();
		// When the server answers slowly the client resends a ClientHello byte for byte (RFC 6347, Section 4.2.4; RFC 9147, Section 5.8), so only the distinct ones count.
		List<ClientHello> hellos = [.. PlaintextMessages(recording.Sent).Where(static message => message.Type is HandshakeType.ClientHello).Select(static message => message.Body).DistinctBy(static body => Convert.ToHexString(body)).Select(static body => ClientHello.Parse(body))];

		// 8701-7-1: "Implementations SHOULD NOT retry with GREASE disabled on connection failure."
		// Each ClientHello the client sent, the one that answers the cookie included, is of the failed connection, with its random and a reserved suite; the transport takes no other handshake.
		await Assert.That(failure is { } thrown ? AlertOf(thrown) : null).IsEqualTo(TlsAlertDescription.NoApplicationProtocol);
		await Assert.That(hellos).Count().IsEqualTo(2);
		await Assert.That(hellos).All(static hello => Grease.IsReserved(hello.CipherSuites[0]));
		await Assert.That(hellos.Select(static hello => Convert.ToHexString(hello.Random)).Distinct()).HasSingleItem();
	}

	[Test]
	[Covers("8701-7-1")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	public async Task FailedGreasedHandshakeOverATlsStream_IsNotRetriedWithoutGrease(TestProtocol protocol, CancellationToken cancellationToken)
	{
		// A server with no application protocol in common refuses the ClientHello with no_application_protocol (RFC 7301, Section 3.2).
		DtlsClientOptions clientOptions = GreasedOptions(protocol);
		clientOptions.ApplicationProtocols = [Coap];
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.ApplicationProtocols = [new SslApplicationProtocol("other")];
		using TlsConfiguration clientConfiguration = TlsConfiguration.CreateClient(ProtocolPeers.ToTls(clientOptions));
		using TlsConfiguration serverConfiguration = TlsConfiguration.CreateServer(ProtocolPeers.ToTls(serverOptions));
		(NetworkStream clientTcp, NetworkStream serverTcp) = await TcpStreams.ConnectAsync(cancellationToken);
		RecordingStream recording = new(clientTcp);
		await using TlsStream client = new(recording, clientConfiguration);
		await using TlsStream server = new(serverTcp, serverConfiguration);
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(10), cancellationToken);

		Task serverHandshake = server.HandshakeAsync(timeout.Token).AsTask();
		Exception? failure = await Assert.That(async () => await client.HandshakeAsync(timeout.Token)).Throws<Exception>();
		await Assert.That(async () => await serverHandshake).Throws<Exception>();
		await Assert.That(async () => await client.HandshakeAsync(timeout.Token)).Throws<InvalidOperationException>();
		List<WireMessage> hellos = [.. PlaintextMessages(protocol, recording.Written).Where(static message => message.Type is HandshakeType.ClientHello)];

		// 8701-7-1: "Implementations SHOULD NOT retry with GREASE disabled on connection failure."
		// The one ClientHello of the failed connection has a reserved suite, and the stream takes no other handshake.
		await Assert.That(failure is { } thrown ? AlertOf(thrown) : null).IsEqualTo(TlsAlertDescription.NoApplicationProtocol);
		await Assert.That(hellos).HasSingleItem();
		await Assert.That(Grease.IsReserved(ClientHello.Parse(hellos[0].Body, stream: true).CipherSuites[0])).IsTrue();
	}

	[Test]
	[Covers("8701-5-1")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ReservedValues_AreDrawnForEachHandshake(TestProtocol protocol)
	{
		using TlsConfigurationBase configuration = ProtocolPeers.CreateClientConfiguration(protocol, GreasedOptions(protocol));
		HashSet<ushort> suites = [];
		HashSet<ushort> groups = [];
		for (int i = 0; i < 16; ++i)
		{
			ClientHello hello = ClientHelloIn(protocol, ProtocolPeers.FirstFlight(configuration));
			suites.Add(hello.CipherSuites[0]);
			groups.Add(ExtensionCodec.ParseUInt16List(hello.FindExtension(ExtensionType.SupportedGroups) ?? [])[0]);
		}

		// 8701-5-1: "Implementations advertising GREASE values SHOULD select them at random."
		// With independent uniform draws, sixteen identical suites or sixteen identical groups each have probability 2^-60.
		await Assert.That(suites).Count().IsGreaterThan(1);
		await Assert.That(groups).Count().IsGreaterThan(1);
	}

	[Test]
	[Covers("8701-3.1-5")]
	[Covers("8701-5-2")]
	[Covers("8701-5-3")]
	[Covers("9846-4.3.8-17")]
	[Arguments(TestProtocol.Tls13, true)]
	[Arguments(TestProtocol.Dtls13, true)]
	[Arguments(TestProtocol.Dtls13, false)]
	public async Task SecondClientHello_KeepsTheReservedValues(TestProtocol protocol, bool groupRequested)
	{
		// A server that supports secp256r1 alone asks for its share, and in DTLS for a cookie too.
		// A DTLS server that supports X25519 alone asks for the cookie only, which a TLS server of this library never does.
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.KeyExchangeGroups = groupRequested ? [TlsKeyExchangeGroup.Secp256r1] : [TlsKeyExchangeGroup.X25519];
		using ProtocolPeers peers = new(protocol, GreasedOptions(protocol), serverOptions);
		List<(HandshakeType Type, byte[] Body)> sent = HandshakeEdits.RecordMessages(peers.Client);

		peers.Handshake();
		List<ClientHello> hellos = ClientHellos(protocol, sent);
		ushort group = ExtensionCodec.ParseUInt16List(hellos[0].FindExtension(ExtensionType.SupportedGroups) ?? [])[0];

		// RFC 9846, Section 4.2.2: the second ClientHello repeats the first, GREASE values in their places included, apart from the cookie and the key share.
		// A HelloRetryRequest that names a group leaves the one share it asked for, so no GREASE share; one that sends a cookie only leaves key_share as it was.
		await Assert.That(hellos).Count().IsEqualTo(2);
		await Assert.That(hellos[1].CipherSuites).IsEquivalentTo(hellos[0].CipherSuites, EqualityComparer<ushort>.Default, CollectionOrdering.Matching);
		await Assert.That(Unchanged(hellos[1])).IsEqualTo(Unchanged(hellos[0]));
		await Assert.That(Describe(hellos[1])).IsEqualTo(groupRequested ? "Secp256r1:65" : $"{group:X4}:1,X25519:32");
		await Assert.That(Grease.IsReserved(group)).IsTrue();
	}

	[Test]
	[Covers("8701-3.2-1")]
	[Covers("8701-3.2-3")]
	[Covers("8701-5-2")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	[Arguments(TestProtocol.Dtls)]
	public async Task GreasedClient_CompletesWithThisLibrarysServer(TestProtocol protocol)
	{
		DtlsClientOptions clientOptions = GreasedOptions(protocol);
		clientOptions.ApplicationProtocols = [Coap];
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.ApplicationProtocols = [Coap];
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);

		peers.Handshake();

		// 8701-3.2-1 to -3: the server ignores every reserved value and negotiates with the rest.
		await Assert.That(peers.Client.NegotiatedProtocol).IsEqualTo(protocol.Versions is AllProtocols ? protocol.WithVersions(DtlsProtocols.Dtls13) : protocol);
		await Assert.That(peers.Client.NegotiatedApplicationProtocol).IsEqualTo(Coap);
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("8701-3.2-3")]
	[MatrixDataSource]
	public async Task GreasedPskClient_CompletesWithThisLibrarysServer([Matrix(TestProtocol.Tls13, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix(false, true)] bool withoutForwardSecrecy)
	{
		DtlsClientOptions clientOptions = GreasedPskOptions(protocol);
		clientOptions.UsePskWithoutForwardSecrecy = withoutForwardSecrecy;
		DtlsServerOptions serverOptions = PskServerOptions();
		serverOptions.ApplicationProtocols = [Coap];
		serverOptions.AllowPskWithoutForwardSecrecy = withoutForwardSecrecy;
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);

		peers.Handshake();

		// The binders cover the GREASE values too; psk_ke keeps a key_share of the GREASE share alone, which the server ignores.
		await Assert.That(peers.Client.Core.KeyExchangeGroup).IsEqualTo(withoutForwardSecrecy ? null : TlsKeyExchangeGroup.X25519MLKEM768);
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("8701-3.1-11")]
	[Covers("8701-3.1-13")]
	[Arguments(TestProtocol.Tls12, false)]
	[Arguments(TestProtocol.Tls13, false)]
	[Arguments(TestProtocol.Tls13, true)]
	[Arguments(TestProtocol.Dtls12, false)]
	[Arguments(TestProtocol.Dtls13, false)]
	[Arguments(TestProtocol.Dtls13, true)]
	public async Task HelloWithTheReservedSuite_IsRefusedWithIllegalParameter(TestProtocol protocol, bool retry)
	{
		TlsAlertDescription? alert = RefusalOfEditedHello(protocol, (offered, hello) => hello.IsHelloRetryRequest == retry ? With(hello, cipherSuite: offered.Suite) : null);

		// 8701-3.1-13: the client fails the connection when a GREASE value is "The "cipher_suite" value in a ServerHello", or a HelloRetryRequest.
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Covers("8701-3.1-11")]
	[Covers("8701-3.1-14")]
	[Covers("8701-3.1-15")]
	[Arguments(TestProtocol.Tls12, false)]
	[Arguments(TestProtocol.Tls13, false)]
	[Arguments(TestProtocol.Tls13, true)]
	[Arguments(TestProtocol.Dtls12, false)]
	[Arguments(TestProtocol.Dtls13, false)]
	[Arguments(TestProtocol.Dtls13, true)]
	public async Task HelloEchoingAReservedExtension_IsRefusedWithUnsupportedExtension(TestProtocol protocol, bool retry)
	{
		// The empty GREASE extension of the ClientHello, which asks for no answer, comes back.
		TlsAlertDescription? alert = RefusalOfEditedHello(protocol, (offered, hello) => hello.IsHelloRetryRequest == retry ? With(hello, extensions: [.. hello.Extensions, new Extension(offered.Extension, [])]) : null);

		// 8701-3.1-14 and -15: "Any ServerHello extension" and "Any HelloRetryRequest ... extension in TLS 1.3" that is a GREASE value fails the connection; an extension that answers no request is unsupported_extension (RFC 9846, Section 4.3).
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.UnsupportedExtension);
	}

	[Test]
	[Covers("8701-3.1-12")]
	[MatrixDataSource]
	public async Task HelloSelectingTheReservedVersion_IsRefusedWithIllegalParameter([Matrix(TestProtocol.Tls13, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix(false, true)] bool retry)
	{
		TlsAlertDescription? alert = RefusalOfEditedHello(protocol, (offered, hello) => hello.IsHelloRetryRequest == retry ? With(hello, extensions: Replace(hello.Extensions, new Extension(ExtensionType.SupportedVersions, ExtensionCodec.WriteUInt16(offered.Version)))) : null);

		// 8701-3.1-12: "The "version" value in a ServerHello or HelloRetryRequest".
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Covers("8701-3.1-14")]
	[Covers("8701-3.1-15")]
	[MatrixDataSource]
	public async Task KeyShareOfTheReservedGroup_IsRefusedWithIllegalParameter([Matrix(TestProtocol.Tls13, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix(false, true)] bool retry)
	{
		// A HelloRetryRequest asking for the GREASE group, or a ServerHello answering the GREASE share.
		TlsAlertDescription? alert = RefusalOfEditedHello(protocol, (offered, hello) => hello.IsHelloRetryRequest == retry
			? With(hello, extensions: Replace(hello.Extensions, new Extension(ExtensionType.KeyShare, retry ? ExtensionCodec.WriteUInt16(offered.Group) : ExtensionCodec.WriteServerKeyShare(new KeyShareEntry(offered.Group, new byte[1])))))
			: null);

		// RFC 8701, Section 3.1 requires the client to reject selection of the offered GREASE group in either server message.
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Covers("8701-3.1-15")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task EncryptedExtensionsEchoingAReservedExtension_IsRefusedWithUnsupportedExtension(TestProtocol protocol)
	{
		TlsAlertDescription? alert = RefusalOfEditedMessage(protocol, static (offered, type, body) => type is HandshakeType.EncryptedExtensions ? EncodeExtensions([.. Extension.ParseList(body.AsSpan(2)), new Extension(offered.Extension, [])]) : body);

		// 8701-3.1-15: "Any ... EncryptedExtensions ... extension in TLS 1.3".
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.UnsupportedExtension);
	}

	[Test]
	[Covers("8701-3.1-15")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task CertificateEntryWithAReservedExtension_IsRefusedWithUnsupportedExtension(TestProtocol protocol)
	{
		TlsAlertDescription? alert = RefusalOfEditedMessage(protocol, static (offered, type, body) => type is HandshakeType.Certificate ? WithFirstEntryExtension(body, new Extension(offered.Extension, [])) : body);

		// 8701-3.1-15: "Any ... Certificate extension in TLS 1.3".
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.UnsupportedExtension);
	}

	[Test]
	[Covers("8701-3.1-14")]
	[Covers("8701-3.1-15")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ServerSelectingTheReservedApplicationProtocol_IsRefusedWithIllegalParameter(TestProtocol protocol)
	{
		TlsAlertDescription? alert = RefusalOfEditedMessage(protocol, static (offered, type, body) =>
		{
			Extension answer = new(ExtensionType.ApplicationLayerProtocolNegotiation, ExtensionCodec.WriteApplicationProtocols([offered.ApplicationProtocol]));
			return type switch
			{
				HandshakeType.ServerHello when ServerHello.Parse(body) is { IsHelloRetryRequest: false } hello && hello.FindExtension(ExtensionType.ApplicationLayerProtocolNegotiation) is not null => With(hello, extensions: Replace(hello.Extensions, answer)).Encode(),
				HandshakeType.EncryptedExtensions => EncodeExtensions(Replace(Extension.ParseList(body.AsSpan(2)), answer)),
				_ => body
			};
		});

		// 8701-3.1-14 and -15 through the application_layer_protocol_negotiation extension (RFC 7301, Section 3.1).
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Covers("8701-3.1-16")]
	[Covers("8701-3.1-17")]
	[MatrixDataSource]
	public async Task ServerKeyExchangeWithAReservedValue_IsRefusedWithIllegalParameter([Matrix(TestProtocol.Tls12, TestProtocol.Dtls12)] TestProtocol protocol, [Matrix(false, true)] bool signature)
	{
		// ECParameters: named_curve (3), the group and the point, then the signature's scheme (RFC 8422, Section 5.4; RFC 5246, Section 7.4.1.4.1).
		TlsAlertDescription? alert = RefusalOfEditedMessage(protocol, (offered, type, body) =>
		{
			if (type is not HandshakeType.ServerKeyExchange)
			{
				return body;
			}

			byte[] edited = [.. body];
			ushort value = signature ? offered.SignatureScheme : offered.Group;
			int offset = signature ? 4 + body[3] : 1;
			(edited[offset], edited[offset + 1]) = ((byte)(value >> 8), (byte)value);
			return edited;
		});

		// 8701-3.1-16 and -17: the "namedcurve" value in a ServerKeyExchange, and the signature algorithm of its signature.
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Covers("8701-3.1-18")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task CertificateVerifyWithTheReservedScheme_IsRefusedWithIllegalParameter(TestProtocol protocol)
	{
		TlsAlertDescription? alert = RefusalOfEditedMessage(protocol, static (offered, type, body) => type is HandshakeType.CertificateVerify ? [(byte)(offered.SignatureScheme >> 8), (byte)offered.SignatureScheme, .. body.AsSpan(2)] : body);

		// 8701-3.1-18: "The signature algorithm in a server CertificateVerify signature in TLS 1.3".
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	private DtlsClientOptions GreasedOptions(TestProtocol protocol)
	{
		DtlsClientOptions options = ClientOptions(protocol);
		options.UseGrease = true;
		return options;
	}

	private static DtlsClientOptions GreasedPskOptions(TestProtocol protocol)
	{
		DtlsClientOptions options = PskClientOptions(protocol);
		options.ApplicationProtocols = [Coap];
		options.UseGrease = true;
		return options;
	}

	/// <summary>The GREASE values of a ClientHello, one of each kind.</summary>
	private sealed record Offered(ushort Suite, ushort Group, ushort Extension, ushort Version, ushort SignatureScheme, SslApplicationProtocol ApplicationProtocol)
	{
		public static Offered Of(ClientHello hello)
		{
			return new Offered(
				hello.CipherSuites.Single(Grease.IsReserved),
				ExtensionCodec.ParseUInt16List(hello.FindExtension(ExtensionType.SupportedGroups) ?? []).Single(Grease.IsReserved),
				hello.Extensions.First(static extension => Grease.IsReserved(extension.Type)).Type,
				hello.FindExtension(ExtensionType.SupportedVersions) is { } versions ? ExtensionCodec.ParseUInt16List(versions, lengthSize: 1).Single(Grease.IsReserved) : (ushort)0,
				ExtensionCodec.ParseUInt16List(hello.FindExtension(ExtensionType.SignatureAlgorithms) ?? []).Single(Grease.IsReserved),
				ExtensionCodec.ParseApplicationProtocols(hello.FindExtension(ExtensionType.ApplicationLayerProtocolNegotiation) ?? []).Single(static protocol => Grease.IsReserved(protocol.Protocol.Span)));
		}
	}

	/// <summary>
	/// A greased client with ALPN, and a server with the same protocol that asks for secp256r1 in 1.3 with a HelloRetryRequest, and in DTLS for no cookie.
	/// </summary>
	/// <remarks>The ServerHello of secp256r1 fits one datagram, unlike that of a hybrid, so that it can be rewritten whole.</remarks>
	private ProtocolPeers Peers(TestProtocol protocol)
	{
		DtlsClientOptions clientOptions = GreasedOptions(protocol);
		clientOptions.ApplicationProtocols = [Coap];
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.ApplicationProtocols = [Coap];
		serverOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.Secp256r1, TlsKeyExchangeGroup.X25519];
		return new ProtocolPeers(protocol, clientOptions, WithCookie(protocol, serverOptions, cookieRequired: false));
	}

	/// <summary>
	/// The alert the client refuses a ServerHello or HelloRetryRequest with once <paramref name="edit" /> rewrote it, given the GREASE values of the first ClientHello.
	/// <paramref name="edit" /> returns the rewritten message, or null to pass the message on unchanged.
	/// </summary>
	private TlsAlertDescription? RefusalOfEditedHello(TestProtocol protocol, Func<Offered, ServerHello, ServerHello?> edit)
	{
		using ProtocolPeers peers = Peers(protocol);
		return ClientRefusal(peers, (first, hello) => edit(Offered.Of(first), hello));
	}

	/// <summary>The alert the client refuses the handshake with once <paramref name="edit" /> rewrote the server's messages, given the GREASE values of the first ClientHello.</summary>
	private TlsAlertDescription? RefusalOfEditedMessage(TestProtocol protocol, Func<Offered, HandshakeType, byte[], byte[]> edit)
	{
		using ProtocolPeers peers = Peers(protocol);
		Offered? offered = null;
		peers.Client.Core.OutgoingMessageFilter = (type, body) =>
		{
			offered ??= type is HandshakeType.ClientHello ? Offered.Of(ClientHello.Parse(body, protocol.IsStream)) : null;
			return body;
		};
		peers.Server.Core.OutgoingMessageFilter = (type, body) => edit(offered ?? throw new InvalidOperationException("No ClientHello."), type, body);

		return Refusal(peers, peers.Client);
	}

	/// <summary>The key shares of a ClientHello, each as its group, by name or in hex, and the length of its key_exchange.</summary>
	private static string Describe(ClientHello hello)
	{
		List<KeyShareEntry> shares = ExtensionCodec.ParseClientKeyShares(hello.FindExtension(ExtensionType.KeyShare) ?? []);
		return string.Join(",", shares.Select(static share => $"{(Enum.IsDefined((TlsKeyExchangeGroup)share.Group) ? ((TlsKeyExchangeGroup)share.Group).ToString() : share.Group.ToString("X4"))}:{share.KeyExchange.Length}"));
	}

	/// <summary>The extensions that a second ClientHello repeats (RFC 9846, Section 4.2.2), in hex: all but key_share, cookie and pre_shared_key.</summary>
	private static string Unchanged(ClientHello hello)
	{
		return string.Join(";", hello.Extensions
			.Where(static extension => extension.Type is not ((ushort)ExtensionType.KeyShare or (ushort)ExtensionType.Cookie or (ushort)ExtensionType.PreSharedKey))
			.Select(static extension => $"{extension.Type:X4}={Convert.ToHexString(extension.Data)}"));
	}

	[Test]
	[Covers("8701-4.1-1")]
	[Covers("8701-4.1-2")]
	[Covers("8701-4.1-3")]
	[Covers("8701-4.1-4")]
	[Covers("8701-4.2-1")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task GreasedServer_SendsReservedValuesInCertificateRequestAndTickets(TestProtocol protocol)
	{
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		DtlsServerOptions serverOptions = ServerOptionsTrusting(clientCertificate, required: true);
		serverOptions.UseGrease = true;
		using ProtocolPeers peers = new(protocol, ClientOptionsWithCertificate(clientCertificate, protocol), serverOptions);
		List<(HandshakeType Type, byte[] Body)> sent = HandshakeEdits.RecordMessages(peers.Server);

		peers.Handshake();
		peers.Server.Core.RequestClientCertificate();
		peers.DeliverPending();
		List<byte[]> requests = [.. sent.Where(static message => message.Type is HandshakeType.CertificateRequest).Select(static message => message.Body)];
		List<byte[]> tickets = [.. sent.Where(static message => message.Type is HandshakeType.NewSessionTicket).Select(static message => message.Body)];

		// 8701-4.1-2 and 8701-4.1-3 cover GREASE extensions and schemes in both CertificateRequests.
		// 8701-4.1-4 permits a GREASE extension in each ticket, and 8701-4.2-1 requires the client to ignore it.
		await Assert.That(requests).Count().IsEqualTo(2);
		await Assert.That(requests).All(static body => Grease.IsReserved(RequestExtensionTypes(body)[0]) && CertificateRequestMessage.Parse13(body) is { CertificateSignatureSchemes: [var certificate, ..] } request && Grease.IsReserved(request.SignatureSchemes[0]) && Grease.IsReserved(certificate));
		await Assert.That(tickets).IsNotEmpty();
		await Assert.That(tickets).All(static ticket => TicketExtensionTypes(ticket) is [var type] && Grease.IsReserved(type));
		await Assert.That(peers.Server.GetRemoteCertificate()?.Thumbprint).IsEqualTo(clientCertificate.Thumbprint);
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task DefaultServer_SendsNoReservedValue(TestProtocol protocol)
	{
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		using ProtocolPeers peers = new(protocol, ClientOptionsWithCertificate(clientCertificate, protocol), ServerOptionsTrusting(clientCertificate, required: true));
		List<(HandshakeType Type, byte[] Body)> sent = HandshakeEdits.RecordMessages(peers.Server);

		peers.Handshake();
		byte[] body = HandshakeEdits.Single(sent, HandshakeType.CertificateRequest);
		CertificateRequestMessage request = CertificateRequestMessage.Parse13(body);
		List<byte[]> tickets = [.. sent.Where(static message => message.Type is HandshakeType.NewSessionTicket).Select(static message => message.Body)];

		await Assert.That(RequestExtensionTypes(body)).DoesNotContain(Grease.IsReserved);
		await Assert.That(request.SignatureSchemes).DoesNotContain(Grease.IsReserved);
		await Assert.That(tickets).All(static ticket => TicketExtensionTypes(ticket).Count is 0);
	}

	/// <summary>The extension types of a 1.3 CertificateRequest body, in order (RFC 9846, Section 4.4.2).</summary>
	private static List<ushort> RequestExtensionTypes(byte[] body)
	{
		BufferReader reader = new(body);
		_ = reader.ReadVector8();
		return [.. Extension.ParseList(reader.ReadVector16()).Select(static extension => extension.Type)];
	}

	/// <summary>The extension types of a 1.3 NewSessionTicket body (RFC 9846, Section 4.7.1).</summary>
	private static List<ushort> TicketExtensionTypes(byte[] body)
	{
		BufferReader reader = new(body);
		_ = reader.ReadUInt32();
		_ = reader.ReadUInt32();
		_ = reader.ReadVector8();
		_ = reader.ReadVector16();
		return [.. Extension.ParseList(reader.ReadVector16()).Select(static extension => extension.Type)];
	}

	/// <summary>A 1.3 Certificate body with <paramref name="extension" /> added to the empty extensions of its first entry (RFC 9846, Section 4.5.1).</summary>
	internal static byte[] WithFirstEntryExtension(byte[] body, Extension extension)
	{
		// certificate_request_context, the list length, then the first entry's cert_data and its extensions.
		int context = 1 + body[0];
		int certificate = context + 3 + 3 + (body[context + 3] << 16 | body[context + 4] << 8 | body[context + 5]);
		if (body[certificate] is not 0 || body[certificate + 1] is not 0)
		{
			throw new InvalidOperationException("The first entry has extensions.");
		}

		byte[] encoded = EncodeExtensions([extension]);
		int listLength = (body[context] << 16 | body[context + 1] << 8 | body[context + 2]) + encoded.Length - 2;
		byte[] edited = [.. body.AsSpan(0, certificate), .. encoded, .. body.AsSpan(certificate + 2)];
		(edited[context], edited[context + 1], edited[context + 2]) = ((byte)(listLength >> 16), (byte)(listLength >> 8), (byte)listLength);
		return edited;
	}
}
