using System.Net;
using System.Net.Security;
using Tls.Crypto;
using Tls.Protocol;
using static Tls.Tests.Conformance.ConformanceHandshake;
using static Tls.Tests.Conformance.HandshakeEdits;

namespace Tls.Tests.Conformance;

/// <summary>How a server checks the ClientHello and its extensions (RFC 9846, Sections 4.2.2 and 4.3, as RFC 9147 applies them), over TLS and DTLS.</summary>
public class Rfc9846ClientHelloTests : DtlsTestBase
{
	/// <summary>An SSL 2.0 CLIENT-HELLO (RFC 5246, Appendix E.2): a two-byte record header with the high bit set, then msg_type 1 and version 3.3.</summary>
	private static readonly byte[] Sslv2CompatibleClientHello = [0x80, 0x2e, 1, 3, 3, 0, 0x15, 0, 0, 0, 0x10, 0, 0, 0x2f, 0, 0, 0x35, 0, 0, 0x0a, 0, 0, 0xff, 0x13, 0x01, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];

	[Test]
	[Covers("9846-4.2.2-16")]
	[Arguments(TestProtocol.Tls13, new byte[] { 1 })]
	[Arguments(TestProtocol.Tls13, new byte[] { 0, 1 })]
	[Arguments(TestProtocol.Dtls13, new byte[] { 1 })]
	[Arguments(TestProtocol.Dtls13, new byte[] { 0, 1 })]
	public async Task ClientHelloOf13WithAnotherCompressionMethodList_IsRefusedWithIllegalParameter(TestProtocol protocol, byte[] methods)
	{
		// 9846-4.2.2-16: "If a TLS 1.3 ClientHello is received with any other value in this field, the server MUST abort the handshake with an "illegal_parameter" alert."
		// The field holds exactly one byte, set to zero (9846-4.2.2-15).
		byte[] sent = ConformanceHandshake.EditClientHello(protocol, FirstClientHello(protocol), hello => With(hello, compressionMethods: methods));

		await Assert.That(ServerAnswer(protocol, sent).Alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Covers("8701-3.2-2")]
	[Covers("8701-3.2-3")]
	[Covers("9846-4.2.2-18")]
	[Covers("9846-4.3.10-6")]
	[Covers("9846-4.3.10-11")]
	[Covers("9846-4.5.1.1-2")]
	[Covers("9846-4.5.1.1-4")]
	[Covers("9846-9.3-5")]
	[Covers("9846-E.5-12")]
	[Covers("9846-F.5-3")]
	[Arguments(TestProtocol.Tls13, (ushort)0x1234)]
	[Arguments(TestProtocol.Tls12, (ushort)0x1234)]
	[Arguments(TestProtocol.Tls13, (ushort)17)]
	[Arguments(TestProtocol.Tls13, (ushort)42)]
	[Arguments(TestProtocol.Tls12, (ushort)4)]
	[Arguments(TestProtocol.Dtls13, (ushort)0x1234)]
	[Arguments(TestProtocol.Dtls12, (ushort)0x1234)]
	[Arguments(TestProtocol.Dtls13, (ushort)17)]
	[Arguments(TestProtocol.Dtls13, (ushort)42)]
	[Arguments(TestProtocol.Dtls12, (ushort)4)]
	public async Task UnrecognizedClientHelloExtension_IsIgnored(TestProtocol protocol, ushort type)
	{
		// An unassigned type, status_request_v2 (17), early_data (42) and truncated_hmac (4), none of which this library implements.
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptions());
		peers.Client.Core.OutgoingMessageFilter = ConformanceHandshake.EditClientHelloExtensions(extensions => Insert(extensions, new Extension(type, [0, 1, 2])), protocol.IsStream);
		List<(HandshakeType Type, byte[] Body)> sent = RecordMessages(peers.Server);

		peers.Handshake();
		List<Extension> answered = [.. ServerHello.Parse(Single(sent, HandshakeType.ServerHello)).Extensions, .. protocol.Versions is DtlsProtocols.Dtls13 ? ParseEncryptedExtensions(Single(sent, HandshakeType.EncryptedExtensions)) : []];

		// 9846-4.2.2-18: "Servers MUST ignore unrecognized extensions."
		// 9846-4.5.1.1-2 and -4: TLS 1.3 servers process a ClientHello with status_request_v2 and do not act upon it.
		// 9846-4.3.10-6 and -11: a server that ignores early_data does not answer it.
		// 9846-E.5-12: implementations do not use the truncated HMAC extension.
		await Assert.That(peers.Server.NegotiatedProtocol).IsEqualTo(protocol);
		await Assert.That(answered).DoesNotContain(extension => extension.Type == type);
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("5246-7.4.1.2-12")]
	[Covers("5246-7.4.1.2-13")]
	[Covers("9846-4.2.2-19")]
	[Covers("9846-4.2.2-20")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task ClientHelloOf12WithDataAfterTheExtensions_IsRefusedWithDecodeError(TestProtocol protocol)
	{
		byte[] sent = ConformanceHandshake.EditClientHelloBody(protocol, FirstClientHello(protocol), static body => [.. body, 0]);

		(TlsAlertDescription? alert, List<byte[]> answer) = ServerAnswer(protocol, sent);

		// 9846-4.2.2-19 and -20: a server negotiating a version before TLS 1.3 checks that a valid extensions block has no data following, and otherwise aborts with "decode_error".
		// 5246-7.4.1.2-12 and -13: the amount of data matches no ClientHello format, so the server sends a "decode_error" alert whose level is fatal (2).
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.DecodeError);
		await AssertFatalAlert(protocol, answer, TlsAlertDescription.DecodeError);
	}

	[Test]
	[Covers("9846-4.2.2-19")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task ClientHelloOf12WithoutAnExtensionsBlock_DecodesAsOneWithNoExtensions(TestProtocol protocol)
	{
		// The empty extensions block takes its two length bytes, so without them nothing follows legacy_compression_methods.
		byte[] sent = ConformanceHandshake.EditClientHelloBody(protocol, FirstClientHello(protocol), body =>
		{
			ClientHello hello = ClientHello.Parse(body, protocol.IsStream);
			byte[] encoded = With(hello, extensions: []).Encode();
			return encoded.AsSpan(0, encoded.Length - 2).ToArray();
		});

		// 9846-4.2.2-19: "the message either contains no data after legacy_compression_methods or ..."; such a ClientHello lacks extended_master_secret, which this server requires (RFC 7627, Section 5.2), so it fails, but not as decode_error.
		await Assert.That(ServerAnswer(protocol, sent).Alert).IsEqualTo(TlsAlertDescription.HandshakeFailure);
	}

	[Test]
	[Covers("9846-4.3-10")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task DuplicateClientHelloExtension_IsRefused(TestProtocol protocol)
	{
		Extension unknown = new(0x1234, [1]);
		byte[] sent = ConformanceHandshake.EditClientHello(protocol, FirstClientHello(protocol), hello => With(hello, extensions: Insert(Insert(hello.Extensions, unknown), unknown)));

		// 9846-4.3-10: "There MUST NOT be more than one extension of the same type in a given extension block."
		// The RFC names no alert.
		await Assert.That(ServerAnswer(protocol, sent).Alert).IsNotNull();
	}

	[Test]
	[Covers("8701-3.2-1")]
	[Covers("8701-3.2-2")]
	[Covers("8701-3.2-3")]
	[Covers("9846-4.3.1-8")]
	[Covers("9846-9.3-5")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task SupportedVersionsWithUnknownVersions_Negotiates13(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptions());
		// A version after 1.3 ({3, 5} in TLS, {254, 251} in DTLS) and a GREASE value (RFC 8701) ahead of the two this library knows.
		ushort later = protocol.IsStream ? (ushort)0x0305 : (ushort)0xfefb;
		byte[] versions = ExtensionCodec.WriteUInt16List([later, 0x1a1a, ProtocolVersion.Version13(protocol.IsStream), ProtocolVersion.Version12(protocol.IsStream)], lengthSize: 1);
		peers.Client.Core.OutgoingMessageFilter = ConformanceHandshake.EditClientHelloExtensions(extensions => Replace(extensions, new Extension(ExtensionType.SupportedVersions, versions)), protocol.IsStream);

		peers.Handshake();

		// 9846-4.3.1-8: servers "MUST ignore any unknown versions that are present in that extension".
		await Assert.That(peers.Server.NegotiatedProtocol).IsEqualTo(protocol.WithVersions(DtlsProtocols.Dtls13));
	}

	[Test]
	[Covers("9846-4.3.1-10")]
	[Covers("9846-4.3.1-12")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task SupportedVersionsWithout13_Negotiates12(TestProtocol protocol)
	{
		byte[] versions = ExtensionCodec.WriteUInt16List([ProtocolVersion.Version12(protocol.IsStream)], lengthSize: 1);
		byte[] sent = ConformanceHandshake.EditClientHello(protocol, FirstClientHello(protocol), hello => With(hello, extensions: Replace(hello.Extensions, new Extension(ExtensionType.SupportedVersions, versions))));

		(TlsAlertDescription? alert, List<byte[]> answer) = ServerAnswer(protocol, sent);
		ServerHello hello = ConformanceHandshake.ReadServerHello(protocol, answer[0]) ?? throw new InvalidOperationException("No ServerHello.");

		// 9846-4.3.1-10: "Servers MUST be prepared to receive ClientHellos that include this extension but do not include 0x0304 in the list of versions."
		// The server negotiates 1.2, whose ServerHello goes without supported_versions: a server that negotiates a version before TLS 1.3 "MUST NOT send the "supported_versions" extension" (9846-4.3.1-12).
		await Assert.That(alert).IsNull();
		await Assert.That(CipherSuiteInfo.Find(hello.CipherSuite)?.Protocol).IsEqualTo(Versions.V12);
		await Assert.That(hello.FindExtension(ExtensionType.SupportedVersions)).IsNull();
	}

	[Test]
	[Covers("9846-4.2.2-7")]
	[Covers("9846-4.3.1-4")]
	[Covers("9846-E.2-3")]
	[Covers("9846-E.5-9")]
	[MatrixDataSource]
	public async Task ClientHelloWhoseLegacyVersionIsNot12_GetsProtocolVersionFromVerifyClientHello(
		[Matrix(ProtocolVersion.Dtls10, ProtocolVersion.Dtls13, (ushort)0xFE00, ProtocolVersion.Tls12)] ushort version,
		[Matrix] bool withSupportedVersions)
	{
		// A client of both versions, which offers them in supported_versions, or of DTLS 1.2 alone, which sends no supported_versions, whose ClientHello says DTLS 1.0, a version numerically below DTLS 1.2 and so later, or TLS 1.2 in legacy_version.
		using DtlsConfiguration serverContext = ServerContext();
		using DtlsEngine client = ClientEngine(withSupportedVersions ? AllProtocols : DtlsProtocols.Dtls12);
		client.Core.OutgoingMessageFilter = (message, body) => message is HandshakeType.ClientHello ? HandshakeEdits.With(ClientHello.Parse(body), version: version).Encode() : body;
		client.Handshake([], out _);
		byte[] datagram = SessionPump.Drain(client).Single();
		byte[] response = new byte[1500];

		DtlsClientHelloStatus status = serverContext.VerifyClientHello(datagram, new IPEndPoint(IPAddress.Loopback, 5684).Serialize(), response, out int written);
		TlsException? failure = await Assert.That(() => client.Handshake(response.AsSpan(0, written).ToArray(), out _)).Throws<TlsException>();

		// DTLS rejects this legacy_version with protocol_version before any cookie exchange, with or without supported_versions (9846-4.2.2-7 and 9846-E.5-9).
		// Without supported_versions, erratum 9040 to 9846-E.2-3 requires legacy_version 1.2.
		// 9846-4.3.1-4 allows rejection of a later version.
		await Assert.That(ReadClientHello(datagram).FindExtension(ExtensionType.SupportedVersions) is not null).IsEqualTo(withSupportedVersions);
		await Assert.That(status).IsEqualTo(DtlsClientHelloStatus.Rejected);
		await Assert.That(ConformanceHandshake.PlaintextMessages([response[..written]])).IsEmpty();
		await Assert.That(failure?.Alert).IsEqualTo(TlsAlertDescription.ProtocolVersion);
	}

	[Test]
	[Covers("9846-4.2.1-1")]
	public async Task NoGroupInCommon_IsRefusedWithHandshakeFailure()
	{
		DtlsClientOptions clientOptions = ClientOptions(DtlsProtocols.Dtls13);
		clientOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.Secp256r1, TlsKeyExchangeGroup.Secp384r1];
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.X25519, TlsKeyExchangeGroup.X25519MLKEM768];
		using DtlsEngine client = ClientEngine(clientOptions);
		using DtlsEngine server = ServerEngine(serverOptions);

		TlsAlertDescription? alert = ConformanceHandshake.Refusal(new SessionPump(client, server), server);
		WireRecord sent = SessionPump.Drain(server).SelectMany(static datagram => WireRecord.Split(datagram)).Single();

		// 9846-4.2.1-1: "If there is no overlap between the received "supported_groups" and the groups supported by the server, then the server MUST abort the handshake with a "handshake_failure" or an "insufficient_security" alert", here the former, rather than ask for a group in a HelloRetryRequest.
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.HandshakeFailure);
		await Assert.That(sent.FirstByte).IsEqualTo((byte)ContentType.Alert);
		await Assert.That(sent.Payload).IsSequenceEqualTo([(byte)2, (byte)TlsAlertDescription.HandshakeFailure]);
	}

	[Test]
	[Covers("9846-4.2.2-13")]
	[Covers("9846-9.3-5")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task CipherSuitesA13ServerDoesNotUse_AreIgnored(TestProtocol protocol)
	{
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.CipherSuites = [TlsCipherSuite.TLS_AES_128_GCM_SHA256, TlsCipherSuite.TLS_AES_256_GCM_SHA384];
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.CipherSuites = [TlsCipherSuite.TLS_AES_256_GCM_SHA384];
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		// Ahead of the client's own: a GREASE value (RFC 8701), an unassigned value and a 1.2 suite that the server knows; then TLS_AES_128_GCM_SHA256, which the server does not wish to use.
		peers.Client.Core.OutgoingMessageFilter = ConformanceHandshake.EditClientHello(static hello => HandshakeEdits.With(hello, cipherSuites: [0x0A0A, 0x1234, (ushort)TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, .. hello.CipherSuites]), protocol.IsStream);

		peers.Handshake();

		// 9846-4.2.2-13: "If the list contains cipher suites that the server does not recognize, support, or wish to use, the server MUST ignore those cipher suites and process the remaining ones as usual."
		await Assert.That(peers.Server.NegotiatedProtocol).IsEqualTo(protocol);
		await Assert.That(peers.Server.NegotiatedCipherSuite).IsEqualTo(TlsCipherSuite.TLS_AES_256_GCM_SHA384);
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("9846-4.2.2-13")]
	[Covers("9846-9.3-5")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls13)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task UnknownCipherSuitesGroupsAndSignatureSchemes_AreIgnored(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptions());
		// A GREASE value (RFC 8701) and a value this library does not know ahead of each list: cipher suites, supported_groups (a private-use group) and signature_algorithms (a private-use scheme); in 1.3 also a key share in the GREASE group, ahead of the client's own as the groups are.
		peers.Client.Core.OutgoingMessageFilter = ConformanceHandshake.EditClientHello(AddUnknownValues, protocol.IsStream);

		peers.Handshake();

		// 9846-9.3-5: "A server receiving a ClientHello MUST correctly ignore all unrecognized cipher suites, extensions, and other parameters."
		await Assert.That(peers.Server.NegotiatedProtocol).IsEqualTo(protocol);
		await Assert.That(Enum.IsDefined(peers.Server.NegotiatedCipherSuite)).IsTrue();
		await Assert.That(peers.Server.Core.KeyExchangeGroup is { } group && Enum.IsDefined(group)).IsTrue();
		await AssertRoundTripAsync(peers);

		static ClientHello AddUnknownValues(ClientHello hello)
		{
			List<Extension> extensions = hello.Extensions;
			extensions = Replace(extensions, Prepend(extensions, ExtensionType.SupportedGroups, 0x0A0A, 0xFE00));
			extensions = Replace(extensions, Prepend(extensions, ExtensionType.SignatureAlgorithms, 0x0A0A, 0xFE00));
			if (hello.FindExtension(ExtensionType.KeyShare) is { } shares)
			{
				extensions = Replace(extensions, new Extension(ExtensionType.KeyShare, ExtensionCodec.WriteClientKeyShares([new KeyShareEntry(0x0A0A, new byte[1]), .. ExtensionCodec.ParseClientKeyShares(shares)])));
			}

			return HandshakeEdits.With(hello, extensions: extensions, cipherSuites: [0x0A0A, 0x1234, .. hello.CipherSuites]);
		}

		static Extension Prepend(List<Extension> extensions, ExtensionType type, params ushort[] values)
		{
			byte[] data = extensions.Single(extension => extension.Type == (ushort)type).Data;
			return new Extension(type, ExtensionCodec.WriteUInt16List([.. values, .. ExtensionCodec.ParseUInt16List(data)]));
		}
	}

	[Test]
	[Covers("9846-4.2.2-3")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ProtectedClientHelloAfterTheHandshake_IsRefusedWithUnexpectedMessage(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptions());
		peers.Handshake();
		byte[] hello = ConformanceHandshake.ClientHelloIn(protocol, [FirstClientHello(protocol)]).Encode();

		// A ClientHello under the application keys, in DTLS with the next message_seq, so that it is no retransmission.
		peers.Client.Core.SendPostHandshakeMessage(HandshakeType.ClientHello, hello);
		TlsAlertDescription? alert = Refusal(peers.DeliverPending);
		TlsException? received = await Assert.That(peers.DeliverPending).Throws<TlsException>();

		// 9846-4.2.2-3: "if a server has negotiated TLS 1.3 and receives a ClientHello at any other time, it MUST terminate the connection with an "unexpected_message" alert."
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.UnexpectedMessage);
		await Assert.That(received?.Error).IsEqualTo(TlsError.AlertReceived);
		await Assert.That(received?.Alert).IsEqualTo(TlsAlertDescription.UnexpectedMessage);
	}

	[Test]
	[Covers("9147-5-1")]
	[Covers("9147-5-C1")]
	public async Task Dtls13ServerHello_DoesNotEchoTheSessionId()
	{
		byte[] datagram = EditClientHello(FirstClientHello(TestProtocol.Dtls13), static hello => With(hello, sessionId: [.. Enumerable.Range(1, 32).Select(static value => (byte)value)]));

		(TlsAlertDescription? alert, List<byte[]> answer) = ServerAnswer(TestProtocol.Dtls13, datagram);

		// 9147-5-1: "DTLS servers MUST NOT echo the "legacy_session_id" value from the client".
		await Assert.That(alert).IsNull();
		await Assert.That(ReadServerHello(answer[0])?.SessionId).IsEmpty();
	}

	[Test]
	[Covers("9846-4.3.8-19")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ServerKeyShare_IsInAGroupTheClientSupports(TestProtocol protocol)
	{
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.Secp256r1, TlsKeyExchangeGroup.Secp384r1];
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.X25519, TlsKeyExchangeGroup.Secp384r1, TlsKeyExchangeGroup.Secp256r1];
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		List<(HandshakeType Type, byte[] Body)> sent = RecordMessages(peers.Server);

		peers.Handshake();
		// The stateless HelloRetryRequest bypasses the message filter and goes out first.
		ServerHello retry = ConformanceHandshake.ReadServerHello(protocol, peers.ServerSent[0]) ?? throw new InvalidOperationException("No HelloRetryRequest.");
		ServerHello hello = ServerHello.Parse(Single(sent, HandshakeType.ServerHello));

		// 9846-4.3.8-19: "Servers MUST NOT send a KeyShareEntry for any group not indicated in the client's "supported_groups" extension".
		// The server prefers x25519, which the client does not list, so it asks for secp384r1 and answers in it.
		await Assert.That(retry.IsHelloRetryRequest).IsTrue();
		await Assert.That(ExtensionCodec.ParseUInt16(retry.FindExtension(ExtensionType.KeyShare) ?? [])).IsEqualTo((ushort)TlsKeyExchangeGroup.Secp384r1);
		await Assert.That(ExtensionCodec.ParseServerKeyShare(hello.FindExtension(ExtensionType.KeyShare) ?? []).Group).IsEqualTo((ushort)TlsKeyExchangeGroup.Secp384r1);
	}

	[Test]
	[Covers("9846-4.3.8-13")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ClientKeyShareUsedForTwoConnections_IsAccepted(TestProtocol protocol)
	{
		byte[] sent = FirstClientHello(protocol);

		// 9846-4.3.8-13: "receiving implementations MUST permit reuse by the peer in order to prevent interoperability issues."
		(TlsAlertDescription? firstAlert, List<byte[]> first) = ServerAnswer(protocol, sent);
		(TlsAlertDescription? secondAlert, List<byte[]> second) = ServerAnswer(protocol, sent);

		await Assert.That(firstAlert).IsNull();
		await Assert.That(secondAlert).IsNull();
		await Assert.That(ConformanceHandshake.ReadServerHello(protocol, first[0])?.FindExtension(ExtensionType.KeyShare)).IsNotNull();
		await Assert.That(ConformanceHandshake.ReadServerHello(protocol, second[0])?.FindExtension(ExtensionType.KeyShare)).IsNotNull();
	}

	[Test]
	[Covers("9846-4.3.11-9")]
	[Covers("9846-4.3.11-10")]
	[MatrixDataSource]
	public async Task ClientHelloWithAnInvalidBinder_IsRefusedWithDecryptError([Matrix(TestProtocol.Tls13, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix] bool ticket)
	{
		using TlsConfigurationBase clientConfiguration = ProtocolPeers.CreateClientConfiguration(protocol, ticket ? ClientOptions(protocol) : PskClientOptions(protocol));
		using TlsConfigurationBase serverConfiguration = ProtocolPeers.CreateServerConfiguration(protocol, ticket ? ServerOptions() : PskServerOptions());
		if (ticket)
		{
			using ProtocolPeers first = new(protocol, clientConfiguration, serverConfiguration);
			first.Handshake();
		}

		using ProtocolPeers peers = new(protocol, clientConfiguration, serverConfiguration);
		// The binder ends the ClientHello, as pre_shared_key is its last extension.
		peers.Client.Core.OutgoingMessageFilter = static (message, body) => message is HandshakeType.ClientHello ? [.. body.AsSpan(0, body.Length - 1), (byte)(body[^1] ^ 1)] : body;

		TlsAlertDescription? alert = Refusal(peers.Handshake);

		// 9846-4.3.11-9 and -10: the server validates the binder before accepting the PSK and aborts when it does not validate, with "decrypt_error" for a PSK binder (Section 6.2).
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.DecryptError);
	}

	[Test]
	[Covers("9846-4.3.11-10")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task PskIdentityWithoutABinder_IsRefused(TestProtocol protocol)
	{
		PskIdentity[] identities = [new("device-1"u8.ToArray(), 0), new("device-2"u8.ToArray(), 0)];
		Extension preSharedKey = ExtensionCodec.CreateClientPreSharedKey(identities, [32]) ?? throw new InvalidOperationException();
		byte[] sent = ConformanceHandshake.EditClientHello(protocol, FirstClientHello(protocol, psk: true), hello => With(hello, extensions: Replace(hello.Extensions, preSharedKey)));

		// 9846-4.3.11-10: "If this value is not present or does not validate, the server MUST abort the handshake."
		await Assert.That(ServerAnswer(protocol, sent, psk: true).Alert).IsNotNull();
	}

	[Test]
	[Covers("9846-4.3.11-11")]
	[Covers("9846-4.3.11-12")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task OnlyTheBinderOfTheSelectedPsk_IsValidated(TestProtocol protocol)
	{
		// The external PSK first, with its binder, then an identity whose binder is zeros.
		PskIdentity[] identities = [new("device-1"u8.ToArray(), 0), new("device-2"u8.ToArray(), 0)];

		using ProtocolPeers peers = HandshakeWithEditedPsk(protocol, body => RebindExternalPsk(body, identities, PskKey, protocol.IsStream));

		// 9846-4.3.11-11 and -12: servers "SHOULD NOT attempt to validate multiple binders"; "they SHOULD select a single PSK and validate solely the binder that corresponds to that PSK."
		await Assert.That(peers.Server.GetRemoteCertificate()).IsNull();
		await Assert.That(peers.Client.GetRemoteCertificate()).IsNull();
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("9846-4.3.11-6")]
	[Covers("9846-4.3.11-12")]
	[MatrixDataSource]
	public async Task UnknownIdentityBeforeAKnownOne_IsIgnored([Matrix(TestProtocol.Tls13, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix] bool certificate)
	{
		// A client in the middle of a rotation of its PSK offers the identity that the server no longer knows, then the one it knows, bound with its key.
		PskIdentity[] identities = [new("rotated-out"u8.ToArray(), 0), new("device-1"u8.ToArray(), 0)];

		(int? selected, TlsAlertDescription? alert, List<string> asked) = AnswerToEditedPsk(protocol, certificate, body => RebindPsk(body, identities, 1, PskKey, PskKind.External, HashKind.Sha256, protocol.IsStream));

		// 9846-4.3.11-6: "Any unknown PSKs ... SHOULD simply be ignored", so the server goes on to the next identity rather than fail, or fall back to its certificate, and takes the PSK it knows.
		await Assert.That(alert).IsNull();
		await Assert.That(asked).IsSequenceEqualTo(["rotated-out", "device-1"]);
		await Assert.That(selected).IsEqualTo(1);
	}

	[Test]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task PskIdentity_OfSeveralOffered_IsTheOneThatTheServerTook(TestProtocol protocol)
	{
		PskIdentity[] identities = [new("rotated-out"u8.ToArray(), 0), new("device-1"u8.ToArray(), 0)];
		int? selected = null;

		// The library's client knows of the one identity that it is configured with, so the ServerHello names that one to it.
		using ProtocolPeers peers = HandshakeWithEditedPsk(protocol, body => RebindPsk(body, identities, 1, PskKey, PskKind.External, HashKind.Sha256, protocol.IsStream), hello =>
		{
			selected = ExtensionCodec.ParseUInt16(hello.FindExtension(ExtensionType.PreSharedKey) ?? []);
			return With(hello, extensions: Replace(hello.Extensions, new Extension(ExtensionType.PreSharedKey, [0, 0])));
		});

		await Assert.That(selected).IsEqualTo(1);
		await Assert.That(peers.Server.PskIdentity ?? default).IsSequenceEqualTo("device-1"u8.ToArray());
	}

	[Test]
	[Covers("9846-4.3.11-10")]
	[Covers("9846-4.3.11-11")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task KnownIdentityAfterAnUnknownOne_WithAWrongBinder_IsRefusedWithDecryptError(TestProtocol protocol)
	{
		PskIdentity[] identities = [new("rotated-out"u8.ToArray(), 0), new("device-1"u8.ToArray(), 0)];

		(int? selected, TlsAlertDescription? alert, List<string> asked) = AnswerToEditedPsk(protocol, certificate: true, body => RebindPsk(body, identities, 1, "not the key of device-1 at all!!"u8, PskKind.External, HashKind.Sha256, protocol.IsStream));

		// 9846-4.3.11-10: the binder of the PSK the server selected does not validate, so it aborts, rather than fall back to its certificate.
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.DecryptError);
		await Assert.That(asked).IsSequenceEqualTo(["rotated-out", "device-1"]);
		await Assert.That(selected).IsNull();
	}

	[Test]
	[Covers("9846-4.3.11-6")]
	[MatrixDataSource]
	public async Task KnownIdentityAfterTheEightConsidered_IsIgnored([Matrix(TestProtocol.Tls13, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix] bool certificate)
	{
		// Eight unknown identities, then the known one, bound with its key.
		// Each identity that the server considers may cost a call of its resolver, so it considers the first eight alone and ignores the others, as unknown PSKs: one with PSKs alone refuses the handshake, one with a certificate falls back to it.
		PskIdentity[] identities = [.. Enumerable.Range(0, 8).Select(static index => new PskIdentity(System.Text.Encoding.ASCII.GetBytes($"stranger-{index}"), 0)), new("device-1"u8.ToArray(), 0)];

		(int? selected, TlsAlertDescription? alert, List<string> asked) = AnswerToEditedPsk(protocol, certificate, body => RebindPsk(body, identities, 8, PskKey, PskKind.External, HashKind.Sha256, protocol.IsStream));

		await Assert.That(asked).IsSequenceEqualTo(Enumerable.Range(0, 8).Select(static index => $"stranger-{index}"));
		await Assert.That(alert).IsEqualTo(certificate ? null : TlsAlertDescription.DecryptError);
		await Assert.That(selected).IsNull();
	}

	[Test]
	[Covers("9846-4.3.11-2")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ExternalPskObfuscatedTicketAge_IsIgnored(TestProtocol protocol)
	{
		PskIdentity[] identities = [new("device-1"u8.ToArray(), 0x12345678)];

		using ProtocolPeers peers = HandshakeWithEditedPsk(protocol, body => RebindExternalPsk(body, identities, PskKey, protocol.IsStream));

		// 9846-4.3.11-2: for identities established externally, "servers MUST ignore the value".
		await Assert.That(peers.Server.GetRemoteCertificate()).IsNull();
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("9846-4.3.11-8")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task ExternalPsk_LeadsTheServerToASuiteWithItsHash(TestProtocol protocol)
	{
		DtlsServerOptions serverOptions = PskServerOptions();
		// The server would take the SHA-384 suite for a certificate handshake.
		serverOptions.CipherSuites = [TlsCipherSuite.TLS_AES_256_GCM_SHA384, TlsCipherSuite.TLS_AES_128_GCM_SHA256];
		using ProtocolPeers peers = new(protocol, PskClientOptions(protocol), serverOptions);

		peers.Handshake();

		// 9846-4.3.11-8: "client-provided, externally established PSKs SHOULD influence cipher suite selection."
		// The PSK's hash is SHA-256.
		await Assert.That(peers.Server.NegotiatedCipherSuite).IsEqualTo(TlsCipherSuite.TLS_AES_128_GCM_SHA256);
		await Assert.That(peers.Server.GetRemoteCertificate()).IsNull();
	}

	[Test]
	[Covers("9846-E.5-6")]
	[Covers("9846-E.5-7")]
	public async Task Sslv2CompatibleClientHello_GetsNoAnswer()
	{
		using DtlsConfiguration context = DtlsConfiguration.CreateServer(ServerOptions());
		using DtlsEngine server = new(context);

		TlsAlertDescription? alert = Refusal(() => server.Handshake(Sslv2CompatibleClientHello, out _));
		DtlsClientHelloStatus status = context.VerifyClientHello(Sslv2CompatibleClientHello, new IPEndPoint(IPAddress.Loopback, 5684).Serialize(), new byte[512], out int written);

		// 9846-E.5-6 and -7: TLS 1.3 is never negotiated with an SSL 2.0 compatible CLIENT-HELLO, and accepting one for older versions is NOT RECOMMENDED; DTLS has no such format, so the datagram is dropped as one that is not DTLS (RFC 9147, Section 4.5.2).
		await Assert.That(alert).IsNull();
		await Assert.That(server.HasPendingOutput).IsFalse();
		await Assert.That(status).IsEqualTo(DtlsClientHelloStatus.Invalid);
		await Assert.That(written).IsEqualTo(0);
	}

	[Test]
	[Covers("9846-E.5-6")]
	[Covers("9846-E.5-7")]
	[Arguments(TestProtocol.Tls)]
	public async Task Sslv2CompatibleClientHelloOverTls_IsRefused(TestProtocol protocol)
	{
		(TlsAlertDescription? alert, List<byte[]> answer) = ServerAnswer(protocol, Sslv2CompatibleClientHello);

		// 9846-E.5-6 and -7: TLS 1.3 is never negotiated with an SSL 2.0 compatible CLIENT-HELLO, and accepting one for older versions is NOT RECOMMENDED; a TLS server reads its first byte as a content type that TLS does not have, and ends the connection (RFC 9846, Section 5) with no ServerHello.
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.UnexpectedMessage);
		await Assert.That(ConformanceHandshake.PlaintextMessages(protocol, answer)).IsEmpty();
	}

	/// <summary>
	/// Hands the first ClientHello of a PSK client of <paramref name="protocol" />, its pre_shared_key rewritten by <paramref name="edit" />, to a server of <see cref="ProtocolTestBase.PskServerOptions" />, with <see cref="ProtocolTestBase.Cert" /> when <paramref name="certificate" /> says so, that needs no cookie; returns the PSK that its ServerHello selects, or null for none, the alert it refuses the ClientHello with, and the identities that its resolver was asked for, in order.
	/// </summary>
	private (int? Selected, TlsAlertDescription? Alert, List<string> Asked) AnswerToEditedPsk(TestProtocol protocol, bool certificate, Func<byte[], byte[]> edit)
	{
		DtlsClientOptions clientOptions = PskClientOptions(protocol);
		clientOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.Secp256r1];
		List<string> asked = [];
		DtlsServerOptions serverOptions = WithCookie(protocol, PskServerOptions(), cookieRequired: false);
		TlsPskKeyResolver resolve = serverOptions.PskKeyResolver ?? throw new InvalidOperationException("No PSK resolver.");
		serverOptions.PskKeyResolver = (identity, cancellationToken) =>
		{
			asked.Add(System.Text.Encoding.ASCII.GetString(identity.Span));
			return resolve(identity, cancellationToken);
		};
		serverOptions.ServerCertificateContexts = certificate ? ServerOptions().ServerCertificateContexts : null;
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		peers.Client.Core.OutgoingMessageFilter = (message, body) => message is HandshakeType.ClientHello ? edit(body) : body;
		List<byte[]> flight = peers.Start();
		List<byte[]> answer = [];
		TlsAlertDescription? alert = Refusal(() => answer = peers.DeliverTo(peers.Server, flight));
		ServerHello? hello = answer.Count is 0 ? null : ReadServerHello(protocol, answer[0]);
		return (hello?.FindExtension(ExtensionType.PreSharedKey) is { } selected ? ExtensionCodec.ParseUInt16(selected) : null, alert, asked);
	}

	/// <summary>Completes a 1.3 external PSK handshake in one round trip, with <paramref name="edit" /> applied to the ClientHello body, and <paramref name="editServerHello" /> to the ServerHello when given.</summary>
	private static ProtocolPeers HandshakeWithEditedPsk(TestProtocol protocol, Func<byte[], byte[]> edit, Func<ServerHello, ServerHello>? editServerHello = null)
	{
		DtlsClientOptions clientOptions = PskClientOptions(protocol);
		clientOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.Secp256r1];
		DtlsServerOptions serverOptions = PskServerOptions();
		// Disabling the DTLS cookie exchange keeps HelloRetryRequest out of the binder transcript.
		if (!protocol.IsStream)
		{
			serverOptions.CookieRequired = false;
		}

		ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		try
		{
			peers.Client.Core.OutgoingMessageFilter = (message, body) => message is HandshakeType.ClientHello ? edit(body) : body;
			peers.Server.Core.OutgoingMessageFilter = editServerHello is null ? null : EditServerHello(editServerHello);
			peers.Handshake();
			return peers;
		}
		catch
		{
			peers.Dispose();
			throw;
		}
	}

	/// <summary>The first flight of a client of <paramref name="protocol" />, with a P-256 share so that it fits in one record.</summary>
	private byte[] FirstClientHello(TestProtocol protocol, bool psk = false)
	{
		DtlsClientOptions options = ClientOptions(protocol);
		options.KeyExchangeGroups = [TlsKeyExchangeGroup.Secp256r1, TlsKeyExchangeGroup.Secp384r1];
		if (psk)
		{
			options.PskIdentity = "device-1"u8.ToArray();
			options.PskKey = PskKey;
		}

		return ProtocolPeers.FirstFlight(protocol, options).Single();
	}

	/// <summary>Hands a ClientHello to a server of <paramref name="protocol" /> that needs no cookie, and returns the alert it refuses the ClientHello with and what it sends.</summary>
	private (TlsAlertDescription? Alert, List<byte[]> Answer) ServerAnswer(TestProtocol protocol, byte[] sent, bool psk = false)
	{
		DtlsServerOptions options = ServerOptions();
		if (!protocol.IsStream)
		{
			options.CookieRequired = false;
		}

		if (psk)
		{
			options.PskKeyResolver = PskServerOptions().PskKeyResolver;
		}

		using TlsConfigurationBase configuration = ProtocolPeers.CreateServerConfiguration(protocol, options);
		if (configuration is TlsConfiguration tls)
		{
			using TlsEngine tlsServer = new(tls);
			TlsAlertDescription? tlsAlert = Refusal(() => tlsServer.Handshake(sent, out _));
			return (tlsAlert, [TlsWire.Drain(tlsServer)]);
		}

		using DtlsEngine server = new((DtlsConfiguration)configuration);
		TlsAlertDescription? alert = Refusal(() => server.Handshake(sent, out _));
		return (alert, SessionPump.Drain(server));
	}
}
