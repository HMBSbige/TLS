using System.Net.Security;
using Tls.Engine;
using Tls.Protocol;
using Tls.Records;
using static Tls.Tests.Conformance.ConformanceHandshake;
using static Tls.Tests.Conformance.HandshakeEdits;

namespace Tls.Tests.Conformance;

/// <summary>How a client checks the ServerHello and HelloRetryRequest (RFC 9846, Sections 4.2.3, 4.2.4 and 4.3, as RFC 9147 applies them), over TLS and DTLS.</summary>
public class Rfc9846ServerHelloTests : DtlsTestBase
{
	[Test]
	[Covers("8701-3.1-13")]
	[Covers("9846-4.2.3-7")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ServerHelloWithAnUnofferedSuite_IsRefusedWithIllegalParameter(TestProtocol protocol)
	{
		DtlsClientOptions options = ClientOptions(protocol);
		options.CipherSuites = [TlsCipherSuite.TLS_AES_128_GCM_SHA256];

		TlsAlertDescription? alert = ClientRefusal(protocol, WithP256(options), WithoutCookie(protocol, ServerOptions()), static hello => With(hello, cipherSuite: (ushort)TlsCipherSuite.TLS_AES_256_GCM_SHA384));

		// 9846-4.2.3-7: "A client which receives a cipher suite that was not offered MUST abort the handshake with an "illegal_parameter" alert."
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Covers("9846-4.2.3-9")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ServerHelloOf13WithACompressionMethod_IsRefusedWithIllegalParameter(TestProtocol protocol)
	{
		TlsAlertDescription? alert = ClientRefusal(protocol, WithP256(ClientOptions(protocol)), ServerOptions(), static hello => hello.IsHelloRetryRequest ? null : With(hello, compression: 1));

		// 9846-4.2.3-9: "If a TLS 1.3 ServerHello is received with any other value in this field, the client MUST abort the handshake with an "illegal_parameter" alert."
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Covers("9147-5-1")]
	public async Task Dtls13ServerHelloEchoingASessionId_IsRefusedWithIllegalParameter()
	{
		TlsAlertDescription? alert = ClientRefusal(TestProtocol.Dtls13, WithP256(ClientOptions(DtlsProtocols.Dtls13)), ServerOptions(), static hello => hello.IsHelloRetryRequest ? null : With(hello, sessionId: [1, 2, 3, 4]));

		// 9147-5-1: DTLS servers "MUST NOT echo the "legacy_session_id" value from the client", and the client sent none to echo.
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Covers("9147-5-1")]
	public async Task Dtls13HelloRetryRequestEchoingASessionId_IsRefusedWithIllegalParameter()
	{
		TlsAlertDescription? alert = ClientRefusal(TestProtocol.Dtls13, WithP256(ClientOptions(DtlsProtocols.Dtls13)), ServerOptions(), static hello => hello.IsHelloRetryRequest ? With(hello, sessionId: [1, 2, 3, 4]) : null);

		// 9147-5-1: a HelloRetryRequest is a ServerHello, so it echoes no legacy_session_id either.
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Covers("8701-3.1-12")]
	[Covers("9846-4.3.1-19")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls13)]
	[Arguments(TestProtocol.Dtls)]
	public async Task ServerHelloSelectingAVersionBefore13_IsRefusedWithIllegalParameter(TestProtocol protocol)
	{
		Extension version12 = new(ExtensionType.SupportedVersions, ExtensionCodec.WriteUInt16(ProtocolVersion.Version12(protocol.IsStream)));

		TlsAlertDescription? alert = ClientRefusal(protocol, WithP256(ClientOptions(protocol)), WithoutCookie(protocol, ServerOptions()), hello => With(hello, extensions: Replace(hello.Extensions, version12)));

		// 9846-4.3.1-19: a "supported_versions" extension in the ServerHello that "contains a version not offered by the client or contains a version prior to TLS 1.3" makes the client abort with "illegal_parameter", whether or not the client offered 1.2.
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Covers("9846-4.3.1-15")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task ServerHelloOf13EndingInTheDowngradeSentinel_IsTakenAs13(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, WithP256(ClientOptions(protocol)), WithoutCookie(protocol, ServerOptions()));
		List<byte[]> answer = peers.DeliverTo(peers.Server, peers.Start());
		// The ServerHello alone, its random ending in the sentinel that a 1.3 server puts in a 1.2 ServerHello (RFC 9846, Section 4.2.3), without what follows it, which the server protected with keys of the transcript before the edit.
		ServerHello sent = ConformanceHandshake.ReadServerHello(protocol, answer[0]) ?? throw new InvalidOperationException("No ServerHello.");
		ServerHello edited = new()
		{
			LegacyVersion = sent.LegacyVersion,
			Random = [.. sent.Random.AsSpan(0, 24), .. ServerHello.DowngradeSentinel12],
			SessionId = sent.SessionId,
			CipherSuite = sent.CipherSuite,
			Extensions = sent.Extensions
		};

		TlsAlertDescription? alert = ConformanceHandshake.Refusal(() => peers.DeliverTo(peers.Client, [ConformanceHandshake.EncodePlaintextMessage(protocol, HandshakeType.ServerHello, edited.Encode())]));

		// 9846-4.3.1-15: "clients MUST check for this extension prior to processing the rest of the ServerHello": supported_versions selects 1.3, so the random is not read for a downgrade to 1.2, which its legacy_version alone would say.
		await Assert.That(edited.FindExtension(ExtensionType.SupportedVersions)).IsNotNull();
		await Assert.That(alert).IsNull();
		await Assert.That(peers.Client.Core.IsFaulted).IsFalse();
	}

	[Test]
	[Covers("9846-4.3-10")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task DuplicateServerHelloExtension_IsRefused(TestProtocol protocol)
	{
		TlsAlertDescription? alert = ClientRefusal(protocol, WithP256(ClientOptions(protocol)), ServerOptions(), static hello => hello.IsHelloRetryRequest ? null : With(hello, extensions: [.. hello.Extensions, hello.Extensions[0]]));

		// 9846-4.3-10: "There MUST NOT be more than one extension of the same type in a given extension block."
		// The RFC names no alert.
		await Assert.That(alert).IsNotNull();
	}

	[Test]
	[Covers("9846-4.2.4-5")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task HelloRetryRequestThatChangesNothing_IsRefusedWithIllegalParameter(TestProtocol protocol)
	{
		// Only supported_versions is left: neither a cookie nor a group to send a key share for.
		TlsAlertDescription? alert = ClientRefusal(protocol, WithP256(ClientOptions(protocol)), AskingForP384(ServerOptions()), static hello => hello.IsHelloRetryRequest ? With(hello, extensions: [.. hello.Extensions.Where(static extension => extension.Type is (ushort)ExtensionType.SupportedVersions)]) : null);

		// 9846-4.2.4-5: "Clients MUST abort the handshake with an "illegal_parameter" alert if the HelloRetryRequest would not result in any change in the ClientHello."
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Covers("9846-4.3.2-2")]
	[Covers("9846-6.2-2")]
	[MatrixDataSource]
	public async Task HelloRetryRequestWithACookieTheClientHelloHasNoRoomFor_IsRefusedWithIllegalParameter(
		[Matrix(TestProtocol.Tls, TestProtocol.Tls13, TestProtocol.Dtls, TestProtocol.Dtls13)] TestProtocol protocol,
		[Matrix(ClientHelloPadding.None, ClientHelloPadding.PaddedLength)] ClientHelloPadding padding)
	{
		// A layout that pads sizes the padding from the length of the rest, which is too long here to encode, as the one without.
		DtlsClientOptions options = WithP256(ClientOptions(protocol));
		options.ClientHelloLayout = ClientHelloPaddingTests.Layout(padding);
		using ProtocolPeers peers = new(protocol, options, AskingForP384(ServerOptions()));
		List<byte[]> answer = peers.DeliverTo(peers.Server, peers.Start());
		ServerHello retry = ConformanceHandshake.ReadServerHello(protocol, answer[0]) ?? throw new InvalidOperationException("No HelloRetryRequest.");
		// The HelloRetryRequest is unprotected, so anyone on the path can send it.
		// Its cookie is well formed, and the message is within the engine's default limit of 64 KiB for a handshake message, the legacy_session_id that a TLS one echoes included, but extensions<8..2^16-1> of the second ClientHello cannot hold the cookie beside the rest.
		byte[] cookie = new byte[65450 - retry.SessionId.Length];
		byte[] body = With(retry, extensions: [.. Without(retry.Extensions, ExtensionType.Cookie), new Extension(ExtensionType.Cookie, ExtensionCodec.WriteCookie(cookie))]).Encode();
		List<byte[]> sent = protocol.IsStream ? [ConformanceHandshake.EncodePlaintextMessage(protocol, HandshakeType.ServerHello, body)] : Fragments(body);

		TlsAlertDescription? alert = ConformanceHandshake.Refusal(() => peers.DeliverTo(peers.Client, sent));

		// RFC 9846, Section 6.2: a fatal error sends its alert; the cookie is a value the client cannot use, "inconsistent with other fields".
		await Assert.That(retry.IsHelloRetryRequest).IsTrue();
		await Assert.That(body.Length).IsLessThan(64 * 1024);
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
		await Assert.That(peers.Client.Core.IsFaulted).IsTrue();
	}

	[Test]
	[Covers("9846-4.2.4-6")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task SecondHelloRetryRequest_IsRefusedWithUnexpectedMessage(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, WithP256(ClientOptions(protocol)), AskingForP384(ServerOptions()));
		List<byte[]> answer = peers.DeliverTo(peers.Server, peers.Start());
		ServerHello first = ConformanceHandshake.ReadServerHello(protocol, answer[0]) ?? throw new InvalidOperationException("No HelloRetryRequest.");
		peers.DeliverTo(peers.Client, answer);

		// The same HelloRetryRequest again, as the answer to the second ClientHello: in DTLS with the next message_seq and record number.
		byte[] second = ConformanceHandshake.EncodePlaintextMessage(protocol, HandshakeType.ServerHello, first.Encode(), messageSequence: 1, recordSequence: 1);
		TlsAlertDescription? alert = ConformanceHandshake.Refusal(() => peers.DeliverTo(peers.Client, [second]));

		// 9846-4.2.4-6: "If a client receives a second HelloRetryRequest in the same connection ..., it MUST abort the handshake with an "unexpected_message" alert."
		await Assert.That(first.IsHelloRetryRequest).IsTrue();
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.UnexpectedMessage);
	}

	[Test]
	[Covers("9846-4.2.4-8")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task HelloRetryRequestWithAnUnofferedSuite_IsRefusedWithIllegalParameter(TestProtocol protocol)
	{
		DtlsClientOptions options = ClientOptions(protocol);
		options.CipherSuites = [TlsCipherSuite.TLS_AES_128_GCM_SHA256];

		TlsAlertDescription? alert = ClientRefusal(protocol, WithP256(options), AskingForP384(ServerOptions()), static hello => hello.IsHelloRetryRequest ? With(hello, cipherSuite: (ushort)TlsCipherSuite.TLS_AES_256_GCM_SHA384) : null);

		// 9846-4.2.4-8: "A client which receives a cipher suite that was not offered MUST abort the handshake."
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Covers("9846-4.2.4-10")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ServerHelloWithAnotherSuiteThanTheHelloRetryRequest_IsRefusedWithIllegalParameter(TestProtocol protocol)
	{
		DtlsClientOptions options = ClientOptions(protocol);
		options.CipherSuites = [TlsCipherSuite.TLS_AES_128_GCM_SHA256, TlsCipherSuite.TLS_AES_256_GCM_SHA384];
		DtlsServerOptions serverOptions = AskingForP384(ServerOptions());
		serverOptions.CipherSuites = [TlsCipherSuite.TLS_AES_128_GCM_SHA256];

		// Both suites were offered, but the HelloRetryRequest chose AES-128-GCM.
		TlsAlertDescription? alert = ClientRefusal(protocol, WithP256(options), serverOptions, static hello => hello.IsHelloRetryRequest ? null : With(hello, cipherSuite: (ushort)TlsCipherSuite.TLS_AES_256_GCM_SHA384));

		// 9846-4.2.4-10: clients "MUST check that the cipher suite supplied in the ServerHello is the same as that in the HelloRetryRequest and otherwise abort the handshake with an "illegal_parameter" alert."
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[CoversIndirectly("8701-3.1-15")]
	[Covers("9846-4.3.8-14")]
	[Covers("9846-4.3.8-15")]
	[Covers("9846-4.3.8-16")]
	[MatrixDataSource]
	public async Task HelloRetryRequestForAGroupTheClientCannotSwitchTo_IsRefusedWithIllegalParameter([Matrix(TestProtocol.Tls13, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix(TlsKeyExchangeGroup.X25519, TlsKeyExchangeGroup.Secp256r1)] TlsKeyExchangeGroup group)
	{
		// The client lists secp256r1 and secp384r1 and sends a secp256r1 share; x25519 is not listed.
		Extension keyShare = new(ExtensionType.KeyShare, ExtensionCodec.WriteUInt16((ushort)group));

		TlsAlertDescription? alert = ClientRefusal(protocol, WithP256(ClientOptions(protocol)), AskingForP384(ServerOptions()), hello => hello.IsHelloRetryRequest ? With(hello, extensions: [.. Without(hello.Extensions, ExtensionType.KeyShare), keyShare]) : null);

		// 9846-4.3.8-14 to -16: selected_group must be in the original supported_groups, and not a group of the original key_share; "If either of these checks fails, then the client MUST abort the handshake with an "illegal_parameter" alert."
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Covers("9846-4.3.8-21")]
	[Covers("9846-4.3.8-22")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ServerHelloInAnotherGroupThanTheHelloRetryRequest_IsRefusedWithIllegalParameter(TestProtocol protocol)
	{
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.Secp384r1, TlsKeyExchangeGroup.Secp256r1];

		// The HelloRetryRequest asks for secp384r1; the ServerHello then answers in secp256r1, the group of the first ClientHello's share.
		TlsAlertDescription? alert = ClientRefusal(protocol, WithP256(ClientOptions(protocol)), serverOptions, static hello =>
		{
			if (hello.IsHelloRetryRequest)
			{
				return null;
			}

			KeyShareEntry share = ExtensionCodec.ParseServerKeyShare(hello.FindExtension(ExtensionType.KeyShare) ?? []);
			return With(hello, extensions: Replace(hello.Extensions, new Extension(ExtensionType.KeyShare, ExtensionCodec.WriteServerKeyShare(share with { Group = (ushort)TlsKeyExchangeGroup.Secp256r1 }))));
		});

		// 9846-4.3.8-21 and -22 require illegal_parameter when the ServerHello selects a group different from the one in HelloRetryRequest.
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Covers("9846-4.3.11-13")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task SelectedIdentityOutsideTheOffer_IsRefusedWithIllegalParameter(TestProtocol protocol)
	{
		Extension outside = new(ExtensionType.PreSharedKey, ExtensionCodec.WriteUInt16(1));

		TlsAlertDescription? alert = ClientRefusal(protocol, WithP256(PskClientOptions(protocol)), WithoutCookie(protocol, PskServerOptions()), hello => With(hello, extensions: Replace(hello.Extensions, outside)));

		// 9846-4.3.11-13: "Clients MUST verify that the server's selected_identity is within the range supplied by the client"; the client offered one identity, and RFC 9846, Section 4.3.11 names "illegal_parameter".
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Covers("9846-4.3.11-14")]
	[Covers("9846-4.7.1-6")]
	[MatrixDataSource]
	public async Task PskWithASuiteOfAnotherHash_IsRefusedWithIllegalParameter([Matrix(TestProtocol.Tls13, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix(false, true)] bool ticket)
	{
		// An external PSK uses SHA-256 (RFC 9846, Section 4.3.11), and the ticket comes from a TLS_AES_128_GCM_SHA256 handshake.
		DtlsClientOptions clientOptions = ticket ? ClientOptions(protocol) : PskClientOptions(protocol);
		clientOptions.CipherSuites = [TlsCipherSuite.TLS_AES_128_GCM_SHA256, TlsCipherSuite.TLS_AES_256_GCM_SHA384];
		DtlsServerOptions serverOptions = WithoutCookie(protocol, ticket ? ServerOptions() : PskServerOptions());
		serverOptions.CipherSuites = [TlsCipherSuite.TLS_AES_128_GCM_SHA256, TlsCipherSuite.TLS_AES_256_GCM_SHA384];
		using TlsConfigurationBase clientConfiguration = ProtocolPeers.CreateClientConfiguration(protocol, WithP256(clientOptions));
		using TlsConfigurationBase serverConfiguration = ProtocolPeers.CreateServerConfiguration(protocol, serverOptions);
		if (ticket)
		{
			using ProtocolPeers first = new(protocol, clientConfiguration, serverConfiguration);
			first.Handshake();
		}

		using ProtocolPeers peers = new(protocol, clientConfiguration, serverConfiguration);
		List<byte[]> answer = peers.DeliverTo(peers.Server, peers.Start());
		ServerHello accepted = ConformanceHandshake.ReadServerHello(protocol, answer[0]) ?? throw new InvalidOperationException("No ServerHello.");
		// The server accepted the PSK in a SHA-256 suite; the edit picks the SHA-384 suite the client offered as well.
		byte[] edited = ConformanceHandshake.EditServerHello(protocol, answer[0], static hello => With(hello, cipherSuite: (ushort)TlsCipherSuite.TLS_AES_256_GCM_SHA384)) ?? throw new InvalidOperationException("No ServerHello.");
		TlsAlertDescription? alert = ConformanceHandshake.Refusal(() => peers.DeliverTo(peers.Client, [edited]));

		// 9846-4.3.11-14: clients verify "that the server selected a cipher suite indicating a Hash associated with the PSK"; 9846-4.7.1-6: "Any ticket MUST only be resumed with a cipher suite that has the same KDF hash algorithm as that used to establish the original connection."
		await Assert.That(accepted.FindExtension(ExtensionType.PreSharedKey)).IsNotNull();
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Covers("9846-E.1-3")]
	public async Task Dtls12ServerHelloToAClientOfDtls13Alone_IsRefusedWithProtocolVersion()
	{
		DtlsServerOptions serverOptions = ServerOptions(DtlsProtocols.Dtls12);
		serverOptions.CookieRequired = false;
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13);
		using DtlsEngine dtls12Client = ClientEngine(DtlsProtocols.Dtls12);
		using DtlsEngine server = ServerEngine(serverOptions);
		client.Handshake([], out _);
		SessionPump.Drain(client);
		// What a DTLS 1.2 server sends to an offer of DTLS 1.2: a ServerHello that selects DTLS 1.2 by its legacy_version, without supported_versions.
		dtls12Client.Handshake([], out _);
		Receive(server, SessionPump.Drain(dtls12Client));
		List<byte[]> answer = SessionPump.Drain(server);
		ServerHello hello = ReadServerHello(answer[0]) ?? throw new InvalidOperationException("No ServerHello.");

		TlsAlertDescription? alert = Refusal(() => SessionPump.Receive(client, answer));
		WireRecord sent = SessionPump.Drain(client).SelectMany(static datagram => WireRecord.Split(datagram)).Single();

		// 9846-E.1-3: "If the version chosen by the server is not supported by the client (or is not acceptable), the client MUST abort the handshake with a "protocol_version" alert."
		await Assert.That(hello.LegacyVersion).IsEqualTo(ProtocolVersion.Dtls12);
		await Assert.That(hello.FindExtension(ExtensionType.SupportedVersions)).IsNull();
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.ProtocolVersion);
		await Assert.That(Convert.ToHexString(sent.Payload)).IsEqualTo("02" + ((byte)TlsAlertDescription.ProtocolVersion).ToString("X2"));
	}

	/// <summary>Runs a handshake of <paramref name="protocol" /> until <paramref name="edit" /> rewrites a ServerHello or HelloRetryRequest, and returns the alert the client refuses that with.</summary>
	private static TlsAlertDescription? ClientRefusal(TestProtocol protocol, DtlsClientOptions clientOptions, DtlsServerOptions serverOptions, Func<ServerHello, ServerHello?> edit)
	{
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		return ConformanceHandshake.ClientRefusal(peers, edit);
	}

	/// <summary>
	/// Keeps the first ClientHello in one record and its answer unfragmented: the client lists secp256r1 and secp384r1, and shares secp256r1, which a default server takes.
	/// </summary>
	private static DtlsClientOptions WithP256(DtlsClientOptions options)
	{
		options.KeyExchangeGroups = [TlsKeyExchangeGroup.Secp256r1, TlsKeyExchangeGroup.Secp384r1];
		return options;
	}

	/// <summary>Requires secp384r1 so the server requests its share from a client configured by <see cref="WithP256" />.</summary>
	private static DtlsServerOptions AskingForP384(DtlsServerOptions options)
	{
		options.KeyExchangeGroups = [TlsKeyExchangeGroup.Secp384r1];
		return options;
	}

	/// <summary>Disables the DTLS cookie requirement for handshakes that already have a suitable key share.</summary>
	private static DtlsServerOptions WithoutCookie(TestProtocol protocol, DtlsServerOptions options)
	{
		if (!protocol.IsStream)
		{
			options.CookieRequired = false;
		}

		return options;
	}

	/// <summary>A DTLS 1.3 HelloRetryRequest in records of fragments of 1000 bytes, as a peer on the path could send one too long for a datagram.</summary>
	private static List<byte[]> Fragments(byte[] body)
	{
		List<byte[]> records = [];
		for (int offset = 0; offset < body.Length; offset += 1000)
		{
			int length = Math.Min(1000, body.Length - offset);
			byte[] record = new byte[RecordProtection.Dtls12HeaderSize + HandshakeMessage.HeaderSize + length];
			RecordProtection.WriteDtls12Header(record, ContentType.Handshake, ProtocolVersion.Dtls12, (ulong)records.Count, HandshakeMessage.HeaderSize + length);
			HandshakeMessage.WriteHeader(record.AsSpan(RecordProtection.Dtls12HeaderSize), HandshakeType.ServerHello, body.Length, 0, offset, length);
			body.AsSpan(offset, length).CopyTo(record.AsSpan(RecordProtection.Dtls12HeaderSize + HandshakeMessage.HeaderSize));
			records.Add(record);
		}

		return records;
	}
}
