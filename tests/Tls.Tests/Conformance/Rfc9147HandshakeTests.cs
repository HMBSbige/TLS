using System.Net;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Tls.Crypto;
using Tls.Engine;
using Tls.Protocol;
using TUnit.Assertions.Enums;
using static Tls.Tests.Conformance.ConformanceHandshake;
using static Tls.Tests.Conformance.HandshakeEdits;

namespace Tls.Tests.Conformance;

/// <summary>The DTLS 1.3 handshake rules of RFC 9147, Sections 3 and 5, and the epoch and fragment rules that RFC 6347 has for DTLS 1.2.</summary>
public class Rfc9147HandshakeTests : DtlsTestBase
{
	/// <summary>The padding extension (RFC 7685), whose contents a server ignores.</summary>
	private const ushort PaddingExtension = 21;

	[Test]
	[Covers("9147-5-2")]
	[Covers("9147-5-C1")]
	public async Task Dtls13Handshakes_SendNoChangeCipherSpec()
	{
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(ClientOptionsWithCertificate(clientCertificate, DtlsProtocols.Dtls13));
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(ServerOptionsTrusting(clientCertificate, required: true));
		List<byte[]> dtls13 = [];
		// A full handshake with a HelloRetryRequest and client authentication, then the resumption of its ticket.
		for (int handshake = 0; handshake < 2; ++handshake)
		{
			using DtlsEngine client = new(clientContext);
			using DtlsEngine server = new(serverContext);
			SessionPump pump = new(client, server);
			pump.Handshake();
			await Assert.That(client.IsResumed).IsEqualTo(handshake is 1);
			dtls13.AddRange([.. pump.ClientDatagrams, .. pump.ServerDatagrams]);
		}

		using (PskOnlyConnection psk = new())
		{
			SessionPump pump = psk.Handshake();
			dtls13.AddRange([.. pump.ClientDatagrams, .. pump.ServerDatagrams]);
		}

		using DtlsEngine client12 = ClientEngine(DtlsProtocols.Dtls12);
		using DtlsEngine server12 = ServerEngine();
		SessionPump pump12 = new(client12, server12);
		pump12.Handshake();

		// 9147-5-2: in DTLS 1.3 "endpoints MUST NOT send ChangeCipherSpec messages" (9147-5-C1: no middlebox compatibility mode), where a DTLS 1.2 handshake sends one each way.
		await Assert.That(ChangeCipherSpecs(dtls13)).IsEqualTo(0);
		await Assert.That(ChangeCipherSpecs([.. pump12.ClientDatagrams, .. pump12.ServerDatagrams])).IsEqualTo(2);

		static int ChangeCipherSpecs(List<byte[]> datagrams)
		{
			return datagrams.SelectMany(static datagram => WireRecord.Split(datagram)).Count(static record => record.FirstByte is (byte)ContentType.ChangeCipherSpec);
		}
	}

	[Test]
	[Covers("9147-5.1-10")]
	[Arguments(DtlsProtocols.Dtls13)]
	[Arguments(DtlsProtocols.Dtls12)]
	public async Task ReplyBeforeTheAddressIsVerified_IsAtMostThreeTimesWhatTheClientSent(DtlsProtocols protocol)
	{
		using DtlsConfiguration clientContext = ClientContext(protocol);
		// The default cookie exchange verifies the client's address before the handshake proceeds.
		using DtlsEngine client = new(clientContext);
		using DtlsEngine server = ServerEngine();
		client.Handshake([], out _);
		List<byte[]> clientHello = SessionPump.Drain(client);

		SessionPump.Receive(server, clientHello);
		List<byte[]> answer = SessionPump.Drain(server);
		int sent = answer.Sum(static datagram => datagram.Length);
		int received = clientHello.Sum(static datagram => datagram.Length);

		// 9147-5.1-10 recommends a threefold amplification limit before address verification.
		// Until the client returns the cookie, the server sends only a HelloRetryRequest or, in DTLS 1.2, a HelloVerifyRequest.
		await Assert.That(sent).IsLessThanOrEqualTo(3 * received);
		List<WireMessage> messages = ConformanceHandshake.PlaintextMessages(answer);
		await Assert.That(messages).HasSingleItem();
		await Assert.That(messages[0].Type).IsEqualTo(protocol is DtlsProtocols.Dtls13 ? HandshakeType.ServerHello : HandshakeType.HelloVerifyRequest);
	}

	[Test]
	[Covers("9147-5.1-3")]
	[Covers("9147-5.3-4")]
	[Arguments(DtlsProtocols.Dtls13)]
	[Arguments(AllProtocols)]
	public async Task Dtls13ClientHellos_CarryAnEmptyLegacyCookie(DtlsProtocols protocols)
	{
		using DtlsEngine client = ClientEngine(protocols);
		using DtlsEngine server = ServerEngine();
		List<(HandshakeType Type, byte[] Body)> sent = RecordMessages(client);

		new SessionPump(client, server).Handshake();
		List<ClientHello> hellos = [.. sent.Where(static message => message.Type is HandshakeType.ClientHello).Select(static message => ClientHello.Parse(message.Body))];

		// 9147-5.1-3: the first ClientHello omits the "cookie" extension and "the legacy_cookie field in the ClientHello message MUST be set to a zero-length vector"; the second carries the cookie of the HelloRetryRequest in its extension, and legacy_cookie stays empty.
		await Assert.That(hellos).Count().IsEqualTo(2);
		await Assert.That(hellos[0].FindExtension(ExtensionType.Cookie)).IsNull();
		await Assert.That(hellos[1].FindExtension(ExtensionType.Cookie)).IsNotNull();
		await Assert.That(hellos).All(static hello => hello.Cookie.Length is 0);
	}

	[Test]
	[Covers("9147-5.3-4")]
	public async Task HelloVerifyRequestToADtls13OnlyClient_IsRefusedWithoutAnotherClientHello()
	{
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13);
		client.Handshake([], out _);
		SessionPump.Drain(client);

		TlsAlertDescription? alert = Refusal(() => client.Handshake(ClientHelloVerifier.EncodePlaintextRecord(HandshakeType.HelloVerifyRequest, 0, HelloVerifyRequest.Encode([1, 2, 3, 4]), 0), out _));

		// 9147-5.3-4: "A DTLS 1.3-only client MUST set the legacy_cookie field to zero length", so it has no use for the cookie of a HelloVerifyRequest, a DTLS 1.2 message it does not expect (RFC 9846, Section 4).
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.UnexpectedMessage);
		await Assert.That(ConformanceHandshake.PlaintextMessages(SessionPump.Drain(client)).Where(static message => message.Type is HandshakeType.ClientHello)).IsEmpty();
	}

	[Test]
	[Covers("9147-5.2-4")]
	[Covers("9147-5.2-5")]
	[Covers("9846-E.1-3")]
	[Arguments(false, false)]
	[Arguments(false, true)]
	[Arguments(true, false)]
	[Arguments(true, true)]
	public async Task Dtls13AfterAHelloVerifyRequest_IsRefusedWithProtocolVersion(bool withCookie, bool retry)
	{
		// A key share the server takes, so that a DTLS 1.3 server that asks for a cookie answers with a HelloRetryRequest, and one that does not with a ServerHello.
		DtlsClientOptions clientOptions = ClientOptions();
		clientOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.X25519];
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(clientOptions);
		DtlsServerOptions serverOptions = ServerOptions(DtlsProtocols.Dtls13);
		serverOptions.CookieRequired = retry;
		using DtlsEngine client = new(clientContext);
		using DtlsEngine server = ServerEngine(serverOptions);
		client.Handshake([], out _);
		SessionPump.Drain(client);

		byte[] cookie = withCookie ? [1, 2, 3, 4] : [];
		client.Handshake(ClientHelloVerifier.EncodePlaintextRecord(HandshakeType.HelloVerifyRequest, 0, HelloVerifyRequest.Encode(cookie), 0), out _);
		byte[] secondHello = SessionPump.Drain(client).Single();
		await Assert.That(ReadClientHello(secondHello).Cookie).IsEquivalentTo(cookie, EqualityComparer<byte>.Default, CollectionOrdering.Matching);

		// A DTLS 1.3 server refuses a ClientHello whose legacy_cookie is not empty (9147-5.3-5) and starts no handshake at a later message_seq, so it gets the ClientHello without the cookie at message_seq 0.
		// Its answer goes to the client at message_seq 1 and in the next record, as that of a server that sent the HelloVerifyRequest and then chose DTLS 1.3.
		ClientHelloVerifier.InitialHello initial = ClientHelloVerifier.TryParse(secondHello) ?? throw new InvalidOperationException("Not a ClientHello.");
		initial.Hello.Cookie = [];
		server.Handshake(ClientHelloVerifier.EncodePlaintextRecord(HandshakeType.ClientHello, 0, initial.Hello.Encode(), 0), out _);
		ServerHello answer = ReadServerHello(SessionPump.Drain(server)[0]) ?? throw new InvalidOperationException("No ServerHello.");
		await Assert.That(answer.IsHelloRetryRequest).IsEqualTo(retry);
		byte[] forged = ClientHelloVerifier.EncodePlaintextRecord(HandshakeType.ServerHello, 1, answer.Encode(), initial.RecordSequence);
		TlsException? failure = await Assert.That(() => client.Handshake(forged, out _)).Throws<TlsException>();

		// 9147-5.2-4: a DTLS 1.3 server does not send a HelloVerifyRequest, so DTLS 1.3 after one, with an empty cookie or not, is a version the client does not accept (9846-E.1-3), and it aborts with protocol_version instead of going on with DTLS 1.3 or with a third ClientHello.
		await Assert.That(failure?.Error).IsEqualTo(TlsError.ProtocolError);
		await Assert.That(failure?.Alert).IsEqualTo(TlsAlertDescription.ProtocolVersion);
		List<WireRecord> sent = [.. SessionPump.Drain(client).SelectMany(static datagram => WireRecord.Split(datagram))];
		await Assert.That(sent).HasSingleItem();
		await Assert.That(sent[0] is { IsUnified: false, Epoch: 0, FirstByte: (byte)ContentType.Alert, Payload: [2, (byte)TlsAlertDescription.ProtocolVersion] }).IsTrue();
	}

	[Test]
	[Covers("9147-5.2-5")]
	public async Task Dtls12AfterAHelloVerifyRequest_CompletesTheHandshake()
	{
		using DtlsConfiguration clientContext = ClientContext();
		// The default CookieRequired = true has a DTLS 1.2 server send a HelloVerifyRequest.
		using DtlsEngine client = new(clientContext);
		using DtlsEngine server = ServerEngine(DtlsProtocols.Dtls12);
		SessionPump pump = new(client, server);

		pump.Handshake();

		// 9147-5.2-5: a client that offers both versions takes the HelloVerifyRequest of a DTLS 1.2 server and goes on with DTLS 1.2.
		await Assert.That(ConformanceHandshake.PlaintextMessages(pump.ServerDatagrams)[0].Type).IsEqualTo(HandshakeType.HelloVerifyRequest);
		await Assert.That(client.NegotiatedProtocol).IsEqualTo(DtlsProtocols.Dtls12);
		await AssertRoundTripAsync(client, server);
	}

	[Test]
	[Covers("9147-5.1-8")]
	[Arguments(DtlsProtocols.Dtls13)]
	[Arguments(DtlsProtocols.Dtls12)]
	public async Task DefaultServerOptions_AskForACookie(DtlsProtocols protocol)
	{
		// A mutually supported key share isolates the cookie as the reason for the HelloRetryRequest.
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.X25519];
		using DtlsEngine client = ClientEngine(clientOptions);
		using DtlsEngine server = ServerEngine(new DtlsServerOptions { ServerCertificateContexts = ServerOptions().ServerCertificateContexts });
		client.Handshake([], out _);

		SessionPump.Receive(server, SessionPump.Drain(client));
		byte[] answer = SessionPump.Drain(server).Single();

		// 9147-5.1-8: the cookie exchange may be left out, but "The default SHOULD be that the exchange is performed": the server answers the first ClientHello with a HelloRetryRequest that carries a cookie, or in DTLS 1.2 with a HelloVerifyRequest.
		if (protocol is DtlsProtocols.Dtls13)
		{
			ServerHello? retry = ReadServerHello(answer);
			await Assert.That(retry is { IsHelloRetryRequest: true }).IsTrue();
			await Assert.That(retry?.FindExtension(ExtensionType.Cookie)).IsNotNull();
		}
		else
		{
			await Assert.That(ConformanceHandshake.PlaintextMessages([answer]).Single().Type).IsEqualTo(HandshakeType.HelloVerifyRequest);
		}
	}

	[Test]
	[Covers("9147-5.1-6")]
	public async Task EveryNewDtls13HandshakeOfADefaultServerSession_PerformsACookieExchange()
	{
		// A mutually supported key share isolates the cookie as the reason for the HelloRetryRequest.
		DtlsClientOptions clientOptions = ClientOptions(DtlsProtocols.Dtls13);
		clientOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.X25519];
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(clientOptions);
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(new DtlsServerOptions { ServerCertificateContexts = ServerOptions().ServerCertificateContexts });
		List<(bool Resumed, byte[]? Offered, byte[]? Echoed)> handshakes = [];
		for (int i = 0; i < 2; ++i)
		{
			using DtlsEngine client = new(clientContext);
			using DtlsEngine server = new(serverContext);
			SessionPump pump = new(client, server);
			pump.Handshake();
			List<ClientHello> hellos = [.. pump.ClientDatagrams.Select(static datagram => ClientHelloVerifier.TryParse(datagram)?.Hello).OfType<ClientHello>()];
			byte[]? offered = ReadServerHello(pump.ServerDatagrams[0]) is { IsHelloRetryRequest: true } retry && retry.FindExtension(ExtensionType.Cookie) is { } cookie ? ExtensionCodec.ParseCookie(cookie) : null;
			byte[]? echoed = hellos is [_, var second] && second.FindExtension(ExtensionType.Cookie) is { } echo ? ExtensionCodec.ParseCookie(echo) : null;
			handshakes.Add((server.IsResumed, offered, echoed));
		}

		// 9147-5.1-6: "DTLS servers SHOULD perform a cookie exchange whenever a new handshake is being performed": a session with the default options answers the first ClientHello of a full handshake and of a resumption alike with a HelloRetryRequest that carries a cookie, and goes on with the ClientHello that returns it.
		await Assert.That(string.Join(",", handshakes.Select(static handshake => handshake.Resumed))).IsEqualTo("False,True");
		foreach ((_, byte[]? offered, byte[]? echoed) in handshakes)
		{
			await Assert.That(offered).IsNotNull();
			await Assert.That(ConformanceHandshake.Hex(echoed)).IsEqualTo(ConformanceHandshake.Hex(offered));
		}
	}

	[Test]
	[Covers("9147-5.1-13")]
	public async Task SecondHelloRetryRequest_IsRefusedWithUnexpectedMessage()
	{
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13);
		using DtlsEngine server = ServerEngine();
		client.Handshake([], out _);
		SessionPump.Receive(server, SessionPump.Drain(client));
		byte[] retry = SessionPump.Drain(server).Single();
		SessionPump.Receive(client, [retry]);
		SessionPump.Drain(client);
		// The HelloRetryRequest again, as the next message rather than a retransmission of the first.
		ServerHello again = ReadServerHello(retry) ?? throw new InvalidOperationException("Not a HelloRetryRequest.");

		TlsAlertDescription? alert = Refusal(() => client.Handshake(ClientHelloVerifier.EncodePlaintextRecord(HandshakeType.ServerHello, 1, again.Encode(), 1), out _));

		// 9147-5.1-13: "clients MUST abort the handshake with an "unexpected_message" alert in response to any second HelloRetryRequest which was sent in the same connection".
		await Assert.That(again.IsHelloRetryRequest).IsTrue();
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.UnexpectedMessage);
	}

	[Test]
	[Covers("9147-5.1-C3")]
	[Covers("9147-5.3-5")]
	[Arguments(false, true)]
	[Arguments(false, false)]
	[Arguments(true, true)]
	public async Task Dtls13ClientHelloWithALegacyCookie_IsRefusedWithIllegalParameter(bool stateless, bool cookieRequired)
	{
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13);
		client.Handshake([], out _);
		byte[] datagram = EditClientHello(SessionPump.Drain(client).Single(), static hello => new ClientHello
		{
			LegacyVersion = hello.LegacyVersion,
			Random = hello.Random,
			SessionId = hello.SessionId,
			Cookie = [1, 2, 3, 4],
			CipherSuites = hello.CipherSuites,
			CompressionMethods = hello.CompressionMethods,
			Extensions = hello.Extensions
		});
		DtlsServerOptions options = ServerOptions();
		options.CookieRequired = cookieRequired;
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(options);
		TlsAlertDescription? alert;
		if (stateless)
		{
			byte[] answer = new byte[1500];
			DtlsClientHelloStatus status = serverContext.VerifyClientHello(datagram, new IPEndPoint(IPAddress.Loopback, 5684).Serialize(), answer, out int written);
			await Assert.That(status).IsEqualTo(DtlsClientHelloStatus.Rejected);
			alert = written is 15 ? (TlsAlertDescription)answer[14] : null;
		}
		else
		{
			using DtlsEngine server = new(serverContext);
			alert = Refusal(() => server.Handshake(datagram, out _));
		}

		// 9147-5.3-5: "If a DTLS 1.3 ClientHello is received with any other value in this field, the server MUST abort the handshake with an "illegal_parameter" alert"; 9147-5.1-C3 calls the field ignored, and the stricter Section 5.3 wins.
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Covers("9147-5.1-C1")]
	public async Task HelloRetryRequest_AndAMessageHashOfTheFirstClientHello_StartTheTranscript()
	{
		// One suite, for a known hash, and one group, for messages that each fit a datagram; the HelloRetryRequest comes for the cookie.
		DtlsClientOptions clientOptions = ClientOptions(DtlsProtocols.Dtls13);
		clientOptions.CipherSuites = [TlsCipherSuite.TLS_AES_128_GCM_SHA256];
		clientOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.X25519];
		using DtlsEngine client = ClientEngine(clientOptions);
		using DtlsEngine server = ServerEngine();
		int clientHellos = 0;
		byte[]? beforeSecondClientHello = null;
		byte[]? beforeServerHello = null;
		client.Core.OutgoingMessageFilter = (type, body) =>
		{
			if (type is HandshakeType.ClientHello && ++clientHellos is 2)
			{
				beforeSecondClientHello = HandshakeContextOf(client).Transcript.Hash(HashKind.Sha256, Versions.V13);
			}

			return body;
		};
		// The stateless HelloRetryRequest bypasses the filter, which sees the ServerHello alone.
		server.Core.OutgoingMessageFilter = (type, body) =>
		{
			if (type is HandshakeType.ServerHello)
			{
				beforeServerHello = HandshakeContextOf(server).Transcript.Hash(HashKind.Sha256, Versions.V13);
			}

			return body;
		};

		SessionPump pump = new(client, server);
		pump.Handshake();
		List<WireMessage> clientHelloMessages = [.. PlaintextMessages(pump.ClientDatagrams).Where(static message => message.Type is HandshakeType.ClientHello)];
		List<WireMessage> serverHelloMessages = [.. PlaintextMessages(pump.ServerDatagrams).Where(static message => message.Type is HandshakeType.ServerHello)];
		// message_hash(254) carries the hash of the first ClientHello (RFC 9846, Section 4.1), with each message hashed under the TLS header of type and length alone (RFC 9147, Section 5.2).
		byte[] messageHash = [254, 0, 0, 32, .. SHA256.HashData(Message(clientHelloMessages[0]))];
		byte[] expectedBeforeSecondClientHello = SHA256.HashData([.. messageHash, .. Message(serverHelloMessages[0])]);
		byte[] expectedBeforeServerHello = SHA256.HashData([.. messageHash, .. Message(serverHelloMessages[0]), .. Message(clientHelloMessages[1])]);

		// 9147-5.1-C1: "If the HelloRetryRequest message is used, the initial ClientHello and the HelloRetryRequest are included in the calculation of the transcript hash".
		// The client hashes them before its second ClientHello, and the server, which kept no state, restores the same from its cookie before its ServerHello.
		await Assert.That(clientHelloMessages).Count().IsEqualTo(2);
		await Assert.That(ServerHello.Parse(serverHelloMessages[0].Body).IsHelloRetryRequest).IsTrue();
		await Assert.That(Hex(beforeSecondClientHello)).IsEqualTo(Convert.ToHexString(expectedBeforeSecondClientHello));
		await Assert.That(Hex(beforeServerHello)).IsEqualTo(Convert.ToHexString(expectedBeforeServerHello));

		static byte[] Message(WireMessage message)
		{
			int length = message.Body.Length;
			return [(byte)message.Type, (byte)(length >> 16), (byte)(length >> 8), (byte)length, .. message.Body];
		}
	}

	[Test]
	[Covers("9147-3.1-C1")]
	public async Task HelloRetryRequest_ArmsNoRetransmissionTimerButTheServerHelloDoes()
	{
		ManualTimeProvider time = new();
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls13);
		using DtlsConfiguration serverContext = ServerContext();
		DtlsEngineOptions options = new() { TimeProvider = time, HandshakeTimeout = TimeSpan.FromMinutes(10) };
		using DtlsEngine client = new(clientContext, options);
		using DtlsEngine server = new(serverContext, options);
		client.Handshake([], out _);
		SessionPump.Receive(server, SessionPump.Drain(client));
		byte[] retry = SessionPump.Drain(server).Single();

		TimeSpan? afterRetry = server.GetNextTimeout();
		time.Advance(TimeSpan.FromSeconds(30));
		server.HandleTimeout();
		bool resent = server.HasPendingOutput;
		SessionPump.Receive(client, [retry]);
		SessionPump.Receive(server, SessionPump.Drain(client));
		int flight = SessionPump.Drain(server).Count;
		TimeSpan? afterServerHello = server.GetNextTimeout();
		time.Advance(afterServerHello ?? TimeSpan.Zero);
		server.HandleTimeout();

		// 9147-3.1-C1: "The server also maintains a retransmission timer for messages it sends (other than HelloRetryRequest) and retransmits when that timer expires"; a HelloRetryRequest goes again only for a repeated ClientHello.
		await Assert.That(ReadServerHello(retry) is { IsHelloRetryRequest: true }).IsTrue();
		await Assert.That(afterRetry).IsEqualTo(TimeSpan.FromMinutes(10));
		await Assert.That(resent).IsFalse();
		await Assert.That(afterServerHello < TimeSpan.FromMinutes(1)).IsTrue();
		await Assert.That(SessionPump.Drain(server)).Count().IsEqualTo(flight);
	}

	[Test]
	[Covers("9147-11-5")]
	public async Task HelloRetryRequestCookie_HoldsNothingOfTheClientHello()
	{
		List<byte[]> cookies = [];
		List<ClientHello> hellos = [];
		// A ClientHello as the client sends it, and one with a large extension of zeros.
		foreach (int padding in new[] { 0, 512 })
		{
			using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13);
			using DtlsEngine server = ServerEngine();
			client.Handshake([], out _);
			byte[] datagram = EditClientHello(SessionPump.Drain(client).Single(), hello => padding is 0 ? hello : With(hello, extensions: Insert(hello.Extensions, new Extension(PaddingExtension, new byte[padding]))));
			hellos.Add(ReadClientHello(datagram));
			SessionPump.Receive(server, [datagram]);
			ServerHello retry = ReadServerHello(SessionPump.Drain(server).Single()) ?? throw new InvalidOperationException("No HelloRetryRequest.");
			cookies.Add(ExtensionCodec.ParseCookie(retry.FindExtension(ExtensionType.Cookie) ?? throw new InvalidOperationException("No cookie.")));
		}

		// 9147-11-5: the cookie "SHOULD be constructed so that knowledge of the cookie is insufficient to reproduce the ClientHello contents": it does not grow with the ClientHello and does not hold its random or key share.
		await Assert.That(cookies[1].Length).IsEqualTo(cookies[0].Length);
		await Assert.That(cookies[0].Length).IsLessThan(hellos[0].Encode().Length / 2);
		await Assert.That(Contains(cookies[0], hellos[0].Random.AsSpan(0, 8))).IsFalse();
		await Assert.That(Contains(cookies[0], (hellos[0].FindExtension(ExtensionType.KeyShare) ?? []).AsSpan(8, 8))).IsFalse();

		static bool Contains(byte[] cookie, ReadOnlySpan<byte> part)
		{
			return cookie.AsSpan().IndexOf(part) >= 0;
		}
	}

	[Test]
	[Covers("9147-5.1-C5")]
	public async Task Cookie_IsNotOfferedAgainInTheNextHandshake()
	{
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls13);
		using DtlsConfiguration serverContext = ServerContext();
		using (DtlsEngine client = new(clientContext))
		using (DtlsEngine server = new(serverContext))
		{
			new SessionPump(client, server).Handshake();
		}

		using DtlsEngine next = new(clientContext);

		// 9147-5.1-C5: "cookies are only valid for the existing handshake and cannot be stored for future handshakes".
		await Assert.That(ConformanceHandshake.FirstClientHello(next).FindExtension(ExtensionType.Cookie)).IsNull();
	}

	[Test]
	[Covers("6347-4.2.2-3")]
	[Covers("9147-5.2-3")]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task ServerFlightOfAnotherHandshakeAheadOfTheCookieRequest_IsDroppedWithTheClientHelloThatAnswersIt(DtlsProtocols protocol)
	{
		ManualTimeProvider time = new();
		DtlsEngineOptions options = new() { TimeProvider = time };
		using DtlsConfiguration clientContext = ClientContext(protocol);
		using DtlsConfiguration serverContext = ServerContext(protocol);
		List<byte[]> stale = AnswerToTheCookieOfAnotherHandshake(clientContext, serverContext, time);

		using DtlsEngine client = new(clientContext, options);
		using DtlsEngine server = new(serverContext, options);
		SessionPump pump = new(client, server);
		client.Handshake([], out _);
		SessionPump.Receive(server, SessionPump.Drain(client));
		// The flight arrives ahead of the HelloVerifyRequest or HelloRetryRequest of the client's own handshake.
		SessionPump.Receive(client, [.. stale, .. SessionPump.Drain(server)]);
		pump.Exchange();
		// A record of the server's under a number that one of the copies took passes for a copy of that one, until the server sends it again under another (RecentRecordNumbers): in DTLS 1.2 the NewSessionTicket of its last flight, which goes again once the client's timer resends the client's flight.
		if (!client.IsHandshakeComplete)
		{
			time.Advance(client.GetNextTimeout() ?? throw new InvalidOperationException("No timer is armed."));
			client.HandleTimeout();
			pump.Exchange();
		}

		// 9147-5.2-3, 6347-4.2.2-3: a message ahead of next_receive_seq is queued, "but MAY discard it".
		// The server answers the ClientHello with the cookie only once it has it, so the client drops what it queued as it sends that ClientHello, rather than take the ServerHello of the other handshake for the answer and the server's own for a copy of it.
		await Assert.That(client.IsHandshakeComplete).IsTrue();
		await Assert.That(server.IsHandshakeComplete).IsTrue();
		await AssertRoundTripAsync(client, server);
	}

	[Test]
	[Covers("6347-4.2.4-C1")]
	[Covers("9147-7.2-5")]
	[Arguments(DtlsProtocols.Dtls12, false)]
	[Arguments(DtlsProtocols.Dtls12, true)]
	[Arguments(DtlsProtocols.Dtls13, false)]
	[Arguments(DtlsProtocols.Dtls13, true)]
	public async Task ServerHelloOfAnotherHandshakeAheadOfTheAnswer_LeavesTheClientResendingItsFirstClientHello(DtlsProtocols serverProtocols, bool answerLost)
	{
		ManualTimeProvider time = new();
		DtlsEngineOptions options = new() { TimeProvider = time };
		// A client that offers DTLS 1.3, which takes part of the answer for an acknowledgement before it knows the version, as DTLS 1.3 has it.
		using DtlsConfiguration clientContext = ClientContext();
		using DtlsConfiguration serverContext = ServerContext(serverProtocols);
		List<byte[]> stale = AnswerToTheCookieOfAnotherHandshake(clientContext, serverContext, time);

		using DtlsEngine client = new(clientContext, options);
		using DtlsEngine server = new(serverContext, options);
		client.Handshake([], out _);
		List<byte[]> hello = SessionPump.Drain(client);
		// The first ClientHello, or the HelloRetryRequest or HelloVerifyRequest that answers it, is lost.
		if (answerLost)
		{
			SessionPump.Receive(server, hello);
			SessionPump.Drain(server);
		}

		// The copies of the other handshake's answer arrive first, their ServerHello with message_seq 1, ahead of the 0 that the client expects.
		SessionPump.Receive(client, stale);

		// A ServerHello with message_seq 1 cannot acknowledge the first ClientHello, whose response starts at message_seq 0 (9147-7.2-5).
		// The client retransmits after the initial one-second timeout.
		await Assert.That(client.GetNextTimeout()).IsEqualTo(TimeSpan.FromSeconds(1));
		time.Advance(TimeSpan.FromSeconds(1));
		client.HandleTimeout();
		List<byte[]> resent = SessionPump.Drain(client);
		await Assert.That(ConformanceHandshake.PlaintextMessages(resent).Select(static message => message.Type)).IsEquivalentTo([HandshakeType.ClientHello], EqualityComparer<HandshakeType>.Default, CollectionOrdering.Matching);
		SessionPump.Receive(server, resent);
		SessionPump pump = new(client, server);
		pump.Exchange();
		// A record of the server's under a number that one of the copies took passes for a copy of that one, until the server sends it again under another (RecentRecordNumbers), once the timers resend the flights.
		RunTimersUntilComplete(client, server, pump, time);

		await Assert.That(client.IsHandshakeComplete).IsTrue();
		await Assert.That(server.IsHandshakeComplete).IsTrue();
		await Assert.That(client.NegotiatedProtocol).IsEqualTo(serverProtocols);
		await AssertRoundTripAsync(client, server);
	}

	[Test]
	[Covers("6347-4.2.2-3")]
	[Covers("9147-5.2-3")]
	[Arguments(DtlsProtocols.Dtls12, false)]
	[Arguments(DtlsProtocols.Dtls12, true)]
	[Arguments(DtlsProtocols.Dtls13, false)]
	public async Task ServerFlightOfAnotherHandshakeAheadOfTheAnswerOfAServerWithoutCookies_IsDropped_AndTheHandshakeCompletes(DtlsProtocols protocol, bool messagePerRecord)
	{
		ManualTimeProvider time = new();
		DtlsEngineOptions options = new() { TimeProvider = time };
		// A key share of P-256, which no server asks to replace with that of a hybrid, so that only a cookie brings a HelloRetryRequest.
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.Secp256r1];
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(clientOptions);
		using DtlsConfiguration serverContext = ServerContext(protocol);
		// The server of the other handshake asked for a cookie, so that its ServerHello has message_seq 1; this one asks for none, and answers the first ClientHello at message_seq 0, so that each message of the copies takes the message_seq of another message of the answer.
		DtlsServerOptions withoutCookies = ServerOptions(protocol);
		withoutCookies.CookieRequired = false;
		using DtlsConfiguration cookielessContext = DtlsConfiguration.CreateServer(withoutCookies);
		List<byte[]> stale = AnswerToTheCookieOfAnotherHandshake(clientContext, serverContext, time);

		using DtlsEngine client = new(clientContext, options);
		using DtlsEngine server = new(cookielessContext, options);
		client.Handshake([], out _);
		SessionPump.Receive(server, SessionPump.Drain(client));
		List<byte[]> answer = SessionPump.Drain(server);
		if (messagePerRecord)
		{
			// Each message of the answer in a record and a datagram of its own, so that the client processes each before the next arrives, under record numbers that none of the copies took.
			answer = [.. ConformanceHandshake.PlaintextMessages(answer).Select(static (message, index) => ClientHelloVerifier.EncodePlaintextRecord(message.Type, message.MessageSequence, message.Body, 7000 + (ulong)index))];
		}

		// The copies arrive ahead of the answer, as a socket that the client took over holds them before its first ClientHello goes out.
		SessionPump.Receive(client, [.. stale, .. answer]);
		SessionPump pump = new(client, server);
		pump.Exchange();
		RunTimersUntilComplete(client, server, pump, time);

		// 9147-5.2-3, 6347-4.2.2-3: a message ahead of next_receive_seq is queued, "but MAY discard it".
		// The stale records arrive before their messages are due.
		// DTLS 1.3 drops them at the ServerHello key change.
		// DTLS 1.2 drops them when the genuine response occupies their message_seq or their type conflicts with the handshake state.
		await Assert.That(client.IsHandshakeComplete).IsTrue();
		await Assert.That(server.IsHandshakeComplete).IsTrue();
		await Assert.That(client.NegotiatedProtocol).IsEqualTo(protocol);
		await AssertRoundTripAsync(client, server);
	}

	/// <summary>
	/// Runs the timers of both sessions, and what they send, until both handshakes complete, at most four times: a record of the server's under a number that a copy of another handshake took passes for a copy of that one, until the server sends it again under another (RecentRecordNumbers).
	/// </summary>
	private static void RunTimersUntilComplete(DtlsEngine client, DtlsEngine server, SessionPump pump, ManualTimeProvider time)
	{
		for (int round = 0; round < 4 && !(client.IsHandshakeComplete && server.IsHandshakeComplete); ++round)
		{
			time.Advance(EarliestTimeout(client, server));
			client.HandleTimeout();
			server.HandleTimeout();
			pump.Exchange();
		}

		static TimeSpan EarliestTimeout(DtlsEngine client, DtlsEngine server)
		{
			return (client.GetNextTimeout(), server.GetNextTimeout()) switch
			{
				({ } a, { } b) => a < b ? a : b,
				({ } a, null) => a,
				(null, { } b) => b,
				_ => throw new InvalidOperationException("No timer is armed.")
			};
		}
	}

	/// <summary>
	/// The flight that answers the ClientHello with the cookie in another handshake, as a socket that a client took over may still hold: the copy that the server resent on its timer, the client that had the socket before having taken the first.
	/// Its ServerHello has message_seq 1, like the one that answers the client's own ClientHello with the cookie.
	/// </summary>
	private static List<byte[]> AnswerToTheCookieOfAnotherHandshake(DtlsConfiguration clientContext, DtlsConfiguration serverContext, ManualTimeProvider time)
	{
		DtlsEngineOptions options = new() { TimeProvider = time };
		using DtlsEngine earlierClient = new(clientContext, options);
		using DtlsEngine earlierServer = new(serverContext, options);
		earlierClient.Handshake([], out _);
		SessionPump.Receive(earlierServer, SessionPump.Drain(earlierClient));
		SessionPump.Receive(earlierClient, SessionPump.Drain(earlierServer));
		SessionPump.Receive(earlierServer, SessionPump.Drain(earlierClient));
		SessionPump.Drain(earlierServer);
		time.Advance(earlierServer.GetNextTimeout() ?? throw new InvalidOperationException("No timer is armed."));
		earlierServer.HandleTimeout();
		return SessionPump.Drain(earlierServer);
	}

	[Test]
	[Covers("6347-4.2.3-4")]
	[Covers("9147-5.5-1")]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task HandshakeFragments_DoNotOverlap(DtlsProtocols protocol)
	{
		// A hybrid key share makes the DTLS 1.3 ClientHello and ServerHello, which go in the clear, span several datagrams of 256 bytes.
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.KeyExchangeGroups = protocol is DtlsProtocols.Dtls13 ? [TlsKeyExchangeGroup.X25519MLKEM768] : null;
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(clientOptions);
		using DtlsConfiguration serverContext = ServerContext();
		DtlsEngineOptions options = new() { DatagramMtu = 256 };
		using DtlsEngine client = new(clientContext, options);
		using DtlsEngine server = new(serverContext, options);
		SessionPump pump = new(client, server);

		pump.Handshake();
		List<string> ranges = [.. Ranges(pump.ClientDatagrams), .. Ranges(pump.ServerDatagrams)];

		// 9147-5.5-1 (and 6347-4.2.3-4 for DTLS 1.2): when a message is fragmented "The ranges MUST NOT overlap": each message, sent once, is cut into consecutive ranges from 0 to its length.
		await Assert.That(ranges.Count(static message => message.Contains(','))).IsGreaterThanOrEqualTo(2);
		await Assert.That(ranges).All(static message => message.StartsWith("ok", StringComparison.Ordinal));

		// Per unprotected message, "ok" when its fragments in sending order run from 0 to its length without gap or overlap, then the ranges.
		static List<string> Ranges(List<byte[]> datagrams)
		{
			List<(int Sequence, int Length, int Offset, int FragmentLength)> fragments = [];
			foreach (WireRecord record in datagrams.SelectMany(static datagram => WireRecord.Split(datagram)))
			{
				if (!record.IsUnified && record.Epoch is 0 && record.FirstByte is (byte)ContentType.Handshake)
				{
					fragments.AddRange(TrafficKeys.Fragments(record.Payload).Select(static fragment => (fragment[4] << 8 | fragment[5], fragment[1] << 16 | fragment[2] << 8 | fragment[3], fragment[6] << 16 | fragment[7] << 8 | fragment[8], fragment.Length - 12)));
				}
			}

			List<string> result = [];
			foreach (IGrouping<int, (int Sequence, int Length, int Offset, int FragmentLength)> message in fragments.GroupBy(static fragment => fragment.Sequence))
			{
				int next = 0;
				bool contiguous = true;
				foreach ((_, _, int offset, int length) in message)
				{
					contiguous &= offset == next;
					next = offset + length;
				}

				contiguous &= next == message.First().Length;
				result.Add((contiguous ? "ok " : "bad ") + string.Join(",", message.Select(static fragment => $"{fragment.Offset}+{fragment.FragmentLength}")));
			}

			return result;
		}
	}

	[Test]
	[Covers("9147-5.5-5")]
	public async Task RetransmittedFlights_RepeatTheirHandshakeBytes()
	{
		ManualTimeProvider time = new();
		using PskOnlyConnection connection = new(new DtlsEngineOptions { TimeProvider = time }, new DtlsEngineOptions { TimeProvider = time });
		DtlsEngine client = connection.Client;
		DtlsEngine server = connection.Server;
		client.Handshake([], out _);
		List<byte[]> hello = SessionPump.Drain(client);
		time.Advance(client.GetNextTimeout() ?? throw new InvalidOperationException("No timer."));
		client.HandleTimeout();
		List<byte[]> helloAgain = SessionPump.Drain(client);
		Receive(server, hello);
		List<byte[]> flight = SessionPump.Drain(server);
		time.Advance(server.GetNextTimeout() ?? throw new InvalidOperationException("No timer."));
		server.HandleTimeout();
		List<byte[]> flightAgain = SessionPump.Drain(server);
		TrafficKeys keys = connection.ServerHandshakeKeys;

		// 9147-5.5-5: "Senders MUST NOT change handshake message bytes upon retransmission": the ClientHello and ServerHello in the clear, and the EncryptedExtensions and Finished that the server's handshake keys protect under new record numbers.
		await Assert.That(Handshake(helloAgain, keys)).IsEqualTo(Handshake(hello, keys));
		await Assert.That(Handshake(flightAgain, keys)).IsEqualTo(Handshake(flight, keys));
		await Assert.That(Handshake(flight, keys).Split(' ')).Count().IsEqualTo(3);

		// The handshake fragments of each record, unprotected or opened with the keys, in hex.
		static string Handshake(List<byte[]> datagrams, TrafficKeys keys)
		{
			List<string> fragments = [];
			foreach (WireRecord record in datagrams.SelectMany(static datagram => WireRecord.Split(datagram)))
			{
				byte[]? content = record.IsUnified ? keys.TryOpen(record.Bytes) is { Type: ContentType.Handshake } opened ? opened.Content : null : record.Payload;
				fragments.AddRange(content is null ? [] : TrafficKeys.Fragments(content).Select(Convert.ToHexString));
			}

			return string.Join(" ", fragments);
		}
	}

	[Test]
	[Covers("9147-5.5-5")]
	public async Task RetransmittedClientHello_GetsTheSameStatelessHelloRetryRequest()
	{
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(ClientOptions(DtlsProtocols.Dtls13));
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(ServerOptions(DtlsProtocols.Dtls13));

		// RFC 9147, Section 3.1: a stateless server, as VerifyClientHello and so DtlsListener are, answers the retransmission with its HelloRetryRequest again, made anew, and Section 5.5 forbids changing its bytes: the cookie is the same for the same ClientHello within a key period.
		// Keys that rotate between the two answers give another cookie, so a difference is tried once more.
		(string first, string second) = HelloRetryRequests(clientContext, serverContext);
		if (first != second)
		{
			(first, second) = HelloRetryRequests(clientContext, serverContext);
		}

		await Assert.That(second).IsEqualTo(first);

		static (string First, string Second) HelloRetryRequests(DtlsConfiguration clientContext, DtlsConfiguration serverContext)
		{
			ManualTimeProvider time = new();
			using DtlsEngine client = new(clientContext, new DtlsEngineOptions { TimeProvider = time });
			client.Handshake([], out _);
			byte[] hello = SessionPump.Drain(client).Single();
			time.Advance(client.GetNextTimeout() ?? throw new InvalidOperationException("No timer."));
			client.HandleTimeout();
			byte[] helloAgain = SessionPump.Drain(client).Single();
			SocketAddress address = new IPEndPoint(IPAddress.Loopback, 5684).Serialize();
			return (Answer(hello), Answer(helloAgain));

			// The record of the answer repeats the record number of the ClientHello, which the retransmission changes; the message does not.
			string Answer(byte[] datagram)
			{
				byte[] response = new byte[2048];
				if (serverContext.VerifyClientHello(datagram, address, response, out int written) is not DtlsClientHelloStatus.CookieRequested)
				{
					throw new InvalidOperationException("No HelloRetryRequest.");
				}

				return Convert.ToHexString((ReadServerHello(response.AsSpan(0, written).ToArray()) ?? throw new InvalidOperationException("No HelloRetryRequest.")).Encode());
			}
		}
	}

	[Test]
	[Covers("6347-4.2.4-2")]
	[Covers("9147-4.2.1-3")]
	[Covers("9147-5.8.1-3")]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task ApplicationDataBeforeThePeersFinished_IsDiscarded(DtlsProtocols protocol)
	{
		using DtlsEngine client = ClientEngine(protocol);
		using DtlsEngine server = ServerEngine();
		client.Handshake([], out _);
		List<byte[]> toServer = SessionPump.Drain(client);
		List<byte[]> toClient = [];
		// Runs the handshake until one side completes and writes before the other has its Finished: the DTLS 1.3 client, or the DTLS 1.2 server.
		while (!client.IsHandshakeComplete && !server.IsHandshakeComplete)
		{
			SessionPump.Receive(server, toServer);
			toClient = SessionPump.Drain(server);
			if (!server.IsHandshakeComplete)
			{
				SessionPump.Receive(client, toClient);
				toServer = SessionPump.Drain(client);
			}
		}

		(DtlsEngine early, DtlsEngine late, List<byte[]> finished) = client.IsHandshakeComplete ? (client, server, toServer) : (server, client, toClient);
		byte[] data = SessionPump.Write(early, "early"u8);
		// In DTLS 1.2 the record of the new epoch comes after the ChangeCipherSpec that starts the epoch, and before the Finished of the epoch.
		List<WireRecord> records = [.. finished.SelectMany(static datagram => WireRecord.Split(datagram))];
		int changeCipherSpec = records.FindIndex(static record => record.FirstByte is (byte)ContentType.ChangeCipherSpec);
		SessionPump.Receive(late, records.Take(changeCipherSpec + 1).Select(static record => record.Bytes));

		TlsEngineStatus status = late.Handshake(data, out _);
		bool completedEarly = late.IsHandshakeComplete;
		SessionPump.Receive(late, records.Skip(changeCipherSpec + 1).Select(static record => record.Bytes));

		// 9147-5.8.1-3 and 9147-4.2.1-3 (6347-4.2.4-2 for DTLS 1.2): "Implementations MUST either discard or buffer all application data records for epoch 3 and above until they have received the Finished message from the peer."
		// This library discards it, and the handshake goes on; the record, not taken, is read when it comes again.
		await Assert.That(early == client).IsEqualTo(protocol is DtlsProtocols.Dtls13);
		await Assert.That(changeCipherSpec >= 0).IsEqualTo(protocol is DtlsProtocols.Dtls12);
		await Assert.That(status).IsEqualTo(TlsEngineStatus.NeedMoreData);
		await Assert.That(completedEarly).IsFalse();
		await Assert.That(late.IsHandshakeComplete).IsTrue();
		await Assert.That(SessionPump.Read(late, data)).IsEquivalentTo("early"u8.ToArray(), EqualityComparer<byte>.Default, CollectionOrdering.Matching);
	}
}
