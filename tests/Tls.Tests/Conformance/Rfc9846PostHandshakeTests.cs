using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using Tls.Protocol;
using Tls.Records;
using static Tls.Tests.Conformance.ConformanceHandshake;
using static Tls.Tests.Conformance.HandshakeEdits;

namespace Tls.Tests.Conformance;

/// <summary>New session tickets, KeyUpdate and alerts (RFC 9846, Sections 4.7.1, 4.7.3, 6 and Appendix A.1).</summary>
public class Rfc9846PostHandshakeTests : DtlsTestBase
{
	[Test]
	[Covers("9846-4.7.3-6")]
	public async Task RequestedKeyUpdate_IsNotAskedForAgainBeforeThePeersKeyUpdate()
	{
		// CCM_8 tolerates 2^7 records that fail authentication under one key, and asks the peer for new keys after half of them.
		DtlsClientOptions clientOptions = ClientOptions(DtlsProtocols.Dtls13);
		clientOptions.CipherSuites = [TlsCipherSuite.TLS_AES_128_CCM_8_SHA256];
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.CipherSuites = [TlsCipherSuite.TLS_AES_128_CCM_8_SHA256];
		ManualTimeProvider time = new();
		using DtlsEngine client = ClientEngine(clientOptions, new DtlsEngineOptions { TimeProvider = time });
		using DtlsEngine server = ServerEngine(serverOptions, new DtlsEngineOptions { TimeProvider = time });
		new SessionPump(client, server) { Time = time }.Handshake();
		List<(HandshakeType Type, byte[] Body)> sent = RecordMessages(server);
		byte[] message = new byte[64];

		ReadForgeries(64);
		SessionPump.Receive(client, SessionPump.Drain(server));
		// The client's KeyUpdate, which answers the request at once, is held back; its ACK of the request follows on the ACK timer and reaches the server.
		List<byte[]> answer = SessionPump.Drain(client);
		time.Advance(client.Core.AckTimeout ?? throw new InvalidOperationException("The client has no ACK due."));
		client.HandleTimeout();
		SessionPump.Receive(server, SessionPump.Drain(client));
		int serverEpochBits = SessionPump.Write(server, "acknowledged"u8)[0] & 3;
		ReadForgeries(10);
		int beforeThePeersKeyUpdate = Requests();
		SessionPump.Receive(server, answer);

		// 9846-4.7.3-6: "Until receiving a subsequent KeyUpdate from the peer, the sender MUST NOT send another KeyUpdate with request_update set to "update_requested"": once its KeyUpdate is acknowledged the server writes epoch 4, and more forgeries under the client's epoch 3 draw no second request while the client's own KeyUpdate has not arrived.
		await Assert.That(serverEpochBits).IsEqualTo(0);
		await Assert.That(beforeThePeersKeyUpdate).IsEqualTo(1);
		await AssertRoundTripAsync(client, server);

		void ReadForgeries(int count)
		{
			for (int forged = 0; forged < count; ++forged)
			{
				byte[] record = client.Core.ProtectRecord(ContentType.ApplicationData, "forged"u8);
				record[^1] ^= 1;
				server.Read(record, message, out _, out _);
			}
		}

		int Requests()
		{
			return sent.Count(static message => message is { Type: HandshakeType.KeyUpdate, Body: [1] });
		}
	}

	[Test]
	[Covers("9846-4.7.1-12")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task TicketLifetime_IsAtMostSevenDays(TestProtocol protocol)
	{
		DtlsServerOptions longer = ServerOptions();
		longer.TicketLifetime = TimeSpan.FromSeconds(NewSessionTicketMessage.MaxLifetimeSeconds + 1);
		DtlsServerOptions longest = ServerOptions();
		longest.TicketLifetime = TimeSpan.FromSeconds(NewSessionTicketMessage.MaxLifetimeSeconds);
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), longest);
		List<(HandshakeType Type, byte[] Body)> sent = RecordMessages(peers.Server);
		peers.Handshake();
		peers.DeliverPending();

		NewSessionTicketMessage ticket = NewSessionTicketMessage.Parse13(sent.First(static message => message.Type is HandshakeType.NewSessionTicket).Body);

		// 9846-4.7.1-12: "Servers MUST NOT use any value greater than 604800 seconds (7 days)."
		await Assert.That(() => ProtocolPeers.CreateServerConfiguration(protocol, longer)).Throws<ArgumentOutOfRangeException>();
		await Assert.That(ticket.LifetimeSeconds).IsGreaterThan(0u);
		await Assert.That(ticket.LifetimeSeconds).IsLessThanOrEqualTo(NewSessionTicketMessage.MaxLifetimeSeconds);
	}

	[Test]
	[Covers("9846-4.7.1-6")]
	public async Task TicketFromASuiteOfAnotherHash_IsSkippedForAFullHandshake()
	{
		DtlsClientOptions clientOptions = ClientOptions(DtlsProtocols.Dtls13);
		clientOptions.CipherSuites = [TlsCipherSuite.TLS_AES_256_GCM_SHA384, TlsCipherSuite.TLS_AES_128_GCM_SHA256];
		clientOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.X25519];
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.CipherSuites = [TlsCipherSuite.TLS_AES_256_GCM_SHA384, TlsCipherSuite.TLS_AES_128_GCM_SHA256];
		// No HelloRetryRequest, after which the client would leave out a ticket that the selected suite cannot resume.
		serverOptions.CookieRequired = false;
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(clientOptions);
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(serverOptions);
		TlsCipherSuite first;
		using (DtlsEngine firstClient = new(clientContext))
		using (DtlsEngine firstServer = new(serverContext))
		{
			new SessionPump(firstClient, firstServer).Handshake();
			first = firstServer.NegotiatedCipherSuite;
		}

		using DtlsEngine client = new(clientContext);
		using DtlsEngine server = new(serverContext);
		// The next ClientHello offers the SHA-384 ticket but SHA-256 suites alone.
		// Editing the ClientHello invalidates its binder, so successful negotiation shows that the server skipped the ticket.
		List<ClientHello> offered = [];
		client.Core.OutgoingMessageFilter = (message, body) =>
		{
			if (message is not HandshakeType.ClientHello)
			{
				return body;
			}

			ClientHello hello = ClientHello.Parse(body);
			offered.Add(HandshakeEdits.With(hello, cipherSuites: [.. hello.CipherSuites.Where(static suite => suite is not (ushort)TlsCipherSuite.TLS_AES_256_GCM_SHA384)]));
			return offered[^1].Encode();
		};

		new SessionPump(client, server).Handshake();

		// 9846-4.7.1-6: "Any ticket MUST only be resumed with a cipher suite that has the same KDF hash algorithm as that used to establish the original connection": the server passes over the ticket and completes a full handshake in the SHA-256 suite.
		await Assert.That(first).IsEqualTo(TlsCipherSuite.TLS_AES_256_GCM_SHA384);
		await Assert.That(offered.Single().FindExtension(ExtensionType.PreSharedKey)).IsNotNull();
		await Assert.That(server.IsResumed).IsFalse();
		await Assert.That(server.NegotiatedCipherSuite).IsEqualTo(TlsCipherSuite.TLS_AES_128_GCM_SHA256);
		await Assert.That(client.GetRemoteCertificate()?.Thumbprint).IsEqualTo(Cert.Thumbprint);
		await AssertRoundTripAsync(client, server);
	}

	[Test]
	[Covers("9846-4.7.1-13")]
	[Arguments(-1, true)]
	[Arguments(1, false)]
	public async Task TicketWithALifetimeBeyondSevenDays_IsOfferedForSevenDaysAtMost(int secondsAfterSevenDays, bool offered)
	{
		ManualTimeProvider time = new();
		// The certificate outlives the ticket so that only ticket expiry affects resumption.
		using X509Certificate2 certificate = TestCertificateFactory.CreateEcdsaSelfSigned(TimeSpan.FromDays(30));
		// A ClientHello that fits one datagram.
		DtlsClientOptions clientOptions = new() { TargetHost = "localhost", CertificateValidator = Trusting(certificate), EnabledProtocols = DtlsProtocols.Dtls13, KeyExchangeGroups = [TlsKeyExchangeGroup.X25519] };
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(clientOptions);
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(new DtlsServerOptions { ServerCertificateContexts = [TestCredentials.Context(certificate)] });
		using (DtlsEngine firstClient = new(clientContext, new DtlsEngineOptions { TimeProvider = time }))
		using (DtlsEngine firstServer = new(serverContext, new DtlsEngineOptions { TimeProvider = time }))
		{
			// A ticket_lifetime of 30 days, beyond the 7 days a server may give (RFC 9846, Section 4.7.1).
			firstServer.Core.OutgoingMessageFilter = static (message, body) => message is HandshakeType.NewSessionTicket ? [0x00, 0x27, 0x8D, 0x00, .. body.AsSpan(4)] : body;
			new SessionPump(firstClient, firstServer) { Time = time }.Handshake();
		}

		time.Advance(TimeSpan.FromDays(7) + TimeSpan.FromSeconds(secondsAfterSevenDays));
		using DtlsEngine client = new(clientContext, new DtlsEngineOptions { TimeProvider = time });

		// 9846-4.7.1-13: "Clients MUST NOT use tickets for longer than 7 days after issuance, regardless of the ticket_lifetime".
		await Assert.That(ConformanceHandshake.FirstClientHello(client).FindExtension(ExtensionType.PreSharedKey) is not null).IsEqualTo(offered);
	}

	[Test]
	[Covers("9846-4.7.1-16")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task TicketAgeAdd_IsFreshForEachTicket(TestProtocol protocol)
	{
		using ProtocolEndpoints endpoints = new(protocol, ClientOptions(protocol), ServerOptions());
		List<uint> ageAdds = [];
		for (int i = 0; i < 3; ++i)
		{
			using ProtocolPeers peers = endpoints.CreatePeers();
			List<(HandshakeType Type, byte[] Body)> sent = RecordMessages(peers.Server);
			peers.Handshake();
			peers.DeliverPending();
			ageAdds.AddRange(sent.Where(static message => message.Type is HandshakeType.NewSessionTicket).Select(static message => NewSessionTicketMessage.Parse13(message.Body).AgeAdd));
		}

		// 9846-4.7.1-16: "The server MUST generate a fresh value for each ticket it sends", for the full handshake and both resumptions alike, and for each of the two tickets of a connection.
		await Assert.That(ageAdds).Count().IsEqualTo(6);
		await Assert.That(ageAdds.Distinct()).Count().IsEqualTo(6);
	}

	[Test]
	[Covers("9846-6-8")]
	[Arguments(TestProtocol.Tls13, (byte)2)]
	[Arguments(TestProtocol.Tls13, (byte)1)]
	[Arguments(TestProtocol.Dtls13, (byte)2)]
	[Arguments(TestProtocol.Dtls13, (byte)1)]
	public async Task UnknownAlert_EndsTheConnection(TestProtocol protocol, byte level)
	{
		// 9846-6-8: "Unknown Alert types MUST be treated as error alerts."
		// 0xfe is assigned to no alert, and 1.3 ignores the level (Section 6).
		await AssertAlertEndsTheConnectionAsync(protocol, level, 0xfe);
	}

	[Test]
	[Covers("9846-6-7")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ErrorAlertAtWarningLevel_EndsTheConnection(TestProtocol protocol)
	{
		// 9846-6-7: the alerts of Section 6.2, such as unsupported_certificate, "MUST be treated as error alerts when received regardless of the AlertLevel in the message."
		await AssertAlertEndsTheConnectionAsync(protocol, 1, (byte)TlsAlertDescription.UnsupportedCertificate);
	}

	private async Task AssertAlertEndsTheConnectionAsync(TestProtocol protocol, byte level, byte description)
	{
		using ProtocolPeers peers = Connect(protocol);

		TlsException? failure = await Assert.That(() => peers.DeliverTo(peers.Client, [peers.Server.Core.ProtectRecord(ContentType.Alert, [level, description])])).Throws<TlsException>();

		await Assert.That(failure?.Error).IsEqualTo(TlsError.AlertReceived);
		await Assert.That(failure?.Alert).IsEqualTo((TlsAlertDescription)description);
		await Assert.That(() => peers.Write(peers.Client, "ping"u8)).Throws<TlsException>();
	}

	[Test]
	[Covers("9846-6-3")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task FailedConnection_SendsAndReceivesNothingMore(TestProtocol protocol)
	{
		using ProtocolPeers peers = Connect(protocol);

		// A ClientHello after the handshake fails the server with unexpected_message (Section 4.2.2), which it sends to the client.
		// The data that the client writes after it comes next, as TLS numbers records in the order they go.
		peers.Client.Core.SendPostHandshakeMessage(HandshakeType.ClientHello, [0]);
		List<byte[]> clientHello = peers.Drain(peers.Client);
		byte[] pending = peers.Write(peers.Client, "after"u8);
		TlsAlertDescription? sent = Refusal(() => peers.DeliverTo(peers.Server, clientHello));
		TlsAlertDescription? received = Refusal(() => peers.DeliverTo(peers.Client, peers.Drain(peers.Server)));

		// 9846-6-3: on a fatal alert both sides "MUST NOT allow any further data to be sent or received on the connection."
		await Assert.That(sent).IsEqualTo(TlsAlertDescription.UnexpectedMessage);
		await Assert.That(received).IsEqualTo(TlsAlertDescription.UnexpectedMessage);
		await Assert.That(() => peers.Read(peers.Server, pending)).Throws<TlsException>();
		await Assert.That(() => peers.Write(peers.Server, "data"u8)).Throws<TlsException>();
		await Assert.That(() => peers.Write(peers.Client, "data"u8)).Throws<TlsException>();
		await Assert.That(() => peers.Read(peers.Client, peers.Write(peers.Server, "data"u8))).Throws<TlsException>();
	}

	[Test]
	[Covers("9846-6-3")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task OutputQueuedBeforeThePeersFatalAlert_GoesWithTheSessionAsTheAlertArrives(TestProtocol protocol)
	{
		using ProtocolPeers peers = Connect(protocol);
		// The client queues a KeyUpdate, which waits to be drained, as the server fails with internal_error, whose alert the client then reads.
		peers.Client.Core.UpdateKeys();
		peers.Server.Core.FailWith(new InvalidOperationException("The server failed."), TlsAlertDescription.InternalError);
		TlsAlertDescription? received = Refusal(() => peers.DeliverTo(peers.Client, peers.Drain(peers.Server)));

		// 9846-6-3: once the peer's fatal alert arrived, "any further data" includes what the client queued before it: the KeyUpdate goes with the session, and nothing is left to drain.
		await Assert.That(received).IsEqualTo(TlsAlertDescription.InternalError);
		await Assert.That(peers.Client.HasPendingOutput).IsFalse();
		await Assert.That(peers.Drain(peers.Client)).IsEmpty();
	}

	[Test]
	[Covers("9846-A.1-1")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ClientAlertAfterTheServerHello_IsUnderTheHandshakeKeys(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptions());
		// An EncryptedExtensions with key_share, which belongs in the ServerHello, so the client refuses it with illegal_parameter.
		peers.Server.Core.OutgoingMessageFilter = static (message, body) => message is HandshakeType.EncryptedExtensions ? [0, 4, 0, 51, 0, 0] : body;

		TlsAlertDescription? alert = Refusal(peers.Handshake);
		// The failure stopped the handshake before it took the alert.
		List<byte[]> sent = peers.Drain(peers.Client);

		// 9846-A.1-1: a client sending such alerts "SHOULD first rekey to the handshake keys if possible", and it has them once it processed the ServerHello.
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
		if (protocol.IsStream)
		{
			// A protected record, of application_data on the wire (RFC 9846, Section 5.2), after any ChangeCipherSpec of middlebox compatibility mode; the server opens it with the handshake keys of the client, the only ones the client has, and reads the alert.
			List<TlsRecord> records = ConformanceHandshake.TlsRecords(sent);
			await Assert.That(string.Join(",", records.Where(static record => record.Type is not ContentType.ChangeCipherSpec).Select(static record => record.Type))).IsEqualTo(nameof(ContentType.ApplicationData));
			await Assert.That(Refusal(() => peers.DeliverTo(peers.Server, sent))).IsEqualTo(TlsAlertDescription.IllegalParameter);
			return;
		}

		// The handshake keys are epoch 2 in DTLS (RFC 9147, Section 6.1).
		byte[] datagram = sent.Single();
		await Assert.That(RecordFramer.TryRead(datagram, 0, out RawRecord record) && record.IsUnified).IsTrue();
		await Assert.That(RecordFramer.TryRead(datagram, 0, out record) ? record.Epoch : 0).IsEqualTo(2UL);
		await Assert.That(RecordFramer.TryRead(datagram, 0, out record) && record.Length == datagram.Length).IsTrue();
	}
}
