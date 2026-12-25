using System.Buffers.Binary;
using System.Security.Cryptography.X509Certificates;
using Tls.Engine;
using Tls.Protocol;
using Tls.Records;
using Tls.Tests.Conformance;

namespace Tls.Tests;

/// <summary>How DTLS 1.3 flights are acknowledged (RFC 9147, Section 7).</summary>
public class AcknowledgementTests : DtlsTestBase
{
	[Test]
	[Covers("9147-7.2-3")]
	[Covers("9147-7.2-5")]
	public async Task PartOfTheClientsFinalFlight_AcknowledgesTheServerFlight()
	{
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(ClientOptionsWithCertificate(clientCertificate, DtlsProtocols.Dtls13));
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(ServerOptionsTrusting(clientCertificate, required: true));
		ManualTimeProvider time = new();
		// The small MTU spreads the client's certificate over several datagrams.
		using DtlsEngine client = new(clientContext, new DtlsEngineOptions { DatagramMtu = 256, TimeProvider = time });
		using DtlsEngine server = new(serverContext, new DtlsEngineOptions { TimeProvider = time });
		RunRounds(client, server, 2);

		// Losing the first datagram leaves the client's Certificate incomplete.
		SessionPump.Receive(server, SessionPump.Drain(client).Skip(1));
		SessionPump.Drain(server);
		time.Advance(TimeSpan.FromSeconds(2));
		server.HandleTimeout();

		// RFC 9147, Section 7.2: any record of the answer acknowledges the whole flight, so the server does not resend it; it only acknowledges what arrived, under its application keys (Sections 7 and 7.1).
		await Assert.That(server.IsHandshakeComplete).IsFalse();
		await Assert.That(RecordEpochs(SessionPump.Drain(server))).All(static epoch => epoch is 3);
	}

	[Test]
	[Covers("9147-7.1-3")]
	public async Task PartOfAFlight_IsAcknowledgedAfterAQuarterOfTheTimer()
	{
		ManualTimeProvider time = new();
		using DtlsConfiguration serverContext = ServerContext();
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { TimeProvider = time });
		// The small MTU spreads the server's flight over several datagrams.
		using DtlsEngine server = new(serverContext, new DtlsEngineOptions { DatagramMtu = 256, TimeProvider = time });
		RunRounds(client, server, 1);
		SessionPump.Receive(server, SessionPump.Drain(client));
		List<byte[]> flight = SessionPump.Drain(server);

		// The last two datagrams are lost, so no gap shows, but the rest of the flight does not follow.
		SessionPump.Receive(client, flight.Take(flight.Count - 2));
		TimeSpan? ackTimer = client.GetNextTimeout();
		time.Advance(ackTimer ?? throw new InvalidOperationException("No timer is armed."));
		client.HandleTimeout();
		List<byte[]> ack = SessionPump.Drain(client);
		SessionPump.Receive(server, ack);
		List<byte[]> resent = SessionPump.Drain(server);
		SessionPump.Receive(client, resent);

		// RFC 9147, Section 7.1: an ACK a quarter of the retransmission timer, which the measured round trip set to 100 ms, after the first record; Section 7.2: the server resends at once what the ACK leaves out.
		await Assert.That(ackTimer).IsEqualTo(TimeSpan.FromMilliseconds(25));
		await Assert.That(ack).HasSingleItem();
		await Assert.That(resent.Sum(static datagram => datagram.Length)).IsLessThan(flight.Sum(static datagram => datagram.Length));
		await Assert.That(client.IsHandshakeComplete).IsTrue();
	}

	[Test]
	[Covers("9147-5.7-C1")]
	[Covers("9147-7-3")]
	public async Task NewSessionTicket_IsAcknowledgedOnTheAckTimer()
	{
		ManualTimeProvider time = new();
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { TimeProvider = time });
		using DtlsEngine server = ServerEngine(options: new DtlsEngineOptions { TimeProvider = time });
		new SessionPump(client, server).Handshake();
		TimeSpan? ackTimer = client.GetNextTimeout();
		time.Advance(ackTimer ?? throw new InvalidOperationException("No timer is armed."));
		client.HandleTimeout();
		List<byte[]> ack = SessionPump.Drain(client);
		SessionPump.Receive(server, ack);

		// RFC 9147, Section 7: post-handshake messages are acknowledged "potentially subject to some delay", here a quarter of the timer, after which the server stops resending the ticket.
		await Assert.That(ackTimer).IsEqualTo(TimeSpan.FromMilliseconds(25));
		await Assert.That(ack).HasSingleItem();
		await Assert.That(WaitsForNothing(server)).IsTrue();
	}

	[Test]
	[Covers("9147-5.7-C1")]
	public async Task ClientsFinalFlight_IsAcknowledgedAheadOfTheNewSessionTicket()
	{
		ManualTimeProvider time = new();
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { TimeProvider = time });
		using DtlsEngine server = ServerEngine(options: new DtlsEngineOptions { TimeProvider = time });
		RunRounds(client, server, 2);

		SessionPump.Receive(server, SessionPump.Drain(client));
		List<byte[]> answer = SessionPump.Drain(server);
		SessionPump.Receive(client, answer.Take(1));

		// RFC 9147, Section 7.1: the final flight is acknowledged at once, so the first datagram that follows it ends the client's retransmissions.
		await Assert.That(answer).Count().IsEqualTo(2);
		await Assert.That(WaitsForNothing(client)).IsTrue();
	}

	[Test]
	[Covers("9147-5.8.4-1")]
	public async Task Tickets_GoOutAsOneFlight_ThatIsResentWholeAndEndsWithOneAck()
	{
		ManualTimeProvider time = new();
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.TicketsPerHandshake = 3;
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls13);
		using DtlsEngine client = new(clientContext, new DtlsEngineOptions { TimeProvider = time });
		using DtlsEngine server = ServerEngine(serverOptions, new DtlsEngineOptions { TimeProvider = time });
		List<(HandshakeType Type, byte[] Body)> sent = Conformance.HandshakeEdits.RecordMessages(server);
		RunRounds(client, server, 2);

		SessionPump.Receive(server, SessionPump.Drain(client));
		int ticketsSent = sent.Count(static message => message.Type is HandshakeType.NewSessionTicket);
		// The ACK of the client's final flight goes first, in a datagram of its own, and the tickets after it are lost.
		List<byte[]> answer = SessionPump.Drain(server);
		SessionPump.Receive(client, answer.Take(1));
		int cachedAfterLoss = ResumptionTests.CachedTickets(clientContext);
		SessionPump.Receive(client, FireNextTimer(server, time));
		int cachedAfterRetransmission = ResumptionTests.CachedTickets(clientContext);
		time.Advance(client.Core.AckTimeout ?? throw new InvalidOperationException("The client acknowledges nothing."));
		client.HandleTimeout();
		List<byte[]> acks = SessionPump.Drain(client);
		SessionPump.Receive(server, acks);

		// RFC 9147, Section 5.8.4: "a server MAY send multiple NewSessionTicket messages at once without awaiting ACKs for earlier NewSessionTicket messages first".
		// The three are one flight, so its timer resends all of them, and one ACK ends it (Section 7).
		await Assert.That(ticketsSent).IsEqualTo(3);
		await Assert.That(answer).Count().IsEqualTo(2);
		await Assert.That(cachedAfterLoss).IsEqualTo(0);
		await Assert.That(cachedAfterRetransmission).IsEqualTo(3);
		await Assert.That(acks).HasSingleItem();
		await Assert.That(WaitsForNothing(server)).IsTrue();
	}

	[Test]
	[Covers("9147-7.1-9")]
	public async Task Ack_ListsAsManyRecordsAsOneDatagramHolds()
	{
		ManualTimeProvider time = new();
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { TimeProvider = time });
		using DtlsEngine server = ServerEngine(options: new DtlsEngineOptions { TimeProvider = time });
		new SessionPump(client, server) { Time = time }.Handshake();

		for (int ticket = 0; ticket < 80; ++ticket)
		{
			server.Core.SendPostHandshakeMessage(HandshakeType.NewSessionTicket, new NewSessionTicketMessage { LifetimeSeconds = 60, Nonce = [(byte)ticket], Ticket = [1, 2, 3] }.Encode13());
		}

		SessionPump.Receive(client, SessionPump.Drain(server));
		List<byte[]> acks = FireNextTimer(client, time);

		// RFC 9147, Section 7.1: one ACK holds as many record numbers as a 1200-byte datagram fits, more than a list of 64 would keep.
		// A record number takes 16 bytes, and the record adds a 5-byte header, the content type and a 16-byte tag to the 2-byte length of the list.
		await Assert.That(acks).HasSingleItem();
		await Assert.That((acks[0].Length - 24) / 16).IsGreaterThan(64);
		await Assert.That(acks[0].Length).IsLessThanOrEqualTo(1200);
	}

	[Test]
	[Covers("9147-7-3")]
	[Covers("9147-7-4")]
	public async Task FinalFlightOfMoreRecordsThanAnAckLists_IsAcknowledgedInTwo()
	{
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateLong(4000);
		ManualTimeProvider clientTime = new();
		ManualTimeProvider serverTime = new();
		DtlsServerOptions serverOptions = ServerOptionsTrusting(clientCertificate, required: true);
		serverOptions.CertificateDecompressionAlgorithms = [];
		serverOptions.TicketsPerHandshake = 0;
		using DtlsEngine client = ClientEngine(ClientOptionsWithCertificate(clientCertificate, DtlsProtocols.Dtls13), new DtlsEngineOptions { DatagramMtu = EngineCore.MinDatagramMtu, TimeProvider = clientTime });
		using DtlsEngine server = ServerEngine(serverOptions, new DtlsEngineOptions { DatagramMtu = EngineCore.MinDatagramMtu, TimeProvider = serverTime });
		RunRounds(client, server, 2);
		SessionPump.Receive(server, SessionPump.Drain(client));

		// The client's timer brings the rest of its flight, more than twenty records, before the server's ACK timer runs.
		for (int timer = 0; timer < 8 && !server.IsHandshakeComplete; ++timer)
		{
			SessionPump.Receive(server, FireNextTimer(client, clientTime));
		}

		bool completed = server.IsHandshakeComplete;
		int acks = 0;
		for (List<byte[]> sent = SessionPump.Drain(server); sent is not []; sent = server.Core.AckTimeout is null ? [] : FireNextTimer(server, serverTime))
		{
			SessionPump.Receive(client, sent);
			++acks;
		}

		// An ACK of 256 bytes lists fourteen records, and the ACK timer sends another for the rest, so the client has nothing left to resend.
		await Assert.That(completed).IsTrue();
		await Assert.That(acks).IsEqualTo(2);
		await Assert.That(WaitsForNothing(client)).IsTrue();
	}

	[Test]
	[Covers("9147-7-3")]
	public async Task KeyUpdateAfterAGap_IsAcknowledgedOnceTheMessageBeforeItIsProcessed()
	{
		ManualTimeProvider time = new();
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { TimeProvider = time });
		using DtlsEngine server = ServerEngine(options: new DtlsEngineOptions { TimeProvider = time });
		new SessionPump(client, server) { Time = time }.Handshake();

		// A ticket, then a KeyUpdate, each in a datagram of its own; the ticket is delayed, so the KeyUpdate arrives after a gap and is buffered.
		server.Core.SendPostHandshakeMessage(HandshakeType.NewSessionTicket, new NewSessionTicketMessage { LifetimeSeconds = 60, Nonce = [1], Ticket = [1, 2, 3] }.Encode13());
		List<byte[]> ticket = SessionPump.Drain(server);
		server.Core.UpdateKeys();
		List<byte[]> keyUpdate = SessionPump.Drain(server);
		SessionPump.Receive(client, keyUpdate);
		bool acknowledgedEarly = client.HasPendingOutput || client.Core.AckTimeout is not null;
		SessionPump.Receive(client, ticket);
		time.Advance(client.Core.AckTimeout ?? TimeSpan.Zero);
		client.HandleTimeout();
		SessionPump.Receive(server, SessionPump.Drain(client));

		// RFC 9147, Section 7: after the handshake a record is acknowledged only once processed, as the server switches keys on the ACK of its KeyUpdate (Section 8), which the client has not processed yet.
		// One ACK then covers both records, so the server writes under its new keys and resends neither message.
		await Assert.That(ticket).HasSingleItem();
		await Assert.That(keyUpdate).HasSingleItem();
		await Assert.That(acknowledgedEarly).IsFalse();
		await Assert.That(KeyUpdateTests.WriteEpoch(server.WriteRecord("s"u8))).IsEqualTo(0);
		await Assert.That(WaitsForNothing(server)).IsTrue();
		await AssertRoundTripAsync(client, server);
	}

	[Test]
	[Covers("9147-7-3")]
	public async Task ClientCertificateAwaitingValidation_IsNotAcknowledgedUntilValidated()
	{
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		ManualTimeProvider time = new();
		using DtlsEngine client = ClientEngine(ClientOptionsWithCertificate(clientCertificate, DtlsProtocols.Dtls13), new DtlsEngineOptions { TimeProvider = time });
		using DtlsEngine server = ServerEngine(ServerOptionsTrusting(clientCertificate, required: false), new DtlsEngineOptions { TimeProvider = time });
		new SessionPump(client, server) { Time = time }.Handshake();

		server.RequestClientCertificate();
		SessionPump.Receive(client, SessionPump.Drain(server));
		byte[] message = new byte[DtlsEngine.MaxPlaintextRecordSize];
		TlsEngineStatus status = TlsEngineStatus.NeedMoreData;
		foreach (byte[] datagram in SessionPump.Drain(client))
		{
			status = server.Read(datagram, message, out _, out _);
		}

		bool acknowledgedEarly = server.HasPendingOutput || server.Core.AckTimeout is not null;
		server.AcceptWithDefaultValidation();
		TlsEngineStatus resumed = server.Read([], message, out _, out _);
		List<byte[]> ack = SessionPump.Drain(server);
		SessionPump.Receive(client, ack);
		// The client acknowledges the CertificateRequest on its own ACK timer.
		time.Advance(client.Core.AckTimeout ?? TimeSpan.Zero);
		client.HandleTimeout();
		SessionPump.Drain(client);

		// RFC 9147, Section 7: the client's Finished is processed only once the application has validated the certificate before it, so it is acknowledged then, and at once, as the answer ends the exchange.
		await Assert.That(status).IsEqualTo(TlsEngineStatus.NeedsCertificateValidation);
		await Assert.That(acknowledgedEarly).IsFalse();
		await Assert.That(resumed).IsEqualTo(TlsEngineStatus.NeedMoreData);
		await Assert.That(ack).HasSingleItem();
		await Assert.That(WaitsForNothing(client)).IsTrue();
		await Assert.That(server.GetRemoteCertificate()?.Thumbprint).IsEqualTo(clientCertificate.Thumbprint);
	}

	[Test]
	[Covers("9147-5.8.3-1")]
	[Covers("9147-7.1-3")]
	public async Task LargeClientCertificateAfterTheHandshake_GoesThroughOnItsAcksAlone()
	{
		using X509Certificate2 clientCertificate = CreateLargeCertificate();
		ManualTimeProvider time = new();
		(DtlsEngine client, DtlsEngine server) = LargeAnswerSessions(clientCertificate, time);
		using (client)
		using (server)
		{
			SessionPump pump = new(client, server) { Time = time };
			pump.Handshake();
			long start = time.GetTimestamp();

			server.RequestClientCertificate();
			// The pump moves the clock on to the ACK timers alone, so that no retransmission timer fires.
			for (int exchange = 0; exchange < 8 && server.Core.IsClientAuthenticationOutstanding; ++exchange)
			{
				pump.Exchange();
			}

			// RFC 9147, Section 5.8.3: the answer goes out ten records at a time, "sending more when messages are acknowledged".
			// After the handshake too the server acknowledges the part of the Certificate that it has buffered once the rest does not follow at once (Section 7.1), so the client goes on at once rather than on its timer, which would double at every transmission and run out before the answer did.
			await Assert.That(server.Core.IsClientAuthenticationOutstanding).IsFalse();
			await Assert.That(server.GetRemoteCertificate()?.Thumbprint).IsEqualTo(clientCertificate.Thumbprint);
			await Assert.That(client.Core.GetUnacknowledgedRecords(FlightCategory.ClientAuthentication)).IsEmpty();
			await Assert.That(time.GetElapsedTime(start)).IsLessThan(TimeSpan.FromSeconds(2));
		}
	}

	[Test]
	[Covers("9147-7-3")]
	public async Task LargeClientCertificate_IsAcknowledgedAsItArrives_AndItsFinishedOnceValidated()
	{
		using X509Certificate2 clientCertificate = CreateLargeCertificate();
		ManualTimeProvider time = new();
		(DtlsEngine client, DtlsEngine server) = LargeAnswerSessions(clientCertificate, time);
		using (client)
		using (server)
		{
			int awaitingAtValidation = -1;
			SessionPump pump = new(client, server)
			{
				Time = time,
				Validate = engine =>
				{
					if (engine == server && server.IsHandshakeComplete)
					{
						// Whatever the server has sent by the time its application validates reaches the client first.
						SessionPump.Receive(client, SessionPump.Drain(server));
						awaitingAtValidation = client.Core.GetUnacknowledgedRecords(FlightCategory.ClientAuthentication).Length;
					}

					engine.AcceptWithDefaultValidation();
					return null;
				}
			};
			pump.Handshake();

			server.RequestClientCertificate();
			for (int exchange = 0; exchange < 8 && server.Core.IsClientAuthenticationOutstanding; ++exchange)
			{
				pump.Exchange();
			}

			// RFC 9147, Section 7: the records of the Certificate are acknowledged once buffered, while the server waits for the rest; the record of the Finished only once the application has validated the certificate, which processes it, and then at once.
			await Assert.That(awaitingAtValidation).IsGreaterThan(0);
			await Assert.That(awaitingAtValidation).IsLessThan(EngineCore.MaxRecordsPerTransmission);
			await Assert.That(client.Core.GetUnacknowledgedRecords(FlightCategory.ClientAuthentication)).IsEmpty();
			await Assert.That(server.GetRemoteCertificate()?.Thumbprint).IsEqualTo(clientCertificate.Thumbprint);
		}
	}

	[Test]
	[Covers("9147-7.1-3")]
	[Covers("9147-7.1-5")]
	public async Task LargeCertificateRequest_IsAcknowledgedInPart_AndAnsweredOnceWhole()
	{
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		ManualTimeProvider time = new();
		DtlsEngineOptions options = new() { DatagramMtu = 256, TimeProvider = time };
		DtlsServerOptions serverOptions = ServerOptionsTrusting(clientCertificate, required: false);
		// The client's issuer comes last in a CertificateRequest spanning more than ten records.
		serverOptions.ClientCertificateIssuers = [.. Enumerable.Range(0, 60).Select(static index => (ReadOnlyMemory<byte>)new X500DistinguishedName($"CN=Example CA {index:D2}, O=Example Organization").RawData), clientCertificate.IssuerName.RawData];
		using DtlsEngine client = ClientEngine(ClientOptionsWithCertificate(clientCertificate, DtlsProtocols.Dtls13), options);
		using DtlsEngine server = ServerEngine(serverOptions, options);
		SessionPump pump = new(client, server) { Time = time };
		pump.Handshake();
		List<(HandshakeType Type, byte[] Body)> answered = Conformance.HandshakeEdits.RecordMessages(client);

		server.RequestClientCertificate();
		List<int> transmissions = [];
		for (List<byte[]> transmission = SessionPump.Drain(server); transmissions.Count < 8; transmission = SessionPump.Drain(server))
		{
			transmissions.Add(transmission.Count);
			SessionPump.Receive(client, transmission);
			if (answered.Count is not 0)
			{
				break;
			}

			// The rest of the request does not follow at once: the client acknowledges what it has on its ACK timer, which has the server go on.
			time.Advance(client.Core.AckTimeout ?? throw new InvalidOperationException("No ACK is scheduled."));
			client.HandleTimeout();
			SessionPump.Receive(server, SessionPump.Drain(client));
		}

		bool ackTimerArmed = client.Core.AckTimeout is not null;
		pump.Exchange();

		// RFC 9147, Section 7.1: the client acknowledges the part of the request that it has, as the rest does not follow at once, and the server sends ten records at a time (Section 5.8.3).
		// Once the client has the whole request it answers at once, which acknowledges the request implicitly, so no ACK of its last records follows ("ACKs SHOULD NOT be sent for these flights unless the responding flight cannot be generated immediately").
		await Assert.That(transmissions.Count).IsGreaterThan(1);
		await Assert.That(transmissions).All(static datagrams => datagrams <= EngineCore.MaxRecordsPerTransmission);
		await Assert.That(answered[^1].Type).IsEqualTo(HandshakeType.Finished);
		await Assert.That(ackTimerArmed).IsFalse();
		await Assert.That(server.Core.IsClientAuthenticationOutstanding).IsFalse();
		await Assert.That(server.GetRemoteCertificate()?.Thumbprint).IsEqualTo(clientCertificate.Thumbprint);
	}

	[Test]
	[Covers("9147-5.8.3-1")]
	[Covers("9147-5.10-3")]
	public async Task LargeClientCertificateOnASlowPath_GoesThroughWhileItsAcksBringProgress()
	{
		using X509Certificate2 clientCertificate = CreateLargeCertificate();
		ManualTimeProvider time = new();
		TimeSpan timeout = TimeSpan.FromSeconds(10);
		(DtlsEngine client, DtlsEngine server) = LargeAnswerSessions(clientCertificate, time, timeout);
		using (client)
		using (server)
		{
			// Half a second each way and nothing lost, so the handshake measures the round trip.
			// Each transmission of ten records of the answer draws its ACK about 1.4 seconds after it goes out, so the twelve transmissions take longer than the timeout.
			SlowPath path = new(client, server, time, TimeSpan.FromMilliseconds(500));
			path.Handshake();
			long requestedAt = time.GetTimestamp();
			server.RequestClientCertificate();
			path.Send(server);
			TlsException? failure = path.RunUntil(() => !server.Core.IsClientAuthenticationOutstanding);

			// RFC 9147, Section 7.3: a sender gives up on a peer that acknowledges nothing.
			// Each ACK here acknowledges records that none did before, so the answer is still in progress, and goes on for as long as it takes, the timeout counting from the last ACK that brought progress.
			await Assert.That(failure).IsNull();
			await Assert.That(server.GetRemoteCertificate()?.Thumbprint).IsEqualTo(clientCertificate.Thumbprint);
			await Assert.That(time.GetElapsedTime(requestedAt)).IsGreaterThan(timeout);
		}
	}

	[Test]
	[Covers("9147-5.10-3")]
	public async Task PostHandshakeFlightThatNothingAcknowledges_FailsTheTimeoutAfterItFirstWentOut()
	{
		ManualTimeProvider time = new();
		DtlsEngineOptions options = new() { DatagramMtu = 256, TimeProvider = time };
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, options);
		using DtlsEngine server = ServerEngine(options: options);
		new SessionPump(client, server) { Time = time }.Handshake();

		server.Core.SendPostHandshakeMessage(HandshakeType.NewSessionTicket, LongTicket());
		long sentAt = time.GetTimestamp();
		TlsException? failure = LoseFor(server, time, TimeSpan.FromMinutes(10));

		// The retransmissions reach nobody, and the flight fails the timeout after it first went out, however often the timer sent it since.
		await Assert.That(failure?.Error).IsEqualTo(TlsError.AcknowledgementTimeout);
		await Assert.That(time.GetElapsedTime(sentAt)).IsEqualTo(options.HandshakeTimeout);
	}

	[Test]
	[Covers("9147-5.10-3")]
	[Covers("9147-7.2-2")]
	public async Task PostHandshakeFlight_FailsTheTimeoutAfterTheLastAckThatAcknowledgedNewBytes()
	{
		ManualTimeProvider time = new();
		DtlsEngineOptions options = new() { DatagramMtu = 256, TimeProvider = time };
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, options);
		using DtlsEngine server = ServerEngine(options: options);
		new SessionPump(client, server) { Time = time }.Handshake();
		TimeSpan timeout = options.HandshakeTimeout;

		// The ticket takes two records, and goes out again on the timer while nothing arrives.
		server.Core.SendPostHandshakeMessage(HandshakeType.NewSessionTicket, LongTicket());
		long sentAt = time.GetTimestamp();
		TlsException? beforeProgress = LoseFor(server, time, timeout * 3 / 4);
		// The ACK of one record of the last rounds covers half the ticket, the first progress any ACK makes.
		(ulong Epoch, ulong Sequence) acknowledged = TicketRecords(server)[0];
		SessionPump.Receive(server, [client.Core.ProtectRecord(ContentType.Ack, TrafficKeys.Ack(acknowledged))]);
		long progressAt = time.GetTimestamp();
		TlsException? afterProgress = LoseFor(server, time, timeout / 2);
		// A duplicate ACK makes no progress and leaves the deadline unchanged.
		SessionPump.Receive(server, [client.Core.ProtectRecord(ContentType.Ack, TrafficKeys.Ack(acknowledged))]);
		TlsException? failure = LoseFor(server, time, TimeSpan.FromMinutes(10));

		// The timeout starts at the first transmission and restarts when an ACK covers new bytes.
		await Assert.That(beforeProgress).IsNull();
		await Assert.That(afterProgress).IsNull();
		await Assert.That(failure?.Error).IsEqualTo(TlsError.AcknowledgementTimeout);
		await Assert.That(time.GetElapsedTime(progressAt)).IsEqualTo(timeout);
		await Assert.That(time.GetElapsedTime(sentAt)).IsGreaterThan(timeout);
	}

	/// <summary>
	/// Moves the clock on by <paramref name="duration" />, through each timer of <paramref name="sender" /> on the way, while all that it sends is lost; returns the failure that ends the session on the way, or null.
	/// </summary>
	private static TlsException? LoseFor(DtlsEngine sender, ManualTimeProvider time, TimeSpan duration)
	{
		long start = time.GetTimestamp();
		for (int timer = 0; timer < 1000; ++timer)
		{
			SessionPump.Drain(sender);
			TimeSpan left = duration - time.GetElapsedTime(start);
			if (left <= TimeSpan.Zero)
			{
				return null;
			}

			time.Advance(sender.GetNextTimeout() is { } next && next < left ? next : left);
			try
			{
				sender.HandleTimeout();
			}
			catch (TlsException exception)
			{
				return exception;
			}
		}

		throw new InvalidOperationException("The timers keep firing without the clock moving on.");
	}

	/// <summary>
	/// A path between two sessions that delivers each datagram, in order, a fixed delay after it was sent, and loses none.
	/// The clock moves from one event to the next: the arrival of a datagram, or a timer of either session.
	/// </summary>
	private sealed class SlowPath(DtlsEngine client, DtlsEngine server, ManualTimeProvider time, TimeSpan delay)
	{
		private const int MaxEvents = 10_000;

		private readonly long _start = time.GetTimestamp();
		private readonly Queue<InFlight> _inFlight = new();

		private TimeSpan Now => time.GetElapsedTime(_start);

		/// <summary>Runs the handshake over the path, and the exchanges that follow it, until nothing is left in flight and no ACK waits.</summary>
		/// <exception cref="InvalidOperationException">A session failed, or the handshake did not complete.</exception>
		public void Handshake()
		{
			client.Handshake([], out _);
			Send(client);
			TlsException? failure = RunUntil(() => client.IsHandshakeComplete && server.IsHandshakeComplete && _inFlight.Count is 0 && client.Core.AckTimeout is null && server.Core.AckTimeout is null);
			if (failure is not null)
			{
				throw new InvalidOperationException("The handshake failed.", failure);
			}
		}

		public void Send(DtlsEngine session)
		{
			DtlsEngine to = session == client ? server : client;
			foreach (byte[] datagram in SessionPump.Drain(session))
			{
				_inFlight.Enqueue(new InFlight(Now + delay, to, datagram));
			}
		}

		/// <summary>Runs the events of the path until <paramref name="done" /> holds; returns the failure of a session that ends it first, or null.</summary>
		/// <exception cref="InvalidOperationException">No event is left, or too many came, before <paramref name="done" /> holds.</exception>
		public TlsException? RunUntil(Func<bool> done)
		{
			try
			{
				for (int events = 0; !done(); ++events)
				{
					if (events == MaxEvents)
					{
						throw new InvalidOperationException($"The path did not settle within {MaxEvents} events.");
					}

					TimeSpan now = Now;
					TimeSpan? next = Earliest(Earliest(_inFlight.TryPeek(out InFlight first) ? first.Arrival : null, now + client.GetNextTimeout()), now + server.GetNextTimeout());
					if (next is not { } at)
					{
						throw new InvalidOperationException("Nothing is left to happen on the path.");
					}

					if (at > now)
					{
						time.Advance(at - now);
					}

					while (_inFlight.TryPeek(out InFlight arriving) && arriving.Arrival <= Now)
					{
						_inFlight.Dequeue();
						SessionPump.Receive(arriving.To, [arriving.Datagram]);
						Send(arriving.To);
					}

					client.HandleTimeout();
					Send(client);
					server.HandleTimeout();
					Send(server);
				}
			}
			catch (TlsException exception)
			{
				return exception;
			}

			return null;
		}

		private static TimeSpan? Earliest(TimeSpan? first, TimeSpan? second)
		{
			return first is { } a && second is { } b ? (a < b ? a : b) : first ?? second;
		}

		private readonly record struct InFlight(TimeSpan Arrival, DtlsEngine To, byte[] Datagram);
	}

	/// <summary>A client certificate with enough further names that it takes about 120 records of 256-byte datagrams, uncompressed.</summary>
	private static X509Certificate2 CreateLargeCertificate()
	{
		return TestCertificateFactory.CreateEcdsaSelfSigned("CN=client", static names =>
		{
			for (int i = 0; i < 1500; ++i)
			{
				names.AddDnsName($"host{i}.example");
			}
		});
	}

	/// <summary>A DTLS 1.3 client with <paramref name="clientCertificate" /> and a server that trusts it, both in 256-byte datagrams, with no certificate compression.</summary>
	private (DtlsEngine Client, DtlsEngine Server) LargeAnswerSessions(X509Certificate2 clientCertificate, ManualTimeProvider time, TimeSpan? handshakeTimeout = null)
	{
		DtlsEngineOptions options = new() { DatagramMtu = 256, TimeProvider = time };
		if (handshakeTimeout is { } timeout)
		{
			options.HandshakeTimeout = timeout;
		}

		DtlsServerOptions serverOptions = ServerOptionsTrusting(clientCertificate, required: false);
		serverOptions.CertificateDecompressionAlgorithms = [];
		return (ClientEngine(ClientOptionsWithCertificate(clientCertificate, DtlsProtocols.Dtls13), options), ServerEngine(serverOptions, options));
	}

	[Test]
	[Covers("9147-7.1-7")]
	[Arguments(false, TlsEngineStatus.NeedsCertificateValidation)]
	[Arguments(false, TlsEngineStatus.CertificateRequested)]
	[Arguments(true, TlsEngineStatus.NeedsCertificateValidation)]
	public async Task FlightWhoseAnswerWaitsForTheApplication_IsAcknowledgedOnTheAckTimer(bool server, TlsEngineStatus waiting)
	{
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		// Without a certificate of its own, the client asks the application for one when the server requests it.
		DtlsClientOptions clientOptions = waiting is TlsEngineStatus.CertificateRequested ? ClientOptions(DtlsProtocols.Dtls13) : ClientOptionsWithCertificate(clientCertificate, DtlsProtocols.Dtls13);
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(clientOptions);
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(ServerOptionsTrusting(clientCertificate, required: true));
		ManualTimeProvider time = new();
		// The small MTU spreads each flight, the certificate chain included, over several datagrams.
		DtlsEngineOptions options = new() { DatagramMtu = 256, TimeProvider = time };
		using DtlsEngine client = new(clientContext, options);
		using DtlsEngine serverSession = new(serverContext, options);
		(DtlsEngine receiver, DtlsEngine sender) = server ? (serverSession, client) : (client, serverSession);
		RunRounds(client, serverSession, 1);
		SessionPump.Receive(serverSession, SessionPump.Drain(client));
		if (server)
		{
			SessionPump.Receive(client, SessionPump.Drain(serverSession));
		}

		// The receiver takes in the whole flight and stops, waiting for the application, with no flight of its own to answer it yet.
		List<byte[]> flight = SessionPump.Drain(sender);
		TlsEngineStatus status = HandshakeUntil(receiver, flight, waiting);
		TimeSpan? ackTimer = receiver.Core.AckTimeout;
		time.Advance(ackTimer ?? throw new InvalidOperationException("No ACK is scheduled."));
		receiver.HandleTimeout();
		List<byte[]> ack = SessionPump.Drain(receiver);
		SessionPump.Receive(sender, ack);
		List<byte[]> resent = SessionPump.Drain(sender);
		// The delay spans several retransmission intervals but ends before the handshake deadline.
		for (int timer = 0; timer < 5; ++timer)
		{
			time.Advance(TimeSpan.FromSeconds(1));
			sender.HandleTimeout();
			resent.AddRange(SessionPump.Drain(sender));
		}

		if (waiting is TlsEngineStatus.CertificateRequested)
		{
			receiver.SetClientCertificateContext(TestCredentials.Context(clientCertificate));
		}
		else
		{
			receiver.AcceptWithDefaultValidation();
		}

		receiver.Handshake([], out _);
		for (int round = 0; round < 4; ++round)
		{
			SessionPump.Receive(sender, SessionPump.Drain(receiver));
			SessionPump.Receive(receiver, SessionPump.Drain(sender));
		}

		// RFC 9147, Section 7.1: "implementations MAY send explicit ACKs for the complete received flight even though it will eventually also be implicitly acknowledged through the responding flight".
		// The ACK timer, a quarter of the retransmission timer, which the measured round trip set to 100 ms, runs on while the application decides; its ACK covers the whole flight, so the sender resends none of it, neither the part an ACK would leave out (Section 7.2) nor the flight on its timer.
		await Assert.That(status).IsEqualTo(waiting);
		await Assert.That(ackTimer).IsEqualTo(TimeSpan.FromMilliseconds(25));
		await Assert.That(ack).HasSingleItem();
		await Assert.That(resent).IsEmpty();
		await Assert.That(client.IsHandshakeComplete && serverSession.IsHandshakeComplete).IsTrue();
	}

	[Test]
	[Covers("9147-7-1")]
	public async Task RecordArrivingWhileValidationWaits_IsLeftToTheCallerAndNotAcknowledged()
	{
		ManualTimeProvider time = new();
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls13);
		using DtlsConfiguration serverContext = ServerContext();
		(DtlsEngine client, DtlsEngine server, List<byte[]> rest) = SuspendBeforeTheEndOfTheServerFlight(clientContext, serverContext, time);
		using (client)
		using (server)
		{
			TlsEngineStatus during = client.Handshake(rest[0], out int consumedDuring);
			time.Advance(client.Core.AckTimeout ?? throw new InvalidOperationException("No ACK is scheduled."));
			client.HandleTimeout();
			SessionPump.Receive(server, SessionPump.Drain(client));
			List<byte[]> resent = SessionPump.Drain(server);
			client.AcceptWithDefaultValidation();
			TlsEngineStatus resumed = client.Handshake([], out _);
			foreach (byte[] datagram in rest)
			{
				resumed = client.Handshake(datagram, out _);
			}

			// RFC 9147, Section 7: the session neither processes nor buffers a record while the application validates, so it does not acknowledge it; the caller keeps the datagram, and the ACK that covers the records before it has the server resend only what it leaves out (Section 7.2).
			// The datagram the caller kept completes the handshake once the certificate is accepted.
			await Assert.That(during).IsEqualTo(TlsEngineStatus.NeedsCertificateValidation);
			await Assert.That(consumedDuring).IsEqualTo(0);
			await Assert.That(resent.Sum(static datagram => datagram.Length)).IsEqualTo(rest.Sum(static datagram => datagram.Length));
			await Assert.That(resumed).IsEqualTo(TlsEngineStatus.Complete);
		}
	}

	/// <summary>
	/// Runs a DTLS 1.3 handshake until the client stops at NeedsCertificateValidation with whole datagrams of the server's flight left, which holds for some datagram sizes: the server's Finished then travels apart from its CertificateVerify.
	/// </summary>
	private static (DtlsEngine Client, DtlsEngine Server, List<byte[]> Remaining) SuspendBeforeTheEndOfTheServerFlight(DtlsConfiguration clientContext, DtlsConfiguration serverContext, ManualTimeProvider time)
	{
		for (int mtu = 256; mtu < 1200; ++mtu)
		{
			DtlsEngineOptions options = new() { DatagramMtu = mtu, TimeProvider = time };
			DtlsEngine client = new(clientContext, options);
			DtlsEngine server = new(serverContext, options);
			RunRounds(client, server, 1);
			SessionPump.Receive(server, SessionPump.Drain(client));
			List<byte[]> flight = SessionPump.Drain(server);
			for (int datagram = 0; datagram < flight.Count; ++datagram)
			{
				if (client.Handshake(flight[datagram], out int consumed) is TlsEngineStatus.NeedsCertificateValidation)
				{
					if (consumed == flight[datagram].Length && datagram < flight.Count - 1)
					{
						return (client, server, flight[(datagram + 1)..]);
					}

					break;
				}
			}

			client.Dispose();
			server.Dispose();
		}

		throw new InvalidOperationException("No datagram size leaves the server's Finished apart.");
	}

	/// <summary>Hands a flight to a session in the handshake until it returns <paramref name="until" />, accepting the peer's certificate on the way.</summary>
	private static TlsEngineStatus HandshakeUntil(DtlsEngine session, List<byte[]> flight, TlsEngineStatus until)
	{
		TlsEngineStatus status = TlsEngineStatus.NeedMoreData;
		foreach (byte[] datagram in flight)
		{
			for (ReadOnlySpan<byte> rest = datagram; !rest.IsEmpty && status is not TlsEngineStatus.Complete;)
			{
				status = session.Handshake(rest, out int consumed);
				rest = rest.Slice(consumed);
				if (status is TlsEngineStatus.NeedsCertificateValidation && status != until)
				{
					session.AcceptWithDefaultValidation();
					status = session.Handshake([], out _);
				}

				if (status == until)
				{
					return status;
				}
			}
		}

		return status;
	}

	[Test]
	[Covers("9147-4.2.1-1")]
	[Covers("9147-5.8.1-2")]
	public async Task RepeatedFinalFlight_IsAcknowledgedForTwiceTheMaximumSegmentLifetime()
	{
		ManualTimeProvider time = new();
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls13);
		using DtlsConfiguration serverContext = ServerContext();
		// The client keeps resending its final flight, as no ACK reaches it, for longer than the server keeps the handshake keys; the server keeps its ticket waiting for an ACK as long.
		DtlsEngineOptions options = new() { TimeProvider = time, HandshakeTimeout = TimeSpan.FromHours(1) };
		using DtlsEngine client = new(clientContext, options);
		using DtlsEngine server = new(serverContext, options);
		RunRounds(client, server, 2);

		// The server completes the handshake, but its ACK is lost.
		SessionPump.Receive(server, SessionPump.Drain(client));
		SessionPump.Drain(server);
		List<byte[]> early = FireNextTimer(client, time);
		List<byte[]> late = FireNextTimer(client, time);
		time.Advance(TimeSpan.FromMinutes(3));
		SessionPump.Receive(server, early);
		bool acknowledgedEarly = server.Core.AckTimeout is not null;
		time.Advance(TimeSpan.FromMinutes(1));
		server.HandleTimeout();
		SessionPump.Drain(server);
		SessionPump.Receive(server, late);

		// RFC 9147, Section 5.8.1: for at least twice the maximum segment lifetime, four minutes, the server acknowledges a repeated final flight; then the handshake keys go (Section 4.2.1), and with them the ACK.
		await Assert.That(acknowledgedEarly).IsTrue();
		await Assert.That(server.Core.AckTimeout).IsNull();
	}

	[Test]
	[Covers("9147-4.2.1-1")]
	public async Task RepeatedServerFlight_DrawsNothingOnceTheFinalFlightIsAcknowledged()
	{
		ManualTimeProvider time = new();
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { TimeProvider = time });
		using DtlsEngine server = ServerEngine(options: new DtlsEngineOptions { TimeProvider = time });
		RunRounds(client, server, 2);

		// The final flight is late, so the server's timer repeats its flight, which the network delays in turn: the server's ACK of the final flight overtakes it.
		List<byte[]> finalFlight = SessionPump.Drain(client);
		List<byte[]> repeated = FireNextTimer(server, time);
		SessionPump.Receive(server, finalFlight);
		SessionPump.Receive(client, SessionPump.Drain(server));
		time.Advance(client.Core.AckTimeout ?? TimeSpan.Zero);
		client.HandleTimeout();
		SessionPump.Drain(client);
		SessionPump.Receive(client, repeated);

		// RFC 9147, Section 4.2.1: once the server has the final flight it repeats none of its own, so the client keeps no handshake keys to read, let alone acknowledge, a late repetition with.
		await Assert.That(client.Core.AckTimeout).IsNull();
		await Assert.That(client.HasPendingOutput).IsFalse();
	}

	/// <summary>Moves the clock to the next timer of <paramref name="session" /> and returns what the session sends on it.</summary>
	private static List<byte[]> FireNextTimer(DtlsEngine session, ManualTimeProvider time)
	{
		time.Advance(session.GetNextTimeout() ?? throw new InvalidOperationException("No timer is armed."));
		session.HandleTimeout();
		return SessionPump.Drain(session);
	}

	/// <summary>Starts the handshake and runs <paramref name="rounds" /> rounds of it: a flight of the client to the server, and the server's answer back.</summary>
	private static void RunRounds(DtlsEngine client, DtlsEngine server, int rounds)
	{
		client.Handshake([], out _);
		for (int round = 0; round < rounds; ++round)
		{
			SessionPump.Receive(server, SessionPump.Drain(client));
			SessionPump.Receive(client, SessionPump.Drain(server));
		}
	}

	/// <summary>Whether no timer of <paramref name="session" /> fires within the minute: it resends nothing and waits for no ACK.</summary>
	private static bool WaitsForNothing(DtlsEngine session)
	{
		return session.GetNextTimeout() is not { } next || next > TimeSpan.FromSeconds(60);
	}

	/// <summary>The epoch bits of each DTLS 1.3 record in the datagrams.</summary>
	private static List<ulong> RecordEpochs(List<byte[]> datagrams)
	{
		List<ulong> epochs = [];
		foreach (byte[] datagram in datagrams)
		{
			for (ReadOnlySpan<byte> rest = datagram; RecordFramer.TryRead(rest, 0, out RawRecord record); rest = rest.Slice(record.Length))
			{
				epochs.Add(record.Epoch);
			}
		}

		return epochs;
	}

	[Test]
	[Covers("9147-4.2.1-5")]
	[Covers("9147-5.2-2")]
	[Covers("9147-5.2-C3")]
	[Covers("9147-5.8.1-1")]
	[Covers("9147-7.1-1")]
	[Covers("9147-7.1-2")]
	[Covers("9147-7.2-2")]
	public async Task RecordLostFromTheServerFlight_IsResentOnTheClientsAck()
	{
		DtlsClientOptions clientOptions = ClientOptions(DtlsProtocols.Dtls13);
		clientOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.Secp256r1];
		using DtlsConfiguration serverContext = ServerContext();
		using DtlsEngine client = ClientEngine(clientOptions);
		// The small MTU spreads the server's flight over several datagrams.
		using DtlsEngine server = new(serverContext, new DtlsEngineOptions { DatagramMtu = 256 });
		RunRounds(client, server, 1);
		SessionPump.Receive(server, SessionPump.Drain(client));
		List<byte[]> flight = SessionPump.Drain(server);

		// The next to last datagram is lost, so the last one arrives after a gap.
		SessionPump.Receive(client, [.. flight.Take(flight.Count - 2), flight[^1]]);
		List<byte[]> ack = SessionPump.Drain(client);
		SessionPump.Receive(server, ack);
		List<byte[]> resent = SessionPump.Drain(server);
		SessionPump.Receive(client, resent);

		// RFC 9147, Section 7.1: the client acknowledges what it has as soon as it sees the gap; Section 7.2: the server resends the rest at once.
		await Assert.That(ack).HasSingleItem();
		await Assert.That(resent).IsNotEmpty();
		await Assert.That(resent.Sum(static datagram => datagram.Length)).IsLessThan(flight.Sum(static datagram => datagram.Length));
		await Assert.That(client.IsHandshakeComplete).IsTrue();
	}

	[Test]
	[Covers("9147-7.2-2")]
	public async Task LateAckOfACopyWhoseBytesAreAcknowledged_ResendsNothing()
	{
		ManualTimeProvider time = new();
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { TimeProvider = time });
		// The small MTU spreads a long ticket over two records.
		using DtlsEngine server = ServerEngine(options: new DtlsEngineOptions { DatagramMtu = 256, TimeProvider = time });
		new SessionPump(client, server) { Time = time }.Handshake();
		server.Core.SendPostHandshakeMessage(HandshakeType.NewSessionTicket, LongTicket());
		List<(ulong Epoch, ulong Sequence)> first = TicketRecords(server);
		SessionPump.Drain(server);
		// Neither record arrives, and the timer sends both again.
		time.Advance(server.GetNextTimeout() ?? throw new InvalidOperationException("No timer is armed."));
		server.HandleTimeout();
		List<(ulong Epoch, ulong Sequence)> copies = [.. TicketRecords(server).Except(first)];
		SessionPump.Drain(server);

		// The first of the copies arrives, and its ACK has the server send the rest again at once.
		SessionPump.Receive(server, [client.Core.ProtectRecord(ContentType.Ack, TrafficKeys.Ack(copies[0]))]);
		List<byte[]> resent = SessionPump.Drain(server);
		// The record that it repeats was only late, and a later ACK lists that one, whose bytes the first ACK covered.
		SessionPump.Receive(server, [client.Core.ProtectRecord(ContentType.Ack, TrafficKeys.Ack(first[0]))]);
		List<byte[]> afterLateAck = SessionPump.Drain(server);

		// RFC 9147, Section 7.2: an ACK that leaves part of a flight unacknowledged has the rest resent at once.
		// One that acknowledges no byte beyond what earlier ACKs did leaves the flight as it was, and resends nothing.
		await Assert.That(first).Count().IsEqualTo(2);
		await Assert.That(copies).Count().IsEqualTo(2);
		await Assert.That(resent).IsNotEmpty();
		await Assert.That(afterLateAck).IsEmpty();
	}

	[Test]
	[Covers("9147-7.2-2")]
	public async Task AckOfARecordSentEarlier_LeavesWhatWentOutLaterOnItsWay()
	{
		ManualTimeProvider time = new();
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { TimeProvider = time });
		using DtlsEngine server = ServerEngine(options: new DtlsEngineOptions { DatagramMtu = 256, TimeProvider = time });
		new SessionPump(client, server) { Time = time }.Handshake();
		server.Core.SendPostHandshakeMessage(HandshakeType.NewSessionTicket, LongTicket());
		List<(ulong Epoch, ulong Sequence)> first = TicketRecords(server);
		SessionPump.Drain(server);
		// The ACK of the first record is slower than the timer, which sends both again.
		FireNextTimer(server, time);
		List<(ulong Epoch, ulong Sequence)> copies = [.. TicketRecords(server).Except(first)];
		SessionPump.Receive(server, [client.Core.ProtectRecord(ContentType.Ack, TrafficKeys.Ack(first[0]))]);
		List<byte[]> resent = SessionPump.Drain(server);
		SessionPump.Receive(server, [client.Core.ProtectRecord(ContentType.Ack, TrafficKeys.Ack(copies[1]))]);

		// The client sent that ACK before the copies could reach it, so it tells nothing about them.
		await Assert.That(resent).IsEmpty();
		await Assert.That(WaitsForNothing(server)).IsTrue();
	}

	[Test]
	[Covers("9147-5.10-3")]
	[Covers("9147-7.2-2")]
	public async Task AckOfCopiesWhoseBytesAreAcknowledged_HasTheRestOfTheirTransmissionResent_ButIsNoProgress()
	{
		ManualTimeProvider time = new();
		DtlsEngineOptions options = new() { DatagramMtu = 256, TimeProvider = time };
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, options);
		using DtlsEngine server = ServerEngine(options: options);
		new SessionPump(client, server) { Time = time }.Handshake();
		// The ticket takes four records, of which the client gets the first two each time.
		server.Core.SendPostHandshakeMessage(HandshakeType.NewSessionTicket, Ticket(700));
		List<(ulong Epoch, ulong Sequence)> first = TicketRecords(server);
		SessionPump.Drain(server);
		// Its ACK of them is slower than the timer, which sends all four again.
		FireNextTimer(server, time);
		List<(ulong Epoch, ulong Sequence)> copies = [.. TicketRecords(server).Except(first)];
		SessionPump.Receive(server, [client.Core.ProtectRecord(ContentType.Ack, TrafficKeys.Ack(first[0], first[1]))]);
		long progressAt = time.GetTimestamp();
		// The ACK of the copies follows, and tells that those of the other two are lost as well.
		time.Advance(TimeSpan.FromMilliseconds(50));
		SessionPump.Receive(server, [client.Core.ProtectRecord(ContentType.Ack, TrafficKeys.Ack(copies[0], copies[1]))]);
		List<byte[]> resent = SessionPump.Drain(server);
		TlsException? failure = LoseFor(server, time, TimeSpan.FromMinutes(10));

		// RFC 9147, Section 7.2: the ACK leaves half of the flight unacknowledged, which the server sends again at once rather than on its timer.
		// It acknowledges no new bytes, so the time that the flight has left still counts from the ACK before.
		await Assert.That(first).Count().IsEqualTo(4);
		await Assert.That(resent).Count().IsEqualTo(2);
		await Assert.That(failure?.Error).IsEqualTo(TlsError.AcknowledgementTimeout);
		await Assert.That(time.GetElapsedTime(progressAt)).IsEqualTo(options.HandshakeTimeout);
	}

	[Test]
	[Covers("9147-5.8.3-1")]
	public async Task AckOfCopiesWhoseBytesAreAcknowledged_ThatShowsNoLoss_BringsNoMoreOfTheFlight()
	{
		ManualTimeProvider time = new();
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { TimeProvider = time });
		using DtlsEngine server = ServerEngine(options: new DtlsEngineOptions { DatagramMtu = 256, TimeProvider = time });
		new SessionPump(client, server) { Time = time }.Handshake();
		List<(ulong Epoch, ulong Sequence)> whole = SendWholeTicket(server, time);
		// The ACK of the first ten records is slower than the timer, which starts the flight over with copies of them, and has the next ten sent again.
		FireNextTimer(server, time);
		List<(ulong Epoch, ulong Sequence)> copies = [.. TicketRecords(server).Except(whole)];
		SessionPump.Receive(server, [client.Core.ProtectRecord(ContentType.Ack, TrafficKeys.Ack([.. whole.Take(copies.Count)]))]);
		int next = SessionPump.Drain(server).Count;
		SessionPump.Receive(server, [client.Core.ProtectRecord(ContentType.Ack, TrafficKeys.Ack([.. copies]))]);

		// RFC 9147, Section 5.8.3: ten records are on the way, so the ACK of the copies, which tells nothing of them, leaves the rest to theirs.
		await Assert.That((copies.Count, next)).IsEqualTo((EngineCore.MaxRecordsPerTransmission, EngineCore.MaxRecordsPerTransmission));
		await Assert.That(server.HasPendingOutput).IsFalse();
	}

	[Test]
	[Covers("9147-7.2-4")]
	[Arguments(1, LongFlight, false)]
	[Arguments(14, LongFlight, false)]
	[Arguments(14, 3 * LongFlight, true)]
	public async Task AcksThatTogetherListAWholeFlight_AcknowledgeIt(int recordsPerAck, int length, bool resentMeanwhile)
	{
		ManualTimeProvider time = new();
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { TimeProvider = time });
		using DtlsEngine server = ServerEngine(options: new DtlsEngineOptions { DatagramMtu = 256, TimeProvider = time });
		new SessionPump(client, server) { Time = time }.Handshake();
		List<(ulong Epoch, ulong Sequence)> flight = SendWholeTicket(server, time, length);
		if (resentMeanwhile)
		{
			// The timer starts the flight over before the ACKs arrive.
			FireNextTimer(server, time);
		}

		// As OpenSSL 4.1 does, the client acknowledges nothing until it has the whole flight, and then all of it, oldest first, in as many ACKs as that takes.
		int resent = 0;
		foreach ((ulong Epoch, ulong Sequence)[] listed in flight.Chunk(recordsPerAck))
		{
			SessionPump.Receive(server, [client.Core.ProtectRecord(ContentType.Ack, TrafficKeys.Ack(listed))]);
			resent += SessionPump.Drain(server).Count;
		}

		// RFC 9147, Section 7.2: a record is acknowledged once any ACK lists it, whatever the ACKs before it had the server send again.
		await Assert.That(flight.Count).IsGreaterThan(2 * 14);
		await Assert.That(WaitsForNothing(server)).IsTrue();
		await Assert.That(resent).IsLessThan(flight.Count);
	}

	[Test]
	[Covers("9147-7.2-2")]
	public async Task AcksOfOneRecordEach_HaveNoPartOfTheFlightSentMoreThanTwice()
	{
		ManualTimeProvider time = new();
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { TimeProvider = time });
		using DtlsEngine server = ServerEngine(options: new DtlsEngineOptions { DatagramMtu = 256, TimeProvider = time });
		new SessionPump(client, server) { Time = time }.Handshake();
		List<(ulong Epoch, ulong Sequence)> whole = SendWholeTicket(server, time);
		SessionPump.Receive(server, [client.Core.ProtectRecord(ContentType.Ack, TrafficKeys.Ack([.. whole]))]);
		server.Core.SendPostHandshakeMessage(HandshakeType.NewSessionTicket, Ticket(LongFlight));

		// RFC 9147, Section 7: the client acknowledges each record of a post-handshake message as it arrives, so the ACKs of one transmission follow each other.
		Queue<(ulong Epoch, ulong Sequence)> arriving = new(TicketRecords(server));
		HashSet<(ulong Epoch, ulong Sequence)> sent = [.. arriving];
		while (arriving.TryDequeue(out (ulong Epoch, ulong Sequence) record))
		{
			SessionPump.Receive(server, [client.Core.ProtectRecord(ContentType.Ack, TrafficKeys.Ack(record))]);
			foreach ((ulong Epoch, ulong Sequence) next in TicketRecords(server).Where(sent.Add))
			{
				arriving.Enqueue(next);
			}
		}

		// The first ACK of each transmission has the rest of it sent again, and the others only what has not gone out yet.
		await Assert.That(WaitsForNothing(server)).IsTrue();
		await Assert.That(sent.Count).IsLessThanOrEqualTo(2 * whole.Count);
	}

	[Test]
	[Covers("9147-5.8.3-1")]
	public async Task AckOfAnotherFlight_BringsNoMoreOfAFlightWhoseRecordsAreOnTheWay()
	{
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13);
		using DtlsEngine server = ServerEngine(options: new DtlsEngineOptions { DatagramMtu = 256 });
		new SessionPump(client, server).Handshake();
		server.Core.SendPostHandshakeMessage(HandshakeType.NewSessionTicket, Ticket(LongFlight));
		server.Core.UpdateKeys();
		int sent = SessionPump.Drain(server).Count;
		SessionPump.Receive(server, [client.Core.ProtectRecord(ContentType.Ack, TrafficKeys.Ack(server.Core.GetUnacknowledgedRecords(FlightCategory.KeyUpdate)))]);

		// RFC 9147, Section 5.8.3: the rest of the ticket waits for an ACK of its ten records on the way, or for the timer; the ACKs of several other flights would otherwise send ten more each.
		await Assert.That(sent).IsEqualTo(EngineCore.MaxRecordsPerTransmission + 1);
		await Assert.That(server.HasPendingOutput).IsFalse();
	}

	[Test]
	[Covers("9147-7.2-1")]
	[Covers("9147-7.2-4")]
	[Arguments(false)]
	[Arguments(true)]
	public async Task AcksOfTheNewestRecordAlone_CanFinishWithOrWithoutTheOriginalRecords(bool lateAck)
	{
		ManualTimeProvider time = new();
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { TimeProvider = time });
		using DtlsEngine server = ServerEngine(options: new DtlsEngineOptions { DatagramMtu = 256, TimeProvider = time });
		new SessionPump(client, server) { Time = time }.Handshake();
		List<(ulong Epoch, ulong Sequence)> whole = SendWholeTicket(server, time);

		// Each ACK leaves the records before the newest unacknowledged, so the server sends the start of the ticket over and over again.
		// The client's ACKs of the original records may arrive halfway through.
		int acknowledgements = lateAck ? whole.Count / 2 : whole.Count;
		for (int i = 0; i < acknowledgements; ++i)
		{
			SessionPump.Receive(server, [client.Core.ProtectRecord(ContentType.Ack, TrafficKeys.Ack(TicketRecords(server)[^1]))]);
			SessionPump.Drain(server);
		}

		if (lateAck)
		{
			SessionPump.Receive(server, [client.Core.ProtectRecord(ContentType.Ack, TrafficKeys.Ack([.. whole]))]);
		}

		await Assert.That(server.Core.FlightMessageBytes).IsEqualTo(0);
		await Assert.That(WaitsForNothing(server)).IsTrue();
	}

	[Test]
	public async Task AcksOfAFlightAwaitingItsAcknowledgement_AllocateNothingForTheRecordNumbersTheyList()
	{
		ManualTimeProvider time = new();
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { TimeProvider = time });
		using DtlsEngine server = ServerEngine(options: new DtlsEngineOptions { DatagramMtu = 256, TimeProvider = time });
		new SessionPump(client, server) { Time = time }.Handshake();
		server.Core.SendPostHandshakeMessage(HandshakeType.NewSessionTicket, LongTicket());
		List<(ulong Epoch, ulong Sequence)> records = TicketRecords(server);
		SessionPump.Drain(server);
		// ACKs of records that the flight never sent, as copies of earlier ACKs are, so that each goes through the flight and leaves it as it was.
		const int ackCount = 1000;
		byte[][] acks = new byte[ackCount][];
		for (int index = 0; index < ackCount; ++index)
		{
			ulong unknown = 1_000_000 + (2 * (ulong)index);
			acks[index] = client.Core.ProtectRecord(ContentType.Ack, TrafficKeys.Ack((records[0].Epoch, unknown), (records[0].Epoch, unknown + 1)));
		}

		byte[] plaintext = new byte[DtlsEngine.MaxPlaintextRecordSize];
		// The first ACK warms up what a session allocates once.
		_ = server.Read(acks[0], plaintext, out _, out _);
		long before = GC.GetAllocatedBytesForCurrentThread();
		for (int index = 1; index < ackCount; ++index)
		{
			_ = server.Read(acks[index], plaintext, out _, out _);
		}

		long allocated = GC.GetAllocatedBytesForCurrentThread() - before;

		// The record numbers are read in place from the ACK, for each flight that awaits its acknowledgement, rather than copied into a list of their own and walked through an enumerator for each flight, which would allocate some 200 bytes for each ACK.
		await Assert.That(allocated).IsLessThan(AllocationMeasurement.CollectionSlack);
		await Assert.That(TicketRecords(server)).IsSequenceEqualTo(records);
	}

	[Test]
	[Covers("9147-7.2-4")]
	[Arguments(300, null)]
	[Arguments(LongFlight, null)]
	[Arguments(300, 50)]
	public async Task AckOfTheFirstCopy_AcknowledgesAFlightThatItsTimerResentUntilThen(int length, int? initialMilliseconds)
	{
		ManualTimeProvider time = new();
		DtlsEngineOptions options = new() { DatagramMtu = 256, TimeProvider = time, InitialRetransmissionTimeout = initialMilliseconds is { } ms ? TimeSpan.FromMilliseconds(ms) : null };
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { TimeProvider = time });
		using DtlsEngine server = ServerEngine(options: options);
		new SessionPump(client, server) { Time = time }.Handshake();
		long sentAt = time.GetTimestamp();
		List<(ulong Epoch, ulong Sequence)> first = SendWholeTicket(server, time, length);
		// At 26 seconds a two-record ticket has gone out again eight times, or nine with an initial interval of 50 ms.
		TimeSpan delay = TimeSpan.FromSeconds(26);
		int resent = 0;
		while (time.GetElapsedTime(sentAt) + server.GetNextTimeout() < delay)
		{
			resent += FireNextTimer(server, time).Count;
		}

		time.Advance(delay - time.GetElapsedTime(sentAt));
		SessionPump.Receive(server, [client.Core.ProtectRecord(ContentType.Ack, TrafficKeys.Ack([.. first]))]);

		// RFC 9147, Section 7.2: "Implementations MUST treat a record as having been acknowledged if it appears in any ACK."
		await Assert.That(resent).IsGreaterThan(2 * first.Count);
		await Assert.That(server.Core.FlightMessageBytes).IsEqualTo(0);
		await Assert.That(WaitsForNothing(server)).IsTrue();
	}

	[Test]
	[Covers("9147-7.2-1")]
	[Covers("9147-7.2-4")]
	public async Task LateAcksAfterAnMtuChange_CoverExactlyTheOriginalFragments()
	{
		ManualTimeProvider time = new();
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { TimeProvider = time });
		using DtlsEngine server = ServerEngine(options: new DtlsEngineOptions { InitialRetransmissionTimeout = TimeSpan.FromMilliseconds(50), TimeProvider = time });
		new SessionPump(client, server) { Time = time }.Handshake();
		List<(ulong Epoch, ulong Sequence)> first = SendWholeTicket(server, time, 1300);
		(ulong epoch, ulong sequence) = first[^1];
		server.Core.ProtectRecord(ContentType.ApplicationData, [1]);
		server.DatagramMtu = 256;
		FireNextTimer(server, time);
		(ulong, ulong) lastSmall = TicketRecords(server)[^1];
		TlsException? failure = LoseFor(server, time, TimeSpan.FromSeconds(26));

		// An ACK of the last small record, an intervening application record and a record in a different epoch covers only the end of the ticket.
		SessionPump.Receive(server, [client.Core.ProtectRecord(ContentType.Ack, TrafficKeys.Ack((epoch - 1, first[0].Sequence), (epoch, sequence + 1), lastSmall))]);
		int pending = server.Core.FlightMessageBytes;
		// The first large record overlaps that small one, so their ACKs together cover the ticket.
		SessionPump.Receive(server, [client.Core.ProtectRecord(ContentType.Ack, TrafficKeys.Ack(first[0]))]);

		await Assert.That(failure).IsNull();
		await Assert.That(pending).IsGreaterThan(0);
		await Assert.That(server.HasPendingOutput).IsFalse();
		await Assert.That(server.Core.FlightMessageBytes).IsEqualTo(0);
		await Assert.That(WaitsForNothing(server)).IsTrue();
	}

	[Test]
	[Covers("9147-7.2-1")]
	[Covers("9147-7.2-4")]
	[Arguments(300)]
	[Arguments(LongFlight)]
	public async Task AFlightStopsResending_ButStillAcceptsAnAckUntilItsDeadline(int length)
	{
		ManualTimeProvider time = new();
		DtlsEngineOptions options = new() { DatagramMtu = 256, HandshakeTimeout = TimeSpan.FromDays(1), TimeProvider = time };
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { TimeProvider = time });
		using DtlsEngine server = ServerEngine(options: options);
		new SessionPump(client, server) { Time = time }.Handshake();
		long sentAt = time.GetTimestamp();
		List<(ulong Epoch, ulong Sequence)> first = SendWholeTicket(server, time, length);

		// With a day to wait, the server would send over a thousand copies on the timer alone.
		int resent = 0;
		for (int timer = 0; timer < 1000 && server.GetNextTimeout() <= TimeSpan.FromMinutes(1); ++timer)
		{
			resent += FireNextTimer(server, time).Count;
		}

		TimeSpan remaining = options.HandshakeTimeout - time.GetElapsedTime(sentAt);
		TimeSpan? next = server.GetNextTimeout();
		time.Advance(remaining - TimeSpan.FromSeconds(1));
		SessionPump.Receive(server, [client.Core.ProtectRecord(ContentType.Ack, TrafficKeys.Ack([.. first]))]);

		// It finishes the last pass, then waits for the deadline alone. Even then the original records still count.
		await Assert.That(resent % first.Count).IsEqualTo(0);
		await Assert.That(next).IsEqualTo(remaining);
		await Assert.That(TicketRecords(server)).IsEmpty();
		await Assert.That(server.GetNextTimeout()).IsNull();
	}

	[Test]
	[Covers("9147-4.4-13")]
	[Covers("9147-7.2-4")]
	public async Task RepeatedMtuChanges_LeaveRoomForTheEndOfTheFlight()
	{
		ManualTimeProvider time = new();
		DtlsClientOptions clientOptions = ClientOptions(DtlsProtocols.Dtls13);
		clientOptions.RecordSizeLimit = 64;
		using DtlsEngine client = ClientEngine(clientOptions, new DtlsEngineOptions { TimeProvider = time });
		DtlsEngineOptions options = new() { TimeProvider = time };
		using DtlsEngine server = ServerEngine(options: options);
		new SessionPump(client, server) { Time = time }.Handshake();

		// Ten short records hold only the start of the ticket. Each smaller MTU starts it over without waiting for the timer.
		server.Core.SendPostHandshakeMessage(HandshakeType.NewSessionTicket, Ticket(1000));
		for (int mtu = 548; mtu >= 256; --mtu)
		{
			SessionPump.Drain(server);
			server.DatagramMtu = mtu;
			server.HandleDatagramTooBig();
		}

		// Even if all retries went to the start, the end went out too, and the original timer no longer fires.
		TimeSpan? next = server.GetNextTimeout();
		foreach ((ulong Epoch, ulong Sequence)[] listed in TicketRecords(server).Chunk(60))
		{
			SessionPump.Receive(server, [client.Core.ProtectRecord(ContentType.Ack, TrafficKeys.Ack(listed))]);
		}

		await Assert.That(next).IsEqualTo(options.HandshakeTimeout);
		await Assert.That(server.Core.FlightMessageBytes).IsEqualTo(0);
		await Assert.That(server.HasPendingOutput).IsFalse();
	}

	[Test]
	public async Task FlightsAcknowledgedForGood_KeepNoMessages()
	{
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		ManualTimeProvider time = new();
		DtlsEngineOptions options = new() { DatagramMtu = 256, TimeProvider = time };
		using DtlsEngine client = ClientEngine(ClientOptionsWithCertificate(clientCertificate, DtlsProtocols.Dtls13), options);
		using DtlsEngine server = ServerEngine(ServerOptionsTrusting(clientCertificate, required: false), options);
		SessionPump pump = new(client, server) { Time = time };
		pump.Handshake();
		int clientAfterHandshake = client.Core.FlightMessageBytes;
		int serverAfterHandshake = server.Core.FlightMessageBytes;

		// A ticket of many records, and a post-handshake authentication, whose answer carries the client's certificate.
		server.Core.SendPostHandshakeMessage(HandshakeType.NewSessionTicket, new NewSessionTicketMessage { LifetimeSeconds = 60, Nonce = [1], Ticket = new byte[4200] }.Encode13());
		int ticketWhileSent = server.Core.FlightMessageBytes;
		pump.Exchange();
		server.RequestClientCertificate();
		pump.Exchange();
		int clientAfterAuthentication = client.Core.FlightMessageBytes;
		int serverAfterAuthentication = server.Core.FlightMessageBytes;

		// A flight that its ACK or its answer acknowledged is never sent again, so it keeps none of its messages, which for the flight of a certificate or a long ticket are kilobytes, only until the next flight of its category replaces it, or the session ends.
		await Assert.That(ticketWhileSent).IsGreaterThan(4200);
		await Assert.That(server.GetRemoteCertificate()?.Thumbprint).IsEqualTo(clientCertificate.Thumbprint);
		await Assert.That(clientAfterHandshake).IsEqualTo(0);
		await Assert.That(serverAfterHandshake).IsEqualTo(0);
		await Assert.That(clientAfterAuthentication).IsEqualTo(0);
		await Assert.That(serverAfterAuthentication).IsEqualTo(0);
	}

	/// <summary>The length of a ticket that takes more than forty records of 256-byte datagrams.</summary>
	private const int LongFlight = 9000;

	/// <summary>Sends a NewSessionTicket of <paramref name="length" /> bytes to a client that is silent, so the timer brings all but the first ten records, and returns the records in order.</summary>
	private static List<(ulong Epoch, ulong Sequence)> SendWholeTicket(DtlsEngine server, ManualTimeProvider time, int length = LongFlight)
	{
		server.Core.SendPostHandshakeMessage(HandshakeType.NewSessionTicket, Ticket(length));
		for (int sent = SessionPump.Drain(server).Count; sent is EngineCore.MaxRecordsPerTransmission;)
		{
			sent = FireNextTimer(server, time).Count;
		}

		return TicketRecords(server);
	}

	/// <summary>A NewSessionTicket whose ticket takes two records of 256-byte datagrams.</summary>
	private static byte[] LongTicket()
	{
		return Ticket(300);
	}

	private static byte[] Ticket(int length)
	{
		return new NewSessionTicketMessage { LifetimeSeconds = 60, Nonce = [1], Ticket = new byte[length] }.Encode13();
	}

	/// <summary>The numbers of the records of the server's NewSessionTicket flight that it keeps for the ACKs to come, in order.</summary>
	private static List<(ulong Epoch, ulong Sequence)> TicketRecords(DtlsEngine server)
	{
		return [.. server.Core.GetUnacknowledgedRecords(FlightCategory.NewSessionTicket).Order()];
	}

	[Test]
	[Covers("9147-7.2-1")]
	[Covers("9147-7-5")]
	[Covers("9147-7-6")]
	public async Task ClientsAck_CoversTheServerHello()
	{
		DtlsClientOptions clientOptions = ClientOptions(DtlsProtocols.Dtls13);
		clientOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.Secp256r1];
		using DtlsEngine client = ClientEngine(clientOptions);
		using DtlsEngine server = ServerEngine(options: new DtlsEngineOptions { DatagramMtu = 256 });
		RunRounds(client, server, 1);
		SessionPump.Receive(server, SessionPump.Drain(client));
		List<byte[]> flight = SessionPump.Drain(server);

		// The next to last datagram is lost.
		// RFC 9147, Section 7: the ACK under the handshake keys covers the unprotected ServerHello too, so the server resends only the protected records.
		SessionPump.Receive(client, [.. flight.Take(flight.Count - 2), flight[^1]]);
		SessionPump.Receive(server, SessionPump.Drain(client));
		List<byte[]> resent = SessionPump.Drain(server);

		await Assert.That(flight[0][0]).IsEqualTo((byte)ContentType.Handshake);
		await Assert.That(resent).IsNotEmpty();
		await Assert.That(resent).DoesNotContain(static datagram => datagram[0] is (byte)ContentType.Handshake);
	}

	[Test]
	[Covers("6347-4.2.4-C1")]
	[Covers("9147-7.2-5")]
	[Arguments(DtlsProtocols.Dtls13, true)]
	[Arguments(AllProtocols, true)]
	[Arguments(DtlsProtocols.Dtls12, false)]
	public async Task UnprotectedFragmentOfTheServerHello_AcknowledgesTheClientHelloInDtls13(DtlsProtocols clientProtocols, bool acknowledges)
	{
		ManualTimeProvider time = new();
		using DtlsEngine client = ClientEngine(clientProtocols, new DtlsEngineOptions { TimeProvider = time });
		using DtlsEngine server = ServerEngine(options: new DtlsEngineOptions { TimeProvider = time });
		// The cookie exchange: a HelloRetryRequest, or a HelloVerifyRequest in DTLS 1.2.
		RunRounds(client, server, 1);
		SessionPump.Receive(server, SessionPump.Drain(client));
		List<byte[]> flight = SessionPump.Drain(server);

		// Only half the ServerHello arrives before the client's retransmission deadline.
		client.Handshake(FirstHalfOfFirstMessage(flight[0]), out _);
		time.Advance(TimeSpan.FromSeconds(5));
		client.HandleTimeout();
		bool resent = SessionPump.Drain(client).Any(static datagram => datagram[0] is (byte)ContentType.Handshake);

		// After the cookie exchange, a fragment of the DTLS 1.3 ServerHello implicitly acknowledges the second ClientHello (RFC 9147, Section 7.2).
		// DTLS 1.2 keeps its state machine, which waits for the whole flight (RFC 6347, Section 4.2.4), so a DTLS 1.2 client resends it.
		await Assert.That(resent).IsEqualTo(!acknowledges);
	}

	[Test]
	[Covers("6347-4.2.4-C1")]
	public async Task UnprotectedFragmentOfTheHelloVerifyRequest_LeavesTheClientResendingItsClientHello()
	{
		ManualTimeProvider time = new();
		using DtlsEngine client = ClientEngine(AllProtocols, new DtlsEngineOptions { TimeProvider = time });
		using DtlsEngine server = ServerEngine(DtlsProtocols.Dtls12, new DtlsEngineOptions { TimeProvider = time });
		client.Handshake([], out _);
		SessionPump.Receive(server, SessionPump.Drain(client));
		List<byte[]> verify = SessionPump.Drain(server);

		// Only the first half of the HelloVerifyRequest arrives; then the client's retransmission timer fires.
		client.Handshake(FirstHalfOfFirstMessage(verify[0], HandshakeType.HelloVerifyRequest), out _);
		time.Advance(TimeSpan.FromSeconds(5));
		client.HandleTimeout();

		// A partial HelloVerifyRequest leaves the DTLS 1.2 client waiting for the complete flight (RFC 6347, Section 4.2.4).
		// Its timer resends ClientHello because the stateless server cannot retransmit independently.
		await Assert.That(SessionPump.Drain(client)).Any(static datagram => datagram[0] is (byte)ContentType.Handshake);
	}

	/// <summary>Returns the first half of the leading handshake fragment of type <paramref name="type" /> in an unprotected record.</summary>
	private static byte[] FirstHalfOfFirstMessage(byte[] datagram, HandshakeType type = HandshakeType.ServerHello)
	{
		if (!RecordFramer.TryRead(datagram, 0, out RawRecord record))
		{
			throw new InvalidOperationException("No record.");
		}

		BufferReader reader = new(record.Payload);
		HandshakeFragmentHeader header = HandshakeMessage.ReadHeader(ref reader);
		if (header.Type != type || header.FragmentOffset is not 0)
		{
			throw new InvalidOperationException($"The datagram does not start with the {type}.");
		}

		ReadOnlySpan<byte> half = reader.ReadBytes(header.FragmentLength / 2);
		byte[] fragment = new byte[RecordProtection.Dtls12HeaderSize + HandshakeMessage.HeaderSize + half.Length];
		RecordProtection.WriteDtls12Header(fragment, ContentType.Handshake, ProtocolVersion.Dtls12, record.Sequence, HandshakeMessage.HeaderSize + half.Length);
		HandshakeMessage.WriteHeader(fragment.AsSpan(RecordProtection.Dtls12HeaderSize), type, header.Length, header.Sequence, 0, half.Length);
		half.CopyTo(fragment.AsSpan(RecordProtection.Dtls12HeaderSize + HandshakeMessage.HeaderSize));
		return fragment;
	}

	[Test]
	[Covers("9147-4.1-1")]
	public async Task UnprotectedEmptyAck_HasTheServerFlightResentOncePerInterval()
	{
		ManualTimeProvider time = new();
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { TimeProvider = time });
		using DtlsEngine server = ServerEngine(options: new DtlsEngineOptions { TimeProvider = time });
		RunRounds(client, server, 1);
		SessionPump.Receive(server, SessionPump.Drain(client));
		List<byte[]> flight = SessionPump.Drain(server);

		// RFC 9147, Section 7.1 permits an empty unprotected ACK for records the client cannot decrypt before ServerHello.
		// draft-ietf-tls-rfc9147bis-02, Section 7.1 extends this to once DTLS 1.3 is selected, as by the HelloRetryRequest here, and Section 7 lets the server process it.
		// The second one has a record number of its own, as a repeated one is discarded as a replay (Section 4.5.1).
		byte[] ack = new byte[RecordProtection.Dtls12HeaderSize + 2];
		RecordProtection.WriteDtls12Header(ack, ContentType.Ack, ProtocolVersion.Dtls12, 900, 2);
		SessionPump.Receive(server, [ack]);
		List<byte[]> resent = SessionPump.Drain(server);
		RecordProtection.WriteDtls12Header(ack, ContentType.Ack, ProtocolVersion.Dtls12, 901, 2);
		SessionPump.Receive(server, [ack]);
		List<byte[]> again = SessionPump.Drain(server);

		await Assert.That(resent).Count().IsEqualTo(flight.Count);
		await Assert.That(resent[0][0]).IsEqualTo((byte)ContentType.Handshake);
		// Anyone can forge an unprotected ACK, so the resent flight is paced like one answering a repeated flight.
		await Assert.That(again).IsEmpty();
	}

	[Test]
	public async Task ClientOfferingBothVersions_SendsNoAckBeforeItKnowsTheServerNegotiatesDtls13()
	{
		ManualTimeProvider time = new();
		// Without a cookie exchange, and with a key share in the group the server takes, no HelloRetryRequest tells the version before the ServerHello.
		DtlsClientOptions clientOptions = ClientOptions(AllProtocols);
		clientOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.X25519];
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.CookieRequired = false;
		using DtlsEngine client = ClientEngine(clientOptions, new DtlsEngineOptions { TimeProvider = time });
		using DtlsEngine server = ServerEngine(serverOptions, new DtlsEngineOptions { TimeProvider = time });
		client.Handshake([], out _);
		SessionPump.Receive(server, SessionPump.Drain(client));
		List<byte[]> flight = SessionPump.Drain(server);

		// Half of the ServerHello arrives, which the client buffers, and the records under the handshake keys, which it cannot decrypt yet; then its timers run out.
		List<byte[]> protectedRecords = [AfterFirstRecord(flight[0]), .. flight.Skip(1)];
		client.Handshake(FirstHalfOfFirstMessage(flight[0]), out _);
		SessionPump.Receive(client, protectedRecords);
		time.Advance(TimeSpan.FromSeconds(5));
		client.HandleTimeout();
		List<byte[]> sent = SessionPump.Drain(client);

		// draft-ietf-tls-rfc9147bis-02, Section 7: no ACK, not even an empty one, goes out before a ServerHello or HelloRetryRequest that selects DTLS 1.3 is processed, as a DTLS 1.2 server, which has no ACK content type, might take it for a fatal error.
		List<ulong> epochs = RecordEpochs(protectedRecords);
		await Assert.That(epochs).IsNotEmpty();
		await Assert.That(epochs).All(static epoch => epoch is not 0);
		await Assert.That(sent).DoesNotContain(HasUnprotectedAck);
	}

	[Test]
	public async Task UnprotectedAckBeforeTheVersionIsKnown_IsIgnoredByTheClient()
	{
		ManualTimeProvider time = new();
		using DtlsEngine client = ClientEngine(AllProtocols, new DtlsEngineOptions { TimeProvider = time });
		client.Handshake([], out _);
		SessionPump.Drain(client);

		// An unprotected ACK of the record of the ClientHello, before any ServerHello or HelloRetryRequest.
		SessionPump.Receive(client, [UnprotectedAck(900, TrafficKeys.Ack((0UL, 0UL)))]);
		List<byte[]> atOnce = SessionPump.Drain(client);
		List<byte[]> resent = FireNextTimer(client, time);

		// draft-ietf-tls-rfc9147bis-02, Section 7: "Until that point, ACK records received in epoch 0 MUST be ignored": the ACK neither acknowledges the ClientHello nor has it resent at once, and the client resends it when its timer runs out.
		await Assert.That(atOnce).IsEmpty();
		await Assert.That(resent).Any(static datagram => datagram[0] is (byte)ContentType.Handshake);
	}

	[Test]
	public async Task UnprotectedAckBeforeTheClientHello_IsIgnoredByTheServer()
	{
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13);
		using DtlsEngine server = ServerEngine();

		// Before any ClientHello, an unprotected ACK whose list is malformed: processed, it would end the session with decode_error.
		SessionPump.Receive(server, [UnprotectedAck(10, [0, 5, 1])]);
		List<byte[]> answer = SessionPump.Drain(server);
		new SessionPump(client, server).Handshake();

		// draft-ietf-tls-rfc9147bis-02, Section 7: the server knows the version only once it has processed a whole ClientHello, and until then ignores ACKs in epoch 0.
		await Assert.That(answer).IsEmpty();
		await Assert.That(server.IsHandshakeComplete).IsTrue();
	}

	[Test]
	public async Task RecordListedAgain_GoesIntoTheAckOnce()
	{
		Acknowledgements acknowledgements = new();
		acknowledgements.Add(0, 7, 16);
		acknowledgements.Add(0, 8, 16);
		// Epoch 0 keeps the numbers of its latest records only, so a copy of an older one is taken again.
		acknowledgements.Add(0, 7, 16);

		byte[] ack = new byte[acknowledgements.GetLength(16)];
		int length = acknowledgements.Take(ack, 16, 0);

		// RFC 9147, Section 7: the record numbers of an ACK go in increasing order, each once.
		await Assert.That(Convert.ToHexString(ack.AsSpan(0, length))).IsEqualTo("0020" + "0000000000000000" + "0000000000000007" + "0000000000000000" + "0000000000000008");
	}

	[Test]
	public async Task Ack_IsWrittenInIncreasingOrderWithoutAllocating()
	{
		// As many records as the list keeps for datagrams of 1,200 bytes, listed out of their order, as reordering delivers them.
		const int records = 75;
		Acknowledgements acknowledgements = new();
		for (int index = 0; index < records; ++index)
		{
			acknowledgements.Add(3, (ulong)(index * 37 % records), records);
		}

		byte[] ack = new byte[acknowledgements.GetLength(records)];
		int length = acknowledgements.Take(ack, records, 0);
		long before = GC.GetAllocatedBytesForCurrentThread();
		for (int round = 0; round < 1000; ++round)
		{
			acknowledgements.Take(ack, records, 0);
		}

		long allocated = GC.GetAllocatedBytesForCurrentThread() - before;

		// RFC 9147, Section 7: the record numbers go in increasing order.
		// They are sorted in an array of the pool's, and the ACK goes into the caller's buffer.
		await Assert.That(length).IsEqualTo(2 + 16 * records);
		await Assert.That(ack.AsMemory(0, length)).IsSequenceEqualTo(ExpectedAck());
		await Assert.That(allocated).IsLessThan(AllocationMeasurement.CollectionSlack);

		static byte[] ExpectedAck()
		{
			byte[] expected = new byte[2 + 16 * records];
			BinaryPrimitives.WriteUInt16BigEndian(expected, 16 * records);
			for (int sequence = 0; sequence < records; ++sequence)
			{
				BinaryPrimitives.WriteUInt64BigEndian(expected.AsSpan(2 + 16 * sequence), 3);
				BinaryPrimitives.WriteUInt64BigEndian(expected.AsSpan(10 + 16 * sequence), (ulong)sequence);
			}

			return expected;
		}
	}

	[Test]
	[Covers("9147-7.1-10")]
	public async Task RecordsTheAckHadNoRoomFor_GoIntoTheNextAck()
	{
		// The list keeps 75 records and an ACK holds 73, as in datagrams of 1,200 bytes; 80 records arrive in order before the first ACK.
		const int limit = 75;
		const int capacity = 73;
		Acknowledgements acknowledgements = new();
		for (ulong sequence = 0; sequence < 80; ++sequence)
		{
			acknowledgements.Add(3, sequence, limit);
		}

		List<ulong> first = TakeSequences(acknowledgements, capacity);
		acknowledgements.Add(3, 80, limit);
		List<ulong> second = TakeSequences(acknowledgements, capacity);
		IEnumerable<int> secondExpected = [5, 6, .. Enumerable.Range(10, 71)];

		// RFC 9147, Section 7.1: "if space is limited, implementations SHOULD favor including records which have not yet been acknowledged".
		// The first ACK lists the newest records; the list keeps the two it left out, making room for record 80 by evicting an acknowledged record.
		// The next ACK lists those three, and fills the room left with the most recently acknowledged records.
		await Assert.That(first).IsSequenceEqualTo(Enumerable.Range(7, 73).Select(static n => (ulong)n));
		await Assert.That(second).IsSequenceEqualTo(secondExpected.Select(static n => (ulong)n));
	}

	[Test]
	[Covers("9147-7.1-10")]
	public async Task RecordsArrivingBelowAcknowledgedOnes_GoIntoTheNextAck()
	{
		// An ACK holds three records, as when the peer's record_size_limit is 64 bytes.
		const int limit = 75;
		const int capacity = 3;
		Acknowledgements acknowledgements = new();
		acknowledgements.Add(3, 3, limit);
		acknowledgements.Add(3, 4, limit);
		acknowledgements.Add(3, 5, limit);
		List<ulong> first = TakeSequences(acknowledgements, capacity);
		// Records 0 and 1 arrive late, reordered.
		acknowledgements.Add(3, 0, limit);
		acknowledgements.Add(3, 1, limit);
		List<ulong> second = TakeSequences(acknowledgements, capacity);

		// RFC 9147, Section 7.1: "if space is limited, implementations SHOULD favor including records which have not yet been acknowledged".
		// The late records go into the next ACK although acknowledged ones have higher numbers, and the most recently acknowledged record fills the room left.
		await Assert.That(first).IsSequenceEqualTo([3UL, 4UL, 5UL]);
		await Assert.That(second).IsSequenceEqualTo([0UL, 1UL, 5UL]);
	}

	[Test]
	[Covers("9147-7.1-10")]
	public async Task RecordEvictedFromAFullList_LeavesEveryUnacknowledgedRecordToALaterAck()
	{
		// The list keeps five records and an ACK holds two.
		const int limit = 5;
		const int capacity = 2;
		Acknowledgements acknowledgements = new();
		for (ulong sequence = 1; sequence <= 5; ++sequence)
		{
			acknowledgements.Add(3, sequence, limit);
		}

		List<ulong> first = TakeSequences(acknowledgements, capacity);
		// Record 6 evicts record 4, the least recently acknowledged.
		acknowledgements.Add(3, 6, limit);
		List<ulong> second = TakeSequences(acknowledgements, capacity);
		List<ulong> third = TakeSequences(acknowledgements, capacity);

		// RFC 9147, Section 7.1: "if space is limited, implementations SHOULD favor including records which have not yet been acknowledged".
		// After the eviction records 1, 2, 3 and 6 are unacknowledged: the second ACK lists the newest two, and the third the other two.
		await Assert.That(first).IsSequenceEqualTo([4UL, 5UL]);
		await Assert.That(second).IsSequenceEqualTo([3UL, 6UL]);
		await Assert.That(third).IsSequenceEqualTo([1UL, 2UL]);
	}

	[Test]
	public async Task RecordAddedAsTheListShrinksBelowItsAcknowledgedRecords_GoesIntoTheNextAck()
	{
		Acknowledgements acknowledgements = new();
		for (ulong sequence = 1; sequence <= 5; ++sequence)
		{
			acknowledgements.Add(3, sequence, 5);
		}

		List<ulong> first = TakeSequences(acknowledgements, 5);
		// A backed-off MTU lowers the limit to two records, so record 6 evicts four acknowledged ones.
		acknowledgements.Add(3, 6, 2);
		List<ulong> second = TakeSequences(acknowledgements, 5);

		// The list keeps acknowledged record 5 and record 6, and the next ACK lists both.
		await Assert.That(first).IsSequenceEqualTo([1UL, 2UL, 3UL, 4UL, 5UL]);
		await Assert.That(second).IsSequenceEqualTo([5UL, 6UL]);
	}

	/// <summary>Takes the next ACK of <paramref name="acknowledgements" /> and returns the sequence numbers it lists, in its order.</summary>
	private static List<ulong> TakeSequences(Acknowledgements acknowledgements, int capacity)
	{
		byte[] ack = new byte[acknowledgements.GetLength(capacity)];
		int length = acknowledgements.Take(ack, capacity, 0);
		return TrafficKeys.ParseAck(ack.AsSpan(0, length)).ConvertAll(static number => number.Sequence);
	}

	private static byte[] UnprotectedAck(ulong sequence, byte[] body)
	{
		byte[] record = new byte[RecordProtection.Dtls12HeaderSize + body.Length];
		RecordProtection.WriteDtls12Header(record, ContentType.Ack, ProtocolVersion.Dtls12, sequence, body.Length);
		body.CopyTo(record.AsSpan(RecordProtection.Dtls12HeaderSize));
		return record;
	}

	private static byte[] AfterFirstRecord(byte[] datagram)
	{
		return RecordFramer.TryRead(datagram, 0, out RawRecord record) ? datagram[record.Length..] : throw new InvalidOperationException("No record.");
	}

	/// <summary>Whether the datagram has an unprotected ACK record, as one sent in epoch 0 is.</summary>
	private static bool HasUnprotectedAck(byte[] datagram)
	{
		for (ReadOnlySpan<byte> rest = datagram; RecordFramer.TryRead(rest, 0, out RawRecord record); rest = rest.Slice(record.Length))
		{
			if (record is { IsUnified: false, Type: ContentType.Ack })
			{
				return true;
			}
		}

		return false;
	}

	[Test]
	[Covers("9147-7.2-5")]
	public async Task PartOfTheClientCertificate_AcknowledgesACertificateRequest()
	{
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		ManualTimeProvider time = new();
		using DtlsEngine client = ClientEngine(ClientOptionsWithCertificate(clientCertificate, DtlsProtocols.Dtls13), new DtlsEngineOptions { DatagramMtu = 256, TimeProvider = time });
		using DtlsEngine server = ServerEngine(ServerOptionsTrusting(clientCertificate, required: false), new DtlsEngineOptions { TimeProvider = time });
		// The client acknowledges the NewSessionTicket too, so that no flight but the CertificateRequest awaits an ACK.
		new SessionPump(client, server) { Time = time }.Handshake();

		server.RequestClientCertificate();
		SessionPump.Receive(client, SessionPump.Drain(server));
		SessionPump.Receive(server, SessionPump.Drain(client).Skip(1));
		SessionPump.Drain(server);
		time.Advance(TimeSpan.FromSeconds(2));
		server.HandleTimeout();
		SessionPump.Drain(server);

		// RFC 9147, Section 7.1: the client's Certificate answers the CertificateRequest, even while it is incomplete, so no timer resends it or waits for its acknowledgement.
		// Buffered Certificate fragments are eligible for an ACK even while the Certificate is incomplete (RFC 9147, Sections 7 and 7.1).
		await Assert.That(server.GetRemoteCertificate()).IsNull();
		await Assert.That(WaitsForNothing(server)).IsTrue();
	}

	[Test]
	[Covers("9147-7-5")]
	public async Task HandshakeAck_ListingARecordOfALaterEpoch_EndsTheHandshakeWithIllegalParameter()
	{
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13);
		using DtlsEngine server = ServerEngine();
		RunRounds(client, server, 2);

		// Two ACKs under the client's handshake keys, ahead of its Finished: one lists a record of the server's flight, the other a record of epoch 3.
		SessionPump.Receive(server, [client.Core.ProtectRecord(ContentType.Ack, TrafficKeys.Ack((2UL, 0UL)), 2)]);
		TlsException? failure = await Assert.That(() => SessionPump.Receive(server, [client.Core.ProtectRecord(ContentType.Ack, TrafficKeys.Ack((3UL, 0UL)), 2)])).Throws<TlsException>();

		// RFC 9147, Section 7: "During the handshake, ACK records MUST be sent with an epoch which is equal to or higher than the record which is being acknowledged"; draft-ietf-tls-rfc9147bis-02, Section 7.2 (erratum 8108) has the receiver terminate with illegal_parameter.
		await Assert.That(failure?.Alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Covers("9147-7-7")]
	public async Task AckAfterTheHandshake_InAnEarlierEpochThanTheRecordsItLists_AcknowledgesThem()
	{
		ManualTimeProvider time = new();
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { TimeProvider = time });
		using DtlsEngine server = ServerEngine(options: new DtlsEngineOptions { TimeProvider = time });
		SessionPump pump = new(client, server) { Time = time };
		pump.Handshake();

		// The client updates its keys twice and the server not at all, so the server acknowledges the second KeyUpdate, sent in the client's epoch 4, in its own epoch 3.
		for (int update = 0; update < 2; ++update)
		{
			client.Core.UpdateKeys();
			pump.Exchange();
		}

		// After the handshake an ACK goes in the sender's highest epoch (RFC 9147, Section 7), and each side's epoch moves on with its own KeyUpdates (Section 8), so the library applies the rule of draft-ietf-tls-rfc9147bis-02, Section 7.2 on later epochs only during the handshake.
		await Assert.That(KeyUpdateTests.WriteEpoch(client.WriteRecord("c"u8))).IsEqualTo(1);
		await Assert.That(KeyUpdateTests.WriteEpoch(server.WriteRecord("s"u8))).IsEqualTo(3);
		await AssertRoundTripAsync(client, server);
	}
}
