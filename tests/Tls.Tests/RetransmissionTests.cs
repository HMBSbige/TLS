using Microsoft.Extensions.Logging;
using System.Buffers.Binary;
using System.Security.Cryptography.X509Certificates;
using Tls.Engine;
using Tls.Protocol;
using Tls.Records;
using Tls.Tests.Conformance;

namespace Tls.Tests;

/// <summary>The retransmission timer (RFC 9147, Sections 5.8.1 and 5.8.2).</summary>
public class RetransmissionTests : DtlsTestBase
{
	[Test]
	[Covers("6347-4.2.4.1-2")]
	[Covers("7925-11-2")]
	[Covers("9147-5.8.2-8")]
	[Covers("9147-11-1")]
	[Covers("9147-11-2")]
	public async Task FlightAnsweredWithoutRetransmission_SetsTheTimerTo1Point5TimesTheRoundTrip()
	{
		ManualTimeProvider time = new();
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { TimeProvider = time });
		using DtlsEngine server = ServerEngine(options: new DtlsEngineOptions { TimeProvider = time });
		client.Handshake([], out _);
		List<byte[]> hello = SessionPump.Drain(client);

		// The HelloRetryRequest answers the first ClientHello 200 ms after it left.
		time.Advance(TimeSpan.FromMilliseconds(200));
		SessionPump.Receive(server, hello);
		SessionPump.Receive(client, SessionPump.Drain(server));

		// RFC 9147, Section 5.8.2: the second ClientHello waits 1.5 times the round trip instead of the initial second.
		await Assert.That(client.GetNextTimeout()).IsEqualTo(TimeSpan.FromMilliseconds(300));
	}

	[Test]
	[Covers("9147-5.8.2-8")]
	public async Task FlightThatAnExpiryHadNoRoomFor_StillMeasuresTheRoundTrip()
	{
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		ManualTimeProvider time = new();
		DtlsEngineOptions options = new() { DatagramMtu = 256, TimeProvider = time };
		using DtlsEngine client = ClientEngine(ClientOptionsWithCertificate(clientCertificate, DtlsProtocols.Dtls13), options);
		using DtlsEngine server = ServerEngine(ServerOptionsTrusting(clientCertificate, required: false), options);
		new SessionPump(client, server) { Time = time }.Handshake();

		// A ticket that fills the ten records of a transmission is lost, and a CertificateRequest is delayed: when their timer fires, the ticket goes out again whole, and the transmission has no room for the request.
		server.Core.SendPostHandshakeMessage(HandshakeType.NewSessionTicket, new NewSessionTicketMessage { LifetimeSeconds = 60, Nonce = [1], Ticket = new byte[2100] }.Encode13());
		SessionPump.Drain(server);
		server.RequestClientCertificate();
		List<byte[]> request = SessionPump.Drain(server);
		long requestedAt = time.GetTimestamp();
		time.Advance(server.GetNextTimeout() ?? throw new InvalidOperationException("No timer is armed."));
		server.HandleTimeout();
		List<byte[]> ticket = SessionPump.Drain(server);
		// The ticket and then the request reach the client 10 ms after the expiry, and the client answers the request at once.
		time.Advance(TimeSpan.FromMilliseconds(10));
		SessionPump.Receive(client, [.. ticket, .. request]);
		SessionPump.Receive(server, SessionPump.Drain(client));
		TimeSpan roundTrip = time.GetElapsedTime(requestedAt);
		// A KeyUpdate goes out now, ahead of the ticket's next retransmission.
		server.Core.UpdateKeys();

		// RFC 9147, Section 5.8.2: the request went out once, so its answer measures the round trip, and the timer of the next flight is 1.5 times it.
		await Assert.That(server.Core.IsClientAuthenticationOutstanding).IsFalse();
		await Assert.That(server.GetNextTimeout()).IsEqualTo(roundTrip * 1.5);
	}

	[Test]
	[Covers("9147-5.8.2-8")]
	public async Task ClientCertificateOfSeveralDatagrams_MeasuresTheRoundTrip()
	{
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		ManualTimeProvider time = new();
		DtlsEngineOptions options = new() { DatagramMtu = 256, TimeProvider = time };
		using DtlsEngine client = ClientEngine(ClientOptionsWithCertificate(clientCertificate, DtlsProtocols.Dtls13), options);
		using DtlsEngine server = ServerEngine(ServerOptionsTrusting(clientCertificate, required: false), options);
		new SessionPump(client, server) { Time = time }.Handshake();

		server.RequestClientCertificate();
		SessionPump.Receive(client, SessionPump.Drain(server));
		List<byte[]> answer = SessionPump.Drain(client);
		time.Advance(TimeSpan.FromMilliseconds(200));
		SessionPump.Receive(server, answer);
		List<byte[]> acknowledgements = SessionPump.Drain(server);
		SessionPump.Receive(client, acknowledgements);
		List<byte[]> resent = SessionPump.Drain(client);
		client.Core.UpdateKeys();

		// RFC 9147, Section 5.8.2: the answer went out once, so its ACK measures the round trip, and the timer of the next flight is 1.5 times it.
		// An ACK sent before the application has validated the certificate would leave out the record of the Finished, which the client would then resend (Section 7.2).
		await Assert.That(answer).Count().IsGreaterThan(1);
		await Assert.That(acknowledgements).HasSingleItem();
		await Assert.That(resent).IsEmpty();
		await Assert.That(client.GetNextTimeout()).IsEqualTo(TimeSpan.FromMilliseconds(300));
	}

	[Test]
	[Covers("6347-4.2.4.1-1")]
	[Covers("7925-11-1")]
	[Covers("9147-5.8.2-1")]
	[Covers("9147-5.8.2-5")]
	[Arguments(true, 400)]
	[Arguments(false, 1000)]
	public async Task FirstTimer_IsShorterForDtlsSrtp(bool srtp, int milliseconds)
	{
		DtlsClientOptions options = ClientOptions();
		options.SrtpProfiles = srtp ? [DtlsSrtpProfile.AeadAes128Gcm] : null;
		using DtlsEngine client = ClientEngine(options, new DtlsEngineOptions { TimeProvider = new ManualTimeProvider() });

		client.Handshake([], out _);

		// RFC 9147, Section 5.8.2: 400 ms for DTLS-SRTP, whose real-time users seldom see long latencies; 1 second otherwise.
		await Assert.That(client.GetNextTimeout()).IsEqualTo(TimeSpan.FromMilliseconds(milliseconds));
	}

	[Test]
	[Covers("6347-4.2.4.1-1")]
	[Covers("9147-5.8.2-1")]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task UnansweredFlight_DoublesTheTimerUpTo60Seconds(DtlsProtocols protocol)
	{
		using DtlsConfiguration clientContext = ClientContext(protocol);
		ManualTimeProvider time = new();
		// The handshake deadline stays out of the way of the retransmissions.
		using DtlsEngine client = new(clientContext, new DtlsEngineOptions { TimeProvider = time, HandshakeTimeout = TimeSpan.FromHours(1) });
		client.Handshake([], out _);
		List<double> timers = [];
		for (int retransmission = 0; retransmission < 9; ++retransmission)
		{
			TimeSpan timer = client.GetNextTimeout() ?? throw new InvalidOperationException("No timer is armed.");
			timers.Add(timer.TotalSeconds);
			time.Advance(timer);
			client.HandleTimeout();
			SessionPump.Drain(client);
		}

		// RFC 6347, Section 4.2.4.1 and RFC 9147, Section 5.8.2: one second at first, doubled on each retransmission up to 60 seconds.
		await Assert.That(timers).IsSequenceEqualTo([1d, 2d, 4d, 8d, 16d, 32d, 60d, 60d, 60d]);
	}

	[Test]
	[Covers("9147-5.8.2-1")]
	[Arguments(20, null, false, new[] { 100d, 120d, 300d, 320d, 700d, 720d, 1500d, 1520d })]
	[Arguments(0, 500, false, new[] { 100d, 300d, 700d, 900d, 1300d, 2100d })]
	[Arguments(20, 500, false, new[] { 100d, 120d, 300d, 320d, 700d, 720d, 900d, 920d, 1300d, 1320d })]
	[Arguments(20, 710, false, new[] { 100d, 120d, 300d, 320d, 700d, 720d, 920d, 1320d, 1500d, 2120d })]
	[Arguments(20, 710, true, new[] { 100d, 120d, 300d, 320d, 700d, 720d, 920d, 1320d, 1500d, 2120d })]
	public async Task FlightsThatWaitTogether_BackOffOnce(int apart, int? acknowledgedAt, bool measures, double[] expected)
	{
		using X509Certificate2 certificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		ManualTimeProvider time = new();
		DtlsEngineOptions options = new() { TimeProvider = time };
		using DtlsEngine client = ClientEngine(ClientOptionsWithCertificate(certificate, DtlsProtocols.Dtls13), options);
		using DtlsEngine server = ServerEngine(ServerOptionsTrusting(certificate, required: false), options);
		new SessionPump(client, server) { Time = time }.Handshake();

		// Two flights and everything that the timer of 100 ms resends are lost, while the ACK of a third may set the timer to 100 ms again.
		// That of a CertificateRequest measures the round trip, and that of a KeyUpdate, which the client may delay, only bounds it.
		long start = time.GetTimestamp();
		server.Core.SendPostHandshakeMessage(HandshakeType.NewSessionTicket, new NewSessionTicketMessage { LifetimeSeconds = 60, Nonce = [1], Ticket = [2] }.Encode13());
		time.Advance(TimeSpan.FromMilliseconds(apart));
		server.Core.SendPostHandshakeMessage(HandshakeType.RequestConnectionId, [1]);
		List<double> expiries = [];
		while (expiries.Count < expected.Length)
		{
			TimeSpan next = server.GetNextTimeout() ?? throw new InvalidOperationException("No timer is armed.");
			if (acknowledgedAt is { } at && time.GetElapsedTime(start) + next > TimeSpan.FromMilliseconds(at))
			{
				acknowledgedAt = null;
				time.Advance(TimeSpan.FromMilliseconds(at) - time.GetElapsedTime(start));
				if (measures)
				{
					server.RequestClientCertificate();
				}
				else
				{
					server.Core.UpdateKeys();
				}

				FlightCategory third = measures ? FlightCategory.ClientAuthentication : FlightCategory.KeyUpdate;
				SessionPump.Receive(server, [client.Core.ProtectRecord(ContentType.Ack, TrafficKeys.Ack(server.Core.GetUnacknowledgedRecords(third)))]);
				continue;
			}

			time.Advance(next);
			server.HandleTimeout();
			expiries.Add(time.GetElapsedTime(start).TotalMilliseconds);
		}

		// RFC 9147, Section 5.8.4: independent state machines resend the flights, so the timer that they share doubles once for each resend of both; doubling it for either would soon outlast the time that a flight has.
		// After the ACK it doubles from the value that this left, also for a flight that waited longer before.
		await Assert.That(expiries).IsSequenceEqualTo(expected);
	}

	[Test]
	[Covers("9147-5.8.2-6")]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task Resumption_StartsTheTimerAtTheRoundTripOfTheConnectionThatGotTheTicket(DtlsProtocols protocol)
	{
		using DtlsConfiguration clientContext = ClientContext(protocol);
		using DtlsConfiguration serverContext = ServerContext();
		ManualTimeProvider time = new();
		HandshakeOfRoundTripsOf200Milliseconds(clientContext, serverContext, new DtlsEngineOptions { TimeProvider = time }, time);

		using DtlsEngine second = new(clientContext, new DtlsEngineOptions { TimeProvider = time });
		second.Handshake([], out _);

		// RFC 9147, Section 5.8.2: the earlier connection to the same server measured 200 ms, so the timer starts at 300 ms rather than 1 second.
		await Assert.That(second.GetNextTimeout()).IsEqualTo(TimeSpan.FromMilliseconds(300));
	}

	[Test]
	public async Task RetransmissionThePeerAskedFor_StartsTheTimerOver()
	{
		ManualTimeProvider time = new();
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls12, new DtlsEngineOptions { TimeProvider = time });
		using DtlsEngine server = ServerEngine(options: new DtlsEngineOptions { TimeProvider = time });
		client.Handshake([], out _);
		SessionPump.Receive(server, SessionPump.Drain(client));
		SessionPump.Receive(client, SessionPump.Drain(server));
		SessionPump.Receive(server, SessionPump.Drain(client));
		List<byte[]> serverFlight = SessionPump.Drain(server);
		SessionPump.Receive(client, serverFlight);
		SessionPump.Drain(client);
		TimeSpan timer = client.GetNextTimeout() ?? throw new InvalidOperationException("No timer is armed.");

		// Shortly before the client's timer fires, the server repeats its flight because the client's final flight was lost.
		time.Advance(timer * 0.9);
		SessionPump.Receive(client, Renumbered(serverFlight));

		// RFC 9147, Section 5.8.1: the client resends its flight and starts the timer over, rather than resending again at once.
		await Assert.That(client.HasPendingOutput).IsTrue();
		await Assert.That(client.GetNextTimeout() ?? TimeSpan.Zero).IsGreaterThan(timer / 2);
	}

	[Test]
	[Covers("9147-5.8.3-1")]
	public async Task PeerFlightRepeatedBeforeTheRestOfOursWentOut_DrawsTheRest()
	{
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateLong(6000);
		ManualTimeProvider clientTime = new();
		ManualTimeProvider serverTime = new();
		DtlsServerOptions serverOptions = ServerOptionsTrusting(clientCertificate, required: true);
		serverOptions.CertificateDecompressionAlgorithms = [];
		using DtlsEngine client = ClientEngine(ClientOptionsWithCertificate(clientCertificate, DtlsProtocols.Dtls13), new DtlsEngineOptions { DatagramMtu = EngineCore.MinDatagramMtu, TimeProvider = clientTime });
		using DtlsEngine server = ServerEngine(serverOptions, new DtlsEngineOptions { DatagramMtu = EngineCore.MinDatagramMtu, TimeProvider = serverTime });
		client.Handshake([], out _);
		SessionPump.Receive(server, SessionPump.Drain(client));
		SessionPump.Receive(client, SessionPump.Drain(server));
		SessionPump.Receive(server, SessionPump.Drain(client));
		SessionPump.Receive(client, SessionPump.Drain(server));

		// The client's certificate takes three transmissions, and before each next one is due on the client's timer of 100 ms, the server repeats its own flight, as a peer does that has no whole message yet.
		List<byte[]> sent = SessionPump.Drain(client);
		for (int repeat = 0; repeat < 3; ++repeat)
		{
			serverTime.Advance(server.GetNextTimeout() ?? throw new InvalidOperationException("No timer is armed."));
			server.HandleTimeout();
			clientTime.Advance(TimeSpan.FromMilliseconds(90));
			SessionPump.Receive(client, SessionPump.Drain(server));
			sent.AddRange(SessionPump.Drain(client));
		}

		// RFC 9147, Section 5.8.1: a repeated flight has the client resend its own; at ten records a time (Section 5.8.3), each transmission must go on where the last one ended, or the rest never goes out.
		SessionPump.Receive(server, sent);
		await Assert.That(server.IsHandshakeComplete).IsTrue();
	}

	[Test]
	public async Task PeerFlightRepeatedInSeveralDatagrams_IsAnsweredOnce()
	{
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls13);
		using DtlsConfiguration serverContext = ServerContext();
		ManualTimeProvider time = new();
		// The smallest datagrams spread the server's flight over several.
		DtlsEngineOptions options = new() { DatagramMtu = EngineCore.MinDatagramMtu, TimeProvider = time };
		using DtlsEngine client = new(clientContext, options);
		using DtlsEngine server = new(serverContext, options);
		client.Handshake([], out _);
		SessionPump.Receive(server, SessionPump.Drain(client));
		SessionPump.Receive(client, SessionPump.Drain(server));
		SessionPump.Receive(server, SessionPump.Drain(client));
		SessionPump.Receive(client, SessionPump.Drain(server));
		int finalFlight = SessionPump.Drain(client).Count;

		// The client's final flight is lost, so the server's timer resends the server's flight, under new record numbers.
		time.Advance(server.GetNextTimeout() ?? throw new InvalidOperationException("No timer is armed."));
		server.HandleTimeout();
		List<byte[]> repeated = SessionPump.Drain(server);
		SessionPump.Receive(client, repeated);

		// RFC 9147, Section 5.8.1: the repeated flight is answered once, not once for each of its datagrams.
		await Assert.That(repeated).Count().IsGreaterThan(2);
		await Assert.That(SessionPump.Drain(client)).Count().IsEqualTo(finalFlight);
	}

	[Test]
	public async Task PeerFlightWhoseRepeatAlsoCompletesIt_IsAnsweredOnce()
	{
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls13);
		using DtlsConfiguration serverContext = ServerContext();
		ManualTimeProvider time = new();
		DtlsEngineOptions options = new() { TimeProvider = time };
		using (DtlsEngine first = new(clientContext, options))
		using (DtlsEngine firstServer = new(serverContext, options))
		{
			new SessionPump(first, firstServer) { Time = time }.Handshake();
		}

		using DtlsEngine client = new(clientContext, options);
		using DtlsEngine server = new(serverContext, options);
		client.Handshake([], out _);
		SessionPump.Receive(server, SessionPump.Drain(client));
		SessionPump.Receive(client, SessionPump.Drain(server));
		SessionPump.Receive(server, SessionPump.Drain(client));
		List<byte[]> flight = SessionPump.Drain(server);

		// The ML-KEM key share spreads the ServerHello over two datagrams, and the first is lost, so the server's timer resends both.
		SessionPump.Receive(client, flight.Skip(1));
		SessionPump.Drain(client);
		time.Advance(server.GetNextTimeout() ?? throw new InvalidOperationException("No timer is armed."));
		server.HandleTimeout();
		SessionPump.Receive(client, SessionPump.Drain(server));

		// The second one repeats the end of the ServerHello and brings the Finished: the client answers the Finished, and the repeat asks for nothing that the client sent before.
		await Assert.That(flight).Count().IsEqualTo(2);
		await Assert.That(client.IsHandshakeComplete).IsTrue();
		await Assert.That(SessionPump.Drain(client)).HasSingleItem();
	}

	[Test]
	[Covers("6347-4.2.4-C1")]
	public async Task Dtls12PartOfTheClientFlight_LeavesTheServerTimerRunning()
	{
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(ClientOptionsWithCertificate(clientCertificate, DtlsProtocols.Dtls12));
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(ServerOptionsTrusting(clientCertificate, required: true));
		ManualTimeProvider time = new();
		// The small MTU spreads the client's certificate over several datagrams.
		using DtlsEngine client = new(clientContext, new DtlsEngineOptions { DatagramMtu = 256, TimeProvider = time });
		using DtlsEngine server = new(serverContext, new DtlsEngineOptions { TimeProvider = time });
		StartAndAnswerTwice(client, server);

		// The datagram with the client's Finished is lost.
		List<byte[]> answer = SessionPump.Drain(client);
		SessionPump.Receive(server, answer.Take(answer.Count - 1));
		bool sentEarly = server.HasPendingOutput;
		time.Advance(TimeSpan.FromSeconds(2));
		server.HandleTimeout();

		// RFC 6347, Section 4.2.4: part of the answer does not stop the timer, so the server resends its flight.
		await Assert.That(answer).Count().IsGreaterThan(1);
		await Assert.That(sentEarly).IsFalse();
		await Assert.That(server.IsHandshakeComplete).IsFalse();
		await Assert.That(server.HasPendingOutput).IsTrue();
	}

	[Test]
	[Covers("6347-4.2.4-C1")]
	[Arguments(DtlsProtocols.Dtls12, false)]
	[Arguments(AllProtocols, false)]
	[Arguments(DtlsProtocols.Dtls12, true)]
	[Arguments(AllProtocols, true)]
	public async Task Dtls12PartOfTheServerFlight_LeavesTheClientTimerRunning(DtlsProtocols clientProtocols, bool resumed)
	{
		using DtlsConfiguration clientContext = ClientContext(clientProtocols);
		using DtlsConfiguration serverContext = ServerContext(DtlsProtocols.Dtls12);
		ManualTimeProvider time = new();
		if (resumed)
		{
			using DtlsEngine first = new(clientContext, new DtlsEngineOptions { TimeProvider = time });
			using DtlsEngine firstServer = new(serverContext, new DtlsEngineOptions { TimeProvider = time });
			new SessionPump(first, firstServer) { Time = time }.Handshake();
		}

		using DtlsEngine client = new(clientContext, new DtlsEngineOptions { TimeProvider = time });
		// The small MTU spreads the server's flight over several datagrams, the first of which carries the whole ServerHello.
		using DtlsEngine server = new(serverContext, new DtlsEngineOptions { DatagramMtu = 256, TimeProvider = time });
		client.Handshake([], out _);
		// The cookie exchange takes 100 ms, which sets the client's timer to 150 ms.
		time.Advance(TimeSpan.FromMilliseconds(100));
		SessionPump.Receive(server, SessionPump.Drain(client));
		SessionPump.Receive(client, SessionPump.Drain(server));
		long start = time.GetTimestamp();
		SessionPump.Receive(server, SessionPump.Drain(client));

		// Only the first datagram of the server's flight arrives, after 120 ms.
		List<byte[]> flight = SessionPump.Drain(server);
		time.Advance(TimeSpan.FromMilliseconds(120));
		SessionPump.Receive(client, flight.Take(1));
		bool sentEarly = client.HasPendingOutput;
		List<(double At, HandshakeType Type)> resent = [];
		for (int expiry = 0; expiry < 3; ++expiry)
		{
			time.Advance(client.GetNextTimeout() ?? throw new InvalidOperationException("No timer is armed."));
			client.HandleTimeout();
			resent.Add((time.GetElapsedTime(start).TotalMilliseconds, FlightTests.PlaintextRecords(SessionPump.Drain(client)).SelectMany(static record => record).Distinct().Single()));
		}

		// RFC 6347, Section 4.2.4: "only some of the messages in the flight" do not end the wait, so the client's timer resends its ClientHello, and doubles each time (Section 4.2.4.1), from the 180 ms that the round trip of the ServerHello set meanwhile.
		List<HandshakeType> types = [.. FlightTests.PlaintextRecords(flight).SelectMany(static record => record)];
		await Assert.That(types.Contains(HandshakeType.ServerHelloDone)).IsEqualTo(!resumed);
		await Assert.That(types.Contains(HandshakeType.NewSessionTicket)).IsEqualTo(resumed);
		await Assert.That(FlightTests.PlaintextRecords(flight.Take(1))[0][0]).IsEqualTo(HandshakeType.ServerHello);
		await Assert.That(flight).Count().IsGreaterThan(1);
		await Assert.That(sentEarly).IsFalse();
		await Assert.That(resent).IsSequenceEqualTo([(150d, HandshakeType.ClientHello), (510d, HandshakeType.ClientHello), (1230d, HandshakeType.ClientHello)]);
	}

	[Test]
	[Covers("6347-4.2.2-1")]
	[Covers("9147-5.2-1")]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task LateFragmentsOfTheClientHelloAnsweredWithACookie_LeaveTheServerTakingTheNextClientHello(DtlsProtocols serverProtocols)
	{
		using DtlsConfiguration clientContext = ClientContext();
		using DtlsConfiguration serverContext = ServerContext(serverProtocols);
		ManualTimeProvider time = new();
		// The small MTU spreads the ClientHello over several datagrams.
		using DtlsEngine client = new(clientContext, new DtlsEngineOptions { DatagramMtu = 256, TimeProvider = time });
		using DtlsEngine server = new(serverContext, new DtlsEngineOptions { TimeProvider = time });
		client.Handshake([], out _);
		List<byte[]> hello = SessionPump.Drain(client);
		SessionPump.Receive(server, hello.Skip(1));
		time.Advance(client.GetNextTimeout() ?? throw new InvalidOperationException("No timer."));
		client.HandleTimeout();
		List<byte[]> again = SessionPump.Drain(client);

		// The first datagram was lost, so the first one of the repeat completes the ClientHello, which the server answers with a cookie, and the rest of the repeat comes after the answer.
		SessionPump.Receive(server, again.Take(1));
		List<byte[]> answer = SessionPump.Drain(server);
		SessionPump.Receive(server, again.Skip(1));
		SessionPump.Drain(server);
		SessionPump pump = new(client, server);
		List<byte[]> toServer = pump.DeliverTo(client, answer);
		for (int round = 0; round < 16 && toServer.Count is not 0; ++round)
		{
			toServer = pump.DeliverTo(client, pump.DeliverTo(server, toServer));
		}

		// RFC 9147, Section 5.2 and RFC 6347, Section 4.2.2: a late fragment of the first ClientHello is discarded, as its message_seq is below next_receive_seq, rather than starting the handshake over.
		await Assert.That(hello).Count().IsGreaterThan(1);
		await Assert.That(answer).HasSingleItem();
		await Assert.That(client.IsHandshakeComplete && server.IsHandshakeComplete).IsTrue();
	}

	[Test]
	[Covers("6347-4.2.4-3")]
	[Covers("9147-5.8.1-4")]
	[Arguments(DtlsProtocols.Dtls12, false)]
	[Arguments(DtlsProtocols.Dtls12, true)]
	[Arguments(DtlsProtocols.Dtls13, false)]
	public async Task ApplicationDataAheadOfALostFinished_BringsTheTimerOfTheLastFlightForward(DtlsProtocols protocol, bool connectionId)
	{
		using DtlsConfiguration clientContext = ClientContext(protocol);
		using DtlsConfiguration serverContext = ServerContext();
		ManualTimeProvider time = new();
		DtlsEngineOptions options = new() { TimeProvider = time, ConnectionId = connectionId ? new byte[] { 1, 2, 3, 4 } : default };
		using DtlsEngine client = new(clientContext, options);
		using DtlsEngine server = new(serverContext, options);
		(DtlsEngine waiting, DtlsEngine writer, _) = WithheldFinished(client, server, protocol);
		TimeSpan timer = waiting.GetNextTimeout() ?? throw new InvalidOperationException("No timer.");
		byte[] early = writer.WriteRecord("early"u8);
		byte[] forged = [.. early];
		forged[^1] ^= 1;
		SessionPump.Receive(waiting, [forged]);
		bool answeredForgery = waiting.HasPendingOutput;
		TimeSpan? afterForgery = waiting.GetNextTimeout();
		SessionPump.Receive(waiting, [early]);
		bool answeredEarly = waiting.HasPendingOutput;
		TimeSpan shortened = waiting.GetNextTimeout() ?? throw new InvalidOperationException("No timer.");
		time.Advance(shortened);
		waiting.HandleTimeout();
		List<byte[]> resent = SessionPump.Drain(waiting);
		SessionPump.Receive(waiting, [writer.WriteRecord("again"u8)]);
		bool answeredAgain = waiting.HasPendingOutput;
		// The repeated flight draws the lost one again, as a flight repeated on a timer does (RFC 9147, Section 5.8.1, item 3).
		SessionPump.Receive(writer, resent);
		SessionPump.Receive(waiting, SessionPump.Drain(writer));

		// RFC 9147, Section 5.8.1 and RFC 6347, Section 4.2.4: application data with a new epoch ahead of the Finished shows a loss or reordering, which shortcuts the timer of the last flight to a quarter of its value, so that the handshake completes long before the full timer fires.
		// A record that fails authentication shows nothing, and nothing goes out before the shortened timer fires.
		await Assert.That(answeredForgery).IsFalse();
		await Assert.That(afterForgery).IsEqualTo(timer);
		await Assert.That(answeredEarly).IsFalse();
		await Assert.That(shortened).IsGreaterThan(TimeSpan.Zero).And.IsLessThanOrEqualTo(timer / 4);
		await Assert.That(resent).IsNotEmpty();
		await Assert.That(answeredAgain).IsFalse();
		await Assert.That(waiting.IsHandshakeComplete).IsTrue();
	}

	[Test]
	[Covers("6347-4.2.4-3")]
	[Covers("9147-5.8.1-4")]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task ApplicationDataAheadOfALateFinished_ResendsNothing(DtlsProtocols protocol)
	{
		const int flightsRetransmitted = 10;
		const int flightResent = 11;
		CapturingLoggerProvider clientLog = new();
		CapturingLoggerProvider serverLog = new();
		using ILoggerFactory clientFactory = clientLog.CreateFactory();
		using ILoggerFactory serverFactory = serverLog.CreateFactory();
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.LoggerFactory = clientFactory;
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.LoggerFactory = serverFactory;
		ManualTimeProvider time = new();
		using DtlsEngine client = ClientEngine(clientOptions, new DtlsEngineOptions { TimeProvider = time });
		using DtlsEngine server = ServerEngine(serverOptions, new DtlsEngineOptions { TimeProvider = time });
		(DtlsEngine waiting, DtlsEngine writer, List<byte[]> finished) = WithheldFinished(client, server, protocol);
		CapturingLoggerProvider waitingLog = protocol is DtlsProtocols.Dtls13 ? serverLog : clientLog;
		TimeSpan timer = waiting.GetNextTimeout() ?? throw new InvalidOperationException("No timer.");
		SessionPump.Receive(waiting, [writer.WriteRecord("early"u8)]);
		TimeSpan shortened = waiting.GetNextTimeout() ?? throw new InvalidOperationException("No timer.");

		// The application data only overtook the Finished, which arrives before the shortened timer fires; the time then passes the deadline that the application data set.
		time.Advance(shortened / 2);
		SessionPump.Receive(waiting, finished);
		List<byte[]> sent = SessionPump.Drain(waiting);
		time.Advance(shortened);
		waiting.HandleTimeout();
		SessionPump.Drain(waiting);

		// RFC 9147, Section 5.8.1 and RFC 6347, Section 4.2.4: the Finished acknowledges the last flight, which does not go out again.
		// A DTLS 1.2 client has nothing more to send.
		await Assert.That(shortened).IsLessThanOrEqualTo(timer / 4);
		await Assert.That(waiting.IsHandshakeComplete).IsTrue();
		await Assert.That(waitingLog.WithId(flightsRetransmitted)).IsEmpty();
		await Assert.That(waitingLog.WithId(flightResent)).IsEmpty();
		if (protocol is DtlsProtocols.Dtls12)
		{
			await Assert.That(sent).IsEmpty();
		}
	}

	[Test]
	public async Task LongestInitialRetransmissionTimeout_WaitsTheLongestTimerEachTime()
	{
		// Starting past zero exercises overflow when adding TimeSpan.MaxValue to the current time.
		ManualTimeProvider time = new();
		time.Advance(TimeSpan.FromSeconds(1));
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { TimeProvider = time, HandshakeTimeout = TimeSpan.FromHours(1), InitialRetransmissionTimeout = TimeSpan.MaxValue });
		client.Handshake([], out _);
		SessionPump.Drain(client);

		await Assert.That(client.GetNextTimeout()).IsEqualTo(TimeSpan.FromSeconds(60));
		time.Advance(TimeSpan.FromSeconds(60));
		client.HandleTimeout();
		await Assert.That(SessionPump.Drain(client)).IsNotEmpty();
		await Assert.That(client.GetNextTimeout()).IsEqualTo(TimeSpan.FromSeconds(60));
	}

	[Test]
	public async Task LongestHandshakeTimeout_LeavesTheRetransmissionTimerFirst()
	{
		// Starting past zero exercises overflow when adding TimeSpan.MaxValue to the current time.
		ManualTimeProvider time = new();
		time.Advance(TimeSpan.FromSeconds(1));
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { TimeProvider = time, HandshakeTimeout = TimeSpan.MaxValue });
		client.Handshake([], out _);

		await Assert.That(client.GetNextTimeout()).IsEqualTo(TimeSpan.FromSeconds(1));
	}

	/// <summary>Starts the client's handshake, and has the server answer the client's first two flights and the client the server's.</summary>
	private static void StartAndAnswerTwice(DtlsEngine client, DtlsEngine server)
	{
		client.Handshake([], out _);
		for (int flight = 0; flight < 2; ++flight)
		{
			SessionPump.Receive(server, SessionPump.Drain(client));
			SessionPump.Receive(client, SessionPump.Drain(server));
		}
	}

	/// <summary>
	/// Runs the handshake up to the flight with the Finished that completes it on the other side, and withholds that flight: in DTLS 1.3 the client's final flight, in DTLS 1.2 the server's.
	/// The side that sent it has completed its handshake and writes application data under the new keys.
	/// </summary>
	private static (DtlsEngine Waiting, DtlsEngine Writer, List<byte[]> Finished) WithheldFinished(DtlsEngine client, DtlsEngine server, DtlsProtocols protocol)
	{
		StartAndAnswerTwice(client, server);

		List<byte[]> clientFinal = SessionPump.Drain(client);
		if (protocol is DtlsProtocols.Dtls13)
		{
			return (server, client, clientFinal);
		}

		SessionPump.Receive(server, clientFinal);
		return (client, server, SessionPump.Drain(server));
	}

	[Test]
	[Covers("9147-5.8.2-9")]
	[Arguments(10.0, true)]
	[Arguments(9.5, false)]
	public async Task FlightAfterALongIdlePeriod_StartsTheBackedOffTimerOverAtTheInitialValue(double idleTimers, bool reset)
	{
		ManualTimeProvider time = new();
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { TimeProvider = time });
		using DtlsEngine server = ServerEngine(options: new DtlsEngineOptions { TimeProvider = time, HandshakeTimeout = TimeSpan.FromHours(1) });
		new SessionPump(client, server) { Time = time }.Handshake();

		// The KeyUpdate and its first three retransmissions are lost, and the fourth is acknowledged, which backs the timer off from the measured 100 ms to 1.6 seconds; the flight was retransmitted, so it measures nothing, and the timer keeps its value (RFC 9147, Section 5.8.2).
		server.Core.UpdateKeys();
		TimeSpan backedOff = AcknowledgeAfterLosses(server, client, time, 3);
		time.Advance(backedOff * idleTimers);
		server.Core.UpdateKeys();

		// RFC 9147, Section 5.8.2: "After a long period of idleness, no less than 10 times the current timer value, implementations MAY reset the timer to the initial value", one second.
		await Assert.That(backedOff).IsEqualTo(TimeSpan.FromMilliseconds(1600));
		await Assert.That(server.GetNextTimeout()).IsEqualTo(reset ? TimeSpan.FromSeconds(1) : backedOff);
	}

	[Test]
	[Covers("9147-5.8.2-7")]
	[Covers("9147-5.8.2-8")]
	[Arguments(false, true, 65, 135)]
	[Arguments(false, false, 65, 100)]
	[Arguments(true, true, 30, 127.5)]
	[Arguments(true, false, 50, 100)]
	public async Task FlightThatOnlyBoundsTheRoundTrip_LowersTheTimerAlone(bool severalTransmissions, bool backedOff, int delay, double expected)
	{
		using X509Certificate2 certificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		ManualTimeProvider time = new();
		DtlsEngineOptions options = new() { DatagramMtu = 256, TimeProvider = time };
		DtlsServerOptions serverOptions = ServerOptionsTrusting(certificate, required: false);
		serverOptions.ClientCertificateIssuers = [.. Enumerable.Repeat<ReadOnlyMemory<byte>>(certificate.IssuerName.RawData, 100)];
		using DtlsEngine client = ClientEngine(ClientOptionsWithCertificate(certificate, DtlsProtocols.Dtls13), options);
		using DtlsEngine server = ServerEngine(serverOptions, options);
		new SessionPump(client, server) { Time = time }.Handshake();
		TimeSpan pathTimer = server.Core.PathValidationTimeout;
		TimeSpan timer = TimeSpan.FromMilliseconds(100);
		if (backedOff)
		{
			server.Core.UpdateKeys();
			timer = AcknowledgeAfterLosses(server, client, time, losses: 0);
		}

		if (severalTransmissions)
		{
			// The issuers make the request longer than the ten records of a transmission.
			server.RequestClientCertificate();
		}
		else
		{
			server.Core.UpdateKeys();
		}

		TimeSpan? kept = server.GetNextTimeout();
		for (List<byte[]> sent = SessionPump.Drain(server); sent.Count is not 0; sent = SessionPump.Drain(server))
		{
			// The client's ACK comes a quarter of its timer of 100 ms after what it acknowledges (RFC 9147, Section 7.1), and its answer to the whole request at once.
			time.Advance(TimeSpan.FromMilliseconds(delay));
			SessionPump.Receive(client, sent);
			time.Advance(client.Core.AckTimeout ?? TimeSpan.Zero);
			client.HandleTimeout();
			SessionPump.Receive(server, SessionPump.Drain(client));
		}

		server.Core.UpdateKeys();

		// RFC 9147, Section 5.8.2: the value stays backed off after a flight that was resent, and gives way to 1.5 times what one took that was not.
		// Were it kept, losses far apart would add up until the timer outlasts the time that a flight has.
		// That time includes the delay of each ACK, so it is no measurement, and does not raise the value.
		await Assert.That(kept).IsEqualTo(timer);
		await Assert.That(server.GetNextTimeout()).IsEqualTo(TimeSpan.FromMilliseconds(expected));
		await Assert.That(server.Core.PathValidationTimeout).IsEqualTo(pathTimer);
	}

	[Test]
	[Covers("9147-5.8.2-9")]
	public async Task ResumedClientAfterALongIdlePeriod_StartsTheTimerOverAtTheRoundTripOfTheTicket()
	{
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls13);
		using DtlsConfiguration serverContext = ServerContext();
		ManualTimeProvider time = new();
		DtlsEngineOptions options = new() { TimeProvider = time, HandshakeTimeout = TimeSpan.FromHours(1) };
		HandshakeOfRoundTripsOf200Milliseconds(clientContext, serverContext, options, time);

		using DtlsEngine second = new(clientContext, options);
		using DtlsEngine secondServer = new(serverContext, options);
		new SessionPump(second, secondServer) { Time = time }.Handshake();
		second.Core.UpdateKeys();
		TimeSpan backedOff = AcknowledgeAfterLosses(second, secondServer, time, 3);
		time.Advance(backedOff * 10);
		second.HandleTimeout();
		second.Core.UpdateKeys();

		// RFC 9147, Section 5.8.2: the resumed connection started at 1.5 times the round trip of the connection that got the ticket, 300 ms, and that is the initial value a long period of idleness resets the backed-off timer to.
		await Assert.That(second.IsResumed).IsTrue();
		await Assert.That(backedOff).IsGreaterThan(TimeSpan.FromMilliseconds(300));
		await Assert.That(second.GetNextTimeout()).IsEqualTo(TimeSpan.FromMilliseconds(300));
	}

	[Test]
	[Covers("9147-5.8.2-9")]
	public async Task MeasuredTimer_StaysAfterALongIdlePeriod()
	{
		ManualTimeProvider time = new();
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { TimeProvider = time });
		using DtlsEngine server = ServerEngine(options: new DtlsEngineOptions { TimeProvider = time });
		new SessionPump(client, server) { Time = time }.Handshake();
		time.Advance(TimeSpan.FromHours(1));
		server.HandleTimeout();
		server.Core.UpdateKeys();

		// The reset brings a backed-off timer down; it does not raise a value that a measured round trip set below the initial one, which RFC 9147, Section 5.8.2 has kept until the next measurement.
		await Assert.That(server.GetNextTimeout()).IsEqualTo(TimeSpan.FromMilliseconds(100));
	}

	[Test]
	[Covers("9147-5.8.2-9")]
	public async Task AckAfterALongIdlePeriod_WaitsAQuarterOfTheInitialTimer()
	{
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls13);
		using DtlsConfiguration serverContext = ServerContext();
		ManualTimeProvider time = new();
		DtlsEngineOptions options = new() { TimeProvider = time, HandshakeTimeout = TimeSpan.FromHours(1) };
		using DtlsEngine client = new(clientContext, options);
		using DtlsEngine server = new(serverContext, options);
		new SessionPump(client, server) { Time = time }.Handshake();
		client.Core.UpdateKeys();
		TimeSpan backedOff = AcknowledgeAfterLosses(client, server, time, 3);
		time.Advance(backedOff * 10);
		server.HandleTimeout();
		client.HandleTimeout();
		server.Core.UpdateKeys();
		SessionPump.Receive(client, SessionPump.Drain(server));

		// RFC 9147, Section 7.1: the ACK waits a quarter of the retransmission timer, which the idle period reset to one second (Section 5.8.2), rather than a quarter of the backed-off 1.6 seconds, which the peer's 100 ms timer would not wait for.
		await Assert.That(client.Core.AckTimeout).IsEqualTo(TimeSpan.FromMilliseconds(250));
	}

	/// <summary>
	/// Runs a handshake between new engines of the contexts whose every flight is answered 200 ms after it went out, up to the ticket that follows it.
	/// </summary>
	private static void HandshakeOfRoundTripsOf200Milliseconds(DtlsConfiguration clientContext, DtlsConfiguration serverContext, DtlsEngineOptions options, ManualTimeProvider time)
	{
		using DtlsEngine client = new(clientContext, options);
		using DtlsEngine server = new(serverContext, options);
		client.Handshake([], out _);
		for (int flight = 0; flight < 8 && !server.IsHandshakeComplete; ++flight)
		{
			time.Advance(TimeSpan.FromMilliseconds(100));
			SessionPump.Receive(server, SessionPump.Drain(client));
			time.Advance(TimeSpan.FromMilliseconds(100));
			SessionPump.Receive(client, SessionPump.Drain(server));
		}
	}

	/// <summary>
	/// Loses the flight that <paramref name="sender" /> sent and <paramref name="losses" /> retransmissions of it, then has the next one arrive and its ACK return on the receiver's ACK timer; returns the timer value that the retransmissions backed off to.
	/// </summary>
	private static TimeSpan AcknowledgeAfterLosses(DtlsEngine sender, DtlsEngine receiver, ManualTimeProvider time, int losses)
	{
		SessionPump.Drain(sender);
		TimeSpan timer = TimeSpan.Zero;
		for (int retransmission = 0; retransmission <= losses; ++retransmission)
		{
			timer = sender.GetNextTimeout() ?? throw new InvalidOperationException("No timer is armed.");
			time.Advance(timer);
			sender.HandleTimeout();
			if (retransmission < losses)
			{
				SessionPump.Drain(sender);
			}
		}

		SessionPump.Receive(receiver, SessionPump.Drain(sender));
		time.Advance(receiver.Core.AckTimeout ?? throw new InvalidOperationException("No ACK is scheduled."));
		receiver.HandleTimeout();
		SessionPump.Receive(sender, SessionPump.Drain(receiver));
		// The last retransmission doubled the timer once more.
		return timer * 2;
	}

	[Test]
	[Covers("9147-5.7-C1")]
	[Covers("9147-5.10-3")]
	public async Task PostHandshakeFlightLeftUnacknowledged_EndsTheSession()
	{
		ManualTimeProvider time = new();
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { TimeProvider = time });
		using DtlsEngine server = ServerEngine(options: new DtlsEngineOptions { TimeProvider = time });
		new SessionPump(client, server).Handshake();

		// Every KeyUpdate the server sends is lost.
		server.Core.UpdateKeys();
		TlsException? failure = null;
		for (int round = 0; round < 20 && failure is null; ++round)
		{
			SessionPump.Drain(server);
			time.Advance(server.GetNextTimeout() ?? throw new InvalidOperationException("No timer is armed."));
			try
			{
				server.HandleTimeout();
			}
			catch (TlsException exception)
			{
				failure = exception;
			}
		}

		// RFC 9147, Section 7.3: retransmissions end, and a peer that acknowledges nothing for as long as a handshake may take is gone.
		await Assert.That(failure?.Error).IsEqualTo(TlsError.AcknowledgementTimeout);
	}

	[Test]
	[Covers("9147-7.2-2")]
	[Arguments(false)]
	[Arguments(true)]
	public async Task AckOfPartOfAFlight_ThatArrivesAfterACloseNotify_ResendsNothing(bool closedByTheClient)
	{
		ManualTimeProvider time = new();
		DtlsEngineOptions options = new() { DatagramMtu = 256, TimeProvider = time };
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, options);
		using DtlsEngine server = ServerEngine(options: options);
		new SessionPump(client, server) { Time = time }.Handshake();

		// A ticket of more records than a transmission holds; the client acknowledges the ten that came, and its ACK arrives once the server has sent close_notify, or after the client's own close_notify, which overtakes the ACK on the way.
		server.Core.SendPostHandshakeMessage(HandshakeType.NewSessionTicket, new NewSessionTicketMessage { LifetimeSeconds = 60, Nonce = [1], Ticket = new byte[5000] }.Encode13());
		SessionPump.Receive(client, SessionPump.Drain(server));
		time.Advance(client.Core.AckTimeout ?? throw new InvalidOperationException("The client acknowledges nothing."));
		client.HandleTimeout();
		List<byte[]> ack = SessionPump.Drain(client);
		if (closedByTheClient)
		{
			byte[] closeNotify = new byte[256];
			client.Shutdown(closeNotify, out int written);
			SessionPump.Receive(server, [closeNotify.AsSpan(0, written).ToArray()]);
		}
		else
		{
			server.Shutdown(new byte[256], out _);
		}

		SessionPump.Receive(server, ack);

		// RFC 9846, Section 6.1: no side sends more messages after its close_notify.
		// The server sends none to resend what the ACK leaves out of the ticket (RFC 9147, Section 7.2); the client acknowledges none, so what its ACK, which comes before its close_notify by its record number and is read (RFC 9147, Section 5.10), leaves out could never be acknowledged.
		await Assert.That(ack).HasSingleItem();
		await Assert.That(SessionPump.Drain(server)).IsEmpty();
		await Assert.That(SentOnItsTimers(server, time)).IsEmpty();
	}

	[Test]
	[Covers("9147-4.4-13")]
	public async Task DatagramTooBigAfterTheCloseNotify_ResendsNothing()
	{
		ManualTimeProvider time = new();
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { TimeProvider = time });
		using DtlsEngine server = ServerEngine(options: new DtlsEngineOptions { TimeProvider = time });
		new SessionPump(client, server) { Time = time }.Handshake();

		// A ticket in a datagram of the full 1200 bytes, which the transport refuses as too big once the server has sent close_notify.
		server.Core.SendPostHandshakeMessage(HandshakeType.NewSessionTicket, new NewSessionTicketMessage { LifetimeSeconds = 60, Nonce = [1], Ticket = new byte[1000] }.Encode13());
		SessionPump.Drain(server);
		server.Shutdown(new byte[256], out _);
		server.HandleDatagramTooBig();

		// RFC 9147, Section 4.4 has the flight fragmented again at once, but the server sends nothing more after its close_notify (RFC 9846, Section 6.1).
		await Assert.That(SessionPump.Drain(server)).IsEmpty();
		await Assert.That(SentOnItsTimers(server, time)).IsEmpty();
	}

	[Test]
	[Covers("6347-4.2.4-1")]
	public async Task Dtls12FinalFlightRepeatedAfterTheCloseNotify_DrawsNothing()
	{
		ManualTimeProvider time = new();
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls12, new DtlsEngineOptions { TimeProvider = time });
		using DtlsEngine server = ServerEngine(options: new DtlsEngineOptions { TimeProvider = time });
		StartAndAnswerTwice(client, server);

		// The server's final flight is lost, and the server sends close_notify; the client's timer then resends the client's final flight.
		SessionPump.Receive(server, SessionPump.Drain(client));
		SessionPump.Drain(server);
		server.Shutdown(new byte[256], out _);
		time.Advance(client.GetNextTimeout() ?? throw new InvalidOperationException("No timer is armed."));
		client.HandleTimeout();
		List<byte[]> repeated = SessionPump.Drain(client);
		SessionPump.Receive(server, repeated);

		// RFC 6347, Section 4.2.4 has a repeated final flight answered with ours, but the server sends nothing more after its close_notify (RFC 9846, Section 6.1).
		await Assert.That(server.IsHandshakeComplete).IsTrue();
		await Assert.That(repeated).IsNotEmpty();
		await Assert.That(SessionPump.Drain(server)).IsEmpty();
		await Assert.That(SentOnItsTimers(server, time)).IsEmpty();
	}

	[Test]
	[Covers("9147-4.2.1-5")]
	public async Task CloseNotify_ReleasesTheWriteKeysThatOnlyRetransmissionsUsed()
	{
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13);
		using DtlsEngine server = ServerEngine();
		StartAndAnswerTwice(client, server);

		// The client's final flight is lost, so the server acknowledges nothing, and the handshake keys stay for its retransmissions.
		SessionPump.Drain(client);
		List<ulong> beforeClosing = WriteKeyEpochs(client);
		client.Shutdown(new byte[256], out _);

		// RFC 9147, Section 4.2.1 keeps an epoch's keys for the retransmissions of its records, of which none follows close_notify (RFC 9846, Section 6.1).
		await Assert.That(beforeClosing).Contains(2UL);
		await Assert.That(WriteKeyEpochs(client)).IsSequenceEqualTo([3UL]);
	}

	[Test]
	public async Task AckOfAKeyUpdate_ThatArrivesAfterTheCloseNotify_LeavesTheWriteKeys()
	{
		ManualTimeProvider time = new();
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { TimeProvider = time });
		using DtlsEngine server = ServerEngine(options: new DtlsEngineOptions { TimeProvider = time });
		new SessionPump(client, server) { Time = time }.Handshake();

		// The server updates its keys, then sends close_notify before the client's ACK of the KeyUpdate arrives.
		server.Core.UpdateKeys();
		List<byte[]> keyUpdate = SessionPump.Drain(server);
		server.Shutdown(new byte[256], out _);
		SessionPump.Receive(client, keyUpdate);
		time.Advance(client.Core.AckTimeout ?? throw new InvalidOperationException("The client acknowledges nothing."));
		client.HandleTimeout();
		SessionPump.Receive(server, SessionPump.Drain(client));

		// The KeyUpdate ended with the server's close_notify, after which nothing goes out under the new keys; the ACK switches to none.
		await Assert.That(WriteKeyEpochs(server)).IsSequenceEqualTo([3UL]);
	}

	/// <summary>Runs the timers of a session, moving the clock on to each, until none is armed; returns what the session sends meanwhile.</summary>
	/// <exception cref="InvalidOperationException">The timers keep firing.</exception>
	private static List<byte[]> SentOnItsTimers(DtlsEngine session, ManualTimeProvider time)
	{
		List<byte[]> sent = [];
		for (int timer = 0; timer < 100; ++timer)
		{
			if (session.GetNextTimeout() is not { } next)
			{
				return sent;
			}

			time.Advance(next);
			session.HandleTimeout();
			sent.AddRange(SessionPump.Drain(session));
		}

		throw new InvalidOperationException("The timers keep firing.");
	}

	/// <summary>
	/// The DTLS 1.2 plaintext records of a flight with new record numbers, as its sender's timer would send them again: the copy that the network repeats is discarded as a replay (RFC 6347, Section 4.1.2.6).
	/// </summary>
	private static List<byte[]> Renumbered(List<byte[]> flight)
	{
		List<byte[]> renumbered = [];
		foreach (byte[] datagram in flight)
		{
			byte[] copy = [.. datagram];
			for (int record = 0; record < copy.Length; record += RecordProtection.Dtls12HeaderSize + BinaryPrimitives.ReadUInt16BigEndian(copy.AsSpan(record + 11)))
			{
				Span<byte> number = copy.AsSpan(record + 3, 8);
				BinaryPrimitives.WriteUInt64BigEndian(number, BinaryPrimitives.ReadUInt64BigEndian(number) + 1000);
			}

			renumbered.Add(copy);
		}

		return renumbered;
	}
}
