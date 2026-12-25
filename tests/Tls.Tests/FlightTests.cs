using System.Security.Cryptography.X509Certificates;
using Tls.Engine;
using Tls.Protocol;
using Tls.Records;
using Tls.Tests.Conformance;

namespace Tls.Tests;

/// <summary>How flights go out in records and datagrams (RFC 9147, Sections 5.5 and 5.8.3; RFC 6347, Section 4.2.3).</summary>
public class FlightTests : DtlsTestBase
{
	[Test]
	[Covers("5246-6.2.1-1")]
	[Covers("6347-4.2.3-1")]
	public async Task Dtls12ServerFlight_SharesOneRecord()
	{
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls12);
		using DtlsEngine server = ServerEngine();
		SessionPump pump = new(client, server);
		pump.Handshake();

		// RFC 6347, Section 4.2.3: messages of one flight "may be placed in the same DTLS record, provided that there is room".
		List<HandshakeType> record = PlaintextRecords(pump.ServerDatagrams).Single(static types => types[0] is HandshakeType.ServerHello);
		await Assert.That(record).IsSequenceEqualTo([HandshakeType.ServerHello, HandshakeType.Certificate, HandshakeType.ServerKeyExchange, HandshakeType.ServerHelloDone]);
	}

	[Test]
	[Covers("9147-5.5-2")]
	[Covers("9147-5.8.3-1")]
	public async Task Dtls13ServerFlight_SendsItsProtectedMessagesInOneRecord()
	{
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13);
		using DtlsEngine server = ServerEngine();
		SessionPump pump = new(client, server);
		pump.Handshake();

		// RFC 9147, Section 5.5: EncryptedExtensions, Certificate, CertificateVerify and Finished share the epoch, and the record has room for them.
		int handshakeRecords = 0;
		foreach (byte[] datagram in pump.ServerDatagrams)
		{
			for (ReadOnlySpan<byte> rest = datagram; RecordFramer.TryRead(rest, 0, out RawRecord record); rest = rest.Slice(record.Length))
			{
				handshakeRecords += record is { IsUnified: true, Epoch: 2 } ? 1 : 0;
			}
		}

		await Assert.That(handshakeRecords).IsEqualTo(1);
	}

	[Test]
	public async Task PostHandshakeCategories_DoNotWaitForEachOther()
	{
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		using DtlsEngine client = ClientEngine(ClientOptionsWithCertificate(clientCertificate, DtlsProtocols.Dtls13));
		using DtlsEngine server = ServerEngine(ServerOptionsTrusting(clientCertificate, required: false));
		new SessionPump(client, server).Handshake();

		// A NewSessionTicket whose ACK never comes.
		server.Core.SendPostHandshakeMessage(HandshakeType.NewSessionTicket, new NewSessionTicketMessage { LifetimeSeconds = 60, Nonce = [1], Ticket = [1, 2, 3] }.Encode13());
		SessionPump.Drain(server);
		server.RequestClientCertificate();

		// Client authentication has its own state machine and proceeds before the ACK arrives (RFC 9147, Section 5.8.4).
		await Assert.That(server.HasPendingOutput).IsTrue();
	}

	[Test]
	[Covers("9147-5.8.3-1")]
	[Arguments(EngineCore.MinDatagramMtu, TwentyRecords, 0, 2)]
	[Arguments(1200, 810, 2, 4)]
	public async Task Dtls13Transmission_HoldsAtMostTenRecordsAndTheTimerSendsTheRest(int mtu, int names, int lost, int needed)
	{
		using X509Certificate2 certificate = CreateLargeCertificate(names);
		(DtlsEngine client, DtlsEngine server, ManualTimeProvider time) = StartHandshake(certificate, DtlsProtocols.Dtls13, mtu);
		using (client)
		using (server)
		{
			List<int> transmissions = [];
			for (int round = 0; round < 8 && !client.IsHandshakeComplete; ++round)
			{
				if (round > 0)
				{
					time.Advance(server.GetNextTimeout() ?? throw new InvalidOperationException("No timer is armed."));
					server.HandleTimeout();
				}

				List<byte[]> datagrams = SessionPump.Drain(server);
				transmissions.Add(CountRecords(datagrams));
				if (round >= lost)
				{
					SessionPump.Receive(client, datagrams);
				}
			}

			// RFC 9147, Section 5.8.3: no transmission carries more than ten records, and the next timer sends the rest of the flight.
			// The server hears nothing in between, as from OpenSSL's client, so a ServerHello beside a rest that needs the whole transmission would have the client wait for one more.
			// The longer flight goes out twice, and its last transmission in smaller records, as nothing answers (Section 4.4).
			await Assert.That(transmissions).Count().IsEqualTo(needed);
			await Assert.That(transmissions[0]).IsEqualTo(10);
			await Assert.That(transmissions.Max()).IsLessThanOrEqualTo(10);
			await Assert.That(client.IsHandshakeComplete).IsTrue();
		}
	}

	[Test]
	[Covers("9147-5.8.3-1")]
	[Arguments(70, 0)]
	[Arguments(200, 0)]
	[Arguments(70, 4)]
	public async Task PartOfTheServerHelloThatIsLost_ComesWithTheNextTransmission(int names, int lostBefore)
	{
		// The second transmission has just room for the ServerHello beside the rest of the shorter flight, and the longer one takes a third anyway.
		using X509Certificate2 certificate = CreateLargeCertificate(names);
		(DtlsEngine client, DtlsEngine server, ManualTimeProvider time) = StartHandshake(certificate, DtlsProtocols.Dtls13);
		using (client)
		using (server)
		{
			// The whole flight, of two transmissions, is lost twice first.
			for (int lost = 0; lost < lostBefore; ++lost)
			{
				SessionPump.Drain(server);
				time.Advance(server.GetNextTimeout() ?? throw new InvalidOperationException("No timer is armed."));
				server.HandleTimeout();
			}

			// The flight takes more than one transmission, and the first datagram of the first, with the start of the ServerHello, is lost.
			List<byte[]> first = SessionPump.Drain(server);
			SessionPump.Receive(client, first.Skip(1));
			List<byte[]> answeredFirst = SessionPump.Drain(client);
			time.Advance(server.GetNextTimeout() ?? throw new InvalidOperationException("No timer is armed."));
			server.HandleTimeout();
			List<byte[]> second = SessionPump.Drain(server);
			SessionPump.Receive(client, second);
			List<byte[]> answeredSecond = SessionPump.Drain(client);

			// Without the ServerHello the client can read nothing else of the flight, let alone acknowledge it, so the next transmission carries the ServerHello again beside the next part of the flight, within the ten records of RFC 9147, Section 5.8.3.
			// The client then acknowledges what it has, and the server goes on from there at once.
			await Assert.That(answeredFirst).IsEmpty();
			await Assert.That(answeredSecond).IsNotEmpty();
			await Assert.That(CountRecords(first)).IsEqualTo(10);
			await Assert.That(CountRecords(second)).IsLessThanOrEqualTo(10);
		}
	}

	[Test]
	[Covers("9147-5.8.3-1")]
	public async Task ServerHello_ComesAgainForAClientThatRepeatsItsClientHello()
	{
		using X509Certificate2 certificate = CreateLargeCertificate(TwentyRecords);
		(DtlsEngine client, DtlsEngine server, ManualTimeProvider time) = StartHandshake(certificate, DtlsProtocols.Dtls13);
		using (client)
		using (server)
		{
			// The first transmission is lost, and the client's timer fires ahead of the server's.
			SessionPump.Drain(server);
			time.Advance(client.GetNextTimeout() ?? throw new InvalidOperationException("No timer is armed."));
			client.HandleTimeout();
			SessionPump.Receive(server, SessionPump.Drain(client));
			List<byte[]> second = SessionPump.Drain(server);

			// The client asks for the flight again because it lacks the ServerHello, so it gets that first, although the rest of the flight then takes a third transmission.
			await Assert.That(PlaintextRecords(second)).IsNotEmpty();
			await Assert.That(CountRecords(second)).IsEqualTo(10);
		}
	}

	[Test]
	[Covers("9147-5.8.2-1")]
	[Covers("9147-5.8.3-1")]
	public async Task PartsOfAFlight_FollowAtOneInterval_AndTheTimerDoublesWhenTheFlightStartsOver()
	{
		ManualTimeProvider time = new();
		DtlsEngineOptions options = new() { DatagramMtu = EngineCore.MinDatagramMtu, TimeProvider = time };
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, options);
		using DtlsEngine server = ServerEngine(options: options);
		new SessionPump(client, server) { Time = time }.Handshake();

		// A ticket of more than twenty records and no more than thirty; all that the server sends is lost.
		server.Core.SendPostHandshakeMessage(HandshakeType.NewSessionTicket, new NewSessionTicketMessage { LifetimeSeconds = 60, Nonce = [1], Ticket = new byte[6000] }.Encode13());
		List<int> transmissions = [CountRecords(SessionPump.Drain(server))];
		List<TimeSpan> timers = [];
		for (int expiry = 0; expiry < 7; ++expiry)
		{
			TimeSpan timer = server.GetNextTimeout() ?? throw new InvalidOperationException("No timer is armed.");
			timers.Add(timer);
			time.Advance(timer);
			server.HandleTimeout();
			transmissions.Add(CountRecords(SessionPump.Drain(server)));
		}

		// RFC 9147, Section 5.8.2: the timer doubles at each retransmission, and the parts that Section 5.8.3 makes of a flight are one transmission of it.
		// A peer need not acknowledge a part (Section 7.3), and doubling at each would take a long flight past the time limit of any handshake.
		await Assert.That(transmissions.Take(3).Sum()).IsBetween(21, 30);
		await Assert.That(transmissions.Take(3)).IsSequenceEqualTo(transmissions.Skip(3).Take(3));
		await Assert.That(timers.Select(static timer => timer.TotalMilliseconds)).IsSequenceEqualTo([100d, 100d, 100d, 200d, 200d, 200d, 400d]);
	}

	[Test]
	[Covers("9147-5.8.3-1")]
	public async Task FlightsDueAtOneExpiry_TakeTurnsAtItsTenRecords()
	{
		ManualTimeProvider time = new();
		DtlsEngineOptions options = new() { DatagramMtu = 256, TimeProvider = time };
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, options);
		using DtlsEngine server = ServerEngine(options: options);
		new SessionPump(client, server) { Time = time }.Handshake();

		// A ticket that fills the ten records of a transmission, and a KeyUpdate; all that the server sends is lost.
		server.Core.SendPostHandshakeMessage(HandshakeType.NewSessionTicket, new NewSessionTicketMessage { LifetimeSeconds = 60, Nonce = [1], Ticket = new byte[2100] }.Encode13());
		int ticketRecords = CountRecords(SessionPump.Drain(server));
		server.Core.UpdateKeys();
		SessionPump.Drain(server);
		List<TimeSpan> timers = [];
		List<bool> ticketResent = [];
		List<bool> keyUpdateResent = [];
		for (int expiry = 0; expiry < 4; ++expiry)
		{
			(ulong, ulong)[] ticketBefore = server.Core.GetUnacknowledgedRecords(FlightCategory.NewSessionTicket);
			(ulong, ulong)[] keyUpdateBefore = server.Core.GetUnacknowledgedRecords(FlightCategory.KeyUpdate);
			TimeSpan timer = server.GetNextTimeout() ?? throw new InvalidOperationException("No timer is armed.");
			timers.Add(timer);
			time.Advance(timer);
			server.HandleTimeout();
			SessionPump.Drain(server);
			ticketResent.Add(server.Core.GetUnacknowledgedRecords(FlightCategory.NewSessionTicket).Except(ticketBefore).Any());
			keyUpdateResent.Add(server.Core.GetUnacknowledgedRecords(FlightCategory.KeyUpdate).Except(keyUpdateBefore).Any());
		}

		// RFC 9147, Section 5.8.4: each category has a state machine of its own, so a flight that fills a transmission (Section 5.8.3) does not hold another back: the first expiry has no room for the KeyUpdate, and each one after starts with it.
		// The timer doubles at each expiry (Section 5.8.2), and the KeyUpdate that waits for its turn draws no expiry of its own in between.
		await Assert.That(ticketRecords).IsEqualTo(10);
		await Assert.That(ticketResent).IsSequenceEqualTo([true, true, true, true]);
		await Assert.That(keyUpdateResent).IsSequenceEqualTo([false, true, true, true]);
		await Assert.That(timers.Select(static timer => timer.TotalMilliseconds)).IsSequenceEqualTo([100d, 200d, 400d, 800d]);
	}

	[Test]
	[Covers("9147-5.8.3-1")]
	public async Task FlightsDueAtOneExpiry_EachGoOutWithinAsManyExpiriesAsAreDue()
	{
		using X509Certificate2 certificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		ManualTimeProvider time = new();
		byte issued = 0;
		DtlsEngineOptions clientOptions = new() { TimeProvider = time, SpareConnectionIdCount = 0 };
		DtlsEngineOptions serverOptions = new() { TimeProvider = time, DatagramMtu = 256, ConnectionId = new byte[255], SpareConnectionIdCount = 0, ConnectionIdGenerator = destination => { destination.Fill(++issued); return true; } };
		using DtlsEngine client = ClientEngine(ClientOptionsWithCertificate(certificate, DtlsProtocols.Dtls13), clientOptions);
		using DtlsEngine server = ServerEngine(ServerOptionsTrusting(certificate, required: false), serverOptions);
		new SessionPump(client, server) { Time = time }.Handshake();

		// A ticket and a NewConnectionId of eight connection IDs of 255 bytes, each of which fills the ten records of a transmission, then a CertificateRequest; all that the server sends is lost.
		server.Core.SendPostHandshakeMessage(HandshakeType.NewSessionTicket, new NewSessionTicketMessage { LifetimeSeconds = 60, Nonce = [1], Ticket = new byte[2100] }.Encode13());
		SessionPump.Drain(server);
		client.Core.SendPostHandshakeMessage(HandshakeType.RequestConnectionId, [8]);
		SessionPump.Receive(server, SessionPump.Drain(client));
		SessionPump.Drain(server);
		server.RequestClientCertificate();
		SessionPump.Drain(server);
		FlightCategory[] due = [FlightCategory.NewSessionTicket, FlightCategory.NewConnectionId, FlightCategory.ClientAuthentication];
		List<string> resent = [];
		for (int expiry = 0; expiry < 3; ++expiry)
		{
			(ulong, ulong)[][] before = [.. due.Select(server.Core.GetUnacknowledgedRecords)];
			// The retransmission timer, which starts at 100 ms and doubles at each expiry; the ACK of the request for connection IDs goes on the first.
			time.Advance(TimeSpan.FromMilliseconds(100 << expiry));
			server.HandleTimeout();
			SessionPump.Drain(server);
			resent.Add(string.Join("+", due.Where((category, index) => server.Core.GetUnacknowledgedRecords(category).Except(before[index]).Any())));
		}

		// Each expiry resends at least the flight whose turn it is, and the next expiry starts with the first flight that did not fit (RFC 9147, Sections 5.8.3 and 5.8.4).
		// With two full flights ahead of it, the CertificateRequest goes out again at the third expiry, and the ticket, whose turn comes round again, shares the room it leaves.
		await Assert.That(resent).IsSequenceEqualTo(["NewSessionTicket", "NewConnectionId", "NewSessionTicket+ClientAuthentication"]);
	}

	[Test]
	[Covers("9147-5.8.3-1")]
	[Covers("9147-7.2-2")]
	public async Task FlightsThatOneAckAcknowledgesInPart_TakeTurnsAtOneTransmission()
	{
		ManualTimeProvider time = new();
		DtlsEngineOptions options = new() { DatagramMtu = 256, TimeProvider = time };
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, options);
		using DtlsEngine server = ServerEngine(options: options);
		new SessionPump(client, server) { Time = time }.Handshake();

		// A ticket and a NewConnectionId of more than twenty records each, whose first transmissions take ten records each; only their first records arrive, and one ACK acknowledges both.
		// The client reads neither message, so the NewConnectionId need not hold valid connection IDs.
		FlightCategory[] flights = [FlightCategory.NewSessionTicket, FlightCategory.NewConnectionId];
		server.Core.SendPostHandshakeMessage(HandshakeType.NewSessionTicket, new NewSessionTicketMessage { LifetimeSeconds = 60, Nonce = [1], Ticket = new byte[6000] }.Encode13());
		int ticketRecords = CountRecords(SessionPump.Drain(server));
		server.Core.SendPostHandshakeMessage(HandshakeType.NewConnectionId, new byte[6000]);
		int connectionIdRecords = CountRecords(SessionPump.Drain(server));
		(ulong, ulong)[][] before = [.. flights.Select(server.Core.GetUnacknowledgedRecords)];
		SessionPump.Receive(server, [client.Core.ProtectRecord(ContentType.Ack, TrafficKeys.Ack(before[0].Min(), before[1].Min()))]);
		int resentForAck = CountRecords(SessionPump.Drain(server));
		string resentFirst = Resent(before);
		// Nothing more arrives, and the timer of both flights fires.
		before = [.. flights.Select(server.Core.GetUnacknowledgedRecords)];
		time.Advance(server.GetNextTimeout() ?? throw new InvalidOperationException("No timer is armed."));
		server.HandleTimeout();
		int resentAtExpiry = CountRecords(SessionPump.Drain(server));
		string resentNext = Resent(before);

		// RFC 9147, Section 7.2: the ACK has the rest of each flight that it acknowledges in part resent at once, and Section 5.8.3: in a transmission of ten records at most, which the two flights take turns at as those due at one expiry do.
		// The ticket fills it, and the NewConnectionId, which it has no room for, goes first at the next one.
		await Assert.That(ticketRecords).IsEqualTo(10);
		await Assert.That(connectionIdRecords).IsEqualTo(10);
		await Assert.That(resentForAck).IsEqualTo(10);
		await Assert.That(resentFirst).IsEqualTo(nameof(FlightCategory.NewSessionTicket));
		await Assert.That(resentAtExpiry).IsEqualTo(10);
		await Assert.That(resentNext).IsEqualTo(nameof(FlightCategory.NewConnectionId));

		// The flights whose records the server keeps anew, as each transmission sends records of its own.
		string Resent((ulong, ulong)[][] kept)
		{
			return string.Join("+", flights.Where((category, index) => server.Core.GetUnacknowledgedRecords(category).Except(kept[index]).Any()));
		}
	}

	[Test]
	[Covers("9147-5.8.3-1")]
	[Arguments(0)]
	[Arguments(1)]
	[Arguments(10)]
	public async Task FlightsThatOneAckReleases_TakeTurnsAtOneTransmission(int acknowledgedNext)
	{
		using X509Certificate2 certificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		ManualTimeProvider time = new();
		byte issued = 0;
		DtlsEngineOptions clientOptions = new() { TimeProvider = time, SpareConnectionIdCount = 0 };
		DtlsEngineOptions serverOptions = new() { TimeProvider = time, DatagramMtu = 256, ConnectionId = new byte[255], SpareConnectionIdCount = 0, ConnectionIdGenerator = destination => { destination.Fill(++issued); return true; } };
		using DtlsEngine client = ClientEngine(ClientOptionsWithCertificate(certificate, DtlsProtocols.Dtls13), clientOptions);
		using DtlsEngine server = ServerEngine(ServerOptionsTrusting(certificate, required: false), serverOptions);
		new SessionPump(client, server) { Time = time }.Handshake();

		// A KeyUpdate of the server's, then a NewConnectionId of eight connection IDs of 255 bytes, which fills the ten records of a transmission, and a CertificateRequest, which wait for its keys; one ACK acknowledges the KeyUpdate.
		server.Core.UpdateKeys();
		SessionPump.Drain(server);
		client.Core.SendPostHandshakeMessage(HandshakeType.RequestConnectionId, [8]);
		SessionPump.Receive(server, SessionPump.Drain(client));
		server.RequestClientCertificate();
		bool sentWhileWaiting = server.HasPendingOutput;
		byte[] acknowledgement = TrafficKeys.Ack(server.Core.GetUnacknowledgedRecords(FlightCategory.KeyUpdate));
		SessionPump.Receive(server, [client.Core.ProtectRecord(ContentType.Ack, acknowledgement)]);
		int sentForAck = CountRecords(SessionPump.Drain(server));
		bool connectionIdsSent = server.Core.GetUnacknowledgedRecords(FlightCategory.NewConnectionId).Length is not 0;
		bool requestSent = server.Core.GetUnacknowledgedRecords(FlightCategory.ClientAuthentication).Length is not 0;
		// Neither the clock, which has not moved, nor the same ACK again makes room for the CertificateRequest.
		server.HandleTimeout();
		SessionPump.Receive(server, [client.Core.ProtectRecord(ContentType.Ack, acknowledgement)]);
		bool sentAtOnce = server.HasPendingOutput;
		if (acknowledgedNext is 0)
		{
			// Nothing more arrives, and the retransmission timer, of 100 ms, fires; the ACK of the request for connection IDs goes out before it.
			time.Advance(TimeSpan.FromMilliseconds(100));
			server.HandleTimeout();
		}
		else
		{
			// The ACK of the NewConnectionId's records, or of the first of them, makes room for the next ones.
			SessionPump.Receive(server, [client.Core.ProtectRecord(ContentType.Ack, TrafficKeys.Ack([.. server.Core.GetUnacknowledgedRecords(FlightCategory.NewConnectionId).Order().Take(acknowledgedNext)]))]);
		}

		SessionPump.Drain(server);
		bool requestSentNext = server.Core.GetUnacknowledgedRecords(FlightCategory.ClientAuthentication).Length is not 0;

		// RFC 9147, Section 5.8.4: the flights that waited for the keys of the KeyUpdate go out once it is acknowledged, and Section 5.8.3: in one transmission of ten records at most, which they take turns at as the flights that an expiry resends do.
		// The NewConnectionId fills it, and the CertificateRequest, which it has no room for, goes first in the next one: once an ACK acknowledges more, as no ACK can list a record of its own, or else at the expiry, which counts from the ACK of the KeyUpdate.
		await Assert.That(sentWhileWaiting).IsFalse();
		await Assert.That(sentForAck).IsEqualTo(10);
		await Assert.That(connectionIdsSent).IsTrue();
		await Assert.That(requestSent).IsFalse();
		await Assert.That(sentAtOnce).IsFalse();
		await Assert.That(requestSentNext).IsTrue();
	}

	[Test]
	[Covers("9147-5.8.3-1")]
	public async Task FlightThatAnExpiryHadNoRoomFor_GoesWithTheNextAck_AndNotAgain()
	{
		ManualTimeProvider time = new();
		DtlsEngineOptions options = new() { DatagramMtu = 256, TimeProvider = time };
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, options);
		using DtlsEngine server = ServerEngine(options: options);
		new SessionPump(client, server) { Time = time }.Handshake();

		// A ticket that fills the ten records of a transmission and the answer to a KeyUpdate request are lost.
		server.Core.SendPostHandshakeMessage(HandshakeType.NewSessionTicket, new NewSessionTicketMessage { LifetimeSeconds = 60, Nonce = [1], Ticket = new byte[2100] }.Encode13());
		TimeSpan expiry = server.GetNextTimeout() ?? throw new InvalidOperationException("No timer is armed.");
		client.UpdateKeys(requestPeerUpdate: true);
		SessionPump.Receive(server, SessionPump.Drain(client));
		SessionPump.Drain(server);
		time.Advance(expiry);
		server.HandleTimeout();
		SessionPump.Drain(server);
		int afterExpiry = UpdateRecords();
		// Only the ticket fit at expiry. The KeyUpdate waits for a retransmission, not its first transmission, so data may follow it.
		await Assert.That(SessionPump.Read(client, server.WriteRecord("s"u8))).IsSequenceEqualTo("s"u8.ToArray());
		AcknowledgeNewestTicketRecord();
		int afterAck = UpdateRecords();
		AcknowledgeNewestTicketRecord();

		// RFC 9147, Section 5.8.3: the KeyUpdate is due as well, so the ACK of the ticket, which starts the next transmission, need not leave it to the next expiry; at the ACK after that it is on the way.
		await Assert.That(afterExpiry).IsEqualTo(1);
		await Assert.That(afterAck).IsEqualTo(2);
		await Assert.That(UpdateRecords()).IsEqualTo(2);

		// Each transmission of the KeyUpdate is a record.
		int UpdateRecords()
		{
			return server.Core.GetUnacknowledgedRecords(FlightCategory.KeyUpdate).Length;
		}

		void AcknowledgeNewestTicketRecord()
		{
			SessionPump.Receive(server, [client.Core.ProtectRecord(ContentType.Ack, TrafficKeys.Ack(server.Core.GetUnacknowledgedRecords(FlightCategory.NewSessionTicket).Max()))]);
		}
	}

	[Test]
	[Covers("9147-5.8.3-1")]
	public async Task FlightsThatAnAnswerReleases_TakeTurnsAtOneTransmission()
	{
		using X509Certificate2 certificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		ManualTimeProvider time = new();
		byte issued = 0;
		DtlsEngineOptions clientOptions = new() { TimeProvider = time, ConnectionId = new byte[] { 1, 2, 3, 4 }, SpareConnectionIdCount = 0 };
		DtlsEngineOptions serverOptions = new() { TimeProvider = time, DatagramMtu = 256, ConnectionId = new byte[255], SpareConnectionIdCount = 1, ConnectionIdGenerator = destination => { destination.Fill(++issued); return true; } };
		using DtlsEngine client = ClientEngine(ClientOptionsWithCertificate(certificate, DtlsProtocols.Dtls13), clientOptions);
		using DtlsEngine server = ServerEngine(ServerOptionsTrusting(certificate, required: false), serverOptions);
		SessionPump pump = new(client, server) { Time = time };
		pump.Handshake();
		pump.Exchange();

		// A CertificateRequest, then a KeyUpdate, which the client acknowledges, but whose keys wait for the answer to the request; a NewConnectionId of eight connection IDs of 255 bytes, which fills the ten records of a transmission, and the server's own RequestConnectionId, for a new path, wait for those keys.
		server.RequestClientCertificate();
		List<byte[]> request = SessionPump.Drain(server);
		server.Core.UpdateKeys();
		SessionPump.Drain(server);
		client.Core.SendPostHandshakeMessage(HandshakeType.RequestConnectionId, [8]);
		SessionPump.Receive(server, SessionPump.Drain(client));
		bool switched = server.UseNewPeerConnectionId();
		SessionPump.Receive(server, [client.Core.ProtectRecord(ContentType.Ack, TrafficKeys.Ack(server.Core.GetUnacknowledgedRecords(FlightCategory.KeyUpdate)))]);
		bool sentForAck = server.HasPendingOutput;
		// The client answers the request, and the server acknowledges the answer at once.
		SessionPump.Receive(client, request);
		SessionPump.Receive(server, SessionPump.Drain(client));
		SessionPump.Drain(server);
		int connectionIdRecords = server.Core.GetUnacknowledgedRecords(FlightCategory.NewConnectionId).Length;
		bool requestSent = server.Core.GetUnacknowledgedRecords(FlightCategory.RequestConnectionId).Length is not 0;
		// Nothing more arrives, and the retransmission timer, of 100 ms, fires.
		time.Advance(TimeSpan.FromMilliseconds(100));
		server.HandleTimeout();
		SessionPump.Drain(server);
		bool requestSentAtExpiry = server.Core.GetUnacknowledgedRecords(FlightCategory.RequestConnectionId).Length is not 0;

		// The answer acknowledges the request (RFC 9147, Section 7.1), after which the keys of the KeyUpdate apply, and the flights that waited for them go out in one transmission of ten records at most (Section 5.8.3), which they take turns at: the NewConnectionId fills it, and the RequestConnectionId goes first at the next expiry.
		await Assert.That(switched).IsFalse();
		await Assert.That(sentForAck).IsFalse();
		await Assert.That(connectionIdRecords).IsEqualTo(10);
		await Assert.That(requestSent).IsFalse();
		await Assert.That(requestSentAtExpiry).IsTrue();
	}

	[Test]
	[Covers("9147-4.4-13")]
	[Covers("9147-5.8.3-1")]
	public async Task FlightsSentAgainForADatagramTooBig_TakeTurnsAsAtAnExpiry()
	{
		ManualTimeProvider time = new();
		DtlsEngineOptions options = new() { DatagramMtu = 300, TimeProvider = time };
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, options);
		using DtlsEngine server = ServerEngine(options: options);
		new SessionPump(client, server) { Time = time }.Handshake();

		// A ticket of more than twenty records, whose first transmission takes ten, and a KeyUpdate; all that the server sends is lost.
		// The expiry sends ten more of the ticket, and has no room for the KeyUpdate.
		server.Core.SendPostHandshakeMessage(HandshakeType.NewSessionTicket, new NewSessionTicketMessage { LifetimeSeconds = 60, Nonce = [1], Ticket = new byte[6000] }.Encode13());
		SessionPump.Drain(server);
		server.Core.UpdateKeys();
		SessionPump.Drain(server);
		(ulong, ulong)[] keyUpdateBefore = server.Core.GetUnacknowledgedRecords(FlightCategory.KeyUpdate);
		time.Advance(server.GetNextTimeout() ?? throw new InvalidOperationException("No timer is armed."));
		server.HandleTimeout();
		SessionPump.Drain(server);
		bool resentAtExpiry = server.Core.GetUnacknowledgedRecords(FlightCategory.KeyUpdate).Except(keyUpdateBefore).Any();
		// The path takes no more than 256 bytes, and refuses a datagram of the next transmission.
		keyUpdateBefore = server.Core.GetUnacknowledgedRecords(FlightCategory.KeyUpdate);
		server.DatagramMtu = 256;
		server.HandleDatagramTooBig();
		int resentRecords = CountRecords(SessionPump.Drain(server));
		bool resentForTooBig = server.Core.GetUnacknowledgedRecords(FlightCategory.KeyUpdate).Except(keyUpdateBefore).Any();

		// RFC 9147, Section 4.4: the flights go out again at once in smaller records, and Section 5.8.3: in one transmission of ten records at most, which they take turns at as at an expiry, from the same turn: the KeyUpdate, which the expiry had no room for, goes first, and the ticket takes the rest.
		await Assert.That(resentAtExpiry).IsFalse();
		await Assert.That(resentForTooBig).IsTrue();
		await Assert.That(resentRecords).IsEqualTo(10);
	}

	public enum AnswerDelivery
	{
		Queued,
		Drained,
		DrainedInBatch,
		Sent
	}

	[Test]
	[Covers("9147-4.4-13")]
	[Covers("9147-5.8.3-1")]
	[Covers("9846-4.7.3-5")]
	[MatrixDataSource]
	public async Task KeyUpdateAnswerBehindAnOversizedDatagram_PrecedesApplicationDataAfterRepacking([Matrix] AnswerDelivery delivery)
	{
		ManualTimeProvider time = new();
		DtlsEngineOptions options = new() { TimeProvider = time };
		using PskOnlyConnection connection = new(options, options);
		SessionPump pump = connection.Handshake(time);
		(DtlsEngine client, DtlsEngine server) = (connection.Client, connection.Server);

		// The answer is queued while the first datagram of a ticket is with the path. At 548 bytes the ticket alone fills a transmission.
		server.Core.SendPostHandshakeMessage(HandshakeType.NewSessionTicket, new NewSessionTicketMessage { LifetimeSeconds = 60, Nonce = [1], Ticket = new byte[6000] }.Encode13());
		byte[] datagram = new byte[server.DatagramMtu];
		server.DrainPendingOutput(datagram, out int oversized);
		client.UpdateKeys(requestPeerUpdate: true);
		SessionPump.Receive(server, SessionPump.Drain(client));

		// The path rejects the first datagram before it sends any of the rest, even if the caller already took them.
		if (delivery is AnswerDelivery.Drained or AnswerDelivery.Sent)
		{
			SessionPump.Drain(server);
		}
		else if (delivery is AnswerDelivery.DrainedInBatch)
		{
			server.DrainPendingOutput(new byte[10 * server.DatagramMtu], new int[10], out _, out _);
		}

		if (delivery is AnswerDelivery.Sent)
		{
			// The path accepted the flights but lost them. It refuses the following application datagram instead.
			oversized = server.WriteRecord(new byte[600]).Length;
		}

		await Assert.That(oversized).IsGreaterThan(548);
		await Assert.That(server.HasPendingOutput).IsEqualTo(delivery is AnswerDelivery.Queued);
		server.HandleDatagramTooBig();

		List<byte[]> repacked = SessionPump.Drain(server);
		List<OpenedRecord> records = connection.ServerApplicationKeys.OpenAll(repacked);
		bool answered = delivery is AnswerDelivery.Sent || records.Exists(static record => record.Type is ContentType.Handshake
			&& TrafficKeys.Fragments(record.Content).Exists(static fragment => fragment[0] is (byte)HandshakeType.KeyUpdate));
		TlsEngineStatus status = server.Write("s"u8, datagram, out _);
		await Assert.That(repacked).All(static packet => packet.Length <= 548);
		await Assert.That(records).Count().IsLessThanOrEqualTo(10);
		await Assert.That(status).IsEqualTo(answered ? TlsEngineStatus.Complete : TlsEngineStatus.NeedMoreData);

		SessionPump.Receive(client, repacked);
		pump.Exchange();
		await Assert.That(ApplicationWriteKeys(server).Epoch).IsEqualTo(4UL);
		await AssertRoundTripAsync(client, server);
	}

	[Test]
	public async Task Dtls12Flight_GoesOutWhole()
	{
		using X509Certificate2 certificate = CreateLargeCertificate(TwentyRecords);
		(DtlsEngine client, DtlsEngine server, _) = StartHandshake(certificate, DtlsProtocols.Dtls12);
		using (client)
		using (server)
		{
			List<byte[]> datagrams = SessionPump.Drain(server);
			SessionPump.Receive(client, datagrams);

			// DTLS 1.2 has no ACKs to send the rest of a flight by (RFC 6347, Section 4.2.4), so the limit of RFC 9147, Section 5.8.3 does not apply.
			await Assert.That(CountRecords(datagrams)).IsGreaterThan(10);
			await Assert.That(client.HasPendingOutput).IsTrue();
		}
	}

	/// <summary>The names of a certificate whose DTLS 1.3 flight takes twenty records of 256 bytes, six of them for the ServerHello.</summary>
	private const int TwentyRecords = 150;

	/// <summary>A localhost certificate with that many further names.</summary>
	private static X509Certificate2 CreateLargeCertificate(int names)
	{
		return TestCertificateFactory.CreateEcdsaSelfSigned("CN=localhost", alternativeNames =>
		{
			alternativeNames.AddDnsName("localhost");
			for (int i = 0; i < names; ++i)
			{
				alternativeNames.AddDnsName($"host{i}.example");
			}
		});
	}

	/// <summary>Starts a handshake up to the server flight that follows the cookie exchange, without certificate compression.</summary>
	private static (DtlsEngine Client, DtlsEngine Server, ManualTimeProvider Time) StartHandshake(X509Certificate2 certificate, DtlsProtocols protocol, int mtu = EngineCore.MinDatagramMtu)
	{
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(new DtlsClientOptions { TargetHost = "localhost", CertificateValidator = Trusting(certificate), EnabledProtocols = protocol, CertificateDecompressionAlgorithms = [] });
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(new DtlsServerOptions { ServerCertificateContexts = [TestCredentials.Context(certificate)] });
		ManualTimeProvider time = new();
		DtlsEngineOptions options = new() { DatagramMtu = mtu, TimeProvider = time };
		DtlsEngine client = new(clientContext, options);
		DtlsEngine server = new(serverContext, options);
		client.Handshake([], out _);
		SessionPump.Receive(server, SessionPump.Drain(client));
		SessionPump.Receive(client, SessionPump.Drain(server));
		SessionPump.Receive(server, SessionPump.Drain(client));
		return (client, server, time);
	}

	private static int CountRecords(List<byte[]> datagrams)
	{
		int records = 0;
		foreach (byte[] datagram in datagrams)
		{
			for (ReadOnlySpan<byte> rest = datagram; RecordFramer.TryRead(rest, 0, out RawRecord record); rest = rest.Slice(record.Length))
			{
				++records;
			}
		}

		return records;
	}

	/// <summary>The types of the handshake fragments in each unprotected handshake record, in order.</summary>
	internal static List<List<HandshakeType>> PlaintextRecords(IEnumerable<byte[]> datagrams)
	{
		List<List<HandshakeType>> records = [];
		foreach (byte[] datagram in datagrams)
		{
			for (ReadOnlySpan<byte> rest = datagram; RecordFramer.TryRead(rest, 0, out RawRecord record); rest = rest.Slice(record.Length))
			{
				if (!record.IsPlaintextHandshake)
				{
					continue;
				}

				List<HandshakeType> types = [];
				for (BufferReader reader = new(record.Payload); !reader.IsEmpty;)
				{
					HandshakeFragmentHeader header = HandshakeMessage.ReadHeader(ref reader);
					reader.ReadBytes(header.FragmentLength);
					types.Add(header.Type);
				}

				records.Add(types);
			}
		}

		return records;
	}
}
