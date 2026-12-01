using System.Security.Cryptography.X509Certificates;
using Tls.Engine;
using Tls.Protocol;
using Tls.Records;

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
		await Assert.That(string.Join(",", record)).IsEqualTo("ServerHello,Certificate,ServerKeyExchange,ServerHelloDone");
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
	public async Task Dtls13Transmission_HoldsAtMostTenRecordsAndTheTimerSendsTheRest()
	{
		using X509Certificate2 certificate = CreateLargeCertificate();
		(DtlsEngine client, DtlsEngine server, ManualTimeProvider time) = StartWithSmallDatagrams(certificate, DtlsProtocols.Dtls13);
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
				SessionPump.Receive(client, datagrams);
			}

			// RFC 9147, Section 5.8.3: no transmission carries more than ten records, and the next timer sends the rest of the flight.
			await Assert.That(transmissions[0]).IsEqualTo(10);
			await Assert.That(transmissions.Max()).IsLessThanOrEqualTo(10);
			await Assert.That(client.IsHandshakeComplete).IsTrue();
		}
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
		await Assert.That(string.Join(",", ticketResent)).IsEqualTo("True,True,True,True");
		await Assert.That(string.Join(",", keyUpdateResent)).IsEqualTo("False,True,True,True");
		await Assert.That(string.Join(",", timers.Select(static timer => timer.TotalMilliseconds))).IsEqualTo("100,200,400,800");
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
		await Assert.That(string.Join(",", resent)).IsEqualTo("NewSessionTicket,NewConnectionId,NewSessionTicket+ClientAuthentication");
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
		SessionPump.Receive(server, [client.Core.ProtectRecord(ContentType.Ack, KeyUpdateTests.EncodeAck(before[0].Order().First(), before[1].Order().First()))]);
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
	public async Task FlightsThatOneAckReleases_TakeTurnsAtOneTransmission()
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
		SessionPump.Receive(server, [client.Core.ProtectRecord(ContentType.Ack, KeyUpdateTests.EncodeAck(server.Core.GetUnacknowledgedRecords(FlightCategory.KeyUpdate)))]);
		int sentForAck = CountRecords(SessionPump.Drain(server));
		bool connectionIdsSent = server.Core.GetUnacknowledgedRecords(FlightCategory.NewConnectionId).Length is not 0;
		bool requestSent = server.Core.GetUnacknowledgedRecords(FlightCategory.ClientAuthentication).Length is not 0;
		server.HandleTimeout();
		bool sentAtOnce = server.HasPendingOutput;
		// Nothing more arrives, and the retransmission timer, of 100 ms, fires; the ACK of the request for connection IDs goes out before it.
		time.Advance(TimeSpan.FromMilliseconds(100));
		server.HandleTimeout();
		SessionPump.Drain(server);
		bool requestSentAtExpiry = server.Core.GetUnacknowledgedRecords(FlightCategory.ClientAuthentication).Length is not 0;

		// RFC 9147, Section 5.8.4: the flights that waited for the keys of the KeyUpdate go out once it is acknowledged, and Section 5.8.3: in one transmission of ten records at most, which they take turns at as the flights that an expiry resends do.
		// The NewConnectionId fills it, and the CertificateRequest, which it has no room for, counts from the ACK for its timer, which fires with that of the NewConnectionId rather than at once, and goes first at that expiry.
		await Assert.That(sentWhileWaiting).IsFalse();
		await Assert.That(sentForAck).IsEqualTo(10);
		await Assert.That(connectionIdsSent).IsTrue();
		await Assert.That(requestSent).IsFalse();
		await Assert.That(sentAtOnce).IsFalse();
		await Assert.That(requestSentAtExpiry).IsTrue();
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
		SessionPump.Receive(server, [client.Core.ProtectRecord(ContentType.Ack, KeyUpdateTests.EncodeAck(server.Core.GetUnacknowledgedRecords(FlightCategory.KeyUpdate)))]);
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

	[Test]
	[Covers("9147-5.8.3-1")]
	public async Task Dtls12Flight_GoesOutWhole()
	{
		using X509Certificate2 certificate = CreateLargeCertificate();
		(DtlsEngine client, DtlsEngine server, _) = StartWithSmallDatagrams(certificate, DtlsProtocols.Dtls12);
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

	/// <summary>A localhost certificate with enough further names that its flight takes more than ten records of 256 bytes.</summary>
	private static X509Certificate2 CreateLargeCertificate()
	{
		return TestCertificateFactory.CreateEcdsaSelfSigned("CN=localhost", static names =>
		{
			names.AddDnsName("localhost");
			for (int i = 0; i < 150; ++i)
			{
				names.AddDnsName($"host{i}.example");
			}
		});
	}

	/// <summary>Starts a handshake in 256-byte datagrams, up to the server flight that follows the cookie exchange.</summary>
	private static (DtlsEngine Client, DtlsEngine Server, ManualTimeProvider Time) StartWithSmallDatagrams(X509Certificate2 certificate, DtlsProtocols protocol)
	{
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(new DtlsClientOptions { TargetHost = "localhost", CertificateValidator = Trusting(certificate), EnabledProtocols = protocol });
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(new DtlsServerOptions { ServerCertificateContexts = [TestCredentials.Context(certificate)] });
		ManualTimeProvider time = new();
		DtlsEngineOptions options = new() { DatagramMtu = EngineCore.MinDatagramMtu, TimeProvider = time };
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
