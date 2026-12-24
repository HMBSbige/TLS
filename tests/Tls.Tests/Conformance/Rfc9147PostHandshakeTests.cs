using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using Tls.Protocol;
using Tls.Records;
using static Tls.Tests.Conformance.ConformanceHandshake;
using static Tls.Tests.Conformance.HandshakeEdits;

namespace Tls.Tests.Conformance;

/// <summary>The timer, ACK, KeyUpdate and connection ID rules of RFC 9147, Sections 5.8, 7, 8 and 9.</summary>
public class Rfc9147PostHandshakeTests : DtlsTestBase
{
	private static readonly byte[] ClientId = [0xC1, 0xC2, 0xC3, 0xC4];
	private static readonly byte[] ServerId = [0x51, 0x52, 0x53, 0x54];

	[Test]
	[Covers("9147-5.8.2-7")]
	public async Task RetransmissionTimer_KeepsItsBackedOffValueUntilAFlightIsAnsweredWithoutRetransmission()
	{
		ManualTimeProvider time = new();
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { TimeProvider = time });
		using DtlsEngine server = ServerEngine(options: new DtlsEngineOptions { TimeProvider = time });
		client.Handshake([], out _);
		TimeSpan first = client.GetNextTimeout() ?? throw new InvalidOperationException("No timer.");
		SessionPump.Drain(client);
		// The first ClientHello is lost once, which doubles the timer.
		time.Advance(first);
		client.HandleTimeout();
		SessionPump.Receive(server, SessionPump.Drain(client));
		SessionPump.Receive(client, SessionPump.Drain(server));
		// The second ClientHello answers the HelloRetryRequest.
		TimeSpan second = client.GetNextTimeout() ?? throw new InvalidOperationException("No timer.");
		time.Advance(TimeSpan.FromMilliseconds(20));
		SessionPump.Receive(server, SessionPump.Drain(client));
		SessionPump.Receive(client, SessionPump.Drain(server));
		// The Finished follows a ClientHello that the ServerHello answered without a retransmission, 20 ms later.
		TimeSpan third = client.GetNextTimeout() ?? throw new InvalidOperationException("No timer.");

		// 9147-5.8.2-7: "Implementations SHOULD retain the current timer value until a message is transmitted and acknowledged without having to be retransmitted": the next flight starts with the doubled value; the answer to it measures the round trip, and the timer is 1.5 times that.
		await Assert.That(second).IsEqualTo(first * 2);
		await Assert.That(third).IsEqualTo(TimeSpan.FromMilliseconds(100));
	}

	[Test]
	[Covers("9147-5.8.4-3")]
	[Covers("9147-8-3")]
	public async Task KeyUpdate_IsNotSentAgainNorUsedUntilAcknowledged()
	{
		ManualTimeProvider time = new();
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { TimeProvider = time });
		using DtlsEngine server = ServerEngine(options: new DtlsEngineOptions { TimeProvider = time });
		SessionPump pump = new(client, server) { Time = time };
		pump.Handshake();
		List<(HandshakeType Type, byte[] Body)> sent = RecordMessages(client);

		client.Core.UpdateKeys();
		client.Core.UpdateKeys();
		int beforeAck = sent.Count(static message => message.Type is HandshakeType.KeyUpdate);
		byte[] record = client.WriteRecord("old keys"u8);
		pump.Exchange();
		client.Core.UpdateKeys();
		int afterAck = sent.Count(static message => message.Type is HandshakeType.KeyUpdate);

		// 9147-5.8.4-3 and 9147-8-3: "implementations MUST NOT send records with the new keys or send a new KeyUpdate until the previous KeyUpdate has been acknowledged": the second request waits, and the record goes out in epoch 3.
		await Assert.That(beforeAck).IsEqualTo(1);
		await Assert.That(record[0] & 3).IsEqualTo(3);
		await Assert.That(afterAck).IsEqualTo(2);
	}

	[Test]
	[Covers("9147-4.2.1-6")]
	[Covers("9147-4.5.3-2")]
	[Covers("9846-5.3-2")]
	public async Task Write_StartsAKeyUpdateOnceTheKeyHasProtectedHalfItsRecords()
	{
		using PskOnlyConnection connection = new();
		connection.Handshake();
		DtlsEngine client = connection.Client;
		// The next two writes straddle half the client's 2^24.5-record limit.
		RecordProtection keys = ApplicationWriteKeys(client);
		ulong half = keys.SequenceLimit / 2;
		keys.NextSequence = half - 2;
		TrafficKeys application = connection.ClientApplicationKeys;

		client.WriteRecord("below half"u8);
		bool updatedBelowHalf = client.HasPendingOutput;
		client.WriteRecord("reaches half"u8);
		OpenedRecord update = application.TryOpen(SessionPump.Drain(client).Single(), sequenceHigh: half & ~0xFFFFUL) ?? throw new InvalidOperationException("Not a record of epoch 3.");
		// The server's ACK of the KeyUpdate puts the new keys to use.
		SessionPump.Receive(client, [connection.ServerApplicationKeys.Seal(ContentType.Ack, TrafficKeys.Ack((3UL, update.Sequence)), 100)]);
		byte[] after = client.WriteRecord("new keys"u8);

		// 9147-4.5.3-2: "Implementations SHOULD initiate a key update before reaching this limit": the Write that brings the key to half its limit sends a KeyUpdate in the record after its own, and once that is acknowledged the next record goes out under the keys of epoch 4.
		// 9147-4.2.1-6 and 9846-5.3-2: rather than let the sequence number wrap, the association rekeys, at half a limit that is itself far below 2^64.
		await Assert.That(updatedBelowHalf).IsFalse();
		await Assert.That(update.Sequence).IsEqualTo(half);
		await Assert.That(update.Type).IsEqualTo(ContentType.Handshake);
		await Assert.That(TrafficKeys.Fragments(update.Content).Single()[0]).IsEqualTo((byte)HandshakeType.KeyUpdate);
		await Assert.That(after[0] & 3).IsEqualTo(0);
		await Assert.That(application.Next().TryOpen(after)?.Content).IsSequenceEqualTo("new keys"u8.ToArray());
	}

	[Test]
	[Covers("9147-4.2.1-6")]
	[Covers("9147-4.5.3-1")]
	[Covers("9846-5.3-2")]
	[Covers("9846-5.5-1")]
	public async Task KeysThatAKeyUpdateDidNotReplaceInTime_CloseTheConnectionInTheirLastRecord()
	{
		using PskOnlyConnection connection = new();
		connection.Handshake();
		DtlsEngine client = connection.Client;
		// The server withholds its ACK as the client's application write keys reach half the 2^24.5-record limit and then their last two records.
		RecordProtection keys = ApplicationWriteKeys(client);
		ulong limit = keys.SequenceLimit;
		keys.NextSequence = limit / 2 - 1;
		client.WriteRecord("reaches half"u8);
		int updates = SessionPump.Drain(client).Count;
		keys.NextSequence = limit - 2;
		TrafficKeys application = connection.ClientApplicationKeys;
		OpenedRecord? last = application.TryOpen(client.WriteRecord("last"u8), sequenceHigh: (limit - 2) & ~0xFFFFUL);
		TlsException? failure = await Assert.That(() => client.WriteRecord("one too many"u8)).Throws<TlsException>();
		OpenedRecord? closing = application.TryOpen(SessionPump.Drain(client).Single(), sequenceHigh: (limit - 1) & ~0xFFFFUL);

		// RFC 9846, Section 5.5: keys that the KeyUpdate did not replace before their limit close the connection there, with close_notify in the last record they protect.
		await Assert.That(updates).IsEqualTo(1);
		await Assert.That(last?.Content).IsSequenceEqualTo("last"u8.ToArray());
		await Assert.That(failure?.Error).IsEqualTo(TlsError.KeyUsageLimitReached);
		await Assert.That(closing?.Type).IsEqualTo(ContentType.Alert);
		await Assert.That(closing?.Content).IsSequenceEqualTo([(byte)1, (byte)TlsAlertDescription.CloseNotify]);
		await Assert.That(closing?.Sequence).IsEqualTo(limit - 1);
	}

	[Test]
	[Covers("9147-5.8.4-4")]
	[Covers("9147-9-5")]
	public async Task SecondNewConnectionId_WaitsForTheFirstToBeAcknowledged()
	{
		ManualTimeProvider time = new();
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { ConnectionId = ClientId, TimeProvider = time });
		using DtlsEngine server = ServerEngine(options: new DtlsEngineOptions { ConnectionId = ServerId, TimeProvider = time });
		SessionPump pump = new(client, server) { Time = time };
		pump.Handshake();
		List<(HandshakeType Type, byte[] Body)> sent = RecordMessages(server);

		client.Core.SendPostHandshakeMessage(HandshakeType.RequestConnectionId, [1]);
		client.Core.SendPostHandshakeMessage(HandshakeType.RequestConnectionId, [1]);
		SessionPump.Receive(server, SessionPump.Drain(client));
		int outstanding = sent.Count(static message => message.Type is HandshakeType.NewConnectionId);
		pump.Exchange();
		int afterAck = sent.Count(static message => message.Type is HandshakeType.NewConnectionId);

		// 9147-5.8.4-4 and 9147-9-5: "Endpoints MUST NOT have more than one NewConnectionId message outstanding", so the answer to the second request goes out once the client acknowledges the first.
		await Assert.That(outstanding).IsEqualTo(1);
		await Assert.That(afterAck).IsEqualTo(2);
	}

	[Test]
	[Covers("9147-9-6")]
	[Covers("9147-9-8")]
	[Covers("9147-9-15")]
	[Covers("9147-9-16")]
	[MatrixDataSource]
	public async Task ConnectionIdMessagesWithoutAConnectionIdToGive_AreRefusedWithUnexpectedMessage([Matrix] bool clientAsksForAnId)
	{
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls13);
		using DtlsConfiguration serverContext = ServerContext();
		// The server receives no connection ID in either case: none is negotiated, or only the client asked for one.
		using DtlsEngine client = new(clientContext, new DtlsEngineOptions { ConnectionId = clientAsksForAnId ? ClientId : default });
		using DtlsEngine server = new(serverContext);
		new SessionPump(client, server).Handshake();
		List<(HandshakeType Type, byte[] Body)> sent = RecordMessages(server);

		client.Core.SendPostHandshakeMessage(HandshakeType.RequestConnectionId, [1]);
		TlsAlertDescription? request = Refusal(() => SessionPump.Receive(server, SessionPump.Drain(client)));

		using DtlsEngine otherClient = new(clientContext, new DtlsEngineOptions { ConnectionId = clientAsksForAnId ? ClientId : default });
		using DtlsEngine otherServer = new(serverContext);
		new SessionPump(otherClient, otherServer).Handshake();
		// One new connection ID for immediate use.
		otherServer.Core.SendPostHandshakeMessage(HandshakeType.NewConnectionId, [0x00, 0x05, 0x04, 0x61, 0x62, 0x63, 0x64, 0x00]);
		TlsAlertDescription? newId = Refusal(() => SessionPump.Receive(otherClient, SessionPump.Drain(otherServer)));

		// 9147-9-6: an endpoint that did not negotiate a CID or negotiated receiving an empty one "MUST NOT send NewConnectionId", and 9147-9-15 neither message without a CID; 9147-9-8 and 9147-9-16: the peer that gets one anyway terminates the connection with "unexpected_message".
		await Assert.That(server.LocalConnectionId.Length).IsEqualTo(0);
		await Assert.That(request).IsEqualTo(TlsAlertDescription.UnexpectedMessage);
		await Assert.That(sent).DoesNotContain(static message => message.Type is HandshakeType.NewConnectionId);
		await Assert.That(newId).IsEqualTo(TlsAlertDescription.UnexpectedMessage);
	}

	[Test]
	[Covers("9147-7.1-11")]
	public async Task NonHandshakeRecords_AreNotAcknowledged()
	{
		ManualTimeProvider time = new();
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { TimeProvider = time });
		using DtlsEngine server = ServerEngine(options: new DtlsEngineOptions { TimeProvider = time });
		SessionPump pump = new(client, server) { Time = time };
		pump.Handshake();

		for (int record = 0; record < 3; ++record)
		{
			SessionPump.Read(server, client.WriteRecord("data"u8));
		}

		time.Advance(TimeSpan.FromSeconds(10));
		server.HandleTimeout();
		bool afterData = server.HasPendingOutput || server.Core.AckTimeout is not null;
		// The server's KeyUpdate draws the client's ACK, which the server answers with nothing: one datagram goes out, the KeyUpdate.
		int sent = pump.ServerDatagrams.Count;
		server.Core.UpdateKeys();
		pump.Exchange();
		int afterAck = pump.ServerDatagrams.Count - sent;
		client.Core.UpdateKeys();
		SessionPump.Receive(server, SessionPump.Drain(client));
		time.Advance(TimeSpan.FromSeconds(10));
		server.HandleTimeout();

		// 9147-7.1-11: "ACKs MUST NOT be sent for records of any content type other than handshake": the application data and the ACK draw none, where the client's KeyUpdate does.
		await Assert.That(afterData).IsFalse();
		await Assert.That(afterAck).IsEqualTo(1);
		await Assert.That(server.HasPendingOutput).IsTrue();
	}

	[Test]
	[Covers("9147-7.1-12")]
	public async Task RecordThatCannotBeDeprotected_IsNotAcknowledged()
	{
		ManualTimeProvider time = new();
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { TimeProvider = time });
		using DtlsEngine server = ServerEngine(options: new DtlsEngineOptions { TimeProvider = time });
		new SessionPump(client, server) { Time = time }.Handshake();
		client.Core.UpdateKeys();
		byte[] keyUpdate = SessionPump.Drain(client).Single();
		byte[] forged = (byte[])keyUpdate.Clone();
		forged[^1] ^= 1;

		SessionPump.Receive(server, [forged]);
		time.Advance(TimeSpan.FromSeconds(10));
		server.HandleTimeout();
		bool answered = server.HasPendingOutput || server.Core.AckTimeout is not null;
		SessionPump.Receive(server, [keyUpdate]);
		time.Advance(TimeSpan.FromSeconds(10));
		server.HandleTimeout();

		// 9147-7.1-12: "ACKs MUST NOT be sent [...] for records which cannot be deprotected": the KeyUpdate with a broken tag draws no ACK, the genuine one does.
		await Assert.That(answered).IsFalse();
		await Assert.That(server.HasPendingOutput).IsTrue();
	}

	[Test]
	[Covers("9147-7-7")]
	public async Task AckAfterTheHandshake_GoesUnderTheHighestSendingEpoch()
	{
		ManualTimeProvider time = new();
		using PskOnlyConnection connection = new(new DtlsEngineOptions { TimeProvider = time }, new DtlsEngineOptions { TimeProvider = time });
		SessionPump pump = connection.Handshake(time);
		connection.Client.Core.UpdateKeys();
		pump.Exchange();
		int sent = pump.ClientDatagrams.Count;
		connection.Server.Core.UpdateKeys();
		pump.Exchange();
		List<byte[]> later = pump.ClientDatagrams[sent..];

		List<OpenedRecord> epoch4 = connection.ClientApplicationKeys.Next().OpenAll(later);
		List<OpenedRecord> earlier = [.. connection.ClientApplicationKeys.OpenAll(later), .. connection.ClientHandshakeKeys.OpenAll(later)];

		// 9147-7-7: "After the handshake, implementations MUST use the highest available sending epoch": the client's ACK of the server's KeyUpdate goes in epoch 4, its own KeyUpdate being acknowledged.
		await Assert.That(epoch4.Select(static record => record.Type)).Contains(ContentType.Ack);
		await Assert.That(earlier).IsEmpty();
	}

	[Test]
	[Covers("9147-7.2-4")]
	public async Task RecordInAnyAck_StaysAcknowledged()
	{
		ManualTimeProvider time = new();
		// A long ALPN name makes the EncryptedExtensions span two records of 256-byte datagrams.
		SslApplicationProtocol protocol = new(new string('p', 255));
		using PskOnlyConnection connection = new(new DtlsEngineOptions { TimeProvider = time, DatagramMtu = 256 }, new DtlsEngineOptions { TimeProvider = time, DatagramMtu = 256 }, client => client.ApplicationProtocols = [protocol], server => server.ApplicationProtocols = [protocol]);
		DtlsEngine server = connection.Server;
		connection.Client.Handshake([], out _);
		Receive(server, SessionPump.Drain(connection.Client));
		List<byte[]> datagrams = SessionPump.Drain(server);
		List<OpenedRecord> flight = connection.ServerHandshakeKeys.OpenAll(datagrams);
		WireRecord serverHello = datagrams.SelectMany(static datagram => WireRecord.Split(datagram)).Single(static record => !record.IsUnified);
		TrafficKeys keys = connection.ClientHandshakeKeys;

		// Two ACKs, each of one record of the EncryptedExtensions and not the other; the first covers the ServerHello too.
		SessionPump.Receive(server, [keys.Seal(ContentType.Ack, TrafficKeys.Ack((0UL, serverHello.Sequence), (2UL, flight[0].Sequence)), 100)]);
		// The server resends at once what the first ACK leaves out (RFC 9147, Section 7.1).
		SessionPump.Drain(server);
		SessionPump.Receive(server, [keys.Seal(ContentType.Ack, TrafficKeys.Ack((2UL, flight[1].Sequence)), 101)]);
		time.Advance(TimeSpan.FromSeconds(5));
		server.HandleTimeout();

		// 9147-7.2-4: "Implementations MUST treat a record as having been acknowledged if it appears in any ACK", so with both records acknowledged the flight is, and its timer sends nothing again.
		await Assert.That(flight).Count().IsEqualTo(2);
		await Assert.That(TrafficKeys.Fragments(flight[0].Content).Concat(TrafficKeys.Fragments(flight[1].Content)).Count(static fragment => fragment[0] is (byte)HandshakeType.EncryptedExtensions)).IsEqualTo(2);
		await Assert.That(server.HasPendingOutput).IsFalse();
	}

	[Test]
	[Covers("9147-7-4")]
	public async Task AckAfterTheHandshake_CoversTheRecordsOfSeveralFlights()
	{
		ManualTimeProvider time = new();
		using PskOnlyConnection connection = new(new DtlsEngineOptions { TimeProvider = time }, new DtlsEngineOptions { TimeProvider = time });
		connection.Handshake(time);
		DtlsEngine client = connection.Client;
		// Two post-handshake flights of the server, each with a state machine of its own (RFC 9147, Section 5.8.4), each in a datagram of its own.
		connection.Server.Core.SendPostHandshakeMessage(HandshakeType.NewSessionTicket, new NewSessionTicketMessage { LifetimeSeconds = 60, Nonce = [1], Ticket = [1, 2, 3] }.Encode13());
		List<byte[]> ticket = SessionPump.Drain(connection.Server);
		connection.Server.Core.UpdateKeys();
		List<byte[]> keyUpdate = SessionPump.Drain(connection.Server);

		SessionPump.Receive(client, ticket);
		SessionPump.Receive(client, keyUpdate);
		if (client.Core.AckTimeout is { } delay)
		{
			time.Advance(delay);
			client.HandleTimeout();
		}

		List<ulong> sent = [.. connection.ServerApplicationKeys.OpenAll([.. ticket, .. keyUpdate]).Select(static record => record.Sequence)];
		List<OpenedRecord> acks = [.. connection.ClientApplicationKeys.OpenAll(SessionPump.Drain(client)).Where(static record => record.Type is ContentType.Ack)];

		// 9147-7-4: ACKs for post-handshake messages "MAY cover more than one flight": the one ACK lists the record of the NewSessionTicket and that of the KeyUpdate.
		await Assert.That(sent).Count().IsEqualTo(2);
		await Assert.That(acks).HasSingleItem();
		await Assert.That(TrafficKeys.ParseAck(acks[0].Content).Select(static number => number.Sequence).Order()).IsSequenceEqualTo(sent.Order());
	}

	[Test]
	[Covers("9147-7.1-5")]
	[Covers("9147-7.1-7")]
	public async Task HandshakeFlightAnsweredAtOnce_DrawsNoAck()
	{
		ManualTimeProvider time = new();
		using PskOnlyConnection connection = new(new DtlsEngineOptions { TimeProvider = time }, new DtlsEngineOptions { TimeProvider = time });
		SessionPump pump = connection.Handshake(time);
		DtlsEngine client = connection.Client;
		bool ackTimerArmed = client.Core.AckTimeout is not null;
		// The ACK timer expires after a quarter of the retransmission timeout.
		time.Advance(TimeSpan.FromSeconds(1));
		client.HandleTimeout();
		List<byte[]> sent = [.. pump.ClientDatagrams, .. SessionPump.Drain(client)];
		List<OpenedRecord> records = [.. connection.ClientHandshakeKeys.OpenAll(sent), .. connection.ClientApplicationKeys.OpenAll(sent)];

		// 9147-7.1-5: handshake flights other than the client's final one are acknowledged implicitly by the next flight, and "ACKs SHOULD NOT be sent for these flights unless the responding flight cannot be generated immediately": the client answers the server's flight with its Finished at once, and sends no ACK of it, neither with the Finished nor on a timer.
		await Assert.That(records).Any(static record => record.Type is ContentType.Handshake && TrafficKeys.Fragments(record.Content).Any(static fragment => fragment[0] is (byte)HandshakeType.Finished));
		await Assert.That(records).DoesNotContain(static record => record.Type is ContentType.Ack);
		await Assert.That(ackTimerArmed).IsFalse();
	}

	[Test]
	[Covers("9147-7.1-5")]
	public async Task PostHandshakeCertificateRequestAnsweredAtOnce_DrawsNoAck()
	{
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		ManualTimeProvider time = new();
		using DtlsEngine client = ClientEngine(ClientOptionsWithCertificate(clientCertificate, DtlsProtocols.Dtls13), new DtlsEngineOptions { TimeProvider = time });
		using DtlsEngine server = ServerEngine(ServerOptionsTrusting(clientCertificate, required: false), new DtlsEngineOptions { TimeProvider = time });
		new SessionPump(client, server) { Time = time }.Handshake();
		List<(HandshakeType Type, byte[] Body)> answered = RecordMessages(client);

		server.RequestClientCertificate();
		SessionPump.Receive(client, SessionPump.Drain(server));
		int answer = SessionPump.Drain(client).Count;
		bool ackTimerArmed = client.Core.AckTimeout is not null;
		if (client.Core.AckTimeout is { } delay)
		{
			time.Advance(delay);
			client.HandleTimeout();
		}

		// 9147-7.1-5: the server's post-handshake CertificateRequest is acknowledged implicitly by the client's answer, and "ACKs SHOULD NOT be sent for these flights unless the responding flight cannot be generated immediately": with a certificate at hand the client answers at once, and sends nothing more, no ACK of the CertificateRequest on a timer.
		await Assert.That(answered.Select(static message => message.Type)).Contains(HandshakeType.CertificateVerify);
		await Assert.That(answered[^1].Type).IsEqualTo(HandshakeType.Finished);
		await Assert.That(answer).IsGreaterThan(0);
		await Assert.That(ackTimerArmed).IsFalse();
		await Assert.That(client.HasPendingOutput).IsFalse();
	}

	[Test]
	public async Task AckWithoutRoomForEveryRecord_ListsTheNewest()
	{
		ManualTimeProvider time = new();
		using PskOnlyConnection connection = new(new DtlsEngineOptions { TimeProvider = time }, new DtlsEngineOptions { TimeProvider = time });
		connection.Handshake(time);
		// Eighty tickets, each in a record of its own, more than one ACK of a 1200-byte datagram lists.
		for (int ticket = 0; ticket < 80; ++ticket)
		{
			connection.Server.Core.SendPostHandshakeMessage(HandshakeType.NewSessionTicket, new NewSessionTicketMessage { LifetimeSeconds = 60, Nonce = [(byte)ticket], Ticket = [1, 2, 3] }.Encode13());
		}

		List<byte[]> tickets = SessionPump.Drain(connection.Server);
		SessionPump.Receive(connection.Client, tickets);
		for (int timer = 0; timer < 8 && !connection.Client.HasPendingOutput; ++timer)
		{
			time.Advance(connection.Client.GetNextTimeout() ?? throw new InvalidOperationException("No timer is armed."));
			connection.Client.HandleTimeout();
		}

		List<ulong> sent = [.. connection.ServerApplicationKeys.OpenAll(tickets).Select(static record => record.Sequence)];
		List<ulong> listed = [.. connection.ClientApplicationKeys.OpenAll(SessionPump.Drain(connection.Client)).Where(static record => record.Type is ContentType.Ack).SelectMany(static record => TrafficKeys.ParseAck(record.Content)).Select(static number => number.Sequence)];

		// RFC 9147, Section 7.1: all the tickets arrive before the first ACK, which lists the newest and leaves out the oldest.
		await Assert.That(sent).Count().IsEqualTo(80);
		await Assert.That(listed).Count().IsLessThan(80);
		await Assert.That(listed).Contains(sent.Max());
		await Assert.That(listed).DoesNotContain(sent.Min());
	}

	[Test]
	[Covers("9147-7.1-10")]
	public async Task TicketsTheAckHadNoRoomFor_GoIntoTheNextAck()
	{
		ManualTimeProvider time = new();
		// The server's record_size_limit of 64 bytes leaves room for three record numbers in an ACK of the client's.
		using PskOnlyConnection connection = new(new DtlsEngineOptions { TimeProvider = time }, new DtlsEngineOptions { TimeProvider = time }, configureServer: static options => options.RecordSizeLimit = 64);
		connection.Handshake(time);
		List<(ulong Sequence, byte[] Datagram)> tickets = SendTicketRecords(connection, 6);

		// Five tickets arrive in order, and the ACK timer sends the first ACK; the sixth ticket arrives before the next.
		List<List<ulong>> first = AcksOf(connection, time, tickets.Take(5).Select(static ticket => ticket.Datagram), timers: 1);
		List<List<ulong>> second = AcksOf(connection, time, [tickets[5].Datagram]);
		List<ulong> sent = [.. tickets.Select(static ticket => ticket.Sequence)];

		// 9147-7.1-10: "if space is limited, implementations SHOULD favor including records which have not yet been acknowledged": the first ACK lists the newest three tickets, and the next one the two it left out besides the sixth.
		await Assert.That(first).HasSingleItem();
		await Assert.That(first[0]).IsSequenceEqualTo([sent[2], sent[3], sent[4]]);
		await Assert.That(second).HasSingleItem();
		await Assert.That(second[0]).IsSequenceEqualTo([sent[0], sent[1], sent[5]]);
	}

	[Test]
	[Covers("9147-7-3")]
	public async Task TicketsTheAckHadNoRoomFor_GoIntoALaterAckWithoutMoreInput()
	{
		ManualTimeProvider time = new();
		// The server's record_size_limit of 64 bytes leaves room for three record numbers in an ACK of the client's.
		using PskOnlyConnection connection = new(new DtlsEngineOptions { TimeProvider = time }, new DtlsEngineOptions { TimeProvider = time }, configureServer: static options => options.RecordSizeLimit = 64);
		connection.Handshake(time);
		List<(ulong Sequence, byte[] Datagram)> tickets = SendTicketRecords(connection, 5);

		// Five tickets arrive in order, and nothing after them.
		List<List<ulong>> acks = AcksOf(connection, time, tickets.Select(static ticket => ticket.Datagram));
		List<ulong> sent = [.. tickets.Select(static ticket => ticket.Sequence)];

		// 9147-7-3: "For post-handshake messages, ACKs SHOULD be sent once for each received and processed handshake record": the first ACK lists the newest three tickets, and the ACK timer sends another for the two it had no room for, which fills the room left with the most recently acknowledged ticket.
		await Assert.That(acks).Count().IsEqualTo(2);
		await Assert.That(acks[0]).IsSequenceEqualTo([sent[2], sent[3], sent[4]]);
		await Assert.That(acks[1]).IsSequenceEqualTo([sent[0], sent[1], sent[4]]);
	}

	[Test]
	[Covers("9147-7-3")]
	[Covers("9147-7-4")]
	public async Task MoreTicketsAtOnceThanAnAckLists_AreEachAcknowledged()
	{
		ManualTimeProvider time = new();
		using PskOnlyConnection connection = new(new DtlsEngineOptions { DatagramMtu = EngineCore.MinDatagramMtu, TimeProvider = time }, new DtlsEngineOptions { TimeProvider = time });
		connection.Handshake(time);
		List<(ulong Sequence, byte[] Datagram)> tickets = SendTicketRecords(connection, 40);

		// All arrive before the ACK timer runs; an ACK of 256 bytes lists fourteen records.
		List<List<ulong>> acks = AcksOf(connection, time, tickets.Select(static ticket => ticket.Datagram));

		// 9147-7-3: "For post-handshake messages, ACKs SHOULD be sent once for each received and processed handshake record": the ACK timer sends one ACK after another until each ticket is listed.
		// A peer that resends a message until all its records are acknowledged, as OpenSSL does, would otherwise resend it until it gives up.
		await Assert.That(acks.SelectMany(static ack => ack).Distinct().Order()).IsSequenceEqualTo(tickets.Select(static ticket => ticket.Sequence).Order());
	}

	[Test]
	[Covers("9147-7.1-10")]
	public async Task TicketsArrivingAfterLaterAcknowledgedOnes_GoIntoTheNextAck()
	{
		ManualTimeProvider time = new();
		// The server's record_size_limit of 64 bytes leaves room for three record numbers in an ACK of the client's.
		using PskOnlyConnection connection = new(new DtlsEngineOptions { TimeProvider = time }, new DtlsEngineOptions { TimeProvider = time }, configureServer: static options => options.RecordSizeLimit = 64);
		connection.Handshake(time);
		List<(ulong Sequence, byte[] Datagram)> tickets = SendTicketRecords(connection, 5);

		// The last three tickets arrive first and are acknowledged, then the first two.
		List<List<ulong>> first = AcksOf(connection, time, tickets.Skip(2).Select(static ticket => ticket.Datagram));
		List<List<ulong>> second = AcksOf(connection, time, tickets.Take(2).Select(static ticket => ticket.Datagram));
		List<ulong> sent = [.. tickets.Select(static ticket => ticket.Sequence)];

		// 9147-7.1-10: "if space is limited, implementations SHOULD favor including records which have not yet been acknowledged": the ACK after the first two tickets lists them, although acknowledged records have higher numbers.
		await Assert.That(first.SelectMany(static ack => ack)).Contains(sent[2]).And.Contains(sent[3]).And.Contains(sent[4]);
		await Assert.That(second).HasSingleItem();
		await Assert.That(second[0]).Contains(sent[0]).And.Contains(sent[1]);
	}

	[Test]
	[Covers("9147-7-3")]
	[Covers("9147-7.1-3")]
	public async Task PartOfALongTicket_IsAcknowledgedWhole()
	{
		ManualTimeProvider time = new();
		DtlsEngineOptions options = new() { DatagramMtu = EngineCore.MinDatagramMtu, TimeProvider = time };
		using PskOnlyConnection connection = new(options, options);
		connection.Handshake(time);
		connection.Server.Core.SendPostHandshakeMessage(HandshakeType.NewSessionTicket, new NewSessionTicketMessage { LifetimeSeconds = 60, Nonce = [1], Ticket = new byte[8000] }.Encode13());
		List<byte[]> part = SessionPump.Drain(connection.Server);
		// Nothing acknowledges the flight, so each timeout brings ten more of its records.
		for (int timeout = 0; timeout < 2; ++timeout)
		{
			time.Advance(connection.Server.GetNextTimeout() ?? throw new InvalidOperationException("No timer is armed."));
			connection.Server.HandleTimeout();
			part.AddRange(SessionPump.Drain(connection.Server));
		}

		List<ulong> sent = [.. connection.ServerApplicationKeys.OpenAll(part).Select(static record => record.Sequence)];

		// All arrive before the ACK timer runs, and the ticket is still incomplete.
		List<List<ulong>> acks = AcksOf(connection, time, part);

		// 9147-7.1-3: the client acknowledges the part that it has, and drops none of its records before an ACK lists it.
		// A peer that resends a flight whole until all its records are acknowledged, as OpenSSL does, would otherwise resend it until it gives up.
		await Assert.That(sent).Count().IsEqualTo(30);
		await Assert.That(acks.SelectMany(static ack => ack).Distinct().Order()).IsSequenceEqualTo(sent.Order());
	}

	/// <summary>Has the server send <paramref name="count" /> tickets and returns each of their records, in order, as a datagram of its own.</summary>
	private static List<(ulong Sequence, byte[] Datagram)> SendTicketRecords(PskOnlyConnection connection, int count)
	{
		for (int ticket = 0; ticket < count; ++ticket)
		{
			connection.Server.Core.SendPostHandshakeMessage(HandshakeType.NewSessionTicket, new NewSessionTicketMessage { LifetimeSeconds = 60, Nonce = [(byte)ticket], Ticket = [1, 2, 3] }.Encode13());
		}

		List<byte[]> records = [.. SessionPump.Drain(connection.Server).SelectMany(static datagram => WireRecord.Split(datagram)).Select(static record => record.Bytes)];
		return [.. records.Select(record => (connection.ServerApplicationKeys.TryOpen(record)?.Sequence ?? throw new InvalidOperationException("A ticket record does not open."), record))];
	}

	/// <summary>Hands <paramref name="datagrams" /> to the client, runs its ACK timer until it stops or <paramref name="timers" /> times, and returns the sequence numbers of each ACK it sends.</summary>
	private static List<List<ulong>> AcksOf(PskOnlyConnection connection, ManualTimeProvider time, IEnumerable<byte[]> datagrams, int timers = 8)
	{
		SessionPump.Receive(connection.Client, datagrams);
		List<byte[]> sent = SessionPump.Drain(connection.Client);
		for (int timer = 0; timer < timers && connection.Client.Core.AckTimeout is { } delay; ++timer)
		{
			time.Advance(delay);
			connection.Client.HandleTimeout();
			sent.AddRange(SessionPump.Drain(connection.Client));
		}

		return [.. connection.ClientApplicationKeys.OpenAll(sent).Where(static record => record.Type is ContentType.Ack).Select(static record => TrafficKeys.ParseAck(record.Content).ConvertAll(static number => number.Sequence))];
	}
}
