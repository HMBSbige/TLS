using System.Buffers.Binary;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using Tls.Engine;
using Tls.Protocol;
using Tls.Records;
using Tls.Tests.Conformance;

namespace Tls.Tests;

/// <summary>
/// KeyUpdate of 1.3: in DTLS new write keys apply once the peer acknowledges the KeyUpdate (RFC 9147, Section 8), in TLS from the next record (RFC 9846, Section 4.7.3).
/// </summary>
public class KeyUpdateTests : DtlsTestBase
{
	[Test]
	[Covers("9147-5.7-C1")]
	[Covers("9147-7.1-4")]
	[Covers("9147-7-7")]
	[Covers("9147-8-1")]
	[Covers("9147-8-2")]
	[Covers("9147-8-3")]
	[Covers("9147-8-4")]
	[Covers("9147-8-6")]
	[Covers("9846-4.7.3-2")]
	[Covers("9846-4.7.3-3")]
	[Covers("9846-4.7.3-7")]
	[Covers("9846-7.2-1")]
	public async Task KeyUpdate_SwitchesWriteKeysOnceThePeerAcknowledges()
	{
		ManualTimeProvider time = new();
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { TimeProvider = time });
		using DtlsEngine server = ServerEngine(options: new DtlsEngineOptions { TimeProvider = time });
		SessionPump pump = new(client, server) { Time = time };
		pump.Handshake();

		client.Core.UpdateKeys();
		byte[] beforeAck = client.WriteRecord("before"u8);
		pump.Exchange();
		byte[] afterAck = client.WriteRecord("after"u8);

		await Assert.That(WriteEpoch(beforeAck)).IsEqualTo(3);
		await Assert.That(WriteEpoch(afterAck)).IsEqualTo(0);
		await Assert.That(SessionPump.Read(server, beforeAck)).IsSequenceEqualTo("before"u8.ToArray());
		await Assert.That(SessionPump.Read(server, afterAck)).IsSequenceEqualTo("after"u8.ToArray());
		await AssertRoundTripAsync(client, server);
	}

	[Test]
	[Covers("9846-6.2-2")]
	public async Task KeyUpdateWhoseClockThrowsAsItStarts_FailsTheSessionWithThatExceptionAsItIs()
	{
		FailingClock time = new();
		ClockFailure thrown = new();
		time.Failure = () => thrown;
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { TimeProvider = time });
		using DtlsEngine server = ServerEngine(options: new DtlsEngineOptions { TimeProvider = time });
		new SessionPump(client, server).Handshake();
		client.DequeueAlerts();
		time.Fails = true;

		Exception? failure = ProtocolTransports.Capture(() => client.Core.UpdateKeys());
		Exception? writing = ProtocolTransports.Capture(() => client.Write("message"u8, new byte[256], out _));
		List<byte[]> sent = SessionPump.Drain(client);
		time.Fails = false;

		// The clock fails after KeyUpdate receives a message_seq, so the session terminates before a later handshake message can expose a gap.
		// Subsequent calls rethrow the original exception, and only internal_error goes on the wire.
		await Assert.That(failure).IsSameReferenceAs(thrown);
		await Assert.That(writing).IsSameReferenceAs(thrown);
		await Assert.That(client.Core.Failure).IsSameReferenceAs(thrown);
		await Assert.That(sent).HasSingleItem();
		await Assert.That(SentAlerts(client)).IsSequenceEqualTo([TlsAlertDescription.InternalError]);
	}

	[Test]
	[Covers("9846-6.2-2")]
	[CoversIndirectly("9147-4.5.3-2")]
	public async Task WriteThatTakesTheKeysToHalfTheirRecordsWhileTheClockThrows_FailsTheSessionWithThatExceptionAsItIs()
	{
		FailingClock time = new();
		ClockFailure thrown = new();
		time.Failure = () => thrown;
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { TimeProvider = time });
		using DtlsEngine server = ServerEngine(options: new DtlsEngineOptions { TimeProvider = time });
		new SessionPump(client, server).Handshake();
		server.DequeueAlerts();
		// The next write reaches half the server's record limit.
		RecordProtection keys = ApplicationWriteKeys(server);
		keys.NextSequence = keys.SequenceLimit / 2 - 1;
		time.Fails = true;

		Exception? failure = ProtocolTransports.Capture(() => server.Write("message"u8, new byte[256], out _));
		Exception? again = ProtocolTransports.Capture(() => server.Write("message"u8, new byte[256], out _));
		List<byte[]> sent = SessionPump.Drain(server);
		time.Fails = false;

		// The write reaches half the record limit and triggers a KeyUpdate whose flight reads the failing clock.
		// The caller never receives the sealed record.
		// Later writes rethrow the original exception and only internal_error goes on the wire.
		await Assert.That(failure).IsSameReferenceAs(thrown);
		await Assert.That(again).IsSameReferenceAs(thrown);
		await Assert.That(server.Core.IsFaulted).IsTrue();
		await Assert.That(sent).HasSingleItem();
		await Assert.That(SentAlerts(server)).IsSequenceEqualTo([TlsAlertDescription.InternalError]);
	}

	[Test]
	[Covers("9147-4.5.3-2")]
	public async Task WriteThatTakesTheKeysToHalfTheirRecords_ReadsTheClockOnce_ForTheKeyUpdateThatItStarts()
	{
		FailingClock time = new();
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { TimeProvider = time });
		using DtlsEngine server = ServerEngine(options: new DtlsEngineOptions { TimeProvider = time });
		new SessionPump(client, server).Handshake();
		RecordProtection keys = ApplicationWriteKeys(server);
		ulong half = keys.SequenceLimit / 2;
		keys.NextSequence = half - 1;
		byte[] datagram = new byte[256];
		// The clock gives one reading, and throws from the next on.
		time.FailAfter(1);

		Exception? failure = ProtocolTransports.Capture(() => server.Write("message"u8, datagram, out _));
		time.Fails = false;

		// The write reads no clock of its own: the KeyUpdate that its record starts reads it once, as its flight goes out.
		await Assert.That(failure).IsNull();
		await Assert.That(server.Core.GetUnacknowledgedRecords(FlightCategory.KeyUpdate)).IsSequenceEqualTo([(3UL, half)]);
	}

	[Test]
	[Covers("9147-8-3")]
	[Arguments(nameof(DtlsEngine.Write))]
	[Arguments(nameof(DtlsEngine.WritePathChallenge))]
	[Arguments(nameof(DtlsEngine.WriteNewPathChallenge))]
	public async Task RecordPastHalfTheRecordsOfTheKeysWithAKeyUpdatePending_ReadsNoClock(string request)
	{
		FailingClock time = new();
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { TimeProvider = time, ConnectionId = new byte[] { 0xC1, 0xC2, 0xC3, 0xC4 } });
		using DtlsEngine server = ServerEngine(options: new DtlsEngineOptions { TimeProvider = time, ConnectionId = "QRST"u8.ToArray() });
		new SessionPump(client, server).Handshake();
		// The server reaches half its record limit with a KeyUpdate awaiting acknowledgment.
		server.Core.UpdateKeys();
		SessionPump.Drain(server);
		(ulong, ulong)[] pending = server.Core.GetUnacknowledgedRecords(FlightCategory.KeyUpdate);
		RecordProtection keys = ApplicationWriteKeys(server);
		ulong half = keys.SequenceLimit / 2;
		keys.NextSequence = half;
		time.Fails = true;

		Exception? failure = ProtocolTransports.Capture(() => WriteRecord(server, request, new byte[256]));
		time.Fails = false;

		// The record leaves the keys past half their records, which would start a KeyUpdate, but one is pending already, and no other may go out before it is acknowledged (RFC 9147, Section 8): no KeyUpdate starts, so the call reads no clock, and the record goes out under the keys.
		await Assert.That(failure).IsNull();
		await Assert.That(server.Core.IsFaulted).IsFalse();
		await Assert.That(keys.NextSequence).IsEqualTo(half + 1);
		await Assert.That(server.Core.GetUnacknowledgedRecords(FlightCategory.KeyUpdate)).IsSequenceEqualTo(pending);
	}

	[Test]
	[Covers("9846-5.5-1")]
	[Arguments(nameof(DtlsEngine.Write))]
	[Arguments(nameof(DtlsEngine.WritePathChallenge))]
	[Arguments(nameof(DtlsEngine.WriteNewPathChallenge))]
	public async Task RecordThatTheKeysHaveNoRoomForWhileTheClockThrows_ClosesTheConnectionAtTheirUsageLimit(string request)
	{
		FailingClock time = new();
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { TimeProvider = time, ConnectionId = new byte[] { 0xC1, 0xC2, 0xC3, 0xC4 } });
		using DtlsEngine server = ServerEngine(options: new DtlsEngineOptions { TimeProvider = time, ConnectionId = "QRST"u8.ToArray() });
		new SessionPump(client, server).Handshake();
		server.DequeueAlerts();
		// The last record under the server's write keys is reserved for an alert.
		RecordProtection keys = ApplicationWriteKeys(server);
		keys.NextSequence = keys.SequenceLimit - 1;
		time.Fails = true;

		TlsException? failure = await Assert.That(() => WriteRecord(server, request, new byte[256])).Throws<TlsException>();
		List<byte[]> sent = SessionPump.Drain(server);
		time.Fails = false;

		// The record layer refuses the record before anything changes, and the keys that are used up close the connection (RFC 9846, Section 5.5), with close_notify in the record that they kept for it (RFC 9325, Section 4.4): the call reads no clock before that refusal, which the clock cannot hide.
		await Assert.That(failure?.Error).IsEqualTo(TlsError.KeyUsageLimitReached);
		await Assert.That(server.Core.IsFaulted).IsTrue();
		await Assert.That(sent).HasSingleItem();
		await Assert.That(SentAlerts(server)).IsSequenceEqualTo([TlsAlertDescription.CloseNotify]);
	}

	[Test]
	[Covers("9147-8-1")]
	[Covers("9846-4.7.3-5")]
	public async Task RequestedKeyUpdate_IsAnsweredWithTheInputThatBringsIt_AndAcknowledgedOnTheAckTimer()
	{
		ManualTimeProvider time = new();
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { TimeProvider = time });
		using DtlsEngine server = ServerEngine(options: new DtlsEngineOptions { TimeProvider = time });
		SessionPump pump = new(client, server) { Time = time };
		pump.Handshake();

		client.Core.UpdateKeys(requestPeerUpdate: true);
		SessionPump.Receive(server, SessionPump.Drain(client));
		SessionPump.Receive(client, SessionPump.Drain(server));

		// The server's KeyUpdate went out with the input that brought the request, and the ACKs of both wait for the ACK timer, as for any post-handshake record.
		await Assert.That(server.Core.GetUnacknowledgedRecords(FlightCategory.KeyUpdate)).IsNotEmpty();
		await Assert.That(client.Core.GetUnacknowledgedRecords(FlightCategory.KeyUpdate)).IsNotEmpty();
		await Assert.That(server.Core.AckTimeout).IsNotNull();
		pump.Exchange();
		await Assert.That(WriteEpoch(client.WriteRecord("c"u8))).IsEqualTo(0);
		await Assert.That(WriteEpoch(server.WriteRecord("s"u8))).IsEqualTo(0);
		await AssertRoundTripAsync(client, server);
	}

	[Test]
	public async Task KeyUpdate_AlongsideACertificateRequest_CompletesBoth()
	{
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		ManualTimeProvider time = new();
		using DtlsEngine client = ClientEngine(ClientOptionsWithCertificate(clientCertificate, DtlsProtocols.Dtls13), new DtlsEngineOptions { TimeProvider = time });
		using DtlsEngine server = ServerEngine(ServerOptionsTrusting(clientCertificate, required: false), new DtlsEngineOptions { TimeProvider = time });
		SessionPump pump = new(client, server) { Time = time };
		pump.Handshake();

		// A KeyUpdate has a state machine of its own, beside the CertificateRequest (RFC 9147, Section 5.8.4).
		server.RequestClientCertificate();
		server.Core.UpdateKeys();
		pump.Exchange();

		await Assert.That(server.GetRemoteCertificate()?.Thumbprint).IsEqualTo(clientCertificate.Thumbprint);
		await Assert.That(WriteEpoch(server.WriteRecord("s"u8))).IsEqualTo(0);
		await AssertRoundTripAsync(client, server);
	}

	[Test]
	[Covers("9846-4.7.3-5")]
	public async Task RequestedKeyUpdate_IsNotHeldBackByAnUnacknowledgedFlight()
	{
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		ManualTimeProvider time = new();
		using DtlsEngine client = ClientEngine(ClientOptionsWithCertificate(clientCertificate, DtlsProtocols.Dtls13), new DtlsEngineOptions { TimeProvider = time });
		using DtlsEngine server = ServerEngine(ServerOptionsTrusting(clientCertificate, required: false), new DtlsEngineOptions { TimeProvider = time });
		SessionPump pump = new(client, server) { Time = time };
		pump.Handshake();

		AnswerACertificateRequestWhoseAckIsLost(client, server);

		// RFC 9846, Section 4.7.3: the client answers update_requested with a KeyUpdate before any further application data.
		server.Core.UpdateKeys(requestPeerUpdate: true);
		pump.Exchange();

		await Assert.That(WriteEpoch(client.WriteRecord("c"u8))).IsEqualTo(0);
	}

	[Test]
	[Covers("9147-7.1-8")]
	[Covers("9147-7-3")]
	[Covers("9147-8-1")]
	public async Task RepeatedKeyUpdate_IsAcknowledgedAgainWhileTheClientsOwnFlightIsOutstanding()
	{
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		ManualTimeProvider time = new();
		using DtlsEngine client = ClientEngine(ClientOptionsWithCertificate(clientCertificate, DtlsProtocols.Dtls13), new DtlsEngineOptions { TimeProvider = time });
		using DtlsEngine server = ServerEngine(ServerOptionsTrusting(clientCertificate, required: false), new DtlsEngineOptions { TimeProvider = time });
		new SessionPump(client, server).Handshake();

		AnswerACertificateRequestWhoseAckIsLost(client, server);

		// The client's ACK of the server's KeyUpdate, which waits for the ACK timer, is lost too, so the server's timer sends the KeyUpdate again.
		server.Core.UpdateKeys();
		SessionPump.Receive(client, SessionPump.Drain(server));
		time.Advance(client.Core.AckTimeout ?? throw new InvalidOperationException("No ACK is scheduled."));
		client.HandleTimeout();
		SessionPump.Drain(client);
		time.Advance(server.GetNextTimeout() ?? throw new InvalidOperationException("No timer is armed."));
		server.HandleTimeout();
		SessionPump.Receive(client, SessionPump.Drain(server));
		time.Advance(client.Core.AckTimeout ?? throw new InvalidOperationException("No ACK is scheduled."));
		client.HandleTimeout();
		SessionPump.Receive(server, SessionPump.Drain(client));

		// RFC 9147, Section 7: the repeated record is acknowledged again, so the server moves to its new keys.
		await Assert.That(WriteEpoch(server.WriteRecord("s"u8))).IsEqualTo(0);
	}

	[Test]
	[Covers("9846-4.7.3-5")]
	[MatrixDataSource]
	public async Task RequestCrossingAKeyUpdate_IsAnsweredOnceThatIsAcknowledged([Matrix] bool serverRequests, [Matrix] bool batch)
	{
		ManualTimeProvider time = new();
		DtlsEngineOptions options = new() { TimeProvider = time };
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, options);
		using DtlsEngine server = ServerEngine(options: options);
		SessionPump pump = new(client, server) { Time = time };
		pump.Handshake();

		server.UpdateKeys(requestPeerUpdate: serverRequests);
		client.UpdateKeys(requestPeerUpdate: true);
		List<byte[]> fromServer = SessionPump.Drain(server);
		SessionPump.Receive(server, SessionPump.Drain(client));
		SessionPump.Receive(client, fromServer);

		// The server's KeyUpdate crossed the request. Its answer must wait for the ACK, and application data for the answer.
		await AssertWriteWaitsAsync(server);

		time.Advance(client.Core.AckTimeout ?? throw new InvalidOperationException("No ACK is scheduled."));
		client.HandleTimeout();
		SessionPump.Receive(server, SessionPump.Drain(client));
		await AssertWriteWaitsAsync(server);

		byte[] answer = new byte[server.DatagramMtu];
		TlsEngineStatus drained = batch
			? server.DrainPendingOutput(answer, new int[1], out _, out int length)
			: server.DrainPendingOutput(answer, out length);
		await Assert.That(drained).IsEqualTo(TlsEngineStatus.Complete);
		await Assert.That(length).IsGreaterThan(0);
		await Assert.That(server.HasPendingOutput).IsFalse();
		SessionPump.Receive(client, [answer[..length]]);

		// The answer itself need not be acknowledged before the write retries.
		byte[] retry = server.WriteRecord("s"u8);
		await Assert.That(WriteEpoch(retry)).IsEqualTo(0);
		await Assert.That(SessionPump.Read(client, retry)).IsSequenceEqualTo("s"u8.ToArray());
		pump.Exchange();

		await Assert.That(ApplicationWriteKeys(server).Epoch).IsEqualTo(5UL);
		await Assert.That(ApplicationWriteKeys(client).Epoch).IsEqualTo(serverRequests ? 5UL : 4UL);
		await AssertRoundTripAsync(client, server);
	}

	[Test]
	[Covers("9846-4.7.3-5")]
	[Arguments(false)]
	[Arguments(true)]
	public async Task RequestsWhileAKeyUpdateIsOutstanding_GetOneAnswer_BehindTheFlightsThatWaitForItsKeys(bool ackFirst)
	{
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		ManualTimeProvider time = new();
		DtlsEngineOptions options = new() { DatagramMtu = 256, TimeProvider = time };
		DtlsServerOptions serverOptions = ServerOptionsTrusting(clientCertificate, required: false);
		serverOptions.ClientCertificateIssuers = [.. Enumerable.Repeat<ReadOnlyMemory<byte>>(clientCertificate.IssuerName.RawData, 128)];
		using DtlsEngine client = ClientEngine(ClientOptionsWithCertificate(clientCertificate, DtlsProtocols.Dtls13), options);
		using DtlsEngine server = ServerEngine(serverOptions, options);
		SessionPump pump = new(client, server) { Time = time };
		pump.Handshake();
		List<(HandshakeType Type, byte[] Body)> sent = HandshakeEdits.RecordMessages(server);

		server.UpdateKeys();
		server.RequestClientCertificate();
		client.UpdateKeys(requestPeerUpdate: true);
		List<byte[]> fromServer = SessionPump.Drain(server);
		SessionPump.Receive(server, SessionPump.Drain(client));
		SessionPump.Receive(client, fromServer);

		// The server's KeyUpdate allows the client to ask again. Its ACK releases the CertificateRequest, which fills the first transmission.
		time.Advance(server.Core.AckTimeout ?? throw new InvalidOperationException("No ACK is scheduled."));
		server.HandleTimeout();
		SessionPump.Receive(client, SessionPump.Drain(server));
		client.HandleTimeout();
		List<byte[]> ack = SessionPump.Drain(client);
		await Assert.That(client.UpdateKeys(requestPeerUpdate: true)).IsTrue();
		List<byte[]> second = SessionPump.Drain(client);
		SessionPump.Receive(server, ackFirst ? [.. ack, .. second] : [.. second, .. ack]);
		List<byte[]> request = SessionPump.Drain(server);
		await Assert.That(request).Count().IsEqualTo(10);
		await AssertWriteWaitsAsync(server);

		SessionPump.Receive(client, request);
		pump.Exchange();

		// Whether the second request arrived before the ACK or while the answer waited for room, the same answer serves both.
		await Assert.That(sent.Select(static message => message.Type)).IsSequenceEqualTo([HandshakeType.KeyUpdate, HandshakeType.CertificateRequest, HandshakeType.KeyUpdate]);
		await Assert.That(ApplicationWriteKeys(server).Epoch).IsEqualTo(5UL);
		await Assert.That(server.GetRemoteCertificate()?.Thumbprint).IsEqualTo(clientCertificate.Thumbprint);
		await AssertRoundTripAsync(client, server);
	}

	private static async Task AssertWriteWaitsAsync(DtlsEngine server)
	{
		ulong sequence = ApplicationWriteKeys(server).NextSequence;
		TlsEngineStatus status = server.Write("s"u8, new byte[256], out int written);
		await Assert.That((status, written)).IsEqualTo((TlsEngineStatus.NeedMoreData, 0));
		await Assert.That(ApplicationWriteKeys(server).NextSequence).IsEqualTo(sequence);
	}

	[Test]
	[Covers("9147-4.2.1-1")]
	[Covers("9147-4.2.1-2")]
	[Covers("9147-8-5")]
	[Covers("9147-8-6")]
	[Covers("9846-7.2-1")]
	public async Task PreviousEpoch_GoesAMaximumSegmentLifetimeAfterTheNewOneIsUsed()
	{
		ManualTimeProvider time = new();
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { TimeProvider = time });
		using DtlsEngine server = ServerEngine(options: new DtlsEngineOptions { TimeProvider = time });
		SessionPump pump = new(client, server) { Time = time };
		pump.Handshake();
		byte[] reordered = client.WriteRecord("reordered"u8);
		byte[] stale = client.WriteRecord("stale"u8);
		client.Core.UpdateKeys();
		pump.Exchange();

		// The first record under the new keys starts the end of the old ones; a record that reordering delayed still arrives in time.
		byte[] fresh = client.WriteRecord("fresh"u8);
		bool freshRead = SessionPump.Read(server, fresh).AsSpan().SequenceEqual("fresh"u8);
		bool reorderedRead = SessionPump.Read(server, reordered).AsSpan().SequenceEqual("reordered"u8);
		TimeSpan? retirement = server.GetNextTimeout();
		time.Advance(TimeSpan.FromMinutes(2));
		server.HandleTimeout();
		TlsEngineStatus late = server.Read(stale, new byte[64], out _, out _);

		// RFC 9147, Section 8: the old keys stay until a record decrypts under the new ones; Section 4.2.1: then for up to the maximum segment lifetime of two minutes.
		await Assert.That(freshRead && reorderedRead).IsTrue();
		await Assert.That(retirement).IsEqualTo(TimeSpan.FromMinutes(2));
		await Assert.That(late).IsEqualTo(TlsEngineStatus.NeedMoreData);
		await AssertRoundTripAsync(client, server);
	}

	[Test]
	[Covers("9147-4.2.1-1")]
	[Covers("9147-6.1-1")]
	[Covers("9147-8-5")]
	[Covers("9147-8-6")]
	[Covers("9846-7.2-1")]
	public async Task RecordFromTwoKeyUpdatesAgo_IsDiscarded()
	{
		ManualTimeProvider time = new();
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { TimeProvider = time });
		using DtlsEngine server = ServerEngine(options: new DtlsEngineOptions { TimeProvider = time });
		SessionPump pump = new(client, server) { Time = time };
		pump.Handshake();
		byte[] old = client.WriteRecord("old"u8);

		for (int update = 0; update < 2; ++update)
		{
			client.Core.UpdateKeys();
			pump.Exchange();
		}

		TlsEngineStatus status = server.Read(old, new byte[64], out _, out _);

		// RFC 9147, Section 4.2.1: records of earlier epochs are discarded, beyond the previous epoch kept for reordered records.
		await Assert.That(status).IsEqualTo(TlsEngineStatus.NeedMoreData);
		await AssertRoundTripAsync(client, server);
	}

	[Test]
	[Covers("9147-4.5.3-5")]
	[Covers("9325-4.4-2")]
	public async Task ForgedRecords_AskThePeerForNewKeysAndRetireTheOldOnes()
	{
		// CCM_8 tolerates 2^7 records that fail authentication under one key.
		DtlsClientOptions clientOptions = ClientOptions(DtlsProtocols.Dtls13);
		clientOptions.CipherSuites = [TlsCipherSuite.TLS_AES_128_CCM_8_SHA256];
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.CipherSuites = [TlsCipherSuite.TLS_AES_128_CCM_8_SHA256];
		ManualTimeProvider time = new();
		using DtlsEngine client = ClientEngine(clientOptions, new DtlsEngineOptions { TimeProvider = time });
		using DtlsEngine server = ServerEngine(serverOptions, new DtlsEngineOptions { TimeProvider = time });
		SessionPump pump = new(client, server) { Time = time };
		pump.Handshake();
		List<(HandshakeType Type, byte[] Body)> sent = HandshakeEdits.RecordMessages(server);
		List<byte[]> forged = [.. Enumerable.Range(0, 128).Select(_ => Forge(client))];
		// Genuine records under the client's first application keys, for the server to read before and after those keys go.
		byte[] beforeLimit = client.WriteRecord("before"u8);
		byte[] afterLimit = client.WriteRecord("after"u8);
		byte[] message = new byte[64];

		foreach (byte[] record in forged.Take(63))
		{
			server.Read(record, message, out _, out _);
		}

		byte[] beforeHalf = KeyUpdates(sent);
		server.Read(forged[63], message, out _, out _);
		byte[] atHalf = KeyUpdates(sent);
		pump.Exchange();
		int clientEpoch = WriteEpoch(client.WriteRecord("new keys"u8));
		byte[] readBeforeLimit = SessionPump.Read(server, beforeLimit);
		foreach (byte[] record in forged.Skip(64))
		{
			server.Read(record, message, out _, out _);
		}

		TlsEngineStatus afterLimitStatus = server.Read(afterLimit, message, out _, out int afterLimitWritten);

		// 9147-4.5.3-5: the server sends one KeyUpdate with update_requested (1) at the 64th failure, half the limit, and the client moves to new keys.
		// 9325-4.4-2: at the limit, the server drops the old keys rather than closing the connection, as the client has moved on.
		// A record under those keys reads before the limit, another does not after it, and the session goes on.
		await Assert.That(beforeHalf).IsEmpty();
		await Assert.That(atHalf).IsSequenceEqualTo([(byte)1]);
		await Assert.That(clientEpoch).IsEqualTo(0);
		await Assert.That(readBeforeLimit).IsSequenceEqualTo("before"u8.ToArray());
		await Assert.That(afterLimitStatus).IsEqualTo(TlsEngineStatus.NeedMoreData);
		await Assert.That(afterLimitWritten).IsEqualTo(0);
		await Assert.That(server.Core.IsFaulted).IsFalse();
		await Assert.That(KeyUpdates(sent)).IsSequenceEqualTo([(byte)1]);
		await AssertRoundTripAsync(client, server);
	}

	[Test]
	[Covers("9846-4.7.3-6")]
	[Arguments(false)]
	[Arguments(true)]
	public async Task ForgeriesPastHalfTheLimit_AskOnlyWhileNoRequestAwaitsItsAnswer(bool applicationAsked)
	{
		// CCM_8 tolerates 2^7 records that fail authentication under one key.
		DtlsClientOptions clientOptions = ClientOptions(DtlsProtocols.Dtls13);
		clientOptions.CipherSuites = [TlsCipherSuite.TLS_AES_128_CCM_8_SHA256];
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.CipherSuites = [TlsCipherSuite.TLS_AES_128_CCM_8_SHA256];
		using ProtocolPeers peers = new(TestProtocol.Dtls13, clientOptions, serverOptions);
		peers.Handshake();
		List<(HandshakeType Type, byte[] Body)> sent = HandshakeEdits.RecordMessages(peers.Client);
		if (applicationAsked)
		{
			// The server's ACK arrives, so that the client may send another KeyUpdate, but not the KeyUpdate that answers its request.
			peers.Client.UpdateKeys(requestPeerUpdate: true);
			peers.DeliverTo(peers.Server, peers.Drain(peers.Client));
			Acknowledge(peers, peers.Client);
		}

		byte[] beforeTheForgeries = KeyUpdates(sent);
		for (int forged = 0; forged < 100; ++forged)
		{
			peers.Receive(peers.Client, Forge(peers.Server));
		}

		// Half the limit asks for new keys once, and not at all while the application's request awaits them.
		await Assert.That(beforeTheForgeries).Count().IsEqualTo(applicationAsked ? 1 : 0);
		await Assert.That(KeyUpdates(sent)).IsSequenceEqualTo([(byte)1]);
	}

	[Test]
	[Covers("9147-4.2.2-4")]
	[Covers("9147-11-7")]
	public async Task ForgedRecordsForTheHandshakeKeys_DoNotEndTheSession()
	{
		// CCM_8 tolerates 2^7 records that fail authentication under one key.
		DtlsClientOptions clientOptions = ClientOptions(DtlsProtocols.Dtls13);
		clientOptions.CipherSuites = [TlsCipherSuite.TLS_AES_128_CCM_8_SHA256];
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.CipherSuites = [TlsCipherSuite.TLS_AES_128_CCM_8_SHA256];
		ManualTimeProvider time = new();
		using DtlsEngine client = ClientEngine(clientOptions, new DtlsEngineOptions { TimeProvider = time });
		using DtlsEngine server = ServerEngine(serverOptions, new DtlsEngineOptions { TimeProvider = time });
		SessionPump pump = new(client, server) { Time = time };
		pump.Handshake();
		// After two updates the server reads epochs 4 and 5, so a header that names epoch 2 matches the handshake keys alone (RFC 9147, Section 4.2.2).
		for (int update = 0; update < 2; ++update)
		{
			client.Core.UpdateKeys();
			pump.Exchange();
		}

		byte[] message = new byte[64];
		for (int forged = 0; forged < 200; ++forged)
		{
			// A unified header for epoch 2 with a 16-bit sequence number and a length, then a ciphertext of zeros.
			byte[] record = [0x2e, (byte)(forged >> 8), (byte)forged, 0, 32, .. new byte[32]];
			server.Read(record, message, out _, out _);
		}

		// RFC 9147, Section 4.5.3: keys the peer has moved on from are dropped at the forgery limit, rather than the connection closed.
		await AssertRoundTripAsync(client, server);
	}

	/// <summary>Protects a record and breaks its tag, as a forger without the keys would produce it.</summary>
	private static byte[] Forge(TlsEngineBase session)
	{
		byte[] record = session.Core.ProtectRecord(ContentType.ApplicationData, "forged"u8);
		record[^1] ^= 1;
		return record;
	}

	[Test]
	[Covers("9846-4.7.3-4")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task KeyUpdateWithAnUnknownRequest_EndsTheSessionWithIllegalParameter(TestProtocol protocol)
	{
		using ProtocolPeers peers = Connect(protocol);

		peers.Client.Core.SendPostHandshakeMessage(HandshakeType.KeyUpdate, [2]);

		// RFC 9846, Section 4.7.3.
		TlsException? failure = await Assert.That(() => peers.DeliverTo(peers.Server, peers.Drain(peers.Client))).Throws<TlsException>();
		await Assert.That(failure?.Alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Arguments(TestProtocol.Tls13, "Handshaking")]
	[Arguments(TestProtocol.Dtls13, "Handshaking")]
	[Arguments(TestProtocol.Tls12, "Connected")]
	[Arguments(TestProtocol.Dtls12, "Connected")]
	[Arguments(TestProtocol.Tls13, "Closed")]
	[Arguments(TestProtocol.Dtls13, "Closed")]
	[Arguments(TestProtocol.Dtls13, "ClosedByThePeer")]
	public async Task UpdateKeys_WhereNoneMayGo_ThrowsAndLeavesTheSession(TestProtocol protocol, string state)
	{
		Exception? refusal = null;
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptions())
		{
			Validate = engine =>
			{
				if (state is "Handshaking")
				{
					refusal = ProtocolTransports.Capture(() => engine.UpdateKeys());
				}

				engine.AcceptWithDefaultValidation();
				return null;
			}
		};
		peers.Handshake();
		if (state is "Closed")
		{
			peers.Receive(peers.Server, peers.Client.Shutdown());
		}
		else if (state is "ClosedByThePeer")
		{
			peers.Receive(peers.Client, peers.Server.Shutdown());
		}

		refusal ??= ProtocolTransports.Capture(() => peers.Client.UpdateKeys());

		await Assert.That(refusal).IsTypeOf<InvalidOperationException>();
		await Assert.That(peers.Client.Core.IsFaulted).IsFalse();
		// The session goes on, in the direction that is still open where one end has closed its own.
		(TlsEngineBase sender, TlsEngineBase receiver) = state is "Closed" ? (peers.Server, peers.Client) : (peers.Client, peers.Server);
		await Assert.That(peers.Read(receiver, sender.WriteRecord("still open"u8))).IsSequenceEqualTo("still open"u8.ToArray());
	}

	[Test]
	[Covers("9147-5.8.4-3")]
	[Covers("9147-8-2")]
	[Covers("9147-8-3")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task UpdateKeys_WhileTheLastIsOnItsWay_ReturnsFalse(TestProtocol protocol)
	{
		using ProtocolPeers peers = Connect(protocol);

		bool first = peers.Client.UpdateKeys();
		bool beforeItGoesOut = peers.Client.UpdateKeys();
		peers.DeliverTo(peers.Server, peers.Drain(peers.Client));
		bool beforeItsAck = peers.Client.UpdateKeys();
		peers.Drain(peers.Client);
		Acknowledge(peers, peers.Client);
		bool afterwards = peers.Client.UpdateKeys();

		// Over TLS a KeyUpdate is done once it goes out, over DTLS once the peer acknowledges it (RFC 9147, Section 8).
		await Assert.That((first, beforeItGoesOut, beforeItsAck, afterwards)).IsEqualTo((true, false, protocol.IsStream, true));
	}

	[Test]
	[Covers("9846-4.7.3-6")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task SecondRequest_BeforeThePeersKeyUpdate_AsksForNothing(TestProtocol protocol)
	{
		using ProtocolPeers peers = Connect(protocol);
		List<(HandshakeType Type, byte[] Body)> sent = HandshakeEdits.RecordMessages(peers.Client);

		// The client asks a second time while the server's KeyUpdate is on its way, and a third time once it has arrived.
		bool first = peers.Client.UpdateKeys(requestPeerUpdate: true);
		List<byte[]> answer = peers.DeliverTo(peers.Server, peers.Drain(peers.Client));
		Acknowledge(peers, peers.Client);
		bool second = peers.Client.UpdateKeys(requestPeerUpdate: true);
		peers.DeliverTo(peers.Server, peers.Drain(peers.Client));
		Acknowledge(peers, peers.Client);
		peers.DeliverTo(peers.Client, answer);
		Acknowledge(peers, peers.Server);
		bool third = peers.Client.UpdateKeys(requestPeerUpdate: true);
		answer = peers.DeliverTo(peers.Server, peers.Drain(peers.Client));
		Acknowledge(peers, peers.Client);
		peers.DeliverTo(peers.Client, answer);

		// 9846-4.7.3-6: "Until receiving a subsequent KeyUpdate from the peer, the sender MUST NOT send another KeyUpdate with request_update set to "update_requested"": the second updates the client's own keys alone.
		await Assert.That((first, second, third)).IsEqualTo((true, true, true));
		await Assert.That(KeyUpdates(sent)).IsSequenceEqualTo([(byte)1, (byte)0, (byte)1]);
		await Assert.That(ApplicationWriteKeys(peers.Client).Epoch).IsEqualTo(6UL);
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task UpdateKeys_WhileAClientCertificateAwaitsValidation_GoesOut(TestProtocol protocol)
	{
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		DtlsServerOptions serverOptions = ServerOptionsTrusting(clientCertificate, required: false);
		serverOptions.ClientCertificateRequested = false;
		bool updated = false;
		using ProtocolPeers peers = new(protocol, ClientOptionsWithCertificate(clientCertificate, protocol), serverOptions)
		{
			Validate = engine =>
			{
				if (engine.IsHandshakeComplete)
				{
					updated = engine.UpdateKeys(requestPeerUpdate: true);
				}

				engine.AcceptWithDefaultValidation();
				return null;
			}
		};
		peers.Handshake();

		peers.Server.RequestClientCertificate();
		peers.DeliverPending();

		// The suspension holds back the reading of what the peer sends, and neither a KeyUpdate of this side nor the validation.
		await Assert.That(updated).IsTrue();
		await Assert.That(peers.Server.GetRemoteCertificate()?.Thumbprint).IsEqualTo(clientCertificate.Thumbprint);
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[RunsTls]
	[Covers("9846-4.7.3-7")]
	[Covers("9846-7.2-1")]
	public async Task KeyUpdatesOverTls_GoUnderTheOldKeys_WhichThenGo()
	{
		using ProtocolPeers peers = Connect(TestProtocol.Tls13);
		RecordProtection clientWrite = ApplicationWriteKeys(peers.Client);
		RecordProtection serverRead = StreamReadKeys(peers.Server);
		RecordProtection serverWrite = ApplicationWriteKeys(peers.Server);
		RecordProtection clientRead = StreamReadKeys(peers.Client);
		ulong[] before = [clientWrite.NextSequence, serverRead.NextSequence, serverWrite.NextSequence, clientRead.NextSequence];

		// The client asks the server to update its keys too, which it does with a KeyUpdate of its own (RFC 9846, Section 4.7.3).
		// TLS acknowledges neither: the next record of each side goes under its new keys.
		peers.Client.Core.UpdateKeys(requestPeerUpdate: true);
		List<byte[]> keyUpdate = peers.Drain(peers.Client);
		List<byte[]> answer = peers.DeliverTo(peers.Server, keyUpdate);
		peers.DeliverTo(peers.Client, answer);

		// 9846-4.7.3-7: "Both sender and receiver MUST encrypt their KeyUpdate messages with the old keys": each KeyUpdate is one protected record, the last that the old write keys of its sender sealed and the last that the old read keys of its receiver opened.
		await Assert.That(ConformanceHandshake.TlsRecords(keyUpdate).Select(static record => record.Type)).IsSequenceEqualTo([ContentType.ApplicationData]);
		await Assert.That(ConformanceHandshake.TlsRecords(answer).Select(static record => record.Type)).IsSequenceEqualTo([ContentType.ApplicationData]);
		await Assert.That((clientWrite.NextSequence - before[0], serverRead.NextSequence - before[1], serverWrite.NextSequence - before[2], clientRead.NextSequence - before[3])).IsEqualTo((1UL, 1UL, 1UL, 1UL));
		await Assert.That((clientWrite.Epoch, serverRead.Epoch, serverWrite.Epoch, clientRead.Epoch)).IsEqualTo((3UL, 3UL, 3UL, 3UL));
		// 9846-7.2-1: once the next secret and its keys are computed, the old ones "SHOULD" go: each side writes and reads under the keys of epoch 4 alone, and holds no write keys of earlier epochs.
		await Assert.That((ApplicationWriteKeys(peers.Client).Epoch, StreamReadKeys(peers.Server).Epoch, ApplicationWriteKeys(peers.Server).Epoch, StreamReadKeys(peers.Client).Epoch)).IsEqualTo((4UL, 4UL, 4UL, 4UL));
		await Assert.That(WriteKeyEpochs(peers.Client)).IsSequenceEqualTo([4UL]);
		await Assert.That(WriteKeyEpochs(peers.Server)).IsSequenceEqualTo([4UL]);
		await AssertRoundTripAsync(peers);
		await Assert.That(StreamReadKeys(peers.Server).NextSequence).IsEqualTo(1UL);
		await Assert.That(StreamReadKeys(peers.Client).NextSequence).IsEqualTo(1UL);
	}

	[Test]
	[RunsTls]
	public async Task KeyUpdatesOverTls_OutnumberTheMessageSeqOfDtls()
	{
		using ProtocolPeers peers = Connect(TestProtocol.Tls13);
		int sent = 0;

		// More KeyUpdates than the 16 bits of a DTLS message_seq number (RFC 9147, Section 5.2), each followed by application data, as a receiver ends a connection over which KeyUpdates come without end.
		// The TLS handshake header carries no message_seq (RFC 9846, Section 4), so nothing numbers them.
		for (; sent <= ushort.MaxValue; ++sent)
		{
			peers.Client.Core.UpdateKeys();
			_ = peers.Read(peers.Server, [.. peers.Drain(peers.Client).SelectMany(static bytes => bytes), .. peers.Client.WriteRecord("x"u8)]);
		}

		await Assert.That(sent).IsEqualTo(ushort.MaxValue + 1);
		await Assert.That(ApplicationWriteKeys(peers.Client).Epoch).IsEqualTo(3UL + (ulong)sent);
		await Assert.That(StreamReadKeys(peers.Server).Epoch).IsEqualTo(3UL + (ulong)sent);
		await AssertRoundTripAsync(peers);
	}

	[Test]
	public async Task AfterItsCloseNotify_ASessionSendsNothingMore()
	{
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13);
		using DtlsEngine server = ServerEngine();
		new SessionPump(client, server).Handshake();
		server.Shutdown(new byte[256], out _);

		// The client, before the close_notify reaches it, asks for new keys.
		client.Core.UpdateKeys(requestPeerUpdate: true);
		SessionPump.Receive(server, SessionPump.Drain(client));

		// RFC 9846, Section 6.1: after its close_notify the server sends no more messages, neither an ACK nor a KeyUpdate of its own.
		await Assert.That(server.HasPendingOutput).IsFalse();
		await Assert.That(server.GetNextTimeout()).IsNull();
	}

	[Test]
	[Covers("9846-6.1-6")]
	public async Task UpdateRequestThatTheCloseNotifyOvertook_GetsNoKeyUpdateOverDtls()
	{
		ManualTimeProvider time = new();
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { TimeProvider = time });
		using DtlsEngine server = ServerEngine(options: new DtlsEngineOptions { TimeProvider = time });
		new SessionPump(client, server) { Time = time }.Handshake();
		List<(HandshakeType Type, byte[] Body)> sent = HandshakeEdits.RecordMessages(server);

		// The client updates its keys and asks the server to update its own, then sends close_notify, which overtakes the KeyUpdate on the way.
		client.Core.UpdateKeys(requestPeerUpdate: true);
		List<byte[]> keyUpdate = SessionPump.Drain(client);
		byte[] closeNotify = new byte[256];
		client.Shutdown(closeNotify, out int written);
		SessionPump.Receive(server, [closeNotify[..written]]);
		SessionPump.Receive(server, keyUpdate);
		time.Advance(server.Core.AckTimeout ?? throw new InvalidOperationException("No ACK is scheduled."));
		server.HandleTimeout();

		// Its earlier record number lets the server process the delayed KeyUpdate after close_notify (RFC 9147, Section 5.10).
		// The server acknowledges it and installs the client's new keys, but keeps its write keys because it can no longer receive the ACK for its own update (Section 8).
		await Assert.That(SessionPump.Drain(server)).HasSingleItem();
		await Assert.That(sent).IsEmpty();
		await Assert.That(ApplicationWriteKeys(server).Epoch).IsEqualTo(3UL);
		await Assert.That(SessionPump.Read(client, server.WriteRecord("still open"u8))).IsSequenceEqualTo("still open"u8.ToArray());
	}

	[Test]
	[RunsTls]
	[Covers("9325-4.4-1")]
	[Covers("9846-4.7.3-2")]
	[Covers("9846-5.5-1")]
	[Covers("9846-6.1-6")]
	public async Task KeysOverTls_StillChangeAfterThePeersCloseNotify_AndThePeerReadsUnderTheNewOnes()
	{
		using ProtocolPeers peers = Connect(TestProtocol.Tls13);
		List<(HandshakeType Type, byte[] Body)> sent = HandshakeEdits.RecordMessages(peers.Server);
		(TlsEngineStatus closed, _) = peers.Receive(peers.Server, peers.Client.Shutdown());
		// The next record reaches half the server's write-key limit.
		// TLS numbers its records implicitly (RFC 5246, Section 6.1), so the client's read keys move on with them.
		RecordProtection keys = ApplicationWriteKeys(peers.Server);
		keys.NextSequence = keys.SequenceLimit / 2 - 1;
		StreamReadKeys(peers.Client).NextSequence = keys.NextSequence;
		byte[] reachesHalf = peers.Server.WriteRecord("reaches half"u8);
		List<byte[]> keyUpdate = peers.Drain(peers.Server);
		// The old keys, moved on to their last record, which only an alert takes: a write under them would end the connection with KeyUsageLimitReached.
		keys.NextSequence = keys.SequenceLimit - 1;
		byte[] afterUpdate = peers.Server.WriteRecord("new keys"u8);
		byte[] read = peers.Read(peers.Client, reachesHalf);
		byte[] readAfterUpdate = peers.Read(peers.Client, [.. keyUpdate.SelectMany(static bytes => bytes), .. afterUpdate]);

		// RFC 9846, Section 6.1: the peer's close_notify closes only its write side, so the server goes on writing, and updates its keys halfway to their limit (RFC 9325, Section 4.4; RFC 9846, Section 5.5) as before, with update_not_requested, as the client can send nothing more.
		// TLS awaits no acknowledgement, so the next record goes under the new keys, which the client, which still reads, opens.
		await Assert.That(closed).IsEqualTo(TlsEngineStatus.Closed);
		await Assert.That(ConformanceHandshake.TlsRecords(keyUpdate).Select(static record => record.Type)).IsSequenceEqualTo([ContentType.ApplicationData]);
		await Assert.That(Convert.ToHexString(HandshakeEdits.Single(sent, HandshakeType.KeyUpdate))).IsEqualTo("00");
		await Assert.That((ApplicationWriteKeys(peers.Server).Epoch, StreamReadKeys(peers.Client).Epoch)).IsEqualTo((4UL, 4UL));
		await Assert.That(WriteKeyEpochs(peers.Server)).IsSequenceEqualTo([4UL]);
		await Assert.That(read).IsSequenceEqualTo("reaches half"u8.ToArray());
		await Assert.That(readAfterUpdate).IsSequenceEqualTo("new keys"u8.ToArray());
		await Assert.That(peers.Drain(peers.Client)).IsEmpty();
	}

	[Test]
	[RunsTls]
	[Covers("9846-4.7.3-2")]
	[Covers("9846-6.1-6")]
	public async Task KeyUpdateOverTls_AfterThePeersCloseNotify_AsksThePeerForNoUpdate()
	{
		using ProtocolPeers peers = Connect(TestProtocol.Tls13);
		List<(HandshakeType Type, byte[] Body)> sent = HandshakeEdits.RecordMessages(peers.Server);
		peers.Receive(peers.Server, peers.Client.Shutdown());

		// The server asks the client to update its keys too, after the client closed its write side.
		bool updated = peers.Server.UpdateKeys(requestPeerUpdate: true);
		List<byte[]> keyUpdate = peers.Drain(peers.Server);
		byte[] read = peers.Read(peers.Client, [.. keyUpdate.SelectMany(static bytes => bytes), .. peers.Server.WriteRecord("new keys"u8)]);

		// RFC 9846, Section 6.1: a peer that sent close_notify sends nothing more, so it could not answer update_requested; the KeyUpdate goes out as update_not_requested, and the server writes under its new keys.
		await Assert.That(updated).IsTrue();
		await Assert.That(Convert.ToHexString(HandshakeEdits.Single(sent, HandshakeType.KeyUpdate))).IsEqualTo("00");
		await Assert.That(ApplicationWriteKeys(peers.Server).Epoch).IsEqualTo(4UL);
		await Assert.That(read).IsSequenceEqualTo("new keys"u8.ToArray());
		await Assert.That(peers.Drain(peers.Client)).IsEmpty();
	}

	[Test]
	[RunsTls]
	[Covers("9846-4.7.3-5")]
	public async Task RequestsOverTls_InARowWithNoApplicationData_AreEachAnswered()
	{
		using ProtocolPeers peers = Connect(TestProtocol.Tls13);
		List<(HandshakeType Type, byte[] Body)> sent = HandshakeEdits.RecordMessages(peers.Server);
		// The library asks again only once the peer updated its keys, so the filter plays a client that does not wait (RFC 9846, Section 4.7.3).
		peers.Client.Core.OutgoingMessageFilter = static (type, body) => type is HandshakeType.KeyUpdate ? [1] : body;
		List<byte[]> requests = [];
		for (int i = 0; i < 5; ++i)
		{
			peers.Client.UpdateKeys();
			requests.AddRange(peers.Drain(peers.Client));
		}

		// The server reads each request on its own, and what it sends goes out after each read.
		List<byte[]> answers = [];
		foreach (byte[] request in requests)
		{
			answers.AddRange(peers.DeliverTo(peers.Server, [request]));
		}

		peers.DeliverTo(peers.Client, answers);

		// RFC 9846, Section 4.7.3: a request that comes once the answer to the one before went out may follow that answer, so the server answers each with a KeyUpdate of update_not_requested, even with no application data between them, and the client reads under each generation in turn.
		await Assert.That(KeyUpdates(sent)).IsSequenceEqualTo(new byte[5]);
		await Assert.That((ApplicationWriteKeys(peers.Client).Epoch, StreamReadKeys(peers.Server).Epoch)).IsEqualTo((8UL, 8UL));
		await Assert.That((ApplicationWriteKeys(peers.Server).Epoch, StreamReadKeys(peers.Client).Epoch)).IsEqualTo((8UL, 8UL));
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[RunsTls]
	[Covers("9846-4.7.3-5")]
	[Arguments(false)]
	[Arguments(true)]
	public async Task RequestsOverTls_ThatComeWhileTheAnswerWaitsToGoOut_ShareIt(bool readSeparately)
	{
		using ProtocolPeers peers = Connect(TestProtocol.Tls13);
		List<(HandshakeType Type, byte[] Body)> sent = HandshakeEdits.RecordMessages(peers.Server);
		// The library asks again only once the peer updated its keys, so the filter plays a client that does not wait (RFC 9846, Section 4.7.3).
		peers.Client.Core.OutgoingMessageFilter = static (type, body) => type is HandshakeType.KeyUpdate ? [1] : body;
		List<byte[]> requests = [];
		for (int i = 0; i < 5; ++i)
		{
			peers.Client.UpdateKeys();
			requests.AddRange(peers.Drain(peers.Client));
		}

		// The server reads the five requests in one go, or each on its own, and sends nothing before the last, as for a peer that does not read.
		foreach (byte[] request in readSeparately ? requests : [[.. requests.SelectMany(static bytes => bytes)]])
		{
			peers.Receive(peers.Server, request);
		}

		List<byte[]> answer = peers.Drain(peers.Server);
		// One more request once the answer went out, which gets one of its own.
		peers.Client.UpdateKeys();
		List<byte[]> next = peers.DeliverTo(peers.Server, peers.Drain(peers.Client));
		peers.DeliverTo(peers.Client, [.. answer, .. next]);

		// RFC 9846, Section 4.7.3: the KeyUpdate that answers the first request reaches the client after the four that came before it went out, and before the server's next application data, so it answers them too, as the section has a receiver that stays silent answer several requests with a single update.
		await Assert.That(KeyUpdates(sent)).IsSequenceEqualTo(new byte[2]);
		await Assert.That(ConformanceHandshake.TlsRecords(answer)).HasSingleItem();
		await Assert.That((ApplicationWriteKeys(peers.Client).Epoch, StreamReadKeys(peers.Server).Epoch)).IsEqualTo((9UL, 9UL));
		await Assert.That((ApplicationWriteKeys(peers.Server).Epoch, StreamReadKeys(peers.Client).Epoch)).IsEqualTo((5UL, 5UL));
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("9846-4.7.3-5")]
	[Arguments(TestProtocol.Tls13, false)]
	[Arguments(TestProtocol.Tls13, true)]
	[Arguments(TestProtocol.Dtls13, false)]
	[Arguments(TestProtocol.Dtls13, true)]
	public async Task RequestThatFollowsTheAnswer_GetsAnAnswerOfItsOwn(TestProtocol protocol, bool applicationDataBetween)
	{
		using ProtocolPeers peers = Connect(protocol);
		List<(HandshakeType Type, byte[] Body)> sent = HandshakeEdits.RecordMessages(peers.Server);

		// The client asks again only once the server's answer has reached it, as RFC 9846, Section 4.7.3 has a requester wait for a KeyUpdate of the peer.
		peers.Client.UpdateKeys(requestPeerUpdate: true);
		List<byte[]> answer = peers.DeliverTo(peers.Server, peers.Drain(peers.Client));
		Acknowledge(peers, peers.Client);
		peers.DeliverTo(peers.Client, answer);
		await Assert.That(KeyUpdates(sent)).IsSequenceEqualTo([(byte)0]);
		if (applicationDataBetween)
		{
			await Assert.That(peers.Read(peers.Client, peers.Server.WriteRecord("after the answer"u8))).IsSequenceEqualTo("after the answer"u8.ToArray());
		}

		// Over DTLS the client's ACK of the first answer comes after its second request, and the second answer waits for it (RFC 9147, Section 8).
		peers.Client.UpdateKeys(requestPeerUpdate: true);
		answer = peers.DeliverTo(peers.Server, peers.Drain(peers.Client));
		Acknowledge(peers, peers.Client);
		Acknowledge(peers, peers.Server);
		peers.DeliverTo(peers.Client, [.. answer, .. peers.Drain(peers.Server)]);
		Acknowledge(peers, peers.Server);

		// Whether the server wrote application data in between or stayed silent, the second request gets a KeyUpdate of its own.
		await Assert.That(KeyUpdates(sent)).IsSequenceEqualTo(new byte[2]);
		await Assert.That((ApplicationWriteKeys(peers.Client).Epoch, ApplicationWriteKeys(peers.Server).Epoch)).IsEqualTo((5UL, 5UL));
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[RunsTls]
	[Covers("9846-4.7.3-5")]
	public async Task RequestOverTls_AfterAnUnrequestedKeyUpdate_GetsAnAnswerOfItsOwn()
	{
		using ProtocolPeers peers = Connect(TestProtocol.Tls13);
		List<(HandshakeType Type, byte[] Body)> sent = HandshakeEdits.RecordMessages(peers.Server);

		peers.Client.Core.UpdateKeys(requestPeerUpdate: true);
		peers.DeliverTo(peers.Client, peers.DeliverTo(peers.Server, peers.Drain(peers.Client)));
		// The server updates its keys of its own accord, which answers no request, with no application data before or after.
		peers.Server.Core.UpdateKeys();
		peers.DeliverTo(peers.Client, peers.Drain(peers.Server));
		peers.Client.Core.UpdateKeys(requestPeerUpdate: true);
		peers.DeliverTo(peers.Client, peers.DeliverTo(peers.Server, peers.Drain(peers.Client)));

		// A KeyUpdate of the server's own accord answers no request, so the request that follows it gets one more, as over DTLS.
		await Assert.That(KeyUpdates(sent)).IsSequenceEqualTo(new byte[3]);
		await Assert.That((ApplicationWriteKeys(peers.Server).Epoch, StreamReadKeys(peers.Client).Epoch)).IsEqualTo((6UL, 6UL));
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[RunsTls]
	[Covers("9846-4.7.3-5")]
	public async Task UpdateKeys_ThatWaitsToGoOut_HoldsBackNoAnswerToThePeer()
	{
		using ProtocolPeers peers = Connect(TestProtocol.Tls13);
		List<(HandshakeType Type, byte[] Body)> sent = HandshakeEdits.RecordMessages(peers.Client);

		// Both sides ask, and the server's request reaches the client while its own waits to go out.
		peers.Client.UpdateKeys(requestPeerUpdate: true);
		peers.Server.UpdateKeys(requestPeerUpdate: true);
		List<byte[]> fromClient = peers.DeliverTo(peers.Client, peers.Drain(peers.Server));
		peers.DeliverTo(peers.Client, peers.DeliverTo(peers.Server, fromClient));

		// RFC 9846, Section 4.7.3: the client's own request answers nothing, so its answer follows it, and "each side increments by two generations".
		await Assert.That(KeyUpdates(sent)).IsSequenceEqualTo([(byte)1, (byte)0]);
		await Assert.That((ApplicationWriteKeys(peers.Client).Epoch, ApplicationWriteKeys(peers.Server).Epoch)).IsEqualTo((5UL, 5UL));
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[RunsTls]
	[Arguments(false)]
	[Arguments(true)]
	public async Task AnswersToOurRequests_AreNotKeyUpdatesInARow(bool requestsCrossOtherKeyUpdates)
	{
		using ProtocolPeers peers = Connect(TestProtocol.Tls13);
		List<byte[]> onTheWay = [];

		// The client asks for new keys with each of its messages, so that the server's answers come with no application data between them.
		for (int round = 0; round < 40; ++round)
		{
			if (requestsCrossOtherKeyUpdates)
			{
				// A KeyUpdate that the server sends of its own accord answers nothing, but lets the client ask again (RFC 9846, Section 4.7.3) while its last request is still on its way.
				peers.Server.UpdateKeys();
				_ = peers.Read(peers.Client, [.. peers.Drain(peers.Server).SelectMany(static bytes => bytes), .. peers.Server.WriteRecord("x"u8)]);
			}

			peers.Client.UpdateKeys(requestPeerUpdate: true);
			onTheWay.Add([.. peers.Drain(peers.Client).SelectMany(static bytes => bytes), .. peers.Client.WriteRecord("x"u8)]);
			if (!requestsCrossOtherKeyUpdates)
			{
				DeliverRequests();
			}
		}

		DeliverRequests();

		await Assert.That((ApplicationWriteKeys(peers.Client).Epoch, ApplicationWriteKeys(peers.Server).Epoch)).IsEqualTo((43UL, requestsCrossOtherKeyUpdates ? 83UL : 43UL));
		await AssertRoundTripAsync(peers);

		void DeliverRequests()
		{
			foreach (byte[] request in onTheWay)
			{
				peers.DeliverTo(peers.Client, peers.DeliverTo(peers.Server, [request]));
			}

			onTheWay.Clear();
		}
	}

	[Test]
	[RunsTls]
	[Arguments("nothing")]
	[Arguments("answers")]
	[Arguments("empty records")]
	public async Task KeyUpdatesThatNobodyAskedFor_EndTheSessionAtThe33rd(string between)
	{
		using ProtocolPeers peers = Connect(TestProtocol.Tls13);
		for (int i = 0; i < 3; ++i)
		{
			// KeyUpdates of the client that ask for none excuse none.
			peers.Client.UpdateKeys();
			peers.DeliverTo(peers.Server, [.. peers.Drain(peers.Client), peers.Client.WriteRecord("x"u8)]);
		}

		TlsException? failure = null;
		int unasked = 0;
		while (failure is null && unasked < 100)
		{
			if (between is "answers")
			{
				peers.Client.UpdateKeys(requestPeerUpdate: true);
				peers.DeliverTo(peers.Client, peers.DeliverTo(peers.Server, [.. peers.Drain(peers.Client), peers.Client.WriteRecord("x"u8)]));
			}

			peers.Server.UpdateKeys();
			++unasked;
			List<byte[]> keyUpdate = peers.Drain(peers.Server);
			if (between is "empty records")
			{
				keyUpdate.Add(peers.Server.WriteRecord([]));
			}

			failure = ProtocolTransports.Capture(() => peers.DeliverTo(peers.Client, keyUpdate)) as TlsException;
		}

		// Each request of the client excuses the one KeyUpdate that answers it, and a record without data starts no new count.
		await Assert.That(unasked).IsEqualTo(33);
		await Assert.That(failure?.Alert).IsEqualTo(TlsAlertDescription.UnexpectedMessage);
	}

	[Test]
	[Covers("9147-4.5.3-1")]
	[Covers("9846-5.5-1")]
	public async Task KeysOverDtls_DoNotChangeAfterThePeersCloseNotify_AndCloseTheConnectionAtTheirLimit()
	{
		using ProtocolPeers peers = Connect(TestProtocol.Dtls13);
		List<(HandshakeType Type, byte[] Body)> sent = HandshakeEdits.RecordMessages(peers.Server);
		(TlsEngineStatus closed, _) = peers.Receive(peers.Server, peers.Client.Shutdown());
		// The server's write keys move to just below half their limit, then to their last two records.
		RecordProtection keys = ApplicationWriteKeys(peers.Server);
		ulong limit = keys.SequenceLimit;
		keys.NextSequence = limit / 2 - 1;
		peers.Server.WriteRecord("reaches half"u8);
		List<byte[]> afterHalf = peers.Drain(peers.Server);
		keys.NextSequence = limit - 2;
		peers.Server.WriteRecord("last"u8);
		TlsException? failure = await Assert.That(() => peers.Server.WriteRecord("one too many"u8)).Throws<TlsException>();
		List<byte[]> closing = peers.Drain(peers.Server);

		// A DTLS KeyUpdate waits for the peer's ACK (RFC 9147, Section 8), which a peer that sent close_notify sends no more (RFC 9846, Section 6.1), so none starts, and the keys close the connection at their limit with close_notify in the last record they protect (RFC 9846, Section 5.5).
		await Assert.That(closed).IsEqualTo(TlsEngineStatus.Closed);
		await Assert.That(afterHalf).IsEmpty();
		await Assert.That(sent).DoesNotContain(static message => message.Type is HandshakeType.KeyUpdate);
		await Assert.That(failure?.Error).IsEqualTo(TlsError.KeyUsageLimitReached);
		await Assert.That(closing).HasSingleItem();
	}

	[Test]
	[Covers("9147-4.5.3-2")]
	[Covers("9846-5.5-1")]
	public async Task PathChallenge_ThatTakesTheKeysToHalfTheirRecords_StartsAKeyUpdate()
	{
		ManualTimeProvider time = new();
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { TimeProvider = time });
		using DtlsEngine server = ServerEngine(options: new DtlsEngineOptions { ConnectionId = new byte[4], TimeProvider = time });
		new SessionPump(client, server) { Time = time }.Handshake();
		// The next record reaches half the server's write-key limit.
		RecordProtection keys = ApplicationWriteKeys(server);
		ulong half = keys.SequenceLimit / 2;
		keys.NextSequence = half - 1;
		List<(HandshakeType Type, byte[] Body)> sent = HandshakeEdits.RecordMessages(server);

		TlsEngineStatus status = server.WritePathChallenge(new byte[256], out _);
		(ulong Epoch, ulong Sequence)[] update = server.Core.GetUnacknowledgedRecords(FlightCategory.KeyUpdate);

		// RFC 9147, Section 4.5.3: a KeyUpdate starts before the limit, whatever record took the keys to half their records, here a path_challenge rather than application data, and goes in the record after it.
		await Assert.That(status).IsEqualTo(TlsEngineStatus.Complete);
		await Assert.That(sent.Select(static message => message.Type)).IsSequenceEqualTo([HandshakeType.KeyUpdate]);
		await Assert.That(update).IsSequenceEqualTo([(3UL, half)]);
	}

	[Test]
	[Covers("9147-4.5.3-2")]
	[Covers("9846-5.5-1")]
	public async Task PathResponse_ThatTakesTheKeysToHalfTheirRecords_IsFollowedByAKeyUpdate()
	{
		ManualTimeProvider time = new();
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { TimeProvider = time });
		using DtlsEngine server = ServerEngine(options: new DtlsEngineOptions { ConnectionId = new byte[4], TimeProvider = time });
		new SessionPump(client, server) { Time = time }.Handshake();
		RecordProtection keys = ApplicationWriteKeys(server);
		ulong half = keys.SequenceLimit / 2;
		keys.NextSequence = half - 1;
		byte[] challenge = new byte[256];
		client.WritePathChallenge(challenge, out int written);

		server.Read(challenge.AsSpan(0, written), new byte[64], out _, out _);
		List<(QueuedDatagram Queued, bool PathAnswer)> throughAnswer = server.Core.TakeOutputThroughPathAnswers();
		List<byte[]> rest = SessionPump.Drain(server);
		(ulong Epoch, ulong Sequence)[] update = server.Core.GetUnacknowledgedRecords(FlightCategory.KeyUpdate);

		// The answer to a peer's challenge takes the keys to half their records too, and the KeyUpdate goes after it, in a datagram of its own, rather than ahead of the record that brought it about.
		await Assert.That(server.PathChallenged).IsTrue();
		await Assert.That(throughAnswer.Select(static queued => queued.PathAnswer)).IsSequenceEqualTo([true]);
		await Assert.That(rest).HasSingleItem();
		await Assert.That(update).IsSequenceEqualTo([(3UL, half)]);
	}

	[Test]
	[Covers("9147-4.5.3-2")]
	[Covers("9846-5.5-1")]
	public async Task FlightThatTakesTheKeysToHalfTheirRecords_IsFollowedByAKeyUpdateOverDtls()
	{
		ManualTimeProvider time = new();
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { TimeProvider = time });
		using DtlsEngine server = ServerEngine(options: new DtlsEngineOptions { TimeProvider = time });
		new SessionPump(client, server) { Time = time }.Handshake();
		RecordProtection keys = ApplicationWriteKeys(server);
		ulong half = keys.SequenceLimit / 2;
		keys.NextSequence = half - 2;
		List<(HandshakeType Type, byte[] Body)> sent = HandshakeEdits.RecordMessages(server);

		// A NewSessionTicket of three records in datagrams of 1200 bytes, the second of which takes the keys to half their records.
		server.Core.SendPostHandshakeMessage(HandshakeType.NewSessionTicket, new byte[3000]);
		IEnumerable<ulong> ticket = server.Core.GetUnacknowledgedRecords(FlightCategory.NewSessionTicket).Select(static record => record.Sequence);
		IEnumerable<ulong> update = server.Core.GetUnacknowledgedRecords(FlightCategory.KeyUpdate).Select(static record => record.Sequence);

		// The KeyUpdate starts once the flight has gone out whole, rather than between its records, so that it follows every record of the flight.
		await Assert.That(sent.Select(static message => message.Type)).IsSequenceEqualTo([HandshakeType.NewSessionTicket, HandshakeType.KeyUpdate]);
		await Assert.That(ticket).IsSequenceEqualTo([half - 2, half - 1, half]);
		await Assert.That(update).IsSequenceEqualTo([half + 1]);
	}

	[Test]
	[RunsTls]
	[Covers("9325-4.4-1")]
	[Covers("9846-5.3-2")]
	[Covers("9846-5.5-1")]
	public async Task FlightThatTakesTheKeysToHalfTheirRecords_IsFollowedByAKeyUpdateOverTls()
	{
		using ProtocolPeers peers = Connect(TestProtocol.Tls13);
		List<(HandshakeType Type, byte[] Body)> sent = HandshakeEdits.RecordMessages(peers.Server);
		// The server's write keys, moved on to just before half their records, and the client's read keys with them, as TLS numbers its records implicitly (RFC 5246, Section 6.1).
		RecordProtection keys = ApplicationWriteKeys(peers.Server);
		keys.NextSequence = keys.SequenceLimit / 2 - 2;
		StreamReadKeys(peers.Client).NextSequence = keys.NextSequence;
		// A NewSessionTicket with a ticket of 40000 bytes, which goes out in three records, the second of which takes the keys to half their records.
		byte[] ticket = new byte[4 + 4 + 1 + 2 + 40000 + 2];
		BinaryPrimitives.WriteUInt32BigEndian(ticket, 3600);
		BinaryPrimitives.WriteUInt16BigEndian(ticket.AsSpan(9), 40000);

		peers.Server.Core.SendPostHandshakeMessage(HandshakeType.NewSessionTicket, ticket);
		List<byte[]> flight = peers.Drain(peers.Server);
		byte[] afterUpdate = peers.Server.WriteRecord("new keys"u8);
		byte[] read = peers.Read(peers.Client, [.. flight.SelectMany(static bytes => bytes), .. afterUpdate]);

		// The KeyUpdate goes after the last record of the ticket, rather than between its records, and the keys change with it, so the client reads the ticket whole, then the KeyUpdate, and opens what follows under the new keys.
		// RFC 9846, Section 5.3: the sender rekeys rather than let its sequence number wrap, at half a record limit far below 2^64.
		await Assert.That(sent.Select(static message => message.Type)).IsSequenceEqualTo([HandshakeType.NewSessionTicket, HandshakeType.KeyUpdate]);
		await Assert.That(ConformanceHandshake.TlsRecords(flight)).Count().IsEqualTo(4);
		await Assert.That((ApplicationWriteKeys(peers.Server).Epoch, StreamReadKeys(peers.Client).Epoch)).IsEqualTo((4UL, 4UL));
		await Assert.That(read).IsSequenceEqualTo("new keys"u8.ToArray());
	}

	[Test]
	public async Task SecondKeyUpdateInOneEpoch_EndsTheSessionWithUnexpectedMessage()
	{
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13);
		using DtlsEngine server = ServerEngine();
		new SessionPump(client, server).Handshake();

		// Two KeyUpdates under the same keys, as a peer that did not wait for the first one's ACK sends them.
		client.Core.SendPostHandshakeMessage(HandshakeType.KeyUpdate, [0]);
		client.Core.SendPostHandshakeMessage(HandshakeType.KeyUpdate, [0]);

		// RFC 9147, Section 8: no new KeyUpdate goes out until the previous one is acknowledged.
		TlsException? failure = await Assert.That(() => SessionPump.Receive(server, SessionPump.Drain(client))).Throws<TlsException>();
		await Assert.That(failure?.Alert).IsEqualTo(TlsAlertDescription.UnexpectedMessage);
	}

	[Test]
	[Covers("9147-8-2")]
	public async Task KeyUpdate_HasItsKeysWaitForTheFlightsSentBeforeIt()
	{
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		ManualTimeProvider time = new();
		using DtlsEngine client = ClientEngine(ClientOptionsWithCertificate(clientCertificate, DtlsProtocols.Dtls13), new DtlsEngineOptions { TimeProvider = time });
		using DtlsEngine server = ServerEngine(ServerOptionsTrusting(clientCertificate, required: false), new DtlsEngineOptions { TimeProvider = time });
		SessionPump pump = new(client, server) { Time = time };
		pump.Handshake();

		AnswerACertificateRequestWhoseAckIsLost(client, server);

		// Then the client updates its keys, and an ACK of the KeyUpdate alone arrives, as from a peer that lists each record once.
		client.Core.UpdateKeys();
		List<byte[]> keyUpdate = SessionPump.Drain(client);
		SessionPump.Receive(client, [server.Core.ProtectRecord(ContentType.Ack, TrafficKeys.Ack(client.Core.GetUnacknowledgedRecords(FlightCategory.KeyUpdate)))]);
		int whileTheAnswerIsUnacknowledged = WriteEpoch(client.WriteRecord("c"u8));

		// The server's own ACK of the KeyUpdate lists the answer again.
		SessionPump.Receive(server, keyUpdate);
		pump.Exchange();
		int afterwards = WriteEpoch(client.WriteRecord("c"u8));

		// draft-ietf-tls-rfc9147bis-02, Section 8 (erratum 8047 to RFC 9147): the new keys wait for "the KeyUpdate and all preceding messages".
		await Assert.That(whileTheAnswerIsUnacknowledged).IsEqualTo(3);
		await Assert.That(afterwards).IsEqualTo(0);
		await AssertRoundTripAsync(client, server);
	}

	[Test]
	public async Task PostHandshakeMessage_AfterAKeyUpdate_WaitsForItsKeys()
	{
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		ManualTimeProvider time = new();
		using DtlsEngine client = ClientEngine(ClientOptionsWithCertificate(clientCertificate, DtlsProtocols.Dtls13), new DtlsEngineOptions { TimeProvider = time });
		using DtlsEngine server = ServerEngine(ServerOptionsTrusting(clientCertificate, required: false), new DtlsEngineOptions { TimeProvider = time });
		SessionPump pump = new(client, server) { Time = time };
		pump.Handshake();

		server.Core.UpdateKeys();
		server.RequestClientCertificate();
		List<byte[]> keyUpdate = SessionPump.Drain(server);
		SessionPump.Receive(client, keyUpdate);
		time.Advance(client.Core.AckTimeout ?? throw new InvalidOperationException("No ACK is scheduled."));
		client.HandleTimeout();
		SessionPump.Receive(server, SessionPump.Drain(client));
		List<byte[]> request = SessionPump.Drain(server);
		SessionPump.Receive(client, request);
		pump.Exchange();

		// draft-ietf-tls-rfc9147bis-02, Section 8: no post-handshake message follows a KeyUpdate in its epoch, so the CertificateRequest goes out once the KeyUpdate is acknowledged, under the new keys.
		await Assert.That(keyUpdate).HasSingleItem();
		await Assert.That(request).HasSingleItem();
		await Assert.That(WriteEpoch(request[0])).IsEqualTo(0);
		await Assert.That(server.GetRemoteCertificate()?.Thumbprint).IsEqualTo(clientCertificate.Thumbprint);
		await AssertRoundTripAsync(client, server);
	}

	[Test]
	[Arguments(false)]
	[Arguments(true)]
	public async Task MessageAfterAKeyUpdateInItsEpoch_EndsTheSessionWithUnexpectedMessage(bool arrivesFirst)
	{
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13);
		using DtlsEngine server = ServerEngine();
		new SessionPump(client, server).Handshake();

		// A NewSessionTicket under the old keys after a KeyUpdate, as a peer sends it that does not wait for the new keys; reordering may have it arrive first, when it waits for the KeyUpdate in the reassembler.
		server.Core.UpdateKeys();
		server.Core.SendPostHandshakeMessage(HandshakeType.NewSessionTicket, new NewSessionTicketMessage { LifetimeSeconds = 60, Nonce = [1], Ticket = [1, 2, 3] }.Encode13());
		List<byte[]> datagrams = SessionPump.Drain(server);
		if (arrivesFirst)
		{
			datagrams.Reverse();
		}

		// draft-ietf-tls-rfc9147bis-02, Section 8: the receiver "MUST treat it as a protocol violation, send an "unexpected_message" alert, and terminate the connection".
		TlsException? failure = await Assert.That(() => SessionPump.Receive(client, datagrams)).Throws<TlsException>();
		await Assert.That(datagrams).Count().IsEqualTo(2);
		await Assert.That(failure?.Alert).IsEqualTo(TlsAlertDescription.UnexpectedMessage);
	}

	/// <summary>Has the client answer a CertificateRequest whose ACK is lost, so that the client's flight stays unacknowledged.</summary>
	private static void AnswerACertificateRequestWhoseAckIsLost(DtlsEngine client, DtlsEngine server)
	{
		server.RequestClientCertificate();
		SessionPump.Receive(client, SessionPump.Drain(server));
		SessionPump.Receive(server, SessionPump.Drain(client));
		SessionPump.Drain(server);
	}

	/// <summary>Hands <paramref name="sender" /> at once the ACK of all it sent, which its peer would put off to its ACK timer; TLS has none.</summary>
	private static void Acknowledge(ProtocolPeers peers, TlsEngineBase sender)
	{
		if (!peers.Protocol.IsStream)
		{
			TlsEngineBase receiver = sender == peers.Client ? peers.Server : peers.Client;
			peers.Receive(sender, receiver.Core.ProtectRecord(ContentType.Ack, TrafficKeys.Ack([.. Enum.GetValues<FlightCategory>().SelectMany(sender.Core.GetUnacknowledgedRecords)])));
		}
	}

	/// <summary>Each KeyUpdate carries exactly one request byte (RFC 9846, Section 4.7.3).</summary>
	private static byte[] KeyUpdates(List<(HandshakeType Type, byte[] Body)> sent)
	{
		return [.. sent.Where(static message => message.Type is HandshakeType.KeyUpdate).Select(static message => message.Body.Single())];
	}

	/// <summary>Has <paramref name="session" /> write a record of the request that <paramref name="request" /> names: a message, a path_challenge, or one for a new path.</summary>
	private static TlsEngineStatus WriteRecord(DtlsEngine session, string request, byte[] destination)
	{
		return request switch
		{
			nameof(DtlsEngine.Write) => session.Write("message"u8, destination, out _),
			nameof(DtlsEngine.WritePathChallenge) => session.WritePathChallenge(destination, out _),
			nameof(DtlsEngine.WriteNewPathChallenge) => session.WriteNewPathChallenge(destination, out _),
			_ => throw new ArgumentOutOfRangeException(nameof(request), request, null)
		};
	}

	/// <summary>The low two bits of the epoch in a DTLS 1.3 unified header: 3 for the first application keys, 0 after one update.</summary>
	internal static int WriteEpoch(byte[] datagram)
	{
		return datagram[0] & 0x03;
	}
}
