using Microsoft.Extensions.Logging;
using System.Net.Security;
using Tls.Engine;
using Tls.Protocol;
using Tls.Records;
using Tls.Tests.Conformance;
using TUnit.Assertions.Enums;
using static Tls.Tests.Conformance.ConformanceHandshake;

namespace Tls.Tests;

/// <summary>Records a faulty peer protects with valid keys, and records that belong elsewhere, in TLS and DTLS.</summary>
public class RecordValidationTests : DtlsTestBase
{
	[Test]
	[Covers("6347-4.1.2.7-3")]
	[Covers("9846-5.4-4")]
	[MatrixDataSource]
	public async Task EmptyHandshakeOrAlertRecord_EndsTheSessionWithUnexpectedMessage([Matrix(TestProtocol.Tls12, TestProtocol.Tls13, TestProtocol.Dtls12, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix(false, true)] bool alert)
	{
		using ProtocolPeers peers = Connect(protocol);
		byte[] record = peers.Client.Core.ProtectRecord(alert ? ContentType.Alert : ContentType.Handshake, []);

		// RFC 9846, Section 5.4.
		TlsException? failure = await Assert.That(() => peers.Receive(peers.Server, record)).Throws<TlsException>();
		await Assert.That(failure?.Alert).IsEqualTo(TlsAlertDescription.UnexpectedMessage);
	}

	[Test]
	[Covers("5246-6-2")]
	[Arguments((byte)ContentType.Ack, new byte[] { 0, 0 }, false, false)]
	[Arguments((byte)ContentType.Ack, new byte[] { 0, 0 }, true, false)]
	[Arguments((byte)ContentType.ChangeCipherSpec, new byte[] { 1 }, false, false)]
	[Arguments((byte)ContentType.ChangeCipherSpec, new byte[] { 1 }, true, false)]
	[Arguments((byte)ContentType.ChangeCipherSpec, new byte[] { 1 }, false, true)]
	[Arguments((byte)ContentType.ChangeCipherSpec, new byte[] { 1 }, true, true)]
	[Arguments((byte)ContentType.ChangeCipherSpec, new byte[] { 2 }, false, false)]
	public async Task Dtls12ProtectedAckOrChangeCipherSpec_EndsTheSessionWithUnexpectedMessage(byte type, byte[] payload, bool connectionId, bool toClient)
	{
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls12);
		using DtlsConfiguration serverContext = ServerContext();
		DtlsEngineOptions options = new() { ConnectionId = connectionId ? new byte[] { 1, 2, 3, 4 } : default };
		using DtlsEngine client = new(clientContext, options);
		using DtlsEngine server = new(serverContext, options);
		new SessionPump(client, server).Handshake();
		(DtlsEngine sender, DtlsEngine receiver) = toClient ? (server, client) : (client, server);
		// An empty ACK, a content type that only DTLS 1.3 defines (RFC 9147, Section 7), or a ChangeCipherSpec, which goes under the current keys, so that one under epoch 1 could only start a renegotiation, which neither side supports (RFC 5246, Section 7.1); in a record of its own, or inside tls12_cid (RFC 9146, Section 4).
		// A peer that sends one has the keys, so the record is no forgery to drop (RFC 6347, Section 4.1.2.7).
		byte[] record = sender.Core.ProtectRecord((ContentType)type, payload);

		// RFC 5246, Sections 6 and 7.2.2 require a fatal unexpected_message alert for an unexpected record type.
		TlsException? failure = await Assert.That(() => receiver.Read(record, new byte[64], out _, out _)).Throws<TlsException>();
		await Assert.That(record[0]).IsEqualTo(connectionId ? (byte)ContentType.Tls12Cid : type);
		await Assert.That(failure?.Alert).IsEqualTo(TlsAlertDescription.UnexpectedMessage);
		await Assert.That(receiver.HasPendingOutput).IsTrue();
	}

	[Test]
	[Covers("9147-4.5.2-1")]
	[Covers("9147-11-7")]
	[Covers("9846-5.2-2")]
	[Covers("9846-5.2-5")]
	[Covers("9846-5.4-7")]
	public async Task RecordWithMoreThan2To14BytesOfPlaintext_IsDropped()
	{
		(DtlsEngine client, DtlsEngine server) = Connect(DtlsProtocols.Dtls13);
		using (client)
		using (server)
		{
			byte[] record = client.Core.ProtectRecord(ContentType.ApplicationData, new byte[DtlsEngine.MaxPlaintextRecordSize + 1]);

			// RFC 9846, Section 5.4: a buffer of MaxPlaintextRecordSize bytes holds any valid record.
			TlsEngineStatus status = server.Read(record, new byte[DtlsEngine.MaxPlaintextRecordSize], out _, out _);

			await Assert.That(status).IsEqualTo(TlsEngineStatus.NeedMoreData);
		}
	}

	[Test]
	[Covers("9846-5.2-2")]
	[Covers("9846-5.2-5")]
	[Arguments(TestProtocol.Tls13)]
	public async Task TlsRecordOf13BeyondItsLimits_EndsTheConnectionWithRecordOverflow(TestProtocol protocol)
	{
		using ProtocolPeers peers = Connect(protocol);
		using ProtocolPeers other = Connect(protocol);
		// The most content a record carries, 2^14 bytes, which its TLSInnerPlaintext holds with the content type, and one byte more.
		byte[] longest = peers.Client.Core.ProtectRecord(ContentType.ApplicationData, new byte[StreamRecords.MaxPlaintextLength]);
		byte[] longer = peers.Client.Core.ProtectRecord(ContentType.ApplicationData, new byte[StreamRecords.MaxPlaintextLength + 1]);
		// The header of a record of 2^14 + 257 bytes, whatever they hold.
		int length = StreamRecords.MaxPlaintextLength + 257;
		byte[] header = [(byte)ContentType.ApplicationData, 3, 3, (byte)(length >> 8), (byte)length];

		int read = peers.Read(peers.Server, longest).Length;
		TlsAlertDescription? inner = Refusal(() => peers.Receive(peers.Server, longer));
		TlsAlertDescription? outer = Refusal(() => other.Receive(other.Server, header));

		// A TLSCiphertext length above 2^14 + 256 triggers record_overflow as soon as the header arrives (9846-5.2-2, 9846-5.2-5).
		// A record within that limit whose TLSInnerPlaintext exceeds 2^14 + 1 bytes gets record_overflow too (RFC 9846, Section 5.2).
		await Assert.That(read).IsEqualTo(StreamRecords.MaxPlaintextLength);
		await Assert.That(longer.Length - TlsRecord.HeaderLength).IsLessThanOrEqualTo(StreamRecords.MaxPlaintextLength + 256);
		await Assert.That(inner).IsEqualTo(TlsAlertDescription.RecordOverflow);
		await Assert.That(outer).IsEqualTo(TlsAlertDescription.RecordOverflow);
	}

	[Test]
	[Covers("5246-6.2.1-2")]
	[Covers("5246-6.2.3-1")]
	[Arguments(TestProtocol.Tls12)]
	public async Task TlsRecordOf12BeyondItsLimits_EndsTheConnectionWithRecordOverflow(TestProtocol protocol)
	{
		using ProtocolPeers peers = Connect(protocol);
		using ProtocolPeers other = Connect(protocol);
		// The longest record the client writes, and one that carries a byte more.
		byte[] longest = peers.Write(peers.Client, new byte[peers.Client.MaxApplicationDataSize]);
		byte[] longer = peers.Client.Core.ProtectRecord(ContentType.ApplicationData, new byte[StreamRecords.MaxPlaintextLength + 1]);
		// The header of a record of 2^14 + 2049 bytes, whatever they hold.
		int length = StreamRecords.MaxPlaintextLength + 2049;
		byte[] header = [(byte)ContentType.ApplicationData, 3, 3, (byte)(length >> 8), (byte)length];

		int read = peers.Read(peers.Server, longest).Length;
		TlsAlertDescription? plaintext = Refusal(() => peers.Receive(peers.Server, longer));
		TlsAlertDescription? ciphertext = Refusal(() => other.Receive(other.Server, header));

		// 5246-6.2.1-2: the plaintext of a record "MUST NOT exceed 2^14", nor its ciphertext 2^14 + 2048 bytes (5246-6.2.3-1): the client writes no more, and the server ends the connection with record_overflow (RFC 5246, Section 7.2.2) for a record that carries more, or whose header says it is longer, which shows before it arrives whole.
		await Assert.That(peers.Client.MaxApplicationDataSize).IsEqualTo(StreamRecords.MaxPlaintextLength);
		await Assert.That(longest.Length - TlsRecord.HeaderLength).IsLessThanOrEqualTo(StreamRecords.MaxPlaintextLength + 2048);
		await Assert.That(read).IsEqualTo(StreamRecords.MaxPlaintextLength);
		await Assert.That(plaintext).IsEqualTo(TlsAlertDescription.RecordOverflow);
		await Assert.That(ciphertext).IsEqualTo(TlsAlertDescription.RecordOverflow);
	}

	[Test]
	[Covers("5246-6.2.1-2")]
	[Covers("6347-4.1-C1")]
	public async Task Dtls12RecordWithMoreThan2To14BytesOfPlaintext_IsDiscardedBeforeItsAuthentication()
	{
		CapturingLoggerProvider serverLog = new();
		using ILoggerFactory serverFactory = serverLog.CreateFactory();
		using DtlsConfiguration serverContext = ServerContext(serverFactory);
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls12);
		using DtlsEngine server = new(serverContext);
		new SessionPump(client, server).Handshake();
		byte[] record = client.Core.ProtectRecord(ContentType.ApplicationData, new byte[DtlsEngine.MaxPlaintextRecordSize + 1]);

		TlsEngineStatus status = server.Read(record, new byte[DtlsEngine.MaxPlaintextRecordSize + 1], out _, out int written);

		// RFC 5246, Section 6.2.1: "The length MUST NOT exceed 2^14."
		// The record authenticates, but its length alone discards it, without the record_overflow alert that RFC 6347, Section 4.1.2.7 leaves out for invalid records.
		await Assert.That(status).IsEqualTo(TlsEngineStatus.NeedMoreData);
		await Assert.That(written).IsEqualTo(0);
		await Assert.That(server.HasPendingOutput).IsFalse();
		await Assert.That(DiscardReasons(serverLog)).IsEqualTo(nameof(RecordDiscardReason.TooLong));
		await AssertRoundTripAsync(client, server);
	}

	[Test]
	[Covers("5246-6.2.1-2")]
	[Covers("6347-4.1-C1")]
	public async Task UnprotectedRecordWithMoreThan2To14Bytes_IsDiscarded_AndTheHandshakeGoesOn()
	{
		CapturingLoggerProvider serverLog = new();
		using ILoggerFactory serverFactory = serverLog.CreateFactory();
		using DtlsConfiguration serverContext = ServerContext(serverFactory);
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls12);
		using DtlsEngine server = new(serverContext);
		byte[] record = client.Core.ProtectRecord(ContentType.Handshake, new byte[DtlsEngine.MaxPlaintextRecordSize + 1], 0);

		TlsEngineStatus status = server.Handshake(record, out int consumed);

		// RFC 5246, Section 6.2.1 and RFC 6347, Section 4.1: an epoch 0 record is no longer than 2^14 bytes either.
		// Discarded before its number is kept, it leaves the handshake as it was.
		await Assert.That(status).IsEqualTo(TlsEngineStatus.NeedMoreData);
		await Assert.That(consumed).IsEqualTo(record.Length);
		await Assert.That(server.HasPendingOutput).IsFalse();
		await Assert.That(DiscardReasons(serverLog)).IsEqualTo(nameof(RecordDiscardReason.TooLong));
		new SessionPump(client, server).Handshake();
		await AssertRoundTripAsync(client, server);
	}

	[Test]
	[Covers("9147-4.3-4")]
	[Covers("9147-4.5.2-1")]
	[Covers("9147-4-10")]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task RecordWithAnotherConnectionId_DiscardsTheRestOfTheDatagram(DtlsProtocols protocol)
	{
		byte[] serverId = [0x51, 0x52, 0x53, 0x54];
		using DtlsEngine client = ClientEngine(protocol);
		using DtlsEngine server = ServerEngine(options: new DtlsEngineOptions { ConnectionId = serverId });
		new SessionPump(client, server).Handshake();
		byte[] foreign = SessionPump.Write(client, "lost"u8);
		int idOffset = protocol is DtlsProtocols.Dtls13 ? 1 : 11;
		foreign[idOffset] ^= 0xff;
		byte[] datagram = [.. SessionPump.Write(client, "one"u8), .. foreign, .. SessionPump.Write(client, "two"u8)];
		byte[] message = new byte[64];

		server.Read(datagram, message, out int consumed, out int first);
		await Assert.That(message.AsMemory(0, first)).IsEquivalentTo("one"u8.ToArray(), EqualityComparer<byte>.Default, CollectionOrdering.Matching);

		// RFC 9147, Section 4: after a record of another association, the rest of the datagram is not processed.
		TlsEngineStatus rest = server.Read(datagram.AsSpan(consumed), message, out int restConsumed, out _);

		await Assert.That(rest).IsEqualTo(TlsEngineStatus.NeedMoreData);
		await Assert.That(restConsumed).IsEqualTo(datagram.Length - consumed);
	}

	[Test]
	[Covers("5246-6.2.1-2")]
	[Covers("5246-6.2.3-1")]
	[Covers("6347-4.1-C1")]
	[Covers("6347-4.1.1.1-4")]
	[Covers("9146-5-2")]
	[Covers("9147-4.4-4")]
	public async Task Dtls12RecordWithAConnectionId_CarriesAtMost16383Bytes()
	{
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls12);
		using DtlsConfiguration serverContext = ServerContext();
		DtlsEngineOptions options = new() { DatagramMtu = 65507, ConnectionId = new byte[] { 1, 2, 3, 4 } };
		using DtlsEngine client = new(clientContext, options);
		using DtlsEngine server = new(serverContext, options);
		new SessionPump(client, server).Handshake();

		// RFC 9146, Section 5: the DTLSInnerPlaintext, content type included, is at most 2^14 bytes.
		await Assert.That(client.MaxApplicationDataSize).IsEqualTo(DtlsEngine.MaxPlaintextRecordSize - 1);
	}

	[Test]
	[Covers("9846-6-1")]
	[Covers("9846-6.1-8")]
	[Arguments(TestProtocol.Tls12, true)]
	[Arguments(TestProtocol.Tls13, false)]
	[Arguments(TestProtocol.Dtls12, true)]
	[Arguments(TestProtocol.Dtls13, false)]
	public async Task CloseNotify_IsAnsweredIn12(TestProtocol protocol, bool answered)
	{
		using ProtocolPeers peers = Connect(protocol);
		byte[] closeNotify = peers.Client.Shutdown();

		(TlsEngineStatus status, byte[] data) = peers.Receive(peers.Server, closeNotify);
		List<byte[]> answer = peers.Drain(peers.Server);
		// The records of the answer: one to a datagram in DTLS, and in TLS on the bytes of the stream.
		int records = protocol.IsStream ? ConformanceHandshake.TlsRecords(answer).Count : answer.Count;

		// 9846-6-1: the receiver of close_notify "SHOULD indicate end-of-data to the application", which Read does with Closed.
		// RFC 5246, Section 7.2.1: 1.2 closes both ways; a peer of 1.3 may go on writing (RFC 9846, Section 6.1), and leaves its answer to the application (9846-6.1-8).
		await Assert.That(status).IsEqualTo(TlsEngineStatus.Closed);
		await Assert.That(data.Length).IsEqualTo(0);
		await Assert.That(records).IsEqualTo(answered ? 1 : 0);
		await Assert.That(answer.TrueForAll(sent => peers.Receive(peers.Client, sent).Status is TlsEngineStatus.Closed)).IsTrue();
	}

	[Test]
	[Covers("9147-5.10-4")]
	[Covers("9846-6.1-1")]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task RecordNumberedBeforeTheCloseNotify_IsStillRead(DtlsProtocols protocol)
	{
		(DtlsEngine client, DtlsEngine server) = Connect(protocol);
		using (client)
		using (server)
		{
			byte[] before = SessionPump.Write(client, "before"u8);
			byte[] closeNotify = new byte[64];
			client.Shutdown(closeNotify, out int written);
			byte[] after = client.Core.ProtectRecord(ContentType.ApplicationData, "after"u8);
			byte[] message = new byte[64];

			// The close_notify overtakes the record sent before it, and a record numbered after it follows.
			TlsEngineStatus closed = server.Read(closeNotify.AsSpan(0, written), message, out _, out _);
			TlsEngineStatus late = server.Read(before, message, out _, out int read);
			bool delivered = late is TlsEngineStatus.Complete && message.AsSpan(0, read).SequenceEqual("before"u8);
			TlsEngineStatus ignored = server.Read(after, message, out _, out _);

			// RFC 9147, Section 5.10: only data whose epoch and sequence number come after those of the closure alert is ignored.
			await Assert.That(closed).IsEqualTo(TlsEngineStatus.Closed);
			await Assert.That(delivered).IsTrue();
			await Assert.That(ignored).IsEqualTo(TlsEngineStatus.Closed);
		}
	}

	[Test]
	[Covers("9846-6.1-1")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	public async Task RecordsAfterTheCloseNotifyOfTls_AreIgnored(TestProtocol protocol)
	{
		using ProtocolPeers peers = Connect(protocol);
		byte[] before = peers.Write(peers.Client, "before"u8);
		byte[] closeNotify = peers.Client.Shutdown();
		// After the close_notify on the stream, application data under the client's keys, then a record that would not open.
		byte[] after = peers.Client.Core.ProtectRecord(ContentType.ApplicationData, "after"u8);
		byte[] forged = [(byte)ContentType.ApplicationData, 3, 3, 0, 32, .. new byte[32]];

		(TlsEngineStatus first, byte[] read) = peers.Receive(peers.Server, [.. before, .. closeNotify, .. after, .. forged]);
		(TlsEngineStatus closed, byte[] afterClosure) = peers.Receive(peers.Server, []);
		(TlsEngineStatus again, byte[] afterAgain) = peers.Receive(peers.Server, []);

		// 9846-6.1-1: "Any data received after a closure alert has been received MUST be ignored": TLS records come in order, so what the client sent before its close_notify is read, and what follows it is neither read nor opened, so it neither delivers data nor fails the connection.
		await Assert.That(first).IsEqualTo(TlsEngineStatus.Complete);
		await Assert.That(read).IsEquivalentTo("before"u8.ToArray(), EqualityComparer<byte>.Default, CollectionOrdering.Matching);
		await Assert.That(closed).IsEqualTo(TlsEngineStatus.Closed);
		await Assert.That(again).IsEqualTo(TlsEngineStatus.Closed);
		await Assert.That(afterClosure.Length + afterAgain.Length).IsEqualTo(0);
		await Assert.That(peers.Server.Core.IsFaulted).IsFalse();
	}

	[Test]
	[Covers("5246-7.2.2-4")]
	[Covers("5246-7.2.2-6")]
	[Covers("7925-6-6")]
	[Covers("9846-6.1-4")]
	[Covers("9846-6-7")]
	[Arguments(TestProtocol.Tls12, (byte)2, true)]
	[Arguments(TestProtocol.Tls12, (byte)1, false)]
	[Arguments(TestProtocol.Tls13, (byte)2, false)]
	[Arguments(TestProtocol.Dtls12, (byte)2, true)]
	[Arguments(TestProtocol.Dtls12, (byte)1, false)]
	[Arguments(TestProtocol.Dtls13, (byte)2, false)]
	public async Task UserCanceled_EndsTheSessionOnlyAsAFatalAlertOf12(TestProtocol protocol, byte level, bool ends)
	{
		using ProtocolPeers peers = Connect(protocol);
		byte[] record = peers.Client.Core.ProtectRecord(ContentType.Alert, [level, (byte)TlsAlertDescription.UserCanceled]);
		TlsException? failure = null;
		try
		{
			peers.Receive(peers.Server, record);
		}
		catch (TlsException exception)
		{
			failure = exception;
		}

		// RFC 5246, Section 7.2: a fatal alert ends a connection of 1.2.
		// 1.3 ignores the level of this closure alert (RFC 9846, Section 6), and reads on until a close_notify (9846-6.1-4), as 1.2 does after a warning.
		await Assert.That(failure is { Error: TlsError.AlertReceived, Alert: TlsAlertDescription.UserCanceled }).IsEqualTo(ends);
		if (!ends)
		{
			await Assert.That(failure).IsNull();
			await AssertRoundTripAsync(peers);
		}
	}

	[Test]
	[Covers("5246-6.2.3.3-4")]
	[Covers("6347-4.1.2.1-1")]
	[Covers("6347-4.1.2.6-3")]
	[Covers("6347-4.1.2.6-4")]
	[Covers("6347-4.1.2.6-8")]
	[Covers("6347-4.1.2.6-C1")]
	[Covers("9146-6-2")]
	[Covers("9147-4.5.1-3")]
	public async Task Dtls12ReplayedRecordWithABrokenTag_IsDiscardedBeforeItsAuthenticationCounts()
	{
		(DtlsEngine client, DtlsEngine server) = ConnectWithCcm8(DtlsProtocols.Dtls12);
		using (client)
		using (server)
		{
			byte[] record = SessionPump.Write(client, "a record sent once"u8);
			SessionPump.Read(server, record);
			record[^1] ^= 1;

			// RFC 6347, Section 4.1.2.6: the record number in the clear was seen, so the copies go before decryption and none counts as a forgery.
			for (int copy = 0; copy < 128; ++copy)
			{
				server.Read(record, new byte[64], out _, out _);
			}

			await Assert.That(server.HasPendingOutput).IsFalse();
			await AssertRoundTripAsync(client, server);
		}
	}

	[Test]
	[Covers("9147-4.5.1-4")]
	[Covers("9147-4.5.2-4")]
	[Covers("9147-4.5.3-3")]
	[Covers("9846-5.2-3")]
	public async Task Dtls13ReplayedRecordWithABrokenTag_CountsAsAForgery()
	{
		(DtlsEngine client, DtlsEngine server) = ConnectWithCcm8(DtlsProtocols.Dtls13);
		using (client)
		using (server)
		{
			// Longer than the 16 bytes that DTLS 1.3 samples to encrypt the record number, so that breaking the tag keeps the number.
			byte[] record = SessionPump.Write(client, "a record sent once"u8);
			SessionPump.Read(server, record);
			record[^1] ^= 1;

			for (int copy = 0; copy < 64; ++copy)
			{
				server.Read(record, new byte[64], out _, out _);
			}

			// RFC 9147, Section 4.5.1: the replay check follows deprotection, so that it does not time the encrypted record number; copies that fail authentication count, and halfway to the limit the server asks the client for new keys (Section 4.5.3).
			await Assert.That(server.HasPendingOutput).IsTrue();
			await AssertRoundTripAsync(client, server);
		}
	}

	[Test]
	[Covers("6347-4.1.2.6-6")]
	[Covers("6347-4.1.2.6-7")]
	[Covers("9147-4.5.1-5")]
	[Arguments(DtlsProtocols.Dtls13, null, true)]
	[Arguments(DtlsProtocols.Dtls13, 64, false)]
	[Arguments(DtlsProtocols.Dtls12, null, false)]
	[Arguments(DtlsProtocols.Dtls12, 1024, true)]
	public async Task RecordThatAHundredOthersOvertook_IsReadWhenTheReplayWindowReachesIt(DtlsProtocols protocol, int? windowSize, bool read)
	{
		using DtlsEngine client = ClientEngine(protocol);
		using DtlsEngine server = ServerEngine(options: new DtlsEngineOptions { ReplayWindowSize = windowSize });
		new SessionPump(client, server).Handshake();
		byte[] delayed = SessionPump.Write(client, "delayed"u8);
		for (int record = 0; record < 100; ++record)
		{
			SessionPump.Read(server, SessionPump.Write(client, "overtaking"u8));
		}

		TlsEngineStatus status = server.Read(delayed, new byte[64], out _, out _);

		// RFC 9147, Section 4.5.1: the window is to be "large enough to handle any plausible reordering", 1024 records by default; RFC 6347, Section 4.1.2.6 prefers 64 for DTLS 1.2, and lets the receiver choose more.
		// A record behind the window counts as a replay.
		await Assert.That(status is TlsEngineStatus.Complete).IsEqualTo(read);
	}

	[Test]
	[Covers("9147-4.5.1-5")]
	[Arguments(63)]
	[Arguments(65537)]
	public async Task ReplayWindowOutsideItsRange_IsRefused(int windowSize)
	{
		using DtlsConfiguration clientContext = ClientContext();
		DtlsEngineOptions options = new() { ReplayWindowSize = windowSize };

		await Assert.That(() => new DtlsEngine(clientContext, options)).Throws<ArgumentOutOfRangeException>().WithParameterName(nameof(DtlsEngineOptions.ReplayWindowSize));
	}

	[Test]
	[Covers("5487-2-2")]
	[Covers("6347-4.1.2.1-4")]
	[Covers("6347-4.1.2.7-4")]
	[Covers("9146-6-2")]
	[Covers("9147-4.5.2-3")]
	[Covers("9147-4.5.2-4")]
	[Covers("9147-4.5.3-4")]
	[Covers("9147-5.10-2")]
	[Covers("9325-4.4-2")]
	[Covers("9846-5.2-3")]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task ForgeryLimit_ClosesTheSessionWithoutAnAlert(DtlsProtocols protocol)
	{
		(DtlsEngine client, DtlsEngine server) = ConnectWithCcm8(protocol);
		using (client)
		using (server)
		{
			// Longer than the 16 bytes that DTLS 1.3 samples to encrypt the record number, so that breaking the tag keeps the number.
			byte[] record = SessionPump.Write(client, "a record never read"u8);
			record[^1] ^= 1;
			TlsException? failure = null;
			for (int copy = 0; copy < 128 && failure is null; ++copy)
			{
				try
				{
					server.Read(record, new byte[64], out _, out _);
					// Halfway there, DTLS 1.3 asks the client for new keys, which it does not get in time.
					SessionPump.Drain(server);
				}
				catch (TlsException exception)
				{
					failure = exception;
				}
			}

			// RFC 9147, Section 4.5.3: at the forgery limit of the AEAD, 2^7 records for CCM_8, the connection closes; with no alert, as the records may all be forgeries (Section 4.5.2).
			await Assert.That(failure?.Error).IsEqualTo(TlsError.ForgeryLimitReached);
			await Assert.That(failure?.Alert).IsNull();
			await Assert.That(server.HasPendingOutput).IsFalse();
		}
	}

	[Test]
	[Covers("5487-2-2")]
	[MatrixDataSource]
	public async Task AesGcmFailureOfTls_EndsTheConnectionWithBadRecordMac(
		[Matrix(TestProtocol.Tls12)] TestProtocol protocol,
		[Matrix(TlsCipherSuite.TLS_PSK_WITH_AES_128_GCM_SHA256, TlsCipherSuite.TLS_PSK_WITH_AES_256_GCM_SHA384)] TlsCipherSuite suite,
		[Matrix("tag", "ciphertext", "nonce", "short")] string damage)
	{
		using ProtocolPeers peers = new(protocol, PskClientOptions(protocol, suite), PskServerOptions(suite));
		peers.Handshake();
		byte[] record = peers.Write(peers.Client, "a record of AES-GCM"u8);
		// The explicit nonce follows the header, then the ciphertext, then the tag (RFC 5288, Section 3).
		int start = TlsRecord.HeaderLength;
		byte[] damaged = damage switch
		{
			"tag" => [.. record.AsSpan(0, record.Length - 1), (byte)(record[^1] ^ 1)],
			"ciphertext" => [.. record.AsSpan(0, start + 8), (byte)(record[start + 8] ^ 1), .. record.AsSpan(start + 9)],
			"nonce" => [.. record.AsSpan(0, start), (byte)(record[start] ^ 1), .. record.AsSpan(start + 1)],
			// Fewer bytes than the explicit nonce and the tag take.
			_ => [record[0], record[1], record[2], 0, 20, .. record.AsSpan(start, 20)]
		};

		TlsAlertDescription? alert = Refusal(() => peers.Receive(peers.Server, damaged));
		TlsAlertDescription? received = Refusal(() => peers.DeliverTo(peers.Client, peers.Drain(peers.Server)));

		// 5487-2-2: "Implementations MUST send a TLS Alert 'bad_record_mac' for all types of failures encountered in processing the AES-GCM algorithm", which the client reads.
		await Assert.That(peers.Client.NegotiatedCipherSuite).IsEqualTo(suite);
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.BadRecordMac);
		await Assert.That(received).IsEqualTo(TlsAlertDescription.BadRecordMac);
	}

	/// <summary>Connects with a CCM_8 suite, which tolerates 2^7 records that fail authentication under one key.</summary>
	private (DtlsEngine Client, DtlsEngine Server) ConnectWithCcm8(DtlsProtocols protocol)
	{
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.CipherSuites = [protocol is DtlsProtocols.Dtls13 ? TlsCipherSuite.TLS_AES_128_CCM_8_SHA256 : TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8];
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.CipherSuites = clientOptions.CipherSuites;
		DtlsEngine client = ClientEngine(clientOptions);
		DtlsEngine server = ServerEngine(serverOptions);
		new SessionPump(client, server).Handshake();
		return (client, server);
	}

	[Test]
	[Covers("6347-4.2.7-1")]
	[Covers("9147-5.10-1")]
	[Covers("9846-6.2-1")]
	[Covers("9846-6.2-3")]
	public async Task FailedSession_SendsItsAlertAgainForTheRepeatedRecord()
	{
		ManualTimeProvider time = new();
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { TimeProvider = time });
		using DtlsEngine server = ServerEngine(options: new DtlsEngineOptions { TimeProvider = time });
		new SessionPump(client, server).Handshake();
		byte[] offending = client.Core.ProtectRecord(ContentType.Handshake, []);
		List<int> alerts = [];

		// The offending record arrives three times: at once twice, then after 100 ms.
		foreach (TimeSpan wait in new[] { TimeSpan.Zero, TimeSpan.Zero, TimeSpan.FromMilliseconds(100) })
		{
			time.Advance(wait);
			await Assert.That(() => server.Read(offending, new byte[64], out _, out _)).Throws<TlsException>();
			alerts.Add(SessionPump.Drain(server).Count);
		}

		// RFC 9147, Section 5.10: the alert may have been lost, so the repeated record gets it again, though not more than once per 100 ms.
		await Assert.That(string.Join(",", alerts)).IsEqualTo("1,0,1");
	}

	[Test]
	[Covers("9147-5.10-1")]
	[Covers("9846-6.2-3")]
	public async Task FailedSessionWhoseClockThrowsAsTheRepeatedRecordArrives_ThrowsItsFailureAsItIs_AndSendsNoAlert()
	{
		FailingClock time = new();
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { TimeProvider = time });
		using DtlsEngine server = ServerEngine(options: new DtlsEngineOptions { TimeProvider = time });
		new SessionPump(client, server).Handshake();
		byte[] offending = client.Core.ProtectRecord(ContentType.Handshake, []);
		TlsException? failure = await Assert.That(() => server.Read(offending, new byte[64], out _, out _)).Throws<TlsException>();
		SessionPump.Drain(server);
		time.Advance(TimeSpan.FromMilliseconds(100));
		time.Fails = true;

		Exception? repeated = null;
		try
		{
			server.Read(offending, new byte[64], out _, out _);
		}
		catch (Exception exception)
		{
			repeated = exception;
		}
		finally
		{
			time.Fails = false;
		}

		// After 100 ms the repeated record is eligible for an alert retransmission.
		// If the clock throws, the alert is not sent again, and the call throws the session's failure as it is rather than what the clock threw.
		await Assert.That(failure).IsNotNull();
		await Assert.That(repeated).IsSameReferenceAs(failure);
		await Assert.That(server.HasPendingOutput).IsFalse();
	}

	[Test]
	[Covers("9846-6.2-3")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	public async Task FailedTlsConnection_SendsItsAlertAloneAndReadsNothingMore(TestProtocol protocol)
	{
		using ProtocolPeers peers = Connect(protocol);
		byte[] offending = peers.Client.Core.ProtectRecord(ContentType.Handshake, []);
		byte[] data = peers.Write(peers.Client, "after"u8);

		TlsAlertDescription? failure = Refusal(() => peers.Receive(peers.Server, offending));
		List<byte[]> sent = peers.Drain(peers.Server);
		TlsAlertDescription? afterwards = Refusal(() => peers.Receive(peers.Server, data));
		TlsAlertDescription? repeated = Refusal(() => peers.Receive(peers.Server, offending));
		bool sentMore = peers.Server.HasPendingOutput;
		TlsAlertDescription? received = Refusal(() => peers.DeliverTo(peers.Client, sent));

		// 9846-6.2-3: on a failure the endpoint sends its alert "and MUST close the connection without sending or receiving any additional data": one record of the alert, which the client reads; the data after the offending record is not read, the failure stands for any input, and the stream, which loses nothing, gets the alert once, where DTLS sends it again for a repeated record (RFC 9147, Section 5.10).
		await Assert.That(failure).IsEqualTo(TlsAlertDescription.UnexpectedMessage);
		await Assert.That(ConformanceHandshake.TlsRecords(sent)).HasSingleItem();
		await Assert.That(received).IsEqualTo(TlsAlertDescription.UnexpectedMessage);
		await Assert.That(afterwards).IsEqualTo(TlsAlertDescription.UnexpectedMessage);
		await Assert.That(repeated).IsEqualTo(TlsAlertDescription.UnexpectedMessage);
		await Assert.That(sentMore).IsFalse();
		await Assert.That(() => peers.Write(peers.Server, "data"u8)).Throws<TlsException>();
	}

	[Test]
	[Covers("9147-4.1-1")]
	[Covers("9846-6-7")]
	[Arguments(TestProtocol.Tls13, true)]
	[Arguments(TestProtocol.Tls, false)]
	[Arguments(TestProtocol.Dtls13, true)]
	[Arguments(TestProtocol.Dtls, false)]
	public async Task WarningAlertBeforeTheServerHello_EndsOnlyAClientThatOffered13Alone(TestProtocol protocol, bool ends)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptions());
		List<byte[]> flight = peers.Start();
		byte handshakeFailure = (byte)TlsAlertDescription.HandshakeFailure;
		byte[] warning = protocol.IsStream ? [(byte)ContentType.Alert, 3, 3, 0, 2, 1, handshakeFailure] : PlaintextRecord(ContentType.Alert, [1, handshakeFailure]);

		TlsAlertDescription? alert = Refusal(() => peers.DeliverTo(peers.Client, [warning]));

		// RFC 9846, Section 6: 1.3 treats every alert but the closure alerts as an error whatever its level; 1.2 ignores warnings, and a client that offers both does not know yet which applies, so its handshake goes on.
		await Assert.That(alert).IsEqualTo(ends ? TlsAlertDescription.HandshakeFailure : null);
		if (!ends)
		{
			CompleteHandshake(peers, flight);
			await AssertRoundTripAsync(peers);
		}
	}

	[Test]
	[Arguments(TestProtocol.Tls12, (byte)1)]
	[Arguments(TestProtocol.Tls13, (byte)1)]
	[Arguments(TestProtocol.Tls13, (byte)2)]
	public async Task WarningAlertsInARow_EndTheConnectionAtTheFifth_WhateverLevel13Ignores(TestProtocol protocol, byte level)
	{
		using ProtocolPeers peers = Connect(protocol);
		byte[] four = [.. UserCanceled(), .. UserCanceled(), .. UserCanceled(), .. UserCanceled()];

		(TlsEngineStatus status, _) = peers.Receive(peers.Server, four);
		TlsException? failure = await Assert.That(() => peers.Receive(peers.Server, UserCanceled())).Throws<TlsException>();

		// 1.3 ignores the level of user_canceled (RFC 9846, Section 6), so a fatal one counts as a warning too.
		await Assert.That(status).IsEqualTo(TlsEngineStatus.NeedMoreData);
		await Assert.That(failure?.Alert).IsEqualTo(TlsAlertDescription.UnexpectedMessage);

		byte[] UserCanceled()
		{
			return peers.Client.Core.ProtectRecord(ContentType.Alert, [level, (byte)TlsAlertDescription.UserCanceled]);
		}
	}

	[Test]
	[Covers("6347-4.1.2.7-1")]
	[Covers("9147-4.5.2-1")]
	[Covers("9846-5.1-12")]
	// DTLS 1.2 keeps the record layer of TLS 1.2, under which a record may hold several whole alerts (RFC 5246, Section 6.2.1), so two alerts in one record are malformed in TLS 1.3 and DTLS 1.3 alone (UnprotectedRecordOfTwoAlerts_IsReadIn12AndRefusedWithDecodeErrorIn13).
	[Arguments(TestProtocol.Tls13, new byte[] { 2 })]
	[Arguments(TestProtocol.Tls13, new byte[] { 2, 40, 0 })]
	[Arguments(TestProtocol.Tls13, new byte[] { 2, 40, 2, 40 })]
	[Arguments(TestProtocol.Dtls12, new byte[] { 2 })]
	[Arguments(TestProtocol.Dtls12, new byte[] { 2, 40, 0 })]
	[Arguments(TestProtocol.Dtls13, new byte[] { 2 })]
	[Arguments(TestProtocol.Dtls13, new byte[] { 2, 40, 0 })]
	[Arguments(TestProtocol.Dtls13, new byte[] { 2, 40, 2, 40 })]
	public async Task MalformedUnprotectedAlert_EndsTheHandshakeWithDecodeError(TestProtocol protocol, byte[] payload)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptions());
		peers.Start();
		byte[] record = protocol.IsStream ? [(byte)ContentType.Alert, 3, 3, 0, (byte)payload.Length, .. payload] : PlaintextRecord(ContentType.Alert, payload);

		// 9846-5.1-12: "a record with an Alert type MUST contain exactly one message": a level alone, a stray byte, two alerts.
		// TLS takes the record for the server's; so does DTLS (the editor's copy of draft-ietf-tls-rfc9147bis, Section 4.5.2) until the server protects its records, as an unprotected alert ends the handshake then: a malformed one is decode_error, as a protected one is (MalformedProtectedAlert_EndsTheSessionWithDecodeError).
		TlsAlertDescription? alert = Refusal(() => peers.DeliverTo(peers.Client, [record]));

		await Assert.That(alert).IsEqualTo(TlsAlertDescription.DecodeError);
		await Assert.That(peers.Client.HasPendingOutput).IsTrue();
	}

	[Test]
	[Covers("5246-6.2.1-1")]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task UnprotectedRecordOfTwoAlerts_IsReadIn12AndRefusedWithDecodeErrorIn13(DtlsProtocols protocol)
	{
		using DtlsEngine client = ClientEngine(protocol);
		client.Handshake([], out _);
		SessionPump.Drain(client);
		byte[] record = PlaintextRecord(ContentType.Alert, [1, (byte)TlsAlertDescription.NoRenegotiation, 2, (byte)TlsAlertDescription.HandshakeFailure]);

		TlsException? failure = await Assert.That(() => client.Handshake(record, out _)).Throws<TlsException>();

		// 5246-6.2.1-1: in DTLS 1.2, as in TLS 1.2, "multiple client messages of the same ContentType MAY be coalesced into a single TLSPlaintext record", so a client of DTLS 1.2 alone reads the warning and then the fatal alert, which ends the handshake as one alert in its record would.
		// In DTLS 1.3 the record is no alert (RFC 9846, Section 5.1) but an error of the server's, refused with decode_error (MalformedUnprotectedAlert_EndsTheHandshakeWithDecodeError).
		await Assert.That(failure?.Error).IsEqualTo(protocol is DtlsProtocols.Dtls12 ? TlsError.AlertReceived : TlsError.ProtocolError);
		await Assert.That(failure?.Alert).IsEqualTo(protocol is DtlsProtocols.Dtls12 ? TlsAlertDescription.HandshakeFailure : TlsAlertDescription.DecodeError);
	}

	[Test]
	[Covers("9846-5.1-12")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task MalformedProtectedAlert_EndsTheSessionWithDecodeError(TestProtocol protocol)
	{
		using ProtocolPeers peers = Connect(protocol);
		byte[] record = peers.Client.Core.ProtectRecord(ContentType.Alert, [2, (byte)TlsAlertDescription.HandshakeFailure, 0]);

		// The peer's keys vouch for this one, so it is a faulty peer's, as an empty one is (RFC 9846, Section 5.4).
		// In DTLS 1.2 a record may hold several alerts, but whole ones, as an alert has nothing that would put it together across datagrams.
		// Over TLS 1.2 the stray byte begins the next alert, which may span records (RFC 5246, Section 6.2.1), so the record is the fatal alert that it starts with there (Rfc5246RecordInterleavingTests.FatalAlertInARecordOfSeveral_EndsTheConnectionIn12).
		TlsException? failure = await Assert.That(() => peers.Receive(peers.Server, record)).Throws<TlsException>();
		await Assert.That(failure?.Alert).IsEqualTo(TlsAlertDescription.DecodeError);
	}

	[Test]
	public async Task CloseNotifyDuringTheHandshake_EndsItAtOnce()
	{
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13);
		client.Handshake([], out _);

		// RFC 9846, Section 6.1: the peer sends nothing more, so the handshake can only fail, and does so now rather than at its timeout.
		TlsException? failure = await Assert.That(() => client.Handshake(PlaintextRecord(ContentType.Alert, [1, (byte)TlsAlertDescription.CloseNotify]), out _)).Throws<TlsException>();
		await Assert.That(failure?.Alert).IsEqualTo(TlsAlertDescription.CloseNotify);
	}

	[Test]
	public async Task UnprotectedAlertAfterTheDtls13ServerHello_IsDropped()
	{
		// A P-256 share keeps the ServerHello in one record.
		DtlsClientOptions clientOptions = ClientOptions(DtlsProtocols.Dtls13);
		clientOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.Secp256r1];
		using DtlsEngine client = ClientEngine(clientOptions);
		using DtlsEngine server = ServerEngine();
		client.Handshake([], out _);
		SessionPump.Receive(server, SessionPump.Drain(client));
		SessionPump.Receive(client, SessionPump.Drain(server));
		SessionPump.Receive(server, SessionPump.Drain(client));
		List<byte[]> flight = SessionPump.Drain(server);
		if (!RecordFramer.TryRead(flight[0], 0, out RawRecord serverHello))
		{
			throw new InvalidOperationException("The flight does not start with a record.");
		}

		client.Handshake(flight[0].AsSpan(0, serverHello.Length), out _);
		// After its ServerHello the server sends alerts under its handshake keys (RFC 9846, Section 6), so an unprotected one is a forgery.
		client.Handshake(PlaintextRecord(ContentType.Alert, [2, (byte)TlsAlertDescription.HandshakeFailure]), out _);
		SessionPump.Receive(client, [flight[0].AsSpan(serverHello.Length).ToArray(), .. flight.Skip(1)]);
		new SessionPump(client, server).Exchange();

		await Assert.That(client.IsHandshakeComplete).IsTrue();
		await Assert.That(server.IsHandshakeComplete).IsTrue();
	}

	[Test]
	[Covers("5246-7.4.1.1-5")]
	[Covers("5246-7.4.1.1-C2")]
	[Covers("5246-7.4-2")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls)]
	public async Task HelloRequestDuringTheHandshake_IsIgnored(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptions());
		List<byte[]> flight = peers.Start();
		byte[] helloRequest;
		if (protocol.IsStream)
		{
			helloRequest = ConformanceHandshake.EncodePlaintextMessage(protocol, HandshakeType.HelloRequest, []);
		}
		else
		{
			byte[] message = new byte[HandshakeMessage.HeaderSize];
			HandshakeMessage.WriteHeader(message, HandshakeType.HelloRequest, 0, 0, 0, 0);
			helloRequest = PlaintextRecord(ContentType.Handshake, message);
		}

		// RFC 5246, Section 7.4: a client ignores a HelloRequest that arrives in the middle of a handshake, before the ServerHello here, which may still select 1.2 when the client offers 1.3 too; 5246-7.4.1.1-5: it stays out of the transcript, which the Finished messages of both sides check, in 1.3 as well.
		List<byte[]> answer = peers.DeliverTo(peers.Client, [helloRequest]);
		CompleteHandshake(peers, flight);

		await Assert.That(answer).IsEmpty();
		await Assert.That(peers.Client.IsHandshakeComplete).IsTrue();
		await Assert.That(peers.Server.IsHandshakeComplete).IsTrue();
		await Assert.That(peers.Client.NegotiatedProtocol).IsEqualTo(protocol.WithVersions(protocol.Versions is DtlsProtocols.Dtls12 ? DtlsProtocols.Dtls12 : DtlsProtocols.Dtls13));
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("9846-4-2")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task HelloRequestToAClientOfOnly13_IsRefusedWithUnexpectedMessage(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptions());
		peers.Start();
		// In DTLS the record is numbered past the server's records but within the replay window, so if it were ignored the ServerHello would still be read.
		byte[] helloRequest = EncodePlaintextMessage(protocol, HandshakeType.HelloRequest, [], recordSequence: 40);

		TlsAlertDescription? alert = Refusal(() => peers.DeliverTo(peers.Client, [helloRequest]));

		// TLS 1.3 has no HelloRequest (hello_request_RESERVED, RFC 9846, Appendix B.3), and a client that offers nothing else waits for a ServerHello, so "A peer which receives a handshake message in an unexpected order MUST abort the handshake with an "unexpected_message" alert."
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.UnexpectedMessage);
		await Assert.That(peers.Client.Core.IsFaulted).IsTrue();
	}

	[Test]
	[Covers("9846-4-2")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task HelloRequestAfterAHelloRetryRequest_IsRefusedWithUnexpectedMessage(TestProtocol protocol)
	{
		// No key share in the first ClientHello, so that the server asks for one.
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.InitialKeyShareGroups = [];
		using ProtocolPeers peers = new(protocol, clientOptions, ServerOptions());
		List<byte[]> retry = peers.DeliverTo(peers.Server, peers.Start());
		peers.DeliverTo(peers.Client, retry);
		// In DTLS the next message_seq, where the ServerHello belongs, as 0 is the HelloRetryRequest's.
		byte[] helloRequest = EncodePlaintextMessage(protocol, HandshakeType.HelloRequest, [], messageSequence: 1, recordSequence: 40);

		TlsAlertDescription? alert = Refusal(() => peers.DeliverTo(peers.Client, [helloRequest]));

		// The client offered 1.2 too, but a HelloRetryRequest selects 1.3 (RFC 9846, Section 4.2.4), which has no HelloRequest.
		await Assert.That(ReadServerHello(protocol, retry[0])?.IsHelloRetryRequest).IsTrue();
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.UnexpectedMessage);
		await Assert.That(peers.Client.Core.IsFaulted).IsTrue();
	}

	[Test]
	[Covers("9147-5.2-1")]
	[Covers("9846-4-2")]
	public async Task HelloRequestNumberedAsTheHelloRetryRequestOfDtls13_PassesForItsRetransmission()
	{
		DtlsClientOptions clientOptions = ClientOptions(TestProtocol.Dtls);
		clientOptions.InitialKeyShareGroups = [];
		using ProtocolPeers peers = new(TestProtocol.Dtls, clientOptions, ServerOptions());
		List<byte[]> second = peers.DeliverTo(peers.Client, peers.DeliverTo(peers.Server, peers.Start()));
		// message_seq 0, which the HelloRetryRequest took, as RFC 6347, Section 4.2.2 numbers the first message of a handshake.
		byte[] helloRequest = EncodePlaintextMessage(TestProtocol.Dtls, HandshakeType.HelloRequest, [], recordSequence: 40);

		List<byte[]> answer = peers.DeliverTo(peers.Client, [helloRequest]);
		CompleteHandshake(peers, second);

		// RFC 9147, Section 5.2: messages go by message_seq before their type counts, so the message passes for a copy of the HelloRetryRequest, which shows that the second ClientHello was lost, as any unprotected fragment numbered 0 would: the client sends it again, in new records.
		// It neither ends the handshake nor goes into it.
		await Assert.That(Fragments(answer)).IsEqualTo(Fragments(second));
		await Assert.That(peers.Client.IsHandshakeComplete).IsTrue();
		await Assert.That(peers.Server.IsHandshakeComplete).IsTrue();

		// The contents of the records, in hex, without their record numbers.
		static string Fragments(List<byte[]> datagrams)
		{
			return string.Join(" ", datagrams.SelectMany(static datagram => WireRecord.Split(datagram)).Select(static record => Convert.ToHexString(record.Payload)));
		}
	}

	[Test]
	[RunsTls]
	[Covers("9846-4-2")]
	[Arguments(false)]
	[Arguments(true)]
	public async Task HelloRequestAfterTheServerHelloOfTls13_IsRefusedWithUnexpectedMessage(bool clientOffers12)
	{
		using TlsPskOnlyConnection connection = new(clientOffers12);
		ProtocolPeers peers = connection.Peers;
		byte[] serverFlight = [.. peers.DeliverTo(peers.Server, peers.Start()).SelectMany(static bytes => bytes)];
		// Whether the ClientHello offers TLS 1.2 beside 1.3, in supported_versions (RFC 9846, Section 4.3.1), and with a suite of 1.2.
		ClientHello hello = ClientHello.Parse(HandshakeEdits.Single(connection.ClientMessages, HandshakeType.ClientHello), stream: true);
		List<ushort> versions = ExtensionCodec.ParseUInt16List(hello.FindExtension(ExtensionType.SupportedVersions) ?? [], lengthSize: 1);
		// The ServerHello and the ChangeCipherSpec of middlebox compatibility mode, without the protected records that follow them.
		List<TlsRecord> clear = [.. TlsRecords([serverFlight]).TakeWhile(static record => record.Type is not ContentType.ApplicationData)];
		byte[] hellos = serverFlight.AsSpan(0, clear.Sum(static record => TlsRecord.HeaderLength + record.Payload.Length)).ToArray();
		// A HelloRequest in the first record under the server's handshake keys, where the EncryptedExtensions belongs.
		byte[] helloRequest = connection.ServerHandshakeKeys.Seal(ContentType.Handshake, [(byte)HandshakeType.HelloRequest, 0, 0, 0], 0);

		TlsAlertDescription? alert = Refusal(() => peers.DeliverTo(peers.Client, [hellos, helloRequest]));

		// The ServerHello selected 1.3, which has no HelloRequest (RFC 9846, Appendix B.3), so the client refuses it whether it offered 1.2 too or not.
		await Assert.That(versions).Contains(ProtocolVersion.Tls13);
		await Assert.That(versions.Contains(ProtocolVersion.Tls12)).IsEqualTo(clientOffers12);
		await Assert.That(hello.CipherSuites.Contains((ushort)TlsCipherSuite.TLS_PSK_WITH_AES_128_GCM_SHA256)).IsEqualTo(clientOffers12);
		await Assert.That(clear[0].Payload[0]).IsEqualTo((byte)HandshakeType.ServerHello);
		await Assert.That(ExtensionCodec.ParseUInt16(ReadServerHello(TestProtocol.Tls, serverFlight)?.FindExtension(ExtensionType.SupportedVersions) ?? [])).IsEqualTo(ProtocolVersion.Tls13);
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.UnexpectedMessage);
	}

	[Test]
	[Covers("9147-5.2-1")]
	[Covers("9846-4-2")]
	[Arguments((ushort)0)]
	[Arguments((ushort)1)]
	public async Task HelloRequestAfterTheServerHelloOfDtls13_IsReadByItsMessageSequence(ushort messageSequence)
	{
		// A client that offers DTLS 1.2 too, with a P-256 share, which keeps the ServerHello in one record, and a server that answers it with no HelloRetryRequest, which would select DTLS 1.3 before the ServerHello.
		DtlsClientOptions clientOptions = ClientOptions(TestProtocol.Dtls);
		clientOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.Secp256r1];
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.CookieRequired = false;
		using DtlsEngine client = ClientEngine(clientOptions);
		using DtlsEngine server = ServerEngine(serverOptions);
		client.Handshake([], out _);
		SessionPump.Receive(server, SessionPump.Drain(client));
		List<byte[]> flight = SessionPump.Drain(server);
		if (!RecordFramer.TryRead(flight[0], 0, out RawRecord serverHello))
		{
			throw new InvalidOperationException("The flight does not start with a record.");
		}

		client.Handshake(flight[0].AsSpan(0, serverHello.Length), out _);
		// A HelloRequest under the server's handshake keys: as message_seq 0, which the ServerHello took, or as 1, where the EncryptedExtensions belongs.
		byte[] helloRequest = new byte[HandshakeMessage.HeaderSize];
		HandshakeMessage.WriteHeader(helloRequest, HandshakeType.HelloRequest, 0, messageSequence, 0, 0);

		TlsAlertDescription? alert = Refusal(() => client.Handshake(server.Core.ProtectRecord(ContentType.Handshake, helloRequest, 2), out _));
		if (alert is null)
		{
			SessionPump.Receive(client, [flight[0].AsSpan(serverHello.Length).ToArray(), .. flight.Skip(1)]);
			new SessionPump(client, server).Exchange();
		}

		// The ServerHello selected DTLS 1.3, under whose unified header the flight goes on (RFC 9147, Section 4).
		// Section 5.2: messages go by message_seq before their type counts.
		// One numbered as a message already processed passes for a copy of it, as an older fragment does (Reassembler.AddRecord), and is dropped; the next one is out of order in 1.3, which has no HelloRequest.
		await Assert.That(ReadServerHello(TestProtocol.Dtls, flight[0])?.IsHelloRetryRequest).IsFalse();
		await Assert.That(flight.SelectMany(static datagram => WireRecord.Split(datagram))).Any(static record => record.IsUnified);
		if (messageSequence is 0)
		{
			await Assert.That(alert).IsNull();
			await Assert.That(client.NegotiatedProtocol).IsEqualTo(DtlsProtocols.Dtls13);
			await Assert.That(server.IsHandshakeComplete).IsTrue();
		}
		else
		{
			await Assert.That(alert).IsEqualTo(TlsAlertDescription.UnexpectedMessage);
			await Assert.That(client.Core.IsFaulted).IsTrue();
		}
	}

	/// <summary>Exchanges up to eight rounds starting with <paramref name="flight" /> to the server and stops early when both handshakes complete.</summary>
	private static void CompleteHandshake(ProtocolPeers peers, List<byte[]> flight)
	{
		for (int round = 0; round < 8 && !(peers.Client.IsHandshakeComplete && peers.Server.IsHandshakeComplete); ++round)
		{
			flight = peers.DeliverTo(peers.Client, peers.DeliverTo(peers.Server, flight));
		}
	}

	/// <summary>The reasons of the records that the server logged as discarded (RecordDiscarded, event 8), in order.</summary>
	private static string DiscardReasons(CapturingLoggerProvider log)
	{
		return string.Join(",", log.WithId(8).Select(static entry => entry["Reason"]));
	}

	/// <summary>
	/// An unprotected record numbered ahead of the peer's records but within the replay window of epoch 0 (RFC 9147, Section 4.5.1), so the peer's records that follow are still read.
	/// </summary>
	private static byte[] PlaintextRecord(ContentType type, byte[] payload, ulong recordNumber = 40)
	{
		byte[] record = new byte[RecordProtection.Dtls12HeaderSize + payload.Length];
		RecordProtection.WriteDtls12Header(record, type, ProtocolVersion.Dtls12, recordNumber, payload.Length);
		payload.CopyTo(record, RecordProtection.Dtls12HeaderSize);
		return record;
	}
}
