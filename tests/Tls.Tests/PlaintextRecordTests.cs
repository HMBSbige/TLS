using Tls.Engine;
using Tls.Protocol;
using Tls.Records;
using Tls.Tests.Conformance;

namespace Tls.Tests;

/// <summary>
/// Unprotected records that must not end a session (RFC 9147, Sections 4.5.2 and 5.11): those the record layer cannot take, those that come once the peer protects its records, which prove nothing about their sender, and those that carry later messages alone, which may be another handshake's; <see cref="UnprotectedContentTests" /> has those whose content counts.
/// </summary>
public class PlaintextRecordTests : DtlsTestBase
{
	[Test]
	[Covers("6347-4.1-2")]
	[Covers("6347-4.1.2.1-2")]
	[Covers("6347-4.1.2.7-1")]
	[Covers("6347-5-3")]
	[Covers("9147-4.1-4")]
	[Covers("9147-4.5.2-1")]
	[Covers("9846-5-1")]
	[Covers("9846-5-2")]
	[Covers("9846-5-4")]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task ForgedPlaintextRecords_LeaveAnEstablishedSessionIntact(DtlsProtocols protocol)
	{
		using DtlsEngine client = ClientEngine(protocol);
		using DtlsEngine server = ServerEngine();
		new SessionPump(client, server).Handshake();
		// Content that would end the handshake (UnprotectedContentTests), which once the peer protects its records counts no more than an unprotected alert: a header cut short, a ChangeCipherSpec other than 1, a fragment that claims more bytes than its message holds, an empty handshake record and a malformed alert.
		List<byte[]> forged =
		[
			PlaintextRecord(ContentType.Handshake, 900, [0]),
			PlaintextRecord(ContentType.ChangeCipherSpec, 901, [2]),
			PlaintextRecord(ContentType.Handshake, 902, [(byte)HandshakeType.Finished, 0, 0, 1, 0, 9, 0, 0, 0, 0, 0, 2, 1, 2]),
			PlaintextRecord(ContentType.Handshake, 903, []),
			PlaintextRecord(ContentType.Alert, 904, [2])
		];
		for (ushort sequence = 0; sequence < 24; ++sequence)
		{
			forged.Add(ClientHelloVerifier.EncodePlaintextRecord(HandshakeType.Finished, sequence, new byte[12], 1000UL + sequence));
		}

		byte[] message = new byte[DtlsEngine.MaxPlaintextRecordSize];
		foreach (byte[] datagram in forged)
		{
			client.Read(datagram, message, out _, out _);
			server.Read(datagram, message, out _, out _);
		}

		await AssertRoundTripAsync(client, server);
	}

	[Test]
	[Covers("6347-4.2.2-2")]
	[Covers("9846-5.1-6")]
	public async Task ForgedPlaintextFragmentsAfterTheServerHello_DoNotDisturbAHandshake()
	{
		DtlsClientOptions options = ClientOptions(DtlsProtocols.Dtls13);
		// A P-256 key share keeps the ServerHello whole in the first record of its flight.
		options.KeyExchangeGroups = [TlsKeyExchangeGroup.Secp256r1];
		using DtlsEngine client = ClientEngine(options);
		using DtlsEngine server = ServerEngine();
		client.Handshake([], out _);
		SessionPump.Receive(server, SessionPump.Drain(client));
		SessionPump.Receive(client, SessionPump.Drain(server));
		SessionPump.Receive(server, SessionPump.Drain(client));
		List<byte[]> flight = SessionPump.Drain(server);
		int serverHelloLength = RecordFramer.TryRead(flight[0], 0, out RawRecord serverHello) ? serverHello.Length : throw new InvalidOperationException("No record.");
		client.Handshake(flight[0].AsSpan(0, serverHelloLength), out _);

		// Once the client has the ServerHello the server protects its records (RFC 9147, Section 6.1), so forgeries of the messages that follow, at message_seq 2 on, are of an epoch that no longer starts messages, and are dropped.
		// Ahead of the ServerHello they would have ended the handshake (UnprotectedContentTests).
		for (ushort sequence = 2; sequence < 6; ++sequence)
		{
			client.Handshake(ClientHelloVerifier.EncodePlaintextRecord(HandshakeType.Finished, sequence, new byte[32], 1000UL + sequence), out _);
		}

		SessionPump.Receive(client, [flight[0].AsSpan(serverHelloLength).ToArray(), .. flight.Skip(1)]);
		new SessionPump(client, server).Exchange();

		await AssertRoundTripAsync(client, server);
	}

	[Test]
	[Covers("9147-4.2.1-1")]
	[Covers("9147-5.2-3")]
	[Covers("9147-5.5-3")]
	public async Task ForgedFragmentsOfLaterMessages_LeaveRoomForTheHellos()
	{
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13);
		using DtlsEngine server = ServerEngine();

		// Forgeries of the protected messages that follow the hellos, as large as records allow, fill all the room that later messages get: ahead of the HelloRetryRequest, and again ahead of the ServerHello, as the client drops what it buffered once it sends its second ClientHello.
		client.Handshake([], out _);
		ForgeLaterMessages(7);
		SessionPump.Receive(server, SessionPump.Drain(client));
		SessionPump.Receive(client, SessionPump.Drain(server));
		ForgeLaterMessages(100);
		TlsAlertDescription? refusal = ConformanceHandshake.Refusal(new SessionPump(client, server), client);

		// RFC 9147, Section 5.5: the next expected message, here the HelloRetryRequest and then the ServerHello, is buffered until whole.
		// The forgeries come in records of their own, which carry later messages alone and so may be anyone's: they go at the client's key change, after which no message comes in epoch 0 (RFC 9147, Sections 4.2.1 and 5.2), and the handshake completes.
		await Assert.That(refusal).IsNull();
		await AssertRoundTripAsync(client, server);

		// Under record numbers past firstRecord, which none of the server's own records takes.
		void ForgeLaterMessages(ulong firstRecord)
		{
			for (ushort sequence = 2; sequence < 12; ++sequence)
			{
				client.Handshake(ClientHelloVerifier.EncodePlaintextRecord(HandshakeType.Certificate, sequence, new byte[DtlsEngine.MaxPlaintextRecordSize - 12], firstRecord + sequence), out _);
			}
		}
	}

	[Test]
	[Covers("6347-4.1.2.6-3")]
	[Covers("9147-4.5.1-3")]
	[Arguments(false)]
	[Arguments(true)]
	public async Task RepeatedPlaintextDatagram_IsDiscardedAsAReplay(bool behindARecordFarAhead)
	{
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls12);
		using DtlsEngine server = ServerEngine();
		client.Handshake([], out _);
		SessionPump.Receive(server, SessionPump.Drain(client));
		SessionPump.Receive(client, SessionPump.Drain(server));
		SessionPump.Receive(server, SessionPump.Drain(client));
		List<byte[]> serverFlight = SessionPump.Drain(server);
		SessionPump.Receive(client, serverFlight);
		SessionPump.Drain(client);
		if (behindARecordFarAhead)
		{
			// Epoch 0 must still recognize the duplicate after receiving a much higher record number.
			SessionPump.Receive(client, [ClientHelloVerifier.EncodePlaintextRecord(HandshakeType.Finished, 1000, new byte[12], 5000)]);
		}

		// The network repeats a datagram of the server's flight.
		SessionPump.Receive(client, serverFlight.Take(1));

		// Epoch 0 retains recent record numbers (RFC 6347, Section 4.1.2.6 and RFC 9147, Section 4.5.1), so the duplicate does not pass for a retransmission that the client would answer with its flight.
		await Assert.That(client.HasPendingOutput).IsFalse();
	}

	[Test]
	[Covers("6347-4.1.2.6-3")]
	[Covers("9147-4.5.1-3")]
	[MatrixDataSource]
	public async Task PlaintextRecordFarAhead_LeavesTheHandshakeToGoOn([Matrix(DtlsProtocols.Dtls12, DtlsProtocols.Dtls13)] DtlsProtocols protocol, [Matrix(true, false)] bool toServer, [Matrix(5000UL, (1UL << 48) - 1)] ulong recordNumber)
	{
		using DtlsEngine client = ClientEngine(protocol);
		using DtlsEngine server = ServerEngine();
		// Before the receiver gets its first peer flight, a forger or an earlier association on the same port sends a fragment so far ahead that reassembly drops it, under a record number far ahead of any the peer uses.
		(toServer ? server : client).Handshake(ClientHelloVerifier.EncodePlaintextRecord(HandshakeType.Finished, 1000, new byte[12], recordNumber), out _);

		new SessionPump(client, server).Handshake();

		// RFC 9147, Section 4.5.1: the peer's records, numbered from 0, are new, as epoch 0 keeps no highest number that would leave them behind.
		await AssertRoundTripAsync(client, server);
	}

	[Test]
	[Covers("6347-4.1.2.7-1")]
	[Covers("9147-4.5.2-1")]
	// Records that the record layer cannot take: an ACK before the version is known, and application data and return_routability_check, which come only protected.
	// An unprotected record that it takes but whose content is in error ends the handshake instead (UnprotectedContentTests).
	[Arguments((byte)26, new byte[] { 0, 0 })]
	[Arguments((byte)23, new byte[] { 1 })]
	[Arguments((byte)27, new byte[] { 1 })]
	public async Task InvalidPlaintextRecord_TakesUpNoRecordNumber(byte type, byte[] payload)
	{
		using DtlsEngine client = ClientEngine();
		using DtlsEngine server = ServerEngine();
		// Under the record number of the server's first answer, which takes that of the client's first ClientHello, 0 (RFC 6347, Section 4.2.1).
		client.Handshake(PlaintextRecord((ContentType)type, 0, payload), out _);

		new SessionPump(client, server).Handshake();

		// RFC 9147, Section 4.5.2: the invalid record is discarded before its number is kept, so the answer under the same number is no duplicate.
		await AssertRoundTripAsync(client, server);
	}

	private static byte[] PlaintextRecord(ContentType type, ulong recordNumber, byte[] payload)
	{
		byte[] record = new byte[RecordProtection.Dtls12HeaderSize + payload.Length];
		RecordProtection.WriteDtls12Header(record, type, ProtocolVersion.Dtls12, recordNumber, payload.Length);
		payload.CopyTo(record, RecordProtection.Dtls12HeaderSize);
		return record;
	}
}
