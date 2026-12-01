using System.Text;
using Tls.Protocol;
using static Tls.Tests.Conformance.ConformanceHandshake;
using static Tls.Tests.Conformance.StreamFlights;

namespace Tls.Tests.Conformance;

/// <summary>
/// The record layer of 1.2, under which messages of one content type may share a record or span records and records of different types may interleave (RFC 5246, Section 6.2.1, which DTLS 1.2 keeps, RFC 6347, Section 4), against the stricter one of 1.3, under which an alert is alone in its record and nothing comes between the records of a handshake message (RFC 9846, Section 5.1).
/// Before the version is known the rules of 1.3 hold, unless the side can negotiate nothing but 1.2.
/// </summary>
public class Rfc5246RecordInterleavingTests : DtlsTestBase
{
	private const byte Warning = (byte)TlsAlertLevel.Warning;
	private const byte Fatal = (byte)TlsAlertLevel.Fatal;
	private const byte NoRenegotiation = (byte)TlsAlertDescription.NoRenegotiation;
	private const byte HandshakeFailure = (byte)TlsAlertDescription.HandshakeFailure;

	[Test]
	[Covers("5246-6.2.1-1")]
	[Covers("9846-5.1-12")]
	[MatrixDataSource]
	public async Task AlertOverTwoRecords_IsPutTogetherInTls12Alone(
		[Matrix(TestProtocol.Tls12, TestProtocol.Tls13, TestProtocol.Dtls12, TestProtocol.Dtls13)] TestProtocol protocol,
		[Matrix(Warning, Fatal)] byte level)
	{
		using ProtocolPeers peers = Connect(protocol);
		byte description = level is Warning ? NoRenegotiation : HandshakeFailure;
		byte[] first = peers.Client.Core.ProtectRecord(ContentType.Alert, [level]);
		byte[] second = peers.Client.Core.ProtectRecord(ContentType.Alert, [description]);

		string outcome = Outcome(() =>
		{
			peers.Receive(peers.Server, first);
			peers.Receive(peers.Server, second);
		});

		// 5246-6.2.1-1: "a single message MAY be fragmented across several records", an alert too, which the server of TLS 1.2 puts together from the level that ends one record and the description that the next begins with.
		// An alert of 1.3 is two bytes alone in its record (9846-5.1-12), and one of DTLS 1.2 is put together from no records: it has no sequence number or offset by which to find its other half among datagrams that may be lost or reordered, so a record that holds a level alone is malformed there.
		if (protocol is not TestProtocol.Tls12)
		{
			await Assert.That(outcome).IsEqualTo("sent DecodeError");
			return;
		}

		await Assert.That(outcome).IsEqualTo(level is Warning ? "completed" : "received HandshakeFailure");
		await Assert.That(ReceivedAlerts(peers.Server)).IsEqualTo(level is Warning ? "Warning NoRenegotiation" : "Fatal HandshakeFailure");
		if (level is Warning)
		{
			await AssertRoundTripAsync(peers);
		}
	}

	[Test]
	[Covers("5246-6.2.1-1")]
	[Covers("9846-5.1-12")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task RecordOfTwoWarnings_IsReadAlertByAlertIn12(TestProtocol protocol)
	{
		using ProtocolPeers peers = Connect(protocol);
		byte[] record = peers.Client.Core.ProtectRecord(ContentType.Alert, [Warning, NoRenegotiation, Warning, NoRenegotiation]);

		string outcome = Outcome(() => peers.Receive(peers.Server, record));

		// 5246-6.2.1-1: "multiple client messages of the same ContentType MAY be coalesced into a single TLSPlaintext record", alerts too, so a server of 1.2 reads both warnings and goes on; one of 1.3 refuses the record, which "MUST contain exactly one message" (9846-5.1-12).
		if (protocol.Versions is DtlsProtocols.Dtls13)
		{
			await Assert.That(outcome).IsEqualTo("sent DecodeError");
			return;
		}

		await Assert.That(outcome).IsEqualTo("completed");
		await Assert.That(ReceivedAlerts(peers.Server)).IsEqualTo("Warning NoRenegotiation,Warning NoRenegotiation");
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("5246-6.2.1-1")]
	[Covers("9846-5.1-12")]
	[Arguments(TestProtocol.Tls12, new byte[] { Warning, NoRenegotiation, Fatal, HandshakeFailure })]
	[Arguments(TestProtocol.Tls13, new byte[] { Warning, NoRenegotiation, Fatal, HandshakeFailure })]
	[Arguments(TestProtocol.Dtls12, new byte[] { Warning, NoRenegotiation, Fatal, HandshakeFailure })]
	[Arguments(TestProtocol.Dtls13, new byte[] { Warning, NoRenegotiation, Fatal, HandshakeFailure })]
	[Arguments(TestProtocol.Tls12, new byte[] { Fatal, HandshakeFailure, Warning })]
	public async Task FatalAlertInARecordOfSeveral_EndsTheConnectionIn12(TestProtocol protocol, byte[] payload)
	{
		using ProtocolPeers peers = Connect(protocol);
		byte[] record = peers.Client.Core.ProtectRecord(ContentType.Alert, payload);

		string outcome = Outcome(() => peers.Receive(peers.Server, record));

		// 5246-6.2.1-1: the alerts of a record of 1.2 are read in turn, a warning and then a fatal alert, which ends the connection (RFC 5246, Section 7.2.2).
		// Over a stream the byte after a fatal alert would begin the next alert, which the connection ends before.
		// A record of 1.3 holds one alert alone (9846-5.1-12).
		if (protocol.Versions is DtlsProtocols.Dtls13)
		{
			await Assert.That(outcome).IsEqualTo("sent DecodeError");
			return;
		}

		await Assert.That(outcome).IsEqualTo("received HandshakeFailure");
		await Assert.That(ReceivedAlerts(peers.Server)).IsEqualTo(payload[0] is Warning ? "Warning NoRenegotiation,Fatal HandshakeFailure" : "Fatal HandshakeFailure");
	}

	[Test]
	[Covers("5246-6.2.1-1")]
	[Covers("9846-5.1-12")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task WhatFollowsACloseNotifyInItsRecord_IsIgnoredIn12(TestProtocol protocol)
	{
		using ProtocolPeers peers = Connect(protocol);
		byte[] record = peers.Client.Core.ProtectRecord(ContentType.Alert, [Warning, (byte)TlsAlertDescription.CloseNotify, Fatal, HandshakeFailure]);

		string outcome = Outcome(() => peers.Receive(peers.Server, record));

		// 5246-6.2.1-1: a record of 1.2 may hold several alerts, but "any data received after a closure alert is ignored" (RFC 5246, Section 7.2.1), so the fatal alert after the close_notify in the same record is never read, and the connection closes rather than fails; a record of 1.3 holds one alert alone (9846-5.1-12).
		if (protocol.Versions is DtlsProtocols.Dtls13)
		{
			await Assert.That(outcome).IsEqualTo("sent DecodeError");
			return;
		}

		await Assert.That(outcome).IsEqualTo("completed");
		await Assert.That(ReceivedAlerts(peers.Server)).IsEqualTo("Warning CloseNotify");
		await Assert.That(peers.Server.Core.IsFaulted).IsFalse();
	}

	[Test]
	[Covers("5246-6.2.1-1")]
	[Covers("5246-6.2.1-5")]
	[Arguments(TestProtocol.Tls12, "kex,level,description,ccs,finished")]
	[Arguments(TestProtocol.Tls12, "level,kex,description,ccs,finished")]
	[Arguments(TestProtocol.Tls12, "kex,level,ccs,description,finished")]
	public async Task AlertOverRecordsOfTheHandshake_IsReadUnlessItSpansTheChangeCipherSpec(TestProtocol protocol, string order)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptions());
		List<TlsRecord> flight = TlsRecords(peers.DeliverTo(peers.Client, peers.DeliverTo(peers.Server, peers.Start())));
		int changeCipherSpec = flight.FindIndex(static record => record.Type is ContentType.ChangeCipherSpec);
		Dictionary<string, TlsRecord[]> parts = new()
		{
			["kex"] = [.. flight.Take(changeCipherSpec)],
			["level"] = [new TlsRecord(ContentType.Alert, ProtocolVersion.Tls12, [Warning])],
			["description"] = [new TlsRecord(ContentType.Alert, ProtocolVersion.Tls12, [NoRenegotiation])],
			["ccs"] = [flight[changeCipherSpec]],
			["finished"] = [.. flight.Skip(changeCipherSpec + 1)]
		};
		byte[] edited = Encode(order.Split(',').SelectMany(part => parts[part]));

		string outcome = Outcome(() => Complete(peers, [edited]));

		// 5246-6.2.1-1: a warning over two records of the client's last flight before its ChangeCipherSpec, which the server puts together, with the ClientKeyExchange between its halves or not, as "data of different TLS record layer content types MAY be interleaved" (5246-6.2.1-5).
		// The ChangeCipherSpec switches the keys under which the rest would come (RFC 5246, Section 7.1), so it may not come between the halves of an alert, as it may not between those of a handshake message.
		bool spans = order.Split(',') is [_, _, "ccs", ..];
		await Assert.That(changeCipherSpec).IsGreaterThan(0);
		await Assert.That(outcome).IsEqualTo(spans ? "sent UnexpectedMessage" : "completed");
		await Assert.That(ReceivedAlerts(peers.Server)).IsEqualTo(spans ? "" : "Warning NoRenegotiation");
	}

	[Test]
	[Covers("5246-6.2.1-5")]
	[Covers("9846-5.1-4")]
	[Arguments(TestProtocol.Tls12, AllProtocols, true, Warning)]
	[Arguments(TestProtocol.Tls12, AllProtocols, true, Fatal)]
	[Arguments(TestProtocol.Tls12, AllProtocols, false, Warning)]
	[Arguments(TestProtocol.Tls12, AllProtocols, false, Fatal)]
	[Arguments(TestProtocol.Tls, DtlsProtocols.Dtls12, true, Warning)]
	[Arguments(TestProtocol.Tls, DtlsProtocols.Dtls12, true, Fatal)]
	[Arguments(TestProtocol.Tls, DtlsProtocols.Dtls12, false, Warning)]
	[Arguments(TestProtocol.Tls, DtlsProtocols.Dtls12, false, Fatal)]
	[Arguments(TestProtocol.Tls13, AllProtocols, true, Warning)]
	[Arguments(TestProtocol.Tls13, AllProtocols, true, Fatal)]
	public async Task AlertBetweenTheRecordsOfAHandshakeMessage_IsReadOnceTls12IsKnown(TestProtocol client, DtlsProtocols server, bool inServerHello, byte level)
	{
		// The ServerHello, or else the Certificate, which comes unprotected after it in 1.2 alone.
		HandshakeType split = inServerHello ? HandshakeType.ServerHello : HandshakeType.Certificate;
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.EnabledProtocols = server;
		using ProtocolPeers peers = new(client, ClientOptions(client), serverOptions);
		List<TlsRecord> flight = TlsRecords(peers.DeliverTo(peers.Server, peers.Start()));
		TlsRecord alert = new(ContentType.Alert, ProtocolVersion.Tls12, [level, level is Warning ? NoRenegotiation : HandshakeFailure]);

		string outcome = Outcome(() => Complete(peers, peers.DeliverTo(peers.Client, [Encode(Interrupt(flight, split, alert))])));

		// 5246-6.2.1-5: "Data of different TLS record layer content types MAY be interleaved", so in 1.2 an alert between the records of a handshake message is read where it comes: the handshake goes on past a warning, and a fatal alert ends it as itself, not as an unexpected record.
		// The client knows 1.2 once it reads the ServerHello, or from the start when it offers nothing else; until then the peer may be one of 1.3, where "there MUST NOT be any other records between them" (9846-5.1-4), and so the record is unexpected, whatever the server selects.
		bool known = !inServerHello || client is TestProtocol.Tls12;
		string read = level is Warning ? "completed" : "received HandshakeFailure";
		await Assert.That(outcome).IsEqualTo(known ? read : "sent UnexpectedMessage");
		await Assert.That(ReceivedAlerts(peers.Client)).IsEqualTo(known ? (level is Warning ? "Warning NoRenegotiation" : "Fatal HandshakeFailure") : "");
		if (known && level is Warning)
		{
			await Assert.That(peers.Client.NegotiatedProtocol).IsEqualTo(TestProtocol.Tls12);
			await AssertRoundTripAsync(peers);
		}
	}

	[Test]
	[Covers("5246-6.2.1-5")]
	[Covers("9846-5.1-4")]
	[Arguments(TestProtocol.Tls12, DtlsProtocols.Dtls12)]
	[Arguments(TestProtocol.Tls12, AllProtocols)]
	public async Task WarningBetweenTheRecordsOfTheClientHello_IsReadByAServerOf12Alone(TestProtocol client, DtlsProtocols server)
	{
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.EnabledProtocols = server;
		using ProtocolPeers peers = new(client, ClientOptions(client), serverOptions);
		TlsRecord warning = new(ContentType.Alert, ProtocolVersion.Tls12, [Warning, NoRenegotiation]);
		byte[] edited = Encode(Interrupt(TlsRecords(peers.Start()), HandshakeType.ClientHello, warning));

		string outcome = Outcome(() => Complete(peers, [edited]));

		// 5246-6.2.1-5: a server that enables 1.2 alone knows the version before it reads the ClientHello, and reads the warning between its records; one that enables 1.3 too may be reading the ClientHello of a client of 1.3, for which the record is unexpected (9846-5.1-4).
		await Assert.That(outcome).IsEqualTo(server is DtlsProtocols.Dtls12 ? "completed" : "sent UnexpectedMessage");
	}

	[Test]
	[Covers("5246-6.2.1-5")]
	[Arguments(TestProtocol.Tls12, true)]
	[Arguments(TestProtocol.Tls12, false)]
	public async Task ChangeCipherSpecBetweenTheRecordsOfAHandshakeMessage_IsRefusedWithUnexpectedMessage(TestProtocol protocol, bool between)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptions());
		List<TlsRecord> flight = TlsRecords(peers.DeliverTo(peers.Client, peers.DeliverTo(peers.Server, peers.Start())));
		int changeCipherSpec = flight.FindIndex(static record => record.Type is ContentType.ChangeCipherSpec);
		List<TlsRecord> handshake = [.. flight.Take(changeCipherSpec)];
		List<TlsRecord> finished = [.. flight.Skip(changeCipherSpec + 1)];
		// The ClientKeyExchange goes in two records, with the ChangeCipherSpec between or after them.
		byte[] edited = Encode(between
			? [.. Interrupt(handshake, HandshakeType.ClientKeyExchange, flight[changeCipherSpec]), .. finished]
			: [.. Interrupt(handshake, HandshakeType.ClientKeyExchange), flight[changeCipherSpec], .. finished]);

		string outcome = Outcome(() => Complete(peers, [edited]));

		// 5246-6.2.1-5 lets records of different types interleave, but a ChangeCipherSpec switches the keys that the rest of the message would come under (RFC 5246, Section 7.1), and is sent "at the appropriate point" between messages (Section 7.4.9), so the server refuses one inside a message.
		await Assert.That(outcome).IsEqualTo(between ? "sent UnexpectedMessage" : "completed");
	}

	[Test]
	[Covers("5246-6.2.1-5")]
	[Arguments(TestProtocol.Tls12, true)]
	[Arguments(TestProtocol.Tls12, false)]
	public async Task ApplicationDataBetweenTheRecordsOfTheFinished_IsRefusedWithUnexpectedMessage(TestProtocol protocol, bool between)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptions());
		byte[] finished = [];
		peers.Server.Core.OutgoingMessageFilter = (type, body) =>
		{
			finished = type is HandshakeType.Finished ? body : finished;
			return body;
		};
		List<TlsRecord> flight = TlsRecords(peers.DeliverTo(peers.Server, peers.DeliverTo(peers.Client, peers.DeliverTo(peers.Server, peers.Start()))));
		int changeCipherSpec = flight.FindIndex(static record => record.Type is ContentType.ChangeCipherSpec);
		// The server's Finished went out as the first record under its keys; it goes again over two records numbered from 0 too (RFC 5246, Section 6.1), with application data between them or not.
		ApplicationWriteKeys(peers.Server).NextSequence = 0;
		byte[] message = [(byte)HandshakeType.Finished, 0, 0, (byte)finished.Length, .. finished];
		List<byte> edited = [.. Encode(flight.Take(changeCipherSpec + 1))];
		edited.AddRange(peers.Server.Core.ProtectRecord(ContentType.Handshake, message.AsSpan(0, 8)));
		if (between)
		{
			edited.AddRange(peers.Server.Core.ProtectRecord(ContentType.ApplicationData, "early"u8));
		}

		edited.AddRange(peers.Server.Core.ProtectRecord(ContentType.Handshake, message.AsSpan(8)));

		string outcome = Outcome(() => peers.DeliverTo(peers.Client, [[.. edited]]));

		// 5246-6.2.1-5 permits interleaving content types, but RFC 5246, Section 7.3 prohibits application data before the initial handshake completes.
		// So the client refuses application data between the two records of the server's Finished, and takes the Finished over the same two records without it.
		await Assert.That(finished.Length).IsEqualTo(12);
		await Assert.That(outcome).IsEqualTo(between ? "sent UnexpectedMessage" : "completed");
		await Assert.That(peers.Client.IsHandshakeComplete).IsEqualTo(!between);
	}

	[Test]
	[Covers("5246-6.2.1-5")]
	[Covers("5246-6.2.1-7")]
	[Covers("9846-5.1-4")]
	[MatrixDataSource]
	public async Task ApplicationDataBetweenTheRecordsOfAMessageAfterTheHandshake_IsDeliveredInTls12(
		[Matrix(TestProtocol.Tls12, TestProtocol.Tls13)] TestProtocol protocol,
		[Matrix(true, false)] bool fromServer)
	{
		using ProtocolPeers peers = Connect(protocol);
		(TlsEngineBase sender, TlsEngineBase receiver) = fromServer ? (peers.Server, peers.Client) : (peers.Client, peers.Server);
		// The first message of another handshake: a HelloRequest from the server, or a ClientHello from the client, whose body the receiver does not read before it refuses the renegotiation.
		byte[] message = fromServer ? [(byte)HandshakeType.HelloRequest, 0, 0, 0] : [(byte)HandshakeType.ClientHello, 0, 0, 2, 3, 3];
		byte[] records = [.. sender.Core.ProtectRecord(ContentType.Handshake, message.AsSpan(0, 2)), .. sender.Core.ProtectRecord(ContentType.ApplicationData, "between"u8),
			.. sender.Core.ProtectRecord(ContentType.Handshake, message.AsSpan(2))];
		byte[] delivered = [];

		string outcome = Outcome(() => delivered = peers.Receive(receiver, records).Data);

		// 5246-6.2.1-7: "Recipients MUST receive and process interleaved application layer traffic during handshakes subsequent to the first one on a connection": the application data between the records of the message that starts one is delivered, after which the message is read and the renegotiation refused with a warning no_renegotiation (RFC 5246, Section 7.2.2), as renegotiation is not supported.
		// In 1.3 nothing comes between the records of a handshake message (9846-5.1-4), so the receiver refuses the application data and delivers none.
		if (protocol is TestProtocol.Tls13)
		{
			await Assert.That(outcome).IsEqualTo("sent UnexpectedMessage");
			await Assert.That(delivered).IsEmpty();
			return;
		}

		peers.DeliverPending();
		await Assert.That(outcome).IsEqualTo("completed");
		await Assert.That(Encoding.ASCII.GetString(delivered)).IsEqualTo("between");
		await Assert.That(ReceivedAlerts(sender)).IsEqualTo("Warning NoRenegotiation");
		await AssertRoundTripAsync(peers);
	}

	/// <summary>Runs <paramref name="action" /> and says how it ended: "completed", or with the alert of the failure, "received X" from the peer or "sent X".</summary>
	private static string Outcome(Action action)
	{
		try
		{
			action();
			return "completed";
		}
		catch (Exception exception) when ((exception as TlsException ?? exception.InnerException as TlsException) is { } failure)
		{
			return $"{(failure.Error is TlsError.AlertReceived ? "received" : "sent")} {failure.Alert}";
		}
	}

	/// <summary>The alerts that a peer received, in order, as "Warning NoRenegotiation" for each.</summary>
	private static string ReceivedAlerts(TlsEngineBase peer)
	{
		return string.Join(",", (peer.DequeueAlerts() ?? []).Where(static alert => alert.IsReceived).Select(static alert => $"{alert.Level} {alert.Description}"));
	}

	/// <summary>
	/// Splits the unprotected record that holds the handshake message of <paramref name="type" /> in the middle of that message, and puts <paramref name="between" /> between the two halves.
	/// </summary>
	private static List<TlsRecord> Interrupt(List<TlsRecord> records, HandshakeType type, params TlsRecord[] between)
	{
		for (int index = 0; index < records.Count && records[index].Type is ContentType.Handshake; ++index)
		{
			byte[] payload = records[index].Payload;
			for (int offset = 0; offset + 4 <= payload.Length; offset += 4 + MessageLength(payload, offset))
			{
				if ((HandshakeType)payload[offset] == type)
				{
					int split = offset + 4 + MessageLength(payload, offset) / 2;
					TlsRecord head = records[index] with { Payload = payload.AsSpan(0, split).ToArray() };
					TlsRecord tail = records[index] with { Payload = payload.AsSpan(split).ToArray() };
					return [.. records.Take(index), head, .. between, tail, .. records.Skip(index + 1)];
				}
			}
		}

		throw new InvalidOperationException($"No unprotected {type} in the records.");

		static int MessageLength(byte[] payload, int offset)
		{
			return payload[offset + 1] << 16 | payload[offset + 2] << 8 | payload[offset + 3];
		}
	}
}
