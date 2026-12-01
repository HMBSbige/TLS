using Tls.Protocol;
using Tls.Records;
using static Tls.Tests.Conformance.ConformanceHandshake;
using static Tls.Tests.Conformance.StreamFlights;

namespace Tls.Tests.Conformance;

/// <summary>
/// The early data that a TLS 1.3 server, which rejects 0-RTT, skips (RFC 9846, Section 4.3.10): after a HelloRetryRequest, the records of type application_data before the second ClientHello; otherwise, under the handshake keys, the records that do not open before the first that does.
/// DTLS discards records that do not open anyway (RFC 9147, Section 4.5.2).
/// </summary>
public class Rfc9846EarlyDataSkippingTests : DtlsTestBase
{
	/// <summary>A record of early data, which no key of the server opens.</summary>
	private static readonly TlsRecord EarlyData = new(ContentType.ApplicationData, ProtocolVersion.Tls12, new byte[32]);

	private static readonly TlsRecord ChangeCipherSpec = new(ContentType.ChangeCipherSpec, ProtocolVersion.Tls12, [1]);

	[Test]
	[Covers("9846-4.3.10-6")]
	[Arguments(TestProtocol.Tls13, false)]
	[Arguments(TestProtocol.Tls13, true)]
	public async Task EarlyDataBeforeTheSecondClientHello_IsSkipped(TestProtocol protocol, bool changeCipherSpecFirst)
	{
		using ProtocolPeers peers = RetryingPeers(protocol);
		// RFC 9846, Appendix E.4: "If offering early data, the record is placed immediately after the first ClientHello", ahead of the early data.
		List<TlsRecord> firstFlight = [.. TlsRecords(peers.Start()), .. changeCipherSpecFirst ? [ChangeCipherSpec] : Array.Empty<TlsRecord>(), EarlyData];
		List<TlsRecord> retry = TlsRecords(peers.DeliverTo(peers.Server, [Encode(firstFlight)]));
		List<TlsRecord> secondHello = SecondClientHello(peers, retry);

		Complete(peers, [Encode([EarlyData, EarlyData, .. secondHello])]);

		// 9846-4.3.10-6: a server that requests "that the client send another ClientHello by responding with a HelloRetryRequest" then "ignores early data by skipping all records with an external content type of "application_data"", here the one after the first ClientHello and the two before the second.
		// A dummy ChangeCipherSpec is dropped (RFC 9846, Section 5) without ending the skipping.
		await Assert.That(ReadServerHello(protocol, Encode([retry[0]]))?.IsHelloRetryRequest).IsTrue();
		await Assert.That(peers.Server.NegotiatedProtocol).IsEqualTo(TestProtocol.Tls13);
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("9846-4.3.10-6")]
	[Covers("9846-5.1-4")]
	[Arguments(TestProtocol.Tls13)]
	public async Task EarlyDataBetweenTheRecordsOfTheSecondClientHello_IsRefusedWithUnexpectedMessage(TestProtocol protocol)
	{
		using ProtocolPeers peers = RetryingPeers(protocol);
		List<TlsRecord> retry = TlsRecords(peers.DeliverTo(peers.Server, [Encode([.. TlsRecords(peers.Start()), EarlyData])]));
		TlsRecord secondHello = SecondClientHello(peers, retry) is [{ Type: ContentType.Handshake } record] ? record : throw new InvalidOperationException("No second ClientHello in one record.");
		int half = secondHello.Payload.Length / 2;
		TlsRecord head = secondHello with { Payload = secondHello.Payload[..half] };
		TlsRecord tail = secondHello with { Payload = secondHello.Payload[half..] };

		TlsAlertDescription? alert = Refusal(() => Complete(peers, [Encode([head, EarlyData, tail])]));

		// 9846-5.1-4: "if a handshake message is split over two or more records, there MUST NOT be any other records between them": the first record of the second ClientHello ends the early data, and a record of application_data that interrupts it is an unexpected record (Section 5).
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.UnexpectedMessage);
		await Assert.That(peers.Server.Core.IsFaulted).IsTrue();
	}

	[Test]
	[Covers("9846-4.3.10-6")]
	[Covers("9846-5.1-4")]
	[Arguments(TestProtocol.Tls13)]
	public async Task EarlyDataAfterHandshakeBytesThatFollowTheFirstClientHello_IsRefusedWithUnexpectedMessage(TestProtocol protocol)
	{
		using ProtocolPeers peers = RetryingPeers(protocol);
		TlsRecord firstHello = TlsRecords(peers.Start()) is [{ Type: ContentType.Handshake } record] ? record : throw new InvalidOperationException("No first ClientHello in one record.");
		// The record of the first ClientHello ends with the first byte of the second, as a client that sends it before the HelloRetryRequest would.
		TlsRecord extended = firstHello with { Payload = [.. firstHello.Payload, (byte)HandshakeType.ClientHello] };
		List<TlsRecord> retry = TlsRecords(peers.DeliverTo(peers.Server, [Encode([extended])]));

		TlsAlertDescription? alert = Refusal(() => peers.DeliverTo(peers.Server, [Encode([EarlyData])]));

		// The second ClientHello has begun, in the record of the first, so the server skips no early data after it (9846-5.1-4).
		await Assert.That(ReadServerHello(protocol, Encode([retry[0]]))?.IsHelloRetryRequest).IsTrue();
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.UnexpectedMessage);
	}

	[Test]
	[Covers("9846-4.3.10-6")]
	[Covers("9846-5.2-3")]
	[Arguments(TestProtocol.Tls13)]
	public async Task RecordThatDoesNotOpenAfterTheSecondClientHello_IsRefusedWithBadRecordMac(TestProtocol protocol)
	{
		using ProtocolPeers peers = RetryingPeers(protocol);
		List<TlsRecord> retry = TlsRecords(peers.DeliverTo(peers.Server, [Encode([.. TlsRecords(peers.Start()), EarlyData])]));
		List<TlsRecord> secondHello = SecondClientHello(peers, retry);
		List<byte[]> serverFlight = peers.DeliverTo(peers.Server, [Encode(secondHello)]);

		TlsAlertDescription? alert = Refusal(() => peers.DeliverTo(peers.Server, [Encode([EarlyData])]));

		// The second ClientHello ended the early data, so the record that does not open under the client's handshake keys is no early data to skip.
		// 9846-5.2-3: "If the decryption fails, the receiver MUST terminate the connection with a "bad_record_mac" alert."
		await Assert.That(ReadServerHello(protocol, serverFlight[0])?.IsHelloRetryRequest).IsFalse();
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.BadRecordMac);
	}

	[Test]
	[Covers("9846-4.3.10-6")]
	[Covers("9846-5.2-3")]
	[Arguments(TestProtocol.Tls13)]
	public async Task EarlyDataWithoutAHelloRetryRequest_IsSkippedUntilARecordOpens(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptions());
		OfferEarlyData(peers);
		List<byte[]> serverFlight = peers.DeliverTo(peers.Server, [Encode([.. TlsRecords(peers.Start()), EarlyData, EarlyData])]);
		List<byte[]> clientFlight = peers.DeliverTo(peers.Client, serverFlight);

		Complete(peers, [Encode([EarlyData]), .. clientFlight]);
		TlsAlertDescription? alert = Refusal(() => peers.DeliverTo(peers.Server, [Encode([EarlyData])]));

		// 9846-4.3.10-6: a server that returns "a regular 1-RTT response" "skips past early data by attempting to deprotect received records using the handshake traffic key, discarding records which fail deprotection"; "once a record is deprotected successfully", one that fails is refused (9846-5.2-3).
		await Assert.That(ReadServerHello(protocol, serverFlight[0])?.IsHelloRetryRequest).IsFalse();
		await Assert.That(peers.Server.IsHandshakeComplete).IsTrue();
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.BadRecordMac);
	}

	/// <summary>
	/// Peers whose client offers early data and sends no key share for secp256r1, the server's only group, so the server answers with a HelloRetryRequest.
	/// </summary>
	private ProtocolPeers RetryingPeers(TestProtocol protocol)
	{
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.Secp256r1];
		ProtocolPeers peers = new(protocol, ClientOptions(protocol), serverOptions);
		OfferEarlyData(peers);
		return peers;
	}

	/// <summary>Has the client offer early_data in its first ClientHello, and not in the second, which may not offer it (RFC 9846, Section 4.3.10).</summary>
	private static void OfferEarlyData(ProtocolPeers peers)
	{
		Func<HandshakeType, byte[], byte[]> offer = EditClientHelloExtensions(static extensions => HandshakeEdits.Insert(extensions, new Extension((ushort)StreamRecords.EarlyDataExtension, [])), stream: true);
		int hellos = 0;
		peers.Client.Core.OutgoingMessageFilter = (type, body) => type is HandshakeType.ClientHello && hellos++ is 0 ? offer(type, body) : body;
	}

	/// <summary>The records of the second ClientHello that the client answers <paramref name="retry" /> with, without its ChangeCipherSpec of middlebox compatibility mode.</summary>
	private static List<TlsRecord> SecondClientHello(ProtocolPeers peers, List<TlsRecord> retry)
	{
		return [.. TlsRecords(peers.DeliverTo(peers.Client, [Encode(retry)])).Where(static record => record.Type is not ContentType.ChangeCipherSpec)];
	}
}
