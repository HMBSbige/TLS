using System.Text;
using Tls.Protocol;
using Tls.Tests.Conformance;

namespace Tls.Tests;

/// <summary>
/// The record types of TLS, the only ones a connection writes, which it reads in any order (RFC 5246, Section 6, and RFC 9846, Section 5); the DTLS types of connection IDs and return routability have tests of their own.
/// </summary>
public class StreamRecordTypeTests : ProtocolTestBase
{
	/// <summary>The record types that RFC 5246 defines and RFC 9846 keeps.</summary>
	private static readonly ContentType[] TlsTypes = [ContentType.ChangeCipherSpec, ContentType.Alert, ContentType.Handshake, ContentType.ApplicationData];

	[Test]
	[Covers("5246-6-1")]
	[Covers("9846-5-5")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.TlsPipe12)]
	[Arguments(TestProtocol.TlsPipe13)]
	public async Task Connection_WritesOnlyTheRecordTypesOfTls(TestProtocol protocol, CancellationToken cancellationToken)
	{
		// The connection writes all it can: the handshake, the tickets of 1.3, data and, in 1.3, KeyUpdates both ways, and close_notify both ways.
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, ClientOptions(protocol), ServerOptions(), cancellationToken);
		await transports.AssertRoundTripAsync(cancellationToken);
		if (protocol.Versions is DtlsProtocols.Dtls13)
		{
			transports.Client.UpdateKeys(requestPeerUpdate: true);
			await transports.AssertRoundTripAsync(cancellationToken);
		}

		await transports.Client.ShutdownAsync(cancellationToken);
		int atServer = await transports.Server.ReceiveAsync(new byte[16], cancellationToken);
		await transports.Server.ShutdownAsync(cancellationToken);
		int atClient = await transports.Client.ReceiveAsync(new byte[16], cancellationToken);

		// Each end read all the other wrote, through its close_notify, and would have refused an unknown type with unexpected_message, the inner types of 1.3's protected records too, which all go as application_data (RFC 9846, Sections 5 and 5.2).
		await Assert.That(atServer).IsEqualTo(-1);
		await Assert.That(atClient).IsEqualTo(-1);
		foreach (ProtocolTransport end in (ProtocolTransport[])[transports.Client, transports.Server])
		{
			byte[][] sent = end.Sent;
			List<TlsRecord> records = ConformanceHandshake.TlsRecords(sent);

			// Whole records, back to back, so no byte goes unread.
			await Assert.That(records.Sum(static record => TlsRecord.HeaderLength + record.Payload.Length)).IsEqualTo(sent.Sum(static chunk => chunk.Length));
			await Assert.That(records.Select(static record => record.Type).Distinct().Except(TlsTypes)).IsEmpty();
			await Assert.That(records).Any(static record => record.Type is ContentType.Handshake);
			await Assert.That(records).Any(static record => record.Type is ContentType.ApplicationData);
		}
	}

	[Test]
	[Covers("5246-6.2.1-5")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	public async Task RecordsOfDifferentTypes_AreReadInTheOrderTheyArrive(TestProtocol protocol)
	{
		using ProtocolPeers peers = Connect(protocol);
		byte[] one = peers.Server.WriteRecord("one"u8);
		byte[] warning = peers.Server.Core.ProtectRecord(ContentType.Alert, [1, (byte)TlsAlertDescription.UserCanceled]);
		// A handshake message after the handshake: a HelloRequest in 1.2, which the client declines with no_renegotiation (RFC 5246, Section 7.4.1.1), and a KeyUpdate in 1.3, after which the server writes under its next keys (RFC 9846, Section 4.7.3).
		if (protocol is TestProtocol.Tls12)
		{
			peers.Server.Core.SendPostHandshakeMessage(HandshakeType.HelloRequest, []);
		}
		else
		{
			peers.Server.Core.UpdateKeys();
		}

		byte[] handshake = [.. peers.Drain(peers.Server).SelectMany(static bytes => bytes)];
		byte[] two = peers.Server.WriteRecord("two"u8);
		byte[] interleaved = [.. one, .. warning, .. handshake, .. two];

		byte[] first = peers.Read(peers.Client, interleaved);
		byte[] second = peers.Read(peers.Client, []);
		List<TlsAlert> alerts = peers.Client.DequeueAlerts() ?? [];

		// RFC 5246, Section 6.2.1: the data of different types comes interleaved in one stream, which the client takes record by record: the data on either side of the alert and the handshake message, which it acts on in between.
		List<TlsRecord> records = ConformanceHandshake.TlsRecords([interleaved]);
		await Assert.That(records).Count().IsEqualTo(4);
		if (protocol is TestProtocol.Tls12)
		{
			await Assert.That(records.Select(static record => record.Type)).IsSequenceEqualTo([ContentType.ApplicationData, ContentType.Alert, ContentType.Handshake, ContentType.ApplicationData]);
		}

		await Assert.That(Encoding.ASCII.GetString(first)).IsEqualTo("one");
		await Assert.That(Encoding.ASCII.GetString(second)).IsEqualTo("two");
		List<TlsAlert> expected = [new(TlsAlertLevel.Warning, TlsAlertDescription.UserCanceled, true)];
		if (protocol is TestProtocol.Tls12)
		{
			expected.Add(new TlsAlert(TlsAlertLevel.Warning, TlsAlertDescription.NoRenegotiation, false));
		}

		await Assert.That(alerts).IsSequenceEqualTo(expected);
	}
}
