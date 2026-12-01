using System.Buffers.Binary;
using Tls.Protocol;
using Tls.Records;
using static Tls.Tests.Conformance.ConformanceHandshake;
using static Tls.Tests.Conformance.HandshakeEdits;

namespace Tls.Tests.Conformance;

/// <summary>
/// The alerts that RFC 5246, Section 7.2.2 says are "always fatal and should never be observed in communication between proper implementations": unexpected_message, bad_record_mac, record_overflow, decompression_failure and decode_error.
/// Null compression excludes decompression_failure, and DTLS discards records that TLS rejects with bad_record_mac or record_overflow (RFC 6347, Section 4.1.2.1 and RFC 9147, Section 4.5.2).
/// </summary>
public class Rfc5246FatalAlertTests : DtlsTestBase
{
	private static readonly TlsAlertDescription[] AlwaysFatal =
	[
		TlsAlertDescription.UnexpectedMessage,
		TlsAlertDescription.BadRecordMac,
		TlsAlertDescription.RecordOverflow,
		// decompression_failure (30), which TlsAlertDescription does not name.
		(TlsAlertDescription)30,
		TlsAlertDescription.DecodeError
	];

	[Test]
	[Covers("5246-7.2.2-C1")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task PeersOfTheLibrary_ObserveNoneOfTheseAlerts(TestProtocol protocol)
	{
		using ProtocolPeers peers = Connect(protocol);
		await AssertRoundTripAsync(peers);
		peers.DeliverTo(peers.Server, [peers.Client.Shutdown()]);
		List<TlsAlert> alerts = [.. peers.Client.DequeueAlerts() ?? [], .. peers.Server.DequeueAlerts() ?? []];

		// 5246-7.2.2-C1: these alerts "should never be observed in communication between proper implementations": a handshake, data each way and the closure sends and receives close_notify alone.
		await Assert.That(alerts).IsNotEmpty();
		await Assert.That(alerts).All(static alert => alert.Description is TlsAlertDescription.CloseNotify);
		await Assert.That(alerts).DoesNotContain(static alert => AlwaysFatal.Contains(alert.Description));
	}

	[Test]
	[Covers("5246-7.2.2-C1")]
	[MatrixDataSource]
	public async Task UnexpectedMessageAndDecodeError_AreSentAsFatalAlerts(
		[Matrix(TestProtocol.Tls12, TestProtocol.Tls13, TestProtocol.Dtls12, TestProtocol.Dtls13)] TestProtocol protocol,
		[Matrix(TlsAlertDescription.UnexpectedMessage, TlsAlertDescription.DecodeError)] TlsAlertDescription expected)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), WithCookie(protocol, ServerOptions(), cookieRequired: false));
		TlsEngineBase refusing = expected is TlsAlertDescription.UnexpectedMessage ? peers.Client : peers.Server;
		byte[] message;
		if (expected is TlsAlertDescription.UnexpectedMessage)
		{
			// An unprotected ServerHelloDone where the client waits for the ServerHello or a HelloRetryRequest, or in DTLS a HelloVerifyRequest too.
			peers.Start();
			message = EncodePlaintextMessage(protocol, HandshakeType.ServerHelloDone, []);
		}
		else
		{
			// A ClientHello whose server_name holds an empty list, which ServerNameList<1..2^16-1> does not allow (RFC 6066, Section 3).
			ClientHello hello = FirstClientHello(protocol, ClientOptions(protocol));
			message = EncodePlaintextMessage(protocol, HandshakeType.ClientHello, With(hello, extensions: Replace(hello.Extensions, new Extension(ExtensionType.ServerName, [0, 0]))).Encode());
		}

		TlsAlertDescription? alert = Refusal(() => peers.DeliverTo(refusing, [message]));

		// 5246-7.2.2-C1: unexpected_message and decode_error are "always fatal": the level of the alert is fatal (2), and the peer goes no further.
		await Assert.That(alert).IsEqualTo(expected);
		await Assert.That(string.Join(",", UnprotectedAlerts(protocol, peers.Drain(refusing)).Select(static alert => Convert.ToHexString(alert.Payload)))).IsEqualTo($"02{(byte)expected:X2}");
		await Assert.That(refusing.Core.IsFaulted).IsTrue();
	}

	[Test]
	[Covers("5246-7.2.2-C1")]
	[MatrixDataSource]
	public async Task BadRecordMacAndRecordOverflow_AreSentAsFatalAlerts(
		[Matrix(TestProtocol.Tls12, TestProtocol.Tls13)] TestProtocol protocol,
		[Matrix(TlsAlertDescription.BadRecordMac, TlsAlertDescription.RecordOverflow)] TlsAlertDescription expected)
	{
		using ProtocolPeers peers = Connect(protocol);
		byte[] record;
		if (expected is TlsAlertDescription.BadRecordMac)
		{
			// A record of the client whose tag does not verify.
			record = peers.Write(peers.Client, "data"u8);
			record[^1] ^= 1;
		}
		else
		{
			// The header of a record longer than any TLSCiphertext (RFC 5246, Section 6.2.3; RFC 9846, Section 5.2).
			int length = (protocol is TestProtocol.Tls13 ? StreamRecords.MaxCiphertextLength : StreamRecords.MaxCiphertextLength12) + 1;
			record = [(byte)ContentType.ApplicationData, 3, 3, 0, 0];
			BinaryPrimitives.WriteUInt16BigEndian(record.AsSpan(3), (ushort)length);
		}

		TlsAlertDescription? sent = Refusal(() => peers.DeliverTo(peers.Server, [record]));
		TlsAlertDescription? received = Refusal(() => peers.DeliverTo(peers.Client, peers.Drain(peers.Server)));
		TlsAlert alert = default;
		while (peers.Client.TryDequeueAlert(out TlsAlert next))
		{
			alert = next.IsReceived ? next : alert;
		}

		// 5246-7.2.2-C1: bad_record_mac and record_overflow are "always fatal": the client reads a fatal alert, under the keys that protect the server's records, and the connection is over.
		await Assert.That(sent).IsEqualTo(expected);
		await Assert.That(received).IsEqualTo(expected);
		await Assert.That(alert).IsEqualTo(new TlsAlert(TlsAlertLevel.Fatal, expected, IsReceived: true));
		await Assert.That(peers.Server.Core.IsFaulted).IsTrue();
		await Assert.That(peers.Client.Core.IsFaulted).IsTrue();
	}
}
