using System.Buffers.Binary;
using Tls.Protocol;
using Tls.Records;
using static Tls.Tests.Conformance.ConformanceHandshake;

namespace Tls.Tests.Conformance;

/// <summary>
/// What the IoT profile of RFC 7925 asks of the hello messages (Section 12), and the features that it recommends and the library leaves out for the reasons in their requirements: heartbeat (Section 10) and False Start (Section 21).
/// </summary>
public class Rfc7925ProfileTests : DtlsTestBase
{
	/// <summary>heartbeat (RFC 6520, Section 2), which the library neither offers nor answers.</summary>
	private const ExtensionType Heartbeat = (ExtensionType)15;

	/// <summary>The content type of heartbeat records (RFC 6520, Section 6).</summary>
	private const byte HeartbeatContentType = 24;

	[Test]
	[Covers("7925-10-1")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task HeartbeatExtension_IsNeitherOfferedNorAnswered(TestProtocol protocol)
	{
		ClientHello own = ClientHelloIn(protocol, ProtocolPeers.FirstFlight(protocol, ClientOptions(protocol)));
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptions());
		// The client offers heartbeat as a peer that uses it does, with the mode peer_allowed_to_send (RFC 6520, Section 2).
		peers.Client.Core.OutgoingMessageFilter = EditClientHelloExtensions(static extensions => HandshakeEdits.Insert(extensions, new Extension(Heartbeat, [1])), protocol.IsStream);
		List<Extension> answered = CaptureServerExtensions(peers.Server);

		peers.Handshake();

		// 7925-10-1: "For server-initiated messages, the heartbeat extension is RECOMMENDED"; the library does not support it, an exception that the RECOMMENDED allows, with the reasons in the requirement.
		// Its client offers none, and its server leaves the extension of a client unanswered, as "Servers MUST ignore unrecognized extensions" (RFC 9846, Section 4.2.2), and the handshake completes without it.
		await Assert.That(own.FindExtension(Heartbeat)).IsNull();
		await Assert.That(answered).IsNotEmpty();
		await Assert.That(answered).DoesNotContain(static extension => extension.Type == (ushort)Heartbeat);
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("7925-10-1")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task HeartbeatRecord_EndsATlsConnection_AndIsDroppedOverDtls(TestProtocol protocol)
	{
		using ProtocolPeers peers = Connect(protocol);
		// A HeartbeatRequest (RFC 6520, Section 4): its type, a payload length of 3, the payload and 16 bytes of padding, in a record of content type 24 with the header of 1.2 in either version.
		// The record type determines the result before the heartbeat payload is parsed.
		byte[] message = [1, 0, 3, 1, 2, 3, .. new byte[16]];
		byte[] record = protocol.IsStream
			? [HeartbeatContentType, 3, 3, 0, (byte)message.Length, .. message]
			: [HeartbeatContentType, 0xFE, 0xFD, 0, 1, 0, 0, 0, 0, 0, 40, 0, (byte)message.Length, .. message];
		TlsEngineStatus status = default;

		TlsAlertDescription? alert = Refusal(() => status = peers.Receive(peers.Server, record).Status);

		// 7925-10-1: without heartbeat support, a heartbeat record has a content type that the library does not know.
		// TLS ends the connection with unexpected_message, as RFC 5246, Section 6 and RFC 9846, Section 5 require of an unexpected record type; DTLS discards it as an invalid record (RFC 6347, Section 4.1.2.7; RFC 9147, Section 4.5.2), and the connection goes on.
		if (protocol.IsStream)
		{
			await Assert.That(alert).IsEqualTo(TlsAlertDescription.UnexpectedMessage);
			return;
		}

		await Assert.That(alert).IsNull();
		await Assert.That(status).IsEqualTo(TlsEngineStatus.NeedMoreData);
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("7925-21-1")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task WriteBeforeTheHandshakeCompletes_IsRefused(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptions());
		peers.Client.Handshake([], out _);

		// 7925-21-1 recommends False Start; the library does not do it, an exception that the RECOMMENDED allows, for the reasons the requirement gives.
		// A write before the handshake completes is refused and leaves the handshake as it was.
		await Assert.That(() => peers.Write(peers.Client, "early"u8)).Throws<InvalidOperationException>();
		peers.Handshake();
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("7925-21-1")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task FullHandshakeOf12_SendsNoApplicationDataBeforeTheServersFinished(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptions());
		// The client's flights up to the one with its ChangeCipherSpec and Finished, after which False Start would write.
		List<byte[]> toServer = peers.Start();
		List<byte[]> clientSent = [.. toServer];
		for (int round = 0; round < 4 && !ContentTypes(protocol, toServer).Contains(ContentType.ChangeCipherSpec); ++round)
		{
			toServer = peers.DeliverTo(peers.Client, peers.DeliverTo(peers.Server, toServer));
			clientSent.AddRange(toServer);
		}

		bool completeAfterItsFinished = peers.Client.IsHandshakeComplete;
		await Assert.That(() => peers.Write(peers.Client, "early"u8)).Throws<InvalidOperationException>();
		peers.DeliverTo(peers.Client, peers.DeliverTo(peers.Server, toServer));

		// 7925-21-1: False Start (RFC 7918) would let the client write once it has sent its Finished, before the server's arrives.
		// The library does not, an exception that the RECOMMENDED allows: until the server's Finished the client's handshake is not complete, a write is refused, and what the client sent holds no application data; once it arrives, the client writes.
		await Assert.That(ContentTypes(protocol, toServer)).Contains(ContentType.ChangeCipherSpec);
		await Assert.That(completeAfterItsFinished).IsFalse();
		await Assert.That(ContentTypes(protocol, clientSent)).DoesNotContain(ContentType.ApplicationData);
		await Assert.That(peers.Client.IsHandshakeComplete).IsTrue();
		await AssertRoundTripAsync(peers);
	}

	/// <summary>The content types of the records of what a peer sent: the TLS records of its bytes, or the records of its datagrams of DTLS 1.2.</summary>
	private static List<ContentType> ContentTypes(TestProtocol protocol, List<byte[]> sent)
	{
		if (protocol.IsStream)
		{
			return [.. TlsRecords(sent).Select(static record => record.Type)];
		}

		List<ContentType> types = [];
		foreach (byte[] datagram in sent)
		{
			ReadOnlySpan<byte> rest = datagram;
			while (RecordFramer.TryRead(rest, 0, out RawRecord record))
			{
				types.Add(record.Type);
				rest = rest.Slice(record.Length);
			}
		}

		return types;
	}

	[Test]
	[Covers("7925-12-1")]
	[Arguments(TestProtocol.Tls13, 0u)]
	[Arguments(TestProtocol.Tls13, uint.MaxValue)]
	[Arguments(TestProtocol.Dtls13, 0u)]
	[Arguments(TestProtocol.Dtls13, uint.MaxValue)]
	public async Task HelloRandomsWithAnyTime_AreAccepted(TestProtocol protocol, uint time)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptions());
		// The first four bytes of each random, gmt_unix_time in TLS 1.2, say a time decades away from now; the transcript keeps the edit.
		peers.Client.Core.OutgoingMessageFilter = (type, body) => type is HandshakeType.ClientHello ? WithTime(body, time) : body;
		peers.Server.Core.OutgoingMessageFilter = (type, body) => type is HandshakeType.ServerHello && !ServerHello.Parse(body).IsHelloRetryRequest ? WithTime(body, time) : body;

		peers.Handshake();

		// 7925-12-1: "it is RECOMMENDED that the receiver of a ClientHello or ServerHello does not assume that the value in "Random.gmt_unix_time" is an accurate representation of the current time and instead treats it as an opaque random string".
		await AssertRoundTripAsync(peers);
	}

	/// <summary>A hello body with the first four bytes of its random, which follows the two-byte version, set to <paramref name="time" />.</summary>
	private static byte[] WithTime(byte[] body, uint time)
	{
		byte[] edited = (byte[])body.Clone();
		BinaryPrimitives.WriteUInt32BigEndian(edited.AsSpan(2), time);
		return edited;
	}
}
