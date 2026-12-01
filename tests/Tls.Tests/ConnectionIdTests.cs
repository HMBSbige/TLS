using Tls.Protocol;
using Tls.Tests.Conformance;
using TUnit.Assertions.Enums;

namespace Tls.Tests;

public class ConnectionIdTests : DtlsTestBase
{
	private static readonly byte[] ServerId = [0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58];
	private static readonly byte[] ClientId = [0xC1, 0xC2, 0xC3, 0xC4];

	[Test]
	[Covers("9146-3-1")]
	[Covers("9146-3-2")]
	[Covers("9146-3-4")]
	[Covers("9146-3-7")]
	[Covers("9147-4-8")]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task BothSides_WriteTheIdTheOtherAskedFor(DtlsProtocols protocol)
	{
		using DtlsEngine client = ClientEngine(protocol, new DtlsEngineOptions { ConnectionId = ClientId });
		using DtlsEngine server = ServerEngine(options: new DtlsEngineOptions { ConnectionId = ServerId });
		new SessionPump(client, server).Handshake();

		byte[] toServer = SessionPump.Write(client, "ping"u8);
		byte[] toClient = SessionPump.Write(server, "pong"u8);

		await Assert.That(Convert.ToHexString(client.PeerConnectionId.Span)).IsEqualTo(Convert.ToHexString(ServerId));
		await Assert.That(Convert.ToHexString(server.PeerConnectionId.Span)).IsEqualTo(Convert.ToHexString(ClientId));
		await Assert.That(Convert.ToHexString(server.LocalConnectionId.Span)).IsEqualTo(Convert.ToHexString(ServerId));
		await Assert.That(DtlsEngine.TryGetConnectionId(toServer, ServerId.Length, out ReadOnlySpan<byte> serverId) && serverId.SequenceEqual(ServerId)).IsTrue();
		await Assert.That(DtlsEngine.TryGetConnectionId(toClient, ClientId.Length, out ReadOnlySpan<byte> clientId) && clientId.SequenceEqual(ClientId)).IsTrue();
		await Assert.That(SessionPump.Read(server, toServer)).IsEquivalentTo("ping"u8.ToArray(), EqualityComparer<byte>.Default, CollectionOrdering.Matching);
		await Assert.That(SessionPump.Read(client, toClient)).IsEquivalentTo("pong"u8.ToArray(), EqualityComparer<byte>.Default, CollectionOrdering.Matching);
	}

	[Test]
	[Covers("9146-3-3")]
	[Covers("9146-3-8")]
	[Covers("9147-5.1-14")]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task OnlyTheServerAsks_RecordsToTheClientCarryNoId(DtlsProtocols protocol)
	{
		using DtlsEngine client = ClientEngine(protocol);
		using DtlsEngine server = ServerEngine(options: new DtlsEngineOptions { ConnectionId = ServerId });
		new SessionPump(client, server).Handshake();

		byte[] toServer = SessionPump.Write(client, "ping"u8);
		byte[] toClient = SessionPump.Write(server, "pong"u8);

		await Assert.That(DtlsEngine.TryGetConnectionId(toServer, ServerId.Length, out _)).IsTrue();
		await Assert.That(DtlsEngine.TryGetConnectionId(toClient, ServerId.Length, out _)).IsFalse();
		await Assert.That(server.PeerConnectionId.IsEmpty).IsTrue();
		await Assert.That(SessionPump.Read(server, toServer)).IsEquivalentTo("ping"u8.ToArray(), EqualityComparer<byte>.Default, CollectionOrdering.Matching);
		await Assert.That(SessionPump.Read(client, toClient)).IsEquivalentTo("pong"u8.ToArray(), EqualityComparer<byte>.Default, CollectionOrdering.Matching);
	}

	[Test]
	[Covers("5246-6-1")]
	[Covers("9146-3-3")]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task NeitherSideAsks_RecordsCarryNoId(DtlsProtocols protocol)
	{
		using DtlsEngine client = ClientEngine(protocol);
		using DtlsEngine server = ServerEngine();
		new SessionPump(client, server).Handshake();

		byte[] toServer = SessionPump.Write(client, "ping"u8);

		await Assert.That(DtlsEngine.TryGetConnectionId(toServer, 8, out _)).IsFalse();
		await Assert.That(client.PeerConnectionId.IsEmpty).IsTrue();
		await Assert.That(SessionPump.Read(server, toServer)).IsEquivalentTo("ping"u8.ToArray(), EqualityComparer<byte>.Default, CollectionOrdering.Matching);
	}

	[Test]
	public async Task TryGetConnectionId_RefusesALengthThatIsNotPositive()
	{
		byte[] datagram = [(byte)ContentType.Tls12Cid, 0xFE, 0xFD, 0, 1, 0, 0, 0, 0, 0, 1, 0, 0];

		await Assert.That(() => DtlsEngine.TryGetConnectionId(datagram, 0, out _)).Throws<ArgumentOutOfRangeException>();
		await Assert.That(() => DtlsEngine.TryGetConnectionId(datagram, -1, out _)).Throws<ArgumentOutOfRangeException>();
	}

	[Test]
	[Covers("9147-7.1-4")]
	[Covers("9147-9-2")]
	[Covers("9147-9-13")]
	public async Task RequestConnectionId_IsAnsweredWithNewConnectionId()
	{
		ManualTimeProvider time = new();
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { ConnectionId = ClientId, TimeProvider = time });
		using DtlsEngine server = ServerEngine(options: new DtlsEngineOptions { ConnectionId = ServerId, TimeProvider = time });
		new SessionPump(client, server).Handshake();

		// num_cids: 2.
		client.Core.SendPostHandshakeMessage(HandshakeType.RequestConnectionId, [2]);
		SessionPump.Receive(server, SessionPump.Drain(client));
		SessionPump.Receive(client, SessionPump.Drain(server));
		time.Advance(client.Core.AckTimeout ?? throw new InvalidOperationException("No ACK is scheduled."));
		client.HandleTimeout();

		// RFC 9147, Section 9: the server answers, here with no spare IDs as it has no generator, and the client acknowledges the NewConnectionId (Section 7), on its ACK timer.
		await Assert.That(client.HasPendingOutput).IsTrue();
		await Assert.That(Convert.ToHexString(client.PeerConnectionId.Span)).IsEqualTo(Convert.ToHexString(ServerId));
	}

	[Test]
	[Covers("9147-9-11")]
	public async Task RequestConnectionIdThatTheCloseNotifyOvertook_GetsNoAnswer()
	{
		ManualTimeProvider time = new();
		byte issued = 0;
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { ConnectionId = ClientId, TimeProvider = time, SpareConnectionIdCount = 0 });
		using DtlsEngine server = ServerEngine(options: new DtlsEngineOptions { ConnectionId = ServerId, TimeProvider = time, ConnectionIdGenerator = destination => { destination.Fill(++issued); return true; } });
		new SessionPump(client, server) { Time = time }.Handshake();
		List<(HandshakeType Type, byte[] Body)> sent = HandshakeEdits.RecordMessages(server);
		int issuedBefore = issued;

		// The client asks for two connection IDs, then sends close_notify, which overtakes the request on the way.
		client.Core.SendPostHandshakeMessage(HandshakeType.RequestConnectionId, [2]);
		List<byte[]> request = SessionPump.Drain(client);
		byte[] closeNotify = new byte[256];
		client.Shutdown(closeNotify, out int written);
		SessionPump.Receive(server, [closeNotify[..written]]);
		SessionPump.Receive(server, request);
		time.Advance(server.Core.AckTimeout ?? throw new InvalidOperationException("No ACK is scheduled."));
		server.HandleTimeout();

		// The request comes before the close_notify by its record number, so the server reads it (RFC 9147, Section 5.10) and acknowledges it, but the connection IDs it asks for are those the client would write in its records, of which the server reads none after the close_notify: none is issued, and no NewConnectionId goes out.
		await Assert.That(SessionPump.Drain(server)).HasSingleItem();
		await Assert.That(sent).IsEmpty();
		await Assert.That((int)issued).IsEqualTo(issuedBefore);
		await Assert.That(server.Core.WaitingFlightCount).IsEqualTo(0);
	}

	[Test]
	public async Task NewConnectionIdWithAnUnknownUsage_EndsTheSessionWithIllegalParameter()
	{
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { ConnectionId = ClientId });
		using DtlsEngine server = ServerEngine(options: new DtlsEngineOptions { ConnectionId = ServerId });
		new SessionPump(client, server).Handshake();

		// One new connection ID, then a usage that is neither cid_immediate (0) nor cid_spare (1).
		server.Core.SendPostHandshakeMessage(HandshakeType.NewConnectionId, [0x00, 0x05, 0x04, 0x61, 0x62, 0x63, 0x64, 0x02]);

		// RFC 9846, Section 6: an invalid enum value is illegal_parameter.
		TlsException? failure = await Assert.That(() => SessionPump.Receive(client, SessionPump.Drain(server))).Throws<TlsException>();
		await Assert.That(failure?.Alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Covers("6347-4.1.2.6-3")]
	[Covers("9146-6-1")]
	[Covers("9147-4.5.1-3")]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task NewerRecord_AllowsAPeerAddressUpdateButAReplayDoesNot(DtlsProtocols protocol)
	{
		using DtlsEngine client = ClientEngine(protocol);
		using DtlsEngine server = ServerEngine(options: new DtlsEngineOptions { ConnectionId = ServerId });
		new SessionPump(client, server).Handshake();
		byte[] first = SessionPump.Write(client, "one"u8);
		byte[] second = SessionPump.Write(client, "two"u8);

		SessionPump.Read(server, second);
		bool afterNewest = server.CanUpdatePeerAddress;
		SessionPump.Read(server, first);
		bool afterOlder = server.CanUpdatePeerAddress;
		server.Read(second, new byte[16], out _, out _);
		bool afterReplay = server.CanUpdatePeerAddress;

		await Assert.That(afterNewest).IsTrue();
		await Assert.That(afterOlder).IsFalse();
		await Assert.That(afterReplay).IsFalse();
	}

	[Test]
	[Covers("9146-3-2")]
	public async Task ConnectionIdTooLongForTheDatagramSize_IsRefusedWithHandshakeFailure()
	{
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls13);
		using DtlsConfiguration serverContext = ServerContext();
		// In 256-byte datagrams a 230-byte connection ID leaves no room for a handshake fragment.
		using DtlsEngine client = new(clientContext, new DtlsEngineOptions { DatagramMtu = EngineCore.MinDatagramMtu });
		using DtlsEngine server = new(serverContext, new DtlsEngineOptions { ConnectionId = new byte[230] });

		// RFC 9146, Section 3: the client must send the server's connection ID, which cannot fit beside the records it writes.
		TlsException? failure = await Assert.That(() => new SessionPump(client, server).Handshake()).Throws<TlsException>();
		await Assert.That(failure?.Alert).IsEqualTo(TlsAlertDescription.HandshakeFailure);
	}

	[Test]
	[Covers("9147-9-4")]
	public async Task SpareConnectionIdTooLongForTheDatagramSize_IsDiscarded()
	{
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { DatagramMtu = EngineCore.MinDatagramMtu });
		using DtlsEngine server = ServerEngine(options: new DtlsEngineOptions { ConnectionId = new byte[4] });
		new SessionPump(client, server).Handshake();
		int sparesBefore = client.Core.SparePeerConnectionIdCount;
		byte[] spare = new byte[255];
		spare.AsSpan().Fill(0xA5);

		// A cid_spare NewConnectionId whose only ID leaves no room for a handshake fragment in 256-byte datagrams; the client need never use a spare.
		server.Core.SendPostHandshakeMessage(HandshakeType.NewConnectionId, [0x01, 0x00, 0xFF, .. spare, 0x01]);
		SessionPump.Receive(client, SessionPump.Drain(server));

		await Assert.That(client.Core.IsFaulted).IsFalse();
		await Assert.That(client.Core.SparePeerConnectionIdCount).IsEqualTo(sparesBefore);
		await Assert.That(SessionPump.Read(server, SessionPump.Write(client, "data"u8)).AsSpan().SequenceEqual("data"u8)).IsTrue();
	}

	[Test]
	[Covers("9147-9-14")]
	public async Task RequestConnectionIdBeyondTheUnfulfilled_IsRefusedWithTooManyCidsRequested()
	{
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13);
		using DtlsEngine server = ServerEngine(options: new DtlsEngineOptions { ConnectionId = ServerId });
		new SessionPump(client, server).Handshake();

		// Three requests for one more connection ID, while none of the answers reaches the client.
		for (int request = 0; request < 3; ++request)
		{
			client.Core.SendPostHandshakeMessage(HandshakeType.RequestConnectionId, [1]);
		}

		// RFC 9147, Section 9: no request comes while one is unfulfilled, and an endpoint may refuse too many with too_many_cids_requested.
		TlsException? failure = await Assert.That(() => SessionPump.Receive(server, SessionPump.Drain(client))).Throws<TlsException>();
		await Assert.That(failure?.Alert).IsEqualTo(TlsAlertDescription.TooManyCidsRequested);
	}
}
