using Tls.Protocol;
using Tls.Records;
using TUnit.Assertions.Enums;
using static Tls.Tests.Conformance.HandshakeEdits;

namespace Tls.Tests.Conformance;

/// <summary>Spare connection IDs, RequestConnectionId and new connection IDs for new paths (RFC 9147, Sections 5.8.4, 9 and 11; RFC 9853, Section 9).</summary>
public class Rfc9147ConnectionIdUpdateTests : DtlsTestBase
{
	private static readonly byte[] ClientId = [0xC1, 0xC2, 0xC3, 0xC4];
	private static readonly byte[] ServerId = [0x51, 0x52, 0x53, 0x54];

	[Test]
	[Covers("9147-9-3")]
	[Covers("9147-9-10")]
	[Covers("9147-9-11")]
	public async Task RequestConnectionId_IsAnsweredWithTheIdsAskedFor_WhichThePeerThenWrites()
	{
		ManualTimeProvider time = new();
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { ConnectionId = ClientId, TimeProvider = time, SpareConnectionIdCount = 3 });
		using DtlsEngine server = ServerEngine(options: new DtlsEngineOptions { ConnectionId = ServerId, TimeProvider = time, ConnectionIdGenerator = Counter(0xE0) });
		List<(HandshakeType Type, byte[] Body)> fromClient = RecordMessages(client);
		List<(HandshakeType Type, byte[] Body)> fromServer = RecordMessages(server);
		new SessionPump(client, server) { Time = time }.Handshake();
		byte[] request = Single(fromClient, HandshakeType.RequestConnectionId);
		(List<string> ids, byte usage) = ParseNewConnectionId(Single(fromServer, HandshakeType.NewConnectionId));

		bool switched = client.UseNewPeerConnectionId();
		byte[] record = SessionPump.Write(client, "ping"u8);
		DtlsEngine.TryGetConnectionId(record, ServerId.Length, out ReadOnlySpan<byte> written);
		string writtenId = Convert.ToHexString(written);

		// 9147-9-10: a session that writes a connection ID asks for spares after the handshake, as many as it keeps; 9147-9-11: "Endpoints SHOULD respond to RequestConnectionId by sending a NewConnectionId with usage "cid_spare" containing num_cids CIDs"; 9147-9-3: the first one goes to the next path, and the server reads the record that carries it.
		await Assert.That(Convert.ToHexString(request)).IsEqualTo("03");
		await Assert.That(usage).IsEqualTo((byte)1);
		await Assert.That(string.Join(",", ids)).IsEqualTo("E0000001,E0000002,E0000003");
		await Assert.That(switched).IsTrue();
		await Assert.That(writtenId).IsEqualTo("E0000001");
		await Assert.That(SessionPump.Read(server, record)).IsEquivalentTo("ping"u8.ToArray(), EqualityComparer<byte>.Default, CollectionOrdering.Matching);
	}

	[Test]
	[Covers("9147-9-13")]
	public async Task ExcessiveRequests_GetFewerIds()
	{
		ManualTimeProvider time = new();
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { TimeProvider = time, SpareConnectionIdCount = 0 });
		using DtlsEngine server = ServerEngine(options: new DtlsEngineOptions { ConnectionId = ServerId, TimeProvider = time, ConnectionIdGenerator = Counter(0xE0) });
		SessionPump pump = new(client, server) { Time = time };
		pump.Handshake();
		List<(HandshakeType Type, byte[] Body)> fromServer = RecordMessages(server);

		List<int> answered = [];
		for (int request = 0; request < 3; ++request)
		{
			// num_cids: 255.
			client.Core.SendPostHandshakeMessage(HandshakeType.RequestConnectionId, [255]);
			pump.Exchange();
			answered.Add(ParseNewConnectionId(fromServer[^1].Body).Ids.Count);
		}

		// 9147-9-13: "An endpoint MAY handle requests which it considers excessive by responding with a NewConnectionId message containing fewer than num_cids CIDs, including no CIDs at all": 8 at once, 16 over the session.
		await Assert.That(string.Join(",", answered)).IsEqualTo("8,8,0");
	}

	[Test]
	[Covers("9147-9-7")]
	[Covers("9147-9-15")]
	[Arguments(true)]
	[Arguments(false)]
	public async Task RequestConnectionId_IsNotSentWhileWritingAnEmptyId(bool serverAsksForAnId)
	{
		ManualTimeProvider time = new();
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { ConnectionId = ClientId, TimeProvider = time });
		using DtlsEngine server = ServerEngine(options: new DtlsEngineOptions { ConnectionId = serverAsksForAnId ? ServerId : default, TimeProvider = time });
		List<(HandshakeType Type, byte[] Body)> fromClient = RecordMessages(client);
		new SessionPump(client, server) { Time = time }.Handshake();
		int requests = fromClient.Count(static message => message.Type is HandshakeType.RequestConnectionId);
		bool switched = client.UseNewPeerConnectionId();

		// 9147-9-7: "Implementations MUST NOT send RequestConnectionId when sending an empty Connection ID"; with a non-empty one the client asks.
		await Assert.That(requests).IsEqualTo(serverAsksForAnId ? 1 : 0);
		await Assert.That(switched).IsFalse();
	}

	[Test]
	[Covers("9147-5.8.4-5")]
	public async Task RequestConnectionId_WaitsForTheAckOfTheLastOne()
	{
		using Exchange exchange = new(this);
		exchange.Start();
		// The NewConnectionId answered the first request, which the server has not acknowledged yet.
		bool switched = exchange.Client.UseNewPeerConnectionId();
		int beforeAck = exchange.Requests;
		exchange.Deliver(exchange.Client, exchange.FireAckTimer(exchange.Server));
		int afterAck = exchange.Requests;

		// 9147-5.8.4-5: "implementations MUST NOT send ... RequestConnectionId messages if an earlier message of the same type has not yet been acknowledged": the request for a new spare goes out once the ACK comes.
		await Assert.That(switched).IsTrue();
		await Assert.That(beforeAck).IsEqualTo(1);
		await Assert.That(afterAck).IsEqualTo(2);
	}

	[Test]
	[Covers("9147-9-12")]
	public async Task RequestConnectionId_IsNotSentAgainWhileUnfulfilled()
	{
		using Exchange exchange = new(this);
		exchange.Start();
		// The client acknowledges the first answer, so that the next can go out, and takes the spare; its second request follows the ACK of the first.
		exchange.Deliver(exchange.Server, exchange.FireAckTimer(exchange.Client));
		exchange.Client.UseNewPeerConnectionId();
		exchange.Deliver(exchange.Client, exchange.FireAckTimer(exchange.Server));
		// The second request reaches the server, which acknowledges it, but its answer is lost.
		exchange.Deliver(exchange.Server, SessionPump.Drain(exchange.Client));
		if (SessionPump.Drain(exchange.Server).Count is 0)
		{
			throw new InvalidOperationException("The second request was not answered.");
		}

		exchange.Deliver(exchange.Client, exchange.FireAckTimer(exchange.Server));
		bool switchedWithout = exchange.Client.UseNewPeerConnectionId();
		int unfulfilled = exchange.Requests;
		for (int timer = 0; timer < 4 && exchange.Client.Core.SparePeerConnectionIdCount is 0; ++timer)
		{
			exchange.Time.Advance(exchange.Server.GetNextTimeout() ?? throw new InvalidOperationException("No retransmission is scheduled."));
			exchange.Server.HandleTimeout();
			exchange.Deliver(exchange.Client, SessionPump.Drain(exchange.Server));
		}

		bool switchedWith = exchange.Client.UseNewPeerConnectionId();
		int fulfilled = exchange.Requests;

		// 9147-9-12: "Endpoints MUST NOT send a RequestConnectionId message when an existing request is still unfulfilled", acknowledged or not.
		await Assert.That(switchedWithout).IsFalse();
		await Assert.That(unfulfilled).IsEqualTo(2);
		await Assert.That(switchedWith).IsTrue();
		await Assert.That(fulfilled).IsEqualTo(3);
	}

	[Test]
	[Covers("9147-9-9")]
	[Covers("9853-9-1")]
	public async Task ChallengeForANewPath_CarriesASpare_WhichThePathKeepsOnceItAnswers()
	{
		ManualTimeProvider time = new();
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { ConnectionId = ClientId, TimeProvider = time, ConnectionIdGenerator = Counter(0xD0) });
		using DtlsEngine server = ServerEngine(options: new DtlsEngineOptions { ConnectionId = ServerId, TimeProvider = time });
		new SessionPump(client, server) { Time = time }.Handshake();
		byte[] buffer = new byte[256];

		server.WritePathChallenge(buffer, out int written);
		string oldPath = ClientIdOf(buffer.AsSpan(0, written));
		server.WriteNewPathChallenge(buffer, out written);
		byte[] challenge = buffer.AsSpan(0, written).ToArray();
		string newPath = ClientIdOf(challenge);
		byte[] data = SessionPump.Write(server, "still old"u8);
		client.Read(challenge, new byte[64], out _, out _);
		server.Read(SessionPump.Drain(client).Single(), new byte[64], out _, out _);
		bool responded = server.PathResponded;
		bool moved = server.UseNewPeerConnectionId();
		byte[] afterMove = SessionPump.Write(server, "moved"u8);
		SessionPump.Read(server, SessionPump.Write(client, "next"u8));
		bool movedAgain = server.UseNewPeerConnectionId();
		byte[] afterSecondMove = SessionPump.Write(server, "moved again"u8);

		// 9853-9-1: "peers SHOULD avoid using the same CID on multiple network paths, in particular when ... probing a new network path": the challenge to the new path carries a spare, while the old path keeps its connection ID meanwhile; 9147-9-9: "SHOULD use a new CID whenever sending on a new path", the one the new path already saw; the next move takes the next spare, and the client reads every record.
		await Assert.That(oldPath).IsEqualTo(Convert.ToHexString(ClientId));
		await Assert.That(newPath).IsEqualTo("D0000001");
		await Assert.That(ClientIdOf(data)).IsEqualTo(Convert.ToHexString(ClientId));
		await Assert.That(responded).IsTrue();
		await Assert.That(moved).IsTrue();
		await Assert.That(ClientIdOf(afterMove)).IsEqualTo("D0000001");
		await Assert.That(movedAgain).IsTrue();
		await Assert.That(ClientIdOf(afterSecondMove)).IsEqualTo("D0000002");
		await Assert.That(SessionPump.Read(client, data)).IsEquivalentTo("still old"u8.ToArray(), EqualityComparer<byte>.Default, CollectionOrdering.Matching);
		await Assert.That(SessionPump.Read(client, afterMove)).IsEquivalentTo("moved"u8.ToArray(), EqualityComparer<byte>.Default, CollectionOrdering.Matching);
		await Assert.That(SessionPump.Read(client, afterSecondMove)).IsEquivalentTo("moved again"u8.ToArray(), EqualityComparer<byte>.Default, CollectionOrdering.Matching);
	}

	[Test]
	public async Task RequestForAnotherSpareThatCannotBeSealed_FailsTheSessionThatTakesANewConnectionId()
	{
		ManualTimeProvider time = new();
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { ConnectionId = ClientId, TimeProvider = time, ConnectionIdGenerator = Counter(0xD0) });
		using DtlsEngine server = ServerEngine(options: new DtlsEngineOptions { ConnectionId = ServerId, TimeProvider = time });
		// The ACKs go out too, so that the server's first request for spares is acknowledged and the next one goes out as soon as it is built.
		new SessionPump(client, server) { Time = time }.Handshake();
		int spares = server.Core.SparePeerConnectionIdCount;
		while (server.TryDequeueAlert(out _))
		{
		}

		// The server's write keys have sealed every record they may but the one kept for an alert.
		RecordProtection keys = ApplicationWriteKeys(server);
		keys.NextSequence = keys.SequenceLimit - 1;

		TlsException? failure = await Assert.That(() => server.UseNewPeerConnectionId()).Throws<TlsException>();
		List<TlsAlertDescription> alerts = [];
		while (server.TryDequeueAlert(out TlsAlert alert))
		{
			alerts.Add(alert.Description);
		}

		// Taking a spare asks the client for another at once, whose record the keys cannot seal: that fails the session, as the seal of any record of it does, rather than leave it as if the switch had not begun, and the record kept for an alert carries close_notify (RFC 9325, Section 4.4).
		await Assert.That(spares).IsEqualTo(2);
		await Assert.That(failure?.Error).IsEqualTo(TlsError.KeyUsageLimitReached);
		await Assert.That(server.Core.IsFaulted).IsTrue();
		await Assert.That(string.Join(",", alerts)).IsEqualTo(nameof(TlsAlertDescription.CloseNotify));
	}

	[Test]
	[Covers("9853-9-1")]
	public async Task RequestForTheSpareThatAChallengeForANewPathTakes_CarriesTheCurrentConnectionId()
	{
		ManualTimeProvider time = new();
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { ConnectionId = ClientId, TimeProvider = time, ConnectionIdGenerator = Counter(0xD0) });
		using DtlsEngine server = ServerEngine(options: new DtlsEngineOptions { ConnectionId = ServerId, TimeProvider = time });
		List<(HandshakeType Type, byte[] Body)> fromServer = RecordMessages(server);
		// The ACKs go out too, so that the server's first request for spares is acknowledged and the next one goes out as soon as it is built.
		new SessionPump(client, server) { Time = time }.Handshake();
		int requestsBefore = fromServer.Count(static message => message.Type is HandshakeType.RequestConnectionId);
		byte[] buffer = new byte[256];

		server.WriteNewPathChallenge(buffer, out int written);
		string probe = ClientIdOf(buffer.AsSpan(0, written));
		int requestsAfter = fromServer.Count(static message => message.Type is HandshakeType.RequestConnectionId);
		List<string> queued = [.. SessionPump.Drain(server).SelectMany(ClientIdsOf)];

		// 9853-9-1: the challenge to the new path carries a spare, which leaves the server one short, so it asks for another at once.
		// That request goes into the queue that DrainPendingOutput empties to the peer's current address, so it carries the connection ID of the current path: the spare that the new path is to show appears on no other path.
		await Assert.That(probe).IsEqualTo("D0000001");
		await Assert.That(requestsAfter).IsEqualTo(requestsBefore + 1);
		await Assert.That(queued).IsNotEmpty();
		await Assert.That(queued).All(static id => id == Convert.ToHexString(ClientId));
	}

	[Test]
	[Covers("9147-9-9")]
	[Covers("9147-11-8")]
	public async Task RequestForTheSpareThatASwitchTakes_CarriesTheNewConnectionId()
	{
		ManualTimeProvider time = new();
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { ConnectionId = ClientId, TimeProvider = time, ConnectionIdGenerator = Counter(0xD0) });
		using DtlsEngine server = ServerEngine(options: new DtlsEngineOptions { ConnectionId = ServerId, TimeProvider = time });
		List<(HandshakeType Type, byte[] Body)> fromServer = RecordMessages(server);
		// The ACKs go out too, so that the server's first request for spares is acknowledged and the next one goes out as soon as it is built.
		new SessionPump(client, server) { Time = time }.Handshake();
		if (server.HasPendingOutput)
		{
			throw new InvalidOperationException("The server still has output from the handshake.");
		}

		int requestsBefore = fromServer.Count(static message => message.Type is HandshakeType.RequestConnectionId);

		// The local path changed: the server takes a spare before it sends on the new path, and drains what that queues onto it.
		bool switched = server.UseNewPeerConnectionId();
		int requestsAfter = fromServer.Count(static message => message.Type is HandshakeType.RequestConnectionId);
		List<byte[]> queued = SessionPump.Drain(server);
		List<string> ids = [.. queued.SelectMany(ClientIdsOf)];
		SessionPump.Receive(client, queued);

		// 9147-9-9: "SHOULD use a new CID whenever sending on a new path", and 9147-11-8 when the local address changes: taking the spare leaves the server one short, so it asks for another at once, and that request, the first record on the new path, carries the new connection ID rather than the one that the old path showed, which would link the two paths.
		await Assert.That(switched).IsTrue();
		await Assert.That(requestsAfter).IsEqualTo(requestsBefore + 1);
		await Assert.That(ids).IsNotEmpty();
		await Assert.That(ids).All(static id => id == "D0000001");
		await Assert.That(client.Core.IsFaulted).IsFalse();
	}

	[Test]
	[Covers("9853-5.3-1")]
	[Covers("9853-9-1")]
	[Arguments(false)]
	[Arguments(true)]
	public async Task AnotherChallengeToANewPath_KeepsItsSpare_AndItsAnswerCounts(bool firstCheckEnded)
	{
		ManualTimeProvider time = new();
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { ConnectionId = ClientId, TimeProvider = time, ConnectionIdGenerator = Counter(0xD0) });
		using DtlsEngine server = ServerEngine(options: new DtlsEngineOptions { ConnectionId = ServerId, TimeProvider = time });
		new SessionPump(client, server) { Time = time }.Handshake();
		byte[] buffer = new byte[256];

		// The first challenge to the new path is lost, and the second, for the same path, gets through: one that repeats it while the check runs, or one of a new check, as a later record from that path starts once the first check timed out.
		server.WriteNewPathChallenge(buffer, out int written);
		string first = ClientIdOf(buffer.AsSpan(0, written));
		if (firstCheckEnded)
		{
			server.CancelPathChallenges();
		}

		server.WriteNewPathChallenge(buffer, samePath: true, out written);
		byte[] again = buffer.AsSpan(0, written).ToArray();
		int sparesLeft = server.Core.SparePeerConnectionIdCount;
		client.Read(again, new byte[64], out _, out _);
		server.Read(SessionPump.Drain(client).Single(), new byte[64], out _, out _);
		bool responded = server.PathResponded && server.PathAnswerForNewPath;
		bool moved = server.UseNewPeerConnectionId();
		byte[] afterMove = SessionPump.Write(server, "moved"u8);
		// The spare now shows on the current path, which no new path may share, so another challenge takes the next spare, whatever path it names.
		server.WriteNewPathChallenge(buffer, samePath: firstCheckEnded, out written);
		string afterTheMove = ClientIdOf(buffer.AsSpan(0, written));

		// 9853-5.3-1: "The initiator MAY send multiple return_routability_check messages of type path_challenge to account for packet loss on the probed path", and the answer to any of them shows that the path receives.
		// 9853-9-1: a CID is not shown on two paths, and nothing keeps one path from showing the same CID again, so the challenges to a path share its spare, which the path keeps once it answers, rather than each taking another that the peer would have to replace.
		await Assert.That(first).IsEqualTo("D0000001");
		await Assert.That(ClientIdOf(again)).IsEqualTo("D0000001");
		await Assert.That(sparesLeft).IsEqualTo(1);
		await Assert.That(responded).IsTrue();
		await Assert.That(moved).IsTrue();
		await Assert.That(ClientIdOf(afterMove)).IsEqualTo("D0000001");
		await Assert.That(afterTheMove).IsEqualTo("D0000002");
		await Assert.That(SessionPump.Read(client, afterMove)).IsEquivalentTo("moved"u8.ToArray(), EqualityComparer<byte>.Default, CollectionOrdering.Matching);
	}

	[Test]
	[Covers("9147-9-1")]
	[Covers("9147-9-2")]
	[Covers("9147-9-3")]
	[Covers("9147-9-4")]
	[Covers("9147-11-8")]
	[Arguments((byte)0)]
	[Arguments((byte)1)]
	public async Task NewConnectionIds_BeyondTheOneUsedAtOnce_AreSparesInTheirOrder(byte usage)
	{
		ManualTimeProvider time = new();
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { ConnectionId = ClientId, TimeProvider = time, SpareConnectionIdCount = 0 });
		using DtlsEngine server = ServerEngine(options: new DtlsEngineOptions { ConnectionId = ServerId, TimeProvider = time });
		new SessionPump(client, server) { Time = time }.Handshake();

		// 0xA1..., 0xB1... twice, and 0xC1...; the duplicate counts once.
		server.Core.SendPostHandshakeMessage(HandshakeType.NewConnectionId, [0x00, 0x14, 0x04, 0xA1, 0xA2, 0xA3, 0xA4, 0x04, 0xB1, 0xB2, 0xB3, 0xB4, 0x04, 0xB1, 0xB2, 0xB3, 0xB4, 0x04, 0xC1, 0xC2, 0xC3, 0xC4, usage]);
		SessionPump.Receive(client, SessionPump.Drain(server));
		List<string> written = [ServerIdOf(SessionPump.Write(client, "first"u8))];
		while (client.UseNewPeerConnectionId())
		{
			written.Add(ServerIdOf(SessionPump.Write(client, "next"u8)));
		}

		// 9147-9-1: cid_immediate puts the first to use at once, and the others stay spare like those of cid_spare; 9147-9-3: in the order given, each once.
		await Assert.That(string.Join(",", written)).IsEqualTo(usage is 0 ? "A1A2A3A4,B1B2B3B4,C1C2C3C4" : "51525354,A1A2A3A4,B1B2B3B4,C1C2C3C4");
	}

	[Test]
	[Covers("9147-9-1")]
	[Covers("9147-9-10")]
	public async Task ImmediateConnectionIds_RetireTheSparesGivenBefore()
	{
		ManualTimeProvider time = new();
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { ConnectionId = ClientId, TimeProvider = time });
		using DtlsEngine server = ServerEngine(options: new DtlsEngineOptions { ConnectionId = ServerId, TimeProvider = time, ConnectionIdGenerator = Counter(0xE0) });
		List<(HandshakeType Type, byte[] Body)> fromClient = RecordMessages(client);
		// The client asks for its two spares after the handshake, and the server's answer and the ACKs all arrive.
		new SessionPump(client, server) { Time = time }.Handshake();
		int sparesBefore = client.Core.SparePeerConnectionIdCount;
		int requestsBefore = fromClient.Count(static message => message.Type is HandshakeType.RequestConnectionId);

		// cid_immediate replaces the active CID with C1 and supplies D1 as a spare.
		server.Core.SendPostHandshakeMessage(HandshakeType.NewConnectionId, [0x00, 0x0A, 0x04, 0xC1, 0xC1, 0xC1, 0xC1, 0x04, 0xD1, 0xD1, 0xD1, 0xD1, 0x00]);
		SessionPump.Receive(client, SessionPump.Drain(server));
		List<(HandshakeType Type, byte[] Body)> requests = [.. fromClient.Where(static message => message.Type is HandshakeType.RequestConnectionId)];
		List<string> written = [ServerIdOf(SessionPump.Write(client, "first"u8))];
		while (client.UseNewPeerConnectionId())
		{
			written.Add(ServerIdOf(SessionPump.Write(client, "next"u8)));
		}

		// 9147-9-1: "one of the new CIDs MUST be used immediately for all future records", so the spares that the server gave before go with the connection ID that the client wrote: a new path takes the other new one, and none of those before.
		// 9147-9-10: that leaves the client short of a spare, and it asks for one.
		await Assert.That(sparesBefore).IsEqualTo(2);
		await Assert.That(string.Join(",", written)).IsEqualTo("C1C1C1C1,D1D1D1D1");
		await Assert.That(requests).Count().IsEqualTo(requestsBefore + 1);
		await Assert.That(Convert.ToHexString(requests[^1].Body)).IsEqualTo("01");
	}

	[Test]
	[Covers("9147-9-1")]
	[Covers("9853-9-1")]
	[Arguments(2)]
	[Arguments(1)]
	public async Task ImmediateConnectionIds_RetireThoseThatChallengesForANewPathCarried(int spares)
	{
		ManualTimeProvider time = new();
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { ConnectionId = ClientId, TimeProvider = time, ConnectionIdGenerator = Counter(0xD0) });
		using DtlsEngine server = ServerEngine(options: new DtlsEngineOptions { ConnectionId = ServerId, TimeProvider = time });
		new SessionPump(client, server) { Time = time }.Handshake();
		byte[] buffer = new byte[256];

		// The server probes a new path with the client's first spare; then the client's cid_immediate arrives, with 0xA1... for immediate use and spares 0xB1... and 0xC1..., or 0xB1... alone.
		server.WriteNewPathChallenge(buffer, out int written);
		byte[] challenge = buffer.AsSpan(0, written).ToArray();
		byte[] immediate = spares is 2
			? [0x00, 0x0F, 0x04, 0xA1, 0xA1, 0xA1, 0xA1, 0x04, 0xB1, 0xB1, 0xB1, 0xB1, 0x04, 0xC1, 0xC1, 0xC1, 0xC1, 0x00]
			: [0x00, 0x0A, 0x04, 0xA1, 0xA1, 0xA1, 0xA1, 0x04, 0xB1, 0xB1, 0xB1, 0xB1, 0x00];
		client.Core.SendPostHandshakeMessage(HandshakeType.NewConnectionId, immediate);
		SessionPump.Receive(server, SessionPump.Drain(client));
		string oldPath = ClientIdOf(SessionPump.Write(server, "old path"u8));
		// Another challenge to the same path, and the answer to the first one.
		server.WriteNewPathChallenge(buffer, samePath: true, out written);
		string repeated = ClientIdOf(buffer.AsSpan(0, written));
		client.Read(challenge, new byte[64], out _, out _);
		server.Read(SessionPump.Drain(client).Single(), new byte[64], out _, out _);
		bool responded = server.PathResponded && server.PathAnswerForNewPath;
		bool moved = server.UseNewPeerConnectionId();
		string afterMove = ClientIdOf(SessionPump.Write(server, "moved"u8));

		// 9147-9-1: every record after the cid_immediate carries one of its CIDs, on the new path too, whose challenges carried an earlier spare that the path would have kept (9853-9-1).
		// Another challenge to that path takes a new spare, and the move takes that one, even the last spare, rather than the first challenge's spare, another spare, or the old path's CID.
		await Assert.That(ClientIdOf(challenge)).IsEqualTo("D0000001");
		await Assert.That(oldPath).IsEqualTo("A1A1A1A1");
		await Assert.That(repeated).IsEqualTo("B1B1B1B1");
		await Assert.That(responded).IsTrue();
		await Assert.That(moved).IsTrue();
		await Assert.That(afterMove).IsEqualTo("B1B1B1B1");
	}

	[Test]
	[Covers("9846-6.2-2")]
	[Arguments(false)]
	[Arguments(true)]
	public async Task SwitchOrChallengeForANewPathWhoseClockThrows_FailsTheSessionWithThatExceptionAsItIs(bool challenge)
	{
		FailingClock time = new();
		ClockFailure thrown = new();
		time.Failure = () => thrown;
		(DtlsEngine client, DtlsEngine server) = ConnectWithSpares(time, 1);
		using (client)
		using (server)
		{
			client.DequeueAlerts();
			byte[] buffer = new byte[256];

			// The client takes its spare for a new path, to switch to or to probe it, which has it ask for another, while its clock throws.
			time.Fails = true;
			Exception? failure = ProtocolTransports.Capture(Take);
			Exception? again = ProtocolTransports.Capture(Take);
			List<byte[]> sent = SessionPump.Drain(client);
			time.Fails = false;

			// The clock fails while the engine requests another spare.
			// Only internal_error reaches the peer because the caller never receives the sealed challenge.
			await Assert.That(failure).IsSameReferenceAs(thrown);
			await Assert.That(again).IsSameReferenceAs(thrown);
			await Assert.That(client.Core.Failure).IsSameReferenceAs(thrown);
			await Assert.That(sent).HasSingleItem();
			await Assert.That(DequeuedAlerts(client)).IsEqualTo("InternalError:False");

			void Take()
			{
				if (challenge)
				{
					client.WriteNewPathChallenge(buffer, out _);
				}
				else
				{
					client.UseNewPeerConnectionId();
				}
			}
		}
	}

	[Test]
	[Covers("9147-9-9")]
	public async Task SwitchWhoseClockCallsTheEngineAgain_HasTheCallWithinRefused_AndTakesOneSpare()
	{
		FailingClock time = new();
		(DtlsEngine client, DtlsEngine server) = ConnectWithSpares(time, 2);
		using (client)
		using (server)
		{
			int spares = client.Core.SparePeerConnectionIdCount;
			bool? switchedWithin = null;
			Exception? within = null;
			// The client switches to a spare, which has it ask for another, and the code of its clock switches again as the request goes out.
			time.BeforeNextReading = () => within = ProtocolTransports.Capture(() => switchedWithin = client.UseNewPeerConnectionId());

			bool switched = client.UseNewPeerConnectionId();
			byte[] record = SessionPump.Write(client, "ping"u8);

			// Rejecting the nested switch leaves the outer operation with its selected spare.
			await Assert.That(spares).IsEqualTo(2);
			await Assert.That(within).IsTypeOf<InvalidOperationException>();
			await Assert.That(switchedWithin).IsNull();
			await Assert.That(switched).IsTrue();
			await Assert.That(client.Core.SparePeerConnectionIdCount).IsEqualTo(1);
			await Assert.That(ServerIdOf(record)).IsEqualTo("E0000001");
			await Assert.That(client.Core.IsFaulted).IsFalse();
		}
	}

	[Test]
	[Covers("9846-6.2-2")]
	public async Task SwitchWhoseClockCallsTheEngineAgainAndThrowsTheRefusal_FailsTheSessionWithIt()
	{
		FailingClock time = new();
		(DtlsEngine client, DtlsEngine server) = ConnectWithSpares(time, 2);
		using (client)
		using (server)
		{
			client.DequeueAlerts();
			time.BeforeNextReading = () => client.UseNewPeerConnectionId();

			InvalidOperationException? failure = await Assert.That(() => client.UseNewPeerConnectionId()).ThrowsExactly<InvalidOperationException>();
			Exception? again = ProtocolTransports.Capture(() => client.UseNewPeerConnectionId());

			// Propagating the reentrant call's exception through the clock fails the session with internal_error and preserves the exception for subsequent calls.
			await Assert.That(client.Core.Failure).IsSameReferenceAs(failure);
			await Assert.That(again).IsSameReferenceAs(failure);
			await Assert.That(DequeuedAlerts(client)).IsEqualTo("InternalError:False");
		}
	}

	[Test]
	[Covers("9853-9-1")]
	public async Task ChallengeForANewPathWhoseClockCallsTheEngineAgain_HasTheCallWithinRefused_AndGoesOutWithTheSpareThatItTook()
	{
		FailingClock time = new();
		(DtlsEngine client, DtlsEngine server) = ConnectWithSpares(time, 2);
		using (client)
		using (server)
		{
			byte[] challenge = new byte[256];
			bool? switchedWithin = null;
			Exception? within = null;
			// The client probes a new path with a spare, which has it ask for another, and the code of its clock switches as the request goes out.
			time.BeforeNextReading = () => within = ProtocolTransports.Capture(() => switchedWithin = client.UseNewPeerConnectionId());

			TlsEngineStatus status = client.WriteNewPathChallenge(challenge, out int written);
			byte[] record = SessionPump.Write(client, "ping"u8);

			// Rejecting the nested switch keeps the challenge's spare CID separate from the current path's CID.
			await Assert.That(within).IsTypeOf<InvalidOperationException>();
			await Assert.That(switchedWithin).IsNull();
			await Assert.That(status).IsEqualTo(TlsEngineStatus.Complete);
			await Assert.That(ServerIdOf(challenge.AsSpan(0, written))).IsEqualTo("E0000001");
			await Assert.That(ServerIdOf(record)).IsEqualTo(Convert.ToHexString(ServerId));
			await Assert.That(client.Core.SparePeerConnectionIdCount).IsEqualTo(1);
		}
	}

	/// <summary>
	/// A client and a server of DTLS 1.3 on <paramref name="time" /> after their handshake, the client with the spare connection IDs that it asked for, and each side with what it had to acknowledge acknowledged, so that the next request for a spare goes out as soon as it is built.
	/// </summary>
	private (DtlsEngine Client, DtlsEngine Server) ConnectWithSpares(FailingClock time, int spares)
	{
		DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { ConnectionId = ClientId, TimeProvider = time, SpareConnectionIdCount = spares });
		DtlsEngine server = ServerEngine(options: new DtlsEngineOptions { ConnectionId = ServerId, TimeProvider = time, ConnectionIdGenerator = Counter(0xE0), SpareConnectionIdCount = 0 });
		try
		{
			// Without a clock the pump delivers what goes out at once: the request follows the ACK of the client's Finished, and its answer.
			new SessionPump(client, server).Handshake();
			SessionPump.Receive(server, FireAckTimer(time, client));
			SessionPump.Receive(client, FireAckTimer(time, server));
			return (client, server);
		}
		catch
		{
			client.Dispose();
			server.Dispose();
			throw;
		}
	}

	[Test]
	[Covers("9846-6.2-2")]
	public async Task AnswerWhoseClockThrowsAsTheServerReadsTheRequest_FailsTheSessionWithThatExceptionAsItIs_AndQueuesInternalError()
	{
		FailingClock time = new();
		ClockFailure thrown = new();
		time.Failure = () => thrown;
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls13);
		DtlsServerOptions serverOptions = ServerOptions();
		// No tickets, whose flight nothing here acknowledges.
		serverOptions.TicketsPerHandshake = 0;
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(serverOptions);
		using DtlsEngine client = new(clientContext, new DtlsEngineOptions { TimeProvider = time, SpareConnectionIdCount = 0 });
		using DtlsEngine server = new(serverContext, new DtlsEngineOptions { ConnectionId = ServerId, TimeProvider = time, ConnectionIdGenerator = Counter(0xE0) });
		new SessionPump(client, server).Handshake();
		// Each side takes records under the application keys, the first of which has a DTLS 1.3 session retire the keys of the handshake, which it then removes, long after, as it reads the next: from then on the server reads a request without a reading of the clock before its answer's.
		await AssertRoundTripAsync(client, server);
		time.Advance(TimeSpan.FromMinutes(5));
		await AssertRoundTripAsync(client, server);
		client.Core.SendPostHandshakeMessage(HandshakeType.RequestConnectionId, [1]);
		List<byte[]> request = SessionPump.Drain(client);
		server.DequeueAlerts();
		time.Fails = true;

		Exception? failure = ProtocolTransports.Capture(() => SessionPump.Receive(server, request));
		Exception? reading = ProtocolTransports.Capture(() => server.Read([], new byte[64], out _, out _));
		List<byte[]> sent = SessionPump.Drain(server);
		time.Fails = false;

		// 9147-9-14: an answer counts as outstanding once it went out or waits for its turn.
		// The clock fails while the server sends its answer, so only internal_error reaches the peer and later calls retain the clock exception.
		await Assert.That(failure).IsSameReferenceAs(thrown);
		await Assert.That(reading).IsSameReferenceAs(thrown);
		await Assert.That(server.Core.Failure).IsSameReferenceAs(thrown);
		await Assert.That(sent).HasSingleItem();
		await Assert.That(DequeuedAlerts(server)).IsEqualTo("InternalError:False");
	}

	/// <summary>The alerts that <paramref name="session" /> queued, as "InternalError:False" for each: its description, then whether it was received.</summary>
	private static string DequeuedAlerts(DtlsEngine session)
	{
		return string.Join(",", (session.DequeueAlerts() ?? []).Select(static alert => $"{alert.Description}:{alert.IsReceived}"));
	}

	/// <summary>Moves the clock on to the ACK timer of <paramref name="session" />, runs its timers, and returns the ACK that it sends.</summary>
	private static List<byte[]> FireAckTimer(FailingClock time, DtlsEngine session)
	{
		time.Advance(session.Core.AckTimeout ?? throw new InvalidOperationException("No ACK is scheduled."));
		session.HandleTimeout();
		return SessionPump.Drain(session);
	}

	[Test]
	public async Task Dtls12_HasNoNewConnectionIds()
	{
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls12, new DtlsEngineOptions { ConnectionId = ClientId, ConnectionIdGenerator = Counter(0xD0) });
		using DtlsEngine server = ServerEngine(options: new DtlsEngineOptions { ConnectionId = ServerId, ConnectionIdGenerator = Counter(0xE0) });
		List<(HandshakeType Type, byte[] Body)> fromClient = RecordMessages(client);
		new SessionPump(client, server).Handshake();

		// RFC 9146, Section 8: "DTLS 1.2 does not offer the ability to request new CIDs during the session lifetime".
		await Assert.That(client.UseNewPeerConnectionId()).IsFalse();
		await Assert.That(fromClient.Where(static message => message.Type is HandshakeType.RequestConnectionId)).IsEmpty();
		await Assert.That(client.HasPendingOutput).IsFalse();
	}

	[Test]
	public async Task SpareConnectionIdCount_IsBounded()
	{
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls13);

		await Assert.That(() => new DtlsEngine(clientContext, new DtlsEngineOptions { SpareConnectionIdCount = 9 })).Throws<ArgumentOutOfRangeException>();
		await Assert.That(() => new DtlsEngine(clientContext, new DtlsEngineOptions { SpareConnectionIdCount = -1 })).Throws<ArgumentOutOfRangeException>();
		await Assert.That(() => new DtlsEngine(clientContext, new DtlsEngineOptions { ConnectionIdProtocols = (DtlsProtocols)4 })).Throws<ArgumentOutOfRangeException>();
	}

	/// <summary>Generates CIDs with the given first byte and an incrementing final byte.</summary>
	private static DtlsConnectionIdGenerator Counter(byte prefix)
	{
		int next = 0;
		return connectionId =>
		{
			connectionId.Clear();
			connectionId[0] = prefix;
			connectionId[^1] = (byte)++next;
			return true;
		};
	}

	private static string ClientIdOf(ReadOnlySpan<byte> datagram)
	{
		return DtlsEngine.TryGetConnectionId(datagram, ClientId.Length, out ReadOnlySpan<byte> id) ? Convert.ToHexString(id) : "";
	}

	/// <summary>The connection ID of each record of a datagram from the server, in hex.</summary>
	private static List<string> ClientIdsOf(byte[] datagram)
	{
		List<string> ids = [];
		for (ReadOnlySpan<byte> rest = datagram; RecordFramer.TryRead(rest, ClientId.Length, out RawRecord record); rest = rest.Slice(record.Length))
		{
			ids.Add(Convert.ToHexString(record.ConnectionId));
		}

		return ids;
	}

	private static string ServerIdOf(ReadOnlySpan<byte> datagram)
	{
		return DtlsEngine.TryGetConnectionId(datagram, ServerId.Length, out ReadOnlySpan<byte> id) ? Convert.ToHexString(id) : "";
	}

	private static (List<string> Ids, byte Usage) ParseNewConnectionId(byte[] body)
	{
		BufferReader reader = new(body);
		BufferReader list = new(reader.ReadVector16());
		List<string> ids = [];
		while (!list.IsEmpty)
		{
			ids.Add(Convert.ToHexString(list.ReadVector8()));
		}

		return (ids, reader.ReadUInt8());
	}

	/// <summary>
	/// A client that keeps one spare of the server's, and its handshake: the first request and its answer arrive, while the ACKs wait for their timers, which only <see cref="FireAckTimer" /> runs.
	/// </summary>
	private sealed class Exchange : IDisposable
	{
		private readonly DtlsConfiguration _clientContext;
		private readonly DtlsConfiguration _serverContext;
		private readonly List<(HandshakeType Type, byte[] Body)> _fromClient;

		public Exchange(Rfc9147ConnectionIdUpdateTests test)
		{
			_clientContext = test.ClientContext(DtlsProtocols.Dtls13);
			_serverContext = test.ServerContext();
			Client = new DtlsEngine(_clientContext, new DtlsEngineOptions { ConnectionId = ClientId, TimeProvider = Time, SpareConnectionIdCount = 1 });
			Server = new DtlsEngine(_serverContext, new DtlsEngineOptions { ConnectionId = ServerId, TimeProvider = Time, ConnectionIdGenerator = Counter(0xE0), SpareConnectionIdCount = 0 });
			_fromClient = RecordMessages(Client);
		}

		public ManualTimeProvider Time { get; } = new();

		public DtlsEngine Client { get; }

		public DtlsEngine Server { get; }

		/// <summary>How many RequestConnectionId messages the client built.</summary>
		public int Requests => _fromClient.Count(static message => message.Type is HandshakeType.RequestConnectionId);

		public void Start()
		{
			// Without a clock the pump delivers what goes out at once: the request follows the ACK of the client's Finished, and its answer.
			new SessionPump(Client, Server).Handshake();
			if (Requests is not 1 || Client.Core.SparePeerConnectionIdCount is not 1)
			{
				throw new InvalidOperationException("The first request was not answered.");
			}
		}

		public List<byte[]> FireAckTimer(DtlsEngine session)
		{
			Time.Advance(session.Core.AckTimeout ?? throw new InvalidOperationException("No ACK is scheduled."));
			session.HandleTimeout();
			return SessionPump.Drain(session);
		}

		public void Deliver(DtlsEngine session, List<byte[]> datagrams)
		{
			SessionPump.Receive(session, datagrams);
		}

		public void Dispose()
		{
			Client.Dispose();
			Server.Dispose();
			_clientContext.Dispose();
			_serverContext.Dispose();
		}
	}
}
