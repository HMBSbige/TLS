using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using Tls.Protocol;
using Tls.Records;
using static Tls.Tests.Conformance.ConformanceHandshake;
using static Tls.Tests.Conformance.HandshakeEdits;

namespace Tls.Tests.Conformance;

/// <summary>Negotiating the return routability check (RFC 9853, Section 3), what goes to an address under check (Section 5) and timer T (Section 5.5).</summary>
public class Rfc9853ReturnRoutabilityConformanceTests : DtlsTestBase
{
	private static readonly byte[] ServerId = [0x51, 0x52, 0x53, 0x54];

	// Parallel tests need separate mutable SocketAddress instances.
	private static SocketAddress ClientAddress => new IPEndPoint(IPAddress.Loopback, 50001).Serialize();

	private static SocketAddress OtherAddress => new IPEndPoint(IPAddress.Loopback, 50002).Serialize();

	private static SocketAddress MovedAddress => new IPEndPoint(IPAddress.Loopback, 50003).Serialize();

	[Test]
	[Covers("9853-3-2")]
	[MatrixDataSource]
	public async Task RrcWithoutConnectionId_IsNotAnswered([Matrix(DtlsProtocols.Dtls12, DtlsProtocols.Dtls13)] DtlsProtocols protocol, [Matrix] bool withConnectionId)
	{
		using DtlsEngine client = ClientEngine(protocol);
		using DtlsEngine server = ServerEngine(options: new DtlsEngineOptions { ConnectionId = ServerId });
		if (!withConnectionId)
		{
			client.Core.OutgoingMessageFilter = EditClientHelloExtensions(static extensions => Without(extensions, ExtensionType.ConnectionId));
		}

		List<Extension> answered = CaptureServerExtensions(server);
		new SessionPump(client, server).Handshake();

		// 9853-3-2: "If the client includes the rrc extension in its ClientHello but omits the connection_id extension, the server MUST NOT include the rrc extension in its ServerHello"; with connection_id, a server that supports rrc answers it.
		await Assert.That(Extension.Find(answered, ExtensionType.ReturnRoutabilityCheck) is not null).IsEqualTo(withConnectionId);
	}

	[Test]
	[Covers("9853-5.5-2")]
	public async Task TimerT_IsOneSecondWithoutARoundTripSample()
	{
		using DtlsEngine client = ClientEngine();
		client.Handshake([], out _);

		// 9853-5.5-2: "If an implementation has no way to obtain information regarding the RTT of the active path, T SHOULD be set to 1 second."
		await Assert.That(client.Core.PathValidationTimeout).IsEqualTo(TimeSpan.FromSeconds(1));
	}

	[Test]
	[Covers("9853-5.5-1")]
	public async Task TimerT_IsThreeRoundTripsOnceOneWasMeasured()
	{
		ManualTimeProvider time = new();
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls12, new DtlsEngineOptions { TimeProvider = time });
		using DtlsEngine server = ServerEngine();
		client.Handshake([], out _);
		List<byte[]> clientHello = SessionPump.Drain(client);
		// The HelloVerifyRequest answers the ClientHello 200 ms after it left.
		time.Advance(TimeSpan.FromMilliseconds(200));
		SessionPump.Receive(server, clientHello);
		SessionPump.Receive(client, SessionPump.Drain(server));

		// 9853-5.5-1: "In settings where there is external information about the RTT of the active path (i.e., the old path), implementations SHOULD use T = 3xRTT."
		await Assert.That(client.Core.PathValidationTimeout).IsEqualTo(TimeSpan.FromMilliseconds(600));
	}

	[Test]
	[Covers("9853-5-1")]
	[Covers("9853-5.3-2")]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task UnvalidatedAddress_GetsTheChallengeAlone(DtlsProtocols protocol, CancellationToken cancellationToken)
	{
		using DtlsConfiguration clientContext = ClientContext(protocol);
		using DtlsConfiguration serverContext = ServerContext();
		(IDatagramTransport clientInner, IDatagramTransport serverInner) = ChannelDatagramTransport.CreatePair();
		MutedTransport clientSide = new(clientInner);
		RecordingPeerTransport serverSide = new(serverInner, ClientAddress);
		await using DtlsTransport client = new(clientSide, clientContext);
		// The server's clock does not move, so no further challenge comes due during the test (RFC 9853, Section 5.3).
		await using DtlsTransport server = new(new AddressedPath(serverSide), serverContext, new DtlsEngineOptions { ConnectionId = ServerId, TimeProvider = new ManualTimeProvider() });
		await Task.WhenAll(client.HandshakeAsync(cancellationToken).AsTask(), server.HandshakeAsync(cancellationToken).AsTask());

		// The client's next record comes from a new address, and then the client falls silent, so the check stays open.
		serverSide.NextSender = MovedAddress;
		await client.SendAsync("moved"u8.ToArray(), cancellationToken);
		clientSide.Muted = true;
		await server.ReceiveAsync(new byte[16], cancellationToken);
		bool challenged = await WaitForAsync(() => serverSide.SentTo(MovedAddress) is not 0, cancellationToken);
		await server.SendAsync("application data"u8.ToArray(), cancellationToken);
		await server.SendAsync("more application data"u8.ToArray(), cancellationToken);

		// 9853-5-1: "A receiver that observes the peer's address change MUST stop sending any buffered application data or limit the data sent to the unvalidated address to the anti-amplification limit": the new address gets the path_challenge, in a datagram of its own (9853-5.3-2), and the application data keeps going to the old address until the check succeeds.
		await Assert.That(challenged).IsTrue();
		await Assert.That(serverSide.SentTo(MovedAddress)).IsEqualTo(1);
		await Assert.That(serverSide.SentTo(ClientAddress)).IsGreaterThanOrEqualTo(2);
		await Assert.That(server.RemoteEndPoint).IsEqualTo(new IPEndPoint(IPAddress.Loopback, 50001));
	}

	[Test]
	[Timeout(10_000)]
	[Covers("9846-6.2-2")]
	public async Task CheckOfANewAddressWhoseClockThrowsAsItStarts_FailsTheConnectionWithInternalError(CancellationToken cancellationToken)
	{
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls12);
		using DtlsConfiguration serverContext = ServerContext();
		(IDatagramTransport clientInner, IDatagramTransport serverInner) = ChannelDatagramTransport.CreatePair();
		RecordingPeerTransport serverSide = new(serverInner, ClientAddress);
		FailingClock time = new();
		await using DtlsTransport client = new(clientInner, clientContext);
		await using DtlsTransport server = new(new AddressedPath(serverSide), serverContext, new DtlsEngineOptions { ConnectionId = ServerId, TimeProvider = time });
		await Task.WhenAll(client.HandshakeAsync(cancellationToken).AsTask(), server.HandshakeAsync(cancellationToken).AsTask());

		// The client's next record comes from a new address, whose check reads the server's clock as it starts, which throws; a session of DTLS 1.2 has no timer once its handshake completed, so the server reads its clock for nothing else meanwhile.
		ClockFailure failure = new();
		time.BeforeNextReading = () => throw failure;
		serverSide.NextSender = MovedAddress;
		// The alert can arrive before the send completes, which then throws it.
		Exception? sending = await ProtocolTransports.CaptureAsync(client.SendAsync("moved"u8.ToArray(), cancellationToken).AsTask());
		Exception? atServer = await ProtocolTransports.CaptureAsync(server.ReceiveAsync(new byte[16], cancellationToken).AsTask());
		Exception? atClient = await ProtocolTransports.CaptureAsync(client.ReceiveAsync(new byte[16], cancellationToken).AsTask());

		// RFC 9846, Section 6.2: what the clock throws as the inbound pump reads it for the check fails the session with internal_error, as within a call of the engine's, whose alert goes out to the address that the check has not left, and ReceiveAsync throws it as it is.
		await Assert.That(atServer).IsSameReferenceAs(failure);
		await Assert.That((atClient as TlsException)?.Alert).IsEqualTo(TlsAlertDescription.InternalError);
		await Assert.That(sending ?? atClient).IsSameReferenceAs(atClient);
	}

	/// <summary>Drops every datagram once muted.</summary>
	private sealed class MutedTransport(IDatagramTransport inner) : IDatagramTransport
	{
		public bool Muted { get; set; }

		public ValueTask<int> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
		{
			return inner.ReceiveAsync(buffer, cancellationToken);
		}

		public ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken = default)
		{
			return Muted ? ValueTask.CompletedTask : inner.SendAsync(datagram, cancellationToken);
		}
	}

	/// <summary>Reports each datagram as coming from where the test says, as a socket shared by many peers would, and counts where datagrams go.</summary>
	/// <remarks>
	/// Only the datagrams to the peer's first address reach it: nobody is at the addresses the test makes up, so the peer cannot answer a challenge sent there, however soon after its record the test mutes it.
	/// </remarks>
	private sealed class RecordingPeerTransport(IDatagramTransport inner, SocketAddress peer) : IAddressedTransport
	{
		private readonly ConcurrentQueue<SocketAddress> _destinations = new();
		private readonly SocketAddress _reachable = peer;

		public SocketAddress Peer { get; private set; } = peer;

		public SocketAddress? LastSender { get; private set; }

		/// <summary>Where the datagrams received from now on come from.</summary>
		public SocketAddress NextSender { get; set; } = peer;

		public int SentTo(SocketAddress address)
		{
			return _destinations.Count(address.Equals);
		}

		public async ValueTask<int> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
		{
			int length = await inner.ReceiveAsync(buffer, cancellationToken);
			LastSender = NextSender;
			return length;
		}

		public ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken = default)
		{
			return SendToAsync(datagram, Peer, cancellationToken);
		}

		public void Adopt(SocketAddress address)
		{
			Peer = address;
		}

		public ValueTask SendToAsync(ReadOnlyMemory<byte> datagram, SocketAddress address, CancellationToken cancellationToken)
		{
			_destinations.Enqueue(address);
			return address.Equals(_reachable) ? inner.SendAsync(datagram, cancellationToken) : ValueTask.CompletedTask;
		}
	}

	[Test]
	[Covers("9853-5.3-4")]
	public async Task PathChallenges_CarryFreshRandomCookies()
	{
		byte[] clientId = [0xC1, 0xC2, 0xC3, 0xC4];
		using PskOnlyConnection connection = new(new DtlsEngineOptions { ConnectionId = clientId }, new DtlsEngineOptions { ConnectionId = ServerId });
		connection.Handshake();
		TrafficKeys keys = connection.ClientApplicationKeys;
		HashSet<ulong> cookies = [];
		HashSet<uint> prefixes = [];
		byte[] datagram = new byte[128];
		for (int challenge = 0; challenge < 32; ++challenge)
		{
			// Challenges to the current path, and repeated ones to a new path, as a check that makes up for loss sends (RFC 9853, Section 5.3).
			int written;
			if (challenge % 2 is 0)
			{
				connection.Client.WritePathChallenge(datagram, out written);
			}
			else
			{
				connection.Client.WriteNewPathChallenge(datagram, samePath: true, out written);
			}

			// msg_type, then the 8-byte cookie (RFC 9853, Section 4).
			OpenedRecord record = keys.TryOpen(datagram.AsSpan(0, written), ServerId.Length) ?? throw new InvalidOperationException("The challenge does not open.");
			await Assert.That(record.Type).IsEqualTo(ContentType.ReturnRoutabilityCheck);
			await Assert.That(record.Content.Length).IsEqualTo(9);
			ulong cookie = BinaryPrimitives.ReadUInt64BigEndian(record.Content.AsSpan(1));
			cookies.Add(cookie);
			prefixes.Add((uint)(cookie >> 32));
		}

		// 9853-5.3-4: "Each path_challenge message MUST contain random data": 32 cookies of 8 bytes, all different, and with different first halves too, which a counter or a clock would share; a repeated challenge does not repeat its cookie either (9853-5.3-1).
		await Assert.That(cookies).Count().IsEqualTo(32);
		await Assert.That(prefixes).Count().IsEqualTo(32);
	}

	[Test]
	[Covers("9853-5.2-4")]
	public async Task PathDropOnTheOldPath_HasTheNewAddressChecked(CancellationToken cancellationToken)
	{
		// A clock that does not move, so that timer T never runs out and only the path_drop can lead to the second check.
		ManualTimeProvider time = new();
		using DtlsConfiguration serverContext = ServerContext();
		await using DtlsListener listener = Listen(serverContext, time, DtlsPeerAddressValidation.EnhancedReturnRoutabilityCheck);
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { TimeProvider = time });
		using UdpClient oldPath = new(new IPEndPoint(IPAddress.Loopback, 0));
		using UdpClient newPath = new(new IPEndPoint(IPAddress.Loopback, 0));
		await using DtlsTransport server = await ConnectAsync(listener, client, oldPath, cancellationToken);

		// The client's next record comes from a new address; the server asks on the old path first, and the client answers there that it now prefers another path.
		await newPath.SendAsync(client.WriteRecord("moved"u8), listener.LocalEndPoint, cancellationToken);
		await server.ReceiveAsync(new byte[64], cancellationToken);
		using CancellationTokenSource stop = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
		Task<int> serverReads = server.ReceiveAsync(new byte[64], stop.Token).AsTask();
		client.IsPreferredPath = false;
		(_, List<byte[]> drop) = await ReceiveChallengeAsync(client, oldPath, listener.LocalEndPoint, cancellationToken);
		await SendAsync(oldPath, drop, listener.LocalEndPoint, cancellationToken);
		byte[]? basicCheck = await ReceiveAsync(newPath, listener.LocalEndPoint, cancellationToken);
		client.IsPreferredPath = true;
		SessionPump.Receive(client, basicCheck is null ? [] : [basicCheck]);
		bool stillReading = !serverReads.IsCompleted;
		// The receive ends before the server goes, rather than fail with it once no one looks at it.
		await stop.CancelAsync();
		Exception? readEnd = await ProtocolTransports.CaptureAsync(serverReads);

		// 9853-5.2-4: "When a return_routability_check message of type path_drop is received, the initiator MUST perform a basic return routability check on the observed new address": a path_challenge goes to the new address.
		await Assert.That(basicCheck).IsNotNull();
		await Assert.That(client.PathChallenged).IsTrue();
		await Assert.That(stillReading).IsTrue();
		await Assert.That(readEnd is OperationCanceledException).IsTrue();
	}

	[Test]
	[Covers("9853-5.2-3")]
	public async Task AnswerOnTheOldPath_RacedFromAnAttackersAddress_KeepsThePeerWhereItIs(CancellationToken cancellationToken)
	{
		// Manual time keeps timer T active until the response arrives.
		ManualTimeProvider time = new();
		using DtlsConfiguration serverContext = ServerContext();
		await using DtlsListener listener = Listen(serverContext, time, DtlsPeerAddressValidation.EnhancedReturnRoutabilityCheck);
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { TimeProvider = time });
		using UdpClient path = new(new IPEndPoint(IPAddress.Loopback, 0));
		using UdpClient attacker = new(new IPEndPoint(IPAddress.Loopback, 0));
		await using DtlsTransport server = await ConnectAsync(listener, client, path, cancellationToken);

		// An attacker who sees the path sends a copy of each of the client's datagrams from its own address, ahead of the original, which the server then discards as a replay (RFC 9853, Section 8.1.2).
		// The copy of the next record has the server ask the old path, and the copy of the client's answer comes from the attacker's address too.
		// Each original goes once the server has taken its copy: sent straight after it from another socket, it may arrive first, and the server would then have no new address to ask about, or take the answer from the old path.
		byte[] moved = client.WriteRecord("moved"u8);
		await attacker.SendAsync(moved, listener.LocalEndPoint, cancellationToken);
		await server.ReceiveAsync(new byte[64], cancellationToken);
		await path.SendAsync(moved, listener.LocalEndPoint, cancellationToken);
		(_, List<byte[]> answer) = await ReceiveChallengeAsync(client, path, listener.LocalEndPoint, cancellationToken);
		await SendAsync(attacker, answer, listener.LocalEndPoint, cancellationToken);
		bool answered = await WaitForAsync(() => !server.IsCheckingPeerAddress, cancellationToken);
		await SendAsync(path, answer, listener.LocalEndPoint, cancellationToken);

		// A check still waiting would turn to the attacker's address, whose challenge the attacker hands the client, and race the answer to it as well.
		// Only what the listener sends counts as its challenge: the attacker's port may have been a client's of another test, whose server still sends to it.
		time.Advance(TimeSpan.FromSeconds(5));
		byte[]? attackersChallenge = await ReceiveAsync(attacker, listener.LocalEndPoint, cancellationToken, TimeSpan.FromSeconds(1));
		if (attackersChallenge is not null)
		{
			SessionPump.Receive(client, [attackersChallenge]);
			await RaceAsync(attacker, path, SessionPump.Drain(client), listener.LocalEndPoint, cancellationToken);
		}

		await path.SendAsync(client.WriteRecord("after T"u8), listener.LocalEndPoint, cancellationToken);
		await server.ReceiveAsync(new byte[64], cancellationToken);

		// 9853-5.2-3: "When a return_routability_check message of type path_response is received, the initiator MUST continue using the previously valid address", whatever address the answer came from, so the attacker cannot put itself on the path (Section 8.1.2).
		await Assert.That(answered).IsTrue();
		await Assert.That(server.RemoteEndPoint?.ToString()).IsEqualTo(path.Client.LocalEndPoint?.ToString());
		await Assert.That(attackersChallenge).IsNull();
	}

	[Test]
	[Covers("9853-5.2-3")]
	public async Task AnswerOnTheOldPath_HeldUntilTheBasicCheck_DoesNotMoveThePeer(CancellationToken cancellationToken)
	{
		ManualTimeProvider time = new();
		using DtlsConfiguration serverContext = ServerContext();
		await using DtlsListener listener = Listen(serverContext, time, DtlsPeerAddressValidation.EnhancedReturnRoutabilityCheck);
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { TimeProvider = time });
		using UdpClient path = new(new IPEndPoint(IPAddress.Loopback, 0));
		using UdpClient victim = new(new IPEndPoint(IPAddress.Loopback, 0));
		await using DtlsTransport server = await ConnectAsync(listener, client, path, cancellationToken);

		// A client that can forge its source address sends a record as if from a victim's address, takes the challenge on the old path and holds back its answer until timer T has the server check the victim's address.
		await victim.SendAsync(client.WriteRecord("moved"u8), listener.LocalEndPoint, cancellationToken);
		await server.ReceiveAsync(new byte[64], cancellationToken);
		(_, List<byte[]> held) = await ReceiveChallengeAsync(client, path, listener.LocalEndPoint, cancellationToken);
		await ExpireCheckAsync(server, time, cancellationToken);
		byte[]? basicCheck = await ReceiveAsync(victim, listener.LocalEndPoint, cancellationToken);
		// Then it answers the challenge of the old path, from the victim's address, which ends the check.
		// Nothing comes over the old path after it: a newer record from there would end the check too, ahead of the answer if it arrived first.
		await SendAsync(victim, held, listener.LocalEndPoint, cancellationToken);
		bool answered = await WaitForAsync(() => !server.IsCheckingPeerAddress, cancellationToken);

		// 9853-5.2-3: the answer to the challenge on the old path keeps the peer where it is, wherever it comes from; only the answer to the challenge of the victim's address, from there, could show that the address receives (RFC 9853, Section 5.1).
		await Assert.That(basicCheck).IsNotNull();
		await Assert.That(answered).IsTrue();
		await Assert.That(server.RemoteEndPoint?.ToString()).IsEqualTo(path.Client.LocalEndPoint?.ToString());
	}

	[Test]
	[Covers("9853-5.2-5")]
	[Covers("9853-5.4-4")]
	public async Task AnswerToTheChallengeOfAnEndedCheck_IsDiscarded(CancellationToken cancellationToken)
	{
		ManualTimeProvider time = new();
		using DtlsConfiguration serverContext = ServerContext();
		await using DtlsListener listener = Listen(serverContext, time, DtlsPeerAddressValidation.ReturnRoutabilityCheck);
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { TimeProvider = time });
		using UdpClient path = new(new IPEndPoint(IPAddress.Loopback, 0));
		using UdpClient other = new(new IPEndPoint(IPAddress.Loopback, 0));
		using UdpClient victim = new(new IPEndPoint(IPAddress.Loopback, 0));
		await using DtlsTransport server = await ConnectAsync(listener, client, path, cancellationToken);

		// The client takes the challenge to another address of its own and holds back its answer until timer T ends the check.
		await other.SendAsync(client.WriteRecord("moved"u8), listener.LocalEndPoint, cancellationToken);
		await server.ReceiveAsync(new byte[64], cancellationToken);
		(_, List<byte[]> held) = await ReceiveChallengeAsync(client, other, listener.LocalEndPoint, cancellationToken);
		await ExpireCheckAsync(server, time, cancellationToken);
		bool ended = await WaitForAsync(() => !server.IsCheckingPeerAddress, cancellationToken);
		// A record forged as if from a victim's address starts another check, which the answer to the first one, also forged, must not pass.
		// A record after the answer in the same datagram shows that the server has taken the answer while the check runs; a record over the old path would end the check, ahead of the answer if it arrived first.
		await victim.SendAsync(client.WriteRecord("forged"u8), listener.LocalEndPoint, cancellationToken);
		await server.ReceiveAsync(new byte[64], cancellationToken);
		byte[]? victimsChallenge = await ReceiveAsync(victim, listener.LocalEndPoint, cancellationToken);
		byte[] answerThenRecord = [.. held.SelectMany(static datagram => datagram), .. client.WriteRecord("after the answer"u8)];
		await victim.SendAsync(answerThenRecord, listener.LocalEndPoint, cancellationToken);
		await server.ReceiveAsync(new byte[64], cancellationToken);

		// 9853-5.2-5 and RFC 9853, Section 5.1: "If T expires, the peer address binding is not updated", and the cookie of that check goes with it, so that 9853-5.4-4 discards the answer: it has to carry "the sent cookie" of the running check.
		await Assert.That(ended).IsTrue();
		await Assert.That(victimsChallenge).IsNotNull();
		await Assert.That(server.RemoteEndPoint?.ToString()).IsEqualTo(path.Client.LocalEndPoint?.ToString());
	}

	[Test]
	[Covers("9853-9-1")]
	public async Task NewCheckOfAnAddressWhoseCheckEnded_CarriesTheSameSpare(CancellationToken cancellationToken)
	{
		ManualTimeProvider time = new();
		using DtlsConfiguration serverContext = ServerContext();
		await using DtlsListener listener = Listen(serverContext, time, DtlsPeerAddressValidation.ReturnRoutabilityCheck);
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { TimeProvider = time, ConnectionId = ClientConnectionId, ConnectionIdGenerator = SpareConnectionIds() });
		using UdpClient path = new(new IPEndPoint(IPAddress.Loopback, 0));
		using UdpClient other = new(new IPEndPoint(IPAddress.Loopback, 0));
		await using DtlsTransport server = await ConnectAsync(listener, client, path, cancellationToken);
		await Assert.That(await WaitForAsync(() => SpareCount(server) > 0, cancellationToken)).IsTrue();

		// The client moves to another address of its own and holds back its answer until timer T ends the check.
		await other.SendAsync(client.WriteRecord("moved"u8), listener.LocalEndPoint, cancellationToken);
		await server.ReceiveAsync(new byte[64], cancellationToken);
		(string first, _) = await ReceiveChallengeAsync(client, other, listener.LocalEndPoint, cancellationToken);
		await ExpireCheckAsync(server, time, cancellationToken);
		bool ended = await WaitForAsync(() => !server.IsCheckingPeerAddress, cancellationToken);
		// Its next record from there starts another check of that address, whose challenge it answers.
		await other.SendAsync(client.WriteRecord("again"u8), listener.LocalEndPoint, cancellationToken);
		await server.ReceiveAsync(new byte[64], cancellationToken);
		(string second, List<byte[]> answer) = await ReceiveChallengeAsync(client, other, listener.LocalEndPoint, cancellationToken);
		await SendAsync(other, answer, listener.LocalEndPoint, cancellationToken);
		bool moved = await WaitForAsync(() => server.RemoteEndPoint?.ToString() == other.Client.LocalEndPoint?.ToString(), cancellationToken);
		await server.SendAsync("followed"u8.ToArray(), cancellationToken);
		byte[] followed = await ReceiveAsync(other, listener.LocalEndPoint, cancellationToken) ?? [];

		// 9853-9-1: the challenges to the new address carry a connection ID that no other path has shown, and the second check of that address carries the one the first showed there, rather than another spare, which the client would have to replace; the server takes it once it follows the client there.
		await Assert.That(ended).IsTrue();
		await Assert.That(first).IsEqualTo("D0000001");
		await Assert.That(second).IsEqualTo(first);
		await Assert.That(moved).IsTrue();
		await Assert.That(ConnectionIdOf(followed)).IsEqualTo(first);
		await Assert.That(SessionPump.Read(client, followed)).IsSequenceEqualTo("followed"u8.ToArray());
	}

	[Test]
	[Covers("9853-5.3-1")]
	[Covers("9853-5.3-3")]
	[Arguments(DtlsPeerAddressValidation.ReturnRoutabilityCheck)]
	[Arguments(DtlsPeerAddressValidation.EnhancedReturnRoutabilityCheck)]
	public async Task UnansweredChallenges_AreRepeatedPacedWithinTimerT(DtlsPeerAddressValidation validation, CancellationToken cancellationToken)
	{
		ManualTimeProvider time = new();
		using DtlsConfiguration serverContext = ServerContext();
		await using DtlsListener listener = Listen(serverContext, time, validation);
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { TimeProvider = time });
		using UdpClient oldPath = new(new IPEndPoint(IPAddress.Loopback, 0));
		using UdpClient newPath = new(new IPEndPoint(IPAddress.Loopback, 0));
		await using DtlsTransport server = await ConnectAsync(listener, client, oldPath, cancellationToken);
		TimeSpan timer = TimerT(server);
		TimeSpan pace = timer / 3;

		// The client's next record comes from a new address, and every answer it gives is lost.
		await newPath.SendAsync(client.WriteRecord("moved"u8), listener.LocalEndPoint, cancellationToken);
		await server.ReceiveAsync(new byte[64], cancellationToken);
		bool enhanced = validation is DtlsPeerAddressValidation.EnhancedReturnRoutabilityCheck;
		List<string> challenges = [];
		// The enhanced check asks the old path first, through timer T, and then the new address through another (RFC 9853, Section 5.2).
		foreach (UdpClient probed in enhanced ? new[] { oldPath, newPath } : [newPath])
		{
			string name = probed == oldPath ? "old" : "new";
			challenges.Add(await TryReceiveChallengeAsync(client, probed, listener.LocalEndPoint, cancellationToken) ? name : "missing");
			// The clock stands still, so a check that sent its challenges at once rather than paced would show another here.
			challenges.Add(await TryReceiveChallengeAsync(client, probed, listener.LocalEndPoint, cancellationToken, TimeSpan.FromMilliseconds(300)) ? "unpaced" : "-");
			for (int repeat = 0; repeat < 2; ++repeat)
			{
				await WaitForPathTimerAsync(server, time, pace, cancellationToken);
				time.Advance(pace);
				challenges.Add(await TryReceiveChallengeAsync(client, probed, listener.LocalEndPoint, cancellationToken) ? name : "missing");
			}

			// T need not be divisible by three ticks.
			TimeSpan remaining = timer - pace - pace;
			await WaitForPathTimerAsync(server, time, remaining, cancellationToken);
			time.Advance(remaining);
		}

		bool ended = await WaitForAsync(() => !server.IsCheckingPeerAddress, cancellationToken);
		bool afterT = await TryReceiveChallengeAsync(client, newPath, listener.LocalEndPoint, cancellationToken, TimeSpan.FromMilliseconds(300))
			|| await TryReceiveChallengeAsync(client, oldPath, listener.LocalEndPoint, cancellationToken, TimeSpan.FromMilliseconds(100));

		// 9853-5.3-1 permits retransmission after loss, and 9853-5.3-3 recommends pacing challenges.
		// Each probed address gets three challenges spaced T/3 apart, one RTT when T = 3xRTT.
		// Expiry on the new path ends the check (9853-5.2-5).
		string[] expected = enhanced ? ["old", "-", "old", "old", "new", "-", "new", "new"] : ["new", "-", "new", "new"];
		await Assert.That(challenges).IsSequenceEqualTo(expected);
		await Assert.That(ended).IsTrue();
		await Assert.That(afterT).IsFalse();
		await Assert.That(server.RemoteEndPoint?.ToString()).IsEqualTo(oldPath.Client.LocalEndPoint?.ToString());
	}

	[Test]
	[Covers("9853-5.3-1")]
	public async Task AnswerToARepeatedChallenge_CompletesTheCheck(CancellationToken cancellationToken)
	{
		ManualTimeProvider time = new();
		using DtlsConfiguration serverContext = ServerContext();
		await using DtlsListener listener = Listen(serverContext, time, DtlsPeerAddressValidation.ReturnRoutabilityCheck);
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { TimeProvider = time });
		using UdpClient oldPath = new(new IPEndPoint(IPAddress.Loopback, 0));
		using UdpClient newPath = new(new IPEndPoint(IPAddress.Loopback, 0));
		await using DtlsTransport server = await ConnectAsync(listener, client, oldPath, cancellationToken);
		TimeSpan pace = TimerT(server) / 3;

		// The answer to the first challenge is lost; the client answers the second, from the new address.
		await newPath.SendAsync(client.WriteRecord("moved"u8), listener.LocalEndPoint, cancellationToken);
		await server.ReceiveAsync(new byte[64], cancellationToken);
		bool first = await TryReceiveChallengeAsync(client, newPath, listener.LocalEndPoint, cancellationToken);
		await WaitForPathTimerAsync(server, time, pace, cancellationToken);
		time.Advance(pace);
		(_, List<byte[]> answer) = await ReceiveChallengeAsync(client, newPath, listener.LocalEndPoint, cancellationToken);
		await SendAsync(newPath, answer, listener.LocalEndPoint, cancellationToken);
		bool followed = await WaitForAsync(() => server.RemoteEndPoint?.ToString() == newPath.Client.LocalEndPoint?.ToString(), cancellationToken);
		time.Advance(pace);
		bool third = await TryReceiveChallengeAsync(client, newPath, listener.LocalEndPoint, cancellationToken, TimeSpan.FromMilliseconds(300));

		// 9853-5.3-1: each challenge carries a cookie of its own, and the answer to any of them shows that the address receives (RFC 9853, Section 5.1); the check ends with it, so no challenge follows.
		await Assert.That(first).IsTrue();
		await Assert.That(followed).IsTrue();
		await Assert.That(server.IsCheckingPeerAddress).IsFalse();
		await Assert.That(third).IsFalse();
	}

	[Test]
	[Covers("9846-6.1-6")]
	[Arguments(DtlsPeerAddressValidation.ReturnRoutabilityCheck)]
	[Arguments(DtlsPeerAddressValidation.EnhancedReturnRoutabilityCheck)]
	public async Task ChallengeThatComesDueAfterTheCloseNotify_IsNotSent_AndTimerTEndsTheCheck(DtlsPeerAddressValidation validation, CancellationToken cancellationToken)
	{
		ManualTimeProvider time = new();
		using DtlsConfiguration serverContext = ServerContext();
		await using DtlsListener listener = Listen(serverContext, time, validation);
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { TimeProvider = time });
		using UdpClient oldPath = new(new IPEndPoint(IPAddress.Loopback, 0));
		using UdpClient newPath = new(new IPEndPoint(IPAddress.Loopback, 0));
		await using DtlsTransport server = await ConnectAsync(listener, client, oldPath, cancellationToken);
		TimeSpan timer = TimerT(server);
		TimeSpan pace = timer / 3;

		// The client's next record comes from a new address, whose check sends its first challenge at once, to the old path for the enhanced check (RFC 9853, Section 5.2); the answer is lost.
		await newPath.SendAsync(client.WriteRecord("moved"u8), listener.LocalEndPoint, cancellationToken);
		await server.ReceiveAsync(new byte[64], cancellationToken);
		UdpClient probed = validation is DtlsPeerAddressValidation.EnhancedReturnRoutabilityCheck ? oldPath : newPath;
		bool first = await TryReceiveChallengeAsync(client, probed, listener.LocalEndPoint, cancellationToken);
		// The server closes its write side while the check runs, and goes on receiving; then the second challenge comes due.
		await server.ShutdownAsync(cancellationToken);
		bool closeNotify = await ReceiveCloseNotifyAsync(client, oldPath, listener.LocalEndPoint, cancellationToken);
		await WaitForPathTimerAsync(server, time, pace, cancellationToken);
		time.Advance(pace);
		await time.WaitUntilArmedAsync(timer - pace, cancellationToken);
		bool paced = time.IsArmedFor(pace);
		bool checking = server.IsCheckingPeerAddress;
		time.Advance(timer - pace);
		bool ended = await WaitForAsync(() => !server.IsCheckingPeerAddress, cancellationToken);
		// The client ignores what comes after the close_notify, so the sockets show what the server sent.
		byte[]? later = await ReceiveAsync(newPath, listener.LocalEndPoint, cancellationToken, TimeSpan.FromMilliseconds(300))
			?? await ReceiveAsync(oldPath, listener.LocalEndPoint, cancellationToken, TimeSpan.FromMilliseconds(100));

		// RFC 9846, Section 6.1: nothing follows the close_notify, so the challenge that comes due after it does not go out, and the timer paces no other.
		// The challenge sent before may still be answered until timer T runs out, which ends the check: the enhanced check sends nothing to the new address either (RFC 9853, Section 5.2).
		await Assert.That(first).IsTrue();
		await Assert.That(closeNotify).IsTrue();
		await Assert.That(later).IsNull();
		await Assert.That(paced).IsFalse();
		await Assert.That(checking).IsTrue();
		await Assert.That(ended).IsTrue();
		await Assert.That(server.RemoteEndPoint?.ToString()).IsEqualTo(oldPath.Client.LocalEndPoint?.ToString());
	}

	[Test]
	[Covers("9846-6.1-6")]
	[Arguments(DtlsPeerAddressValidation.ReturnRoutabilityCheck)]
	[Arguments(DtlsPeerAddressValidation.EnhancedReturnRoutabilityCheck)]
	public async Task RecordFromANewAddressAfterTheCloseNotify_StartsNoCheck(DtlsPeerAddressValidation validation, CancellationToken cancellationToken)
	{
		ManualTimeProvider time = new();
		using DtlsConfiguration serverContext = ServerContext();
		await using DtlsListener listener = Listen(serverContext, time, validation);
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { TimeProvider = time });
		using UdpClient oldPath = new(new IPEndPoint(IPAddress.Loopback, 0));
		using UdpClient newPath = new(new IPEndPoint(IPAddress.Loopback, 0));
		await using DtlsTransport server = await ConnectAsync(listener, client, oldPath, cancellationToken);

		// The server closes its write side and goes on receiving; then the client's next record comes from a new address.
		await server.ShutdownAsync(cancellationToken);
		bool closeNotify = await ReceiveCloseNotifyAsync(client, oldPath, listener.LocalEndPoint, cancellationToken);
		await newPath.SendAsync(client.WriteRecord("moved"u8), listener.LocalEndPoint, cancellationToken);
		int received = await server.ReceiveAsync(new byte[64], cancellationToken);
		bool checking = server.IsCheckingPeerAddress;
		byte[]? later = await ReceiveAsync(newPath, listener.LocalEndPoint, cancellationToken, TimeSpan.FromMilliseconds(300))
			?? await ReceiveAsync(oldPath, listener.LocalEndPoint, cancellationToken, TimeSpan.FromMilliseconds(100));

		// RFC 9846, Section 6.1: no challenge can follow the close_notify, so the record from the new address starts no check, whose timer T would run with nothing sent.
		await Assert.That(closeNotify).IsTrue();
		await Assert.That(received).IsEqualTo(5);
		await Assert.That(later).IsNull();
		await Assert.That(checking).IsFalse();
		await Assert.That(server.RemoteEndPoint?.ToString()).IsEqualTo(oldPath.Client.LocalEndPoint?.ToString());
	}

	[Test]
	[Covers("9846-6.1-6")]
	public async Task EnhancedCheckClosedAfterItsLastChallengeToTheOldPath_EndsWhenTimerTRunsOut(CancellationToken cancellationToken)
	{
		ManualTimeProvider time = new();
		using DtlsConfiguration serverContext = ServerContext();
		await using DtlsListener listener = Listen(serverContext, time, DtlsPeerAddressValidation.EnhancedReturnRoutabilityCheck);
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { TimeProvider = time });
		using UdpClient oldPath = new(new IPEndPoint(IPAddress.Loopback, 0));
		using UdpClient newPath = new(new IPEndPoint(IPAddress.Loopback, 0));
		await using DtlsTransport server = await ConnectAsync(listener, client, oldPath, cancellationToken);
		TimeSpan timer = TimerT(server);
		TimeSpan pace = timer / 3;

		// The client's next record comes from a new address; the server sends its three challenges to the old path, and every answer is lost.
		await newPath.SendAsync(client.WriteRecord("moved"u8), listener.LocalEndPoint, cancellationToken);
		await server.ReceiveAsync(new byte[64], cancellationToken);
		int challenges = await TryReceiveChallengeAsync(client, oldPath, listener.LocalEndPoint, cancellationToken) ? 1 : 0;
		for (int repeat = 0; repeat < 2; ++repeat)
		{
			await WaitForPathTimerAsync(server, time, pace, cancellationToken);
			time.Advance(pace);
			challenges += await TryReceiveChallengeAsync(client, oldPath, listener.LocalEndPoint, cancellationToken) ? 1 : 0;
		}

		// The server closes its write side before timer T runs out on the old path.
		await server.ShutdownAsync(cancellationToken);
		bool closeNotify = await ReceiveCloseNotifyAsync(client, oldPath, listener.LocalEndPoint, cancellationToken);
		bool checking = server.IsCheckingPeerAddress;
		TimeSpan remaining = timer - pace - pace;
		await time.WaitUntilArmedAsync(remaining, cancellationToken);
		time.Advance(remaining);
		bool ended = await WaitForAsync(() => !server.IsCheckingPeerAddress, cancellationToken);
		byte[]? basicCheck = await ReceiveAsync(newPath, listener.LocalEndPoint, cancellationToken, TimeSpan.FromMilliseconds(300));

		// RFC 9853, Section 5.2 has timer T on the old path lead to a basic check of the new address, but no challenge can follow the close_notify (RFC 9846, Section 6.1), so the check ends rather than run another timer T with nothing sent.
		await Assert.That(challenges).IsEqualTo(3);
		await Assert.That(closeNotify).IsTrue();
		await Assert.That(checking).IsTrue();
		await Assert.That(basicCheck).IsNull();
		await Assert.That(ended).IsTrue();
		await Assert.That(server.RemoteEndPoint?.ToString()).IsEqualTo(oldPath.Client.LocalEndPoint?.ToString());
	}

	[Test]
	[Covers("9846-6.1-6")]
	public async Task PathDropAfterTheCloseNotify_EndsTheCheck(CancellationToken cancellationToken)
	{
		// A clock that does not move, so that timer T never runs out and only the path_drop can end the check.
		ManualTimeProvider time = new();
		using DtlsConfiguration serverContext = ServerContext();
		await using DtlsListener listener = Listen(serverContext, time, DtlsPeerAddressValidation.EnhancedReturnRoutabilityCheck);
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { TimeProvider = time });
		using UdpClient oldPath = new(new IPEndPoint(IPAddress.Loopback, 0));
		using UdpClient newPath = new(new IPEndPoint(IPAddress.Loopback, 0));
		await using DtlsTransport server = await ConnectAsync(listener, client, oldPath, cancellationToken);

		// The client's next record comes from a new address; the server asks on the old path first, and the client answers there that it now prefers another path.
		await newPath.SendAsync(client.WriteRecord("moved"u8), listener.LocalEndPoint, cancellationToken);
		await server.ReceiveAsync(new byte[64], cancellationToken);
		client.IsPreferredPath = false;
		(_, List<byte[]> drop) = await ReceiveChallengeAsync(client, oldPath, listener.LocalEndPoint, cancellationToken);
		// The server closes its write side before the path_drop arrives.
		await server.ShutdownAsync(cancellationToken);
		bool closeNotify = await ReceiveCloseNotifyAsync(client, oldPath, listener.LocalEndPoint, cancellationToken);
		bool checking = server.IsCheckingPeerAddress;
		await SendAsync(oldPath, drop, listener.LocalEndPoint, cancellationToken);
		bool ended = await WaitForAsync(() => !server.IsCheckingPeerAddress, cancellationToken);
		byte[]? basicCheck = await ReceiveAsync(newPath, listener.LocalEndPoint, cancellationToken, TimeSpan.FromMilliseconds(300));

		// RFC 9853, Section 5.2 has a path_drop lead to a basic check of the new address, but no challenge can follow the close_notify (RFC 9846, Section 6.1), so the check ends rather than run timer T with nothing sent.
		await Assert.That(drop).IsNotEmpty();
		await Assert.That(closeNotify).IsTrue();
		await Assert.That(checking).IsTrue();
		await Assert.That(basicCheck).IsNull();
		await Assert.That(ended).IsTrue();
		await Assert.That(server.RemoteEndPoint?.ToString()).IsEqualTo(oldPath.Client.LocalEndPoint?.ToString());
	}

	[Test]
	[Covers("9853-5-1")]
	public async Task ChallengesToAnUnvalidatedAddress_StayWithinTheAntiAmplificationLimit(CancellationToken cancellationToken)
	{
		ManualTimeProvider time = new();
		using DtlsConfiguration serverContext = ServerContext();
		// Short connection IDs in the client's records and long ones in the server's, so that a challenge is larger than the record that led to it.
		await using DtlsListener listener = DtlsListener.Listen(new IPEndPoint(IPAddress.Loopback, 0), serverContext, new DtlsListenerOptions
		{
			ConnectionIdLength = 4,
			PeerAddressValidation = DtlsPeerAddressValidation.ReturnRoutabilityCheck,
			EngineOptions = new DtlsEngineOptions { TimeProvider = time }
		});
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { ConnectionId = new byte[32], TimeProvider = time });
		using UdpClient oldPath = new(new IPEndPoint(IPAddress.Loopback, 0));
		using UdpClient newPath = new(new IPEndPoint(IPAddress.Loopback, 0));
		await using DtlsTransport server = await ConnectAsync(listener, client, oldPath, cancellationToken);
		TimeSpan timer = TimerT(server);
		TimeSpan pace = timer / 3;

		byte[] moved = client.WriteRecord(""u8);
		await newPath.SendAsync(moved, listener.LocalEndPoint, cancellationToken);
		await server.ReceiveAsync(new byte[64], cancellationToken);
		byte[] first = await ReceiveAsync(newPath, listener.LocalEndPoint, cancellationToken) ?? throw new InvalidOperationException("No challenge.");
		// The second challenge comes due, but would take what went to the new address past three times what came from there.
		await WaitForPathTimerAsync(server, time, pace, cancellationToken);
		time.Advance(pace);
		await time.WaitUntilArmedAsync(timer - pace, cancellationToken);
		byte[]? beyondTheLimit = await ReceiveAsync(newPath, listener.LocalEndPoint, cancellationToken, TimeSpan.FromMilliseconds(300));
		// Another record from the new address raises the limit.
		byte[] more = client.WriteRecord(""u8);
		await newPath.SendAsync(more, listener.LocalEndPoint, cancellationToken);
		await server.ReceiveAsync(new byte[64], cancellationToken);
		byte[] second = await ReceiveAsync(newPath, listener.LocalEndPoint, cancellationToken) ?? throw new InvalidOperationException("No second challenge.");

		// 9853-5-1: the receiver MUST "limit the data sent to the unvalidated address to the anti-amplification limit", "three times the amount of data received from an unvalidated address" (RFC 9853, Section 2), and the repeated challenges of 9853-5.3-1 stay within it.
		await Assert.That(2 * first.Length).IsGreaterThan(3 * moved.Length);
		await Assert.That(beyondTheLimit).IsNull();
		await Assert.That(first.Length + second.Length).IsLessThanOrEqualTo(3 * (moved.Length + more.Length));
	}

	/// <summary>Timer T of a connection's checks (RFC 9853, Section 5.5).</summary>
	private static TimeSpan TimerT(DtlsTransport connection)
	{
		TimeSpan timer = TimeSpan.Zero;
		connection.WithSession(session => timer = session.Core.PathValidationTimeout);
		return timer;
	}

	/// <summary>The check and engine share a timer. A delayed ACK can be due before the next challenge.</summary>
	private static Task WaitForPathTimerAsync(DtlsTransport server, ManualTimeProvider time, TimeSpan delay, CancellationToken cancellationToken)
	{
		TimeSpan? engine = null;
		server.WithSession(session => engine = session.GetNextTimeout());
		return time.WaitUntilArmedAsync(engine is { } earlier && earlier < delay ? earlier : delay, cancellationToken);
	}

	/// <summary>Skips the repeats by moving straight from the first challenge to the expiry of T.</summary>
	private static async Task ExpireCheckAsync(DtlsTransport server, ManualTimeProvider time, CancellationToken cancellationToken)
	{
		TimeSpan timer = TimerT(server);
		await WaitForPathTimerAsync(server, time, timer / 3, cancellationToken);
		time.Advance(timer);
	}

	/// <summary>Hands the client what the server sends to a socket until the server's close_notify; false when none comes within three seconds.</summary>
	private static async Task<bool> ReceiveCloseNotifyAsync(DtlsEngine client, UdpClient socket, IPEndPoint server, CancellationToken cancellationToken)
	{
		while (await ReceiveAsync(socket, server, cancellationToken) is { } datagram)
		{
			SessionPump.Receive(client, [datagram]);
			SessionPump.Drain(client);
			while (client.TryDequeueAlert(out TlsAlert alert))
			{
				if (alert is { IsReceived: true, Description: TlsAlertDescription.CloseNotify })
				{
					return true;
				}
			}
		}

		return false;
	}

	/// <summary>
	/// Hands the client what the server sends to a socket until a path_challenge, whose answer is dropped as if lost; false when none comes within <paramref name="wait" />, three seconds unless given.
	/// </summary>
	private static async Task<bool> TryReceiveChallengeAsync(DtlsEngine client, UdpClient socket, IPEndPoint server, CancellationToken cancellationToken, TimeSpan? wait = null)
	{
		while (await ReceiveAsync(socket, server, cancellationToken, wait) is { } datagram)
		{
			SessionPump.Receive(client, [datagram]);
			SessionPump.Drain(client);
			if (client.PathChallenged)
			{
				return true;
			}
		}

		return false;
	}

	[Test]
	[Covers("9853-5.4-3")]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task PathResponse_GoesToTheAddressTheChallengeCameFrom(DtlsProtocols protocol, CancellationToken cancellationToken)
	{
		ManualTimeProvider time = new();
		using DtlsConfiguration serverContext = ServerContext();
		await using DtlsListener listener = Listen(serverContext, time, DtlsPeerAddressValidation.ReturnRoutabilityCheck);
		using DtlsEngine client = ClientEngine(protocol, new DtlsEngineOptions { TimeProvider = time });
		using UdpClient path = new(new IPEndPoint(IPAddress.Loopback, 0));
		using UdpClient other = new(new IPEndPoint(IPAddress.Loopback, 0));
		await using DtlsTransport server = await ConnectAsync(listener, client, path, cancellationToken);

		// The client probes another address of its own with a path_challenge alone, sent from there.
		byte[] challenge = new byte[256];
		client.WritePathChallenge(challenge, out int written);
		await other.SendAsync(challenge.AsMemory(0, written), listener.LocalEndPoint, cancellationToken);
		bool responded = false;
		for (int datagram = 0; datagram < 4 && !responded && await ReceiveAsync(other, listener.LocalEndPoint, cancellationToken) is { } received; ++datagram)
		{
			SessionPump.Receive(client, [received]);
			responded = client.PathResponded;
		}

		// 9853-5.4-3: "The responder MUST send the path_response or the path_drop to the address from which the corresponding path_challenge was received", here not the address the server knows the client by, which stays its peer.
		await Assert.That(client.NegotiatedProtocol).IsEqualTo(protocol);
		await Assert.That(responded).IsTrue();
		await Assert.That(server.RemoteEndPoint?.ToString()).IsEqualTo(path.Client.LocalEndPoint?.ToString());
	}

	[Test]
	[Timeout(20_000)]
	[Covers("9853-5.4-3")]
	[Arguments(DtlsProtocols.Dtls12, true)]
	[Arguments(DtlsProtocols.Dtls13, true)]
	[Arguments(DtlsProtocols.Dtls13, false)]
	public async Task AnswerToAChallenge_ThatAnApplicationSendFlushes_GoesToTheAddressTheChallengeCameFrom(DtlsProtocols protocol, bool preferred, CancellationToken cancellationToken)
	{
		await using HeldConnection connection = await ConnectHeldAsync(protocol, cancellationToken);
		(DtlsEngine client, IDatagramTransport clientSide, HoldingPeerTransport serverInner, DtlsTransport server) = connection;
		if (!preferred)
		{
			server.WithSession(static session => session.IsPreferredPath = false);
		}

		// An application send waits for the inner transport, holding the transport's turn at it, while the client probes another address of its own with a path_challenge alone, sent from there, which the inbound pump answers.
		serverInner.HoldNext();
		Task sending = server.SendAsync("in flight"u8.ToArray(), cancellationToken).AsTask();
		try
		{
			await serverInner.Held.WaitAsync(cancellationToken);
			serverInner.NextSender = OtherAddress;
			byte[] challenge = new byte[256];
			client.WritePathChallenge(challenge, out int written);
			await clientSide.SendAsync(challenge.AsMemory(0, written), cancellationToken);
			bool challenged = await WaitForAsync(() => PathChallenged(server), cancellationToken);
			serverInner.Release();
			await sending;
			SocketAddress? answeredTo = null;
			for (int datagram = 0; datagram < 16 && answeredTo is null; ++datagram)
			{
				byte[] received = await TransportLifecycleTests.ReceiveAsync(clientSide, cancellationToken);
				SessionPump.Receive(client, [received]);
				if (preferred ? client.PathResponded : client.PathDropped)
				{
					answeredTo = serverInner.DestinationOf(received);
				}
			}

			// 9853-5.4-3: "The responder MUST send the path_response or the path_drop to the address from which the corresponding path_challenge was received", whichever operation sends it: here the send that was waiting, which sends what was queued after its record.
			await Assert.That(challenged).IsTrue();
			await Assert.That(answeredTo).IsEqualTo(OtherAddress);
		}
		finally
		{
			serverInner.Release();
			_ = await ProtocolTransports.CaptureAsync(sending);
		}
	}

	[Test]
	[Timeout(20_000)]
	[Covers("9846-6.2-3")]
	[Arguments(DtlsProtocols.Dtls13, true)]
	[Arguments(DtlsProtocols.Dtls12, false)]
	public async Task AnswerToAChallengeThatWaitsAsTheSessionFails_GoesWithWhatWaitedOnceThePeerHoldsTheKeysOfTheAlert(DtlsProtocols protocol, bool alertAlone, CancellationToken cancellationToken)
	{
		await using HeldConnection connection = await ConnectHeldAsync(protocol, cancellationToken);
		(DtlsEngine client, IDatagramTransport clientSide, HoldingPeerTransport serverInner, DtlsTransport server) = connection;

		// An application send waits for the inner transport, holding the transport's turn at it, while the client probes another address of its own with a path_challenge, whose answer the inbound pump takes out of the session's queue to wait for that turn; then the session fails.
		serverInner.HoldNext();
		Task sending = server.SendAsync("in flight"u8.ToArray(), cancellationToken).AsTask();
		TlsException? received = null;
		bool answered = false;
		List<SocketAddress> sentTo;
		try
		{
			await serverInner.Held.WaitAsync(cancellationToken);
			int sentBefore = serverInner.SentCount;
			serverInner.NextSender = OtherAddress;
			byte[] challenge = new byte[256];
			client.WritePathChallenge(challenge, out int written);
			await clientSide.SendAsync(challenge.AsMemory(0, written), cancellationToken);
			await Assert.That(await WaitForAsync(() => PathChallenged(server), cancellationToken)).IsTrue();
			server.WithSession(static session => session.Core.FailWith(new InvalidOperationException("The server failed."), TlsAlertDescription.InternalError));
			serverInner.Release();
			_ = await ProtocolTransports.CaptureAsync(sending);
			for (int datagram = 0; datagram < 16 && received is null; ++datagram)
			{
				try
				{
					SessionPump.Receive(client, [await TransportLifecycleTests.ReceiveAsync(clientSide, cancellationToken)]);
					answered |= client.PathResponded;
				}
				catch (TlsException exception)
				{
					received = exception;
				}
			}

			sentTo = serverInner.DestinationsSince(sentBefore);
		}
		finally
		{
			serverInner.Release();
			_ = await ProtocolTransports.CaptureAsync(sending);
		}

		// 9846-6.2-3: once the peer holds the keys of every alert of the server's, as in DTLS 1.3 once the client's Finished acknowledged the server's last flight, the fatal alert goes out alone, and the answer that waited to go out goes with what the session queued, though the transport had taken it out of the session's queue already.
		// In DTLS 1.2, whose server's last flight stays unacknowledged, what waits stays ahead of the alert, the answer with it, as it may carry the records whose keys the alert is sealed under.
		await Assert.That(received?.Alert).IsEqualTo(TlsAlertDescription.InternalError);
		await Assert.That(sentTo.Contains(OtherAddress)).IsEqualTo(!alertAlone);
		await Assert.That(answered).IsEqualTo(!alertAlone);
	}

	[Test]
	[Timeout(20_000)]
	[Covers("9146-6-1")]
	[Covers("9853-5.4-3")]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task AnswerToAChallengeFromAnotherAddress_GoesThereAlone_AndWhatWasQueuedWithItToThePeer(DtlsProtocols protocol, CancellationToken cancellationToken)
	{
		await using HeldConnection connection = await ConnectHeldAsync(protocol, cancellationToken);
		(DtlsEngine client, IDatagramTransport clientSide, HoldingPeerTransport serverInner, DtlsTransport server) = connection;

		// The client protects, in this order, a record that the server answers with one of its own, application data and a path_challenge.
		// In DTLS 1.3 the record is a KeyUpdate that asks for the server's, and in DTLS 1.2 a request to renegotiate, which the server refuses with a warning.
		byte[] asking;
		if (protocol is DtlsProtocols.Dtls13)
		{
			client.Core.UpdateKeys(requestPeerUpdate: true);
			asking = [.. SessionPump.Drain(client).SelectMany(static datagram => datagram)];
		}
		else
		{
			asking = client.Core.ProtectRecord(ContentType.Handshake, [(byte)HandshakeType.ClientHello, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
		}

		byte[] data = new byte[256];
		await Assert.That(client.Write("first"u8, data, out int dataLength)).IsEqualTo(TlsEngineStatus.Complete);
		byte[] challenge = new byte[256];
		client.WritePathChallenge(challenge, out int challengeLength);
		// The application data comes from the peer's address first, so that the record that asks for an answer is not the newest when it comes from the other address, with the challenge after it in the same datagram: the server answers there and starts no check of that address of its own.
		await clientSide.SendAsync(data.AsMemory(0, dataLength), cancellationToken);
		byte[] received = new byte[64];
		await Assert.That(await server.ReceiveAsync(received, cancellationToken)).IsEqualTo(5);
		serverInner.NextSender = OtherAddress;
		int sentBefore = serverInner.SentCount;
		byte[] probe = [.. asking, .. challenge.AsSpan(0, challengeLength)];
		await clientSide.SendAsync(probe, cancellationToken);
		SocketAddress? answeredTo = null;
		while (answeredTo is null)
		{
			byte[] datagram = await TransportLifecycleTests.ReceiveAsync(clientSide, cancellationToken);
			SessionPump.Receive(client, [datagram]);
			if (client.PathResponded)
			{
				answeredTo = serverInner.DestinationOf(datagram);
			}
		}

		// The server reads the next datagram once it has sent what the datagram of the challenge called for: here application data from the peer's address.
		serverInner.NextSender = ClientAddress;
		await Assert.That(client.Write("second"u8, data, out dataLength)).IsEqualTo(TlsEngineStatus.Complete);
		await clientSide.SendAsync(data.AsMemory(0, dataLength), cancellationToken);
		await Assert.That(await server.ReceiveAsync(received, cancellationToken)).IsEqualTo(6);
		List<SocketAddress> sentTo = serverInner.DestinationsSince(sentBefore);

		// 9853-5.4-3: the answer goes to the address of the challenge.
		// What the server queued with it answers the peer, whose address the check has not left, so it goes there, not to an address that no check has verified (RFC 9146, Section 6), where an attacker who sent a copy of the peer's datagram from an address of its choosing would direct it.
		await Assert.That(answeredTo).IsEqualTo(OtherAddress);
		await Assert.That(sentTo.Count(destination => destination.Equals(OtherAddress))).IsEqualTo(1);
		await Assert.That(sentTo.Count(destination => destination.Equals(ClientAddress))).IsEqualTo(sentTo.Count - 1);
		await Assert.That(sentTo.Count).IsGreaterThan(1);
	}

	[Test]
	[Timeout(20_000)]
	[Covers("5246-6.2.1-6")]
	public async Task ChallengeOfTheTransportsOwnCheck_GoesAfterTheRecordsThatTheSessionProtectedBeforeIt(CancellationToken cancellationToken)
	{
		await using HeldConnection connection = await ConnectHeldAsync(DtlsProtocols.Dtls13, cancellationToken);
		(DtlsEngine client, IDatagramTransport clientSide, HoldingPeerTransport serverInner, DtlsTransport server) = connection;
		// The server's session protects a record, here a KeyUpdate of its own, which its next send takes.
		int sentBefore = serverInner.SentCount;
		server.WithSession(static session => session.Core.UpdateKeys(requestPeerUpdate: false));

		// The client's next record comes from a new address, which the server checks with a path_challenge of its own (RFC 9853, Section 5.1).
		serverInner.NextSender = MovedAddress;
		byte[] data = new byte[256];
		await Assert.That(client.Write("moved"u8, data, out int dataLength)).IsEqualTo(TlsEngineStatus.Complete);
		await clientSide.SendAsync(data.AsMemory(0, dataLength), cancellationToken);
		await Assert.That(await server.ReceiveAsync(new byte[64], cancellationToken)).IsEqualTo(5);
		bool sent = await WaitForAsync(() => serverInner.DestinationsSince(sentBefore) is { Count: >= 2 } sentTo && sentTo.Contains(MovedAddress), cancellationToken);
		List<SocketAddress> destinations = serverInner.DestinationsSince(sentBefore);

		// 5246-6.2.1-6: "records MUST be delivered to the network in the same order as they are protected by the record layer".
		// The KeyUpdate went into the queue before the challenge was protected, so it goes out first, to the address of the peer, and the challenge after it, to the new address.
		await Assert.That(sent).IsTrue();
		await Assert.That(destinations[0]).IsEqualTo(ClientAddress);
		await Assert.That(destinations.IndexOf(MovedAddress)).IsGreaterThan(0);
	}

	[Test]
	[Timeout(20_000)]
	[Covers("5246-7.2.2-3")]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task ChallengeOfTheTransportsOwnCheckThatTheSessionFailsToSeal_EndsTheConnectionAndSendsItsAlertToThePeer(DtlsProtocols protocol, CancellationToken cancellationToken)
	{
		await using HeldConnection connection = await ConnectHeldAsync(protocol, cancellationToken);
		(DtlsEngine client, IDatagramTransport clientSide, HoldingPeerTransport serverInner, DtlsTransport server) = connection;
		// The server's write keys have sealed all the records they may but the one kept for an alert.
		server.WithSession(static session =>
		{
			RecordProtection keys = ApplicationWriteKeys(session);
			keys.NextSequence = keys.SequenceLimit - 1;
		});
		ConcurrentQueue<TlsAlertDescription> alerts = new();
		TaskCompletionSource alerted = new(TaskCreationOptions.RunContinuationsAsynchronously);
		server.OnAlertSent(alert =>
		{
			alerts.Enqueue(alert.Description);
			alerted.TrySetResult();
		});
		int sentBefore = serverInner.SentCount;

		// The client's next record comes from a new address, which the server checks with a path_challenge of its own, which the keys cannot seal.
		serverInner.NextSender = MovedAddress;
		byte[] data = new byte[256];
		await Assert.That(client.Write("moved"u8, data, out int dataLength)).IsEqualTo(TlsEngineStatus.Complete);
		await clientSide.SendAsync(data.AsMemory(0, dataLength), cancellationToken);
		byte[] buffer = new byte[64];
		int length = await server.ReceiveAsync(buffer, cancellationToken);
		TlsException? failure = await Assert.That(async () => await server.ReceiveAsync(buffer, cancellationToken)).Throws<TlsException>();
		await alerted.Task.WaitAsync(cancellationToken);
		// Disposing waits for what the connection has to send, the alert of the failure included.
		await server.DisposeAsync();
		List<SocketAddress> sentTo = serverInner.DestinationsSince(sentBefore);

		// The session fails as it seals the challenge, which is no datagram lost: its close_notify, which the record kept for an alert carries, goes out to the peer, and the receives end with the failure once they returned the data of the record that brought the check, rather than wait for a datagram that the peer need not send.
		await Assert.That(length).IsEqualTo(5);
		await Assert.That(failure?.Error).IsEqualTo(TlsError.KeyUsageLimitReached);
		await Assert.That(alerts).IsSequenceEqualTo([TlsAlertDescription.CloseNotify]);
		await Assert.That(sentTo).HasSingleItem();
		await Assert.That(sentTo[0]).IsEqualTo(ClientAddress);
	}

	private static bool PathChallenged(DtlsTransport transport)
	{
		bool challenged = false;
		transport.WithSession(session => challenged = session.PathChallenged);
		return challenged;
	}

	/// <summary>Completes the handshake of a client session of <paramref name="protocol" /> with a server transport over a <see cref="HoldingPeerTransport" />.</summary>
	private async Task<HeldConnection> ConnectHeldAsync(DtlsProtocols protocol, CancellationToken cancellationToken)
	{
		HeldConnection connection = new(ClientEngine(protocol, new DtlsEngineOptions { ConnectionId = ClientConnectionId, SpareConnectionIdCount = 0 }), ServerContext());
		try
		{
			await connection.HandshakeAsync(cancellationToken);
			return connection;
		}
		catch
		{
			await connection.DisposeAsync();
			throw;
		}
	}

	/// <summary>
	/// A client session, and a server transport over a <see cref="HoldingPeerTransport" /> whose peer is <see cref="ClientAddress" />.
	/// The server's clock does not move, so it resends nothing and sends no ACK on its timer during the test.
	/// </summary>
	private sealed class HeldConnection : IAsyncDisposable
	{
		private readonly DtlsConfiguration _serverContext;

		public HeldConnection(DtlsEngine client, DtlsConfiguration serverContext)
		{
			(IDatagramTransport clientSide, IDatagramTransport serverSide) = ChannelDatagramTransport.CreatePair();
			_serverContext = serverContext;
			Client = client;
			ClientSide = clientSide;
			ServerInner = new HoldingPeerTransport(serverSide, ClientAddress);
			Server = new DtlsTransport(new AddressedPath(ServerInner), serverContext, new DtlsEngineOptions { ConnectionId = ServerId, SpareConnectionIdCount = 0, TimeProvider = new ManualTimeProvider() });
		}

		public DtlsEngine Client { get; }

		public IDatagramTransport ClientSide { get; }

		public HoldingPeerTransport ServerInner { get; }

		public DtlsTransport Server { get; }

		public void Deconstruct(out DtlsEngine client, out IDatagramTransport clientSide, out HoldingPeerTransport serverInner, out DtlsTransport server)
		{
			(client, clientSide, serverInner, server) = (Client, ClientSide, ServerInner, Server);
		}

		public async Task HandshakeAsync(CancellationToken cancellationToken)
		{
			Task handshake = Server.HandshakeAsync(cancellationToken).AsTask();
			Client.Handshake([], out _);
			while (true)
			{
				foreach (byte[] datagram in SessionPump.Drain(Client))
				{
					await ClientSide.SendAsync(datagram, cancellationToken);
				}

				if (Client.IsHandshakeComplete)
				{
					break;
				}

				SessionPump.Receive(Client, [await TransportLifecycleTests.ReceiveAsync(ClientSide, cancellationToken)]);
			}

			await handshake;
		}

		public async ValueTask DisposeAsync()
		{
			await Server.DisposeAsync();
			Client.Dispose();
			_serverContext.Dispose();
		}
	}

	/// <summary>
	/// Records destinations, overrides the apparent source address and can suspend the next send to simulate a full transport buffer.
	/// Every datagram reaches the peer, wherever it went.
	/// </summary>
	private sealed class HoldingPeerTransport(IDatagramTransport inner, SocketAddress peer) : IAddressedTransport
	{
		private readonly ConcurrentQueue<(byte[] Datagram, SocketAddress Destination)> _sent = new();
		private readonly TaskCompletionSource _held = new(TaskCreationOptions.RunContinuationsAsynchronously);
		private readonly TaskCompletionSource _released = new(TaskCreationOptions.RunContinuationsAsynchronously);
		private volatile bool _holdNext;

		public SocketAddress Peer { get; private set; } = peer;

		public SocketAddress? LastSender { get; private set; }

		/// <summary>Where the datagrams received from now on come from.</summary>
		public SocketAddress NextSender { get; set; } = peer;

		/// <summary>Completes once a send is held.</summary>
		public Task Held => _held.Task;

		public int SentCount => _sent.Count;

		/// <summary>Where the datagrams went, in order, from the one at <paramref name="index" /> on.</summary>
		public List<SocketAddress> DestinationsSince(int index)
		{
			return [.. _sent.Skip(index).Select(static sent => sent.Destination)];
		}

		/// <summary>Holds the next send until <see cref="Release" />.</summary>
		public void HoldNext()
		{
			_holdNext = true;
		}

		public void Release()
		{
			_released.TrySetResult();
		}

		/// <summary>Where a datagram went, or null when none like it did.</summary>
		public SocketAddress? DestinationOf(byte[] datagram)
		{
			foreach ((byte[] sent, SocketAddress destination) in _sent)
			{
				if (sent.AsSpan().SequenceEqual(datagram))
				{
					return destination;
				}
			}

			return null;
		}

		public async ValueTask<int> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
		{
			int length = await inner.ReceiveAsync(buffer, cancellationToken);
			LastSender = NextSender;
			return length;
		}

		public ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken = default)
		{
			return SendToAsync(datagram, Peer, cancellationToken);
		}

		public void Adopt(SocketAddress address)
		{
			Peer = address;
		}

		public async ValueTask SendToAsync(ReadOnlyMemory<byte> datagram, SocketAddress address, CancellationToken cancellationToken)
		{
			if (_holdNext)
			{
				_holdNext = false;
				_held.TrySetResult();
				await _released.Task.WaitAsync(cancellationToken);
			}

			_sent.Enqueue((datagram.ToArray(), address));
			await inner.SendAsync(datagram, cancellationToken);
		}
	}

	private static DtlsListener Listen(DtlsConfiguration serverContext, TimeProvider time, DtlsPeerAddressValidation validation)
	{
		return DtlsListener.Listen(new IPEndPoint(IPAddress.Loopback, 0), serverContext, new DtlsListenerOptions
		{
			PeerAddressValidation = validation,
			EngineOptions = new DtlsEngineOptions { TimeProvider = time }
		});
	}

	/// <summary>Completes the handshake and, in DTLS 1.3, receives the listener's spare connection IDs before the client moves to another address.</summary>
	private static async Task<DtlsTransport> ConnectAsync(DtlsListener listener, DtlsEngine client, UdpClient path, CancellationToken cancellationToken)
	{
		client.Handshake([], out _);
		while (true)
		{
			await SendAsync(path, SessionPump.Drain(client), listener.LocalEndPoint, cancellationToken);
			// The DTLS 1.3 client requests spares only after the server acknowledges its Finished.
			if (client.IsHandshakeComplete && (client.NegotiatedProtocol is DtlsProtocols.Dtls12 || client.Core.SparePeerConnectionIdCount > 0))
			{
				return await listener.AcceptAsync(cancellationToken);
			}

			byte[] datagram = await ReceiveAsync(path, listener.LocalEndPoint, cancellationToken) ?? throw new InvalidOperationException("The handshake or connection ID exchange stalled.");
			SessionPump.Receive(client, [datagram]);
		}
	}

	/// <summary>The connection ID that the client asks the server to write into the records it sends.</summary>
	private static readonly byte[] ClientConnectionId = [0xC1, 0xC2, 0xC3, 0xC4];

	/// <summary>Makes the client's spare connection IDs D0000001, D0000002 and so on, which the server writes on new paths.</summary>
	private static DtlsConnectionIdGenerator SpareConnectionIds()
	{
		int next = 0;
		return connectionId =>
		{
			connectionId.Clear();
			connectionId[0] = 0xD0;
			connectionId[^1] = (byte)++next;
			return true;
		};
	}

	/// <summary>The connection ID of the first record of a datagram to the client, in hex.</summary>
	private static string ConnectionIdOf(ReadOnlySpan<byte> datagram)
	{
		return DtlsEngine.TryGetConnectionId(datagram, ClientConnectionId.Length, out ReadOnlySpan<byte> connectionId) ? Convert.ToHexString(connectionId) : "none";
	}

	/// <summary>
	/// Hands the client what the server sends to a socket until a path_challenge, and returns the connection ID of the challenge's datagram and the client's answer, unsent.
	/// What the client has to send before, such as ACKs, goes from the socket.
	/// </summary>
	private static async Task<(string ConnectionId, List<byte[]> Answer)> ReceiveChallengeAsync(DtlsEngine client, UdpClient socket, IPEndPoint server, CancellationToken cancellationToken)
	{
		for (int count = 0; count < 8; ++count)
		{
			byte[] datagram = await ReceiveAsync(socket, server, cancellationToken) ?? throw new InvalidOperationException("No challenge.");
			SessionPump.Receive(client, [datagram]);
			if (client.PathChallenged)
			{
				return (ConnectionIdOf(datagram), SessionPump.Drain(client));
			}

			await SendAsync(socket, SessionPump.Drain(client), server, cancellationToken);
		}

		throw new InvalidOperationException("No challenge.");
	}

	/// <summary>
	/// Sends each datagram from the attacker's socket, then from the client's, as an attacker who wins the race would.
	/// Datagrams from two sockets may still arrive in either order.
	/// </summary>
	private static async Task RaceAsync(UdpClient attacker, UdpClient path, List<byte[]> datagrams, IPEndPoint destination, CancellationToken cancellationToken)
	{
		foreach (byte[] datagram in datagrams)
		{
			await attacker.SendAsync(datagram, destination, cancellationToken);
			await path.SendAsync(datagram, destination, cancellationToken);
		}
	}

	private static async Task SendAsync(UdpClient socket, List<byte[]> datagrams, IPEndPoint destination, CancellationToken cancellationToken)
	{
		foreach (byte[] datagram in datagrams)
		{
			await socket.SendAsync(datagram, destination, cancellationToken);
		}
	}

	/// <summary>
	/// The next datagram that the server sends to a socket, or null after <paramref name="wait" />, three seconds unless given.
	/// A datagram from elsewhere, such as what a server of another test sends to the client that held the socket's port before, does not count: the test's output shows where it came from (<see cref="UdpReceiver.ReceiveFromAsync" />).
	/// </summary>
	private static Task<byte[]?> ReceiveAsync(UdpClient socket, IPEndPoint server, CancellationToken cancellationToken, TimeSpan? wait = null)
	{
		return UdpReceiver.TryReceiveFromAsync(socket, server, wait ?? TimeSpan.FromSeconds(3), cancellationToken);
	}
}
