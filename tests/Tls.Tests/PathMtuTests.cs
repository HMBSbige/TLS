using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using Tls.Connections;
using Tls.Engine;
using Tls.Protocol;
using Tls.Records;
using Tls.Tests.Conformance;

namespace Tls.Tests;

/// <summary>The path MTU (RFC 9147, Section 4.4).</summary>
public class PathMtuTests : DtlsTestBase
{
	[Test]
	[Covers("6347-4.1.1.1-11")]
	[Covers("9147-4.4-12")]
	[Covers("9147-4.4-14")]
	public async Task UnansweredRetransmissions_BackOffToSmallerDatagrams()
	{
		// A hybrid key share makes the ClientHello longer than one datagram of 1200 bytes.
		DtlsClientOptions options = ClientOptions(DtlsProtocols.Dtls13);
		options.KeyExchangeGroups = [TlsKeyExchangeGroup.SecP256r1MLKEM768];
		ManualTimeProvider time = new();
		using DtlsEngine client = ClientEngine(options, new DtlsEngineOptions { TimeProvider = time });
		client.Handshake([], out _);
		List<int> largest = [SessionPump.Drain(client).Max(static datagram => datagram.Length)];
		for (int retransmission = 0; retransmission < 3; ++retransmission)
		{
			time.Advance(client.GetNextTimeout() ?? throw new InvalidOperationException("No timer is armed."));
			client.HandleTimeout();
			largest.Add(SessionPump.Drain(client).Max(static datagram => datagram.Length));
		}

		// RFC 9147, Section 4.4: after two unanswered retransmissions, smaller datagrams follow.
		await Assert.That(largest[2]).IsGreaterThan(548);
		await Assert.That(largest[3]).IsLessThanOrEqualTo(548);
	}

	[Test]
	[Covers("6347-4.1.1.1-6")]
	[Covers("6347-4.1.1.1-10")]
	[Covers("9147-4.4-1")]
	[Covers("9147-4.4-8")]
	[Covers("9147-4.4-13")]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task DatagramTooBigForThePath_ShrinksTheHandshakeAndReachesTheApplication(DtlsProtocols protocol, CancellationToken cancellationToken)
	{
		using DtlsConfiguration clientContext = ClientContext(protocol);
		using DtlsConfiguration serverContext = ServerContext();

		// The flights with key shares and the certificate exceed 600 bytes, so the transport refuses them at first.
		(DtlsTransport client, DtlsTransport server) = await ConnectAsync(clientContext, serverContext, cancellationToken, wrapClient: static inner => new PathMtuTransport(inner, 600), wrapServer: static inner => new PathMtuTransport(inner, 600));
		await using (client)
		await using (server)
		{
			// RFC 9147, Section 4.4: the handshake fragments again at once, and the application learns of its datagram that is too big.
			await AssertRoundTripAsync(client, server, cancellationToken);
			SocketException? failure = await Assert.That(async () => await client.SendAsync(new byte[1000], cancellationToken)).Throws<SocketException>();
			await Assert.That(failure?.SocketErrorCode).IsEqualTo(SocketError.MessageSize);
		}
	}

	[Test]
	[Covers("9147-4.4-8")]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task CloseNotifyTooBigForThePath_FailsTheShutdown(DtlsProtocols protocol, CancellationToken cancellationToken)
	{
		using DtlsConfiguration clientContext = ClientContext(protocol);
		using DtlsConfiguration serverContext = ServerContext();
		PathMtuTransport? path = null;
		(DtlsTransport client, DtlsTransport server) = await ConnectAsync(clientContext, serverContext, cancellationToken, wrapClient: inner => path = new PathMtuTransport(inner, int.MaxValue));
		await using (client)
		await using (server)
		{
			await AssertRoundTripAsync(client, server, cancellationToken);
			// The path now refuses every datagram, that of close_notify included.
			(path ?? throw new InvalidOperationException("No path.")).PathMtu = 0;

			SocketException? failure = await Assert.That(async () => await client.ShutdownAsync(cancellationToken)).Throws<SocketException>();

			// RFC 9147, Section 4.4: the application learns that close_notify was lost; this end sealed it, so its write side is closed all the same.
			await Assert.That(failure?.SocketErrorCode).IsEqualTo(SocketError.MessageSize);
			await Assert.That(async () => await client.SendAsync(new byte[1], cancellationToken)).Throws<InvalidOperationException>();
		}
	}

	[Test]
	[Covers("6347-4.1.1.1-10")]
	[Covers("9147-4.4-12")]
	[Covers("9147-4.4-13")]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task DatagramTooBig_SendsTheFlightAgainAtOnceInSmallerDatagrams(DtlsProtocols protocol)
	{
		ManualTimeProvider time = new();
		using DtlsEngine client = ClientEngine(protocol, new DtlsEngineOptions { TimeProvider = time });
		using DtlsEngine server = ServerEngine(options: new DtlsEngineOptions { TimeProvider = time });
		List<byte[]> refused = StartServerFlight(client, server);

		// The transport refuses the server's flight, whose certificate fills datagrams of 1200 bytes, and then the rest of that transmission.
		server.HandleDatagramTooBig();
		List<byte[]> repacked = SessionPump.Drain(server);
		server.HandleDatagramTooBig();

		// RFC 9147, Section 4.4: "the handshake layer SHOULD immediately attempt to fragment the message".
		await Assert.That(refused.Max(static datagram => datagram.Length)).IsGreaterThan(548);
		await Assert.That(repacked).IsNotEmpty();
		await Assert.That(repacked.Max(static datagram => datagram.Length)).IsLessThanOrEqualTo(548);
		await Assert.That(server.HasPendingOutput).IsFalse();
		SessionPump.Receive(client, repacked);
		new SessionPump(client, server) { Time = time }.Handshake();
		await AssertRoundTripAsync(client, server);
	}

	[Test]
	[Covers("9147-4.4-13")]
	public async Task DatagramTooBigAfterTheMtuWasLowered_SendsTheFlightAgainForTheLowerMtu()
	{
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13);
		using DtlsEngine server = ServerEngine();
		StartServerFlight(client, server);
		server.HandleDatagramTooBig();
		SessionPump.Drain(server);

		// The path refuses 548 bytes too, and the caller learns that it takes 400.
		server.DatagramMtu = 400;
		server.HandleDatagramTooBig();
		List<byte[]> repacked = SessionPump.Drain(server);

		await Assert.That(repacked).IsNotEmpty();
		await Assert.That(repacked.Max(static datagram => datagram.Length)).IsLessThanOrEqualTo(400);
	}

	[Test]
	public async Task DatagramTooBig_ChangesNothingBeforeTheHandshakeAndThrowsAfterDispose()
	{
		// A hybrid key share makes the ClientHello longer than one datagram of 1200 bytes.
		DtlsClientOptions options = ClientOptions(DtlsProtocols.Dtls13);
		options.KeyExchangeGroups = [TlsKeyExchangeGroup.SecP256r1MLKEM768];
		DtlsEngine client = ClientEngine(options);
		client.HandleDatagramTooBig();
		bool output = client.HasPendingOutput;
		client.Handshake([], out _);
		int largest = SessionPump.Drain(client).Max(static datagram => datagram.Length);
		client.Dispose();

		// Nothing was sent, so nothing was too big: the ClientHello keeps the full datagram.
		await Assert.That(output).IsFalse();
		await Assert.That(largest).IsGreaterThan(548);
		await Assert.That(client.HandleDatagramTooBig).Throws<ObjectDisposedException>();
	}

	[Test]
	[Covers("9147-4.5.3-1")]
	[Covers("9846-5.5-1")]
	public async Task DatagramTooBig_WhoseRepackingUsesUpTheWriteKeys_FailsTheSession()
	{
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13);
		using DtlsEngine server = ServerEngine();
		new SessionPump(client, server).Handshake();
		// A ticket in two 1200-byte datagrams, then a KeyUpdate, both unacknowledged, under keys moved on to their last two records, as no test could send that many.
		server.Core.SendPostHandshakeMessage(HandshakeType.NewSessionTicket, new NewSessionTicketMessage { LifetimeSeconds = 60, Nonce = [1], Ticket = new byte[2100] }.Encode13());
		SessionPump.Drain(server);
		server.Core.UpdateKeys();
		SessionPump.Drain(server);
		RecordProtection keys = ApplicationWriteKeys(server);
		keys.NextSequence = keys.SequenceLimit - 2;

		// The flights go again in datagrams of 548 bytes (RFC 9147, Section 4.4), more records than the keys have left.
		TlsException? failure = await Assert.That(server.HandleDatagramTooBig).Throws<TlsException>();

		// Keys used up end the connection (RFC 9846, Section 5.5), as for a write: the session fails with its keys and timers gone, rather than throw an exception of its own and keep both.
		await Assert.That(failure?.Error).IsEqualTo(TlsError.KeyUsageLimitReached);
		await Assert.That(server.Core.IsFaulted).IsTrue();
		await Assert.That(server.GetNextTimeout()).IsNull();
		await Assert.That(WriteKeyEpochs(server)).IsEmpty();
		await Assert.That(server.HandleTimeout).Throws<TlsException>();
	}

	[Test]
	[CoversIndirectly("9147-4.4-13")]
	[Covers("9846-6.2-2")]
	public async Task DatagramTooBigWhoseClockThrows_FailsTheSessionWithThatExceptionAsItIs_BeforeAnythingIsRepacked()
	{
		FailingClock time = new();
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { TimeProvider = time });
		using DtlsEngine server = ServerEngine(options: new DtlsEngineOptions { TimeProvider = time });
		new SessionPump(client, server).Handshake();
		UnacknowledgedTicketUnderKeysJustBeforeHalfTheirRecords(server);
		ClockFailure thrown = new();
		time.Failure = () => thrown;
		time.Fails = true;

		ClockFailure? failure = await Assert.That(server.HandleDatagramTooBig).Throws<ClockFailure>();
		List<byte[]> sent = SessionPump.Drain(server);
		bool alerted = server.TryDequeueAlert(out TlsAlert alert);
		time.Fails = false;

		// The datagram too big reaches the engine from outside, as its timers do, so what it meets past its checks fails the session, as for input: the call reads the clock before it drops the datagrams that wait or repacks a flight, and the session fails with what the clock threw, as it is, and with internal_error, the one datagram that goes out.
		await Assert.That(failure).IsSameReferenceAs(thrown);
		await Assert.That(server.Core.IsFaulted).IsTrue();
		await Assert.That(sent).HasSingleItem();
		await Assert.That(alerted).IsTrue();
		await Assert.That(alert.Description).IsEqualTo(TlsAlertDescription.InternalError);
		ClockFailure? later = await Assert.That(server.HandleTimeout).Throws<ClockFailure>();
		await Assert.That(later).IsSameReferenceAs(thrown);
	}

	[Test]
	[Covers("9846-6.2-3")]
	public async Task DatagramTooBigWhoseClockThrowsWhileDatagramsTooBigForThePathWait_SendsTheAlertAlone()
	{
		FailingClock time = new();
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { TimeProvider = time });
		using DtlsEngine server = ServerEngine(options: new DtlsEngineOptions { TimeProvider = time });
		new SessionPump(client, server).Handshake();
		// A ticket in datagrams of 1200 bytes, the first of which the path refuses, as it takes no more than 548 bytes: those after it still wait, packed for the old size, as the clock throws.
		server.Core.SendPostHandshakeMessage(HandshakeType.NewSessionTicket, new NewSessionTicketMessage { LifetimeSeconds = 60, Nonce = [1], Ticket = new byte[3400] }.Encode13());
		server.DrainPendingOutput(new byte[server.DatagramMtu], out int refused);
		bool waiting = server.HasPendingOutput;
		server.DatagramMtu = 548;
		ClockFailure thrown = new();
		time.Failure = () => thrown;
		time.Fails = true;

		ClockFailure? failure = await Assert.That(server.HandleDatagramTooBig).Throws<ClockFailure>();
		byte[] datagram = new byte[server.DatagramMtu];
		TlsEngineStatus status = server.DrainPendingOutput(datagram, out int written);
		bool more = server.HasPendingOutput;
		time.Fails = false;
		TlsAlertDescription? received = ConformanceHandshake.Refusal(() => SessionPump.Receive(client, [datagram.AsSpan(0, written).ToArray()]));

		// RFC 9846, Section 6.2: the session fails with what the clock threw and internal_error, whose alert goes out alone, in a datagram of the new size, which the client reads, as nothing goes out after the failure but the alert.
		await Assert.That(refused).IsEqualTo(1200);
		await Assert.That(waiting).IsTrue();
		await Assert.That(failure).IsSameReferenceAs(thrown);
		await Assert.That(status).IsEqualTo(TlsEngineStatus.Complete);
		await Assert.That(more).IsFalse();
		await Assert.That(received).IsEqualTo(TlsAlertDescription.InternalError);
	}

	[Test]
	[Covers("9846-6.2-2")]
	public async Task SendWhoseQueuedDatagramThePathRefusesWhileTheClockKeepsThrowing_ThrowsTheFailureOfTheSession_AndEndsTheReceivesWithIt(CancellationToken cancellationToken)
	{
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls13);
		using DtlsConfiguration serverContext = ServerContext();
		// The clocks stand, so that each side sends only what the test has it send, and the server's alone fails.
		FailingClock serverTime = new();
		(IDatagramTransport clientInner, IDatagramTransport serverInner) = ChannelDatagramTransport.CreatePair();
		FailNextSendTransport failing = new(serverInner);
		ManualTimeProvider clientTime = new();
		await using DtlsTransport client = new(clientInner, clientContext, new DtlsEngineOptions { TimeProvider = clientTime });
		await using DtlsTransport server = new(failing, serverContext, new DtlsEngineOptions { TimeProvider = serverTime });
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(10), cancellationToken);
		await Task.WhenAll(client.HandshakeAsync(timeout.Token).AsTask(), server.HandshakeAsync(timeout.Token).AsTask());
		bool acknowledged = await AcknowledgeTicketsAsync(client, clientTime, server, timeout.Token);
		// A ticket, which goes out at once: the path refuses its first datagram as too big as the clock fails, which throws a new exception at each reading from then on.
		failing.FailNextSend(new SocketException((int)SocketError.MessageSize), () => serverTime.Fails = true);
		bool queued = QueueTicket(server);

		Exception? sent = await ProtocolTransports.CaptureAsync(server.SendAsync("data"u8.ToArray(), timeout.Token).AsTask());
		Exception? received = await ReceiveWithinAsync(server, TimeSpan.FromSeconds(2), timeout.Token);
		Exception? failure = FailureOf(server);
		Exception? atClient = await ProtocolTransports.CaptureAsync(client.ReceiveAsync(new byte[16], timeout.Token).AsTask());

		// RFC 9846, Section 6.2: the session fails with what the clock threw first, and internal_error, which goes out; the send throws that failure, and the receives end with it at once, as a failed session reads the clock for nothing of its own.
		await Assert.That(acknowledged).IsTrue();
		await Assert.That(queued).IsTrue();
		await Assert.That(failure).IsTypeOf<ClockFailure>();
		await Assert.That(sent).IsSameReferenceAs(failure);
		await Assert.That(received).IsSameReferenceAs(failure);
		await Assert.That((atClient as TlsException)?.Alert).IsEqualTo(TlsAlertDescription.InternalError);
	}

	[Test]
	[Covers("9846-6.2-2")]
	public async Task NegotiationWhoseRequestThePathRefusesAsTheClockThrows_EndsTheReceivesWithTheFailureOfTheSession_AndSendsItsAlert(CancellationToken cancellationToken)
	{
		using X509Certificate2 certificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(ClientOptionsWithCertificate(certificate, DtlsProtocols.Dtls13));
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(ServerOptionsTrusting(certificate, required: false));
		// The clocks stand, so that each side sends only what the test has it send, and the server's alone fails, and only where the negotiation sends.
		FlowFailingClock serverTime = new();
		(IDatagramTransport clientInner, IDatagramTransport serverInner) = ChannelDatagramTransport.CreatePair();
		FailNextSendTransport failing = new(serverInner);
		ManualTimeProvider clientTime = new();
		await using DtlsTransport client = new(clientInner, clientContext, new DtlsEngineOptions { TimeProvider = clientTime });
		await using DtlsTransport server = new(failing, serverContext, new DtlsEngineOptions { TimeProvider = serverTime });
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(10), cancellationToken);
		await Task.WhenAll(client.HandshakeAsync(timeout.Token).AsTask(), server.HandshakeAsync(timeout.Token).AsTask());
		bool acknowledged = await AcknowledgeTicketsAsync(client, clientTime, server, timeout.Token);
		// The path refuses the request as too big as the clock fails, in the flow of the send, which reads it to have the request go out again smaller: the reading of what comes reads it as ever beside it.
		failing.FailNextSend(new SocketException((int)SocketError.MessageSize), serverTime.FailInThisFlow);

		Exception? error = await ProtocolTransports.CaptureAsync(server.NegotiateClientCertificateAsync(timeout.Token).AsTask());
		Exception? received = await ReceiveWithinAsync(server, TimeSpan.FromSeconds(2), timeout.Token);
		Exception? failure = FailureOf(server);
		Exception? atClient = await ProtocolTransports.CaptureAsync(client.ReceiveAsync(new byte[16], timeout.Token).AsTask());

		// RFC 9846, Section 6.2: the session fails with what the clock threw, and internal_error, which goes out; the negotiation throws that failure, and the receives end with it.
		await Assert.That(acknowledged).IsTrue();
		await Assert.That(failure).IsTypeOf<ClockFailure>();
		await Assert.That(error).IsSameReferenceAs(failure);
		await Assert.That(received).IsSameReferenceAs(failure);
		await Assert.That((atClient as TlsException)?.Alert).IsEqualTo(TlsAlertDescription.InternalError);
	}

	/// <summary>
	/// A fixed clock that throws a fresh exception on each read in the execution context marked by <see cref="FailInThisFlow" /> and its descendants.
	/// Concurrent pumps outside that context can still read the clock.
	/// </summary>
	private sealed class FlowFailingClock : TimeProvider
	{
		private readonly ManualTimeProvider _time = new();
		private readonly AsyncLocal<bool> _fails = new();

		public override long TimestampFrequency => _time.TimestampFrequency;

		public void FailInThisFlow()
		{
			_fails.Value = true;
		}

		public override long GetTimestamp()
		{
			return _fails.Value ? throw new ClockFailure() : _time.GetTimestamp();
		}

		public override DateTimeOffset GetUtcNow()
		{
			return _fails.Value ? throw new ClockFailure() : _time.GetUtcNow();
		}

		public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
		{
			return _time.CreateTimer(callback, state, dueTime, period);
		}
	}

	/// <summary>
	/// Has <paramref name="client" /> acknowledge the tickets of <paramref name="server" /> on its ACK timer, so the server's next ticket goes out at once rather than wait for them.
	/// Once the tickets reach the client, its timers run, each once armed, until the server has the acknowledgement.
	/// Returns whether the server has it.
	/// </summary>
	private static async Task<bool> AcknowledgeTicketsAsync(DtlsTransport client, ManualTimeProvider clientTime, DtlsTransport server, CancellationToken cancellationToken)
	{
		// The timers fire within Advance: a clock moved before the tickets came would run through the client's schedule before they do.
		_ = await WaitForAsync(() => TicketsAcknowledged() || AckTimeout() is not null, cancellationToken);
		bool acknowledged = false;
		for (int attempt = 0; attempt < 10 && !acknowledged; ++attempt)
		{
			TimeSpan due = TimeSpan.Zero;
			bool armed = await WaitForAsync(() => TicketsAcknowledged() || NextTimeout() is { } next && clientTime.IsArmedFor(due = next), cancellationToken);
			acknowledged = TicketsAcknowledged();
			if (armed && !acknowledged)
			{
				clientTime.Advance(due);
			}
		}

		return acknowledged;

		TimeSpan? NextTimeout()
		{
			TimeSpan? next = null;
			client.WithSession(session => next = session.GetNextTimeout());
			return next;
		}

		TimeSpan? AckTimeout()
		{
			TimeSpan? due = null;
			client.WithSession(session => due = session.Core.AckTimeout);
			return due;
		}

		bool TicketsAcknowledged()
		{
			bool done = false;
			server.WithSession(session => done = session.Core.GetUnacknowledgedRecords(FlightCategory.NewSessionTicket).Length is 0);
			return done;
		}
	}

	/// <summary>Has the session of <paramref name="server" /> queue a ticket in datagrams of 1200 bytes; returns whether it waits there.</summary>
	private static bool QueueTicket(DtlsTransport server)
	{
		bool queued = false;
		server.WithSession(session =>
		{
			session.Core.SendPostHandshakeMessage(HandshakeType.NewSessionTicket, new NewSessionTicketMessage { LifetimeSeconds = 60, Nonce = [9], Ticket = new byte[3400] }.Encode13());
			queued = session.HasPendingOutput;
		});
		return queued;
	}

	/// <summary>What a receive of <paramref name="transport" /> throws within <paramref name="within" />: the cancellation of its own token past it.</summary>
	private static async Task<Exception?> ReceiveWithinAsync(DtlsTransport transport, TimeSpan within, CancellationToken cancellationToken)
	{
		using CancellationTokenSource prompt = Within(within, cancellationToken);
		return await ProtocolTransports.CaptureAsync(transport.ReceiveAsync(new byte[16], prompt.Token).AsTask());
	}

	/// <summary>The failure of the session of <paramref name="transport" />; null while it has not failed.</summary>
	private static Exception? FailureOf(DtlsTransport transport)
	{
		Exception? failure = null;
		transport.WithSession(session => failure = session.Core.Failure);
		return failure;
	}

	[Test]
	[Covers("9846-4.2.2-1")]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task ClientWhoseFirstClientHelloThePathRefusesAsTheClockThrows_FailsWithThatExceptionAsItIs_AndSendsNoAlertInItsPlace(DtlsProtocols protocol, CancellationToken cancellationToken)
	{
		using DtlsConfiguration clientContext = ClientContext(protocol);
		FailingClock time = new();
		ClockFailure thrown = new();
		time.Failure = () => thrown;
		(IDatagramTransport clientInner, _) = ChannelDatagramTransport.CreatePair();
		RecordingTransport taken = new(clientInner);
		FailNextSendTransport failing = new(taken);
		// The path refuses the first ClientHello as too big as the clock fails, so that the session, which has its flight go out again in smaller records, reads the clock first, and fails with what the clock threw.
		failing.FailNextSend(new SocketException((int)SocketError.MessageSize), () => time.Fails = true);
		Exception? failure;
		await using (DtlsTransport client = new(failing, clientContext, new DtlsEngineOptions { TimeProvider = time }))
		{
			using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(10), cancellationToken);
			failure = await ProtocolTransports.CaptureAsync(client.HandshakeAsync(timeout.Token).AsTask());
			time.Fails = false;
		}

		// RFC 9846, Section 4.2.2: the first record of a client carries its ClientHello, and the inner transport took none, so the server has not heard of the client, which fails with what the clock threw, as it is, and sends nothing.
		await Assert.That(failure).IsSameReferenceAs(thrown);
		await Assert.That(taken.Sent).IsEmpty();
	}

	[Test]
	[CoversIndirectly("9147-4.4-13")]
	[Covers("9846-6.2-2")]
	public async Task DatagramTooBigThatTheConnectionMeetsOfItsOwnAccordWhileTheClockThrows_FailsTheSession_AndSendsItsAlert(CancellationToken cancellationToken)
	{
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls13);
		using DtlsConfiguration serverContext = ServerContext();
		// The clocks stand, so that each side sends only what the test has it send, and the server's alone fails.
		FailingClock serverTime = new();
		(IDatagramTransport clientInner, IDatagramTransport serverInner) = ChannelDatagramTransport.CreatePair();
		FailNextSendTransport failing = new(serverInner);
		await using DtlsTransport client = new(clientInner, clientContext, new DtlsEngineOptions { TimeProvider = new ManualTimeProvider() });
		await using DtlsTransport server = new(failing, serverContext, new DtlsEngineOptions { TimeProvider = serverTime });
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(10), cancellationToken);
		await Task.WhenAll(client.HandshakeAsync(timeout.Token).AsTask(), server.HandshakeAsync(timeout.Token).AsTask());

		// A ticket that the server's session queues, which the connection sends of its own accord.
		// The path refuses it as too big as the clock fails, so that the session, which has its flights go out again in smaller records, reads the clock first, and fails with what the clock threw and internal_error.
		ClockFailure thrown = new();
		serverTime.Failure = () => thrown;
		failing.FailNextSend(new SocketException((int)SocketError.MessageSize), () => serverTime.Fails = true);
		server.WithSession(static session => session.Core.SendPostHandshakeMessage(HandshakeType.NewSessionTicket, new NewSessionTicketMessage { LifetimeSeconds = 60, Nonce = [1], Ticket = [1, 2, 3] }.Encode13()));
		Exception? atClient = await ProtocolTransports.CaptureAsync(client.ReceiveAsync(new byte[16], timeout.Token).AsTask());
		Exception? atServer = await ProtocolTransports.CaptureAsync(server.ReceiveAsync(new byte[16], timeout.Token).AsTask());
		Exception? sent = await ProtocolTransports.CaptureAsync(server.SendAsync("data"u8.ToArray(), timeout.Token).AsTask());

		// RFC 9846, Section 6.2: the failure of the session that the send met is no datagram lost: the alert that the session queued goes out, and the calls throw what the clock threw.
		await Assert.That((atClient as TlsException)?.Alert).IsEqualTo(TlsAlertDescription.InternalError);
		await Assert.That(atServer).IsSameReferenceAs(thrown);
		await Assert.That(sent).IsSameReferenceAs(thrown);
	}

	[Test]
	[Covers("9147-4.4-13")]
	[Covers("9147-5.8.3-1")]
	public async Task DatagramTooBigForAFlightThatAwaitsItsFirstTransmission_SendsItWithTheFlightsSentBeforeAtTheOneReadingOfTheClock()
	{
		using X509Certificate2 certificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		FailingClock time = new();
		byte issued = 0;
		DtlsEngineOptions clientOptions = new() { TimeProvider = time, SpareConnectionIdCount = 0 };
		DtlsEngineOptions serverOptions = new() { TimeProvider = time, DatagramMtu = 260, ConnectionId = new byte[255], SpareConnectionIdCount = 0, ConnectionIdGenerator = destination => { destination.Fill(++issued); return true; } };
		using DtlsEngine client = ClientEngine(ClientOptionsWithCertificate(certificate, DtlsProtocols.Dtls13), clientOptions);
		using DtlsEngine server = ServerEngine(ServerOptionsTrusting(certificate, required: false), serverOptions);
		new SessionPump(client, server).Handshake();
		// The client acknowledges the server's ticket on its ACK timer.
		time.Advance(client.Core.AckTimeout ?? throw new InvalidOperationException("The client acknowledges nothing."));
		client.HandleTimeout();
		SessionPump.Receive(server, SessionPump.Drain(client));
		// A KeyUpdate of the server's, then a NewConnectionId of eight connection IDs of 255 bytes, which fills the ten records of a transmission, and a CertificateRequest, which wait for its keys.
		// One ACK acknowledges the KeyUpdate: the NewConnectionId goes out, and the CertificateRequest, which the transmission has no room for, awaits its first transmission.
		server.Core.UpdateKeys();
		SessionPump.Drain(server);
		client.Core.SendPostHandshakeMessage(HandshakeType.RequestConnectionId, [8]);
		SessionPump.Receive(server, SessionPump.Drain(client));
		server.RequestClientCertificate();
		SessionPump.Receive(server, [client.Core.ProtectRecord(ContentType.Ack, TrafficKeys.Ack(server.Core.GetUnacknowledgedRecords(FlightCategory.KeyUpdate)))]);
		SessionPump.Drain(server);
		(ulong Epoch, ulong Sequence)[] connectionIdsBefore = server.Core.GetUnacknowledgedRecords(FlightCategory.NewConnectionId);
		bool requestSentBefore = server.Core.GetUnacknowledgedRecords(FlightCategory.ClientAuthentication).Length is not 0;
		// The path takes no more than 256 bytes, and the clock gives one reading, and throws from the next on.
		server.DatagramMtu = 256;
		time.FailAfter(1);

		Exception? failure = null;
		try
		{
			server.HandleDatagramTooBig();
		}
		catch (Exception exception)
		{
			failure = exception;
		}
		finally
		{
			time.Fails = false;
		}

		// The flights go out in one transmission, at one time, the reading of the clock that the call took: the CertificateRequest, whose turn it is, for the first time, and the NewConnectionId again, in smaller records.
		await Assert.That(connectionIdsBefore).IsNotEmpty();
		await Assert.That(requestSentBefore).IsFalse();
		await Assert.That(failure).IsNull();
		await Assert.That(server.Core.IsFaulted).IsFalse();
		await Assert.That(server.Core.GetUnacknowledgedRecords(FlightCategory.ClientAuthentication)).IsNotEmpty();
		await Assert.That(server.Core.GetUnacknowledgedRecords(FlightCategory.NewConnectionId).Except(connectionIdsBefore)).IsNotEmpty();
		await Assert.That(SessionPump.Drain(server).Max(static datagram => datagram.Length)).IsLessThanOrEqualTo(256);
	}

	/// <summary>
	/// Has <paramref name="server" /> leave a ticket unacknowledged in two 1200-byte datagrams, and moves its write keys to one record below half their limit, as no test could send that many.
	/// The first record that repacks the ticket then reaches the key update threshold.
	/// </summary>
	private static void UnacknowledgedTicketUnderKeysJustBeforeHalfTheirRecords(DtlsEngine server)
	{
		server.Core.SendPostHandshakeMessage(HandshakeType.NewSessionTicket, new NewSessionTicketMessage { LifetimeSeconds = 60, Nonce = [1], Ticket = new byte[2100] }.Encode13());
		SessionPump.Drain(server);
		RecordProtection keys = ApplicationWriteKeys(server);
		keys.NextSequence = keys.SequenceLimit / 2 - 1;
	}

	/// <summary>Runs the handshake up to the server's flight after the cookie exchange, and returns that flight.</summary>
	private static List<byte[]> StartServerFlight(DtlsEngine client, DtlsEngine server)
	{
		client.Handshake([], out _);
		SessionPump.Receive(server, SessionPump.Drain(client));
		SessionPump.Receive(client, SessionPump.Drain(server));
		SessionPump.Receive(server, SessionPump.Drain(client));
		return SessionPump.Drain(server);
	}

	[Test]
	[Covers("6347-4.1.1.1-6")]
	[Covers("9147-4.4-8")]
	public async Task ConnectedUdpSocket_ReportsADatagramTooBig()
	{
		using Socket socket = new(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
		await socket.ConnectAsync(new IPEndPoint(IPAddress.Loopback, 9));
		DatagramPath path = DatagramPath.ForSocket(socket);

		// More than any UDP payload; RFC 9147, Section 4.4: the connection learns of it.
		SocketException? failure = await Assert.That(async () => await path.SendAsync(new byte[70000], null, CancellationToken.None)).Throws<SocketException>();

		await Assert.That(failure?.SocketErrorCode).IsEqualTo(SocketError.MessageSize);
	}

	[Test]
	[Covers("6347-4.1.1.1-5")]
	[Covers("6347-4.1.1.1-7")]
	[Covers("6347-4.1.1-2")]
	[Covers("9147-4.3-3")]
	[Covers("9147-4.4-1")]
	[Covers("9147-4.4-5")]
	[Covers("9147-4.4-6")]
	[Covers("9147-4.4-9")]
	public async Task DatagramMtu_CanBeRaisedToProbeAfterTheHandshake()
	{
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13);
		using DtlsEngine server = ServerEngine();
		new SessionPump(client, server).Handshake();
		int before = client.MaxApplicationDataSize;

		client.DatagramMtu = 2000;
		byte[] datagram = new byte[2000];
		client.Write(new byte[1500], datagram, out int written);
		TlsEngineStatus status = server.Read(datagram.AsSpan(0, written), new byte[2000], out _, out int read);

		// RFC 9147, Section 4.4: the upper layer may probe beyond the MTU it started with.
		await Assert.That(client.MaxApplicationDataSize).IsEqualTo(before + 800);
		await Assert.That(status).IsEqualTo(TlsEngineStatus.Complete);
		await Assert.That(read).IsEqualTo(1500);
		await Assert.That(() => client.DatagramMtu = 100).Throws<ArgumentOutOfRangeException>();
	}

	[Test]
	[Covers("9146-3-2")]
	[Covers("9147-4.4-5")]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task DatagramMtuThatLeavesNoRoomBesideTheConnectionId_IsRefused(DtlsProtocols protocol)
	{
		using DtlsEngine client = ClientEngine(protocol);
		using DtlsEngine server = ServerEngine(options: new DtlsEngineOptions { ConnectionId = new byte[255] });
		new SessionPump(client, server).Handshake();
		int before = client.MaxApplicationDataSize;

		// The path takes 256 bytes, as path MTU discovery may find: a record that carries the 255-byte connection ID takes more than that by itself.
		ArgumentOutOfRangeException? refused = await Assert.That(() => client.DatagramMtu = EngineCore.MinDatagramMtu).Throws<ArgumentOutOfRangeException>();
		int afterRefusal = client.DatagramMtu;
		int sizeAfterRefusal = client.MaxApplicationDataSize;
		// The least that leaves room for a handshake fragment of 32 bytes beside the connection ID, as one the peer asks for in the handshake must.
		client.DatagramMtu = 337;
		int smallest = client.MaxApplicationDataSize;
		ArgumentOutOfRangeException? belowIt = await Assert.That(() => client.DatagramMtu = 336).Throws<ArgumentOutOfRangeException>();
		byte[] datagram = new byte[client.DatagramMtu];
		client.Write(new byte[smallest], datagram, out int written);

		// RFC 9146, Section 3: the client sends the connection ID that the server asked for, which the MTU must leave room for; refused, the MTU stays as it was, so that MaxApplicationDataSize, the MTU less what a record adds (RFC 9147, Section 4.4), never drops below 0.
		await Assert.That(refused?.ParamName).IsEqualTo("value");
		await Assert.That(afterRefusal).IsEqualTo(1200);
		await Assert.That(sizeAfterRefusal).IsEqualTo(before);
		await Assert.That(smallest).IsGreaterThan(0);
		await Assert.That(belowIt).IsNotNull();
		await Assert.That(client.DatagramMtu).IsEqualTo(337);
		await Assert.That(written).IsLessThanOrEqualTo(337);
		await Assert.That(SessionPump.Read(server, datagram.AsSpan(0, written)).Length).IsEqualTo(smallest);
	}

	[Test]
	[Covers("9146-3-2")]
	public async Task DatagramMtuThatLeavesNoRoomBesideASpareConnectionId_IsRefused()
	{
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13);
		using DtlsEngine server = ServerEngine(options: new DtlsEngineOptions { ConnectionId = new byte[4] });
		new SessionPump(client, server).Handshake();
		// The server hands out a spare of 255 bytes, which the client keeps for a new path: it fits in the datagrams of 1200 bytes.
		byte[] spare = new byte[255];
		spare.AsSpan().Fill(0xA5);
		server.Core.SendPostHandshakeMessage(HandshakeType.NewConnectionId, [0x01, 0x00, 0xFF, .. spare, 0x01]);
		SessionPump.Receive(client, SessionPump.Drain(server));
		int spares = client.Core.SparePeerConnectionIdCount;

		// A switch to the spare could come at any time, so the MTU must leave room beside it too, as beside the connection ID that the client writes now.
		await Assert.That(() => client.DatagramMtu = 300).Throws<ArgumentOutOfRangeException>();
		int afterRefusal = client.DatagramMtu;
		client.DatagramMtu = 337;
		bool switched = client.UseNewPeerConnectionId();

		await Assert.That(spares).IsGreaterThanOrEqualTo(1);
		await Assert.That(afterRefusal).IsEqualTo(1200);
		await Assert.That(switched).IsTrue();
		await Assert.That(client.PeerConnectionId.Length).IsEqualTo(255);
		await Assert.That(client.MaxApplicationDataSize).IsGreaterThan(0);
	}
}
