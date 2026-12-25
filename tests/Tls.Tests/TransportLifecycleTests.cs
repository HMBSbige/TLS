using CryptoBase.X509;
using Microsoft.Extensions.Logging;
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Tls.Connections;
using Tls.Engine;
using Tls.Protocol;
using Tls.Records;
using Tls.Tests.Conformance;

namespace Tls.Tests;

/// <summary>
/// What DtlsTransport and DtlsListener do around the session, ordering, alerts, the end of a connection and the sockets they create, and what the engines and TlsStream do alike over both protocols.
/// </summary>
public class TransportLifecycleTests : DtlsTestBase
{
	/// <summary>A value that only the disposal of transports sees, as a request's logging scope or Activity holds.</summary>
	private static readonly AsyncLocal<object?> DisposalScope = new();

	[Test]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	[Arguments(TestProtocol.TlsPipe13)]
	public async Task ValidationThatNeverEnds_KeepsNoTransportThatGaveItUp(TestProtocol protocol, CancellationToken cancellationToken)
	{
		EndlessValidator validator = new();
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.CertificateValidator = validator;

		(WeakReference client, WeakReference scope) = await GiveUpAsync(protocol, clientOptions, ServerOptions(), validator.Validating, server: false, cancellationToken);
		WeakReference context = validator.Context ?? throw new InvalidOperationException("No validation.");
		await CollectAsync(() => client.IsAlive || context.IsAlive || scope.IsAlive, cancellationToken);

		// The validator's call never ends and keeps what waits for its end, which no longer reaches the connection, nor what the validation was of, once the transport gave the validation up, nor the ExecutionContext of the disposal.
		await Assert.That(client.IsAlive).IsFalse();
		await Assert.That(context.IsAlive).IsFalse();
		await Assert.That(scope.IsAlive).IsFalse();
		GC.KeepAlive(validator);
	}

	[Test]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.TlsPipe12)]
	public async Task PskResolverThatNeverEnds_KeepsNoTransportThatGaveItUp(TestProtocol protocol, CancellationToken cancellationToken)
	{
		TaskCompletionSource resolving = new(TaskCreationOptions.RunContinuationsAsynchronously);
		TaskCompletionSource<ReadOnlyMemory<byte>?> never = new();
		TaskCompletionSource<bool> canceled = new(TaskCreationOptions.RunContinuationsAsynchronously);
		WeakReference? handle = null;
		DtlsServerOptions serverOptions = PskServerOptions();
		// A resolver that waits, whatever its token, on a call that it cannot cancel, handles its token without an ExecutionContext of its own, telling whether the handler saw the disposal's, and keeps no token but has its handle made.
		serverOptions.PskKeyResolver = (identity, token) =>
		{
			_ = token.UnsafeRegister(static state => ((TaskCompletionSource<bool>)state!).TrySetResult(DisposalScope.Value is not null), canceled);
			handle = new WeakReference(token.WaitHandle);
			resolving.TrySetResult();
			return new ValueTask<ReadOnlyMemory<byte>?>(never.Task);
		};

		(WeakReference server, WeakReference scope) = await GiveUpAsync(protocol, PskClientOptions(protocol), serverOptions, resolving.Task, server: true, cancellationToken);
		WeakReference tokenHandle = handle ?? throw new InvalidOperationException("No resolution.");
		await CollectAsync(() => server.IsAlive || scope.IsAlive || tokenHandle.IsAlive, cancellationToken);

		// The resolver's call keeps what waits for its end, which no longer reaches the connection once the transport gave the call up, nor the call's token and its handle, nor the ExecutionContext of the disposal, in which the library cancels nothing.
		await Assert.That(server.IsAlive).IsFalse();
		await Assert.That(tokenHandle.IsAlive).IsFalse();
		await Assert.That(scope.IsAlive).IsFalse();
		await Assert.That(await canceled.Task.WaitAsync(cancellationToken)).IsFalse();
		GC.KeepAlive(never);
	}

	[Test]
	public async Task TransportCancellation_RunsInNoExecutionContextOfTheDisposal(CancellationToken cancellationToken)
	{
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls13);
		using DtlsConfiguration serverContext = ServerContext(DtlsProtocols.Dtls13);
		ScopeRecordingTransport? recording = null;
		(DtlsTransport client, DtlsTransport server) = await ConnectAsync(clientContext, serverContext, cancellationToken, wrapClient: inner => recording = new ScopeRecordingTransport(inner));
		await using (server)
		{
			DisposalScope.Value = new object();
			await client.DisposeAsync();
			DisposalScope.Value = null;
		}

		// The transport handles the token of its receive without an ExecutionContext of its own, so the handler runs in that of whoever cancels it, which the disposal is not.
		await Assert.That(await (recording ?? throw new InvalidOperationException("No transport.")).Canceled.WaitAsync(cancellationToken)).IsFalse();
	}

	[Test]
	[Covers("5246-6.2.1-6")]
	public async Task SendAsync_SendsTheRecordsQueuedBeforeItsOwnFirst(CancellationToken cancellationToken)
	{
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls12);
		using DtlsConfiguration serverContext = ServerContext();
		RecordingTransport? recorder = null;
		(DtlsTransport client, DtlsTransport server) = await ConnectAsync(clientContext, serverContext, cancellationToken, wrapClient: inner => recorder = new RecordingTransport(inner));
		await using (client)
		await using (server)
		{
			int before = recorder?.Sent.Length ?? throw new InvalidOperationException("No recorder.");
			// A record that the session queued and that has not gone out yet.
			// A ClientHello asks for a renegotiation, which DTLS 1.2 allows after the handshake and the server declines with a warning; a KeyUpdate would end the connection with unexpected_message.
			client.WithSession(static session => session.Core.SendPostHandshakeMessage(HandshakeType.ClientHello, [0]));
			await client.SendAsync("ping"u8.ToArray(), cancellationToken);

			// RFC 5246, Section 6.2.1: records reach the network in the order the record layer protected them.
			// The connection may send the queued record again as a retransmission, but not ahead of its first copy.
			byte[][] sent = recorder.Sent;
			int ping = Array.FindIndex(sent, before, static datagram => datagram[0] == (byte)ContentType.ApplicationData);
			await Assert.That(ping).IsGreaterThan(before);
			await Assert.That(sent[before][0]).IsEqualTo((byte)ContentType.Handshake);
			await Assert.That(ReadSequence12(sent[before])).IsLessThan(ReadSequence12(sent[ping]));
		}
	}

	[Test]
	[Covers("9846-6.1-5")]
	[Covers("9846-6.2-6")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task Session_LogsTheAlertsItReceivesAndSends(TestProtocol protocol)
	{
		using ProtocolPeers peers = Connect(protocol);

		// RFC 9846, Section 6.2: a way to log alerts, warnings and user_canceled included, which do not end the connection.
		byte[] userCanceled = peers.Client.Core.ProtectRecord(ContentType.Alert, [1, (byte)TlsAlertDescription.UserCanceled]);
		byte[] closeNotify = peers.Client.Shutdown();
		Read(peers.Server, userCanceled);
		Read(peers.Server, closeNotify);

		List<TlsAlert> received = peers.Server.DequeueAlerts() ?? [];
		List<TlsAlert> sent = peers.Client.DequeueAlerts() ?? [];
		List<TlsAlert> expected = [new(TlsAlertLevel.Warning, TlsAlertDescription.UserCanceled, true), new(TlsAlertLevel.Warning, TlsAlertDescription.CloseNotify, true)];
		// 1.2 answers close_notify with its own (RFC 5246, Section 7.2.1).
		if (protocol.Versions is DtlsProtocols.Dtls12)
		{
			expected.Add(new TlsAlert(TlsAlertLevel.Warning, TlsAlertDescription.CloseNotify, false));
		}

		await Assert.That(received).IsSequenceEqualTo(expected);
		await Assert.That(sent).IsSequenceEqualTo([new TlsAlert(TlsAlertLevel.Warning, TlsAlertDescription.CloseNotify, false)]);
	}

	[Test]
	[Covers("9846-5.5-1")]
	[Covers("9846-6.2-6")]
	[Arguments(TestProtocol.Tls12, 1, false)]
	[Arguments(TestProtocol.Tls12, 1, true)]
	[Arguments(TestProtocol.Tls12, 2, false)]
	[Arguments(TestProtocol.Tls12, 2, true)]
	[Arguments(TestProtocol.Dtls12, 1, false)]
	[Arguments(TestProtocol.TlsPipe12, 1, false)]
	[Arguments(TestProtocol.TlsPipe12, 2, false)]
	public async Task WriteThatRunsOutOfKeys_QueuesCloseNotifyBeforeItThrows(TestProtocol protocol, int records, bool blocking, CancellationToken cancellationToken)
	{
		// TLS grows to full records after 128 KiB of wire data and keeps that size while the clock stands still.
		// Freezing the DTLS clock prevents a close_notify retransmission after the 100 ms interval from being counted as a second alert from the write (RFC 9147, Section 5.10).
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, ClientOptions(protocol), ServerOptions(), cancellationToken, new DtlsEngineOptions { TimeProvider = new ManualTimeProvider() });
		if (protocol.IsStream)
		{
			// Read as it is written: the pipes of the transport hold back what the server does not read.
			Task ramp = transports.Client.SendAsync(new byte[RecordSizer.BoostThreshold], cancellationToken).AsTask();
			for (int left = RecordSizer.BoostThreshold; left > 0;)
			{
				left -= await transports.Server.ReceiveAsync(new byte[left], cancellationToken);
			}

			await ramp;
		}

		List<TlsAlert> sent = [];
		transports.Client.AlertSent += (_, alert) => sent.Add(alert);
		// The client's write keys, moved on to their last records, which no test could reach by sending: those the write starts with, and the last, which only an alert takes.
		// TLS numbers its records implicitly (RFC 5246, Section 6.1), so the server's read keys move on with them.
		ulong next = 0;
		transports.Client.WithCore(core =>
		{
			RecordProtection keys = ApplicationWriteKeys(core);
			next = keys.SequenceLimit - (ulong)records;
			keys.NextSequence = next;
		});
		if (protocol.IsStream)
		{
			transports.Server.WithCore(core => StreamReadKeys(core).NextSequence = next);
		}

		// One record more than the keys protect, so in TLS the write protects the records before it and fails at the last.
		byte[] data = new byte[(records - 1) * TlsEngine.MaxPlaintextRecordSize + 1];
		data.AsSpan().Fill(0x5A);
		TlsStream? stream = transports.Client.Tls;
		Exception? error = blocking && stream is not null
			? await ProtocolTransports.CaptureAsync(Task.Run(() => stream.Write(data), cancellationToken))
			: await ProtocolTransports.CaptureAsync(transports.Client.SendAsync(data, cancellationToken));
		List<TlsAlert> sentBeforeTheWriteReturned = [.. sent];
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(10), cancellationToken);
		int received = 0;
		byte[] buffer = new byte[TlsEngine.MaxPlaintextRecordSize];
		int length;
		while ((length = await transports.Server.ReceiveAsync(buffer, timeout.Token)) >= 0)
		{
			received += length;
		}

		// RFC 9846, Section 5.5: the keys end the connection at their limit with close_notify in their last record.
		// The write that meets the limit queues it before it throws, after the records that it protected before, whose numbers come first, which raises AlertSent before the write returns; the server then reads the end of the data without the client's next read or disposing.
		await Assert.That((error as TlsException)?.Error).IsEqualTo(TlsError.KeyUsageLimitReached);
		await Assert.That(sentBeforeTheWriteReturned).IsSequenceEqualTo([new TlsAlert(TlsAlertLevel.Warning, TlsAlertDescription.CloseNotify, false)]);
		await Assert.That(received).IsEqualTo(data.Length - 1);
	}

	[Test]
	[Covers("9846-6.2-2")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.TlsPipe13)]
	public async Task ReadWhoseClockThrowsAsTheEngineHandlesTheRecords_FailsTheConnectionWithInternalError_AndTheCallsAfterItThrowWhatTheClockThrew(TestProtocol protocol, CancellationToken cancellationToken)
	{
		FailingClock time = new();
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, ClientOptions(protocol), ServerOptions(), cancellationToken, new DtlsEngineOptions { TimeProvider = time });
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(10), cancellationToken);
		ConcurrentQueue<TlsAlert> sent = new();
		transports.Client.AlertSent += (_, alert) => sent.Enqueue(alert);
		// The client's first read takes the tickets that the server sent after the handshake, whose time of receipt it reads from its clock.
		time.Fails = true;
		Exception? failure = await ProtocolTransports.CaptureAsync(transports.Client.ReceiveAsync(new byte[16], timeout.Token));
		time.Fails = false;
		TlsAlert[] raised = [.. sent];
		Exception? writing = await ProtocolTransports.CaptureAsync(transports.Client.SendAsync("after"u8.ToArray(), timeout.Token));
		Exception? reading = await ProtocolTransports.CaptureAsync(transports.Client.ReceiveAsync(new byte[16], timeout.Token));
		Exception? shuttingDown = await ProtocolTransports.CaptureAsync(transports.Client.ShutdownAsync(timeout.Token));
		Exception? atServer = await ProtocolTransports.CaptureAsync(transports.Server.ReceiveAsync(new byte[16], timeout.Token));

		// RFC 9846, Section 6.2: the engine, which the clock left halfway through the records, fails with internal_error, whose alert it raises before the read throws what the clock threw, as it is, which the writes, the reads and the shutdown after it throw too.
		await Assert.That(failure).IsTypeOf<ClockFailure>();
		await Assert.That(raised).IsSequenceEqualTo([new TlsAlert(TlsAlertLevel.Fatal, TlsAlertDescription.InternalError, false)]);
		await Assert.That(writing).IsSameReferenceAs(failure);
		await Assert.That(reading).IsSameReferenceAs(failure);
		await Assert.That(shuttingDown).IsSameReferenceAs(failure);
		await Assert.That((atServer as TlsException)?.Alert).IsEqualTo(TlsAlertDescription.InternalError);
	}

	[Test]
	[Covers("9846-6.2-2")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.TlsPipe13)]
	public async Task WriteWhoseClockThrowsAsItSizesARecord_FailsTheConnectionWithInternalError_AndTheCallsAfterItThrowWhatTheClockThrew(TestProtocol protocol, CancellationToken cancellationToken)
	{
		FailingClock time = new();
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, ClientOptions(protocol), ServerOptions(), cancellationToken, new DtlsEngineOptions { TimeProvider = time });
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(10), cancellationToken);
		ConcurrentQueue<TlsAlert> sent = new();
		transports.Client.AlertSent += (_, alert) => sent.Enqueue(alert);
		// The write reads the clock of the client's engine to size its first record, before anything of it is sealed, and nothing else reads it before.
		ClockFailure failure = new();
		time.BeforeNextReading = () => throw failure;
		Exception? writing = await ProtocolTransports.CaptureAsync(transports.Client.SendAsync("data"u8.ToArray(), timeout.Token));
		TlsAlert[] raised = [.. sent];
		Exception? next = await ProtocolTransports.CaptureAsync(transports.Client.SendAsync("after"u8.ToArray(), timeout.Token));
		Exception? atServer = await ProtocolTransports.CaptureAsync(transports.Server.ReceiveAsync(new byte[16], timeout.Token));

		// RFC 9846, Section 6.2: what the clock throws as the stream or the pipe reads it for itself fails the session with internal_error, as within a call of the engine's, whose alert it raises before the write throws it as it is, as the session's failure, which the write after it throws too.
		await Assert.That(writing).IsSameReferenceAs(failure);
		await Assert.That(raised).IsSequenceEqualTo([new TlsAlert(TlsAlertLevel.Fatal, TlsAlertDescription.InternalError, false)]);
		await Assert.That(next).IsSameReferenceAs(failure);
		await Assert.That((atServer as TlsException)?.Alert).IsEqualTo(TlsAlertDescription.InternalError);
	}

	[Test]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.TlsPipe13)]
	public async Task WriteWhoseClockCancelsTheCallerAndThenThrowsACancellationOfItsOwnAsItSizesARecord_ThrowsThatCancellationAsItIs(TestProtocol protocol, CancellationToken cancellationToken)
	{
		FailingClock time = new();
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, ClientOptions(protocol), ServerOptions(), cancellationToken, new DtlsEngineOptions { TimeProvider = time });
		using CancellationTokenSource caller = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
		// The clock of the client's engine, which the write reads to size its first record, cancels the caller's token and then throws an OperationCanceledException of its own, as a clock whose service stopped, before the write waits for the inner stream or pipe.
		OperationCanceledException stopped = new("The clock stopped.");
		time.BeforeNextReading = () =>
		{
			caller.Cancel();
			throw stopped;
		};
		Exception? writing = await ProtocolTransports.CaptureAsync(transports.Client.SendAsync("data"u8.ToArray(), caller.Token));
		Exception? failure = null;
		transports.Client.WithCore(core => failure = core.Failure);

		// What the clock threw is the session's failure, as within a call of the engine's, which the write throws as it is, rather than the cancellation of the caller's token with the clock's exception inside, which the caller took for its own, as the token that it canceled had ended the write.
		await Assert.That(writing).IsSameReferenceAs(stopped);
		await Assert.That(failure).IsSameReferenceAs(stopped);
	}

	[Test]
	[Covers("9846-6.2-2")]
	public async Task HandshakeWhoseClockThrowsAsItArmsTheTimerOfItsWait_FailsTheSessionWithInternalError_WhoseAlertGoesOut(CancellationToken cancellationToken)
	{
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls13);
		using DtlsConfiguration serverContext = ServerContext();
		(IDatagramTransport clientInner, IDatagramTransport serverInner) = ChannelDatagramTransport.CreatePair();
		// The client's clock throws as a timer of it is set once the server answered, so that the server heard the client first: the client sets its timer as it takes the server's flight.
		// The engine sets no timer of the clock.
		ClockFailure failure = new();
		FailingClock time = new() { Failure = () => failure };
		await using DtlsTransport client = new(clientInner, clientContext, new DtlsEngineOptions { TimeProvider = time });
		await using DtlsTransport server = new(new RecordingTransport(serverInner) { Sending = () => time.FailsToSetTimers = true }, serverContext);
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(10), cancellationToken);
		Task<Exception?> atServer = ProtocolTransports.CaptureAsync(server.HandshakeAsync(timeout.Token));
		Exception? atClient = await ProtocolTransports.CaptureAsync(client.HandshakeAsync(timeout.Token));
		Exception? serverFailure = await atServer;

		// RFC 9846, Section 6.2: what the clock throws as the transport arms its timer fails the session with internal_error, as within a call of the engine's, whose alert goes out, and the handshake throws it as it is.
		await Assert.That(atClient).IsSameReferenceAs(failure);
		await Assert.That((serverFailure as TlsException)?.Alert).IsEqualTo(TlsAlertDescription.InternalError);
	}

	[Test]
	[Covers("9846-6.2-2")]
	public async Task GeneratorThatThrowsAsTheReceiveLoopAnswersARequestForConnectionIds_FailsTheConnectionWithInternalError(CancellationToken cancellationToken)
	{
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls13);
		using DtlsConfiguration serverContext = ServerContext();
		InvalidOperationException failure = new("The generator failed.");
		(IDatagramTransport clientInner, IDatagramTransport serverInner) = ChannelDatagramTransport.CreatePair();
		await using DtlsTransport client = new(clientInner, clientContext, new DtlsEngineOptions { ConnectionId = new byte[] { 1, 2, 3, 4 } });
		await using DtlsTransport server = new(serverInner, serverContext, new DtlsEngineOptions { ConnectionId = new byte[] { 5, 6, 7, 8 }, ConnectionIdGenerator = _ => throw failure });
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(10), cancellationToken);
		await Task.WhenAll(client.HandshakeAsync(timeout.Token).AsTask(), server.HandshakeAsync(timeout.Token).AsTask());

		// The client asks for spare connection IDs once its handshake completed, which the server's inbound pump answers with connection IDs of the generator's.
		Exception? atServer = await ProtocolTransports.CaptureAsync(server.ReceiveAsync(new byte[16], timeout.Token));
		Exception? sending = await ProtocolTransports.CaptureAsync(server.SendAsync("after"u8.ToArray(), timeout.Token));
		Exception? atClient = await ProtocolTransports.CaptureAsync(client.ReceiveAsync(new byte[16], timeout.Token));

		// RFC 9846, Section 6.2: the engine fails with internal_error for what the generator threw as it handled the request, whose alert reaches the client, as for any failure of the session, and ReceiveAsync and the sends throw the generator's exception as it is.
		await Assert.That(atServer).IsSameReferenceAs(failure);
		await Assert.That(sending).IsSameReferenceAs(failure);
		await Assert.That((atClient as TlsException)?.Alert).IsEqualTo(TlsAlertDescription.InternalError);
	}

	[Test]
	[Arguments(TestProtocol.Tls12, false)]
	[Arguments(TestProtocol.Tls12, true)]
	[Arguments(TestProtocol.Tls13, false)]
	[Arguments(TestProtocol.Tls13, true)]
	public async Task Disposing_AfterAShutdown_LeavesTheStreamHoldingNoBuffer(TestProtocol protocol, bool blocking, CancellationToken cancellationToken)
	{
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, ClientOptions(protocol), ServerOptions(), cancellationToken);
		TlsStream stream = transports.Client.GetConnection<TlsStream>();
		await stream.ShutdownAsync(cancellationToken);

		if (blocking)
		{
			await Task.Run(stream.Dispose, cancellationToken);
		}
		else
		{
			await stream.DisposeAsync();
		}

		// The closure of disposing has nothing to seal once close_notify went out, and rents nothing for it, and disposing lets go of what no send uses.
		await Assert.That(stream.BuffersHeld).IsEqualTo(0);
	}

	[Test]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.TlsPipe13)]
	public async Task DisposingFromTwoThreadsAtOnce_DisposesTheTransportOnce(TestProtocol protocol)
	{
		using TlsConfiguration configuration = TlsConfiguration.CreateClient(ProtocolPeers.ToTls(ClientOptions(protocol)));
		(MemoryDuplexStream inner, MemoryDuplexStream innerPeer) = MemoryDuplexStream.CreatePair();
		(MemoryDuplexPipe transport, MemoryDuplexPipe transportPeer) = MemoryDuplexPipe.CreatePair();
		// What the end under test does not dispose itself, and the peers; disposing either stream again does nothing.
		await using MemoryDuplexStream ownInner = inner;
		await using MemoryDuplexStream ownInnerPeer = innerPeer;
		await using MemoryDuplexPipe ownTransport = transport;
		await using MemoryDuplexPipe ownTransportPeer = transportPeer;
		RecordingStream recording = new(inner);
		TlsStream? stream = protocol.IsPipe ? null : new TlsStream(recording, configuration);
		TlsPipe? pipe = protocol.IsPipe ? new TlsPipe(transport, configuration) : null;
		// Dispose and DisposeAsync of a TlsStream, or two DisposeAsync of a TlsPipe, which has no Dispose, each on a thread of its own.
		Exception? firstFailure = null;
		Exception? secondFailure = null;
		Thread first = new(() => firstFailure = ProtocolTransports.Capture(() =>
		{
			stream?.Dispose();
			pipe?.DisposeAsync().AsTask().GetAwaiter().GetResult();
		}));
		Thread second = new(() => secondFailure = ProtocolTransports.Capture(() =>
		{
			stream?.DisposeAsync().AsTask().GetAwaiter().GetResult();
			pipe?.DisposeAsync().AsTask().GetAwaiter().GetResult();
		}));
		bool bothWaited = false;
		void HoldingTheStep(EngineCore _)
		{
			// Both wait for the step in which the connection is marked disposed, past whatever they looked at before it.
			first.Start();
			second.Start();
			bothWaited = SpinWait.SpinUntil(() => IsWaiting(first) && IsWaiting(second), TimeSpan.FromSeconds(10));
		}
		if (stream is not null)
		{
			stream.WithCore(HoldingTheStep);
		}
		else
		{
			pipe?.WithCore(HoldingTheStep);
		}

		bool joined = first.Join(TimeSpan.FromSeconds(10)) & second.Join(TimeSpan.FromSeconds(10));
		int disposals = protocol.IsPipe ? transport.OutputCompletions : recording.Disposals;

		// One of the two disposes, and the other finds the connection disposing in its step and waits for it: the inner stream is disposed once, or the output of the pipe's transport completed once.
		await Assert.That(bothWaited).IsTrue();
		await Assert.That(joined).IsTrue();
		await Assert.That(firstFailure).IsNull();
		await Assert.That(secondFailure).IsNull();
		await Assert.That(disposals).IsEqualTo(1);

		static bool IsWaiting(Thread thread)
		{
			return (thread.ThreadState & System.Threading.ThreadState.WaitSleepJoin) is not 0;
		}
	}

	[Test]
	[Covers("9325-4.4-1")]
	[Covers("9846-6.1-6")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.TlsPipe13)]
	public async Task WritesAfterThePeersCloseNotify_StillUpdateTheKeys_AndThePeerReadsThem(TestProtocol protocol, CancellationToken cancellationToken)
	{
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, ClientOptions(protocol), ServerOptions(), cancellationToken);
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(10), cancellationToken);
		// A round trip, after which the client has read the server's tickets; then the client closes its write side, and the server reads the end of the data.
		await transports.ExchangeAsync("ping"u8.ToArray(), timeout.Token);
		await transports.Client.ShutdownAsync(timeout.Token);
		int end = await transports.Server.ReceiveAsync(new byte[16], timeout.Token);
		// The server's write keys, moved on to just before half their records, which no test could reach by sending.
		// TLS numbers its records implicitly (RFC 5246, Section 6.1), so the client's read keys move on with them.
		ulong next = 0;
		transports.Server.WithCore(core =>
		{
			RecordProtection keys = ApplicationWriteKeys(core);
			next = keys.SequenceLimit / 2 - 1;
			keys.NextSequence = next;
		});
		transports.Client.WithCore(core => StreamReadKeys(core).NextSequence = next);

		await transports.Server.SendAsync("reaches half"u8.ToArray(), timeout.Token);
		await transports.Server.SendAsync(", new keys"u8.ToArray(), timeout.Token);
		List<byte> received = [];
		while (received.Count < "reaches half, new keys"u8.Length)
		{
			received.AddRange(await transports.Client.ReceiveAsync(timeout.Token));
		}

		ulong serverEpoch = 0;
		ulong clientEpoch = 0;
		transports.Server.WithCore(core => serverEpoch = ApplicationWriteKeys(core).Epoch);
		transports.Client.WithCore(core => clientEpoch = StreamReadKeys(core).Epoch);

		// RFC 9846, Section 6.1: the peer's close_notify closes only its write side.
		// The write that brings the server's keys to half their limit sends a KeyUpdate after its record (RFC 9325, Section 4.4), whose new keys the next write takes, and the client, which closed its write side alone, reads both.
		await Assert.That(end).IsEqualTo(-1);
		await Assert.That(received).IsSequenceEqualTo("reaches half, new keys"u8.ToArray());
		await Assert.That(serverEpoch).IsEqualTo(4UL);
		await Assert.That(clientEpoch).IsEqualTo(4UL);
	}

	[Test]
	[Covers("5246-7.2.1-C1")]
	[Covers("9846-6.1-9")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	[Arguments(TestProtocol.TlsPipe12)]
	[Arguments(TestProtocol.TlsPipe13)]
	public async Task TransportEndingWithoutCloseNotify_IsNoEndOfData(TestProtocol protocol, CancellationToken cancellationToken)
	{
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, ClientOptions(protocol), ServerOptions(), cancellationToken);

		// The datagrams or the stream under the server end, as when the network or the client goes away without a word.
		transports.Server.EndInnerTransport();

		// RFC 9846, Section 6.1: only close_notify ends the data; a truncation must not look like it.
		IOException? error = await Assert.That(async () => await transports.Server.ReceiveAsync(new byte[16], cancellationToken)).Throws<IOException>();
		await Assert.That(error).IsNotTypeOf<TlsException>();
	}

	[Test]
	[Covers("9846-6-1")]
	[Arguments(TestProtocol.Tls12, false)]
	[Arguments(TestProtocol.Tls12, true)]
	[Arguments(TestProtocol.Tls13, false)]
	[Arguments(TestProtocol.Dtls12, false)]
	[Arguments(TestProtocol.Dtls13, false)]
	[Arguments(TestProtocol.TlsPipe12, false)]
	[Arguments(TestProtocol.TlsPipe13, false)]
	public async Task PeerGoneAfterItsCloseNotify_StillEndsTheData(TestProtocol protocol, bool blocking, CancellationToken cancellationToken)
	{
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, ClientOptions(protocol), ServerOptions(), cancellationToken);
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(10), cancellationToken);

		// RFC 5246, Section 7.2.1: the client closes the connection without waiting for the close_notify that 1.2 answers with, which then fails to go out, as over a connection that the client reset.
		// Sends fail no earlier, as a DTLS server may still answer a retransmission of the handshake before close_notify comes, and a failure of that answer ends the connection.
		transports.Server.AlertReceived += (_, _) => transports.Server.FailSends();
		await transports.Client.ShutdownAsync(timeout.Token);
		await transports.Client.DisposeAsync();

		// RFC 9846, Section 6: the data has ended all the same.
		// A blocking read of a whole record decrypts into the caller's buffer, by a path of its own.
		int received = blocking
			? await Task.Run(() => transports.Server.GetConnection<TlsStream>().Read(new byte[TlsEngine.MaxPlaintextRecordSize]), timeout.Token).WaitAsync(timeout.Token)
			: await transports.Server.ReceiveAsync(new byte[16], timeout.Token);
		await Assert.That(received).IsEqualTo(blocking ? 0 : -1);
	}

	[Test]
	[Covers("9846-6.1-7")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.TlsPipe12)]
	[Arguments(TestProtocol.TlsPipe13)]
	public async Task ShutdownAsync_AfterASendThatFailed_SendsNothing_AndThrowsTheFailureOfTheConnection(TestProtocol protocol, CancellationToken cancellationToken)
	{
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, ClientOptions(protocol), ServerOptions(), cancellationToken);
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(10), cancellationToken);
		ConcurrentQueue<TlsAlert> sent = [];
		transports.Client.AlertSent += (_, alert) => sent.Enqueue(alert);

		// A send that fails, as over a connection that the peer reset, which may leave part of a record behind, after which close_notify would not make sense to the peer.
		transports.Client.FailSends();
		Exception? sendError = await ProtocolTransports.CaptureAsync(transports.Client.SendAsync(new byte[100], timeout.Token)).WaitAsync(timeout.Token);
		int sentBefore = transports.Client.Sent.Length;
		Exception? shutdownError = await ProtocolTransports.CaptureAsync(transports.Client.ShutdownAsync(timeout.Token)).WaitAsync(timeout.Token);
		int sentAfter = transports.Client.Sent.Length;

		await Assert.That(sendError).IsTypeOf<IOException>();
		await Assert.That(sendError?.InnerException).IsTypeOf<IOException>();
		await Assert.That(shutdownError).IsSameReferenceAs(sendError);
		await Assert.That(sentAfter).IsEqualTo(sentBefore);
		await Assert.That(sent).IsEmpty();
	}

	[Test]
	[Arguments(TestProtocol.Tls12, CutShort.ByAFailure, false)]
	[Arguments(TestProtocol.Tls13, CutShort.ByAFailure, false)]
	[Arguments(TestProtocol.Tls13, CutShort.ByAFailure, true)]
	[Arguments(TestProtocol.Tls13, CutShort.ByTheTransport, false)]
	[Arguments(TestProtocol.Tls13, CutShort.ByTheTransport, true)]
	[Arguments(TestProtocol.TlsPipe12, CutShort.ByAFailure, false)]
	[Arguments(TestProtocol.TlsPipe13, CutShort.ByAFailure, false)]
	[Arguments(TestProtocol.TlsPipe13, CutShort.ByTheTransport, false)]
	public async Task SendThatWasCutShort_FailsTheConnection_WithWhatTheTransportThrewInside_AndNothingFollowsIt(TestProtocol protocol, CutShort cut, bool blocking, CancellationToken cancellationToken)
	{
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, ClientOptions(protocol), ServerOptions(), cancellationToken);
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(10), cancellationToken);
		ConcurrentQueue<TlsAlert> sent = [];
		transports.Client.AlertSent += (_, alert) => sent.Enqueue(alert);

		// A send that fails, or that the transport cancels of its own accord, once the transport took part of a record, or all of it, as a pipe does before it waits for its reader.
		Exception thrown = cut is CutShort.ByAFailure ? new IOException("The peer reset the connection.") : new OperationCanceledException("The transport gave up on the send.");
		transports.Client.CutNextSend(_ => thrown);
		Exception? first = await ProtocolTransports.CaptureAsync(SendAsync(transports.Client, new byte[32], blocking, timeout.Token));
		int before = transports.Client.Sent.Length;
		Exception? second = await ProtocolTransports.CaptureAsync(SendAsync(transports.Client, new byte[TlsEngine.MaxPlaintextRecordSize], blocking, timeout.Token));
		Exception? shutdown = await ProtocolTransports.CaptureAsync(transports.Client.ShutdownAsync(timeout.Token));
		await transports.Server.SendAsync("ping"u8.ToArray(), timeout.Token);
		Exception? read = await ProtocolTransports.CaptureAsync(transports.Client.ReceiveAsync(timeout.Token));
		int after = transports.Client.Sent.Length;

		// The failure ends the connection: a record's worth that the application writes next, and close_notify, would follow part of a record, which the peer could not parse them after, so nothing goes out, and every call after it throws the same failure.
		await Assert.That(first).IsTypeOf<IOException>();
		await Assert.That(first?.InnerException).IsSameReferenceAs(thrown);
		await Assert.That(second).IsSameReferenceAs(first);
		await Assert.That(shutdown).IsSameReferenceAs(first);
		await Assert.That(read).IsSameReferenceAs(first);
		await Assert.That(after).IsEqualTo(before);
		await Assert.That(sent).IsEmpty();
	}

	[Test]
	[Arguments(TestProtocol.Tls13, false)]
	[Arguments(TestProtocol.Tls13, true)]
	[Arguments(TestProtocol.TlsPipe13, false)]
	public async Task WriteOfNoBytes_AfterASendThatWasCutShort_ThrowsTheFailureOfTheConnection_AsAWriteOfSomeDoes(TestProtocol protocol, bool blocking, CancellationToken cancellationToken)
	{
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, ClientOptions(protocol), ServerOptions(), cancellationToken);
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(10), cancellationToken);
		IOException failure = new("The peer reset the connection.");
		transports.Client.CutNextSend(_ => failure);
		Exception? first = await ProtocolTransports.CaptureAsync(SendAsync(transports.Client, new byte[32], blocking, timeout.Token));
		int before = transports.Client.Sent.Length;

		// A write of no bytes, or a flush with nothing written, as a pipe's is.
		Exception? empty = await ProtocolTransports.CaptureAsync(SendAsync(transports.Client, [], blocking, timeout.Token));

		// It throws the failure of the connection as a write of some does, rather than tell the application that its writes go on, which the next write with bytes then denied.
		await Assert.That(first).IsTypeOf<IOException>();
		await Assert.That(first?.InnerException).IsSameReferenceAs(failure);
		await Assert.That(empty).IsSameReferenceAs(first);
		await Assert.That(transports.Client.Sent.Length).IsEqualTo(before);
	}

	/// <summary>What ended the writes of the client before a write of no bytes.</summary>
	public enum EndOfTheWrites
	{
		/// <summary>ShutdownAsync, which closed the write side as it sent close_notify.</summary>
		ShutDown,

		/// <summary>The fatal alert of the peer, which a read took, and which failed the connection.</summary>
		Failure
	}

	[Test]
	[Arguments(TestProtocol.Tls13, EndOfTheWrites.ShutDown, false)]
	[Arguments(TestProtocol.Tls13, EndOfTheWrites.ShutDown, true)]
	[Arguments(TestProtocol.Tls13, EndOfTheWrites.Failure, false)]
	[Arguments(TestProtocol.Tls13, EndOfTheWrites.Failure, true)]
	[Arguments(TestProtocol.TlsPipe13, EndOfTheWrites.ShutDown, false)]
	[Arguments(TestProtocol.TlsPipe13, EndOfTheWrites.Failure, false)]
	public async Task WriteOfNoBytes_OnceTheWriteSideIsClosedOrTheConnectionFailed_ThrowsWhatAWriteOfSomeThrows_AndSendsNothing(TestProtocol protocol, EndOfTheWrites end, bool blocking, CancellationToken cancellationToken)
	{
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, ClientOptions(protocol), ServerOptions(), cancellationToken);
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(10), cancellationToken);
		Exception? read = null;
		if (end is EndOfTheWrites.ShutDown)
		{
			await transports.Client.ShutdownAsync(timeout.Token);
		}
		else
		{
			byte[] fatal = [];
			transports.Server.WithCore(core => fatal = core.ProtectRecord(ContentType.Alert, [2, (byte)TlsAlertDescription.InternalError]));
			await transports.Server.SendRawAsync(fatal, timeout.Token);
			read = await ProtocolTransports.CaptureAsync(transports.Client.ReceiveAsync(timeout.Token));
		}

		int before = transports.Client.Sent.Length;

		// A write of no bytes, or a flush with nothing written, as a pipe's is, then a write of some.
		Exception? empty = await ProtocolTransports.CaptureAsync(SendAsync(transports.Client, [], blocking, timeout.Token));
		int after = transports.Client.Sent.Length;
		Exception? some = await ProtocolTransports.CaptureAsync(SendAsync(transports.Client, new byte[32], blocking, timeout.Token));

		// It throws as a write of some does, that the write side is closed, or the failure of the connection itself, with nothing sent, rather than tell the application that its writes go on, which the next write with bytes then denied.
		await Assert.That(some).IsNotNull();
		await Assert.That(empty?.GetType()).IsEqualTo(some?.GetType());
		await Assert.That(empty?.Message).IsEqualTo(some?.Message);
		if (end is EndOfTheWrites.Failure)
		{
			await Assert.That(read).IsTypeOf<TlsException>();
			await Assert.That(empty).IsSameReferenceAs(read);
			await Assert.That(some).IsSameReferenceAs(read);
		}

		await Assert.That(after).IsEqualTo(before);
	}

	[Test]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.TlsPipe13)]
	public async Task ClientCertificateNegotiation_AfterASendThatWasCutShort_SendsNoRequest_AndThrowsTheFailureOfTheConnection(TestProtocol protocol, CancellationToken cancellationToken)
	{
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, ClientOptionsWithCertificate(clientCertificate, protocol), ServerOptionsTrusting(clientCertificate, required: false), cancellationToken);
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(10), cancellationToken);
		IOException failure = new("The peer reset the connection.");
		transports.Server.CutNextSend(_ => failure);
		Exception? send = await ProtocolTransports.CaptureAsync(transports.Server.SendAsync(new byte[32], timeout.Token));
		int before = transports.Server.Sent.Length;

		// A CertificateRequest following a partial record would corrupt the client's record stream.
		Exception? negotiation = await ProtocolTransports.CaptureAsync(transports.Server.NegotiateClientCertificateAsync(timeout.Token));

		await Assert.That(send).IsTypeOf<IOException>();
		await Assert.That(send?.InnerException).IsSameReferenceAs(failure);
		await Assert.That(negotiation).IsSameReferenceAs(send);
		await Assert.That(transports.Server.Sent.Length).IsEqualTo(before);
	}

	/// <summary>How a test cuts a send short once the transport took part of what it sends (<see cref="ProtocolTransport.CutNextSend" />).</summary>
	public enum CutShort
	{
		/// <summary>The send fails with an IOException, as over a connection that the peer reset.</summary>
		ByAFailure,

		/// <summary>The transport cancels the send, with a token of its own.</summary>
		ByTheTransport
	}

	/// <summary>Sends <paramref name="data" /> as the application does: with a blocking write of the TlsStream when <paramref name="blocking" />.</summary>
	private static Task SendAsync(ProtocolTransport transport, byte[] data, bool blocking, CancellationToken cancellationToken)
	{
		return blocking ? Task.Run(() => transport.GetConnection<TlsStream>().Write(data), cancellationToken) : transport.SendAsync(data, cancellationToken).AsTask();
	}

	[Test]
	[Covers("9846-4.7.3-5")]
	[Arguments(TestProtocol.Tls13, false)]
	[Arguments(TestProtocol.Tls13, true)]
	[Arguments(TestProtocol.TlsPipe13, false)]
	public async Task ReadThatAnswersAKeyUpdate_DoesNotWaitForAWriteThatWaitsForThePeer(TestProtocol protocol, bool blocking, CancellationToken cancellationToken)
	{
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, ClientOptions(protocol), ServerOptions(), cancellationToken);
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(10), cancellationToken);
		// A write of the client that waits for the transport, as over a connection whose peer stopped reading because it writes too, and holds the gate.
		transports.Client.HangSends();
		int before = transports.Client.Sent.Length;
		using CancellationTokenSource stopWrite = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
		Task write = transports.Client.SendAsync(new byte[100], stopWrite.Token).AsTask();
		while (transports.Client.Sent.Length == before)
		{
			await Task.Delay(10, timeout.Token);
		}

		transports.Server.UpdateKeys(requestPeerUpdate: true);
		await transports.Server.SendAsync("ping"u8.ToArray(), timeout.Token);

		// The read processes the request, whose answer cannot go out before the write that holds the transport, and returns the data that follows rather than wait for the write, which waits for the peer to read: the answer stays queued for the next record of the write (RFC 9846, Section 4.7.3).
		byte[] received = blocking
			? await Task.Run(() => transports.Client.Receive(), timeout.Token).WaitAsync(timeout.Token)
			: await transports.Client.ReceiveAsync(timeout.Token).WaitAsync(timeout.Token);
		bool answerQueued = transports.Client.HasPendingOutput;
		await stopWrite.CancelAsync();
		await ProtocolTransports.CaptureAsync(write);

		await Assert.That(received).IsSequenceEqualTo("ping"u8.ToArray());
		await Assert.That(answerQueued).IsTrue();
	}

	[Test]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.TlsPipe13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task UpdateKeys_GoesOutWithoutAWrite(TestProtocol protocol, CancellationToken cancellationToken)
	{
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, ClientOptions(protocol), ServerOptions(), cancellationToken);
		await transports.AssertRoundTripAsync(cancellationToken);
		(ProtocolTransport client, ProtocolTransport server) = (transports.Client, transports.Server);
		(ulong Client, ulong Server) before = (WriteEpoch(client), WriteEpoch(server));
		(int Client, int Server) sent = (client.Sent.Length, server.Sent.Length);
		// Each end reads, without which TlsStream and TlsPipe take nothing in, and neither writes.
		Task<int> clientRead = client.ReceiveAsync(new byte[16], cancellationToken).AsTask();
		Task<int> serverRead = server.ReceiveAsync(new byte[16], cancellationToken).AsTask();

		bool started = client.UpdateKeys(requestPeerUpdate: true);
		// What the ends sent is looked at first, as WithCore, which reads the epochs, sends what waits and arms the timer, as the call has to by itself.
		bool exchanged = await WaitForAsync(() => client.Sent.Length > sent.Client && server.Sent.Length > sent.Server, cancellationToken, attempts: 500);
		bool changed = await WaitForAsync(() => (WriteEpoch(client), WriteEpoch(server)) == (before.Client + 1, before.Server + 1), cancellationToken, attempts: 500);

		await Assert.That((started, exchanged, changed)).IsEqualTo((true, true, true));
		await Assert.That((clientRead.IsCompleted, serverRead.IsCompleted)).IsEqualTo((false, false));
		await client.SendAsync("ping"u8.ToArray(), cancellationToken);
		await server.SendAsync("pong!"u8.ToArray(), cancellationToken);
		await Assert.That((await serverRead, await clientRead)).IsEqualTo((4, 5));
	}

	[Test]
	public async Task UpdateKeys_LostOnTheWay_IsSentAgainOnTheTimerThatTheCallArmed(CancellationToken cancellationToken)
	{
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(20), cancellationToken);
		ManualTimeProvider time = new();
		await using ManualServer connection = await ManualServer.ConnectAsync(ClientOptions(DtlsProtocols.Dtls13), ServerOptions(), time, connectionIds: false, timeout.Token);
		await connection.RetireHandshakeKeysAsync(timeout.Token);
		int before = time.ArmedTimers;
		connection.Inner.Lose();
		int sent = connection.Inner.Sent + 1;

		bool started = connection.Server.UpdateKeys();
		int armed = time.ArmedTimers;
		await connection.WaitUntilAsync(() => connection.Inner.Sent == sent, "The KeyUpdate did not go out.", timeout.Token);
		time.Advance(TimeSpan.FromSeconds(1));
		await connection.WaitUntilAsync(() => connection.Inner.Sent > sent, "The KeyUpdate did not go out again.", timeout.Token);

		// The test looks at the clock alone: WithSession, which the other tests ask for the next deadline, arms the timer itself.
		await Assert.That((before, started, armed)).IsEqualTo((0, true, 1));
	}

	[Test]
	[Covers("9846-4.7.3-5")]
	[Arguments(false)]
	[Arguments(true)]
	public async Task SendAsync_WaitsForTheKeyUpdateAnswer(bool peerCloses, CancellationToken cancellationToken)
	{
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(10), cancellationToken);
		ManualTimeProvider time = new();
		await using ManualServer connection = await ManualServer.ConnectAsync(ClientOptions(DtlsProtocols.Dtls13), ServerOptions(), time, connectionIds: false, timeout.Token);
		await connection.CrossALostKeyUpdateAsync(timeout.Token);

		using CancellationTokenSource stop = CancellationTokenSource.CreateLinkedTokenSource(timeout.Token);
		Task<Exception?> first = ProtocolTransports.CaptureAsync(connection.Server.SendAsync("canceled"u8.ToArray(), stop.Token));
		Task second = connection.Server.SendAsync("kept"u8.ToArray(), timeout.Token).AsTask();
		await stop.CancelAsync();
		Exception? error = await first.WaitAsync(timeout.Token);
		bool waiting = !second.IsCompleted;

		// The retransmission gets the ACK that lets the server answer. A peer that closes instead will never send that ACK.
		if (peerCloses)
		{
			await connection.Client.ShutdownAsync(timeout.Token);
		}
		else
		{
			time.Advance(TimeSpan.FromSeconds(1));
		}

		await second.WaitAsync(timeout.Token);
		byte[] received = new byte[16];
		int length = await connection.Client.ReceiveAsync(received, timeout.Token);
		await Assert.That(error is OperationCanceledException canceled && canceled.CancellationToken == stop.Token).IsTrue();
		await Assert.That(waiting).IsTrue();
		await Assert.That(received.AsMemory(0, length)).IsSequenceEqualTo("kept"u8.ToArray());
	}

	[Test]
	public async Task CancelingTheLastSendWaitingForAKeyUpdate_ReleasesShutdown(CancellationToken cancellationToken)
	{
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(10), cancellationToken);
		await using ManualServer connection = await ManualServer.ConnectAsync(ClientOptions(DtlsProtocols.Dtls13), ServerOptions(), new ManualTimeProvider(), connectionIds: false, timeout.Token);
		await connection.CrossALostKeyUpdateAsync(timeout.Token);

		using CancellationTokenSource stop = CancellationTokenSource.CreateLinkedTokenSource(timeout.Token);
		Task<Exception?> sending = ProtocolTransports.CaptureAsync(connection.Server.SendAsync("canceled"u8.ToArray(), stop.Token));
		Task shutdown = connection.Server.ShutdownAsync(timeout.Token).AsTask();
		await stop.CancelAsync();
		await shutdown.WaitAsync(timeout.Token);

		await Assert.That(await sending.WaitAsync(timeout.Token)).IsAssignableTo<OperationCanceledException>();
		await Assert.That(await connection.Client.ReceiveAsync(new byte[16], timeout.Token)).IsEqualTo(-1);
	}

	[Test]
	public async Task AbandoningNegotiation_FailsASendWaitingForAKeyUpdateAndCloses(CancellationToken cancellationToken)
	{
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(10), cancellationToken);
		await using ManualServer connection = await ManualServer.ConnectAsync(ClientOptionsWithCertificate(Cert, DtlsProtocols.Dtls13), ServerOptions(), new ManualTimeProvider(), connectionIds: false, timeout.Token);
		await connection.CrossALostKeyUpdateAsync(timeout.Token);

		using CancellationTokenSource stop = CancellationTokenSource.CreateLinkedTokenSource(timeout.Token);
		Task<Exception?> negotiation = ProtocolTransports.CaptureAsync(connection.Server.NegotiateClientCertificateAsync(stop.Token));
		Task<Exception?> sending = ProtocolTransports.CaptureAsync(connection.Server.SendAsync("waiting"u8.ToArray(), timeout.Token));
		await stop.CancelAsync();

		await Assert.That(await negotiation.WaitAsync(timeout.Token)).IsAssignableTo<OperationCanceledException>();
		await Assert.That(await sending.WaitAsync(timeout.Token)).IsTypeOf<InvalidOperationException>();
		await Assert.That(await connection.Client.ReceiveAsync(new byte[16], timeout.Token)).IsEqualTo(-1);
	}

	[Test]
	[Covers("9846-4.7.3-2")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.TlsPipe13)]
	public async Task UpdateKeys_BesideAWriteThatTheTransportHoldsBack_KeepsTheOrder(TestProtocol protocol, CancellationToken cancellationToken)
	{
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, ClientOptions(protocol), ServerOptions(), cancellationToken);
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(10), cancellationToken);
		ProtocolTransport client = transports.Client;
		ulong before = WriteEpoch(client);
		byte[] first = RandomNumberGenerator.GetBytes(40000);
		byte[] second = RandomNumberGenerator.GetBytes(5000);
		int sent = client.Sent.Length;
		client.HangSends();
		Task writing = client.SendAsync(first, timeout.Token).AsTask();
		bool held = await WaitForAsync(() => client.Sent.Length > sent, timeout.Token);

		// The write holds the gate with records under the old keys, and the KeyUpdate waits behind them, which holds back a second.
		(bool Started, bool Again) updated = (client.UpdateKeys(requestPeerUpdate: false), client.UpdateKeys(requestPeerUpdate: false));
		client.ReleaseSends();
		await writing;
		await client.SendAsync(second, timeout.Token);
		byte[] received = new byte[first.Length + second.Length];
		for (int read = 0; read < received.Length;)
		{
			read += await transports.Server.ReceiveAsync(received.AsMemory(read), timeout.Token);
		}

		await Assert.That(held).IsTrue();
		await Assert.That(updated).IsEqualTo((true, false));
		await Assert.That(received.AsSpan().SequenceEqual([.. first, .. second])).IsTrue();
		await Assert.That(WriteEpoch(client)).IsEqualTo(before + 1);
	}

	/// <summary>The epoch that <paramref name="end" /> writes application data in, 3 for the first application keys.</summary>
	private static ulong WriteEpoch(ProtocolTransport end)
	{
		ulong epoch = 0;
		end.WithCore(core => epoch = ApplicationWriteKeys(core).Epoch);
		return epoch;
	}

	[Test]
	[Covers("9846-4.7.3-5")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.TlsPipe13)]
	public async Task KeyUpdateRequests_FromAPeerThatReadsNothing_QueueOneAnswer(TestProtocol protocol, CancellationToken cancellationToken)
	{
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, ClientOptions(protocol), ServerOptions(), cancellationToken);
		using CancellationTokenSource stop = Within(TimeSpan.FromSeconds(20), cancellationToken);
		// The client reads nothing: the server's sends never complete, and one of them holds the write gate.
		transports.Server.HangSends();
		Task<Exception?> sending = ProtocolTransports.CaptureAsync(transports.Server.SendAsync(new byte[1], stop.Token));
		const int requests = 1000;
		// The library asks again only once the peer updated its keys, so the filter plays a client that does not wait (RFC 9846, Section 4.7.3).
		transports.Client.WithCore(static core => core.OutgoingMessageFilter = static (type, body) => type is HandshakeType.KeyUpdate ? [1] : body);
		Task reading = Task.Run(async () =>
		{
			byte[] buffer = new byte[16];
			for (int received = 0; received < requests;)
			{
				received += await transports.Server.ReceiveAsync(buffer, stop.Token);
			}
		}, stop.Token);
		try
		{
			// Each request comes with a byte of application data, which ends the KeyUpdates in a row that the server counts.
			for (int i = 0; i < requests; ++i)
			{
				transports.Client.UpdateKeys(requestPeerUpdate: false);
				await transports.Client.SendAsync(new byte[1], stop.Token);
			}

			await reading.WaitAsync(stop.Token);
			int capacity = 0;
			transports.Server.WithCore(core => capacity = core.StreamOutputBufferCapacity);

			// The requests share the KeyUpdate that waits to go out (RFC 9846, Section 4.7.3), or one more if the first went out before the send that hangs: the output stays within the buffer that it starts with, where an answer for each would take 27 KB.
			await Assert.That(capacity).IsLessThanOrEqualTo(4096);
		}
		finally
		{
			await stop.CancelAsync();
			await ProtocolTransports.CaptureAsync(reading);
			await sending;
		}
	}

	[Test]
	[Covers("5246-7.2.2-C3")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.TlsPipe12)]
	public async Task RenegotiationsOf12_FromAPeerThatReadsNothing_QueueOneRefusal(TestProtocol protocol, CancellationToken cancellationToken)
	{
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, ClientOptions(protocol), ServerOptions(), cancellationToken);
		using CancellationTokenSource stop = Within(TimeSpan.FromSeconds(10), cancellationToken);
		// The client reads nothing: the server's sends never complete, and one of them holds the write gate.
		transports.Server.HangSends();
		Task<Exception?> sending = ProtocolTransports.CaptureAsync(transports.Server.SendAsync(new byte[1], stop.Token));
		Task<int> reading = transports.Server.ReceiveAsync(new byte[16], stop.Token).AsTask();
		try
		{
			// Records full of ClientHellos of no body, each a renegotiation that the server refuses, then application data, which the read returns once the server processed them all.
			byte[] hellos = new byte[TlsEngineBase.MaxPlaintextRecordSize];
			for (int i = 0; i < hellos.Length; i += 4)
			{
				hellos[i] = (byte)HandshakeType.ClientHello;
			}

			for (int i = 0; i < 16; ++i)
			{
				byte[] record = [];
				transports.Client.WithCore(core => record = core.ProtectRecord(ContentType.Handshake, hellos));
				await transports.Client.SendRawAsync(record, stop.Token);
			}

			await transports.Client.SendAsync("after"u8.ToArray(), stop.Token);
			int read = await reading.WaitAsync(stop.Token);
			int capacity = 0;
			transports.Server.WithCore(core => capacity = core.StreamOutputBufferCapacity);

			// The 65536 requests share the no_renegotiation warning that waits to go out (RFC 5246, Section 7.2.2), or one more if the first went out before the send that hangs: the output stays within the buffer that it starts with, where a warning for each would take 2 MiB.
			await Assert.That(read).IsGreaterThan(0);
			await Assert.That(capacity).IsLessThanOrEqualTo(4096);
		}
		finally
		{
			await stop.CancelAsync();
			await ProtocolTransports.CaptureAsync(reading);
			await sending;
		}
	}

	[Test]
	[Arguments(false)]
	[Arguments(true)]
	public async Task SendAsync_AfterTheInnerTransportEnded_ThrowsWhatReceiveAsyncThrows(bool fails, CancellationToken cancellationToken)
	{
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls13);
		using DtlsConfiguration serverContext = ServerContext();
		EndableTransport? serverInner = null;
		(DtlsTransport client, DtlsTransport server) = await ConnectAsync(clientContext, serverContext, cancellationToken, wrapServer: inner => serverInner = new EndableTransport(inner));
		await using (client)
		await using (server)
		{
			// The inner transport ends, or fails, while it could still send.
			serverInner?.End(fails ? new InvalidDataException("The inner transport failed.") : null);
			Exception? received = await Assert.That(async () => await server.ReceiveAsync(new byte[16], cancellationToken)).Throws<Exception>();

			// The connection is over for both directions, rather than sending into a connection whose answers nobody reads.
			Exception? sent = await Assert.That(async () => await server.SendAsync("lost"u8.ToArray(), cancellationToken)).Throws<Exception>();
			Exception? shutdown = await Assert.That(async () => await server.ShutdownAsync(cancellationToken)).Throws<Exception>();
			// A failure of the inner transport is one of the connection, with the transport's exception inside.
			await Assert.That(received?.GetType()).IsEqualTo(typeof(IOException));
			await Assert.That(received?.InnerException?.GetType()).IsEqualTo(fails ? typeof(InvalidDataException) : null);
			await Assert.That(sent).IsSameReferenceAs(received);
			await Assert.That(shutdown).IsSameReferenceAs(received);
		}
	}

	[Test]
	[Arguments(PostHandshakeFlight.CertificateRequest, false)]
	[Arguments(PostHandshakeFlight.CertificateRequest, true)]
	[Arguments(PostHandshakeFlight.KeyUpdate, false)]
	[Arguments(PostHandshakeFlight.KeyUpdate, true)]
	[Arguments(PostHandshakeFlight.RequestConnectionId, false)]
	[Arguments(PostHandshakeFlight.RequestConnectionId, true)]
	public async Task FlightThatAnOperationStarts_IsResentOnItsTimer_WhateverTheReceiveLoopWaitedFor(PostHandshakeFlight flight, bool idle, CancellationToken cancellationToken)
	{
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(20), cancellationToken);
		ManualTimeProvider time = new();
		DtlsServerOptions serverOptions = ServerOptions(DtlsProtocols.Dtls13);
		serverOptions.CertificateValidator = Trusting(Cert);
		await using ManualServer connection = await ManualServer.ConnectAsync(ClientOptionsWithCertificate(Cert, DtlsProtocols.Dtls13), serverOptions, time, connectionIds: flight is PostHandshakeFlight.RequestConnectionId, timeout.Token);
		DtlsTransport server = connection.Server;
		if (idle)
		{
			// The handshake's keys retire, after which the inbound pump waits for input with no timer at all.
			await connection.RetireHandshakeKeysAsync(timeout.Token);
		}

		// The first datagram of the flight is lost: the KeyUpdate goes out after the record that takes the keys to half their records.
		Task negotiation = Task.CompletedTask;
		Func<Task> answered;
		switch (flight)
		{
			case PostHandshakeFlight.CertificateRequest:
				connection.Inner.Lose();
				negotiation = server.NegotiateClientCertificateAsync(timeout.Token).AsTask();
				// It completes once the client's answer came, which its task may tell only after the inbound pump goes on.
				answered = () => negotiation;
				break;
			case PostHandshakeFlight.KeyUpdate:
				server.WithSession(static session =>
				{
					RecordProtection keys = ApplicationWriteKeys(session);
					keys.NextSequence = keys.SequenceLimit / 2 - 1;
				});
				connection.Inner.Lose(skipped: 1);
				// The message and the KeyUpdate.
				int sent = connection.Inner.Sent + 2;
				await server.SendAsync("half"u8.ToArray(), timeout.Token);
				// The client cannot tell the number of a record that far ahead of those it read, so what shows is the KeyUpdate going out again.
				answered = () => connection.WaitUntilAsync(() => connection.Inner.Sent > sent, "The KeyUpdate did not go out again.", timeout.Token);
				break;
			default:
				connection.Inner.Lose();
				await Assert.That(server.UseNewPeerConnectionId()).IsTrue();
				answered = () => connection.WaitUntilAsync(() => SpareCount(server) is 2, "The client did not answer the RequestConnectionId sent again.", timeout.Token);
				break;
		}

		try
		{
			// RFC 9147, Section 5.8.4: the flight has a state machine of its own, whose timer the inbound pump arms however long the timer it waited for, or whether it had one; once it fires, the flight goes out again and the client answers it.
			time.Advance(await connection.WaitForArmedTimerAsync(timeout.Token));
			await answered();
			await negotiation;
		}
		finally
		{
			// A negotiation that a failure leaves waiting ends with the test, rather than throw with no one to observe it.
			await timeout.CancelAsync();
			_ = await ProtocolTransports.CaptureAsync(negotiation);
		}
	}

	[Test]
	public async Task KeyUpdateThatASendStartsWhileTheClientsCertificateIsValidated_IsResentOnItsTimer(CancellationToken cancellationToken)
	{
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(20), cancellationToken);
		ManualTimeProvider time = new();
		HeldValidator validator = new(Trusting(Cert));
		DtlsServerOptions serverOptions = ServerOptions(DtlsProtocols.Dtls13);
		serverOptions.CertificateValidator = validator;
		await using ManualServer connection = await ManualServer.ConnectAsync(ClientOptionsWithCertificate(Cert, DtlsProtocols.Dtls13), serverOptions, time, connectionIds: false, timeout.Token);
		DtlsTransport server = connection.Server;
		await connection.RetireHandshakeKeysAsync(timeout.Token);
		Task negotiation = server.NegotiateClientCertificateAsync(timeout.Token).AsTask();
		try
		{
			// The inbound pump validates the client's answer, which it acknowledges once it has processed the Finished after it, so it waits with no timer.
			await validator.Started.Task.WaitAsync(timeout.Token);
			await connection.WaitUntilAsync(() => NextTimeout(server) is null, "The server kept a timer while it validated the client's certificate.", timeout.Token);

			// A send starts a KeyUpdate, whose datagram is lost, after the record that takes the keys to half their records.
			server.WithSession(static session =>
			{
				RecordProtection keys = ApplicationWriteKeys(session);
				keys.NextSequence = keys.SequenceLimit / 2 - 1;
			});
			connection.Inner.Lose(skipped: 1);
			// The message and the KeyUpdate.
			int sent = connection.Inner.Sent + 2;
			await server.SendAsync("half"u8.ToArray(), timeout.Token);

			// RFC 9147, Section 5.8.4: the KeyUpdate has a state machine of its own, whose timer the pump arms while it waits for the validation too.
			time.Advance(await connection.WaitForArmedTimerAsync(timeout.Token));
			await connection.WaitUntilAsync(() => connection.Inner.Sent > sent, "The KeyUpdate did not go out again.", timeout.Token);
			await Assert.That(negotiation.IsCompleted).IsFalse();
			validator.Release.SetResult();
			await negotiation.WaitAsync(timeout.Token);
		}
		finally
		{
			await timeout.CancelAsync();
			_ = await ProtocolTransports.CaptureAsync(negotiation);
		}
	}

	/// <summary>Signals when validation starts and delegates after the test releases it.</summary>
	private sealed class HeldValidator(ICertificateValidator inner) : ICertificateValidator
	{
		public TaskCompletionSource Started { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

		public TaskCompletionSource Release { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

		public async ValueTask<CertificateValidationResult> ValidateAsync(CertificateValidationContext context, CancellationToken cancellationToken = default)
		{
			Started.TrySetResult();
			await Release.Task.WaitAsync(cancellationToken);
			return await inner.ValidateAsync(context, cancellationToken);
		}
	}

	/// <summary>A flight that an operation of the application starts after the handshake.</summary>
	public enum PostHandshakeFlight
	{
		/// <summary>NegotiateClientCertificateAsync sends a CertificateRequest.</summary>
		CertificateRequest,

		/// <summary>SendAsync sends a KeyUpdate after the record that takes its keys to half their records.</summary>
		KeyUpdate,

		/// <summary>UseNewPeerConnectionId takes a spare connection ID and asks the client for another with RequestConnectionId.</summary>
		RequestConnectionId
	}

	private static TimeSpan? NextTimeout(DtlsTransport transport)
	{
		TimeSpan? due = null;
		transport.WithSession(session => due = session.GetNextTimeout());
		return due;
	}

	/// <summary>
	/// A server transport on a clock that moves only when the test says, connected in memory to a client transport on the system's clock, which answers by itself.
	/// </summary>
	private sealed class ManualServer : IAsyncDisposable
	{
		private static readonly byte[] ClientId = [0xC1, 0xC2, 0xC3, 0xC4];
		private static readonly byte[] ServerId = [0x51, 0x52, 0x53, 0x54];

		/// <summary>How soon a timer is due for <see cref="SettleAsync" /> to run it rather than take the exchanges as over.</summary>
		private static readonly TimeSpan Soon = TimeSpan.FromMinutes(1);

		private readonly DtlsConfiguration _clientContext;
		private readonly DtlsConfiguration _serverContext;
		private readonly ManualTimeProvider _time;

		private ManualServer(DtlsConfiguration clientContext, DtlsConfiguration serverContext, ManualTimeProvider time, LosingTransport inner, LosingTransport clientInner, DtlsTransport client, DtlsTransport server)
		{
			_clientContext = clientContext;
			_serverContext = serverContext;
			_time = time;
			Inner = inner;
			ClientInner = clientInner;
			Client = client;
			Server = server;
		}

		public LosingTransport Inner { get; }

		/// <summary>The client's inner transport, which loses nothing; it counts and tells as the server's does.</summary>
		public LosingTransport ClientInner { get; }

		public DtlsTransport Client { get; }

		public DtlsTransport Server { get; }

		/// <summary>The server owes an answer that cannot go out until its lost KeyUpdate is sent again and acknowledged.</summary>
		public async Task CrossALostKeyUpdateAsync(CancellationToken cancellationToken)
		{
			Inner.Lose();
			Server.UpdateKeys();
			Client.UpdateKeys(requestPeerUpdate: true);
			// Receipt of the following message establishes that the server processed the request.
			await Client.SendAsync("marker"u8.ToArray(), cancellationToken);
			_ = await Server.ReceiveAsync(new byte[16], cancellationToken);
		}

		/// <summary>
		/// Completes the handshake, and lets what follows it end (<see cref="SettleAsync" />).
		/// <paramref name="connectionIds" /> tells whether both sides use connection IDs, of which the client hands out spares.
		/// </summary>
		public static async Task<ManualServer> ConnectAsync(DtlsClientOptions clientOptions, DtlsServerOptions serverOptions, ManualTimeProvider time, bool connectionIds, CancellationToken cancellationToken)
		{
			DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(clientOptions);
			DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(serverOptions);
			(IDatagramTransport clientSide, IDatagramTransport serverSide) = ChannelDatagramTransport.CreatePair();
			LosingTransport inner = new(serverSide);
			LosingTransport clientInner = new(clientSide);
			DtlsTransport client = new(clientInner, clientContext, connectionIds ? new DtlsEngineOptions { ConnectionId = ClientId, ConnectionIdGenerator = RandomConnectionId } : null);
			DtlsTransport server = new(inner, serverContext, new DtlsEngineOptions { TimeProvider = time, ConnectionId = connectionIds ? ServerId : ReadOnlyMemory<byte>.Empty });
			ManualServer connection = new(clientContext, serverContext, time, inner, clientInner, client, server);
			try
			{
				await Task.WhenAll(client.HandshakeAsync(cancellationToken).AsTask(), server.HandshakeAsync(cancellationToken).AsTask());
				await connection.SettleAsync(cancellationToken);
				return connection;
			}
			catch
			{
				await connection.DisposeAsync();
				throw;
			}
		}

		/// <summary>
		/// Lets the exchanges after the handshake end, until both sides wait for input with no datagram on its way, the client with no timer, and the server with none but the retirement of the handshake's keys, minutes away: the NewSessionTickets and the connection IDs are acknowledged, and nothing happens until the test acts.
		/// The server's clock moves on to a timer of the server's, due within a minute and armed, only while both sides wait with nothing on its way, and only for an ACK that the server put off, or when the client has no timer either, so that nothing else could go on.
		/// </summary>
		/// <remarks>
		/// Moved on at once, the server's clock could send the server's flights again before the client, slow under load, acknowledged them, and back their timer off beyond a minute.
		/// What the sides show counts only when no receive, datagram or timer changed while it was read.
		/// A round trip flushes the outbound pumps, which may still hold a datagram taken out of the session, such as a flight that the client repeats as the ACK of it arrives, for which the server would put off another ACK.
		/// </remarks>
		public async Task SettleAsync(CancellationToken cancellationToken)
		{
			using CancellationTokenSource bound = Within(TimeSpan.FromSeconds(10), cancellationToken);
			(int Server, int Client) flushed = default;
			try
			{
				while (true)
				{
					Task[] changes = Changes();
					if (IsIdle())
					{
						TimeSpan? next = null;
						TimeSpan? ack = null;
						Server.WithSession(session =>
						{
							next = session.GetNextTimeout();
							ack = session.Core.AckTimeout;
						});
						TimeSpan? client = NextTimeout(Client);
						if (next is not { } due || due >= Soon)
						{
							if (client is null && !Array.Exists(changes, static change => change.IsCompleted))
							{
								(int Server, int Client) sent = (Inner.Sent, ClientInner.Sent);
								if (sent == flushed)
								{
									return;
								}

								// Only the two messages may have gone out since.
								flushed = (sent.Server + 1, sent.Client + 1);
								await AssertRoundTripAsync(Client, Server, bound.Token);
								continue;
							}
						}
						else if (_time.IsArmedFor(due) && (ack == due || client is null))
						{
							_time.Advance(due);
							continue;
						}
					}

					await Task.WhenAny(changes).WaitAsync(bound.Token);
				}
			}
			catch (OperationCanceledException) when (bound.IsCancellationRequested && !cancellationToken.IsCancellationRequested)
			{
				throw new InvalidOperationException("The exchanges after the handshake did not end within 10 seconds.");
			}
		}

		/// <summary>Whether both sides wait for input, each having taken what the other sent, as an inbound pump receives again once done with a datagram.</summary>
		/// <remarks>The counts are read first, as a receive that takes a datagram stops waiting before it counts it.</remarks>
		private bool IsIdle()
		{
			bool delivered = ClientInner.Passed == Inner.Received && Inner.Passed == ClientInner.Received;
			return delivered && Inner.ReceivesWaiting is not 0 && ClientInner.ReceivesWaiting is not 0;
		}

		/// <summary>What completes once a receive of either side waits or either side sends, or the server's clock arms or stops a timer, after it was read.</summary>
		private Task[] Changes()
		{
			return [Inner.Changed, ClientInner.Changed, _time.TimersChanged];
		}

		/// <summary>Waits until the server's inbound pump armed its timer for the server's next deadline, within a minute, and returns the delay until it.</summary>
		/// <remarks>The condition reads the deadline once and decides on what it read, as the inbound pump may change it meanwhile.</remarks>
		public async Task<TimeSpan> WaitForArmedTimerAsync(CancellationToken cancellationToken)
		{
			TimeSpan armed = TimeSpan.Zero;
			await WaitUntilAsync(() => NextTimeout(Server) is { } due && due < Soon && _time.IsArmedFor(armed = due), "The server's inbound pump did not arm its timer for its next deadline.", cancellationToken);
			return armed;
		}

		/// <summary>Moves the server's clock past the retirement of the handshake's keys, and waits until the server has no timer.</summary>
		public async Task RetireHandshakeKeysAsync(CancellationToken cancellationToken)
		{
			_time.Advance(TimeSpan.FromMinutes(5));
			await WaitUntilAsync(() => NextTimeout(Server) is null, "The server kept a timer.", cancellationToken);
		}

		/// <summary>
		/// Waits until <paramref name="condition" /> holds, checked again each time an inner transport has a receive wait or sends, and each time the server's clock arms or stops a timer: an inbound pump does one of these once it has taken a step, such as a datagram or a timer that it handled, or an operation that interrupted its wait, however long the step took under load.
		/// Only <paramref name="cancellationToken" />, the test's bound, ends a wait for a condition that never comes.
		/// </summary>
		/// <exception cref="InvalidOperationException"><paramref name="failure" />, once <paramref name="cancellationToken" /> is canceled first.</exception>
		public async Task WaitUntilAsync(Func<bool> condition, string failure, CancellationToken cancellationToken)
		{
			try
			{
				while (true)
				{
					Task changed = Task.WhenAny(Changes());
					if (condition())
					{
						return;
					}

					await changed.WaitAsync(cancellationToken);
				}
			}
			catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
			{
				throw new InvalidOperationException(failure);
			}
		}

		public async ValueTask DisposeAsync()
		{
			await Client.DisposeAsync();
			await Server.DisposeAsync();
			_clientContext.Dispose();
			_serverContext.Dispose();
		}

		private static bool RandomConnectionId(Span<byte> connectionId)
		{
			RandomNumberGenerator.Fill(connectionId);
			return true;
		}
	}

	/// <summary>
	/// Counts the receives that wait, the datagrams that they take and those sent, tells when a receive waits or a datagram is sent, and loses the datagram that the test says, as the network may.
	/// </summary>
	private sealed class LosingTransport(IDatagramTransport inner) : IDatagramTransport
	{
		private readonly ConcurrentQueue<byte[]> _datagrams = new();
		private TaskCompletionSource _changed = new(TaskCreationOptions.RunContinuationsAsynchronously);
		private int _receivesWaiting;
		private int _received;
		private int _sent;
		private int _passed;
		private int _lost = -1;

		public int ReceivesWaiting => Volatile.Read(ref _receivesWaiting);

		/// <summary>The datagrams that the receives took.</summary>
		public int Received => Volatile.Read(ref _received);

		/// <summary>The datagrams sent, the lost one included.</summary>
		public int Sent => Volatile.Read(ref _sent);

		/// <summary>The datagrams sent and not lost.</summary>
		public int Passed => Volatile.Read(ref _passed);

		/// <summary>A copy of each datagram sent, the lost one included, in the order of <see cref="Sent" />.</summary>
		public byte[][] Datagrams => [.. _datagrams];

		/// <summary>
		/// Completes once a receive waits for a datagram, or a datagram is sent, after it was read: read it before what the change is to show, so that a change in between completes it.
		/// </summary>
		public Task Changed => Volatile.Read(ref _changed).Task;

		/// <summary>Loses the datagram sent after <paramref name="skipped" /> more from now.</summary>
		public void Lose(int skipped = 0)
		{
			Volatile.Write(ref _lost, Sent + skipped);
		}

		public async ValueTask<int> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
		{
			ValueTask<int> receive = inner.ReceiveAsync(buffer, cancellationToken);
			Interlocked.Increment(ref _receivesWaiting);
			Change();
			int length;
			try
			{
				length = await receive;
			}
			finally
			{
				Interlocked.Decrement(ref _receivesWaiting);
			}

			Interlocked.Increment(ref _received);
			return length;
		}

		public ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken = default)
		{
			// Serialized sends preserve wire order in the recorded copies.
			_datagrams.Enqueue(datagram.ToArray());
			bool lost = Interlocked.Increment(ref _sent) - 1 == Volatile.Read(ref _lost);
			if (!lost)
			{
				Interlocked.Increment(ref _passed);
			}

			Change();
			return lost ? ValueTask.CompletedTask : inner.SendAsync(datagram, cancellationToken);
		}

		private void Change()
		{
			Interlocked.Exchange(ref _changed, new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously)).TrySetResult();
		}
	}

	[Test]
	public async Task ReceiveAbortedWithoutCancellation_ReportsTheSocketFailure(CancellationToken cancellationToken)
	{
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls13);
		using DtlsConfiguration serverContext = ServerContext();
		EndableTransport? serverInner = null;
		DtlsEngineOptions options = new() { TimeProvider = new ManualTimeProvider() };
		(DtlsTransport client, DtlsTransport server) = await ConnectAsync(clientContext, serverContext, cancellationToken, options, wrapServer: inner => serverInner = new EndableTransport(inner));
		await using (client)
		await using (server)
		{
			SocketException failure = new((int)SocketError.OperationAborted);
			serverInner?.End(failure);
			IOException? received = await Assert.That(async () => await server.ReceiveAsync(new byte[16], cancellationToken)).Throws<IOException>();
			await Assert.That(received?.InnerException).IsEqualTo(failure);
		}
	}

	[Test]
	[Covers("6347-4.2.4.1-1")]
	[Covers("9147-5.8.2-1")]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task TimerOverrunWhileArmed_RetransmitsAtOnce(DtlsProtocols protocol, CancellationToken cancellationToken)
	{
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(10), cancellationToken);
		// The clock passes the first retransmission, a second away, while the transport arms the timer for it, as a clock that a test moves by hand may; it does not move again.
		JumpingTimeProvider time = new(TimeSpan.FromSeconds(2));
		(IDatagramTransport clientSide, IDatagramTransport serverSide) = ChannelDatagramTransport.CreatePair();
		using DtlsConfiguration context = ClientContext(protocol);
		await using DtlsTransport client = new(clientSide, context, new DtlsEngineOptions { TimeProvider = time });
		Task handshake = client.HandshakeAsync(timeout.Token).AsTask();
		bool retransmitted;
		try
		{
			byte[] buffer = new byte[65535];
			await serverSide.ReceiveAsync(buffer, timeout.Token);
			// Nothing answers the ClientHello, so the next datagram can only be its retransmission.
			Task<int> next = serverSide.ReceiveAsync(buffer, timeout.Token).AsTask();
			retransmitted = await Task.WhenAny(next, Task.Delay(TimeSpan.FromSeconds(3), timeout.Token)) == next;
		}
		finally
		{
			await client.DisposeAsync();
		}

		// RFC 9147, Section 5.8 and RFC 6347, Section 4.2.4: the timer that ran out goes off, rather than waiting for the clock to move once more.
		await Assert.That(time.Jumped).IsTrue();
		await Assert.That(retransmitted).IsTrue();
		await Assert.That(async () => await handshake).Throws<ObjectDisposedException>();
	}

	[Test]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task TimerThatFiresBeforeTheClockReachesItsDeadline_RetransmitsOnlyAtTheDeadline(DtlsProtocols protocol, CancellationToken cancellationToken)
	{
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(10), cancellationToken);
		// The timers fire a millisecond before the clock reaches their deadline, as a system timer, which counts whole milliseconds, may.
		TimeSpan early = TimeSpan.FromMilliseconds(1);
		EarlyTimeProvider time = new(early);
		(IDatagramTransport clientSide, IDatagramTransport serverSide) = ChannelDatagramTransport.CreatePair();
		using DtlsConfiguration context = ClientContext(protocol);
		await using DtlsTransport client = new(clientSide, context, new DtlsEngineOptions { TimeProvider = time });
		Task handshake = client.HandshakeAsync(timeout.Token).AsTask();
		byte[] buffer = new byte[65535];
		await serverSide.ReceiveAsync(buffer, timeout.Token);
		// Nothing answers the ClientHello, so the next datagram can only be its retransmission.
		TimeSpan due = TimeSpan.Zero;
		bool armed = await WaitForAsync(() => NextTimeout(client) is { } next && time.Clock.IsArmedFor((due = next) - early), timeout.Token);
		time.Clock.Advance(due - early);
		bool armedAgain = await WaitForAsync(() => time.Clock.IsArmedFor(early), timeout.Token);
		Task<int> retransmission = serverSide.ReceiveAsync(buffer, timeout.Token).AsTask();
		bool sentEarly = retransmission.IsCompleted;
		time.Clock.Advance(early);
		bool retransmitted = await Task.WhenAny(retransmission, Task.Delay(TimeSpan.FromSeconds(5), timeout.Token)) == retransmission;
		await client.DisposeAsync();

		// RFC 9147, Section 5.8 and RFC 6347, Section 4.2.4: the wait goes on to the deadline, for which the timer is armed again, and the retransmission goes out once the clock reaches it, neither before nor only at a later timer.
		await Assert.That(armed).IsTrue();
		await Assert.That(armedAgain).IsTrue();
		await Assert.That(sentEarly).IsFalse();
		await Assert.That(retransmitted).IsTrue();
		await Assert.That(async () => await handshake).Throws<ObjectDisposedException>();
	}

	[Test]
	public async Task DatagramsThatLeaveTheNextDeadlineAsItWas_LeaveTheTimerArmed_WhichFiresAtTheDeadline(CancellationToken cancellationToken)
	{
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(20), cancellationToken);
		ManualTimeProvider time = new();
		await using ManualServer connection = await ManualServer.ConnectAsync(ClientOptions(DtlsProtocols.Dtls13), ServerOptions(DtlsProtocols.Dtls13), time, connectionIds: false, timeout.Token);
		DtlsTransport server = connection.Server;
		// The server waits for input with its timer armed for the retirement of the handshake's keys, which the messages of the client leave as it is.
		TimeSpan due = TimeSpan.Zero;
		await connection.WaitUntilAsync(() => connection.Inner.ReceivesWaiting is not 0 && NextTimeout(server) is { } next && time.IsArmedFor(due = next), "The server's inbound pump did not wait for input with its timer armed.", timeout.Token);
		byte[] received = new byte[16];
		for (int i = 0; i < 3; i++)
		{
			await connection.Client.SendAsync("message"u8.ToArray(), timeout.Token);
			_ = await server.ReceiveAsync(received, timeout.Token);
		}

		// The server read each message, and waits for input again with the same deadline.
		await connection.WaitUntilAsync(() => connection.Inner.ReceivesWaiting is not 0 && connection.Inner.Received == connection.ClientInner.Passed && NextTimeout(server) == due, "The server did not wait for input again with the same deadline.", timeout.Token);
		bool armed = time.IsArmedFor(due);
		time.Advance(due);
		await connection.WaitUntilAsync(() => NextTimeout(server) is null, "The server kept its timer.", timeout.Token);

		// The timer stays armed for the deadline across the receives, and fires at it: the server retires the handshake's keys, and has no timer.
		await Assert.That(armed).IsTrue();
	}

	/// <summary>
	/// A clock moved by hand that jumps once, by <paramref name="jump" />, while the first timer that the jump overruns is armed, as it is created or changed; a timer due later, as that of the handshake deadline, which the transport arms first, leaves the clock as it is.
	/// </summary>
	private sealed class JumpingTimeProvider(TimeSpan jump) : TimeProvider
	{
		private readonly ManualTimeProvider _clock = new();

		private int _jumped;

		public bool Jumped => Volatile.Read(ref _jumped) is not 0;

		public override long TimestampFrequency => _clock.TimestampFrequency;

		public override long GetTimestamp()
		{
			return _clock.GetTimestamp();
		}

		public override DateTimeOffset GetUtcNow()
		{
			return _clock.GetUtcNow();
		}

		public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
		{
			JumpIfOverrun(dueTime);
			return new JumpingTimer(this, _clock.CreateTimer(callback, state, dueTime, period));
		}

		/// <summary>Moves the clock after the caller took the delay from it, before the timer counts from now.</summary>
		private void JumpIfOverrun(TimeSpan dueTime)
		{
			if (dueTime != Timeout.InfiniteTimeSpan && dueTime <= jump && Interlocked.Exchange(ref _jumped, 1) is 0)
			{
				_clock.Advance(jump);
			}
		}

		/// <summary>A timer of the clock, which may jump as the timer is armed again, as one that a transport keeps for its deadlines is.</summary>
		private sealed class JumpingTimer(JumpingTimeProvider time, ITimer inner) : ITimer
		{
			public bool Change(TimeSpan dueTime, TimeSpan period)
			{
				time.JumpIfOverrun(dueTime);
				return inner.Change(dueTime, period);
			}

			public void Dispose()
			{
				inner.Dispose();
			}

			public ValueTask DisposeAsync()
			{
				return inner.DisposeAsync();
			}
		}
	}

	/// <summary>
	/// A clock moved by hand whose timers fire <paramref name="early" /> before they are due, when they are due later than that, as a timer of the system, which counts whole milliseconds, may fire before the clock reaches the deadline it was armed for.
	/// </summary>
	private sealed class EarlyTimeProvider(TimeSpan early) : TimeProvider
	{
		public ManualTimeProvider Clock { get; } = new();

		public override long TimestampFrequency => Clock.TimestampFrequency;

		public override long GetTimestamp()
		{
			return Clock.GetTimestamp();
		}

		public override DateTimeOffset GetUtcNow()
		{
			return Clock.GetUtcNow();
		}

		public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
		{
			return new EarlyTimer(this, Clock.CreateTimer(callback, state, Early(dueTime), period));
		}

		private TimeSpan Early(TimeSpan dueTime)
		{
			return dueTime != Timeout.InfiniteTimeSpan && dueTime > early ? dueTime - early : dueTime;
		}

		private sealed class EarlyTimer(EarlyTimeProvider time, ITimer inner) : ITimer
		{
			public bool Change(TimeSpan dueTime, TimeSpan period)
			{
				return inner.Change(time.Early(dueTime), period);
			}

			public void Dispose()
			{
				inner.Dispose();
			}

			public ValueTask DisposeAsync()
			{
				return inner.DisposeAsync();
			}
		}
	}

	/// <summary>What an inner transport that closes as it stops ends a receive with, whose token disposing canceled.</summary>
	public enum InnerReceiveEnd
	{
		/// <summary>A receive returns -1.</summary>
		EndOfDatagrams,

		IOException,

		/// <summary>An ObjectDisposedException that names the type of the DtlsTransport, as an inner transport disposed with it may throw.</summary>
		ObjectDisposedForTheTransport
	}

	[Test]
	[Covers("9846-6.1-9")]
	[Arguments(null)]
	[Arguments(InnerReceiveEnd.EndOfDatagrams)]
	[Arguments(InnerReceiveEnd.IOException)]
	[Arguments(InnerReceiveEnd.ObjectDisposedForTheTransport)]
	public async Task DisposingTheTransport_FailsAPendingReceive_WhateverTheInnerTransportEndsItsReceiveWithAsItStops(InnerReceiveEnd? end, CancellationToken cancellationToken)
	{
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls13);
		using DtlsConfiguration serverContext = ServerContext();
		ClosingOnCancellationTransport? wrapper = null;
		// The clocks stand still, so that only disposing ends the receive of the client's loop.
		(DtlsTransport client, DtlsTransport server) = await ConnectAsync(clientContext, serverContext, cancellationToken, new DtlsEngineOptions { TimeProvider = new ManualTimeProvider() }, wrapClient: inner => wrapper = new ClosingOnCancellationTransport(inner));
		await using (client)
		await using (server)
		{
			ClosingOnCancellationTransport inner = wrapper ?? throw new InvalidOperationException("No inner transport.");
			// A message each way, after which the client's loop has read what the server sent after the handshake, its NewSessionTickets included, and waits for more in a receive that nothing ends, as the clocks stand still.
			// Looked at while the tickets come, the pump's receives come and go: a receive may wait as WaitForAsync looks, and none as it looks again to return.
			await AssertRoundTripAsync(client, server, cancellationToken);
			// A receive whose token is canceled from now on ends as the transport's closing does, as one that closes as it stops may: with -1, with an IOException, or with an ObjectDisposedException that names the type of the transport; or else with the cancellation.
			if (end is { } closing)
			{
				inner.CloseOnCancellation(closing);
			}

			await Assert.That(await WaitForAsync(() => inner.ReceivesWaiting is not 0, cancellationToken)).IsTrue();
			Task<int> pending = client.ReceiveAsync(new byte[16], cancellationToken).AsTask();
			await client.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);
			Exception? error = await ProtocolTransports.CaptureAsync(pending).WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);

			// Disposing ended the receive of the pump, whatever the inner transport ended it with, so the pending receive throws as one that disposing ended, as every operation does, rather than take the end of the inner transport for a failure of the connection: the ObjectDisposedException of the transport's own, also in place of one of the inner transport's that names the type of the transport.
			await Assert.That(error).IsTypeOf<ObjectDisposedException>();
			await Assert.That(error).IsNotSameReferenceAs(inner.Thrown);
		}
	}

	[Test]
	[Arguments(InnerReceiveEnd.EndOfDatagrams, false)]
	[Arguments(InnerReceiveEnd.EndOfDatagrams, true)]
	[Arguments(InnerReceiveEnd.IOException, false)]
	[Arguments(InnerReceiveEnd.IOException, true)]
	[Arguments(InnerReceiveEnd.ObjectDisposedForTheTransport, false)]
	[Arguments(InnerReceiveEnd.ObjectDisposedForTheTransport, true)]
	public async Task EndOfTheReceiveOfTheLoop_IsLoggedAsTheEndOfTheConnection_UnlessDisposingEndedIt(InnerReceiveEnd end, bool disposing, CancellationToken cancellationToken)
	{
		CapturingLoggerProvider log = new();
		using ILoggerFactory loggerFactory = log.CreateFactory();
		DtlsClientOptions clientOptions = ClientOptions(DtlsProtocols.Dtls13);
		clientOptions.LoggerFactory = loggerFactory;
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(clientOptions);
		using DtlsConfiguration serverContext = ServerContext();
		ClosingOnCancellationTransport? wrapper = null;
		// The clocks stand still, so that only the inner transport, or disposing, ends the receive of the client's loop.
		(DtlsTransport client, DtlsTransport server) = await ConnectAsync(clientContext, serverContext, cancellationToken, new DtlsEngineOptions { TimeProvider = new ManualTimeProvider() }, wrapClient: inner => wrapper = new ClosingOnCancellationTransport(inner));
		await using (client)
		await using (server)
		{
			ClosingOnCancellationTransport inner = wrapper ?? throw new InvalidOperationException("No inner transport.");
			// The client's loop has read what the server sent after the handshake, and waits for more in a receive that nothing else ends (see above).
			await AssertRoundTripAsync(client, server, cancellationToken);
			await Assert.That(await WaitForAsync(() => inner.ReceivesWaiting is not 0, cancellationToken)).IsTrue();
			bool loopEnded;
			if (disposing)
			{
				// Disposing cancels the receive, which the inner transport ends as it closes as it stops, as one may.
				inner.CloseOnCancellation(end);
				await client.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);
				loopEnded = true;
			}
			else
			{
				// The inner transport ends the receive of its own accord, as one that closes or fails under the connection.
				inner.EndNow(end);
				loopEnded = await WaitForAsync(() => inner.ReceivesWaiting is 0 && log.WithId(InnerTransportEnded).Count + log.WithId(ConnectionEnded).Count is not 0, cancellationToken);
			}

			// The end that the inner transport gave the pump's receive is the end of the connection, which the pump logs, at Debug, unless disposing ended it, whose doing it is: logged then, the end of an inner transport that closes as it stops would be the noise of every disposal, as the end of a connection that the application ended itself.
			List<LogEntry> ended = [.. log.WithId(InnerTransportEnded), .. log.WithId(ConnectionEnded)];
			await Assert.That(loopEnded).IsTrue();
			if (disposing)
			{
				await Assert.That(ended).IsEmpty();
			}
			else
			{
				LogEntry entry = await Assert.That(ended).HasSingleItem();
				await Assert.That(entry.EventId).IsEqualTo(end is InnerReceiveEnd.EndOfDatagrams ? InnerTransportEnded : ConnectionEnded);
				await Assert.That(entry.Level).IsEqualTo(LogLevel.Debug);
				await Assert.That(entry.Exception).IsSameReferenceAs(inner.Thrown);
			}
		}
	}

	/// <summary>The event of a connection whose inbound pump ends for an exception that is not the session's (event 107).</summary>
	private const int ConnectionEnded = 107;

	/// <summary>The event of a connection whose inner transport ends its datagrams before the peer's close_notify (event 108).</summary>
	private const int InnerTransportEnded = 108;

	/// <summary>
	/// Ends a receive whose token is canceled, once told to, as a transport that closes as it stops may: with -1, an IOException or an ObjectDisposedException rather than an OperationCanceledException, and the receive that waits so of its own accord, once told to; counts the receives that wait.
	/// </summary>
	private sealed class ClosingOnCancellationTransport(IDatagramTransport inner) : IDatagramTransport
	{
		private readonly CancellationTokenSource _ending = new();
		private int _waiting;
		private volatile bool _closes;
		private InnerReceiveEnd _end;

		public int ReceivesWaiting => Volatile.Read(ref _waiting);

		/// <summary>What the receive whose token was canceled threw; null before, and for the end of the datagrams.</summary>
		public Exception? Thrown { get; private set; }

		/// <summary>Has a receive whose token is canceled from now on end as <paramref name="end" /> says.</summary>
		public void CloseOnCancellation(InnerReceiveEnd end)
		{
			_end = end;
			_closes = true;
		}

		/// <summary>Ends the receive that waits, and every one after it, as <paramref name="end" /> says, as a transport that closes or fails of its own accord.</summary>
		public void EndNow(InnerReceiveEnd end)
		{
			_end = end;
			_closes = true;
			_ending.Cancel();
		}

		public async ValueTask<int> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
		{
			Interlocked.Increment(ref _waiting);
			try
			{
				using CancellationTokenSource receive = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _ending.Token);
				return await inner.ReceiveAsync(buffer, receive.Token);
			}
			catch (OperationCanceledException) when (_closes && (cancellationToken.IsCancellationRequested || _ending.IsCancellationRequested))
			{
				Thrown = _end switch
				{
					InnerReceiveEnd.EndOfDatagrams => null,
					InnerReceiveEnd.IOException => new IOException("The transport closed as its receive was canceled."),
					_ => new ObjectDisposedException(typeof(DtlsTransport).FullName)
				};
				return Thrown is null ? -1 : throw Thrown;
			}
			finally
			{
				Interlocked.Decrement(ref _waiting);
			}
		}

		public ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken = default)
		{
			return inner.SendAsync(datagram, cancellationToken);
		}
	}

	[Test]
	[Covers("5246-7.2.2-C2")]
	[Covers("9846-6.1-3")]
	[Covers("9846-6.1-7")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ShutdownDuringTheHandshake_SendsUserCanceledAndCloseNotify(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptions());
		List<byte[]> answer = peers.DeliverTo(peers.Server, peers.Start());
		if (protocol is TestProtocol.Tls13)
		{
			// The client takes the ServerHello first, whose handshake keys it then protects its alerts with, as RFC 9846, Appendix A.1 has a client do when it can; Rfc9846UnprotectedAlertTests checks the alerts in the clear of a client that has not read the ServerHello.
			TlsRecord serverHello = ConformanceHandshake.TlsRecords(answer)[0];
			peers.DeliverTo(peers.Client, [[(byte)serverHello.Type, (byte)(serverHello.Version >> 8), (byte)serverHello.Version, (byte)(serverHello.Payload.Length >> 8), (byte)serverHello.Payload.Length, .. serverHello.Payload]]);
		}

		byte[] closure = new byte[256];
		TlsEngineStatus status = peers.Client.Shutdown(closure, out int written);

		// RFC 9846, Section 6.1: user_canceled, followed by close_notify, ends the handshake on both sides at once.
		await Assert.That(status).IsEqualTo(TlsEngineStatus.Complete);
		TlsException? error = await Assert.That(() => peers.DeliverTo(peers.Server, [closure.AsSpan(0, written).ToArray()])).Throws<TlsException>();
		await Assert.That(error?.Alert).IsEqualTo(TlsAlertDescription.CloseNotify);
		await Assert.That((peers.Server.DequeueAlerts() ?? []).Where(static alert => alert.IsReceived)).IsSequenceEqualTo([new TlsAlert(TlsAlertLevel.Warning, TlsAlertDescription.UserCanceled, true), new TlsAlert(TlsAlertLevel.Warning, TlsAlertDescription.CloseNotify, true)]);
		await Assert.That(() => peers.Client.Handshake([], out _)).Throws<InvalidOperationException>();
		await Assert.That(peers.Client.Shutdown(closure, out written)).IsEqualTo(TlsEngineStatus.Closed);
		await Assert.That(peers.Client.HasPendingOutput).IsFalse();
	}

	[Test]
	public async Task ShutdownOfAServerWithoutClientHello_WritesNothing()
	{
		using DtlsEngine server = ServerEngine();
		server.Handshake([], out _);

		await Assert.That(server.Shutdown(new byte[256], out int written)).IsEqualTo(TlsEngineStatus.Complete);
		await Assert.That(written).IsEqualTo(0);
	}

	[Test]
	[Covers("9846-4.2.2-1")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ShutdownOfAClientBeforeItsClientHelloWasDrained_WritesNothing_AndDropsTheClientHello(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptions());
		peers.Client.Handshake([], out _);
		bool queued = peers.Client.HasPendingOutput;

		TlsEngineStatus status = peers.Client.Shutdown(new byte[256], out int written);

		// The ClientHello waited in the engine, so the server has not heard of the client, whose first record must be its ClientHello (RFC 9846, Section 4.2.2): the handshake ends with no alert, and the ClientHello goes with it.
		await Assert.That(queued).IsTrue();
		await Assert.That(status).IsEqualTo(TlsEngineStatus.Complete);
		await Assert.That(written).IsEqualTo(0);
		await Assert.That(peers.Client.HasPendingOutput).IsFalse();
		await Assert.That(peers.Client.DequeueAlerts() ?? []).IsEmpty();
		await Assert.That(() => peers.Client.Handshake([], out _)).Throws<InvalidOperationException>();
	}

	[Test]
	[Covers("9846-4.2.2-1")]
	public async Task HandshakeWhoseFirstSendTheCallerCancels_SendsNothingMore(CancellationToken cancellationToken)
	{
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls13);
		(IDatagramTransport clientInner, IDatagramTransport serverInner) = ChannelDatagramTransport.CreatePair();
		RecordingTransport recording = new(clientInner);
		FailNextSendTransport failing = new(recording);
		using CancellationTokenSource caller = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
		await using DtlsTransport client = new(failing, clientContext);
		// The send of the ClientHello, which the session handed out, ends with the caller's cancellation before the datagram went out.
		failing.FailNextSend(new OperationCanceledException(caller.Token), caller.Cancel);

		Exception? error = await ProtocolTransports.CaptureAsync(client.HandshakeAsync(caller.Token));

		// No datagram of the client's went out, so the server has not heard of it: the handshake ends with no alert, rather than with user_canceled and close_notify as the client's first records.
		await Assert.That(error is OperationCanceledException canceled && canceled.CancellationToken == caller.Token).IsTrue();
		await Assert.That(recording.Sent).IsEmpty();
		GC.KeepAlive(serverInner);
	}

	[Test]
	[Covers("9846-6.1-3")]
	[Covers("9846-6.1-7")]
	[Arguments(TestProtocol.Tls12, GivingUp.Cancel)]
	[Arguments(TestProtocol.Tls13, GivingUp.Cancel)]
	[Arguments(TestProtocol.Dtls12, GivingUp.Cancel)]
	[Arguments(TestProtocol.Dtls13, GivingUp.Cancel)]
	[Arguments(TestProtocol.Tls12, GivingUp.DisposeAsync)]
	[Arguments(TestProtocol.Tls13, GivingUp.DisposeAsync)]
	[Arguments(TestProtocol.Dtls12, GivingUp.DisposeAsync)]
	[Arguments(TestProtocol.Dtls13, GivingUp.DisposeAsync)]
	[Arguments(TestProtocol.Tls13, GivingUp.Dispose)]
	[Arguments(TestProtocol.TlsPipe12, GivingUp.Cancel)]
	[Arguments(TestProtocol.TlsPipe13, GivingUp.Cancel)]
	[Arguments(TestProtocol.TlsPipe12, GivingUp.DisposeAsync)]
	[Arguments(TestProtocol.TlsPipe13, GivingUp.DisposeAsync)]
	public async Task HandshakeGivenUp_TellsThePeerAtOnce(TestProtocol protocol, GivingUp givingUp, CancellationToken cancellationToken)
	{
		using SemaphoreSlim release = new(0);
		TaskCompletionSource validating = new(TaskCreationOptions.RunContinuationsAsynchronously);
		await using ProtocolTransports transports = new(protocol, ValidatingUntilReleased(protocol, validating, release), ServerOptions(), ProtocolTransports.HandshakeDeadline(protocol, TimeSpan.FromSeconds(30)));
		List<TlsAlert> received = [];
		transports.Server.AlertReceived += (_, alert) => received.Add(alert);
		using CancellationTokenSource giveUp = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
		Task<Exception?> serverHandshake = ProtocolTransports.CaptureAsync(transports.Server.HandshakeAsync(cancellationToken));
		Task<Exception?> clientHandshake = ProtocolTransports.CaptureAsync(transports.Client.HandshakeAsync(giveUp.Token));
		try
		{
			// The client waits for its validator, with nothing to read, as a client that checks revocation online may.
			await validating.Task.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);
			await GiveUpAsync(transports.Client, givingUp, giveUp).WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);

			Exception? clientError = await clientHandshake.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);
			Exception? serverError = await serverHandshake.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);

			// RFC 9846, Section 6.1: the server learns of it from user_canceled and close_notify at once, rather than at its 30-second deadline in DTLS, or never in TLS, which has none.
			await Assert.That(clientError?.GetType()).IsEqualTo(givingUp is GivingUp.Cancel ? typeof(OperationCanceledException) : typeof(ObjectDisposedException));
			await Assert.That((serverError as TlsException)?.Alert).IsEqualTo(TlsAlertDescription.CloseNotify);
			await Assert.That(received).IsSequenceEqualTo([new TlsAlert(TlsAlertLevel.Warning, TlsAlertDescription.UserCanceled, true), new TlsAlert(TlsAlertLevel.Warning, TlsAlertDescription.CloseNotify, true)]);
		}
		finally
		{
			release.Release();
		}
	}

	[Test]
	[Arguments(TestProtocol.Tls12, GivingUp.Cancel, true)]
	[Arguments(TestProtocol.Tls13, GivingUp.Cancel, true)]
	[Arguments(TestProtocol.Tls13, GivingUp.Cancel, false)]
	[Arguments(TestProtocol.Tls12, GivingUp.DisposeAsync, true)]
	[Arguments(TestProtocol.Tls13, GivingUp.DisposeAsync, true)]
	[Arguments(TestProtocol.Tls13, GivingUp.DisposeAsync, false)]
	[Arguments(TestProtocol.Tls13, GivingUp.Dispose, true)]
	[Arguments(TestProtocol.Tls13, GivingUp.Dispose, false)]
	[Arguments(TestProtocol.Dtls13, GivingUp.Cancel, true)]
	[Arguments(TestProtocol.Dtls13, GivingUp.DisposeAsync, true)]
	[Arguments(TestProtocol.Dtls13, GivingUp.DisposeAsync, false)]
	[Arguments(TestProtocol.TlsPipe12, GivingUp.Cancel, true)]
	[Arguments(TestProtocol.TlsPipe13, GivingUp.Cancel, true)]
	[Arguments(TestProtocol.TlsPipe13, GivingUp.Cancel, false)]
	[Arguments(TestProtocol.TlsPipe12, GivingUp.DisposeAsync, true)]
	[Arguments(TestProtocol.TlsPipe13, GivingUp.DisposeAsync, true)]
	[Arguments(TestProtocol.TlsPipe13, GivingUp.DisposeAsync, false)]
	public async Task HandshakeGivenUpOverABrokenConnection_EndsAtOnceWithoutThrowing(TestProtocol protocol, GivingUp givingUp, bool hangs, CancellationToken cancellationToken)
	{
		using SemaphoreSlim release = new(0);
		TaskCompletionSource validating = new(TaskCreationOptions.RunContinuationsAsynchronously);
		// The clocks of DTLS stand still, so that the connection breaks under no send of the client's own timers, as that of the ACK of the server's flight, due as the validator starts, which would fail the handshake with what the inner transport throws before it is given up.
		DtlsEngineOptions? options = protocol.IsStream ? null : new DtlsEngineOptions { HandshakeTimeout = TimeSpan.FromSeconds(30), TimeProvider = new ManualTimeProvider() };
		await using ProtocolTransports transports = new(protocol, ValidatingUntilReleased(protocol, validating, release), ServerOptions(), options);
		using CancellationTokenSource giveUp = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
		Task<Exception?> serverHandshake = ProtocolTransports.CaptureAsync(transports.Server.HandshakeAsync(cancellationToken));
		Task<Exception?> clientHandshake = ProtocolTransports.CaptureAsync(transports.Client.HandshakeAsync(giveUp.Token));
		try
		{
			await validating.Task.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);
			// A TLS 1.3 client sends the dummy ChangeCipherSpec of middlebox compatibility mode while it validates (RFC 9846, Appendix E.4); a send of it that failed would fail the handshake before it is given up.
			if (protocol.IsStream && protocol.Versions is DtlsProtocols.Dtls13)
			{
				await ChangeCipherSpecSentAsync(transports.Client, cancellationToken).WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);
			}

			// The connection breaks under the client: its writes wait without end, as when the peer stopped reading, or fail.
			if (hangs)
			{
				transports.Client.HangSends();
			}
			else
			{
				transports.Client.FailSends();
			}

			long started = Stopwatch.GetTimestamp();
			await GiveUpAsync(transports.Client, givingUp, giveUp).WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);
			Exception? clientError = await clientHandshake.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);

			// The alerts are best effort: a write that hangs is given up within a second, one that fails is ignored, and disposing throws nothing.
			await Assert.That(Stopwatch.GetElapsedTime(started)).IsLessThan(TimeSpan.FromSeconds(5));
			await Assert.That(clientError?.GetType()).IsEqualTo(givingUp is GivingUp.Cancel ? typeof(OperationCanceledException) : typeof(ObjectDisposedException));
		}
		finally
		{
			release.Release();
			await transports.Server.DisposeAsync();
			await serverHandshake;
		}

		static async Task ChangeCipherSpecSentAsync(ProtocolTransport client, CancellationToken cancellationToken)
		{
			while (!Array.Exists(client.Sent, static write => write is [(byte)ContentType.ChangeCipherSpec, ..]))
			{
				await Task.Delay(10, cancellationToken);
			}
		}
	}

	[Test]
	[Covers("9846-6.1-7")]
	[Arguments(TestProtocol.Tls, GivingUp.Cancel)]
	[Arguments(TestProtocol.Tls, GivingUp.DisposeAsync)]
	[Arguments(TestProtocol.Dtls, GivingUp.Cancel)]
	[Arguments(TestProtocol.Dtls, GivingUp.DisposeAsync)]
	[Arguments(TestProtocol.TlsPipe, GivingUp.Cancel)]
	[Arguments(TestProtocol.TlsPipe, GivingUp.DisposeAsync)]
	public async Task ServerGivingUpBeforeAClientHello_SendsNothing(TestProtocol protocol, GivingUp givingUp, CancellationToken cancellationToken)
	{
		await using ProtocolTransports transports = new(protocol, ClientOptions(protocol), ServerOptions());
		using CancellationTokenSource giveUp = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
		Task<Exception?> serverHandshake = ProtocolTransports.CaptureAsync(transports.Server.HandshakeAsync(giveUp.Token));

		await GiveUpAsync(transports.Server, givingUp, giveUp).WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);
		Exception? serverError = await serverHandshake.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);

		// The client has heard nothing of the server, which has nothing to end, so its alerts would only start a stray handshake there.
		await Assert.That(serverError?.GetType()).IsEqualTo(givingUp is GivingUp.Cancel ? typeof(OperationCanceledException) : typeof(ObjectDisposedException));
		await Assert.That(transports.Server.Sent).IsEmpty();
	}

	/// <summary>How a test gives a handshake up.</summary>
	public enum GivingUp
	{
		/// <summary>Cancels the token of the handshake.</summary>
		Cancel,

		/// <summary>Disposes the transport or stream with DisposeAsync.</summary>
		DisposeAsync,

		/// <summary>Disposes the TlsStream with the blocking Dispose, on another thread.</summary>
		Dispose
	}

	private static Task GiveUpAsync(ProtocolTransport transport, GivingUp givingUp, CancellationTokenSource handshakeToken)
	{
		return givingUp switch
		{
			GivingUp.Cancel => handshakeToken.CancelAsync(),
			GivingUp.DisposeAsync => transport.DisposeAsync().AsTask(),
			_ => Task.Run(() => transport.GetConnection<TlsStream>().Dispose())
		};
	}

	/// <summary>Client options whose validator reports that it runs, then waits until <paramref name="release" /> is released before it trusts the server.</summary>
	private DtlsClientOptions ValidatingUntilReleased(TestProtocol protocol, TaskCompletionSource validating, SemaphoreSlim release)
	{
		DtlsClientOptions options = ClientOptions(protocol);
		options.CertificateValidator = new TestValidators.Wrapping(Trusting(Cert), (_, result) =>
		{
			validating.TrySetResult();
			release.Wait(TimeSpan.FromSeconds(30));
			return result;
		});
		return options;
	}

	[Test]
	[Covers("9846-6.1-7")]
	[Arguments(TestProtocol.Tls13, GivingUp.DisposeAsync, false, false)]
	[Arguments(TestProtocol.Tls13, GivingUp.DisposeAsync, false, true)]
	[Arguments(TestProtocol.Tls13, GivingUp.DisposeAsync, true, false)]
	[Arguments(TestProtocol.Tls13, GivingUp.DisposeAsync, true, true)]
	[Arguments(TestProtocol.Tls13, GivingUp.Dispose, false, false)]
	[Arguments(TestProtocol.Tls13, GivingUp.Dispose, false, true)]
	[Arguments(TestProtocol.Tls13, GivingUp.Dispose, true, false)]
	[Arguments(TestProtocol.Tls13, GivingUp.Dispose, true, true)]
	[Arguments(TestProtocol.Dtls13, GivingUp.DisposeAsync, false, false)]
	[Arguments(TestProtocol.Dtls13, GivingUp.DisposeAsync, true, false)]
	[Arguments(TestProtocol.TlsPipe13, GivingUp.DisposeAsync, false, false)]
	[Arguments(TestProtocol.TlsPipe13, GivingUp.DisposeAsync, false, true)]
	[Arguments(TestProtocol.TlsPipe13, GivingUp.DisposeAsync, true, false)]
	[Arguments(TestProtocol.TlsPipe13, GivingUp.DisposeAsync, true, true)]
	public async Task ClientCertificateNegotiationDisposed_ThrowsObjectDisposedException_AndDisposingSendsCloseNotify(TestProtocol protocol, GivingUp givingUp, bool duringValidation, bool leaveInnerStreamsOpen, CancellationToken cancellationToken)
	{
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		TestValidators.Stopping validator = new();
		DtlsServerOptions serverOptions = ServerOptionsTrusting(clientCertificate, required: false);
		if (duringValidation)
		{
			serverOptions.CertificateValidator = validator;
		}

		// The clocks of DTLS stand still, so that the next datagram that the server sends is the CertificateRequest, rather than one that a timer of the server sent first, such as its NewSessionTicket again, which the client, whose sends are lost, never acknowledges.
		DtlsEngineOptions? options = protocol.IsStream ? null : new DtlsEngineOptions { TimeProvider = new ManualTimeProvider() };
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, ClientOptionsWithCertificate(clientCertificate, protocol), serverOptions, cancellationToken, options, leaveInnerStreamsOpen);
		List<TlsAlert> sent = [];
		transports.Server.AlertSent += (_, alert) => sent.Add(alert);
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(10), cancellationToken);
		Task<int>? clientEnd = null;
		if (duringValidation)
		{
			// The client answers the CertificateRequest, a TLS client as it reads and a DTLS one in the background, and the server waits for its validator.
			clientEnd = transports.Client.ReceiveAsync(new byte[16], timeout.Token).AsTask();
		}
		else if (!protocol.IsStream)
		{
			// The server waits for an answer that is lost, as datagrams may be; a TLS client that does not read yet sends none.
			transports.Client.DropSends();
		}

		int sentBefore = transports.Server.Sent.Length;
		// The caller's token is never canceled: only disposing stops the negotiation.
		Task<Exception?> negotiation = ProtocolTransports.CaptureAsync(transports.Server.NegotiateClientCertificateAsync(cancellationToken));
		if (duringValidation)
		{
			await validator.Validating.WaitAsync(timeout.Token);
		}
		else
		{
			while (transports.Server.Sent.Length == sentBefore)
			{
				await Task.Delay(10, timeout.Token);
			}
		}

		await (givingUp is GivingUp.DisposeAsync ? transports.Server.DisposeAsync().AsTask() : Task.Run(() => transports.Server.GetConnection<TlsStream>().Dispose(), cancellationToken)).WaitAsync(timeout.Token);
		Exception? error = await negotiation.WaitAsync(TimeSpan.FromSeconds(5), cancellationToken);
		// A TLS client that reads only now answers the request, and then reads the server's close_notify.
		int end = await (clientEnd ?? transports.Client.ReceiveAsync(new byte[16], timeout.Token).AsTask()).WaitAsync(timeout.Token);

		// Disposing stops the negotiation where it waits, for the client's answer, which no read of a stream left open would otherwise stop, or for the validator, whose token is canceled; it reports the disposing of the transport or the stream, rather than of a gate that an operation in progress still held, and disposing sends its one close_notify (RFC 9846, Section 6.1), which the client reads as the end of the data.
		await Assert.That(error?.GetType()).IsEqualTo(typeof(ObjectDisposedException));
		await Assert.That((error as ObjectDisposedException)?.ObjectName).IsEqualTo((protocol.IsPipe ? typeof(TlsPipe) : protocol.IsStream ? typeof(TlsStream) : typeof(DtlsTransport)).FullName);
		await Assert.That(sent).IsSequenceEqualTo([new TlsAlert(TlsAlertLevel.Warning, TlsAlertDescription.CloseNotify, false)]);
		await Assert.That(end).IsEqualTo(-1);
		if (duringValidation)
		{
			await validator.Stopped.WaitAsync(timeout.Token);
		}
	}

	[Test]
	[NotInParallel]
	public async Task ClientCertificateNegotiationDisposed_LeavesNoExceptionUnobserved(CancellationToken cancellationToken)
	{
		(Exception? error, Exception[] unobserved) = await UnobservedAsync(() => NegotiateAndDisposeAsync(cancellationToken), static exception => exception is ObjectDisposedException disposed && disposed.ObjectName == typeof(DtlsTransport).FullName);

		// The inbound pump that disposing stops ends the negotiation after its caller stopped waiting for it: the caller has the exception already, and no task is left with one that only the finalizer thread would report.
		await Assert.That(error?.GetType()).IsEqualTo(typeof(ObjectDisposedException));
		await Assert.That(unobserved).IsEmpty();
	}

	/// <summary>
	/// Runs <paramref name="run" />, then has the finalizers of the tasks that nothing refers to any longer report the exceptions that no one observed; returns what <paramref name="run" /> returned, and those of the exceptions that <paramref name="match" /> takes.
	/// </summary>
	internal static async Task<(Exception? Error, Exception[] Unobserved)> UnobservedAsync(Func<Task<Exception?>> run, Func<Exception, bool> match)
	{
		ConcurrentQueue<Exception> unobserved = [];
		void Collect(object? sender, UnobservedTaskExceptionEventArgs arguments)
		{
			foreach (Exception exception in arguments.Exception.InnerExceptions)
			{
				if (match(exception))
				{
					unobserved.Enqueue(exception);
				}
			}
		}

		TaskScheduler.UnobservedTaskException += Collect;
		try
		{
			Exception? error = await run();
			for (int i = 0; i < 3; i++)
			{
				GC.Collect();
				GC.WaitForPendingFinalizers();
			}

			return (error, [.. unobserved]);
		}
		finally
		{
			TaskScheduler.UnobservedTaskException -= Collect;
		}
	}

	/// <summary>Disposes a DTLS server while its client certificate negotiation waits for the client's answer, and returns what the negotiation throws.</summary>
	private async Task<Exception?> NegotiateAndDisposeAsync(CancellationToken cancellationToken)
	{
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(TestProtocol.Dtls13, ClientOptionsWithCertificate(clientCertificate, TestProtocol.Dtls13), ServerOptionsTrusting(clientCertificate, required: false), cancellationToken);
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(10), cancellationToken);
		// The server waits for an answer that is lost.
		transports.Client.DropSends();
		int sentBefore = transports.Server.Sent.Length;
		Task<Exception?> negotiation = ProtocolTransports.CaptureAsync(transports.Server.NegotiateClientCertificateAsync(cancellationToken));
		while (transports.Server.Sent.Length == sentBefore)
		{
			await Task.Delay(10, timeout.Token);
		}

		await transports.Server.DisposeAsync().AsTask().WaitAsync(timeout.Token);
		return await negotiation.WaitAsync(TimeSpan.FromSeconds(5), cancellationToken);
	}

	[Test]
	[Arguments(false, GivingUp.DisposeAsync, false)]
	[Arguments(false, GivingUp.DisposeAsync, true)]
	[Arguments(false, GivingUp.Dispose, false)]
	[Arguments(false, GivingUp.Dispose, true)]
	[Arguments(true, GivingUp.DisposeAsync, true)]
	[Arguments(true, GivingUp.Dispose, false)]
	public async Task TlsStreamOperationDisposed_ThrowsObjectDisposedExceptionForTheStream(bool write, GivingUp givingUp, bool leaveInnerStreamOpen, CancellationToken cancellationToken)
	{
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(TestProtocol.Tls13, ClientOptions(TestProtocol.Tls13), ServerOptions(), cancellationToken, leaveInnerStreamsOpen: leaveInnerStreamOpen);
		TlsStream server = transports.Server.GetConnection<TlsStream>();
		Task operation;
		if (write)
		{
			// A write of the caller's token that waits for the inner stream, as over a connection whose peer stopped reading.
			transports.Server.HangSends();
			operation = server.WriteAsync("ping"u8.ToArray(), cancellationToken).AsTask();
		}
		else
		{
			// A read without a token, which waits for the inner stream, as one that waits for the next request does.
			operation = server.ReadAsync(new byte[16], CancellationToken.None).AsTask();
		}

		await (givingUp is GivingUp.DisposeAsync ? server.DisposeAsync().AsTask() : Task.Run(server.Dispose, cancellationToken)).WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);
		Exception? error = await ProtocolTransports.CaptureAsync(operation).WaitAsync(TimeSpan.FromSeconds(5), cancellationToken);

		// Disposing stops the operation in progress, also over an inner stream left open, and it reports the disposing of the stream, rather than of the gate that it held, or the failure of the inner stream that disposing closed.
		await Assert.That(error?.GetType()).IsEqualTo(typeof(ObjectDisposedException));
		await Assert.That((error as ObjectDisposedException)?.ObjectName).IsEqualTo(typeof(TlsStream).FullName);
	}

	[Test]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.TlsPipe13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ObjectDisposedException_NamesTheTypeInFull_WhetherDisposingEndedTheCallOrCameBeforeIt(TestProtocol protocol, CancellationToken cancellationToken)
	{
		await using ProtocolTransports transports = new(protocol, ClientOptions(protocol), ServerOptions());
		await transports.HandshakeAsync(cancellationToken);
		// A receive that waits for data that does not come, which disposing ends, and one made once the transport is disposed.
		Task<int> receiving = transports.Server.ReceiveAsync(new byte[16], cancellationToken).AsTask();
		await transports.Server.DisposeAsync();
		Exception? ended = await ProtocolTransports.CaptureAsync(receiving).WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);
		Exception? after = await ProtocolTransports.CaptureAsync(transports.Server.ReceiveAsync(new byte[16], cancellationToken));
		string? name = (protocol.IsPipe ? typeof(TlsPipe) : protocol.IsStream ? typeof(TlsStream) : typeof(DtlsTransport)).FullName;

		// Both name the type in full, as ObjectDisposedException.ThrowIf does, rather than the one by its full name and the other by its name alone.
		await Assert.That(ended?.GetType()).IsEqualTo(typeof(ObjectDisposedException));
		await Assert.That(after?.GetType()).IsEqualTo(typeof(ObjectDisposedException));
		await Assert.That((ended as ObjectDisposedException)?.ObjectName).IsEqualTo(name);
		await Assert.That((after as ObjectDisposedException)?.ObjectName).IsEqualTo(name);
	}

	[Test]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.TlsPipe12)]
	[Arguments(TestProtocol.TlsPipe13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task CallsOnTheSession_ThrowObjectDisposedExceptionForTheTransportFromTheStartOfDisposing(TestProtocol protocol, CancellationToken cancellationToken)
	{
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, ClientOptions(protocol), ServerOptions(), cancellationToken);
		ProtocolTransport server = transports.Server;
		Task<Exception?[]>? whileDisposing = null;
		// The close_notify that disposing sends is observed once disposing began, before the session is released; the calls run outside the lock that the observer runs under.
		server.AlertSent += (_, alert) =>
		{
			if (alert.Description is TlsAlertDescription.CloseNotify)
			{
				whileDisposing ??= Task.Run(() => CallsOnTheSession(server));
			}
		};
		await server.DisposeAsync();
		Exception?[] calledWhileDisposing = await (whileDisposing ?? throw new InvalidOperationException("No close_notify was sent."));
		Exception?[] afterDisposing = CallsOnTheSession(server);
		string? name = (protocol.IsPipe ? typeof(TlsPipe) : protocol.IsStream ? typeof(TlsStream) : typeof(DtlsTransport)).FullName;

		// The exporter and UpdateKeys throw an ObjectDisposedException for the transport from the start of disposing, rather than reach the session until it is released, and throw one for the engine after.
		await Assert.That(calledWhileDisposing).All(error => error is ObjectDisposedException disposed && disposed.ObjectName == name);
		await Assert.That(afterDisposing).All(error => error is ObjectDisposedException disposed && disposed.ObjectName == name);

		static Exception?[] CallsOnTheSession(ProtocolTransport transport)
		{
			byte[] destination = new byte[16];
			return
			[
				ProtocolTransports.Capture(() => transport.ExportKeyingMaterial("EXPERIMENTAL test"u8, destination)),
				ProtocolTransports.Capture(() => transport.ExportKeyingMaterial("EXPERIMENTAL test"u8, "context"u8, destination)),
				ProtocolTransports.Capture(transport.CompleteKeyingMaterialExport),
				ProtocolTransports.Capture(() => transport.UpdateKeys(requestPeerUpdate: false))
			];
		}
	}

	[Test]
	[Covers("6347-4.2.7-1")]
	[Covers("9147-5.10-1")]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task FailedHandshake_AnswersTheRepeatedRecordWithItsAlertAgain_AndIsNotTriedAgain(DtlsProtocols protocol, CancellationToken cancellationToken)
	{
		(DtlsConfiguration clientContext, DtlsConfiguration serverContext) = MismatchedApplicationProtocols(protocol);
		using (clientContext)
		using (serverContext)
		{
			// The server's clock moves only when the test says, so that the end of its reading, three retransmission timeouts after the failure, stays ahead however slow the machine.
			ManualTimeProvider time = new();
			(IDatagramTransport clientInner, IDatagramTransport serverInner) = ChannelDatagramTransport.CreatePair();
			await using DtlsTransport server = new(serverInner, serverContext, new DtlsEngineOptions { TimeProvider = time });
			Task<Exception?> serverHandshake = ProtocolTransports.CaptureAsync(server.HandshakeAsync(cancellationToken));
			using DtlsEngine client = new(clientContext);
			List<byte[]> offending = await FailAgainstAsync(client, clientInner, cancellationToken);
			await Assert.That(await serverHandshake).IsTypeOf<TlsException>();

			// RFC 9147, Section 5.10: the peer that missed the alert repeats its flight, and gets the alert again; the session sends it at most once per 100 ms.
			time.Advance(TimeSpan.FromMilliseconds(150));
			foreach (byte[] datagram in offending)
			{
				await clientInner.SendAsync(datagram, cancellationToken);
			}

			await Assert.That(IsPlaintextAlert(await ReceiveAsync(clientInner, cancellationToken), TlsAlertDescription.NoApplicationProtocol)).IsTrue();
			// The transport takes no second attempt, whose reads would compete with those that answer the peer with the alert again.
			await Assert.That(async () => await server.HandshakeAsync(cancellationToken)).Throws<InvalidOperationException>();
		}
	}

	[Test]
	[Covers("6347-4.2.7-1")]
	[Covers("9147-5.10-1")]
	public async Task HandshakeThatFailsAsAPauseIsResolved_AnswersTheRepeatedFlightWithItsAlertAgain(CancellationToken cancellationToken)
	{
		// The validator rejects the server's certificate, in a call of its own, during which the client's session pauses and its inbound pump waits.
		DtlsClientOptions clientOptions = ClientOptions(DtlsProtocols.Dtls12);
		clientOptions.CertificateValidator = new TestValidators.Delegating(static _ => CertificateValidationResult.Invalid(CertificateValidationError.Unspecified, "Rejected by the test."));
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(clientOptions);
		using DtlsEngine server = ServerEngine(DtlsProtocols.Dtls12);
		// The client's clock moves only when the test says, so that the end of its reading, three retransmission timeouts after the failure, stays ahead however slow the machine.
		ManualTimeProvider time = new();
		(IDatagramTransport clientInner, IDatagramTransport serverInner) = ChannelDatagramTransport.CreatePair();
		await using DtlsTransport client = new(clientInner, clientContext, new DtlsEngineOptions { TimeProvider = time });
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(30), cancellationToken);
		Task<Exception?> handshake = ProtocolTransports.CaptureAsync(client.HandshakeAsync(timeout.Token));

		// The server answers the client's flights until the client's alert comes.
		List<byte[]> lastFlight = [];
		byte[] alert;
		while (true)
		{
			byte[] fromClient = await ReceiveAsync(serverInner, timeout.Token);
			if (fromClient[0] == (byte)ContentType.Alert)
			{
				alert = fromClient;
				break;
			}

			server.Handshake(fromClient, out _);
			if (server.HasPendingOutput)
			{
				lastFlight = SessionPump.Drain(server);
				foreach (byte[] datagram in lastFlight)
				{
					await serverInner.SendAsync(datagram, timeout.Token);
				}
			}
		}

		Exception? failure = await handshake;

		// RFC 9147, Section 5.10: the server missed the alert and repeats its flight, past the 100 ms that the alert waits between copies, and gets the alert again.
		time.Advance(TimeSpan.FromMilliseconds(150));
		foreach (byte[] datagram in lastFlight)
		{
			await serverInner.SendAsync(datagram, timeout.Token);
		}

		byte[]? again = null;
		Exception? unanswered = await ProtocolTransports.CaptureAsync(Task.Run(async () => again = await ReceiveAsync(serverInner, timeout.Token, TimeSpan.FromSeconds(5)), timeout.Token));

		TlsAlertDescription description = (TlsAlertDescription)alert[^1];
		await Assert.That(failure).IsTypeOf<System.Security.Authentication.AuthenticationException>();
		await Assert.That(IsPlaintextAlert(alert, description)).IsTrue();
		await Assert.That(unanswered).IsNull();
		await Assert.That(again is not null && IsPlaintextAlert(again, description)).IsTrue();
	}

	[Test]
	[Covers("5246-7.2.1-1")]
	[Covers("5246-7.2.1-C1")]
	public async Task CloseNotifyInTheDatagramThatCompletesTheHandshake_EndsTheData_AndIsAnsweredOverDtls12(CancellationToken cancellationToken)
	{
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(20), cancellationToken);
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls12);
		using DtlsConfiguration serverContext = ServerContext(DtlsProtocols.Dtls12);
		(IDatagramTransport clientInner, IDatagramTransport serverInner) = ChannelDatagramTransport.CreatePair();
		// The client's clock does not move, so that it sends no flight again, however late the server answers on a busy machine: the first datagram that the server receives after its last flight is then the client's answer to its close_notify, rather than a flight that the client sent again meanwhile.
		await using DtlsTransport client = new(clientInner, clientContext, new DtlsEngineOptions { TimeProvider = new ManualTimeProvider() });
		Task handshake = client.HandshakeAsync(timeout.Token).AsTask();
		using DtlsEngine server = new(serverContext);
		// The server answers the client's flights, and sends close_notify in the datagram of its last one, after its Finished.
		while (!server.IsHandshakeComplete)
		{
			byte[] fromClient = await ReceiveAsync(serverInner, timeout.Token);
			server.Handshake(fromClient, out _);
			List<byte[]> flight = SessionPump.Drain(server);
			if (server.IsHandshakeComplete)
			{
				byte[] closeNotify = new byte[256];
				server.Shutdown(closeNotify, out int written);
				flight[^1] = [.. flight[^1], .. closeNotify.AsSpan(0, written)];
			}

			foreach (byte[] datagram in flight)
			{
				await serverInner.SendAsync(datagram, timeout.Token);
			}
		}

		await handshake.WaitAsync(timeout.Token);
		_ = server.DequeueAlerts();
		int end = await client.ReceiveAsync(new byte[16], timeout.Token);
		byte[] answer = await ReceiveAsync(serverInner, timeout.Token);
		byte[] message = new byte[DtlsEngine.MaxPlaintextRecordSize];
		server.Read(answer, message, out _, out _);
		List<TlsAlert> received = server.DequeueAlerts() ?? [];

		// What follows the Finished in its datagram belongs to the inbound pump, which ends the data at the close_notify and, in DTLS 1.2, answers it with its own (RFC 5246, Section 7.2.1).
		await Assert.That(end).IsEqualTo(-1);
		await Assert.That(received).IsSequenceEqualTo([new TlsAlert(TlsAlertLevel.Warning, TlsAlertDescription.CloseNotify, true)]);
	}

	[Test]
	[Covers("9147-5.10-4")]
	[Covers("9846-6.1-9")]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task MessageThatThePeersCloseNotifyOvertook_IsDropped_AndTheReadingEndsWhenNothingBeforeTheCloseNotifyCanCome(DtlsProtocols protocol, CancellationToken cancellationToken)
	{
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(20), cancellationToken);
		ManualTimeProvider time = new();
		CapturingLoggerProvider log = new();
		using ILoggerFactory loggerFactory = log.CreateFactory();
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.LoggerFactory = loggerFactory;
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(clientOptions);
		using DtlsConfiguration serverContext = ServerContext();
		ReorderingTransport? serverSide = null;
		(DtlsTransport client, DtlsTransport server) = await ConnectAsync(clientContext, serverContext, timeout.Token, new DtlsEngineOptions { TimeProvider = time }, wrapServer: inner => serverSide = new ReorderingTransport(inner));
		await using (client)
		await using (server)
		{
			ReorderingTransport toClient = serverSide ?? throw new InvalidOperationException("No server transport.");
			// A message, and the server's close_notify, which overtakes it on the way.
			toClient.HoldNextSend();
			await server.SendAsync("late"u8.ToArray(), timeout.Token);
			await server.ShutdownAsync(timeout.Token);
			int end = await client.ReceiveAsync(new byte[16], timeout.Token);
			bool readingOn = false;
			bool dropped = false;
			bool readingOnAtTheDeadline = false;
			if (protocol is DtlsProtocols.Dtls13)
			{
				// The clock stands still, so the reading goes on whenever the test looks.
				readingOn = !client.IsReadingStopped;
				await toClient.ReleaseAsync(timeout.Token);
				// The message comes before the close_notify by its record number, so the client reads it (RFC 9147, Section 5.10), which ended the data.
				dropped = await WaitForAsync(() => log.WithId(113).Count is 1, timeout.Token);
				long? until = null;
				client.WithSession(session => until = session.Core.ClosureReadDeadline);
				long deadline = until ?? throw new InvalidOperationException("The client reads nothing after the close_notify.");
				// The client's own timers run first, each once armed, as that of the ACK of the server's NewSessionTicket, until its reading waits for its end.
				bool armed = false;
				TimeSpan reading = TimeSpan.Zero;
				for (int attempt = 0; attempt < 10 && !armed; ++attempt)
				{
					reading = time.GetElapsedTime(time.GetTimestamp(), deadline);
					TimeSpan next = TimeSpan.Zero;
					if (!await WaitForAsync(() => time.IsArmedFor(next = NextTimeout(client) is { } due && due < reading ? due : reading), timeout.Token))
					{
						break;
					}

					armed = next == reading;
					if (!armed)
					{
						time.Advance(next);
					}
				}

				time.Advance(reading - TimeSpan.FromTicks(1));
				readingOnAtTheDeadline = armed && !client.IsReadingStopped;
				time.Advance(TimeSpan.FromTicks(1));
			}

			bool ended = await WaitForAsync(() => client.IsReadingStopped, timeout.Token);
			int after = await client.ReceiveAsync(new byte[16], timeout.Token);

			// The close_notify ends the data at once (RFC 9846, Section 6.1), and what reordering delivers after it cannot follow the end that ReceiveAsync may have returned: the message is dropped, as the network may drop it.
			// A DTLS 1.3 client reads on for what the server numbered before its close_notify, which may ask for an answer, for three retransmission timeouts, and ends its reading then; one of DTLS 1.2, which answered with its own close_notify, can answer nothing, and ends it at once.
			await Assert.That(end).IsEqualTo(-1);
			await Assert.That(readingOn).IsEqualTo(protocol is DtlsProtocols.Dtls13);
			await Assert.That(dropped).IsEqualTo(protocol is DtlsProtocols.Dtls13);
			await Assert.That(readingOnAtTheDeadline).IsEqualTo(protocol is DtlsProtocols.Dtls13);
			await Assert.That(ended).IsTrue();
			await Assert.That(after).IsEqualTo(-1);
		}
	}

	[Test]
	public async Task HandshakeThatFailedWithoutAnAlert_IsNotTriedAgain(CancellationToken cancellationToken)
	{
		using DtlsConfiguration serverContext = ServerContext();
		(_, IDatagramTransport serverSide) = ChannelDatagramTransport.CreatePair();
		EndableTransport serverInner = new(serverSide);
		await using DtlsTransport server = new(serverInner, serverContext);
		serverInner.End();
		await Assert.That(async () => await server.HandshakeAsync(cancellationToken)).Throws<IOException>();

		// The end of the transport failed the handshake, and the session with it, so it is not taken up again.
		await Assert.That(async () => await server.HandshakeAsync(cancellationToken)).Throws<InvalidOperationException>();
	}

	[Test]
	[Covers("9147-5.10-1")]
	public async Task FailedHandshake_StopsAnsweringAfterThreeRetransmissionTimeouts(CancellationToken cancellationToken)
	{
		(DtlsConfiguration clientContext, DtlsConfiguration serverContext) = MismatchedApplicationProtocols(DtlsProtocols.Dtls12);
		using (clientContext)
		using (serverContext)
		{
			// The server's clock moves only when the test says: the round trip that the server measures from its HelloVerifyRequest to the ClientHello that answers it is none, so its timer keeps the 100 ms it began with, which a round trip that the load slows down would raise.
			ManualTimeProvider time = new();
			(IDatagramTransport clientInner, IDatagramTransport serverInner) = ChannelDatagramTransport.CreatePair();
			await using DtlsTransport server = new(serverInner, serverContext, new DtlsEngineOptions { InitialRetransmissionTimeout = TimeSpan.FromMilliseconds(100), TimeProvider = time });
			Task<Exception?> serverHandshake = ProtocolTransports.CaptureAsync(server.HandshakeAsync(cancellationToken));
			using DtlsEngine client = new(clientContext);
			List<byte[]> offending = await FailAgainstAsync(client, clientInner, cancellationToken);
			await serverHandshake;
			long? deadline = null;
			server.WithSession(session => deadline = session.Core.AlertResendDeadline);
			TimeSpan reading = time.GetElapsedTime(time.GetTimestamp(), deadline ?? throw new InvalidOperationException("The server keeps no alert to send again."));

			// For three 100 ms timeouts after failure, a retransmitted flight triggers the alert again, after which the transport stops reading.
			time.Advance(reading - TimeSpan.FromTicks(1));
			await SendAllAsync(clientInner, offending, cancellationToken);
			byte[] answer = await ReceiveAsync(clientInner, cancellationToken);
			time.Advance(TimeSpan.FromTicks(1));
			await SendAllAsync(clientInner, offending, cancellationToken);
			Exception? after = await ProtocolTransports.CaptureAsync(ReceiveAsync(clientInner, cancellationToken, TimeSpan.FromMilliseconds(500)));

			await Assert.That(reading).IsEqualTo(TimeSpan.FromMilliseconds(300));
			await Assert.That(IsPlaintextAlert(answer, TlsAlertDescription.NoApplicationProtocol)).IsTrue();
			await Assert.That(after).IsTypeOf<TimeoutException>();
		}
	}

	[Test]
	[Covers("9147-5.10-1")]
	public async Task FailedHandshake_WhoseClockMovesBetweenTwoReadingsOfIt_AnswersAsLongAsItsDeadlineIsAhead(CancellationToken cancellationToken)
	{
		(DtlsConfiguration clientContext, DtlsConfiguration serverContext) = MismatchedApplicationProtocols(DtlsProtocols.Dtls12);
		using (clientContext)
		using (serverContext)
		{
			ManualTimeProvider time = new();
			(IDatagramTransport clientInner, IDatagramTransport serverInner) = ChannelDatagramTransport.CreatePair();
			await using DtlsTransport server = new(serverInner, serverContext, new DtlsEngineOptions { TimeProvider = time });
			Task<Exception?> serverHandshake = ProtocolTransports.CaptureAsync(server.HandshakeAsync(cancellationToken));
			using DtlsEngine client = new(clientContext);
			List<byte[]> offending = await FailAgainstAsync(client, clientInner, cancellationToken);
			await serverHandshake;
			long? deadline = null;
			server.WithSession(session => deadline = session.Core.AlertResendDeadline);
			TimeSpan reading = time.GetElapsedTime(time.GetTimestamp(), deadline ?? throw new InvalidOperationException("The server keeps no alert to send again."));
			// The reading answers the flight sent again, and the clock then moves by half the reading right after the reading next reads it, as when another thread moves the clock as the reading takes its time: its deadline is still a tenth of the reading ahead.
			int answered = 0;
			server.OnAlertSent(_ =>
			{
				if (Interlocked.Increment(ref answered) is 1)
				{
					time.AdvanceAfterNextRead(reading / 2);
				}
			});
			time.Advance(reading * 0.4);
			await SendAllAsync(clientInner, offending, cancellationToken);
			byte[] first = await ReceiveAsync(clientInner, cancellationToken);
			await SendAllAsync(clientInner, offending, cancellationToken);
			Task<byte[]> second = ReceiveAsync(clientInner, cancellationToken);
			Exception? unanswered = await ProtocolTransports.CaptureAsync(second);

			// The reading decides from one reading of the clock at a time, rather than take the time it was taken at and the time left from two, which can find as much time gone as it has left and take its deadline as passed.
			await Assert.That(IsPlaintextAlert(first, TlsAlertDescription.NoApplicationProtocol)).IsTrue();
			await Assert.That(unanswered).IsNull();
			await Assert.That(IsPlaintextAlert(await second, TlsAlertDescription.NoApplicationProtocol)).IsTrue();
		}
	}

	private static async Task SendAllAsync(IDatagramTransport inner, List<byte[]> datagrams, CancellationToken cancellationToken)
	{
		foreach (byte[] datagram in datagrams)
		{
			await inner.SendAsync(datagram, cancellationToken);
		}
	}

	[Test]
	[Covers("9147-5.10-1")]
	public async Task FailedHandshake_AnswersNoDatagramThatTheReceiveTakesAfterTheDeadline_BeforeTheTimerEndsIt(CancellationToken cancellationToken)
	{
		(DtlsConfiguration clientContext, DtlsConfiguration serverContext) = MismatchedApplicationProtocols(DtlsProtocols.Dtls12);
		using (clientContext)
		using (serverContext)
		{
			using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(20), cancellationToken);
			ManualTimeProvider time = new();
			(IDatagramTransport clientInner, IDatagramTransport serverInner) = ChannelDatagramTransport.CreatePair();
			DeafReceiveTransport inner = new(serverInner);
			await using DtlsTransport server = new(inner, serverContext, new DtlsEngineOptions { TimeProvider = time });
			try
			{
				Task<Exception?> serverHandshake = ProtocolTransports.CaptureAsync(server.HandshakeAsync(timeout.Token));
				using DtlsEngine client = new(clientContext);
				List<byte[]> offending = await FailAgainstAsync(client, clientInner, timeout.Token);
				await serverHandshake;

				// The server reads on after the failure, in a receive that the timer of its deadline is to end.
				// The clock moves past the deadline, and the timer's cancellation, which runs in the background, has not reached the receive, as on a busy thread pool, when the client's flight comes again.
				await inner.WaitForReceiveAsync(timeout.Token);
				time.Advance(TimeSpan.FromMinutes(1));
				foreach (byte[] datagram in offending)
				{
					await clientInner.SendAsync(datagram, timeout.Token);
				}

				// The deadline, not the cancellation of its timer, ends the reading: the receive took the flight after it, and nothing answers it.
				await Assert.That(async () => await ReceiveAsync(clientInner, timeout.Token, TimeSpan.FromMilliseconds(500))).Throws<TimeoutException>();
			}
			finally
			{
				// A receive that a failure leaves waiting ends, so that disposing does not wait for it.
				inner.Hear();
			}
		}
	}

	/// <summary>
	/// Passes the receives on without their token, as a transport that a cancellation reaches only once a datagram came, until <see cref="Hear" /> ends those that wait; tells when a receive waits.
	/// </summary>
	private sealed class DeafReceiveTransport(IDatagramTransport inner) : IDatagramTransport
	{
		private readonly CancellationTokenSource _heard = new();
		private TaskCompletionSource _waiting = new(TaskCreationOptions.RunContinuationsAsynchronously);
		private int _receivesWaiting;

		public async Task WaitForReceiveAsync(CancellationToken cancellationToken)
		{
			while (true)
			{
				Task waiting = Volatile.Read(ref _waiting).Task;
				if (Volatile.Read(ref _receivesWaiting) is not 0)
				{
					return;
				}

				await waiting.WaitAsync(cancellationToken);
			}
		}

		/// <summary>Ends the receives that wait, and those to come.</summary>
		public void Hear()
		{
			_heard.Cancel();
		}

		public async ValueTask<int> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
		{
			Interlocked.Increment(ref _receivesWaiting);
			Interlocked.Exchange(ref _waiting, new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously)).TrySetResult();
			try
			{
				return await inner.ReceiveAsync(buffer, _heard.Token);
			}
			finally
			{
				Interlocked.Decrement(ref _receivesWaiting);
			}
		}

		public ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken = default)
		{
			return inner.SendAsync(datagram, cancellationToken);
		}
	}

	[Test]
	public async Task FailedHandshake_SendsNoAlertToAClientThatStartsOver(CancellationToken cancellationToken)
	{
		(DtlsConfiguration clientContext, DtlsConfiguration serverContext) = MismatchedApplicationProtocols(DtlsProtocols.Dtls12);
		using (clientContext)
		using (serverContext)
		{
			(IDatagramTransport clientInner, IDatagramTransport serverInner) = ChannelDatagramTransport.CreatePair();
			await using DtlsTransport server = new(serverInner, serverContext);
			Task<Exception?> serverHandshake = ProtocolTransports.CaptureAsync(server.HandshakeAsync(cancellationToken));
			using DtlsEngine client = new(clientContext);
			await FailAgainstAsync(client, clientInner, cancellationToken);
			await serverHandshake;

			// A new ClientHello, with another random, belongs to a new association (RFC 9147, Section 5.11), which the alert must not end.
			await Task.Delay(150, cancellationToken);
			using DtlsEngine restarted = new(clientContext);
			restarted.Handshake([], out _);
			foreach (byte[] datagram in SessionPump.Drain(restarted))
			{
				await clientInner.SendAsync(datagram, cancellationToken);
			}

			await Assert.That(async () => await ReceiveAsync(clientInner, cancellationToken, TimeSpan.FromMilliseconds(500))).Throws<TimeoutException>();
		}
	}

	[Test]
	public async Task DisposedTransport_LeavesTheCallersTransportAlone(CancellationToken cancellationToken)
	{
		(DtlsConfiguration clientContext, DtlsConfiguration serverContext) = MismatchedApplicationProtocols(DtlsProtocols.Dtls12);
		using (clientContext)
		using (serverContext)
		{
			(IDatagramTransport clientInner, IDatagramTransport serverInner) = ChannelDatagramTransport.CreatePair();
			DtlsTransport server = new(serverInner, serverContext);
			Task<Exception?> serverHandshake = ProtocolTransports.CaptureAsync(server.HandshakeAsync(cancellationToken));
			using DtlsEngine client = new(clientContext);
			List<byte[]> offending = await FailAgainstAsync(client, clientInner, cancellationToken);
			await serverHandshake;

			await server.DisposeAsync();
			await clientInner.SendAsync(offending[0], cancellationToken);
			await Task.Delay(200, cancellationToken);

			// The failed transport stopped reading at DisposeAsync, so the datagram waits for the caller.
			byte[] buffer = new byte[DatagramPath.MaxDatagramSize];
			int length = await serverInner.ReceiveAsync(buffer, cancellationToken).AsTask().WaitAsync(TimeSpan.FromSeconds(1), cancellationToken);
			await Assert.That(buffer.AsMemory(0, length)).IsSequenceEqualTo(offending[0]);
		}
	}

	[Test]
	[Covers("9147-9-9")]
	[Covers("9147-11-8")]
	public async Task UseNewPeerConnectionId_SendsWhatItQueuesWithTheNewConnectionId(CancellationToken cancellationToken)
	{
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(20), cancellationToken);
		ManualTimeProvider time = new();
		await using ManualServer connection = await ManualServer.ConnectAsync(ClientOptions(DtlsProtocols.Dtls13), ServerOptions(), time, connectionIds: true, timeout.Token);
		DtlsTransport server = connection.Server;
		await connection.WaitUntilAsync(() => SpareCount(server) is 2, "The client gave the server no spares.", timeout.Token);
		byte[] before = [];
		server.WithSession(session => before = session.PeerConnectionId.ToArray());
		int sentBefore = connection.Inner.Sent;

		// The application reports that the local path changed, though no address here does: the server takes a spare before it sends on the new path.
		// Its clock stands still, so it sends nothing on its own meanwhile, and what the client answers it acknowledges only on that clock.
		bool switched = server.UseNewPeerConnectionId();
		await connection.WaitUntilAsync(() => connection.Inner.Sent > sentBefore, "The server sent no request for another spare.", timeout.Token);
		byte[] after = [];
		server.WithSession(session => after = session.PeerConnectionId.ToArray());
		IEnumerable<byte[]> sent = connection.Inner.Datagrams.Skip(sentBefore);

		// 9147-9-9 and 9147-11-8: the request for another spare that the switch brings, which the call sends, is the first datagram on the new path, and carries the new connection ID rather than the one that the old path showed.
		await Assert.That(switched).IsTrue();
		await Assert.That(after.AsSpan().SequenceEqual(before)).IsFalse();
		await Assert.That(sent).IsNotEmpty();
		await Assert.That(sent).All(datagram => DtlsEngine.TryGetConnectionId(datagram, after.Length, out ReadOnlySpan<byte> id) && id.SequenceEqual(after));
	}

	[Test]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task ConnectionInfo_OfConnectionIds_IsPublishedAnewOnASwitch_AndTheOneBeforeStaysAsItWas(DtlsProtocols protocol, CancellationToken cancellationToken)
	{
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(20), cancellationToken);
		await using ManualServer connection = await ManualServer.ConnectAsync(ClientOptions(protocol), ServerOptions(), new ManualTimeProvider(), connectionIds: true, timeout.Token);
		await using ManualServer without = await ManualServer.ConnectAsync(ClientOptions(protocol), ServerOptions(), new ManualTimeProvider(), connectionIds: false, timeout.Token);
		DtlsTransport server = connection.Server;
		DtlsConnectionInfo before = server.Info;

		// Each end receives the connection ID that it gave, C1C2C3C4 for the client and 51525354 for the server, and writes the one that its peer gave.
		await Assert.That(Convert.ToHexString(before.LocalConnectionId.Span)).IsEqualTo("51525354");
		await Assert.That(Convert.ToHexString(before.PeerConnectionId.Span)).IsEqualTo("C1C2C3C4");
		await Assert.That(Convert.ToHexString(connection.Client.Info.LocalConnectionId.Span)).IsEqualTo("C1C2C3C4");
		await Assert.That(Convert.ToHexString(connection.Client.Info.PeerConnectionId.Span)).IsEqualTo("51525354");
		await Assert.That(without.Server.Info.LocalConnectionId.Length + without.Server.Info.PeerConnectionId.Length).IsEqualTo(0);
		if (protocol is DtlsProtocols.Dtls13)
		{
			await connection.WaitUntilAsync(() => SpareCount(server) is 2, "The client gave the server no spares.", timeout.Token);
			await Assert.That(server.UseNewPeerConnectionId()).IsTrue();
			DtlsConnectionInfo after = server.Info;

			// The switch publishes a new snapshot, in which the server writes a spare of the client's and receives the connection ID that it gave, while the one before keeps the connection ID that was written then.
			await Assert.That(after).IsNotSameReferenceAs(before);
			await Assert.That(Convert.ToHexString(after.PeerConnectionId.Span)).IsNotEqualTo("C1C2C3C4");
			await Assert.That(after.PeerConnectionId.Length).IsEqualTo(4);
			await Assert.That(Convert.ToHexString(after.LocalConnectionId.Span)).IsEqualTo("51525354");
			await Assert.That(after.CipherSuite).IsEqualTo(before.CipherSuite);
			await Assert.That(Convert.ToHexString(before.PeerConnectionId.Span)).IsEqualTo("C1C2C3C4");
		}
	}

	[Test]
	[Arguments(FailingOperation.Send)]
	[Arguments(FailingOperation.Shutdown)]
	[Arguments(FailingOperation.NegotiateClientCertificate)]
	[Arguments(FailingOperation.UseNewPeerConnectionId)]
	[Arguments(FailingOperation.UpdateKeys)]
	public async Task OperationThatFailsTheSession_EndsAWaitingReceiveWithTheFailure_ThoughThePeerSendsNothingMore(FailingOperation operation, CancellationToken cancellationToken)
	{
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(20), cancellationToken);
		ManualTimeProvider time = new();
		DtlsServerOptions serverOptions = ServerOptions(DtlsProtocols.Dtls13);
		serverOptions.CertificateValidator = Trusting(Cert);
		await using ManualServer connection = await ManualServer.ConnectAsync(ClientOptionsWithCertificate(Cert, DtlsProtocols.Dtls13), serverOptions, time, connectionIds: operation is FailingOperation.UseNewPeerConnectionId, timeout.Token);
		DtlsTransport server = connection.Server;
		bool spares = operation is not FailingOperation.UseNewPeerConnectionId || await WaitForAsync(() => SpareCount(server) is 2, timeout.Token);
		// The server's write keys have sealed all the records they may but the one kept for an alert, or that one too before close_notify.
		// Its clock stands still, so its inbound pump sends nothing on its own and waits for input with no timer that comes, and the client, which cannot read a record that far ahead of those it read, has nothing more to say.
		server.WithSession(session =>
		{
			RecordProtection keys = ApplicationWriteKeys(session);
			keys.NextSequence = keys.SequenceLimit - (operation is FailingOperation.Shutdown ? 0UL : 1UL);
		});
		Task<int> receive = server.ReceiveAsync(new byte[16], timeout.Token).AsTask();

		Exception? error = operation switch
		{
			FailingOperation.Send => await ProtocolTransports.CaptureAsync(server.SendAsync("ping"u8.ToArray(), timeout.Token)),
			FailingOperation.Shutdown => await ProtocolTransports.CaptureAsync(server.ShutdownAsync(timeout.Token)),
			FailingOperation.NegotiateClientCertificate => await ProtocolTransports.CaptureAsync(server.NegotiateClientCertificateAsync(timeout.Token)),
			FailingOperation.UseNewPeerConnectionId => ProtocolTransports.Capture(() => server.UseNewPeerConnectionId()),
			_ => ProtocolTransports.Capture(() => server.UpdateKeys())
		};
		Exception? received = await ProtocolTransports.CaptureAsync(receive.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken));
		Exception? sentAfter = await ProtocolTransports.CaptureAsync(server.SendAsync("after"u8.ToArray(), timeout.Token));

		// The operation fails the session, which ends the connection: the receive that waits throws the session's failure at once, rather than wait for a datagram that the peer need not send, and the sends throw it too, as after a failure that the inbound pump met.
		await Assert.That(spares).IsTrue();
		await Assert.That((error as TlsException)?.Error).IsEqualTo(TlsError.KeyUsageLimitReached);
		await Assert.That((received as TlsException)?.Error).IsEqualTo(TlsError.KeyUsageLimitReached);
		await Assert.That((sentAfter as TlsException)?.Error).IsEqualTo(TlsError.KeyUsageLimitReached);
	}

	[Test]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ReceiveWhoseBufferMemoryThrows_ThrowsThatAsItIs_AndLeavesTheMessageForTheNextCall(TestProtocol protocol, CancellationToken cancellationToken)
	{
		// The clocks stand still, so that neither side sends anything of its own accord.
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, ClientOptions(protocol), ServerOptions(), cancellationToken, new DtlsEngineOptions { TimeProvider = new ManualTimeProvider() });
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(10), cancellationToken);
		DtlsTransport server = transports.Server.GetConnection<DtlsTransport>();
		await transports.Client.SendAsync("ping"u8.ToArray(), timeout.Token);
		bool queued = await WaitForAsync(() => server.QueuedMessageCount is 1, timeout.Token);
		// The buffer of the receive, memory of a MemoryManager of the application's, throws as the transport reads its span.
		ObjectDisposedException thrown = new("The buffer of the application's is gone.");
		ThrowingMemory memory = new(thrown);

		Exception? error = await ProtocolTransports.CaptureAsync(server.ReceiveAsync(memory.Writable(16), timeout.Token));

		// What the memory threw goes out as it is, before the call took the message, which stays for the next call, as for a buffer too short for it.
		await Assert.That(queued).IsTrue();
		await Assert.That(error).IsSameReferenceAs(thrown);
		await Assert.That(server.QueuedMessageCount).IsEqualTo(1);
		byte[] buffer = new byte[16];
		int length = await server.ReceiveAsync(buffer, timeout.Token);
		await Assert.That(Encoding.UTF8.GetString(buffer, 0, length)).IsEqualTo("ping");
	}

	/// <summary>An operation of the application that fails the session when the write keys are used up.</summary>
	public enum FailingOperation
	{
		Send,
		Shutdown,
		NegotiateClientCertificate,
		UseNewPeerConnectionId,
		UpdateKeys
	}

	[Test]
	[Arguments(false)]
	[Arguments(true)]
	public async Task DisposeAsync_EndsTheSendThatTheInnerTransportHoldsUp_BeforeItReturns(bool shutdown, CancellationToken cancellationToken)
	{
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls12);
		using DtlsConfiguration serverContext = ServerContext();
		HoldingSendTransport? held = null;
		// The clocks stand still, so that the send that the inner transport holds is the application's, rather than one that a timer of the client sent before it.
		(DtlsTransport client, DtlsTransport server) = await ConnectAsync(clientContext, serverContext, cancellationToken, new DtlsEngineOptions { TimeProvider = new ManualTimeProvider() }, wrapClient: inner => held = new HoldingSendTransport(inner));
		await using (server)
		{
			HoldingSendTransport inner = held ?? throw new InvalidOperationException("No inner transport.");
			// The clock of the closing bounds moves only as the test moves it, so that disposing waits for the send to end, however late a busy machine ends it.
			ManualTimeProvider closing = new();
			client.ClosingClock = closing;
			// An application's send, whose token is never canceled, waits for an inner transport that takes nothing, as one whose buffers stay full.
			inner.HoldNextSend();
			Task<Exception?> sending = ProtocolTransports.CaptureAsync(shutdown ? client.ShutdownAsync() : client.SendAsync("held"u8.ToArray()));
			await inner.Held.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);
			Task disposing = client.DisposeAsync().AsTask();
			// Disposing waits for its close_notify, which the held send keeps from going out, until the bound of that wait passed.
			await closing.WaitUntilArmedAsync(Connection.ClosingTimeout, cancellationToken);
			closing.Advance(Connection.ClosingTimeout);
			await disposing.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);
			int inProgress = inner.InProgress;
			int calls = inner.Calls;
			Exception? error = await sending.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);

			// The caller's own transport is not touched after DisposeAsync: disposing stops the send where it waits and returns once it let go of the inner transport, and the send throws as the operations that disposing ends do.
			await Assert.That(inProgress).IsEqualTo(0);
			await Assert.That(inner.Calls).IsEqualTo(calls);
			await Assert.That(error).IsTypeOf<ObjectDisposedException>();
		}
	}

	/// <summary>How a client that lost its state starts over.</summary>
	public enum StartingOver
	{
		/// <summary>As any client starts.</summary>
		Plainly,

		/// <summary>With ClientHellos whose first fragment is too short to carry the random, so that no fragment shows that the ClientHello is not the association's.</summary>
		WithAFirstFragmentTooShortForTheRandom,

		/// <summary>
		/// Without its tickets, whose binders the padding would break, and with ClientHellos of the most that the server reassembles, as much as one record of 2^14 bytes holds whole (RFC 6347, Section 4.1), which span datagrams.
		/// </summary>
		WithTheLargestClientHelloReassembled
	}

	[Test]
	[Covers("6347-4.2.8-1")]
	[Covers("9147-5.5-3")]
	[Covers("9147-5.11-1")]
	[MatrixDataSource]
	public async Task ClientStartingOver_EndsTheAssociationOnceItProvesReachable([Matrix(DtlsProtocols.Dtls12, DtlsProtocols.Dtls13)] DtlsProtocols protocol, [Matrix(StartingOver.Plainly, StartingOver.WithAFirstFragmentTooShortForTheRandom, StartingOver.WithTheLargestClientHelloReassembled)] StartingOver startingOver, CancellationToken cancellationToken)
	{
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		if (startingOver is StartingOver.WithAFirstFragmentTooShortForTheRandom && protocol is DtlsProtocols.Dtls13)
		{
			// A key share that the server takes, so that each ClientHello leaves the client whole, to be split.
			clientOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.X25519];
		}

		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(clientOptions);
		using DtlsConfiguration? withoutTickets = startingOver is StartingOver.WithTheLargestClientHelloReassembled ? ClientContext(protocol) : null;
		using DtlsConfiguration serverContext = ServerContext();
		(IDatagramTransport clientInner, IDatagramTransport serverInner) = ChannelDatagramTransport.CreatePair();
		MutableTransport lost = new(clientInner);
		DtlsTransport first = new(lost, clientContext);
		await using DtlsTransport server = new(serverInner, serverContext);
		await Task.WhenAll(first.HandshakeAsync(cancellationToken).AsTask(), server.HandshakeAsync(cancellationToken).AsTask());
		// The client that starts over reads the channel the first one read, so a message each way leaves nothing there that the server sent the first client, such as a resent last flight of DTLS 1.2, which would break the new handshake as a datagram of the old association.
		await AssertRoundTripAsync(first, server, cancellationToken);
		// The client loses its state without a word and starts over on the same transport (RFC 9147, Section 5.11).
		lost.Muted = true;
		await first.DisposeAsync();
		await using DtlsTransport second = new(startingOver is StartingOver.WithAFirstFragmentTooShortForTheRandom ? new ShortFirstFragmentTransport(clientInner) : clientInner, withoutTickets ?? clientContext);
		if (startingOver is StartingOver.WithTheLargestClientHelloReassembled)
		{
			second.WithSession(static session => session.Core.OutgoingMessageFilter = PadClientHello);
		}

		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(10), cancellationToken);
		Task restart = second.HandshakeAsync(timeout.Token).AsTask();

		// The old association ends once the cookie exchange shows the client reachable.
		// The fragments too short for the random go to reassembly alone, as a candidate, as the association's handshake is over, and the whole ClientHello shows another random; the server reassembles the largest ClientHello whole (RFC 9147, Section 5.5).
		TlsException? replaced = await Assert.That(async () => await server.ReceiveAsync(new byte[16], timeout.Token)).Throws<TlsException>();
		await Assert.That(replaced?.Error).IsEqualTo(TlsError.AssociationReplaced);
		// Every operation of the old association says so, rather than that the connection closed.
		Exception?[] calls =
		[
			await ProtocolTransports.CaptureAsync(server.SendAsync("stale"u8.ToArray(), timeout.Token)),
			await ProtocolTransports.CaptureAsync(server.ShutdownAsync(timeout.Token)),
			ProtocolTransports.Capture(() => server.UseNewPeerConnectionId()),
			ProtocolTransports.Capture(() => server.UpdateKeys()),
			await ProtocolTransports.CaptureAsync(server.NegotiateClientCertificateAsync(timeout.Token))
		];
		await Assert.That(calls).All(static call => call is TlsException { Error: TlsError.AssociationReplaced });

		// A transport of its own takes no new association, as DtlsListener does: the client's handshake goes unanswered.
		await second.DisposeAsync();
		_ = await ProtocolTransports.CaptureAsync(restart);
	}

	[Test]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task ReceivedPlaintext_GoesBackToThePoolCleared(DtlsProtocols protocol, CancellationToken cancellationToken)
	{
		const int sent = 300;
		using DtlsConfiguration clientContext = ClientContext(protocol);
		using DtlsConfiguration serverContext = ServerContext();
		(IDatagramTransport clientInner, IDatagramTransport serverInner) = ChannelDatagramTransport.CreatePair();
		CheckingPool pool = new();
		await using DtlsTransport client = new(clientInner, clientContext);
		DtlsTransport server = new(serverInner, serverContext) { PlaintextPool = pool };
		bool full;
		await using (server)
		{
			await Task.WhenAll(client.HandshakeAsync(cancellationToken).AsTask(), server.HandshakeAsync(cancellationToken).AsTask());
			// More messages than the server's queue holds: the inbound pump drops those beyond, the application reads a few, and disposing finds the rest.
			for (int index = 0; index < sent; ++index)
			{
				await client.SendAsync(Encoding.ASCII.GetBytes($"secret {index}"), cancellationToken);
			}

			full = await WaitForAsync(() => server.QueuedMessageCount is 256 && pool.Returned >= sent - 256, cancellationToken);
			byte[] buffer = new byte[64];
			for (int index = 0; index < 3; ++index)
			{
				await server.ReceiveAsync(buffer, cancellationToken);
			}
		}

		// Every buffer of plaintext goes back to the pool, which the whole process shares, with nothing of what the session decrypted into it: neither the messages read, dropped or left at disposing, nor the records of the peer's that were no application data, which it decrypts there too.
		await Assert.That(full).IsTrue();
		await Assert.That(pool.Returned).IsEqualTo(pool.Rented);
		await Assert.That(pool.ReturnedDirty).IsEqualTo(0);
	}

	[Test]
	[Covers("9147-5.11-1")]
	[Covers("9147-5.11-2")]
	[Arguments(true)]
	[Arguments(false)]
	public async Task SpoofedClientHello_LeavesTheAssociationAlone(bool cookieRequired, CancellationToken cancellationToken)
	{
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls12);
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.CookieRequired = cookieRequired;
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(serverOptions);
		(IDatagramTransport clientInner, IDatagramTransport serverInner) = ChannelDatagramTransport.CreatePair();
		await using DtlsTransport client = new(clientInner, clientContext);
		await using DtlsTransport server = new(serverInner, serverContext);
		await Task.WhenAll(client.HandshakeAsync(cancellationToken).AsTask(), server.HandshakeAsync(cancellationToken).AsTask());

		// Someone who can send from the client's address but not receive there: the cookie exchange never completes, even where the server does not ask for cookies, as CookieRequired = false trusts the transport to have checked the address, not each datagram.
		using DtlsEngine spoofer = new(clientContext);
		spoofer.Handshake([], out _);
		foreach (byte[] datagram in SessionPump.Drain(spoofer))
		{
			await clientInner.SendAsync(datagram, cancellationToken);
		}

		await Task.Delay(200, cancellationToken);
		await AssertRoundTripAsync(client, server, cancellationToken);
	}

	[Test]
	[Covers("9147-5.11-2")]
	public async Task ClientHellosFasterThanTheTransportSends_HaveOneStatelessAnswerWaitAtATime_AndLeaveTheAssociation(CancellationToken cancellationToken)
	{
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls12);
		using DtlsConfiguration serverContext = ServerContext();
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(30), cancellationToken);
		IDatagramTransport? toServer = null;
		HoldingSendTransport? serverSide = null;
		RecordingTransport? serverSent = null;
		// The clocks stand still, so that no timer has the server send anything of its own meanwhile.
		(DtlsTransport client, DtlsTransport server) = await ConnectAsync(clientContext, serverContext, timeout.Token, new DtlsEngineOptions { TimeProvider = new ManualTimeProvider() }, wrapClient: inner => toServer = inner, wrapServer: inner => serverSide = new HoldingSendTransport(serverSent = new RecordingTransport(inner)));
		await using (client)
		await using (server)
		{
			IDatagramTransport inject = toServer ?? throw new InvalidOperationException("No client transport.");
			HoldingSendTransport held = serverSide ?? throw new InvalidOperationException("No server transport.");
			RecordingTransport sent = serverSent ?? throw new InvalidOperationException("No server transport.");
			// The server's transport takes nothing for a while, as one that paces its sends does.
			held.HoldSends();
			int sentBefore = sent.Sent.Length;
			int receivesBefore = held.Receives;

			// ClientHellos of new associations from the client's address, each with a random of its own (record header 13, handshake header 12, client_version 2), as anyone who sends from there may send them.
			using DtlsEngine hello = ClientEngine(DtlsProtocols.Dtls12);
			hello.Handshake([], out _);
			byte[] clientHello = await Assert.That(SessionPump.Drain(hello)).HasSingleItem() ?? [];
			const int count = 200;
			for (int i = 0; i < count; ++i)
			{
				byte[] copy = (byte[])clientHello.Clone();
				RandomNumberGenerator.Fill(copy.AsSpan(27, 32));
				await inject.SendAsync(copy, timeout.Token);
			}

			// Starting the next receive confirms the previous datagram was consumed.
			bool taken = await WaitForAsync(() => held.Receives >= receivesBefore + count, timeout.Token, attempts: 500);
			held.ReleaseSends();
			await AssertRoundTripAsync(client, server, timeout.Token);
			int answers = sent.Sent.Skip(sentBefore).Count(static datagram => datagram is [(byte)ContentType.Handshake, _, _, _, _, _, _, _, _, _, _, _, _, (byte)HandshakeType.HelloVerifyRequest, ..]);

			// The answer that the held send took, and one that waited behind it; the rest were dropped, as the network may drop them, and the association goes on.
			await Assert.That(taken).IsTrue();
			await Assert.That(answers).IsBetween(1, 2);
		}
	}

	[Test]
	[Covers("9147-5.11-2")]
	[Arguments(true, false)]
	[Arguments(true, true)]
	[Arguments(false, false)]
	[Arguments(false, true)]
	public async Task NewClientHelloWhoseReassemblyTheClockFails_LeavesTheAssociation_AndIsWarnedOfAsTheClocksFirstFailure(bool carriesTheRandom, bool objectDisposed, CancellationToken cancellationToken)
	{
		CapturingLoggerProvider log = new();
		using ILoggerFactory loggerFactory = log.CreateFactory();
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.LoggerFactory = loggerFactory;
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls12);
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(serverOptions);
		(IDatagramTransport clientInner, IDatagramTransport serverInner) = ChannelDatagramTransport.CreatePair();
		// The clocks stand still, so that no timer of either side fires, and the server reads its clock for the datagrams that come alone.
		FailingClock time = new();
		NotifyingReceiveTransport serverWire = new(serverInner);
		await using DtlsTransport client = new(clientInner, clientContext, new DtlsEngineOptions { TimeProvider = new ManualTimeProvider() });
		await using DtlsTransport server = new(serverWire, serverContext, new DtlsEngineOptions { TimeProvider = time });
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(15), cancellationToken);
		await Task.WhenAll(client.HandshakeAsync(timeout.Token).AsTask(), server.HandshakeAsync(timeout.Token).AsTask());
		await AssertRoundTripAsync(client, server, timeout.Token);

		// The first fragment of a ClientHello of another random, as from a client that starts over, or one too short to carry the random, comes twice, and the clock throws as the reassembly reads it for each, the first reading of the server's once its inbound pump took the datagram: an exception of the clock's own, or an ObjectDisposedException, as of a clock whose source of time the application disposed, though the configuration is not.
		Exception[] thrown = objectDisposed ? [new ObjectDisposedException("The source of time"), new ObjectDisposedException("The source of time")] : [new ClockFailure(), new ClockFailure()];
		foreach (Exception failure in thrown)
		{
			byte[] fragment = FirstClientHelloFragment(carriesTheRandom ? 64 : 16);
			serverWire.Received = datagram =>
			{
				if (datagram.Span.SequenceEqual(fragment))
				{
					serverWire.Received = null;
					time.BeforeNextReading = () => throw failure;
				}
			};
			int before = log.WithId(NewClientHelloCheckFailed).Count;
			await clientInner.SendAsync(fragment, timeout.Token);
			await WaitForAsync(() => log.WithId(NewClientHelloCheckFailed).Count > before, timeout.Token);
		}

		List<LogEntry> failures = log.WithId(NewClientHelloCheckFailed);

		// 9147-5.11-2: what the clock threw fails the check of the datagram alone, which no cookie proved, so that the association goes on, as for a ClientHello without a valid cookie; the transport warns of the clock's first failure, as a DtlsListener does, and logs the next at Debug, as anyone on the path may send such datagrams.
		await AssertRoundTripAsync(client, server, timeout.Token);
		await Assert.That(failures.Select(static entry => entry.Level)).IsSequenceEqualTo([LogLevel.Warning, LogLevel.Debug]);
		await Assert.That(failures[0].Exception).IsSameReferenceAs(thrown[0]);
		await Assert.That(failures[1].Exception).IsSameReferenceAs(thrown[1]);
	}

	[Test]
	[Covers("9147-5.11-2")]
	public async Task NewClientHelloOnceTheConfigurationIsDisposed_IsDroppedWithoutAWord_AndLeavesTheAssociation(CancellationToken cancellationToken)
	{
		CapturingLoggerProvider log = new();
		using ILoggerFactory loggerFactory = log.CreateFactory();
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.LoggerFactory = loggerFactory;
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls12);
		DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(serverOptions);
		(IDatagramTransport clientInner, IDatagramTransport serverInner) = ChannelDatagramTransport.CreatePair();
		await using DtlsTransport client = new(clientInner, clientContext);
		await using DtlsTransport server = new(serverInner, serverContext);
		await Task.WhenAll(client.HandshakeAsync(cancellationToken).AsTask(), server.HandshakeAsync(cancellationToken).AsTask());
		// The application disposes the configuration, which the transport outlives, as its session does.
		serverContext.Dispose();

		// A ClientHello of another random, as from a client that starts over, comes before a message of the client's, which the server takes after it.
		using DtlsEngine spoofer = new(clientContext);
		spoofer.Handshake([], out _);
		foreach (byte[] datagram in SessionPump.Drain(spoofer))
		{
			await clientInner.SendAsync(datagram, cancellationToken);
		}

		await AssertRoundTripAsync(client, server, cancellationToken);

		// The disposed configuration starts no new association, which the check tells as it reads the configuration: the datagram is lost like any other, with nothing to log, as the application's disposal is no failure of the application's code.
		await Assert.That(log.WithId(NewClientHelloCheckFailed)).IsEmpty();
	}

	[Test]
	[Arguments(16)]
	[Arguments(64)]
	public async Task ClientHelloFragmentAfterTheAnswerToANegotiation_LeavesTheNegotiationToComplete(int fragmentLength, CancellationToken cancellationToken)
	{
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(10), cancellationToken);
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(ClientOptionsWithCertificate(Cert, DtlsProtocols.Dtls13));
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(ServerOptionsTrusting(Cert, required: false));
		TrailingTransport? clientSide = null;
		// The clocks stand still, so that the client sends nothing after its answer.
		(DtlsTransport client, DtlsTransport server) = await ConnectAsync(clientContext, serverContext, timeout.Token, new DtlsEngineOptions { TimeProvider = new ManualTimeProvider() }, wrapClient: inner => clientSide = new TrailingTransport(inner));
		await using (client)
		await using (server)
		{
			// Too short to carry the random, or with the random of another association.
			(clientSide ?? throw new InvalidOperationException("No client transport.")).Trailer = FirstClientHelloFragment(fragmentLength);
			await server.NegotiateClientCertificateAsync(timeout.Token);

			// Only a whole datagram may start a new association (RFC 9147, Section 4): what the validation of the answer left of its datagram goes to the session, which then completes the negotiation.
			await Assert.That(server.ConnectionInfo?.RemoteCertificate?.Thumbprint).IsEqualTo(Cert.Thumbprint);
		}
	}

	/// <summary>Sends each datagram with <see cref="Trailer" /> after it.</summary>
	private sealed class TrailingTransport(IDatagramTransport inner) : IDatagramTransport
	{
		public byte[] Trailer
		{
			get => Volatile.Read(ref field);
			set => Volatile.Write(ref field, value);
		} = [];

		public ValueTask<int> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
		{
			return inner.ReceiveAsync(buffer, cancellationToken);
		}

		public ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken = default)
		{
			return inner.SendAsync((byte[])[.. datagram.Span, .. Trailer], cancellationToken);
		}
	}

	/// <summary>The event of a check of a datagram that may start a new association, which the application's code failed (event 114).</summary>
	private const int NewClientHelloCheckFailed = 114;

	/// <summary>
	/// A datagram of one unprotected record that holds the first <paramref name="fragmentLength" /> bytes of a ClientHello of 200 bytes, whose random, which follows the legacy_version, is a new one where the fragment is long enough to carry it, as the first fragment of a ClientHello that starts over.
	/// </summary>
	private static byte[] FirstClientHelloFragment(int fragmentLength)
	{
		byte[] datagram = new byte[RecordProtection.Dtls12HeaderSize + HandshakeMessage.HeaderSize + fragmentLength];
		RecordProtection.WriteDtls12Header(datagram, ContentType.Handshake, ProtocolVersion.Dtls12, 0, HandshakeMessage.HeaderSize + fragmentLength);
		HandshakeMessage.WriteHeader(datagram.AsSpan(RecordProtection.Dtls12HeaderSize), HandshakeType.ClientHello, 200, 0, 0, fragmentLength);
		Span<byte> body = datagram.AsSpan(RecordProtection.Dtls12HeaderSize + HandshakeMessage.HeaderSize);
		BinaryPrimitives.WriteUInt16BigEndian(body, ProtocolVersion.Dtls12);
		RandomNumberGenerator.Fill(body.Slice(2));
		return datagram;
	}

	/// <summary>Runs <see cref="Received" /> on each datagram that a receive takes, before the receive returns it.</summary>
	private sealed class NotifyingReceiveTransport(IDatagramTransport inner) : IDatagramTransport
	{
		public Action<ReadOnlyMemory<byte>>? Received
		{
			get => Volatile.Read(ref field);
			set => Volatile.Write(ref field, value);
		}

		public async ValueTask<int> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
		{
			int received = await inner.ReceiveAsync(buffer, cancellationToken);
			if (received >= 0)
			{
				Received?.Invoke(buffer.Slice(0, received));
			}

			return received;
		}

		public ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken = default)
		{
			return inner.SendAsync(datagram, cancellationToken);
		}
	}

	[Test]
	[Covers("9147-5.11-1")]
	[Arguments(true)]
	[Arguments(false)]
	public async Task RepeatedClientHelloOuters_LeaveAnAssociationThatAcceptedEchAlone(bool cookiesBoundToAnAddress, CancellationToken cancellationToken)
	{
		// The association begins with the ClientHelloInner that the ClientHelloOuter carries, whose random is not the one the ClientHelloOuter sends.
		TlsEncryptedClientHelloKey key = TlsEncryptedClientHelloKey.Generate("public.example", 7, maximumNameLength: 32);
		using TlsEncryptedClientHelloKeyRing keys = new([key]);
		DtlsClientOptions clientOptions = ClientOptions(DtlsProtocols.Dtls13);
		clientOptions.EncryptedClientHelloConfigList = TlsEncryptedClientHelloKey.CreateConfigList([key]);
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.EncryptedClientHelloKeys = keys;
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(clientOptions);
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(serverOptions);
		(IDatagramTransport clientInner, IDatagramTransport serverInner) = ChannelDatagramTransport.CreatePair();
		RecordingTransport clientSends = new(clientInner);
		RecordingTransport serverSends = new(serverInner);
		// A server given the client's address binds its cookies to it, those of the stateless exchange that a new association goes through included.
		DtlsEngineOptions serverEngineOptions = new() { RemoteAddress = cookiesBoundToAnAddress ? new IPEndPoint(IPAddress.Loopback, 50001).Serialize() : null };
		await using DtlsTransport client = new(clientSends, clientContext);
		await using DtlsTransport server = new(serverSends, serverContext, serverEngineOptions);
		await Task.WhenAll(client.HandshakeAsync(cancellationToken).AsTask(), server.HandshakeAsync(cancellationToken).AsTask());
		byte[][] clientHellos = [.. clientSends.Sent.Where(static datagram => ClientHelloVerifier.TryReadFragment(datagram, out _, out _))];
		int sentBefore = serverSends.Sent.Length;

		// The ClientHelloOuters come again, as from a network that duplicates datagrams or an attacker who replays them, while the cookie of the second one is valid.
		foreach (byte[] clientHello in clientHellos)
		{
			await clientInner.SendAsync(clientHello, cancellationToken);
		}

		await AssertRoundTripAsync(client, server, cancellationToken);

		// RFC 9147, Section 5.11: only a ClientHello with another random than the one the association began with starts a new association, and the random is the one sent, the ClientHelloOuter's, which the repeats share.
		// So the server neither answers them statelessly nor ends the association.
		await Assert.That(server.Info.IsEncryptedClientHelloAccepted).IsTrue();
		await Assert.That(clientHellos.Length).IsGreaterThanOrEqualTo(2);
		await Assert.That(serverSends.Sent.Skip(sentBefore).Count(static datagram => datagram[0] is (byte)ContentType.Handshake or (byte)ContentType.Alert)).IsEqualTo(0);
	}

	[Test]
	[Covers("6347-4.1.1.1-8")]
	[Covers("9147-4.4-10")]
	[Timeout(30_000)]
	[Arguments("127.0.0.1", true)]
	[Arguments("::1", true)]
	[Arguments("::", true)]
	[Arguments("127.0.0.1", false)]
	public async Task DontFragment_IsSetOnTheSocketsTheLibraryCreates_OnlyWhenAskedFor(string listenAddress, bool dontFragment, CancellationToken cancellationToken)
	{
		using DtlsConfiguration serverContext = ServerContext();
		using DtlsConfiguration clientContext = ClientContext();
		DtlsEngineOptions? options = dontFragment ? new() { DontFragment = true } : null;
		IPAddress address = IPAddress.Parse(listenAddress);
		await using DtlsListener listener = DtlsListener.Listen(new IPEndPoint(address, 0), serverContext, options is null ? null : new DtlsListenerOptions { EngineOptions = options });
		IPAddress loopback = address.AddressFamily is AddressFamily.InterNetworkV6 ? IPAddress.IPv6Loopback : IPAddress.Loopback;
		await using DtlsTransport client = await DtlsTransport.ConnectAsync(new IPEndPoint(loopback, listener.LocalEndPoint.Port), clientContext, options, cancellationToken);
		await using DtlsTransport server = await listener.AcceptAsync(cancellationToken);

		// RFC 9147, Section 4.4: the upper layer can keep IP from fragmenting datagrams, so that a larger DatagramMtu probes the path.
		await Assert.That(IsDontFragmentSet(listener.Socket)).IsEqualTo(dontFragment);
		await Assert.That(IsDontFragmentSet(client.Path.OwnedSocket ?? throw new InvalidOperationException("No socket."))).IsEqualTo(dontFragment);
	}

	[Test]
	[Covers("6347-4.1.1.1-2")]
	[Covers("6347-4.1.1.1-C1")]
	[Covers("9147-4.4-2")]
	[Timeout(30_000)]
	public async Task PathMtu_ComesFromTheIPLayer(CancellationToken cancellationToken)
	{
		using DtlsConfiguration serverContext = ServerContext();
		using DtlsConfiguration clientContext = ClientContext();
		await using DtlsListener listener = DtlsListener.Listen(new IPEndPoint(IPAddress.IPv6Any, 0), serverContext);
		await using DtlsTransport client = await DtlsTransport.ConnectAsync(new IPEndPoint(IPAddress.Loopback, listener.LocalEndPoint.Port), clientContext, cancellationToken: cancellationToken);
		await using DtlsTransport server = await listener.AcceptAsync(cancellationToken);
		using Socket probe = new(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
		await probe.ConnectAsync(IPAddress.Loopback, 9, cancellationToken);
		byte[] expected = new byte[4];
		if (OperatingSystem.IsWindows() || OperatingSystem.IsLinux())
		{
			// IP_MTU.
			probe.GetRawSocketOption(0, OperatingSystem.IsWindows() ? 73 : 14, expected);
		}

		// RFC 9147, Section 4.4: the upper layer can obtain the PMTU estimate of the IP layer, here that of the loopback route, through the client's connected socket and through the listener's shared dual-mode socket for an IPv4 client.
		bool supported = OperatingSystem.IsWindows() || OperatingSystem.IsLinux();
		await Assert.That(client.TryGetPathMtu(out int clientMtu)).IsEqualTo(supported);
		await Assert.That(server.TryGetPathMtu(out int serverMtu)).IsEqualTo(supported);
		await Assert.That(clientMtu).IsEqualTo(supported ? BitConverter.ToInt32(expected) : 0);
		await Assert.That(serverMtu).IsEqualTo(clientMtu);
		(DtlsTransport inMemory, DtlsTransport other) = await ConnectAsync(clientContext, serverContext, cancellationToken);
		await using (inMemory)
		await using (other)
		{
			await Assert.That(inMemory.TryGetPathMtu(out _)).IsFalse();
		}
	}

	[Test]
	[Covers("6347-4.1.1.1-6")]
	public async Task PortUnreachable_ExplainsAHandshakeThatTimesOut(CancellationToken cancellationToken)
	{
		using DtlsConfiguration clientContext = ClientContext();
		(IDatagramTransport clientInner, _) = ChannelDatagramTransport.CreatePair();
		TestPath inner = new(clientInner);
		// The path reports the error itself, as a real closed port may draw no ICMP report under load.
		inner.FailNextReceives(SocketError.ConnectionReset);
		ManualTimeProvider time = new();
		DtlsEngineOptions options = new() { TimeProvider = time };
		await using DtlsTransport client = new(inner, clientContext, options);
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(10), cancellationToken);
		Task handshake = client.HandshakeAsync(timeout.Token).AsTask();
		_ = await ChannelCalls.ReadAsync(client.NetworkErrors, timeout.Token);
		time.Advance(options.HandshakeTimeout);

		// RFC 6347, Section 4.1.1.1: the record layer informs the upper layer of what ICMP reported.
		TlsException? error = await Assert.That(async () => await handshake).Throws<TlsException>();
		await Assert.That(error?.Error).IsEqualTo(TlsError.HandshakeTimeout);
		await Assert.That((error?.InnerException as SocketException)?.SocketErrorCode).IsEqualTo(SocketError.ConnectionReset);
	}

	/// <summary>
	/// A loopback port from 10000 to 19999 that no socket is bound to, which ICMP answers, below the default ephemeral ports of every platform (from 32768 on Linux, from 49152 on Windows and macOS), so no socket that a test running alongside binds to port 0 takes it while the test sends there.
	/// A port that the system assigned would be free to go to the listener of another test, which then answered.
	/// </summary>
	private static IPEndPoint ClosedPortBelowTheEphemeralPorts()
	{
		for (int attempt = 0; ; ++attempt)
		{
			try
			{
				using Socket placeholder = new(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
				placeholder.Bind(new IPEndPoint(IPAddress.Loopback, Random.Shared.Next(10000, 20000)));
				return (IPEndPoint)(placeholder.LocalEndPoint ?? throw new InvalidOperationException("Not bound."));
			}
			catch (SocketException) when (attempt < 32)
			{
				// Taken, or reserved as Windows reserves ranges for Hyper-V; another will do.
			}
		}
	}

	[Test]
	[Arguments(SocketError.ConnectionReset)]
	[Arguments(SocketError.ConnectionRefused)]
	[Arguments(SocketError.NetworkReset)]
	[Arguments(SocketError.HostUnreachable)]
	[Arguments(SocketError.NetworkUnreachable)]
	[Arguments(SocketError.HostDown)]
	public async Task IcmpReport_EndsTheReceivesOfNeitherSocket(SocketError code)
	{
		SocketException report = new((int)code);

		// RFC 8085, Section 5.2: what ICMP reports about an earlier datagram, a time to live that ran out on the way included, which Windows reports as NetworkReset, loses a datagram at most.
		// The connected socket of ConnectAsync reports it and goes on receiving, as the shared socket of a listener goes on, by one list for both.
		await Assert.That(UdpSocketErrors.IsTransient(report)).IsTrue();
		await Assert.That(UdpSocketErrors.IsIcmpReport(report)).IsTrue();
	}

	[Test]
	[Covers("6347-4.1.1.1-6")]
	[Timeout(30_000)]
	public async Task ReportedIcmpError_LosesNoMoreThanADatagramOfTheConnectedSocket(CancellationToken cancellationToken)
	{
		IPEndPoint peer = ClosedPortBelowTheEphemeralPorts();
		using Socket socket = new(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
		await socket.ConnectAsync(peer, cancellationToken);
		DatagramPath path = DatagramPath.ForSocket(socket);
		ConcurrentQueue<SocketException> reports = new();
		path.ErrorReported = reports.Enqueue;
		Task<int> receive = path.ReceiveAsync(cancellationToken).AsTask();

		// Nothing listens on the peer's port yet, so ICMP answers what goes there, which the socket reports as the error of the receive, or of a later send.
		for (int attempt = 0; attempt < 20 && reports.IsEmpty && !receive.IsCompleted; ++attempt)
		{
			await path.SendAsync("ping"u8.ToArray(), null, cancellationToken);
			await Task.WhenAny(receive, Task.Delay(250, cancellationToken));
		}

		bool receiving = !receive.IsCompleted;
		// The peer comes up on its port and sends, and the receive takes the datagram.
		using Socket peerSocket = new(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
		peerSocket.Bind(peer);
		await peerSocket.SendToAsync("pong"u8.ToArray(), SocketFlags.None, socket.LocalEndPoint ?? throw new InvalidOperationException("Not bound."), cancellationToken);
		int length = await receive.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);
		bool pong = path.Datagram.Span.Slice(0, length).SequenceEqual("pong"u8);
		path.Release(received: true);

		// RFC 8085, Section 5.2 and RFC 6347, Section 4.1.1.1: each report loses a datagram at most, which the path reports through ErrorReported, and the association goes on: the receive that waited takes the datagram after them.
		SocketError unreachable = OperatingSystem.IsWindows() ? SocketError.ConnectionReset : SocketError.ConnectionRefused;
		await Assert.That(reports).IsNotEmpty();
		await Assert.That(reports).All(report => report.SocketErrorCode == unreachable);
		await Assert.That(receiving).IsTrue();
		await Assert.That(pong).IsTrue();
	}

	[Test]
	[Covers("6347-4.1.1.1-6")]
	[Timeout(30_000)]
	public async Task PortUnreachable_ReachesTheApplicationAfterTheHandshake(CancellationToken cancellationToken)
	{
		using DtlsConfiguration serverContext = ServerContext();
		using DtlsConfiguration clientContext = ClientContext();
		await using DtlsListener listener = DtlsListener.Listen(new IPEndPoint(IPAddress.Loopback, 0), serverContext);
		await using DtlsTransport client = await DtlsTransport.ConnectAsync(listener.LocalEndPoint, clientContext, cancellationToken: cancellationToken);
		// The server goes without a close_notify, after which the client would stop reading.
		await using DtlsTransport server = await listener.AcceptAsync(cancellationToken);
		await listener.DisposeAsync();
		Task<SocketException> reported = ChannelCalls.ReadAsync(client.NetworkErrors, cancellationToken).AsTask();

		// The server's port is closed now, so ICMP answers what the client sends; the connection goes on (RFC 8085, Section 5.2).
		for (int attempt = 0; attempt < 20 && !reported.IsCompleted; ++attempt)
		{
			await client.SendAsync("ping"u8.ToArray(), cancellationToken);
			await Task.WhenAny(reported, Task.Delay(250, cancellationToken));
		}

		SocketException error = await reported.WaitAsync(TimeSpan.FromSeconds(1), cancellationToken);
		await Assert.That(error.SocketErrorCode).IsEqualTo(OperatingSystem.IsWindows() ? SocketError.ConnectionReset : SocketError.ConnectionRefused);
	}

	[Test]
	[Covers("6347-4.1.1.1-6")]
	public async Task NetworkErrorOfAReceive_ReachesTheApplication_AndTheReceivesGoOn(CancellationToken cancellationToken)
	{
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls13);
		using DtlsConfiguration serverContext = ServerContext();
		(IDatagramTransport clientInner, IDatagramTransport serverInner) = ChannelDatagramTransport.CreatePair();
		TestPath inner = new(clientInner);
		DtlsTransport client = new(inner, clientContext, null);
		DtlsTransport server = new(serverInner, serverContext);
		await Task.WhenAll(client.HandshakeAsync(cancellationToken).AsTask(), server.HandshakeAsync(cancellationToken).AsTask());
		await using (client)
		await using (server)
		{
			Task<SocketException> reported = ChannelCalls.ReadAsync(client.NetworkErrors, cancellationToken).AsTask();
			byte[] buffer = new byte[16];

			// Receives of the path meet ICMP reports on earlier datagrams in a row, as the socket of ConnectAsync does for several datagrams that went to a closed port, each of which draws a report of its own.
			inner.FailNextReceives(SocketError.ConnectionReset, SocketError.ConnectionReset, SocketError.HostUnreachable);
			await server.SendAsync("ping"u8.ToArray(), cancellationToken);
			List<SocketError> raised = [(await reported.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken)).SocketErrorCode];
			int ping = await client.ReceiveAsync(buffer, cancellationToken).AsTask().WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);
			bool pingArrived = buffer.AsSpan(0, ping).SequenceEqual("ping"u8);
			await server.SendAsync("pong"u8.ToArray(), cancellationToken);
			int pong = await client.ReceiveAsync(buffer, cancellationToken).AsTask().WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);
			while (client.NetworkErrors.TryRead(out SocketException? error))
			{
				raised.Add(error.SocketErrorCode);
			}

			// RFC 6347, Section 4.1.1.1: the application learns of each error once, in its order, and each lost a datagram at most (RFC 8085, Section 5.2), so the receives go on.
			await Assert.That(raised).IsSequenceEqualTo([SocketError.ConnectionReset, SocketError.ConnectionReset, SocketError.HostUnreachable]);
			await Assert.That(pingArrived).IsTrue();
			await Assert.That(buffer.AsSpan(0, pong).SequenceEqual("pong"u8)).IsTrue();
		}
	}

	[Test]
	[Covers("6347-4.1.1.1-6")]
	public async Task NetworkErrors_KeepTheLatest16_AndCompleteOnceDisposingBegan(CancellationToken cancellationToken)
	{
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls13);
		using DtlsConfiguration serverContext = ServerContext();
		(IDatagramTransport clientInner, IDatagramTransport serverInner) = ChannelDatagramTransport.CreatePair();
		TestPath inner = new(clientInner);
		DtlsTransport client = new(inner, clientContext, null);
		DtlsTransport server = new(serverInner, serverContext);
		await Task.WhenAll(client.HandshakeAsync(cancellationToken).AsTask(), server.HandshakeAsync(cancellationToken).AsTask());
		await using (server)
		{
			byte[] buffer = new byte[16];

			// More errors than the channel keeps, which nobody reads meanwhile: the first one goes, as the oldest.
			inner.FailNextReceives([SocketError.HostUnreachable, .. Enumerable.Repeat(SocketError.ConnectionReset, 16)]);
			await server.SendAsync("ping"u8.ToArray(), cancellationToken);
			_ = await client.ReceiveAsync(buffer, cancellationToken).AsTask().WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);
			await server.SendAsync("pong"u8.ToArray(), cancellationToken);
			int pong = await client.ReceiveAsync(buffer, cancellationToken).AsTask().WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);
			await client.DisposeAsync();
			List<SocketError> kept = [];
			while (client.NetworkErrors.TryRead(out SocketException? error))
			{
				kept.Add(error.SocketErrorCode);
			}

			await Assert.That(buffer.AsSpan(0, pong).SequenceEqual("pong"u8)).IsTrue();
			await Assert.That(kept).IsSequenceEqualTo(Enumerable.Repeat(SocketError.ConnectionReset, 16));
			await Assert.That(client.NetworkErrors.Completion.IsCompleted).IsTrue();
		}
	}

	[Test]
	[Covers("6347-4.1.1.1-6")]
	public async Task HandshakeWhoseClockThrowsATimeoutOfItsOwnOnceTheNetworkReportedAnError_ThrowsThatTimeoutAsItIs(CancellationToken cancellationToken)
	{
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls13);
		(IDatagramTransport clientInner, _) = ChannelDatagramTransport.CreatePair();
		TestPath inner = new(clientInner);
		// The ClientHello is lost for an error that the network reports, as for a server that is not up yet, and from then on the application's clock throws a TlsException of its own that carries HandshakeTimeout, as one that tells a deadline of the application's, as the timer of the retransmission reads it.
		TlsException expired = new(TlsError.HandshakeTimeout, message: "The application's deadline passed.");
		FailingClock time = new() { Failure = () => expired };
		TaskCompletionSource lost = new(TaskCreationOptions.RunContinuationsAsynchronously);
		inner.LoseNextSend(SocketError.HostUnreachable);
		inner.Lost = () =>
		{
			time.Fails = true;
			lost.TrySetResult();
		};
		await using DtlsTransport client = new(inner, clientContext, new DtlsEngineOptions { TimeProvider = time });
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(10), cancellationToken);
		Task<Exception?> handshake = ProtocolTransports.CaptureAsync(client.HandshakeAsync(timeout.Token));
		await lost.Task.WaitAsync(timeout.Token);
		time.Advance(TimeSpan.FromMinutes(1));
		Exception? handshaking = await handshake;

		// RFC 6347, Section 4.1.1.1: what the network reported explains a handshake that timed out at the deadline of the session's own, and the application's exception, which the session failed with, goes on as it is, whatever error it carries.
		await Assert.That(handshaking).IsSameReferenceAs(expired);
	}

	/// <summary>
	/// Whether a socket keeps IP from fragmenting: the DF bit for IPv4, IPV6_DONTFRAG for IPv6, both on a dual-mode socket on Windows and Linux.
	/// </summary>
	/// <remarks>macOS refuses an option of the IPv4 level on an IPv6 socket, so there a dual-mode socket has IPV6_DONTFRAG alone.</remarks>
	private static bool IsDontFragmentSet(Socket socket)
	{
		if (socket.AddressFamily is AddressFamily.InterNetwork || socket.DualMode && (OperatingSystem.IsWindows() || OperatingSystem.IsLinux()))
		{
			if (!socket.DontFragment)
			{
				return false;
			}

			if (socket.AddressFamily is AddressFamily.InterNetwork)
			{
				return true;
			}
		}

		if (OperatingSystem.IsWindows())
		{
			return socket.GetSocketOption(SocketOptionLevel.IPv6, SocketOptionName.DontFragment) is not 0;
		}

		// IPPROTO_IPV6 and IPV6_DONTFRAG of Linux and macOS.
		Span<byte> value = stackalloc byte[4];
		socket.GetRawSocketOption(41, 62, value);
		return BitConverter.ToInt32(value) is not 0;
	}

	/// <summary>Runs a client session against a server through <paramref name="inner" /> until the server's fatal alert ends it.</summary>
	/// <remarks>The client retransmits against a listener with few handshake slots, which drops its ClientHello while failed handshakes still hold them.</remarks>
	/// <returns>The flight the alert answered.</returns>
	internal static async Task<List<byte[]>> FailAgainstAsync(DtlsEngine client, IDatagramTransport inner, CancellationToken cancellationToken, bool retransmits = false)
	{
		client.Handshake([], out _);
		List<byte[]> flight = [];
		while (true)
		{
			if (client.HasPendingOutput)
			{
				flight = SessionPump.Drain(client);
				foreach (byte[] datagram in flight)
				{
					await inner.SendAsync(datagram, cancellationToken);
				}
			}

			byte[] answer;
			try
			{
				answer = await ReceiveAsync(inner, cancellationToken, retransmits ? client.GetNextTimeout() : null);
			}
			catch (TimeoutException) when (retransmits && client.GetNextTimeout() is not null)
			{
				client.HandleTimeout();
				continue;
			}

			try
			{
				client.Handshake(answer, out _);
			}
			catch (TlsException)
			{
				return flight;
			}
		}
	}

	/// <summary>Receives one datagram, or throws a <see cref="TimeoutException" /> once the timeout, of five seconds unless given, runs out.</summary>
	/// <remarks>
	/// The timeout cancels the receive and waits for it to end, rather than leave it pending on a transport that the test then disposes, where it would fail with no one to observe it.
	/// </remarks>
	internal static async Task<byte[]> ReceiveAsync(IDatagramTransport inner, CancellationToken cancellationToken, TimeSpan? timeout = null)
	{
		byte[] buffer = new byte[DatagramPath.MaxDatagramSize];
		using CancellationTokenSource timer = Within(timeout ?? TimeSpan.FromSeconds(5), cancellationToken);
		try
		{
			int length = await inner.ReceiveAsync(buffer, timer.Token);
			return buffer.AsSpan(0, length).ToArray();
		}
		// A Windows socket can report the cancellation of a receive as OperationAborted.
		catch (Exception exception) when (exception is OperationCanceledException or SocketException { SocketErrorCode: SocketError.OperationAborted } && timer.IsCancellationRequested && !cancellationToken.IsCancellationRequested)
		{
			throw new TimeoutException("No datagram arrived in time.", exception);
		}
	}

	/// <summary>
	/// Starts a handshake, disposes the transports once <paramref name="called" /> tells that an application call that never ends began, and returns the transport of the server or of the client and a value of <see cref="DisposalScope" /> that the disposal saw, weakly.
	/// </summary>
	private static async Task<(WeakReference Transport, WeakReference Scope)> GiveUpAsync(TestProtocol protocol, DtlsClientOptions clientOptions, DtlsServerOptions serverOptions, Task called, bool server, CancellationToken cancellationToken)
	{
		ProtocolTransports transports = new(protocol, clientOptions, serverOptions);
		Task<(Exception? Client, Exception? Server)> handshake = transports.TryHandshakeAsync(cancellationToken);
		WeakReference transport;
		WeakReference scope;
		try
		{
			_ = await Task.WhenAny(called, handshake).WaitAsync(cancellationToken);
			if (!called.IsCompleted)
			{
				throw new InvalidOperationException("The handshake ended before the call.");
			}

			ProtocolTransport side = server ? transports.Server : transports.Client;
			transport = new WeakReference(side.Dtls ?? side.Tls ?? (object?)side.Pipe);
		}
		finally
		{
			object value = new();
			scope = new WeakReference(value);
			DisposalScope.Value = value;
			await transports.DisposeAsync();
		}

		_ = await handshake;
		return (transport, scope);
	}

	/// <summary>Handles the token of its first receive without an ExecutionContext of its own, telling whether the handler saw a value of <see cref="DisposalScope" />.</summary>
	private sealed class ScopeRecordingTransport(IDatagramTransport inner) : IDatagramTransport
	{
		private readonly TaskCompletionSource<bool> _canceled = new(TaskCreationOptions.RunContinuationsAsynchronously);
		private int _registered;

		public Task<bool> Canceled => _canceled.Task;

		public ValueTask<int> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
		{
			if (Interlocked.Exchange(ref _registered, 1) is 0)
			{
				_ = cancellationToken.UnsafeRegister(static state => ((TaskCompletionSource<bool>)state!).TrySetResult(DisposalScope.Value is not null), _canceled);
			}

			return inner.ReceiveAsync(buffer, cancellationToken);
		}

		public ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken = default)
		{
			return inner.SendAsync(datagram, cancellationToken);
		}
	}

	/// <summary>A validator whose validation never ends, whatever its token, as one that waits on a call it cannot cancel.</summary>
	private sealed class EndlessValidator : ICertificateValidator
	{
		private readonly TaskCompletionSource _validating = new(TaskCreationOptions.RunContinuationsAsynchronously);
		private readonly TaskCompletionSource<CertificateValidationResult> _never = new();

		public Task Validating => _validating.Task;

		/// <summary>The context of the validation, weakly, as the validator keeps none of it.</summary>
		public WeakReference? Context { get; private set; }

		public ValueTask<CertificateValidationResult> ValidateAsync(CertificateValidationContext context, CancellationToken cancellationToken = default)
		{
			Context = new WeakReference(context);
			_validating.TrySetResult();
			return new ValueTask<CertificateValidationResult>(_never.Task);
		}
	}

	/// <summary>Whether a datagram is an unprotected fatal alert.</summary>
	internal static bool IsPlaintextAlert(byte[] datagram, TlsAlertDescription description)
	{
		return datagram is [(byte)ContentType.Alert, _, _, 0, 0, _, _, _, _, _, _, 0, 2, 2, var alert] && alert == (byte)description;
	}

	private static void Read(TlsEngineBase peer, byte[] record)
	{
		peer.Read(record, new byte[TlsEngineBase.MaxPlaintextRecordSize], out _, out _);
	}

	/// <summary>The 48-bit sequence number of the first DTLS 1.2 record of a datagram.</summary>
	private static ulong ReadSequence12(byte[] datagram)
	{
		Span<byte> sequence = stackalloc byte[8];
		sequence.Clear();
		datagram.AsSpan(5, 6).CopyTo(sequence.Slice(2));
		return BinaryPrimitives.ReadUInt64BigEndian(sequence);
	}
}
