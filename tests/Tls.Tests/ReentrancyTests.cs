using Microsoft.Extensions.Logging;
using System.Buffers;
using System.Diagnostics.CodeAnalysis;
using System.IO.Pipelines;
using System.Threading.Tasks.Sources;
using Tls.Connections;
using TUnit.Assertions.Enums;

namespace Tls.Tests;

/// <summary>
/// Calls into a <see cref="DtlsTransport" />, a <see cref="TlsStream" /> or a <see cref="TlsPipe" /> from application code that it runs within one of its calls or steps, such as its engine's clock and logger.
/// Queries are taken, and calls that change it are refused, the keying material exporter among them, which is no query.
/// Such code may also end a call of the connection's transport: what the connection has follow the call, the pump's turn, the next call of the transport or the rest of disposing, then goes on outside the step.
/// </summary>
public class ReentrancyTests : ProtocolTestBase
{
	/// <summary>What TlsStream and TlsPipe throw for a call that they refuse from the code that runs within one of their steps.</summary>
	private const string RefusedOverTls = "The TLS connection takes no call that changes it from code that runs within one of its own steps, such as its logger, its clock, the GetSpan or Advance of its transport or the memory of a buffer it was given: make the call once that code returned.";

	/// <summary>What DtlsTransport throws for a call that it refuses from the code that runs under its lock.</summary>
	private const string RefusedOverDtls = "The DTLS connection takes no call that changes it from code that runs within one of its own calls, such as its clock, its connection ID generator, its logger or the memory of a message that it sends: make the call once that code returned.";

	/// <summary>The application's code that runs within a call or a step of a transport, a stream or a pipe, from which a test calls it.</summary>
	public enum CodeUnderTheLock
	{
		/// <summary>The logger of the engine, as the engine logs that the handshake completed (event 2), within the call that completed it.</summary>
		EnginesLoggerAsTheHandshakeCompletes,

		/// <summary>The clock of the engine, as the engine reads it to note when the handshake completed, within the call that completed it.</summary>
		EnginesClockAsTheHandshakeCompletes,

		/// <summary>
		/// What the owner runs between the calls of its engine: the clock that TlsStream and TlsPipe read to size the record that they seal, and the memory of the message that a send of DtlsTransport seals.
		/// </summary>
		OwnersCodeBetweenTheEnginesCalls
	}

	/// <summary>A call of the transport's that a connection makes as soon as another ended, of which a test ends the first within a step.</summary>
	public enum FollowingCall
	{
		/// <summary>The flush of a stream, after the write of what the connection sealed.</summary>
		FlushAfterWrite,

		/// <summary>The read of a pipe, after one that another's CancelPendingRead ended with nothing new, which the connection reads past.</summary>
		ReadAfterCanceledRead,

		/// <summary>The flush of a pipe, after one that another's CancelPendingFlush ended, which the connection flushes again.</summary>
		FlushAfterCanceledFlush,

		/// <summary>The completion of a pipe's output, after that of its input, as the connection is disposed.</summary>
		OutputCompletionAfterInputCompletion
	}

	[Test]
	[MatrixDataSource]
	public async Task ExportOfKeyingMaterial_FromTheCodeThatACallRunsUnderTheLock_IsRefusedWhicheverRunsIt_WhileTheQueriesAreTaken(
		[Matrix(TestProtocol.Tls13, TestProtocol.TlsPipe13, TestProtocol.Dtls13)] TestProtocol protocol,
		[Matrix] CodeUnderTheLock code,
		CancellationToken cancellationToken)
	{
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(10), cancellationToken);
		HookingLoggerProvider logs = new();
		using ILoggerFactory loggerFactory = LoggerFactory.Create(builder => builder.AddProvider(logs).SetMinimumLevel(LogLevel.Trace));
		CallingClock clock = new();
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.LoggerFactory = loggerFactory;
		// The client runs on the clock that calls it, and the server on one of its own.
		await using ProtocolTransports transports = new(protocol, clientOptions, ServerOptions(), new DtlsEngineOptions { TimeProvider = clock }, serverEngineOptions: new DtlsEngineOptions());
		ProtocolTransport client = transports.Client;
		List<Exception?> exports = [];
		bool? exportComplete = null;
		void CallTheClient()
		{
			exports.Add(ProtocolTransports.Capture(() => client.ExportKeyingMaterial("EXPORTER-test"u8, new byte[32])));
			exports.Add(ProtocolTransports.Capture(() => client.ExportKeyingMaterial("EXPORTER-test"u8, "context"u8, new byte[32])));
			exportComplete = client.IsKeyingMaterialExportComplete;
		}

		if (code is CodeUnderTheLock.EnginesLoggerAsTheHandshakeCompletes)
		{
			int armed = 1;
			logs.Logging = (_, eventId) =>
			{
				if (eventId is 2 && Interlocked.Exchange(ref armed, 0) is 1)
				{
					CallTheClient();
				}
			};
		}
		else if (code is CodeUnderTheLock.EnginesClockAsTheHandshakeCompletes)
		{
			// The first reading once the handshake is complete, which the engine makes as it notes when it completed; a connection takes no call of its own within its step, so its engine is reached as it is.
			EngineCore? engine = null;
			client.WithCore(core => engine = core);
			clock.CallOnceWhen(() => engine?.IsHandshakeComplete ?? false, CallTheClient);
		}

		await transports.HandshakeAsync(timeout.Token);
		byte[]? received = null;
		if (code is CodeUnderTheLock.OwnersCodeBetweenTheEnginesCalls)
		{
			if (client.Dtls is { } dtls)
			{
				CallingMemory message = new("outer"u8.ToArray());
				// Memory reads the span for its length, before the send.
				ReadOnlyMemory<byte> memory = message.Memory;
				message.CallOnce(CallTheClient);
				await dtls.SendAsync(memory, timeout.Token);
			}
			else
			{
				// The next reading of the client's clock, which runs in a step: the size of the record that the outbound pump seals, unless the client reads it first as it takes what the server sent after the handshake.
				clock.CallOnceWhen(static () => true, CallTheClient);
				await client.SendAsync("outer"u8.ToArray(), timeout.Token);
			}

			received = await transports.Server.ReceiveAsync(timeout.Token);
		}

		byte[] atClient = new byte[32];
		byte[] atServer = new byte[32];
		client.ExportKeyingMaterial("EXPORTER-test"u8, atClient);
		transports.Server.ExportKeyingMaterial("EXPORTER-test"u8, atServer);

		// Each export is refused before it reads anything, as the engine refuses it from the code that it runs, whether that code runs within a call of the engine's or between two, within a call of the transport or a step of the stream or the pipe, and once the handshake is complete too, while the queries are taken.
		// The call under way goes on as if none had come, and the export works once it returned.
		await Assert.That(exports.Count).IsEqualTo(2);
		foreach (Exception? export in exports)
		{
			await Assert.That(export).IsTypeOf<InvalidOperationException>();
			await Assert.That(export?.Message).IsEqualTo(protocol.IsStream ? RefusedOverTls : RefusedOverDtls);
		}

		await Assert.That(exportComplete).IsFalse();
		await Assert.That(code is not CodeUnderTheLock.OwnersCodeBetweenTheEnginesCalls || received.AsSpan().SequenceEqual("outer"u8)).IsTrue();
		await Assert.That(atClient).IsEquivalentTo(atServer, EqualityComparer<byte>.Default, CollectionOrdering.Matching);
	}

	[Test]
	[MatrixDataSource]
	public async Task CallOfTheTransportThatEndsWithinAStepOfItsConnection_HasThePumpGoOnOutsideTheStep(
		[Matrix(TestProtocol.Tls13, TestProtocol.TlsPipe13, TestProtocol.Dtls13)] TestProtocol protocol,
		[Matrix] bool sending,
		[Matrix] bool failing,
		CancellationToken cancellationToken)
	{
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(10), cancellationToken);
		using TlsConfigurationBase clientConfiguration = ProtocolPeers.CreateClientConfiguration(protocol, ClientOptions(protocol));
		using TlsConfigurationBase serverConfiguration = ProtocolPeers.CreateServerConfiguration(protocol, ServerOptions());
		HeldCall held = new(sending ? TransportCall.Send : TransportCall.Receive);
		Connected client;
		Connected server;
		if (protocol.IsPipe)
		{
			(MemoryDuplexPipe clientInner, MemoryDuplexPipe serverInner) = MemoryDuplexPipe.CreatePair();
			client = Connected.Over(new TlsPipe(new HoldingPipe(clientInner, held), (TlsConfiguration)clientConfiguration));
			server = Connected.Over(new TlsPipe(serverInner, (TlsConfiguration)serverConfiguration));
		}
		else if (protocol.IsStream)
		{
			(MemoryDuplexStream clientInner, MemoryDuplexStream serverInner) = MemoryDuplexStream.CreatePair();
			client = Connected.Over(new TlsStream(new HoldingStream(clientInner, held), (TlsConfiguration)clientConfiguration));
			server = Connected.Over(new TlsStream(serverInner, (TlsConfiguration)serverConfiguration));
		}
		else
		{
			(IDatagramTransport clientInner, IDatagramTransport serverInner) = ChannelDatagramTransport.CreatePair();
			client = Connected.Over(new DtlsTransport(new HoldingTransport(clientInner, held), (DtlsConfiguration)clientConfiguration));
			server = Connected.Over(new DtlsTransport(serverInner, (DtlsConfiguration)serverConfiguration));
		}

		await using IAsyncDisposable clientConnection = client.Connection;
		await using IAsyncDisposable serverConnection = server.Connection;
		await Task.WhenAll(client.HandshakeAsync(timeout.Token).AsTask(), server.HandshakeAsync(timeout.Token).AsTask());
		IOException? failure = failing ? new IOException("The call of the transport failed.") : null;
		byte[] toClient = "to the client"u8.ToArray();
		byte[] toServer = "to the server"u8.ToArray();
		byte[] atClient = new byte[64];
		byte[] atServer = new byte[64];
		Task pumped;
		held.Arm();
		if (sending)
		{
			pumped = client.SendAsync(toServer, timeout.Token).AsTask();
		}
		else
		{
			pumped = client.ReceiveAsync(atClient, timeout.Token).AsTask();
			await server.SendAsync(toClient, timeout.Token);
		}

		// The pump waits for the transport's send, or for its receive, which ends within a step of the connection.
		await held.Held.WaitAsync(timeout.Token);
		client.WithCore(_ => held.Release(failure));

		// The pump takes up the end of the call once it left the step, where it can enter none of its own: the call that waits for the pump ends, with the connection's failure if the transport's call failed.
		Exception? ended = await ProtocolTransports.CaptureAsync(pumped.WaitAsync(timeout.Token));
		if (failing)
		{
			await Assert.That(ended).IsTypeOf<IOException>();
			await Assert.That(ended?.InnerException).IsSameReferenceAs(failure);
			return;
		}

		if (sending)
		{
			await server.SendAsync(toClient, timeout.Token);
			_ = await client.ReceiveAsync(atClient, timeout.Token);
		}
		else
		{
			await client.SendAsync(toServer, timeout.Token);
		}

		int length = await server.ReceiveAsync(atServer, timeout.Token);
		await Assert.That(ended).IsNull();
		await Assert.That(atServer.AsSpan(0, length).SequenceEqual(toServer)).IsTrue();
		await Assert.That(atClient.AsSpan().StartsWith(toClient)).IsTrue();
	}

	[Test]
	[MatrixDataSource]
	public async Task CallOfTheTransportThatFollowsOneThatEndedWithinAStepOfItsConnection_IsMadeOutsideTheStep([Matrix] FollowingCall following, CancellationToken cancellationToken)
	{
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(10), cancellationToken);
		// Of version 1.2, whose server sends nothing of its own once the handshake completed, so the call that is held is the one that the test brings about.
		TestProtocol protocol = following is FollowingCall.FlushAfterWrite ? TestProtocol.Tls12 : TestProtocol.TlsPipe12;
		using TlsConfigurationBase clientConfiguration = ProtocolPeers.CreateClientConfiguration(protocol, ClientOptions(protocol));
		using TlsConfigurationBase serverConfiguration = ProtocolPeers.CreateServerConfiguration(protocol, ServerOptions());
		HeldCall held = new(following switch
		{
			FollowingCall.FlushAfterWrite or FollowingCall.FlushAfterCanceledFlush => TransportCall.Send,
			FollowingCall.ReadAfterCanceledRead => TransportCall.Receive,
			FollowingCall.OutputCompletionAfterInputCompletion => TransportCall.InputCompletion
		});
		Connected client;
		Connected server;
		Func<bool> calledWithinAStep;
		MemoryDuplexPipe? transport = null;
		if (protocol.IsPipe)
		{
			(MemoryDuplexPipe clientInner, MemoryDuplexPipe serverInner) = MemoryDuplexPipe.CreatePair();
			HoldingPipe holding = new(clientInner, held, following is FollowingCall.FlushAfterCanceledFlush);
			client = Connected.Over(new TlsPipe(holding, (TlsConfiguration)clientConfiguration));
			server = Connected.Over(new TlsPipe(serverInner, (TlsConfiguration)serverConfiguration));
			calledWithinAStep = () => holding.CalledWithinAStep;
			transport = clientInner;
		}
		else
		{
			(MemoryDuplexStream clientInner, MemoryDuplexStream serverInner) = MemoryDuplexStream.CreatePair();
			HoldingStream holding = new(clientInner, held);
			client = Connected.Over(new TlsStream(holding, (TlsConfiguration)clientConfiguration));
			server = Connected.Over(new TlsStream(serverInner, (TlsConfiguration)serverConfiguration));
			calledWithinAStep = () => holding.CalledWithinAStep;
		}

		await using IAsyncDisposable clientConnection = client.Connection;
		await using IAsyncDisposable serverConnection = server.Connection;
		await Task.WhenAll(client.HandshakeAsync(timeout.Token).AsTask(), server.HandshakeAsync(timeout.Token).AsTask());
		byte[] message = "after the call"u8.ToArray();
		byte[] received = new byte[64];
		int length = 0;
		switch (following)
		{
			case FollowingCall.FlushAfterWrite:
			case FollowingCall.FlushAfterCanceledFlush:
				held.Arm();
				Task sent = client.SendAsync(message, timeout.Token).AsTask();
				await held.Held.WaitAsync(timeout.Token);
				client.WithCore(_ => held.Release(null));
				await sent.WaitAsync(timeout.Token);
				length = await server.ReceiveAsync(received, timeout.Token);
				break;
			case FollowingCall.ReadAfterCanceledRead:
				Task<int> receiving = client.ReceiveAsync(received, timeout.Token).AsTask();
				held.Arm();
				transport?.Input.CancelPendingRead();
				await held.Held.WaitAsync(timeout.Token);
				client.WithCore(_ => held.Release(null));
				await server.SendAsync(message, timeout.Token);
				length = await receiving.WaitAsync(timeout.Token);
				break;
			case FollowingCall.OutputCompletionAfterInputCompletion:
				held.Arm();
				Task disposing = client.Connection.DisposeAsync().AsTask();
				await held.Held.WaitAsync(timeout.Token);
				client.WithCore(_ => held.Release(null));
				await disposing.WaitAsync(timeout.Token);
				break;
		}

		// What follows the first call left the step before it made the second, and the connection went on: the message arrived, or the transport was completed.
		await Assert.That(calledWithinAStep()).IsFalse();
		if (following is FollowingCall.OutputCompletionAfterInputCompletion)
		{
			await Assert.That(transport?.OutputCompletions).IsEqualTo(1);
		}
		else
		{
			await Assert.That(received.AsSpan(0, length).SequenceEqual(message)).IsTrue();
		}
	}

	[Test]
	[MatrixDataSource]
	public async Task DisposeAsync_WhoseTransportEndsItsDisposalWithinAStepOfTheConnection_DisposesTheEngine_AndThrowsOnlyWhatTheTransportThrew(
		[Matrix(TestProtocol.Tls12, TestProtocol.TlsPipe12)] TestProtocol protocol,
		[Matrix] bool failing,
		CancellationToken cancellationToken)
	{
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(10), cancellationToken);
		using TlsConfigurationBase configuration = ProtocolPeers.CreateClientConfiguration(protocol, ClientOptions(protocol));
		// The last call that disposing makes of its transport: the disposal of the stream, with no pump to wait for after it as no handshake started any, or the completion of the pipe's output.
		HeldCall held = new(TransportCall.Disposal);
		Connected connection;
		Func<bool> released;
		IAsyncDisposable peerEnd;
		if (protocol.IsPipe)
		{
			(MemoryDuplexPipe inner, MemoryDuplexPipe peer) = MemoryDuplexPipe.CreatePair();
			connection = Connected.Over(new TlsPipe(new HoldingPipe(inner, held), (TlsConfiguration)configuration));
			released = () => inner.OutputCompletions is 1;
			peerEnd = peer;
		}
		else
		{
			(MemoryDuplexStream inner, MemoryDuplexStream peer) = MemoryDuplexStream.CreatePair();
			connection = Connected.Over(new TlsStream(new HoldingStream(inner, held), (TlsConfiguration)configuration));
			released = () => !inner.CanRead;
			peerEnd = peer;
		}

		await using IAsyncDisposable ownPeer = peerEnd;
		IOException? failure = failing ? new IOException("The transport failed as it was disposed.") : null;
		held.Arm();
		Task disposing = connection.Connection.DisposeAsync().AsTask();
		await held.Held.WaitAsync(timeout.Token);
		connection.WithCore(_ => held.Release(failure));
		Exception? thrown = await ProtocolTransports.CaptureAsync(disposing.WaitAsync(timeout.Token));
		Exception? engine = ProtocolTransports.Capture(() => connection.WithCore(static core => core.DrainPendingOutput(new byte[64], out _)));

		// Disposing takes up the end of the call once it left the step, where it can enter none of its own: it disposes the engine, and throws what the transport threw rather than the refusal of a step.
		await Assert.That(thrown).IsSameReferenceAs(failure);
		await Assert.That(engine).IsTypeOf<ObjectDisposedException>();
		await Assert.That(released()).IsTrue();
	}

	[Test]
	public async Task DisposeAsync_FromCodeThatAStepOfAnotherConnectionRuns_DisposesTheTransportOutsideTheStep(CancellationToken cancellationToken)
	{
		using TlsConfigurationBase configuration = ProtocolPeers.CreateClientConfiguration(TestProtocol.Tls12, ClientOptions(TestProtocol.Tls12));
		(MemoryDuplexStream inner, MemoryDuplexStream peer) = MemoryDuplexStream.CreatePair();
		(MemoryDuplexStream otherInner, MemoryDuplexStream otherPeer) = MemoryDuplexStream.CreatePair();
		await using MemoryDuplexStream ownPeer = peer;
		await using MemoryDuplexStream ownOtherPeer = otherPeer;
		HoldingStream holding = new(inner, new HeldCall(TransportCall.Disposal));
		TlsStream stream = new(holding, (TlsConfiguration)configuration);
		await using TlsStream other = new(otherInner, (TlsConfiguration)configuration);
		ValueTask disposing = default;

		// With no handshake to end and no handler to cancel, disposing waits for nothing before it disposes the inner stream.
		other.WithCore(_ => disposing = stream.DisposeAsync());
		await disposing.AsTask().WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);

		await Assert.That(inner.CanRead).IsFalse();
		await Assert.That(holding.CalledWithinAStep).IsFalse();
	}

	/// <summary>A provider whose loggers run <see cref="Logging" /> with the category and the ID of each event that they log, at every level, on the thread that logs it.</summary>
	private sealed class HookingLoggerProvider : ILoggerProvider
	{
		public Action<string, int>? Logging
		{
			get => Volatile.Read(ref field);
			set => Volatile.Write(ref field, value);
		}

		public ILogger CreateLogger(string categoryName)
		{
			return new HookingLogger(this, categoryName);
		}

		public void Dispose()
		{
		}

		private sealed class HookingLogger(HookingLoggerProvider provider, string category) : ILogger
		{
			public IDisposable? BeginScope<TState>(TState state) where TState : notnull
			{
				return null;
			}

			public bool IsEnabled(LogLevel logLevel)
			{
				return true;
			}

			public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
			{
				provider.Logging?.Invoke(category, eventId.Id);
			}
		}
	}

	/// <summary>A clock that stands still and runs an action once, as it is read next once a condition holds (<see cref="CallOnceWhen" />).</summary>
	private sealed class CallingClock : TimeProvider
	{
		private readonly ManualTimeProvider _time = new();
		private Armed? _armed;

		public override long TimestampFrequency => _time.TimestampFrequency;

		public void CallOnceWhen(Func<bool> condition, Action action)
		{
			Volatile.Write(ref _armed, new Armed(condition, action));
		}

		public override long GetTimestamp()
		{
			Call();
			return _time.GetTimestamp();
		}

		public override DateTimeOffset GetUtcNow()
		{
			Call();
			return _time.GetUtcNow();
		}

		public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
		{
			return _time.CreateTimer(callback, state, dueTime, period);
		}

		private void Call()
		{
			if (Volatile.Read(ref _armed) is { } armed && armed.Condition() && ReferenceEquals(Interlocked.CompareExchange(ref _armed, null, armed), armed))
			{
				armed.Action();
			}
		}

		private sealed record Armed(Func<bool> Condition, Action Action);
	}

	/// <summary>Memory of the application's own, whose span runs an action once, as it is read next once armed (<see cref="CallOnce" />).</summary>
	private sealed class CallingMemory(byte[] data) : MemoryManager<byte>
	{
		private Action? _atSpan;

		public void CallOnce(Action action)
		{
			_atSpan = action;
		}

		public override Span<byte> GetSpan()
		{
			Interlocked.Exchange(ref _atSpan, null)?.Invoke();
			return data;
		}

		public override MemoryHandle Pin(int elementIndex = 0)
		{
			throw new NotSupportedException();
		}

		public override void Unpin()
		{
		}

		protected override void Dispose(bool disposing)
		{
		}
	}

	/// <summary>A <see cref="TlsStream" />, a <see cref="TlsPipe" /> or a <see cref="DtlsTransport" />, for a test that runs over any; <paramref name="WithCore" /> runs an action within a step of the connection.</summary>
	private sealed record Connected(
		IAsyncDisposable Connection,
		Func<CancellationToken, ValueTask> HandshakeAsync,
		Func<ReadOnlyMemory<byte>, CancellationToken, ValueTask> SendAsync,
		Func<Memory<byte>, CancellationToken, ValueTask<int>> ReceiveAsync,
		Action<Action<EngineCore>> WithCore)
	{
		public static Connected Over(TlsStream stream)
		{
			return new Connected(stream, stream.HandshakeAsync, stream.WriteAsync, stream.ReadAsync, stream.WithCore);
		}

		public static Connected Over(TlsPipe pipe)
		{
			return new Connected(pipe, pipe.HandshakeAsync, async (data, token) => await pipe.Output.WriteAsync(data, token), (buffer, token) => ProtocolTransport.ReceiveAsync(pipe.Input, buffer, token), pipe.WithCore);
		}

		public static Connected Over(DtlsTransport transport)
		{
			return new Connected(transport, transport.HandshakeAsync, transport.SendAsync, transport.ReceiveAsync, action => transport.WithSession(session => action(session.Core)));
		}
	}

	/// <summary>A call that a connection makes of its transport outside its steps, for <see cref="HeldCall" /> to hold.</summary>
	private enum TransportCall
	{
		/// <summary>The receive of a datagram, or the read of a stream or of a pipe's input.</summary>
		Receive,

		/// <summary>The send of a datagram, the write of a stream, or the flush of a pipe's output.</summary>
		Send,

		/// <summary>The completion of a pipe's input.</summary>
		InputCompletion,

		/// <summary>The last call of disposing: the disposal of a stream, or the completion of a pipe's output.</summary>
		Disposal
	}

	/// <summary>
	/// Holds the next call of a transport's of one kind that ends once armed, after the call did its work, and ends it on the thread that lets it go, as a transport ends a call on the thread of whatever the call waited for.
	/// </summary>
	private sealed class HeldCall(TransportCall call)
	{
		private readonly TaskCompletionSource _held = new(TaskCreationOptions.RunContinuationsAsynchronously);
		private Action<Exception?>? _release;
		private int _armed;

		/// <summary>Completes once a call is held that the connection awaits, so that what the connection has follow the call runs within <see cref="Release" />.</summary>
		public Task Held => _held.Task;

		public void Arm()
		{
			Volatile.Write(ref _armed, 1);
		}

		/// <summary>Ends the held call on this thread, with <paramref name="failure" /> if there is one.</summary>
		public void Release(Exception? failure)
		{
			(Volatile.Read(ref _release) ?? throw new InvalidOperationException("No call is held.")).Invoke(failure);
		}

		/// <summary>
		/// The end of a call of the kind <paramref name="passing" />, whose own end is <paramref name="ended" />: the same, unless the call is of the kind to hold and may be the one.
		/// A held call returns <paramref name="asHeld" /> of its result, where given.
		/// </summary>
		public ValueTask<T> After<T>(TransportCall passing, ValueTask<T> ended, Func<T, T>? asHeld = null)
		{
			return passing != call || (ended.IsCompleted && Volatile.Read(ref _armed) is 0) ? ended : new ValueTask<T>(new End<T>(this, ended.AsTask(), asHeld), 0);
		}

		/// <inheritdoc cref="After{T}" />
		public ValueTask After(TransportCall passing, ValueTask ended)
		{
			return passing != call || (ended.IsCompleted && Volatile.Read(ref _armed) is 0) ? ended : new ValueTask(new End<bool>(this, EndAsync(ended), null), 0);

			static async Task<bool> EndAsync(ValueTask ended)
			{
				await ended.ConfigureAwait(false);
				return true;
			}
		}

		private bool TryHold(Action<Exception?> release)
		{
			if (Interlocked.Exchange(ref _armed, 0) is 0)
			{
				return false;
			}

			Volatile.Write(ref _release, release);
			_held.SetResult();
			return true;
		}

		/// <summary>The end of one call, which comes only once the connection awaits it: with that of the transport's own call, or, for the call that is held, as the test lets it go.</summary>
		private sealed class End<T>(HeldCall owner, Task<T> ended, Func<T, T>? asHeld) : IValueTaskSource<T>, IValueTaskSource
		{
			private ManualResetValueTaskSourceCore<T> _core;

			public ValueTaskSourceStatus GetStatus(short token)
			{
				return _core.GetStatus(token);
			}

			public void OnCompleted(Action<object?> continuation, object? state, short token, ValueTaskSourceOnCompletedFlags flags)
			{
				_core.OnCompleted(continuation, state, token, flags);
				_ = EndAsync();
			}

			public T GetResult(short token)
			{
				return _core.GetResult(token);
			}

			void IValueTaskSource.GetResult(short token)
			{
				_core.GetResult(token);
			}

			private async Task EndAsync()
			{
				// Forced to yield, so that a call that ended already does not go on within the connection's await of it.
				await ((Task)ended).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing | ConfigureAwaitOptions.ForceYielding);
				if (!owner.TryHold(failure => Complete(failure, asHeld)))
				{
					Complete(null, null);
				}
			}

			private void Complete(Exception? failure, Func<T, T>? convert)
			{
				T result;
				try
				{
					result = ended.GetAwaiter().GetResult();
				}
				catch (Exception exception)
				{
					_core.SetException(failure ?? exception);
					return;
				}

				if (failure is not null)
				{
					_core.SetException(failure);
				}
				else
				{
					_core.SetResult(convert is null ? result : convert(result));
				}
			}
		}
	}

	/// <summary>Passes all to <paramref name="inner" />, and has <paramref name="held" /> hold a call once <paramref name="inner" /> ended it.</summary>
	private sealed class HoldingTransport(IDatagramTransport inner, HeldCall held) : IDatagramTransport
	{
		public ValueTask<int> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
		{
			return held.After(TransportCall.Receive, inner.ReceiveAsync(buffer, cancellationToken));
		}

		public ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken = default)
		{
			return held.After(TransportCall.Send, inner.SendAsync(datagram, cancellationToken));
		}
	}

	/// <summary>
	/// Passes the asynchronous calls to <paramref name="inner" />, has <paramref name="held" /> hold one once <paramref name="inner" /> ended it, and notes whether any came within a step, of any connection, where a connection makes none.
	/// </summary>
	private sealed class HoldingStream(Stream inner, HeldCall held) : Stream
	{
		private volatile bool _calledWithinAStep;

		public bool CalledWithinAStep => _calledWithinAStep;

		public override bool CanRead => true;

		public override bool CanSeek => false;

		public override bool CanWrite => true;

		public override long Length => throw new NotSupportedException();

		public override long Position
		{
			get => throw new NotSupportedException();
			set => throw new NotSupportedException();
		}

		public override void Flush()
		{
			inner.Flush();
		}

		public override Task FlushAsync(CancellationToken cancellationToken)
		{
			Note();
			return inner.FlushAsync(cancellationToken);
		}

		public override int Read(byte[] buffer, int offset, int count)
		{
			throw new NotSupportedException();
		}

		public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
		{
			Note();
			return held.After(TransportCall.Receive, inner.ReadAsync(buffer, cancellationToken));
		}

		public override long Seek(long offset, SeekOrigin origin)
		{
			throw new NotSupportedException();
		}

		public override void SetLength(long value)
		{
			throw new NotSupportedException();
		}

		public override void Write(byte[] buffer, int offset, int count)
		{
			throw new NotSupportedException();
		}

		public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
		{
			Note();
			return held.After(TransportCall.Send, inner.WriteAsync(buffer, cancellationToken));
		}

		public override ValueTask DisposeAsync()
		{
			Note();
			return held.After(TransportCall.Disposal, base.DisposeAsync());
		}

		protected override void Dispose(bool disposing)
		{
			if (disposing)
			{
				inner.Dispose();
			}

			base.Dispose(disposing);
		}

		private void Note()
		{
			if (StepGate.InAnyStep)
			{
				_calledWithinAStep = true;
			}
		}
	}

	/// <summary>
	/// A pipe whose reader and writer pass all to those of <paramref name="inner" />, have <paramref name="held" /> hold a call once <paramref name="inner" /> ended it, and note whether a call that a connection makes outside its steps came within one, of any connection.
	/// A connection calls the writer's GetSpan and Advance within its steps.
	/// With <paramref name="cancelsHeldFlush" />, a held flush ends as one that another's CancelPendingFlush ended, once the pipe took what was advanced.
	/// </summary>
	private sealed class HoldingPipe(IDuplexPipe inner, HeldCall held, bool cancelsHeldFlush = false) : IDuplexPipe
	{
		private volatile bool _calledWithinAStep;

		[field: MaybeNull]
		public PipeReader Input => field ??= new Reader(this, inner.Input, held);

		[field: MaybeNull]
		public PipeWriter Output => field ??= new Writer(this, inner.Output, held, cancelsHeldFlush);

		public bool CalledWithinAStep => _calledWithinAStep;

		private void Note()
		{
			if (StepGate.InAnyStep)
			{
				_calledWithinAStep = true;
			}
		}

		private sealed class Reader(HoldingPipe owner, PipeReader inner, HeldCall held) : PipeReader
		{
			public override void AdvanceTo(SequencePosition consumed)
			{
				owner.Note();
				inner.AdvanceTo(consumed);
			}

			public override void AdvanceTo(SequencePosition consumed, SequencePosition examined)
			{
				owner.Note();
				inner.AdvanceTo(consumed, examined);
			}

			public override void CancelPendingRead()
			{
				inner.CancelPendingRead();
			}

			public override void Complete(Exception? exception = null)
			{
				owner.Note();
				inner.Complete(exception);
			}

			public override ValueTask CompleteAsync(Exception? exception = null)
			{
				owner.Note();
				return held.After(TransportCall.InputCompletion, inner.CompleteAsync(exception));
			}

			public override ValueTask<ReadResult> ReadAsync(CancellationToken cancellationToken = default)
			{
				owner.Note();
				return held.After(TransportCall.Receive, inner.ReadAsync(cancellationToken));
			}

			public override bool TryRead(out ReadResult result)
			{
				owner.Note();
				return inner.TryRead(out result);
			}
		}

		private sealed class Writer(HoldingPipe owner, PipeWriter inner, HeldCall held, bool cancelsHeldFlush) : PipeWriter
		{
			public override bool CanGetUnflushedBytes => inner.CanGetUnflushedBytes;

			public override long UnflushedBytes => inner.UnflushedBytes;

			public override void Advance(int bytes)
			{
				inner.Advance(bytes);
			}

			public override Memory<byte> GetMemory(int sizeHint = 0)
			{
				return inner.GetMemory(sizeHint);
			}

			public override Span<byte> GetSpan(int sizeHint = 0)
			{
				return inner.GetSpan(sizeHint);
			}

			public override void CancelPendingFlush()
			{
				inner.CancelPendingFlush();
			}

			public override void Complete(Exception? exception = null)
			{
				owner.Note();
				inner.Complete(exception);
			}

			public override ValueTask CompleteAsync(Exception? exception = null)
			{
				owner.Note();
				return held.After(TransportCall.Disposal, inner.CompleteAsync(exception));
			}

			public override ValueTask<FlushResult> FlushAsync(CancellationToken cancellationToken = default)
			{
				owner.Note();
				return held.After(TransportCall.Send, inner.FlushAsync(cancellationToken), cancelsHeldFlush ? static _ => new FlushResult(isCanceled: true, isCompleted: false) : null);
			}
		}
	}
}
