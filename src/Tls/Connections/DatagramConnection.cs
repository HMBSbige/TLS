using Microsoft.Extensions.Logging;
using System.Net;
using System.Net.Sockets;
using System.Runtime.ExceptionServices;
using System.Threading.Channels;
using Tls.Engine;

namespace Tls.Connections;

/// <summary>
/// A DTLS connection over a <see cref="DatagramPath" />, whose pumps receive and send one datagram at a time.
/// Steps move records between the engine, the application's receives and sends, and the path.
/// One timer of the engine's clock runs the engine's timers and those of the return routability check.
/// </summary>
/// <remarks>
/// <para>
/// Only the outbound pump sends datagrams, in record protection order (RFC 5246, Section 6.2.1).
/// It drains protocol output before application messages, including KeyUpdate replies (RFC 9846, Section 4.7.3).
/// Pending receives are served in order, and up to <see cref="MessageQueue.Capacity" /> messages can wait for a receiver.
/// </para>
/// <para>
/// The inbound pump reads while the connection can use what it reads.
/// During a pause it holds the rest of the datagram that paused the engine and receives nothing more.
/// After the peer's close_notify it reads until the records that the peer numbered before it can come no more, and after a failure with an alert it answers what comes with the alert until the alert's deadline (RFC 9147, Section 5.10).
/// </para>
/// </remarks>
internal sealed partial class DatagramConnection : Connection
{
	private const string ClosedForWriting = "The DTLS connection is closed for writing: this end sent close_notify, or in DTLS 1.2 the peer did.";

	private static readonly TimerCallback TimerFiredCallback = static state => ((DatagramConnection)state!).OnTimer();

	private readonly DtlsConfiguration _configuration;

	/// <summary>Read once, as the application may dispose the configuration, which the connection outlives.</summary>
	private readonly bool _isServer;
	private readonly DtlsEngineOptions _options;
	private readonly DtlsEngine _engine;
	private readonly ILogger _logger;
	private readonly int _longestStatelessAnswer;
	private readonly CallQueue<int, Memory<byte>> _receives;
	private readonly CallQueue<bool, ReadOnlyMemory<byte>> _sends;
	private readonly Operation<bool> _shutdown;
	private readonly Channel<SocketException> _networkErrors = Channel.CreateBounded<SocketException>(new BoundedChannelOptions(16) { FullMode = BoundedChannelFullMode.DropOldest });
	private SocketException? _lastNetworkError;
	private ITimer? _timer;
	private long? _armedFor;

	/// <summary>Unconsumed datagram bytes retained until the engine resumes.</summary>
	private ReadOnlyMemory<byte> _held;

	/// <summary>Deadline for reading records numbered before peer close_notify, or null outside that interval.</summary>
	private long? _readOnUntil;

	/// <summary>Whether reading stopped after the peer's close_notify, as the connection has no use for what it would read.</summary>
	private bool _readingStopped;

	/// <summary>The one datagram to send, which only the outbound pump sends.
	/// A step fills it only while the pump is not sending.</summary>
	private byte[] _sendBuffer;

	/// <summary>
	/// What goes out before the engine's queue: the answers to a path_challenge from another address than the peer's, for that address, and what the engine queued for the peer before them.
	/// </summary>
	private readonly Queue<AddressedDatagram> _addressed = new();

	/// <summary>
	/// The stateless answer to a client that starts over, which goes out after <see cref="_addressed" />.
	/// At most one waits: anyone sending from the peer's address can send ClientHellos faster than the transport sends, and a client whose answer was dropped sends its ClientHello again.
	/// </summary>
	private byte[]? _statelessAnswer;

	private ReadOnlyMemory<byte> _currentData;
	private SocketAddress? _currentDestination;
	private Outgoing _currentKind;

	/// <summary>Whether the path has yet to take the datagram of the closure that was sealed.</summary>
	private bool IsClosureWithPath => _currentKind is Outgoing.Closure && !_currentData.IsEmpty;

	/// <summary>The send currently owned by the outbound pump, or null after caller cancellation.</summary>
	private Call<bool, ReadOnlyMemory<byte>>? _inFlight;

	/// <summary>Whether a challenge of the return routability check is due, which the outbound pump writes after what the engine queued.</summary>
	private bool _challengeDue;

	private Closure _closure;

	/// <summary>This end's close_notify was sealed, after which no message goes out.</summary>
	private bool _writeClosed;

	private bool _sendsBroken;

	/// <summary>Whether a datagram of the engine's protocol went out, after which a client may send an alert (<see cref="EngineCore.ConfirmsDelivery" />).</summary>
	private bool _delivered;

	/// <summary>
	/// Whether the outbound pump's last step found nothing to send, and no step has handed it anything since.
	/// Until one does, a call's step may fill the send buffer for it (<see cref="Send" />).
	/// </summary>
	private bool _outboundIdle;

	private bool _filledForPump;

	public DatagramConnection(object owner, DatagramPath path, DtlsConfiguration configuration, DtlsEngineOptions? options)
		: base(owner, "The DTLS connection takes no call that changes it from code that runs within one of its own calls, such as its clock, its connection ID generator, its logger or the memory of a message that it sends: make the call once that code returned.")
	{
		// The connection reads the deadline and the MTU again for itself; the engine copies the options.
		options = options?.Snapshot() ?? new DtlsEngineOptions();
		ArgumentNullException.ThrowIfNull(options.TimeProvider, nameof(DtlsEngineOptions.TimeProvider));
		options.TimeProvider = ApplicationClock.Of(options.TimeProvider, nameof(DtlsEngineOptions.TimeProvider));
		_longestStatelessAnswer = configuration.LongestStatelessAnswer;
		DtlsConfiguration.CheckStatelessAnswerFits(_longestStatelessAnswer, options.DatagramMtu);
		_configuration = configuration;
		_isServer = configuration.IsServer;
		_options = options;
		_logger = configuration.TransportLogger;
		Path = path;
		_engine = new DtlsEngine(configuration, options);
		// The engine counts its output as handed out only once the path took a datagram of it, so a client whose first ClientHello did not go out sends no alert.
		_engine.Core.ConfirmsDelivery = true;
		_engine.Core.PeerEndPoint ??= path.RemoteEndPoint;
		_sendBuffer = new byte[options.DatagramMtu];
		_receives = new CallQueue<int, Memory<byte>>(this);
		_sends = new CallQueue<bool, ReadOnlyMemory<byte>>(this);
		_shutdown = new Operation<bool>(this);
		path.ErrorReported = NoteNetworkError;
	}

	public DatagramPath Path { get; }

	public MessageQueue Messages { get; } = new();

	public ChannelReader<SocketException> NetworkErrors => _networkErrors.Reader;

	public bool IsCheckingPeerAddress => Query(static connection => connection._pathValidation?.IsChecking ?? false);

	public int QueuedMessageCount => Query(static connection => connection.Messages.Count);

	/// <summary>Whether the reading after the peer's close_notify ended.</summary>
	public bool IsReadingStopped => Query(static connection => connection._readingStopped);

	/// <summary>Test callback invoked in the step after each call to <see cref="DtlsEngine.Read" /> that returns normally.</summary>
	public Action<DtlsEngine>? RecordRead { get; set; }

	public int DatagramMtu
	{
		get => Query(static connection => connection._engine.DatagramMtu);
		set
		{
			using Step step = Gate.Enter();
			ThrowIfDisposed();
			//= 9147-5.5-2
			DtlsConfiguration.CheckStatelessAnswerFits(_longestStatelessAnswer, value);
			_engine.DatagramMtu = value;
		}
	}

	public int MaxApplicationDataSize => Query(static connection => connection._engine.MaxApplicationDataSize);

	protected override TlsEngineBase Engine => _engine;

	protected override ILogger Logger => _logger;

	/// <summary>Tests: runs <paramref name="action" /> on the engine in a step, and sends what it queued.</summary>
	public void WithSession(Action<DtlsEngine> action)
	{
		using Step step = Gate.Enter();
		action(_engine);
		Settle(step);
		Rearm(step);
	}

	/// <summary>
	/// Returns one message's length, or -1 once the peer's close_notify ended the data.
	/// A receive takes the message that waits, or waits its turn behind the receives before it.
	/// </summary>
	//= 5246-7.2.1-C1 9846-6.1-9
	public ValueTask<int> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken)
	{
		using Step step = Gate.Enter();
		ThrowIfDisposed();
		if (State is not ConnectionState.Open)
		{
			ThrowIfNotOpen();
		}

		if (cancellationToken.IsCancellationRequested)
		{
			return ValueTask.FromCanceled<int>(cancellationToken);
		}

		if (Messages.TryPeek(out Message message))
		{
			if (message.Length > buffer.Length)
			{
				throw new ArgumentException($"The message needs {message.Length} bytes.", nameof(buffer));
			}

			// What the caller's memory throws leaves the message for the next receive, as a buffer too short for it does.
			Span<byte> destination;
			try
			{
				destination = buffer.Span;
			}
			catch (Exception exception)
			{
				return ValueTask.FromException<int>(exception);
			}

			Messages.Dequeue();
			message.Buffer.AsSpan(0, message.Length).CopyTo(destination);
			Messages.Return(message.Buffer, message.Dirty);
			return new ValueTask<int>(message.Length);
		}

		if (ReadEnded)
		{
			return new ValueTask<int>(-1);
		}

		if (Terminal is { } terminal)
		{
			return ValueTask.FromException<int>(terminal);
		}

		Call<int, Memory<byte>> call = _receives.Rent();
		call.Buffer = buffer;
		call.Operation.Park(cancellationToken);
		_receives.Enqueue(call);
		call.Operation.RegisterCancellation();
		return call.Operation.Task;
	}

	/// <summary>Seals <paramref name="datagram" /> as one record after what the engine queued, and completes once the path took it.</summary>
	//= 5246-6.2.1-6 5764-4.1-C1 9147-4.4-8
	public ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken)
	{
		using Step step = Gate.Enter();
		ThrowIfNotOpen();
		if (cancellationToken.IsCancellationRequested)
		{
			return ValueTask.FromCanceled(cancellationToken);
		}

		if (Terminal is { } terminal)
		{
			return ValueTask.FromException(terminal);
		}

		if (_writeClosed || _closure is not Closure.None || _engine.Core.IsClosedForWriting())
		{
			throw new InvalidOperationException(ClosedForWriting);
		}

		Call<bool, ReadOnlyMemory<byte>> call = _sends.Rent();
		call.Buffer = datagram;
		call.Operation.Park(cancellationToken);
		_sends.Enqueue(call);
		Send(step);
		call.Operation.RegisterCancellation();
		return call.Operation.AsValueTask;
	}

	/// <summary>Queues close_notify after pending messages, and completes once the path took it, or throws the error of a path that refused it as too big (<see cref="SocketError.MessageSize" />).
	/// Cancellation can withdraw the closure only before it is sealed; a call that finds the sealed close_notify still with the path, and no call waiting for it, waits for it too.</summary>
	/// <exception cref="NotSupportedException">Another call waits for the close_notify.</exception>
	//= 9147-4.4-8 9846-6.1-6
	public ValueTask ShutdownAsync(CancellationToken cancellationToken)
	{
		using Step step = Gate.Enter();
		ThrowIfNotOpen();
		if (cancellationToken.IsCancellationRequested)
		{
			return ValueTask.FromCanceled(cancellationToken);
		}

		if (Terminal is { } terminal)
		{
			return ValueTask.FromException(terminal);
		}

		if (_writeClosed && !IsClosureWithPath)
		{
			return default;
		}

		if (!_shutdown.TryRent())
		{
			throw new NotSupportedException("A shutdown is in progress already.");
		}

		_shutdown.Park(cancellationToken);
		if (!_writeClosed)
		{
			if (_closure is not Closure.AbandonNegotiation)
			{
				// The closure of a negotiation that was ended seals the same close_notify, and the failure after it ends the shutdown.
				_closure = Closure.CloseNotify;
			}

			Send(step);
		}

		_shutdown.RegisterCancellation();
		return _shutdown.AsValueTask;
	}

	/// <summary>Starts writing a connection ID of the peer's that no record carried before; see <see cref="DtlsEngine.UseNewPeerConnectionId" />.</summary>
	//= 9147-11-8
	public bool UseNewPeerConnectionId()
	{
		using Step step = Gate.Enter();
		ThrowIfNotOpen();
		if (Terminal is { } terminal)
		{
			ExceptionDispatchInfo.Throw(terminal);
		}

		bool switched;
		try
		{
			switched = _engine.UseNewPeerConnectionId();
		}
		catch (Exception exception) when (_engine.Core.IsFaulted)
		{
			Fail(step, exception);
			throw;
		}

		Settle(step);
		Rearm(step);
		return switched;
	}

	public bool TryGetPathMtu(out int pathMtu)
	{
		ThrowIfDisposed();
		return Path.TryGetPathMtu(out pathMtu);
	}

	public override void Cancel(in Step step, Operation operation)
	{
		if (_receives.TryRemove(operation) is { } receive)
		{
			receive.Buffer = default;
			receive.Operation.Fail(step, new OperationCanceledException(operation.Token));
		}
		else if (_sends.TryRemove(operation) is { } send)
		{
			send.Buffer = default;
			send.Operation.Fail(step, new OperationCanceledException(operation.Token));
		}
		else if (_inFlight is { } flying && flying.Operation == operation)
		{
			// Only the caller's wait ends; the datagram goes out or not, as the path has it.
			_inFlight = null;
			flying.Operation.Fail(step, new OperationCanceledException(operation.Token));
		}
		else if (operation == _shutdown)
		{
			if (_closure is Closure.CloseNotify)
			{
				_closure = Closure.None;
			}

			_shutdown.Fail(step, new OperationCanceledException(operation.Token));
		}
		else
		{
			base.Cancel(step, operation);
		}
	}

	protected override TlsConnectionInfoBase CreateInfo(EngineCore core)
	{
		return new DtlsConnectionInfo(core);
	}

	protected override PausePoints.Pause? StartPause(TlsEngineStatus status)
	{
		return PausePoints.Start<PauseSource, DtlsConfiguration>(new PauseSource(this), status);
	}

	protected override void ContinueHandshake(in Step step)
	{
		AdvanceHandshake(step, ReadOnlyMemory<byte>.Empty);
		Rearm(step);
		// Nothing is received during a pause, which wakes the pump once resolved.
		if (!IsPaused)
		{
			step.Wake(InboundSignal);
		}
	}

	protected override void PauseResolved(in Step step)
	{
		ReadOnlyMemory<byte> rest = _held;
		_held = default;
		if (_engine.Core.Failure is { } failure)
		{
			// The engine refused what the pause resolved, such as a client certificate that the validator rejected.
			Fail(step, failure);
			return;
		}

		if (State is ConnectionState.Handshaking)
		{
			AdvanceHandshake(step, rest);
		}
		else if (State is ConnectionState.Open)
		{
			CompleteNegotiationIfAnswered(step);
			if (!rest.IsEmpty)
			{
				ReadRecords(step, rest);
			}
		}

		Rearm(step);
		if (!IsPaused)
		{
			step.Wake(InboundSignal);
		}
	}

	protected override void NegotiationStarted(in Step step)
	{
		Rearm(step);
	}

	protected override void Abandon(in Step step)
	{
		_held = default;
		_closure = Closure.UserCanceled;
		WakeOutbound(step);
	}

	protected override void AbandonNegotiation(in Step step)
	{
		_closure = Closure.AbandonNegotiation;
		WakeOutbound(step);
	}

	//= 9147-5.10-1
	protected override void Failed(in Step step, Exception failure)
	{
		_held = default;
		_challengeDue = false;
		_closure = Closure.None;
		FailCalls(step, failure);
		StopTimer();
		if (_engine.Core.AlertResendDeadline is not null)
		{
			// The inbound pump answers the peer's records with the alert from now on (RFC 9147, Section 5.10).
			// It may have been waiting for a pause that the failure ended, as when the validator rejected what the pause resolved, or the handshake timed out during it.
			step.Wake(InboundSignal);
		}
	}

	protected override void Disposing(in Step step, ConnectionState before, ObjectDisposedException disposed)
	{
		_networkErrors.Writer.TryComplete();
		FailCalls(step, disposed);
		StopTimer();
		if (Terminal is null)
		{
			switch (before)
			{
				case ConnectionState.Handshaking:
					_closure = Closure.UserCanceled;
					break;
				case ConnectionState.Open when !_writeClosed && _closure is Closure.None or Closure.CloseNotify:
					_closure = Closure.CloseNotify;
					break;
			}
		}

		WakeOutbound(step);
	}

	protected override void WakeOutbound(in Step step)
	{
		_outboundIdle = false;
		step.Wake(OutboundSignal);
	}

	protected override ValueTask StopTransportAsync()
	{
		Path.Stop();
		return default;
	}

	/// <summary>
	/// Hands the alert of a failed session to a path of the library's, which answers the peer's repeated records with it until its deadline (RFC 9147, Section 5.10), and releases the timer and the path.
	/// </summary>
	protected override ValueTask ReleaseTransportAsync(bool pumpsEnded)
	{
		try
		{
			HandOffFailureAlert();
		}
		catch (Exception)
		{
			// Alert handoff is best effort if the clock fails while reading the deadline.
		}

		try
		{
			_timer?.Dispose();
		}
		catch (Exception)
		{
			// The application's timer threw, which no longer matters.
		}

		Path.Release(pumpsEnded);
		return default;
	}

	protected override void Released(in Step step)
	{
		Messages.Clear();
		_addressed.Clear();
		_statelessAnswer = null;
	}

	/// <summary>Wakes the outbound pump for what a call queued, filling the send buffer in the caller's step while the pump is idle.</summary>
	private void Send(in Step step)
	{
		if (_outboundIdle)
		{
			_outboundIdle = false;
			if (!FillOrIdle(step))
			{
				return;
			}

			Volatile.Write(ref _filledForPump, true);
		}

		step.Wake(OutboundSignal);
	}

	private void FailCalls(in Step step, Exception failure)
	{
		while (_receives.TryDequeue() is { } receive)
		{
			receive.Buffer = default;
			receive.Operation.Fail(step, failure);
		}

		while (_sends.TryDequeue() is { } send)
		{
			send.Buffer = default;
			send.Operation.Fail(step, failure);
		}

		if (_inFlight is { } flying)
		{
			_inFlight = null;
			flying.Operation.Fail(step, failure);
		}

		_shutdown.Fail(step, failure);
	}

	/// <summary>Queries the engine in a step, or in the step that the current thread already runs, as from the engine's logger.</summary>
	private T Query<T>(Func<DatagramConnection, T> query)
	{
		if (Gate.IsHeld)
		{
			return query(this);
		}

		using Step step = Gate.Enter();
		return query(this);
	}

	/// <summary>Keeps, logs and publishes an error that lost a datagram (RFC 6347, Section 4.1.1.1).</summary>
	private void NoteNetworkError(SocketException error)
	{
		Volatile.Write(ref _lastNetworkError, error);
		// At Debug, as anyone can spoof an ICMP report (RFC 8085, Section 5.2).
		if (_logger.IsEnabled(LogLevel.Debug))
		{
			_logger.NetworkErrorReported(error.SocketErrorCode, _engine.Core.PeerEndPoint);
		}

		_ = _networkErrors.Writer.TryWrite(error);
	}

	/// <summary>The session's failure for what the application's clock threw as the connection read it for itself (<see cref="EngineCore.HaltCallback" />).</summary>
	//= 9846-6.2-2
	private Exception ClockFailure(Exception exception)
	{
		try
		{
			return _engine.Core.HaltCallback(exception);
		}
		catch (Exception failure)
		{
			return failure;
		}
	}

	/// <summary>
	/// The engine's handshake timeout, with the network's last reported error inside, as port unreachable may explain the silence (RFC 6347, Section 4.1.1.1).
	/// Any other failure is returned as it is.
	/// </summary>
	//= 6347-4.1.1.1-6
	private Exception WithNetworkError(Exception exception)
	{
		return _engine.Core.HandshakeTimeoutFailure is { } timeout && ReferenceEquals(exception, timeout) && Volatile.Read(ref _lastNetworkError) is { } network
			? new TlsException(TlsError.HandshakeTimeout, message: $"{timeout.Message} The network reported {network.SocketErrorCode}.", innerException: network)
			: exception;
	}

	private void HandOffFailureAlert()
	{
		FailureAlert alert;
		long deadline;
		long now;
		TimeProvider time;
		using (Step step = Gate.Enter())
		{
			EngineCore core = _engine.Core;
			if (core.FailureAlert is not { } failureAlert || core.AlertResendDeadline is not { } resendDeadline || core.TryGetTimestamp() is not { } reading || reading >= resendDeadline)
			{
				return;
			}

			(alert, deadline, now, time) = (failureAlert, resendDeadline, reading, core.TimeProvider);
		}

		_ = Path.HandOff(alert, deadline, now, time);
	}

	private readonly struct PauseSource(DatagramConnection connection) : IPauseSource<DtlsConfiguration>
	{
		public TlsEngineBase Engine => connection._engine;

		public ILogger Logger => connection._logger;

		public string NoConfigurationSelector => "The client needs certificate authentication, and the server configuration has neither a certificate nor a ServerConfigurationSelector: set DtlsServerOptions.ServerCertificateContexts or ServerConfigurationSelector, or drive DtlsEngine directly to choose a configuration at NeedsConfiguration.";

		public Func<CancellationToken, ValueTask<DtlsConfiguration?>>? SelectConfiguration(TlsClientHelloInfo clientHello)
		{
			return connection._engine.Core.ConfigurationSelector is { } selector ? token => selector(clientHello, token) : null;
		}
	}

	private enum Outgoing
	{
		/// <summary>A datagram that the engine queued, for the peer.</summary>
		Protocol,

		/// <summary>An addressed datagram that the engine sends once, or the stateless answer to a client that starts over.</summary>
		Once,

		/// <summary>An addressed datagram of the engine's flights, which a smaller MTU has the engine pack again.</summary>
		Flight,

		Challenge,

		Message,

		Closure
	}

	/// <summary>
	/// A datagram that goes out before the engine's queue, to <paramref name="Destination" />, or the peer for null.
	/// <paramref name="OfFlight" /> tells whether it carries records of the engine's flights (<see cref="QueuedDatagram.OfFlight" />).
	/// </summary>
	private readonly record struct AddressedDatagram(byte[] Datagram, SocketAddress? Destination, bool OfFlight);

	/// <summary>A receive or a send of the application's, with its buffer, parked in a <see cref="CallQueue{TResult, TBuffer}" />.</summary>
	private sealed class Call<TResult, TBuffer>(IOperationOwner owner) where TResult : struct
	{
		public Operation<TResult> Operation { get; } = new(owner);

		public TBuffer? Buffer { get; set; }

		public Call<TResult, TBuffer>? Next { get; set; }
	}

	/// <summary>The parked calls of one kind, served in the order they came.
	/// Each takes a slot that the next call reuses once its caller took the result.</summary>
	private sealed class CallQueue<TResult, TBuffer>(IOperationOwner owner) where TResult : struct
	{
		private readonly List<Call<TResult, TBuffer>> _slots = [];
		private Call<TResult, TBuffer>? _last;

		public Call<TResult, TBuffer>? First { get; private set; }

		public Call<TResult, TBuffer> Rent()
		{
			foreach (Call<TResult, TBuffer> slot in _slots)
			{
				if (slot.Operation.TryRent())
				{
					return slot;
				}
			}

			Call<TResult, TBuffer> call = new(owner);
			_ = call.Operation.TryRent();
			_slots.Add(call);
			return call;
		}

		public void Enqueue(Call<TResult, TBuffer> call)
		{
			if (_last is { } last)
			{
				last.Next = call;
			}
			else
			{
				First = call;
			}

			_last = call;
		}

		public Call<TResult, TBuffer>? TryDequeue()
		{
			if (First is not { } first)
			{
				return null;
			}

			First = first.Next;
			first.Next = null;
			if (First is null)
			{
				_last = null;
			}

			return first;
		}

		/// <summary>Takes the call of <paramref name="operation" /> out of the queue; null when it is not there.</summary>
		public Call<TResult, TBuffer>? TryRemove(Operation operation)
		{
			Call<TResult, TBuffer>? previous = null;
			for (Call<TResult, TBuffer>? call = First; call is not null; previous = call, call = call.Next)
			{
				if (call.Operation != operation)
				{
					continue;
				}

				if (previous is null)
				{
					First = call.Next;
				}
				else
				{
					previous.Next = call.Next;
				}

				if (_last == call)
				{
					_last = previous;
				}

				call.Next = null;
				return call;
			}

			return null;
		}
	}
}
