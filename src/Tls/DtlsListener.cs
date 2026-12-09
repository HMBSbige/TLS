using Microsoft.Extensions.Logging;
using System.Buffers;
using System.Diagnostics.CodeAnalysis;
using System.Net;
using System.Net.Sockets;
using System.Runtime.ExceptionServices;
using System.Threading.Channels;
using Tls.Engine;

namespace Tls;

/// <summary>Accepts DTLS connections on one UDP socket.</summary>
/// <remarks>
/// <para>
/// Datagrams are routed by connection ID, then by source address.
/// A datagram from an unknown address goes through the stateless cookie exchange of <see cref="DtlsConfiguration.VerifyClientHello(ReadOnlySpan{byte}, System.Net.SocketAddress, Span{byte}, out int)" /> before any engine is allocated.
/// A connection follows its peer to a new address only after an authenticated record newer than all before it (RFC 9146, Section 6).
/// </para>
/// <para>
/// The configuration must stay undisposed while the listener runs.
/// Disposal attempts to send close_notify on unaccepted connections, ends input for accepted connections, and closes the shared socket.
/// Receives on accepted connections can drain buffered messages before reporting <see cref="IOException" />.
/// To take a server out of service without ending its connections, call <see cref="StopAccepting" /> first.
/// </para>
/// <para>
/// The listener creates no engine or handshake for a client until a cookie verifies its address (RFC 9147, Sections 5.1 and 11), so spoofed ClientHellos make it hold no session.
/// Before verification, <see cref="DtlsClientHelloAssembler" /> buffers at most one fragmented ClientHello per address, which its fragments complete within 3 seconds of the first, up to 256 addresses and about 5 MB in total.
/// </para>
/// <para>
/// With Encrypted Client Hello, the HelloRetryRequest cookie belongs to the second ClientHelloInner, and RFC 9849, Section 6.1.5 lets a client omit it from the second ClientHelloOuter.
/// The stateless listener kept no HPKE context, so it cannot open that ClientHelloOuter.
/// It treats the message as an initial ClientHello, and such a client fails after the HelloRetryRequest.
/// This library's clients put the cookie in the ClientHelloOuter too.
/// A DtlsEngine or DtlsTransport that sent the HelloRetryRequest itself keeps the ECH state and serves either kind of client.
/// </para>
/// <para>
/// The stateless cookie exchange accepts a ClientHello body of at most 16,372 bytes, the largest that fits with its handshake header in a 2^14-byte record.
/// The new engine requires the cookie-bearing ClientHello in one record regardless of <see cref="DtlsEngineOptions.MaxHandshakeMessageSize" />.
/// The listener reassembles fragments with <see cref="DtlsClientHelloAssembler" /> and answers the first fragment of an oversized ClientHello with illegal_parameter, so the client fails at once.
/// This library's clients never pad their ClientHellos beyond that (<see cref="TlsClientHelloLayout.PaddedLength" />).
/// </para>
/// <para>
/// The listener runs no application code, such as its logger, the <see cref="DtlsListenerOptions.ConnectionIdGenerator" /> and the clock, under its lock.
/// The receive loop routes the datagrams of every connection, so code that blocked under the lock would stall them all.
/// <see cref="DisposeAsync" /> does not wait for the receive loop, so code that the loop runs may call it and wait for it.
/// It does wait for handshakes in progress and for unaccepted connections, which tell their clients they end.
/// Code that those run, such as a certificate validator, must not wait for it.
/// </para>
/// </remarks>
public sealed partial class DtlsListener : IAsyncDisposable
{
	/// <summary>The longest <see cref="DtlsListenerOptions.ConnectionIdLength" />, which a key of the connection IDs holds whole (<see cref="ToKey" />).</summary>
	private const int MaxConnectionIdLength = 16;

	/// <summary>The least time between two warnings that the listener turns clients away at MaxPendingHandshakes, which a flood would repeat.</summary>
	private static readonly TimeSpan HandshakeLimitWarningInterval = TimeSpan.FromMinutes(1);

	private readonly DtlsConfiguration _context;
	private readonly DtlsListenerOptions _options;
	private readonly ILogger _logger;

	/// <summary>Canceled once DisposeAsync began: ends the receive loop, the handshakes in progress, which tell their clients, and their wait for room in the backlog.</summary>
	[SuppressMessage("Usage", "CA2213", Justification = "It has no timer and no linked token, so there is nothing to release.")]
	private readonly CancellationTokenSource _stopping = new();

	/// <summary>
	/// The connections whose handshake completed, waiting for AcceptAsync.
	/// At most AcceptBacklog; handshakes that complete beyond that wait for room, and failed ones take none.
	/// </summary>
	private readonly Channel<DtlsTransport> _accepted;

	/// <summary>
	/// Guards routes, handshake and lingering-alert counts, and listener state.
	/// A connection step may take this lock through its path.
	/// Code holding it must not enter a connection step, take another lock or invoke application code.
	/// </summary>
	private readonly Lock _lock = new();

	/// <summary>The paths by the address of their peer, one entry for each path that is routed (<see cref="ClientPath.IsRouted" />).</summary>
	private readonly Dictionary<SocketAddress, ClientPath> _byAddress = [];

	/// <summary>The paths by the connection IDs that their connections receive: that of the handshake and the spares that their sessions handed out since.</summary>
	private readonly Dictionary<UInt128, ClientPath> _byConnectionId = [];

	/// <summary>The handshakes that hold a slot of MaxPendingHandshakes, from the cookie of their ClientHello until the backlog took their connection or they failed.</summary>
	private int _pendingHandshakes;

	/// <summary>The handshakes that run, which DisposeAsync waits for once it began, as <see cref="_handshakesEnded" /> tells.</summary>
	private int _runningHandshakes;

	private TaskCompletionSource? _handshakesEnded;

	/// <summary>The paths that answer with the alert of their failed connections, at most MaxPendingHandshakes (<see cref="ClientPath.HandOff" />).</summary>
	private int _lingering;

	/// <summary>Whether StopAccepting was called, after which no handshake takes a slot, and the last one to release its slot completes AcceptAsync.
	/// Set under the lock.</summary>
	private volatile bool _acceptingStopped;

	/// <summary>Whether DisposeAsync began, after which no route is added and no handshake starts.
	/// Set under the lock.</summary>
	private volatile bool _disposed;

	private TaskCompletionSource? _disposal;

	private DtlsListener(Socket socket, DtlsConfiguration configuration, DtlsListenerOptions options)
	{
		Socket = socket;
		_context = configuration;
		_options = options;
		_logger = configuration.ListenerLogger;
		_helloFragments = new DtlsClientHelloAssembler(_routingFailures.Observe(options.EngineOptions.TimeProvider), _logger);
		_echDecryptionLimiter = options.EncryptedClientHelloDecryptionLimiter is { } limiter ? _routingFailures.Observe(limiter) : null;
		_accepted = Channel.CreateBounded<DtlsTransport>(new BoundedChannelOptions(options.AcceptBacklog) { FullMode = BoundedChannelFullMode.Wait });
		LocalEndPoint = socket.LocalEndPoint as IPEndPoint ?? throw new InvalidOperationException("The socket is not bound.");
		_logger.Listening(LocalEndPoint);
		// The loop lives as long as the listener, so it carries nothing of its creator's flow, as the connections' pumps carry nothing of their callers'.
		_ = ExecutionFlow.Suppressed(static listener => Task.Run(listener.ReceiveLoopAsync, CancellationToken.None), this);
	}

	/// <summary>
	/// The address the listener's socket is bound to, which its connections share.
	/// When the given endpoint had port 0, the port is the one the system chose.
	/// </summary>
	public IPEndPoint LocalEndPoint { get; }

	/// <summary>The socket the connections share, which the receive loop alone receives from.</summary>
	internal Socket Socket { get; }

	internal int ConnectionIdCount => Read(static listener => listener._byConnectionId.Count);

	internal int AddressCount => Read(static listener => listener._byAddress.Count);

	/// <summary>Number of released connections whose paths still answer with a fatal alert.</summary>
	internal int LingeringCount => Read(static listener => listener._lingering);

	/// <summary>Runs before each socket receive and uses the same exception handling as the receive.</summary>
	internal Action? Receiving { get; set; }

	/// <summary>Runs before each connection send with its destination and uses the socket send's exception handling.</summary>
	internal Action<SocketAddress>? Sending { get; set; }

	/// <summary>Pool for queued datagrams, captured when each path is created.</summary>
	internal ArrayPool<byte> DatagramPool { get; set; } = ArrayPool<byte>.Shared;

	/// <exception cref="ArgumentException"><paramref name="configuration" /> is a client configuration.</exception>
	/// <exception cref="ArgumentOutOfRangeException">
	/// The <see cref="DtlsEngineOptions.DatagramMtu" /> of <see cref="DtlsListenerOptions.EngineOptions" /> is too small for the largest stateless answer to a ClientHello.
	/// The required MTU can be as high as 331 bytes with <see cref="TlsServerOptionsBase.EncryptedClientHelloKeys" />.
	/// </exception>
	//= 9147-4.4-10
	public static DtlsListener Listen(IPEndPoint localEndPoint, DtlsConfiguration configuration, DtlsListenerOptions? options = null)
	{
		ArgumentNullException.ThrowIfNull(localEndPoint);
		ArgumentNullException.ThrowIfNull(configuration);
		if (!configuration.IsServer)
		{
			throw new ArgumentException("A DtlsListener needs a server configuration, from DtlsConfiguration.CreateServer.", nameof(configuration));
		}

		// The listener reads its options for each connection, so the checks below see its own copy.
		options = (options ?? new DtlsListenerOptions()).Snapshot();
		EngineCore.ValidateOptions(options.EngineOptions);
		configuration.CheckStatelessAnswersFit(options.EngineOptions.DatagramMtu);
		ArgumentOutOfRangeException.ThrowIfNegative(options.ConnectionIdLength, nameof(DtlsListenerOptions.ConnectionIdLength));
		ArgumentOutOfRangeException.ThrowIfGreaterThan(options.ConnectionIdLength, MaxConnectionIdLength, nameof(DtlsListenerOptions.ConnectionIdLength));
		if (options.ConnectionIdGenerator is not null && options.ConnectionIdLength is 0)
		{
			throw new ArgumentException("ConnectionIdGenerator needs a ConnectionIdLength for the connection IDs it fills.", nameof(DtlsListenerOptions.ConnectionIdGenerator));
		}

		ArgumentOutOfRangeException.ThrowIfNegativeOrZero(options.MaxPendingHandshakes, nameof(DtlsListenerOptions.MaxPendingHandshakes));
		ArgumentOutOfRangeException.ThrowIfNegativeOrZero(options.AcceptBacklog, nameof(DtlsListenerOptions.AcceptBacklog));
		ArgumentOutOfRangeException.ThrowIfNegativeOrZero(options.ReceiveQueueCapacity, nameof(DtlsListenerOptions.ReceiveQueueCapacity));
		Socket socket = new(localEndPoint.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
		try
		{
			if (localEndPoint.AddressFamily is AddressFamily.InterNetworkV6 && localEndPoint.Address.Equals(IPAddress.IPv6Any))
			{
				socket.DualMode = true;
			}

			// An ICMP report on the shared socket cannot be attributed to a peer.
			UdpSocketOptions.DisableConnectionReset(socket);
			if (options.EngineOptions.DontFragment)
			{
				UdpSocketOptions.SetDontFragment(socket);
			}

			socket.Bind(localEndPoint);
			return new DtlsListener(socket, configuration, options);
		}
		catch
		{
			socket.Dispose();
			throw;
		}
	}

	/// <summary>Returns the next connection whose handshake completed.</summary>
	/// <remarks>
	/// <para>
	/// Failed handshakes consume no backlog space and leave the listener accepting connections.
	/// Tls.DtlsEngine logs the client's address and exception once, at Information for a failed handshake (event 3) or Warning for a failure after the session handshake completes (event 5).
	/// </para>
	/// <para>
	/// Every exception below except the token's OperationCanceledException means that the listener accepts nothing more, so an accept loop ends on it; every later call throws at once.
	/// Handshake failures are not thrown, as an exception of application code, such as a certificate validator's ObjectDisposedException, would then read as the end of the listener.
	/// </para>
	/// </remarks>
	/// <exception cref="InvalidOperationException">
	/// <see cref="StopAccepting" /> was called, and every handshake that was in progress then has ended.
	/// Those that completed have been returned, and the failures of the others logged.
	/// </exception>
	/// <exception cref="ObjectDisposedException">The listener was disposed, before the call or while it waited.</exception>
	/// <exception cref="OperationCanceledException">
	/// The token was canceled, before the call or while it waited.
	/// The call takes no connection, and the listener goes on: a later call returns the next one.
	/// </exception>
	/// <exception cref="SocketException">
	/// The socket failed, so the listener receives nothing more.
	/// Connections already in the accept backlog remain available until it drains.
	/// </exception>
	public async ValueTask<DtlsTransport> AcceptAsync(CancellationToken cancellationToken = default)
	{
		ObjectDisposedException.ThrowIf(_disposed, this);
		try
		{
			return await ChannelCalls.ReadAsync(_accepted.Reader, cancellationToken).ConfigureAwait(false);
		}
		catch (ChannelClosedException exception)
		{
			if (exception.InnerException is { } failure)
			{
				// The socket failed, or StopAccepting ended the connections to come.
				ExceptionDispatchInfo.Throw(failure);
			}

			throw new ObjectDisposedException(typeof(DtlsListener).FullName);
		}
	}

	/// <summary>
	/// Stops admitting new connections while existing connections continue.
	/// ClientHellos that would start a connection, including a replacement from an existing peer address, receive no answer, so the client tries another server.
	/// Handshakes with a reserved slot continue, and AcceptAsync returns the successful connections before throwing <see cref="InvalidOperationException" />.
	/// </summary>
	/// <remarks>
	/// Also take the server out of its load balancer for new clients, while it still routes the datagrams of existing connections here as they drain.
	/// Call ShutdownAsync or allow those connections to end before DisposeAsync closes their shared socket.
	/// Repeated calls have no effect.
	/// </remarks>
	/// <exception cref="ObjectDisposedException">The listener has been disposed.</exception>
	public void StopAccepting()
	{
		ObjectDisposedException.ThrowIf(_disposed, this);
		bool idle;
		lock (_lock)
		{
			idle = !_acceptingStopped && _pendingHandshakes is 0;
			_acceptingStopped = true;
		}

		if (idle)
		{
			CompleteAccepting();
		}
	}

	/// <summary>
	/// Stops receiving and cancels pending handshakes, which attempt to notify their clients.
	/// Disposal attempts close_notify for unaccepted connections, ends input for accepted connections and closes the shared socket last.
	/// A later or concurrent call waits for the first.
	/// </summary>
	/// <remarks>
	/// No handshake starts once this began.
	/// Handshakes that started before end and release their transports before this returns; the socket stays open until then.
	/// This waits for no step of the receive loop, which may run application code that calls this.
	/// A connection that the loop starts meanwhile starts no handshake and is released in the background, sending nothing.
	/// </remarks>
	//= 9846-6.1-7 9846-6.1-9
	public ValueTask DisposeAsync()
	{
		TaskCompletionSource disposal;
		TaskCompletionSource? handshakesEnded;
		lock (_lock)
		{
			if (_disposal is { } first)
			{
				return new ValueTask(first.Task);
			}

			_disposed = true;
			_disposal = disposal = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
			handshakesEnded = _runningHandshakes is 0 ? null : _handshakesEnded = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
		}

		return new ValueTask(DisposeCoreAsync(disposal, handshakesEnded));
	}

	private async Task DisposeCoreAsync(TaskCompletionSource disposal, TaskCompletionSource? handshakesEnded)
	{
		try
		{
			// The receive loop stops, and the handshakes in progress send user_canceled and close_notify (RFC 9846, Section 6.1) over the socket, which stays open until they end.
			await _stopping.CancelAsync().ConfigureAwait(false);
			if (handshakesEnded is not null)
			{
				await handshakesEnded.Task.ConfigureAwait(false);
			}

			// Unaccepted connections close with close_notify while the socket can still carry it.
			_accepted.Writer.TryComplete();
			List<Task> closing = [];
			while (_accepted.Reader.TryRead(out DtlsTransport? transport))
			{
				closing.Add(transport.DisposeAsync().AsTask());
			}

			await Task.WhenAll(closing).ConfigureAwait(false);
			// Accepted connections see the end of their datagrams rather than wait for ones that the closed socket cannot bring.
			ForgetAll(new IOException("The DtlsListener was disposed."));
			Socket.Dispose();
		}
		finally
		{
			disposal.SetResult();
		}
	}

	/// <summary>
	/// Forgets every path, including those that answer with their alert, as nothing reaches them any more.
	/// Their routes go, and their connections throw <paramref name="end" /> once they took the datagrams that came before.
	/// </summary>
	private void ForgetAll(Exception end)
	{
		ClientPath[] paths;
		lock (_lock)
		{
			paths = [.. _byAddress.Values];
			foreach (ClientPath path in paths)
			{
				path.IsRouted = false;
			}

			_byAddress.Clear();
			_byConnectionId.Clear();
		}

		foreach (ClientPath path in paths)
		{
			path.Close(end);
		}
	}

	/// <summary>Ends AcceptAsync once it returned every connection whose handshake completed.</summary>
	private void CompleteAccepting()
	{
		_accepted.Writer.TryComplete(new InvalidOperationException("The DtlsListener stopped accepting connections."));
	}

	/// <summary>
	/// Takes the slot of a new handshake, unless the listener stopped accepting, DisposeAsync began, or MaxPendingHandshakes are in progress, which it logs.
	/// </summary>
	private bool TryTakeHandshakeSlot(SocketAddress address)
	{
		lock (_lock)
		{
			if (_acceptingStopped || _disposed)
			{
				return false;
			}

			if (_pendingHandshakes < _options.MaxPendingHandshakes)
			{
				++_pendingHandshakes;
				return true;
			}
		}

		LogHandshakeLimit(address);
		return false;
	}

	/// <summary>Counts a handshake that starts in its slot, unless DisposeAsync began, so that DisposeAsync waits for every handshake that ever starts.</summary>
	private bool TryStartHandshake()
	{
		lock (_lock)
		{
			if (_disposed)
			{
				return false;
			}

			++_runningHandshakes;
			return true;
		}
	}

	/// <summary>Gives back the slot of a handshake, and ends its run when it started; after StopAccepting, the last one ends AcceptAsync.</summary>
	private void EndHandshake(bool started)
	{
		bool idle;
		TaskCompletionSource? ended = null;
		lock (_lock)
		{
			--_pendingHandshakes;
			idle = _acceptingStopped && _pendingHandshakes is 0;
			if (started && --_runningHandshakes is 0)
			{
				ended = _handshakesEnded;
			}
		}

		if (idle)
		{
			CompleteAccepting();
		}

		ended?.TrySetResult();
	}

	/// <summary>
	/// Logs a ClientHello turned away at MaxPendingHandshakes.
	/// Each is logged at Debug, and a Warning at most once a minute, as a flood of clients with valid cookies would repeat it.
	/// Only the receive loop calls it.
	/// </summary>
	private void LogHandshakeLimit(SocketAddress address)
	{
		long now = Environment.TickCount64;
		if (_handshakeLimitWarnedAt is not { } warnedAt || now - warnedAt >= (long)HandshakeLimitWarningInterval.TotalMilliseconds)
		{
			_handshakeLimitWarnedAt = now;
			_logger.HandshakeLimitReached(_options.MaxPendingHandshakes);
		}

		if (_logger.IsEnabled(LogLevel.Debug))
		{
			_logger.ClientHelloDroppedAtLimit(SocketAddresses.ToEndPoint(address), _options.MaxPendingHandshakes);
		}
	}

	/// <summary>
	/// Runs the handshake of a new connection and hands the connection to AcceptAsync.
	/// Releases it instead once its handshake failed, which the session logged, or once nobody is left to accept it.
	/// </summary>
	private async Task HandshakeAsync(DtlsTransport transport, ClientPath path)
	{
		// Leaves the receive loop, which routes the datagrams of every connection, before the key exchange and the signature of the first flight.
		await Task.Yield();
		try
		{
			await transport.HandshakeAsync(_stopping.Token).ConfigureAwait(false);
			path.IsEstablished = true;
			await ChannelCalls.WriteAsync(_accepted.Writer, transport, _stopping.Token).ConfigureAwait(false);
		}
		catch (Exception)
		{
			await transport.DisposeAsync().ConfigureAwait(false);
		}
		finally
		{
			EndHandshake(started: true);
		}
	}

	/// <summary>
	/// Takes a place for a routed path that answers with the alert of its failed connection in place of the released transport.
	/// False for an unrouted path, and, logged at Debug, once MaxPendingHandshakes paths answer.
	/// The limit keeps clients that fail handshakes on purpose from holding a path each for up to a minute.
	/// </summary>
	private bool TryStartLingering(ClientPath path)
	{
		lock (_lock)
		{
			if (!path.IsRouted)
			{
				return false;
			}

			if (_lingering < _options.MaxPendingHandshakes)
			{
				++_lingering;
				return true;
			}
		}

		// Debug level, as clients that fail on purpose can repeat it at will.
		if (_logger.IsEnabled(LogLevel.Debug))
		{
			_logger.FailedConnectionReleased(SocketAddresses.ToEndPoint(path.Peer), _options.MaxPendingHandshakes);
		}

		return false;
	}

	private void StopLingering()
	{
		lock (_lock)
		{
			--_lingering;
		}
	}

	private T Read<T>(Func<DtlsListener, T> read)
	{
		lock (_lock)
		{
			return read(this);
		}
	}
}
