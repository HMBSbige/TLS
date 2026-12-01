using Microsoft.Extensions.Logging;
using System.Buffers;
using System.Net;
using System.Net.Sockets;
using System.Runtime.ExceptionServices;
using System.Threading.Tasks.Sources;
using Tls.Connections;
using Tls.Engine;

namespace Tls;

public sealed partial class DtlsListener
{
	/// <summary>
	/// The path of one client's connection.
	/// The receive loop queues routed datagrams for this connection's inbound pump.
	/// The connection sends through the listener's shared socket.
	/// After a failed connection is released, its path retains the alert, routes and timer to answer retransmissions until the deadline.
	/// </summary>
	/// <remarks>
	/// The listener lock protects the peer address and connection ID routes, including changes made by connection steps.
	/// The path holds no reference to its connection, so code under the listener lock cannot reach a step.
	/// A separate lock protects the receive queue, its terminal state and the retransmission alert, and is never held while acquiring another lock.
	/// </remarks>
	private sealed class ClientPath(DtlsListener listener, SocketAddress peer, byte[] clientRandom) : DatagramPath, IValueTaskSource<int>
	{
		/// <summary>How many times the listener asks for an unused connection ID before it gives up.</summary>
		private const int ConnectionIdAttempts = 16;

		/// <summary>
		/// The most bytes of buffers the queue holds; a datagram beyond it is dropped.
		/// That exceeds what a peer's flights resent during a pause take: 256 datagrams of 4 KiB, but only 16 of the largest UDP payloads, which anyone sending from the peer's address may send.
		/// </summary>
		private const int QueuedBytesLimit = 1 << 20;

		private static readonly TimerCallback LingeredCallback = static state => ((ClientPath)state!).Forget(null);

		private readonly DtlsListener _listener = listener;
		private readonly ArrayPool<byte> _pool = listener.DatagramPool;
		private readonly int _capacity = listener._options.ReceiveQueueCapacity;

		/// <summary>The keys of the connection IDs routed here, under the listener's lock.</summary>
		private readonly List<UInt128> _connectionIds = [];

		/// <summary>Guards the queue, the wait of the inbound pump, how the inbound side ended, and the alert that answers in place of the connection.</summary>
		private readonly Lock _sync = new();

		private readonly Queue<Posted> _queue = new();

		private int _queuedBytes;

		private ManualResetValueTaskSourceCore<int> _wait = new() { RunContinuationsAsynchronously = true };
		private bool _waiting;

		/// <summary>Whether the path takes no more datagrams: the connection stopped reading, or the listener ended or forgot the path.</summary>
		private bool _closed;

		/// <summary>Whether the listener forgot the path, which then takes on no alert, as nothing would forget it again.</summary>
		private bool _forgotten;

		/// <summary>What the connection's receives throw once the datagrams before it were taken, as the listener ended the path; null otherwise.</summary>
		private ExceptionDispatchInfo? _end;

		/// <summary>What the path answers with in place of its released connection; read without the lock by the receive loop, which alone answers.</summary>
		private Lingering? _lingering;

		/// <summary>The datagram that the inbound pump takes, until its next receive.</summary>
		private Posted _current;

		/// <summary>Whether the path warned once of what the clock threw as it answered with its alert; the receive loop's.</summary>
		private bool _answerFailureWarned;

		/// <summary>The address datagrams go to; written under the listener's lock, with the route that leads it here.</summary>
		private SocketAddress _peer = peer;

		public override SocketAddress Peer => Volatile.Read(ref _peer);

		/// <summary>Whether the path's routes are in the listener's tables: from <see cref="TryRoute" /> until the listener forgets it, for good.</summary>
		/// <remarks>Under the listener's lock.</remarks>
		public bool IsRouted { get; set; }

		/// <summary>The random of the ClientHello that started the connection; another one from the same address starts over.</summary>
		public byte[] ClientRandom { get; } = clientRandom;

		/// <summary>Whether the handshake of the connection completed, after which it has no use for a fragment of a ClientHello; read by the receive loop.</summary>
		public bool IsEstablished
		{
			get => Volatile.Read(ref field);
			set => Volatile.Write(ref field, value);
		}

		public override ReadOnlyMemory<byte> Datagram => _current.Buffer.AsMemory(0, _current.Length);

		public override SocketAddress? Sender => _current.Sender;

		public override bool RoutesNewAssociations => true;

		public override DtlsPeerAddressValidation PeerAddressValidation => _listener._options.PeerAddressValidation;

		/// <summary>Routes the peer's address here, as the connection starts; false when another connection holds it, or DisposeAsync began.</summary>
		public bool TryRoute()
		{
			lock (_listener._lock)
			{
				if (_listener._disposed || !_listener._byAddress.TryAdd(Peer, this))
				{
					return false;
				}

				IsRouted = true;
				return true;
			}
		}

		/// <summary>
		/// Fills in an unused connection ID from the listener's generator, outside the lock, and routes it here; false when the generator gives none or the path is no longer routed.
		/// </summary>
		/// <exception cref="InvalidOperationException">The generator gave connection IDs that were already in use, as many times as it may.</exception>
		//= 9147-9-11
		public bool AddConnectionId(Span<byte> connectionId)
		{
			for (int attempt = 0; attempt < ConnectionIdAttempts; ++attempt)
			{
				if (!_listener.GenerateConnectionId(connectionId))
				{
					return false;
				}

				UInt128 key = ToKey(connectionId);
				lock (_listener._lock)
				{
					if (!IsRouted)
					{
						return false;
					}

					if (_listener._byConnectionId.TryAdd(key, this))
					{
						_connectionIds.Add(key);
						return true;
					}
				}
			}

			throw new InvalidOperationException($"The ConnectionIdGenerator gave {ConnectionIdAttempts} connection IDs in a row that were already in use.");
		}

		/// <summary>
		/// The generator of the spares that the session hands out (RFC 9147, Section 9), in a step.
		/// A failure stops the issuing at that spare, while the spares before it in the batch still go out.
		/// Only an exception, from the listener's generator or for connection IDs already in use, is logged; a plain false is not.
		/// </summary>
		//= 9147-9-13
		public bool TryAddConnectionId(Span<byte> connectionId)
		{
			try
			{
				return AddConnectionId(connectionId);
			}
			catch (Exception exception)
			{
				_listener._logger.ConnectionIdGeneratorFailed(exception, _listener.LocalEndPoint, SocketAddresses.ToEndPoint(Peer), "the next spare connection ID was not issued");
				return false;
			}
		}

		/// <remarks>
		/// An address another connection still holds, as when a NAT gives the client a stale connection's port, is not taken: this path stays at its address, and a later datagram from the new one retries.
		/// A path that the listener forgot takes none.
		/// </remarks>
		//= 9147-11-6
		public override void Adopt(SocketAddress address)
		{
			lock (_listener._lock)
			{
				if (!IsRouted || address.Equals(Peer) || !_listener._byAddress.TryAdd(address, this))
				{
					return;
				}

				_listener._byAddress.Remove(_peer);
				Volatile.Write(ref _peer, address);
			}
		}

		/// <summary>
		/// Forgets this association and fails it with <see cref="TlsError.AssociationReplaced" /> only if it still owns <paramref name="address" /> (RFC 9147, Section 5.11).
		/// If it has migrated, the restarting client gets a separate association.
		/// </summary>
		/// <returns>Whether the path was at the address, and so was forgotten.</returns>
		//= 6347-4.2.8-1 6347-4.2.8-3 9147-5.11-1 9147-5.11-3
		public bool TryReplace(SocketAddress address)
		{
			if (!Unroute(address))
			{
				return false;
			}

			if (_listener._logger.IsEnabled(LogLevel.Information))
			{
				_listener._logger.ListenerAssociationReplaced(SocketAddresses.ToEndPoint(address));
			}

			Close(new TlsException(TlsError.AssociationReplaced, message: "The client started a new association from the same address."));
			return true;
		}

		/// <summary>Takes the path out of the listener's tables and closes it (<see cref="Close" />).</summary>
		public void Forget(Exception? end)
		{
			_ = Unroute(null);
			Close(end);
		}

		/// <summary>
		/// Closes a path that the listener forgot: it takes no more datagrams, and answers no more with an alert; the connection's receives return what was queued before, and then throw <paramref name="end" />, or return the end of the datagrams for null.
		/// </summary>
		//= 9846-6.1-9
		public void Close(Exception? end)
		{
			End(end, forgotten: true);
		}

		/// <summary>Ends the inbound side: <see cref="Close" />, or, for <see cref="Stop" />, without forgetting the path, which may then take on an alert.</summary>
		private void End(Exception? end, bool forgotten)
		{
			Lingering? lingering;
			ExceptionDispatchInfo? thrown;
			bool waiting;
			lock (_sync)
			{
				_closed = true;
				_forgotten |= forgotten;
				if (end is not null)
				{
					_end ??= ExceptionDispatchInfo.Capture(end);
				}

				lingering = _lingering;
				_lingering = null;
				waiting = _waiting;
				_waiting = false;
				thrown = _end;
			}

			if (waiting)
			{
				if (thrown is not null)
				{
					_wait.SetException(thrown.SourceException);
				}
				else
				{
					_wait.SetResult(-1);
				}
			}

			if (lingering is not null)
			{
				StopTimer(lingering.Timer);
				_listener.StopLingering();
			}
		}

		/// <summary>
		/// Queues incoming datagrams or answers with the failed session's alert after the connection is released.
		/// A full queue drops the datagram so other connections can continue receiving.
		/// </summary>
		public void Post(ReadOnlySpan<byte> datagram, SocketAddress from)
		{
			if (Volatile.Read(ref _lingering) is { } lingering)
			{
				AnswerWithAlert(lingering, datagram);
				return;
			}

			byte[] buffer = _pool.Rent(datagram.Length);
			datagram.CopyTo(buffer);
			// Snapshot the peer address once so concurrent migration cannot relabel the datagram's source and misdirect its path_challenge response (RFC 9853, Section 5.4).
			SocketAddress peer = Peer;
			Posted posted = new(buffer, datagram.Length, from.Equals(peer) ? peer : SocketAddresses.Clone(from));
			switch (Take(posted))
			{
				case Taken.Handed:
					_wait.SetResult(posted.Length);
					return;
				case Taken.Queued:
					return;
				case var refused:
					_pool.Return(buffer);
					if (_listener._logger.IsEnabled(LogLevel.Debug))
					{
						switch (refused)
						{
							case Taken.Closed:
								_listener._logger.DatagramForEndedConnectionDropped(SocketAddresses.ToEndPoint(from));
								break;
							case Taken.Full:
								_listener._logger.ConnectionQueueFull(SocketAddresses.ToEndPoint(from), _capacity);
								break;
							default:
								_listener._logger.ConnectionQueueBytesFull(SocketAddresses.ToEndPoint(from), QueuedBytesLimit);
								break;
						}
					}

					return;
			}
		}

		public override ValueTask<int> ReceiveAsync(CancellationToken cancellationToken)
		{
			ReturnCurrent();
			lock (_sync)
			{
				if (_queue.TryDequeue(out Posted posted))
				{
					_queuedBytes -= posted.Buffer.Length;
					_current = posted;
					return new ValueTask<int>(posted.Length);
				}

				if (_end is { } end)
				{
					return ValueTask.FromException<int>(end.SourceException);
				}

				if (_closed)
				{
					return new ValueTask<int>(-1);
				}

				_wait.Reset();
				_waiting = true;
				return new ValueTask<int>(this, _wait.Version);
			}
		}

		//= 6347-4.1.1.1-6 9147-4-9 9147-4.4-8
		public override ValueTask SendAsync(ReadOnlyMemory<byte> datagram, SocketAddress? destination, CancellationToken cancellationToken)
		{
			// An ended path's address may already belong to another connection.
			Volatile.Read(ref _end)?.Throw();
			SocketAddress to = destination ?? Peer;
			try
			{
				_listener.Sending?.Invoke(to);
				// Not async: concurrent Socket.SendToAsync(ReadOnlyMemory, SocketFlags, SocketAddress, CancellationToken) on one socket throws NRE/ArgumentException.
				_ = _listener.Socket.SendTo(datagram.Span, SocketFlags.None, to);
			}
			catch (SocketException exception) when (UdpSocketErrors.IsTransient(exception))
			{
				// A datagram that cannot leave, as when a route fails briefly, is lost like any other (RFC 8085, Section 5.2), and the application learns of it (RFC 6347, Section 4.1.1.1).
				ErrorReported?.Invoke(exception);
			}

			return default;
		}

		//= 9147-4.4-2
		public override bool TryGetPathMtu(out int pathMtu)
		{
			return UdpSocketOptions.TryGetPathMtu(_listener.Socket, Peer, out pathMtu);
		}

		/// <remarks>The listener ends a connection with what its calls are to throw, as when its client started over; only a failure of its socket is the transport's.</remarks>
		public override Exception Failure(Exception exception, bool sending)
		{
			return exception is SocketException ? base.Failure(exception, sending) : exception;
		}

		public override void Stop()
		{
			End(null, forgotten: false);
		}

		/// <remarks>
		/// The path takes no more datagrams, but keeps its routes and may still take on the connection's alert (<see cref="HandOff" />), which then answers in place of the connection; the datagrams that wait go back to the pool, and a receive that waits returns the end of the datagrams.
		/// </remarks>
		public override void ReceivingStopped()
		{
			bool waiting;
			lock (_sync)
			{
				_closed = true;
				waiting = _waiting;
				_waiting = false;
			}

			if (waiting)
			{
				_wait.SetResult(-1);
			}

			ReturnQueued();
		}

		/// <summary>
		/// Answers the client with the failed session's alert in place of the released connection until <paramref name="deadline" />, when a timer forgets the path.
		/// Returns false for an expired deadline, an unrouted path, or a full MaxPendingHandshakes alert quota.
		/// The datagrams that wait go back to the pool.
		/// </summary>
		//= 6347-4.2.7-1 9147-5.10-1
		public override bool HandOff(FailureAlert alert, long deadline, long now, TimeProvider time)
		{
			TimeSpan remaining = Timestamps.Until(time, now, deadline);
			if (remaining <= TimeSpan.Zero || !_listener.TryStartLingering(this))
			{
				return false;
			}

			ITimer timer;
			try
			{
				timer = Timers.Create(time, LingeredCallback, this, remaining, Timeout.InfiniteTimeSpan);
			}
			catch (Exception)
			{
				// Without the timer nothing would forget the path, so the slot goes back and the release forgets it.
				_listener.StopLingering();
				throw;
			}

			bool taken;
			lock (_sync)
			{
				// The listener or the newly armed timer may already have removed the route.
				taken = !_forgotten;
				if (taken)
				{
					Volatile.Write(ref _lingering, new Lingering(alert, deadline, time, timer));
				}
			}

			if (!taken)
			{
				StopTimer(timer);
				_listener.StopLingering();
				return false;
			}

			ReturnQueued();
			return true;
		}

		/// <summary>Once the connection is released: forgets the path, unless it answers in place of the connection, and returns the buffers it holds.</summary>
		/// <param name="received">Whether the inbound pump ended, which then holds no datagram of the path's.</param>
		public override void Release(bool received)
		{
			if (Volatile.Read(ref _lingering) is null)
			{
				Forget(null);
			}

			ReturnQueued();
			if (received)
			{
				ReturnCurrent();
			}
		}

		public int GetResult(short token)
		{
			return _wait.GetResult(token);
		}

		public ValueTaskSourceStatus GetStatus(short token)
		{
			return _wait.GetStatus(token);
		}

		public void OnCompleted(Action<object?> continuation, object? state, short token, ValueTaskSourceOnCompletedFlags flags)
		{
			_wait.OnCompleted(continuation, state, token, flags);
		}

		/// <summary>Takes the routes of the path out of the listener's tables, unless they went before, or the path is not at <paramref name="address" />.</summary>
		private bool Unroute(SocketAddress? address)
		{
			lock (_listener._lock)
			{
				if (!IsRouted || (address is not null && !address.Equals(Peer)))
				{
					return false;
				}

				IsRouted = false;
				_listener._byAddress.Remove(Peer);
				foreach (UInt128 key in _connectionIds)
				{
					_listener._byConnectionId.Remove(key);
				}

				return true;
			}
		}

		private Taken Take(Posted posted)
		{
			lock (_sync)
			{
				if (_closed)
				{
					return Taken.Closed;
				}

				if (_waiting)
				{
					_waiting = false;
					_current = posted;
					return Taken.Handed;
				}

				if (_queue.Count >= _capacity)
				{
					return Taken.Full;
				}

				if (_queuedBytes > QueuedBytesLimit - posted.Buffer.Length)
				{
					return Taken.TooManyBytes;
				}

				_queuedBytes += posted.Buffer.Length;
				_queue.Enqueue(posted);
				return Taken.Queued;
			}
		}

		private void ReturnCurrent()
		{
			if (_current.Buffer is { } buffer)
			{
				_current = default;
				_pool.Return(buffer);
			}
		}

		private void ReturnQueued()
		{
			while (true)
			{
				Posted posted;
				lock (_sync)
				{
					if (!_queue.TryDequeue(out posted))
					{
						return;
					}

					_queuedBytes -= posted.Buffer.Length;
				}

				_pool.Return(posted.Buffer);
			}
		}

		/// <summary>
		/// Answers a datagram with the alert of the failed session, as the session did: until the deadline, at most once per 100 ms, and to the peer.
		/// When the application's clock throws, the datagram gets no answer.
		/// That is logged once at Warning and then at Debug, as anyone who sends from the client's address makes the path read the clock.
		/// </summary>
		//= 6347-4.2.7-1 9147-5.10-1
		private void AnswerWithAlert(Lingering lingering, ReadOnlySpan<byte> datagram)
		{
			if (datagram.IsEmpty)
			{
				return;
			}

			bool answers;
			try
			{
				long now = lingering.Time.GetTimestamp();
				answers = now < lingering.Deadline && lingering.Alert.TryResend(lingering.Time, now);
			}
			catch (Exception exception)
			{
				LogLevel level = _answerFailureWarned ? LogLevel.Debug : LogLevel.Warning;
				_answerFailureWarned = true;
				if (_listener._logger.IsEnabled(level))
				{
					_listener._logger.LingerAnswerFailed(level, exception, _listener.LocalEndPoint, SocketAddresses.ToEndPoint(Peer));
				}

				return;
			}

			if (!answers)
			{
				return;
			}

			_listener.SendTo(lingering.Alert.Datagram, Peer);
			ILogger logger = _listener._context.EngineLogger;
			if (logger.IsEnabled(LogLevel.Debug))
			{
				logger.AlertSent(lingering.Alert.Level, lingering.Alert.Description, SocketAddresses.ToEndPoint(Peer));
			}
		}

		/// <summary>Stops the timer of the alert's deadline, whose clock is the application's: what it throws is logged, as nobody waits for it.</summary>
		private void StopTimer(ITimer timer)
		{
			try
			{
				timer.Dispose();
			}
			catch (Exception exception)
			{
				_listener._logger.LingerTimerFailed(exception, _listener.LocalEndPoint, SocketAddresses.ToEndPoint(Peer));
			}
		}

		private readonly record struct Posted(byte[] Buffer, int Length, SocketAddress Sender);

		/// <summary>What a path keeps to answer with its released connection's alert.</summary>
		private sealed record Lingering(FailureAlert Alert, long Deadline, TimeProvider Time, ITimer Timer);

		private enum Taken
		{
			Queued,

			Handed,

			Full,

			/// <summary>The bytes of the queue's buffers would go beyond <see cref="QueuedBytesLimit" />.</summary>
			TooManyBytes,

			Closed
		}
	}
}
