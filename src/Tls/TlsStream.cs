using System.Buffers;
using System.Security.Cryptography;
using Tls.Connections;
using Tls.Records;

namespace Tls;

/// <summary>TLS over a stream, such as a NetworkStream.
/// After the handshake, the <see cref="Stream" /> members read and write application data.</summary>
/// <remarks>
/// <para>
/// Call <see cref="HandshakeAsync" /> first.
/// One read and one write may be in flight at a time.
/// A second concurrent read or write throws a <see cref="NotSupportedException" />.
/// </para>
/// <para>
/// When no plaintext is buffered, a read uses the caller's buffer if it can hold the next record's content.
/// A TLS 1.3 record opens there before its type is known, so a read may write to any part of the buffer, past the bytes it returns, also when it returns 0 or throws.
/// Records start at one estimated TCP segment to limit first-byte latency, grow to full size over the first 128 KiB and start small again after half a second of inactivity.
/// An idle connection with no outstanding data holds no record or plaintext buffer.
/// With no buffered input, a read first waits on the inner stream with an empty buffer.
/// A partial record keeps its buffer while waiting for the remaining bytes.
/// Plaintext buffers go back to the pool cleared.
/// </para>
/// <para>
/// A read returns 0 once the peer's close_notify arrived.
/// It throws an <see cref="IOException" /> when the inner stream ends without one, so a truncation never passes for the end of the data (RFC 9846, Section 6.1).
/// A read of no bytes waits until a record has delivered data for the next read, then returns 0.
/// </para>
/// <para>
/// A pre-canceled token cancels an otherwise valid call without changing connection state.
/// Canceling a read leaves the connection usable.
/// Canceling a partially sealed write ends the write side without close_notify, so the peer can detect truncation.
/// Later writes throw <see cref="IOException" /> with the cancellation as its inner exception.
/// Canceling an active <see cref="HandshakeAsync" /> abandons the handshake and attempts to send user_canceled and close_notify (RFC 9846, Section 6.1); once the handshake is complete but for the sending of its last messages, canceling completes the call, and the connection is open.
/// Canceling <see cref="NegotiateClientCertificateAsync" /> closes the connection.
/// </para>
/// <para>
/// A failure ends the connection.
/// Pending calls and later reads, writes, key updates, shutdowns and negotiations throw it, except that reads first return the data that came before, and the end of the data once the peer's close_notify arrived.
/// The engine's fatal alert goes out as best effort and surfaces as <see cref="TlsException.Alert" />.
/// The engine logs each alert that it queues or receives.
/// </para>
/// <para>
/// Disposing sends close_notify, or user_canceled and close_notify during the handshake, as best effort within a second.
/// It fails what is pending with an <see cref="ObjectDisposedException" />, and disposes the inner stream unless it was left open.
/// </para>
/// <para>
/// The synchronous members wait for the asynchronous ones.
/// Code running in a connection step, including the engine's logger and clock and the caller's buffer accessors, must neither block nor reenter the stream to change its state.
/// Reentrant changes throw <see cref="InvalidOperationException" />.
/// <see cref="ConnectionInfo" /> and <see cref="IsKeyingMaterialExportComplete" /> can be read from anywhere.
/// </para>
/// </remarks>
public sealed class TlsStream : Stream
{
	private readonly Core _core;

	/// <param name="innerStream">The readable and writable stream carrying TLS records.</param>
	/// <param name="configuration">The client or server configuration, whose settings the engine keeps alive until the stream is disposed, even after the configuration is disposed.</param>
	/// <param name="leaveInnerStreamOpen">Whether disposing this stream leaves <paramref name="innerStream" /> open.</param>
	/// <param name="options">Options to copy, or null for the defaults.</param>
	public TlsStream(Stream innerStream, TlsConfiguration configuration, bool leaveInnerStreamOpen = false, TlsEngineOptions? options = null)
	{
		ArgumentNullException.ThrowIfNull(innerStream);
		ArgumentNullException.ThrowIfNull(configuration);
		if (!innerStream.CanRead || !innerStream.CanWrite)
		{
			throw new ArgumentException("The inner stream must read and write.", nameof(innerStream));
		}

		_core = new Core(this, configuration, options, new StreamEdge.ForStream(innerStream, leaveInnerStreamOpen));
	}

	/// <summary>The negotiated parameters and authenticated identity described by <see cref="TlsConnectionInfoBase" />, or null until the handshake completes.</summary>
	public TlsConnectionInfo? ConnectionInfo => (TlsConnectionInfo?)_core.Info;

	/// <summary>
	/// Whether <see cref="CompleteKeyingMaterialExport" /> has erased the secrets required by <see cref="ExportKeyingMaterial(ReadOnlySpan{byte}, Span{byte})" /> and disabled further exports.
	/// </summary>
	//= 9846-F.1.4-1
	public bool IsKeyingMaterialExportComplete => _core.IsKeyingMaterialExportComplete;

	/// <summary>True until the stream is disposed.</summary>
	public override bool CanRead => !_core.IsDisposed;

	/// <summary>True until the stream is disposed.</summary>
	public override bool CanWrite => !_core.IsDisposed;

	/// <inheritdoc />
	public override bool CanSeek => false;

	/// <exception cref="NotSupportedException">Always.</exception>
	public override long Length => throw new NotSupportedException();

	/// <exception cref="NotSupportedException">Always.</exception>
	public override long Position
	{
		get => throw new NotSupportedException();
		set => throw new NotSupportedException();
	}

	/// <summary>Observes alerts as the stream drains the engine's queue.</summary>
	internal Action<TlsAlert>? AlertObserved
	{
		get => _core.AlertObserved;
		set => _core.AlertObserved = value;
	}

	/// <inheritdoc cref="Connection.ClosingClock" />
	internal TimeProvider ClosingClock
	{
		get => _core.ClosingClock;
		set => _core.ClosingClock = value;
	}

	/// <summary>Pool for plaintext buffers, including synchronous I/O buffers, which are cleared on return.</summary>
	internal ArrayPool<byte> PlaintextPool
	{
		get => _core.PlaintextPool;
		set => _core.PlaintextPool = value;
	}

	/// <summary>Number of rented record and plaintext buffers held by the stream.</summary>
	internal int BuffersHeld => _core.BuffersHeld;

	/// <summary>Whether application data records are sized (<see cref="RecordSizer" />); full-sized otherwise.</summary>
	internal bool SizesRecords
	{
		get => _core.SizesRecords;
		set => _core.SizesRecords = value;
	}

	/// <summary>Runs <paramref name="action" /> inside a connection step.</summary>
	internal void WithCore(Action<EngineCore> action)
	{
		_core.WithCore(action);
	}

	/// <inheritdoc cref="Connection.WakePump" />
	internal void WakePump(bool outbound)
	{
		_core.WakePump(outbound);
	}

	/// <summary>
	/// Runs the handshake once, without a TLS handshake timeout.
	/// Cancellation or disposal abandons an active handshake.
	/// The configuration's callbacks run on the thread pool; those that take a token, such as the validation of a certificate, get one of their own, canceled when the handshake is given up, or for a call of the session store at SessionStoreTimeout, while RawPublicKeyValidationCallback and SignedCertificateTimestampValidationCallback, which take none, run to their end.
	/// What the validator, RawPublicKeyValidationCallback, SignedCertificateTimestampValidationCallback, the configuration selector or the PSK resolver throws ends the handshake with internal_error and is thrown as it is, except that a CryptographicException of a validation or of those two callbacks is thrown as a <see cref="TlsException" />; a session store that fails is logged, and the handshake goes on.
	/// </summary>
	/// <exception cref="TlsException">The handshake failed, or the peer refused it.</exception>
	/// <exception cref="System.Security.Authentication.AuthenticationException">The peer's certificate was refused.</exception>
	/// <exception cref="IOException">The inner stream failed, or ended during the handshake.</exception>
	/// <exception cref="OperationCanceledException">The token was canceled.</exception>
	/// <exception cref="ObjectDisposedException">The stream was disposed.</exception>
	/// <exception cref="InvalidOperationException">The handshake has already started.</exception>
	public ValueTask HandshakeAsync(CancellationToken cancellationToken = default)
	{
		return _core.HandshakeAsync(cancellationToken);
	}

	/// <summary>
	/// Server, TLS 1.3: requests a client certificate after the handshake, and completes once it is validated.
	/// A new <see cref="ConnectionInfo" /> then holds it.
	/// Reads go on meanwhile.
	/// Application data that arrives with no read waiting is kept for later reads until 64 KiB wait.
	/// Past that, the stream reads only as the application reads.
	/// Canceling closes the connection with close_notify, as the request is in the session.
	/// </summary>
	/// <exception cref="InvalidOperationException">The connection is not an established TLS 1.3 server, the client did not offer post-handshake authentication, an external PSK authenticated the session, the configuration accepts raw public keys alone and the handshake asked for none, or either endpoint closed the connection.</exception>
	/// <exception cref="NotSupportedException">A client certificate negotiation is in progress.</exception>
	/// <exception cref="System.Security.Authentication.AuthenticationException">The client sent no certificate, or validation refused it.</exception>
	/// <exception cref="IOException">The connection ended or failed before the client answered.</exception>
	public ValueTask NegotiateClientCertificateAsync(CancellationToken cancellationToken = default)
	{
		return _core.NegotiateClientCertificateAsync(cancellationToken);
	}

	/// <summary>
	/// Sends close_notify after what was written, and completes once the inner stream took it.
	/// Reading goes on until the peer's close_notify.
	/// Canceling before close_notify was sealed leaves the write side open; a call after a later cancellation waits for the close_notify that is on its way.
	/// Once the write side closed, a call completes at once.
	/// </summary>
	/// <exception cref="NotSupportedException">A write or shutdown is already in progress.</exception>
	public ValueTask ShutdownAsync(CancellationToken cancellationToken = default)
	{
		return _core.ShutdownAsync(cancellationToken);
	}

	/// <summary>RFC 5705 / RFC 9846 exporter without a context.</summary>
	/// <inheritdoc cref="ExportKeyingMaterial(ReadOnlySpan{byte}, ReadOnlySpan{byte}, Span{byte})" />
	public void ExportKeyingMaterial(ReadOnlySpan<byte> label, Span<byte> destination)
	{
		_core.ExportKeyingMaterial(label, destination);
	}

	/// <summary>RFC 5705 / RFC 9846 exporter with a context of at most 65535 bytes.</summary>
	/// <param name="label">
	/// Up to 249 ASCII bytes, and in TLS 1.3 at least one.
	/// The labels TLS gives its own PRF are refused: "client finished", "server finished", "master secret", "key expansion" (RFC 5705, Section 6) and "extended master secret" (RFC 7627).
	/// </param>
	/// <param name="context">The context, which may be empty; in TLS 1.2 an empty one differs from none (RFC 5705, Section 4).</param>
	/// <param name="destination">The buffer that the keying material fills.</param>
	/// <exception cref="ArgumentException">The label is too long, empty in TLS 1.3, contains non-ASCII bytes, or is reserved by TLS.</exception>
	/// <exception cref="ArgumentOutOfRangeException">The context exceeds 65535 bytes, or in TLS 1.3 the destination exceeds 255 times the negotiated hash length.</exception>
	/// <exception cref="InvalidOperationException">
	/// The handshake is not complete, the session lacks the extended master secret (<see cref="TlsClientOptionsBase.AllowLegacyMainSecret" />), <see cref="CompleteKeyingMaterialExport" /> was called, or the call comes from code that the stream runs within its own steps.
	/// The exporter reads the session's secrets, so it is not a query.
	/// </exception>
	/// <exception cref="ObjectDisposedException">The stream is disposed.</exception>
	public void ExportKeyingMaterial(ReadOnlySpan<byte> label, ReadOnlySpan<byte> context, Span<byte> destination)
	{
		_core.ExportKeyingMaterial(label, context, destination);
	}

	/// <summary>
	/// Declares keying material export complete and immediately erases the exporter secrets (RFC 9846, Appendix F.1.4).
	/// <see cref="ExportKeyingMaterial(ReadOnlySpan{byte}, Span{byte})" /> throws from then on.
	/// TLS 1.3 erases the exporter secret and TLS 1.2 erases the master secret.
	/// Tickets hold their own copies and still resume.
	/// Repeated calls have no effect.
	/// </summary>
	/// <exception cref="InvalidOperationException">The handshake is not complete.</exception>
	/// <exception cref="ObjectDisposedException">The stream is disposed.</exception>
	//= 9846-F.1.4-1
	public void CompleteKeyingMaterialExport()
	{
		_core.CompleteKeyingMaterialExport();
	}

	/// <summary>TLS 1.3: replaces the keys this side writes with, as <see cref="TlsEngineBase.UpdateKeys" /> describes.</summary>
	/// <remarks>
	/// It may be called while reads and writes are in progress, and the KeyUpdate goes out without another write.
	/// The peer's own KeyUpdate takes effect as the application reads.
	/// </remarks>
	/// <exception cref="IOException">The connection failed; an exception of another type that ended it is thrown as it is.</exception>
	/// <exception cref="ObjectDisposedException">The stream was disposed.</exception>
	/// <inheritdoc cref="TlsEngineBase.UpdateKeys" />
	public bool UpdateKeys(bool requestPeerUpdate = false)
	{
		return _core.UpdateKeys(requestPeerUpdate);
	}

	/// <inheritdoc cref="Read(Span{byte})" />
	public override int Read(byte[] buffer, int offset, int count)
	{
		ValidateBufferArguments(buffer, offset, count);
		return Read(buffer.AsSpan(offset, count));
	}

	/// <summary>Reads application data into <paramref name="buffer" />, waiting for a record that delivers some, as <see cref="ReadAsync(Memory{byte}, CancellationToken)" />.</summary>
	/// <returns>The bytes read; 0 once the peer's close_notify arrived, and for a read of no bytes once data waits.</returns>
	public override int Read(Span<byte> buffer)
	{
		StepGate.ThrowIfInAnyStep();
		if (buffer.IsEmpty)
		{
			return Wait(ReadAsync(Memory<byte>.Empty));
		}

		// A read takes at most one record's worth.
		// TLS 1.3 content types, padding and preceding empty records can touch bytes beyond the returned plaintext, so all of it is cleared, not only the bytes read.
		int length = Math.Min(buffer.Length, TlsEngine.MaxPlaintextRecordSize);
		byte[] rented = _core.PlaintextPool.Rent(length);
		try
		{
			int read = Wait(ReadAsync(rented.AsMemory(0, length)));
			rented.AsSpan(0, read).CopyTo(buffer);
			return read;
		}
		finally
		{
			CryptographicOperations.ZeroMemory(rented.AsSpan(0, length));
			_core.PlaintextPool.Return(rented);
		}
	}

	/// <inheritdoc cref="ReadAsync(Memory{byte}, CancellationToken)" />
	public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
	{
		ValidateBufferArguments(buffer, offset, count);
		return ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();
	}

	/// <summary>Reads the application data that the peer sent into <paramref name="buffer" />, waiting for a record that delivers some when none waits.</summary>
	/// <remarks>
	/// If the memory of <paramref name="buffer" /> throws as its span is taken, as a MemoryManager may, the read throws that exception, takes no data, and the connection goes on.
	/// </remarks>
	/// <returns>The bytes read; 0 once the peer's close_notify arrived, and for a read of no bytes once data waits.</returns>
	/// <exception cref="InvalidOperationException">The handshake has not completed.</exception>
	/// <exception cref="NotSupportedException">Another read is in progress.</exception>
	/// <exception cref="ObjectDisposedException">The stream was disposed.</exception>
	/// <exception cref="IOException">
	/// The connection failed, for example with a <see cref="TlsException" />, or the inner stream ended without close_notify.
	/// Thrown once the data that came before was read, and not once the peer's close_notify arrived.
	/// </exception>
	/// <exception cref="OperationCanceledException">The token was canceled; the connection goes on.</exception>
	public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
	{
		return _core.ReadAsync(buffer, cancellationToken);
	}

	/// <inheritdoc cref="Write(ReadOnlySpan{byte})" />
	public override void Write(byte[] buffer, int offset, int count)
	{
		ValidateBufferArguments(buffer, offset, count);
		Write(buffer.AsSpan(offset, count));
	}

	/// <summary>Writes <paramref name="buffer" /> as application data, as <see cref="WriteAsync(ReadOnlyMemory{byte}, CancellationToken)" />.</summary>
	public override void Write(ReadOnlySpan<byte> buffer)
	{
		StepGate.ThrowIfInAnyStep();
		byte[] rented = _core.PlaintextPool.Rent(buffer.Length);
		try
		{
			buffer.CopyTo(rented);
			Wait(WriteAsync(rented.AsMemory(0, buffer.Length)));
		}
		finally
		{
			CryptographicOperations.ZeroMemory(rented.AsSpan(0, buffer.Length));
			_core.PlaintextPool.Return(rented);
		}
	}

	/// <inheritdoc cref="WriteAsync(ReadOnlyMemory{byte}, CancellationToken)" />
	public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
	{
		ValidateBufferArguments(buffer, offset, count);
		return WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();
	}

	/// <summary>
	/// Writes <paramref name="buffer" /> in records within the negotiated limits and completes once the inner stream accepts them.
	/// An empty write performs the usual pre-send checks and sends no record.
	/// </summary>
	/// <remarks>
	/// If the memory of <paramref name="buffer" /> throws as its span is taken, the write throws that exception.
	/// Once part of the write was sealed, the write side then ends, as for a cancellation.
	/// </remarks>
	/// <exception cref="InvalidOperationException">The handshake has not completed.</exception>
	/// <exception cref="NotSupportedException">Another write is in progress.</exception>
	/// <exception cref="ObjectDisposedException">The stream was disposed.</exception>
	/// <exception cref="IOException">
	/// The stream is closed for writing, as after <see cref="ShutdownAsync" /> or, in TLS 1.2, the peer's close_notify.
	/// Or the connection failed, or an earlier write was given up partway.
	/// </exception>
	/// <exception cref="OperationCanceledException">The token was canceled; once part of the write was sealed, the write side ends.</exception>
	public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
	{
		return _core.WriteAsync(buffer, cancellationToken);
	}

	/// <summary>Begins <see cref="ReadAsync(byte[], int, int, CancellationToken)" /> on the calling thread, which <see cref="EndRead(IAsyncResult)" /> ends.</summary>
	/// <remarks>The base <see cref="Stream" /> would run a blocking call on the thread pool, where the check for blocking calls within a step cannot see it.</remarks>
	public override IAsyncResult BeginRead(byte[] buffer, int offset, int count, AsyncCallback? callback, object? state)
	{
		return TaskToAsyncResult.Begin(ReadAsync(buffer, offset, count, CancellationToken.None), callback, state);
	}

	/// <inheritdoc />
	public override int EndRead(IAsyncResult asyncResult)
	{
		return TaskToAsyncResult.End<int>(asyncResult);
	}

	/// <summary>Begins <see cref="WriteAsync(byte[], int, int, CancellationToken)" /> on the calling thread, which <see cref="EndWrite(IAsyncResult)" /> ends.</summary>
	/// <remarks>The base <see cref="Stream" /> would run a blocking call on the thread pool, where the check for blocking calls within a step cannot see it.</remarks>
	public override IAsyncResult BeginWrite(byte[] buffer, int offset, int count, AsyncCallback? callback, object? state)
	{
		return TaskToAsyncResult.Begin(WriteAsync(buffer, offset, count, CancellationToken.None), callback, state);
	}

	/// <inheritdoc />
	public override void EndWrite(IAsyncResult asyncResult)
	{
		TaskToAsyncResult.End(asyncResult);
	}

	/// <summary>Checks the stream state because each write already flushes its records to the inner stream.</summary>
	public override void Flush()
	{
		_core.Flush();
	}

	/// <inheritdoc cref="Flush" />
	public override Task FlushAsync(CancellationToken cancellationToken)
	{
		if (cancellationToken.IsCancellationRequested)
		{
			return Task.FromCanceled(cancellationToken);
		}

		try
		{
			_core.Flush();
			return Task.CompletedTask;
		}
		catch (Exception exception)
		{
			return Task.FromException(exception);
		}
	}

	/// <exception cref="NotSupportedException">Always.</exception>
	public override long Seek(long offset, SeekOrigin origin)
	{
		throw new NotSupportedException();
	}

	/// <exception cref="NotSupportedException">Always.</exception>
	public override void SetLength(long value)
	{
		throw new NotSupportedException();
	}

	/// <inheritdoc />
	protected override void Dispose(bool disposing)
	{
		try
		{
			if (disposing)
			{
				StepGate.ThrowIfInAnyStep();
				Wait(_core.DisposeAsync());
			}
		}
		finally
		{
			base.Dispose(disposing);
		}
	}

	/// <inheritdoc cref="Dispose(bool)" />
	public override async ValueTask DisposeAsync()
	{
		try
		{
			await _core.DisposeAsync().ConfigureAwait(false);
		}
		finally
		{
			GC.SuppressFinalize(this);
		}
	}

	private static T Wait<T>(ValueTask<T> pending)
	{
		return pending.IsCompleted ? pending.GetAwaiter().GetResult() : pending.AsTask().GetAwaiter().GetResult();
	}

	private static void Wait(ValueTask pending)
	{
		if (pending.IsCompleted)
		{
			pending.GetAwaiter().GetResult();
		}
		else
		{
			pending.AsTask().GetAwaiter().GetResult();
		}
	}

	/// <summary>
	/// A read takes the plaintext that waits.
	/// Otherwise it delivers the next record into the caller's buffer when it fits, or into a pool buffer, which goes back cleared once read.
	/// A write seals the caller's memory chunk by chunk.
	/// </summary>
	private sealed class Core : StreamConnection
	{
		private const int MinimumPlaintextLength = 4096;

		private readonly Operation<int> _read;
		private readonly Operation<bool> _write;

		private Memory<byte> _readBuffer;

		/// <summary>Whether the last destination given was the caller's buffer.</summary>
		private bool _direct;

		/// <summary>
		/// The plaintext that waits for the reads, in the pool buffers that records were decrypted into.
		/// The full buffers are in <see cref="_full" />, in order, then comes <see cref="_plaintext" />, which the next record goes into when it has room.
		/// </summary>
		private Queue<Plaintext>? _full;
		private Plaintext? _plaintext;
		private Plaintext? _sparePlaintext;
		private int _waiting;

		/// <summary>The rest of the memory of the write in progress, and whether any of it was sealed.</summary>
		private ReadOnlyMemory<byte> _writeSource;
		private bool _writeStarted;

		public Core(TlsStream owner, TlsConfiguration configuration, TlsEngineOptions? options, StreamEdge edge)
			: base(owner, configuration, options, edge)
		{
			_read = new Operation<int>(this);
			_write = new Operation<bool>(this);
		}

		public ArrayPool<byte> PlaintextPool { get; set; } = StreamBufferPool.Instance;

		public int BuffersHeld
		{
			get
			{
				using Step step = Gate.Enter();
				return Edge.BuffersHeld + (_plaintext is null ? 0 : 1) + (_full?.Count ?? 0);
			}
		}

		protected override bool WantsRecords => _read.IsPending && _waiting is 0;

		protected override long PlaintextHeld => _waiting;

		protected override bool HasPlaintext => _write.IsPending && !_writeSource.IsEmpty;

		public ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken)
		{
			using (Step step = Gate.Enter())
			{
				ThrowIfDisposed();
				if (State is not ConnectionState.Open)
				{
					ThrowIfNotOpen();
				}

				if (cancellationToken.IsCancellationRequested)
				{
					return ValueTask.FromCanceled<int>(cancellationToken);
				}

				if (!_read.TryRent())
				{
					throw new NotSupportedException("A read is in progress already: the stream takes one read at a time.");
				}

				if (_waiting is not 0)
				{
					try
					{
						return new ValueTask<int>(buffer.IsEmpty ? 0 : Take(buffer.Span));
					}
					finally
					{
						_read.Return();
						// Consuming buffered data lets certificate negotiation resume reading the client's response.
						WakeInbound(step);
					}
				}

				if (ReadEnded || Terminal is not null)
				{
					_read.Return();
					return !ReadEnded && Terminal is { } terminal ? ValueTask.FromException<int>(terminal) : new ValueTask<int>(0);
				}

				_readBuffer = buffer;
				_read.Park(cancellationToken);
				ProcessInbound(step);
				_read.RegisterCancellation();
			}

			return _read.Task;
		}

		//= 5246-6.2.1-6 9846-5.1-14
		public ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken)
		{
			using (Step step = Gate.Enter())
			{
				ThrowIfNotOpen();
				if (cancellationToken.IsCancellationRequested)
				{
					return ValueTask.FromCanceled(cancellationToken);
				}

				if (WriteFailure() is { } failure)
				{
					return ValueTask.FromException(failure);
				}

				if (!_write.TryRent())
				{
					throw new NotSupportedException("A write is in progress already: the stream takes one write at a time.");
				}

				if (buffer.IsEmpty)
				{
					_write.Return();
					return default;
				}

				_writeSource = buffer;
				_writeStarted = false;
				_write.Park(cancellationToken);
				_write.RegisterCancellation();
				Send(step);
			}

			return _write.AsValueTask;
		}

		public ValueTask ShutdownAsync(CancellationToken cancellationToken)
		{
			if (_write.InUse)
			{
				throw new NotSupportedException("A write is in progress: shut down once it completed.");
			}

			return CloseAsync(cancellationToken);
		}

		public void Flush()
		{
			using Step step = Gate.Enter();
			ThrowIfDisposed();
			if (Terminal is { } terminal)
			{
				throw terminal;
			}

			if (_write.InUse)
			{
				throw new NotSupportedException("A write is in progress: the stream takes one write at a time.");
			}
		}

		public override void Cancel(in Step step, Operation operation)
		{
			if (operation == _read)
			{
				_readBuffer = default;
				_read.Fail(step, new OperationCanceledException(operation.Token));
			}
			else if (operation == _write)
			{
				EndWrite(step, new OperationCanceledException(operation.Token));
			}
			else
			{
				base.Cancel(step, operation);
			}
		}

		protected override bool TryGetDestination(scoped in Step step, int openedLength, int contentLength, out Span<byte> destination)
		{
			if (_read.IsPending && _waiting is 0 && !_readBuffer.IsEmpty && _readBuffer.Length >= contentLength)
			{
				try
				{
					destination = _readBuffer.Span;
				}
				catch (Exception exception)
				{
					// A failing buffer accessor leaves the record available for the next read.
					_readBuffer = default;
					_read.Fail(step, exception);
					destination = default;
					return false;
				}

				_direct = true;
				return true;
			}

			_direct = false;
			if (_plaintext is not { } last || last.Free < openedLength)
			{
				byte[] array = PlaintextPool.Rent(Math.Max(MinimumPlaintextLength, openedLength));
				if (_plaintext is { } full)
				{
					(_full ??= new Queue<Plaintext>()).Enqueue(full);
				}

				last = _sparePlaintext ?? new Plaintext();
				_sparePlaintext = null;
				last.Array = array;
				_plaintext = last;
			}

			// No more room than is cleared: TLS 1.2 with no limit negotiated opens a record before it finds it overlong.
			last.Dirty = Math.Max(last.Dirty, last.End + openedLength);
			destination = last.Array.AsSpan(last.End, openedLength);
			return true;
		}

		protected override void Delivered(in Step step, int written)
		{
			if (_direct)
			{
				_direct = false;
				if (written is not 0)
				{
					_readBuffer = default;
					_read.Complete(step, written);
				}

				return;
			}

			if (_plaintext is not { } plaintext)
			{
				return;
			}

			plaintext.End += written;
			_waiting += written;
			if (plaintext.Start == plaintext.End)
			{
				_plaintext = null;
				Return(plaintext);
			}

			if (_read.IsPending && _waiting is not 0)
			{
				CompleteRead(step);
			}
		}

		protected override void ReadsEnded(in Step step)
		{
			if (_read.IsPending && _waiting is 0)
			{
				_readBuffer = default;
				if (!ReadEnded && Terminal is { } terminal)
				{
					_read.Fail(step, terminal);
				}
				else
				{
					_read.Complete(step, 0);
				}
			}
		}

		protected override void ReadingDone(in Step step)
		{
		}

		protected override bool TryGetPlaintext(scoped in Step step, out ReadOnlySpan<byte> plaintext)
		{
			if (!HasPlaintext)
			{
				plaintext = default;
				return false;
			}

			try
			{
				plaintext = _writeSource.Span;
				return true;
			}
			catch (Exception exception)
			{
				EndWrite(step, exception);
				plaintext = default;
				return false;
			}
		}

		protected override void PlaintextSealed(in Step step, int length)
		{
			_writeSource = _writeSource.Slice(length);
			_writeStarted |= length is not 0;
		}

		protected override void Flushed(in Step step)
		{
			if (_write.IsPending && _writeSource.IsEmpty)
			{
				_write.Complete(step, true);
			}
		}

		protected override void WritesEnded(in Step step)
		{
			if (_write.IsPending && WriteFailure() is { } failure)
			{
				_writeSource = default;
				_write.Fail(step, failure);
			}
		}

		protected override void PlaintextDisposing(in Step step, ObjectDisposedException disposed)
		{
			_readBuffer = default;
			_read.Fail(step, disposed);
			if (_write.IsPending)
			{
				EndWrite(step, disposed);
			}
		}

		protected override void Released(in Step step)
		{
			if (_plaintext is { } plaintext)
			{
				_plaintext = null;
				Return(plaintext);
			}

			while (_full?.TryDequeue(out Plaintext? full) is true)
			{
				Return(full);
			}

			_full = null;
			_sparePlaintext = null;
			_waiting = 0;
		}

		/// <summary>
		/// Ends the write in progress with <paramref name="error" />.
		/// A write given up partway ends the write side, as the peer would otherwise take what went out of it for a whole message.
		/// </summary>
		private void EndWrite(in Step step, Exception error)
		{
			bool partway = _writeStarted && !_writeSource.IsEmpty;
			_writeSource = default;
			_write.Fail(step, error);
			if (partway)
			{
				AbortWrites(step, error);
			}
		}

		private void CompleteRead(in Step step)
		{
			int read;
			try
			{
				read = _readBuffer.IsEmpty ? 0 : Take(_readBuffer.Span);
			}
			catch (Exception exception)
			{
				_readBuffer = default;
				_read.Fail(step, exception);
				return;
			}

			_readBuffer = default;
			_read.Complete(step, read);
		}

		/// <summary>Copies the plaintext that waits into <paramref name="buffer" />, oldest first; a pool buffer goes back once read.</summary>
		private int Take(Span<byte> buffer)
		{
			if ((_full is { Count: > 0 } full ? full.Peek() : _plaintext) is not { } first)
			{
				return 0;
			}

			int taken = Math.Min(buffer.Length, first.End - first.Start);
			first.Array.AsSpan(first.Start, taken).CopyTo(buffer);
			first.Start += taken;
			_waiting -= taken;
			if (first.Start == first.End)
			{
				if (first == _plaintext)
				{
					_plaintext = null;
				}
				else
				{
					_full?.Dequeue();
				}

				Return(first);
			}

			return taken;
		}

		/// <summary>Clears the bytes the engine may have written, and gives the buffer back to the pool.</summary>
		private void Return(Plaintext plaintext)
		{
			byte[] array = plaintext.Array;
			CryptographicOperations.ZeroMemory(array.AsSpan(0, plaintext.Dirty));
			plaintext.Array = [];
			plaintext.Start = plaintext.End = plaintext.Dirty = 0;
			PlaintextPool.Return(array);
			_sparePlaintext ??= plaintext;
		}

		/// <summary>A buffer of plaintext: its bytes from <see cref="Start" /> to <see cref="End" /> wait, and its first <see cref="Dirty" /> are cleared before it goes back.</summary>
		private sealed class Plaintext
		{
			public byte[] Array { get; set; } = [];

			public int Start { get; set; }

			public int End { get; set; }

			public int Dirty { get; set; }

			public int Free => Array.Length - End;
		}
	}
}
