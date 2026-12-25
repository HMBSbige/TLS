using System.Buffers;
using System.Diagnostics.CodeAnalysis;
using System.IO.Pipelines;
using System.Security.Cryptography;
using Tls.Connections;
using Tls.Engine;
using Tls.Records;

namespace Tls;

/// <summary>TLS over an <see cref="IDuplexPipe" />, such as a Kestrel middleware connection.</summary>
/// <remarks>
/// <para>
/// Call <see cref="HandshakeAsync" /> first.
/// Then read plaintext from <see cref="Input" /> and write it to <see cref="Output" />.
/// One read and one flush may overlap.
/// A second concurrent read or flush throws an <see cref="InvalidOperationException" />.
/// </para>
/// <para>
/// Records decrypt directly into the plaintext buffers returned by the reader.
/// Read-ahead continues while less than 64 KiB is buffered or the application has examined all buffered data and is waiting for more.
/// A flush combines buffered writes into records that grow from one estimated TCP segment to full size over the first 128 KiB, as in <see cref="TlsStream" />.
/// An idle connection holds no buffer.
/// The pipe clears all bytes used or lent for plaintext before returning a buffer to the pool.
/// </para>
/// <para>
/// After the handshake, the pipe processes what the peer sends only while the application reads or a client certificate negotiation runs.
/// Keep a read pending to observe close_notify and answer the peer's KeyUpdate before sending more application data (RFC 9846, Section 4.7.3).
/// <see cref="ReadResult.IsCompleted" /> reports the peer's close_notify.
/// A read throws an <see cref="IOException" /> when the transport ends without one, so a truncation never passes for the end of the data (RFC 9846, Section 6.1).
/// </para>
/// <para>
/// Completing <see cref="Output" /> flushes what was written and then sends close_notify; a completion before the handshake completes sends it after the handshake's last messages.
/// <see cref="PipeWriter.CompleteAsync" /> completes once the transport took it, also when an earlier completion asked for it, but before the handshake completes it returns at once.
/// <see cref="PipeWriter.Complete" /> does not wait for the transport, and disposing waits for it at most a second.
/// Completing with an exception ends the write side instead: nothing more of the application's goes out, nor close_notify once the handshake completed, so the peer sees a truncation rather than the end of a failed response.
/// </para>
/// <para>
/// Cancellation of a pending flush stops the wait and leaves committed bytes queued for transmission.
/// If the token or <see cref="PipeWriter.CancelPendingFlush" /> cancels the flush before it commits, the bytes remain buffered for the next flush.
/// Write nothing while a flush is pending.
/// Once the peer reads no more, a flush drops what was written and returns <see cref="FlushResult.IsCompleted" />.
/// The peer reads no more once the transport's reader completed, or in TLS 1.2 after the peer's close_notify.
/// </para>
/// <para>
/// A token canceled before a call cancels it with no effect.
/// Canceling an active <see cref="HandshakeAsync" /> abandons the handshake and attempts to send user_canceled and close_notify (RFC 9846, Section 6.1); once the handshake is complete but for the sending of its last messages, canceling completes the call, and the connection is open.
/// Canceling <see cref="NegotiateClientCertificateAsync" /> closes the connection.
/// </para>
/// <para>
/// A failure ends the connection.
/// Pending calls and later reads, flushes, key updates and negotiations throw it, except that reads first return the data that came before, and the end of the data once the peer's close_notify arrived.
/// The engine's fatal alert goes out as best effort and surfaces as <see cref="TlsException.Alert" />.
/// </para>
/// <para>
/// Disposing sends close_notify after what was flushed, or user_canceled and close_notify during the handshake, as best effort within a second.
/// It fails what is pending with an <see cref="ObjectDisposedException" />, and completes the transport unless it was left open.
/// Buffers of a <see cref="ReadResult" /> or from <see cref="PipeWriter.GetMemory" /> that the application still holds go back to the pool once it advances.
/// </para>
/// <para>
/// Code running in a connection step, including the engine's logger and clock and the transport's GetSpan and Advance, must not reenter the pipe to change its state.
/// Reentrant changes throw <see cref="InvalidOperationException" />.
/// <see cref="ConnectionInfo" /> can be read from anywhere.
/// </para>
/// </remarks>
public sealed class TlsPipe : IDuplexPipe, IAsyncDisposable
{
	private readonly Core _core;

	/// <param name="transport">The pipe that carries incoming and outgoing TLS records.</param>
	/// <param name="configuration">The client or server configuration, whose settings the engine keeps alive until the pipe is disposed, even after the configuration is disposed.</param>
	/// <param name="leaveTransportOpen">Whether disposal leaves both ends of <paramref name="transport" /> open.</param>
	/// <param name="options">Options to copy, or null for the defaults.</param>
	public TlsPipe(IDuplexPipe transport, TlsConfiguration configuration, bool leaveTransportOpen = false, TlsEngineOptions? options = null)
	{
		ArgumentNullException.ThrowIfNull(transport);
		ArgumentNullException.ThrowIfNull(configuration);
		_core = new Core(this, configuration, options, new StreamEdge.ForPipe(transport, leaveTransportOpen));
	}

	/// <summary>The plaintext that the peer sent, readable once <see cref="HandshakeAsync" /> completes.</summary>
	public PipeReader Input => _core.Reader;

	/// <summary>The plaintext to send, writable once <see cref="HandshakeAsync" /> completes; a flush sends it.</summary>
	public PipeWriter Output => _core.Writer;

	/// <inheritdoc cref="TlsStream.ConnectionInfo" />
	public TlsConnectionInfo? ConnectionInfo => (TlsConnectionInfo?)_core.Info;

	/// <inheritdoc cref="TlsStream.IsKeyingMaterialExportComplete" />
	//= 9846-F.1.4-1
	public bool IsKeyingMaterialExportComplete => _core.IsKeyingMaterialExportComplete;

	/// <summary>Observes alerts as the pipe drains the engine's queue.</summary>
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

	/// <summary>
	/// The length of a block that takes <paramref name="needed" /> bytes of plaintext to write: a whole number of full records, and so at least one, which a series of small writes fills.
	/// A block just over one record's length would leave its last bytes a record of their own.
	/// A length past what an array may have stays as asked, for the pool to answer.
	/// </summary>
	internal static int WriteBlockLength(int needed)
	{
		long length = (needed + (long)TlsEngine.MaxPlaintextRecordSize - 1) / TlsEngine.MaxPlaintextRecordSize * TlsEngine.MaxPlaintextRecordSize;
		return length <= Array.MaxLength ? (int)length : needed;
	}

	/// <summary>Pool for plaintext blocks, whose used and lent bytes are cleared on return.</summary>
	internal ArrayPool<byte> BlockPool
	{
		get => _core.BlockPool;
		set => _core.BlockPool = value;
	}

	/// <summary>The number of plaintext buffers the pipe holds, zero while the connection is idle.</summary>
	internal int BlocksHeld => _core.BlocksHeld;

	/// <inheritdoc cref="TlsStream.SizesRecords" />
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

	/// <inheritdoc cref="TlsStream.HandshakeAsync" />
	public ValueTask HandshakeAsync(CancellationToken cancellationToken = default)
	{
		return _core.HandshakeAsync(cancellationToken);
	}

	/// <inheritdoc cref="TlsStream.NegotiateClientCertificateAsync" />
	public ValueTask NegotiateClientCertificateAsync(CancellationToken cancellationToken = default)
	{
		return _core.NegotiateClientCertificateAsync(cancellationToken);
	}

	/// <inheritdoc cref="TlsStream.ExportKeyingMaterial(ReadOnlySpan{byte}, Span{byte})" />
	public void ExportKeyingMaterial(ReadOnlySpan<byte> label, Span<byte> destination)
	{
		_core.ExportKeyingMaterial(label, destination);
	}

	/// <inheritdoc cref="TlsStream.ExportKeyingMaterial(ReadOnlySpan{byte}, ReadOnlySpan{byte}, Span{byte})" />
	public void ExportKeyingMaterial(ReadOnlySpan<byte> label, ReadOnlySpan<byte> context, Span<byte> destination)
	{
		_core.ExportKeyingMaterial(label, context, destination);
	}

	/// <inheritdoc cref="TlsStream.CompleteKeyingMaterialExport" />
	//= 9846-F.1.4-1
	public void CompleteKeyingMaterialExport()
	{
		_core.CompleteKeyingMaterialExport();
	}

	/// <inheritdoc cref="TlsStream.UpdateKeys" />
	public bool UpdateKeys(bool requestPeerUpdate = false)
	{
		return _core.UpdateKeys(requestPeerUpdate);
	}

	/// <summary>Closes the TLS connection and completes both transport ends unless the constructor leaves them open.</summary>
	public ValueTask DisposeAsync()
	{
		return _core.DisposeAsync();
	}

	/// <summary>
	/// The pipe's connection.
	/// The reader returns the blocks that connection steps decrypt into.
	/// The application writes into the last writer block outside connection steps.
	/// The outbound pump seals only committed bytes.
	/// A step lets go of the last writer block only while the application holds none of its memory (<see cref="WriteBlock" />).
	/// </summary>
	private sealed class Core : StreamConnection
	{
		public Core(TlsPipe owner, TlsConfiguration configuration, TlsEngineOptions? options, StreamEdge edge)
			: base(owner, configuration, options, edge)
		{
			Reader = new PipeInput(this);
			Writer = new PipeOutput(this);
		}

		public PipeInput Reader { get; }

		public PipeOutput Writer { get; }

		public ArrayPool<byte> BlockPool { get; set; } = StreamBufferPool.Instance;

		public int BlocksHeld
		{
			get
			{
				using Step step = Gate.Enter();
				return Reader.BlocksHeld + Writer.BlocksHeld;
			}
		}

		protected override bool WantsRecords => Reader.WantsRecords;

		protected override long PlaintextHeld => Reader.Unconsumed;

		protected override bool HasPlaintext => Writer.HasPlaintext;

		public override void Cancel(in Step step, Operation operation)
		{
			if (!Reader.Cancel(step, operation) && !Writer.Cancel(step, operation))
			{
				base.Cancel(step, operation);
			}
		}

		protected override bool TryGetDestination(scoped in Step step, int openedLength, int contentLength, out Span<byte> destination)
		{
			destination = Reader.Destination(openedLength);
			return true;
		}

		protected override void Delivered(in Step step, int written)
		{
			Reader.Delivered(written);
		}

		protected override void ReadsEnded(in Step step)
		{
			Reader.Ended(step);
		}

		protected override void ReadingDone(in Step step)
		{
			Reader.Done(step);
		}

		protected override bool TryGetPlaintext(scoped in Step step, out ReadOnlySpan<byte> plaintext)
		{
			return Writer.TryGetPlaintext(out plaintext);
		}

		protected override void PlaintextSealed(in Step step, int length)
		{
			Writer.Sealed(length);
		}

		protected override void Flushed(in Step step)
		{
			Writer.Flushed(step);
		}

		protected override void WritesEnded(in Step step)
		{
			Writer.Ended(step);
		}

		protected override void PlaintextDisposing(in Step step, ObjectDisposedException disposed)
		{
			Reader.Disposing(step, disposed);
			Writer.Disposing(step, disposed);
		}

		protected override void Released(in Step step)
		{
			Reader.Release();
			Writer.Release();
		}

		/// <summary>Throws once the pipe is disposed, or while the handshake has neither completed nor failed.</summary>
		private void ThrowIfNotUsable()
		{
			ThrowIfDisposed();
			if (State is not ConnectionState.Open)
			{
				ThrowIfNotOpen();
			}
		}

		/// <summary>
		/// Records decrypt into the blocks returned to the application.
		/// The reader decrypts on demand (<see cref="WantsRecords" />) or during client certificate negotiation.
		/// Consumed blocks are cleared before returning to the pool.
		/// </summary>
		public sealed class PipeInput(Core core) : PipeReader
		{
			/// <summary>Read-ahead threshold in bytes, matching the default <see cref="Pipe" /> writer pause threshold.</summary>
			private const int ReadAhead = 64 * 1024;

			private const int MinimumBlockLength = 4096;

			private readonly Operation<ReadResult> _read = new(core);

			private Block? _head;
			private int _headStart;
			private Block? _tail;

			/// <summary>Whether the last AdvanceTo examined the entire result, requiring more data for the next read.</summary>
			private bool _examinedAll;

			/// <summary>The end of the outstanding read result while <see cref="_returned" /> is true.</summary>
			private Block? _returnedTail;
			private int _returnedEnd;
			private bool _returned;

			/// <summary>Whether records delivered data since the last result was returned.</summary>
			private bool _produced;

			private bool _cancelRequested;
			private bool _completed;

			/// <summary>The destination block and its predecessor allow an empty allocation to be unlinked after decryption.</summary>
			private Block? _destination;
			private Block? _beforeDestination;

			/// <summary>Whether disposal left the blocks to go back once the application advances past the result it holds.</summary>
			private bool _releaseWhenAdvanced;

			/// <summary>A consumed block without a buffer, which the next new block reuses.</summary>
			private Block? _spare;

			public int BlocksHeld
			{
				get
				{
					int count = 0;
					for (Block? block = _head; block is not null; block = block.NextBlock)
					{
						++count;
					}

					return count;
				}
			}

			/// <summary>Whether records are to be decrypted: a read is pending and less than <see cref="ReadAhead" /> waits, or the application examined all and nothing new came yet.</summary>
			public bool WantsRecords => _read.IsPending && !core.ReadEnded && (Unconsumed < ReadAhead || (_examinedAll && !_produced));

			/// <summary>The bytes from <see cref="_headStart" /> to the end of <see cref="_tail" />.</summary>
			public long Unconsumed { get; private set; }

			/// <exception cref="InvalidOperationException">A read is pending, or the application did not advance past the result of the last one.</exception>
			public override ValueTask<ReadResult> ReadAsync(CancellationToken cancellationToken = default)
			{
				using (Step step = core.Gate.Enter())
				{
					ThrowIfReading();
					if (cancellationToken.IsCancellationRequested)
					{
						return ValueTask.FromCanceled<ReadResult>(cancellationToken);
					}

					if (!_read.TryRent())
					{
						throw new InvalidOperationException("Concurrent reads are not supported.");
					}

					if (TryTakeResult(out ReadResult result, out Exception? failure))
					{
						_read.Return();
						return failure is null ? ValueTask.FromResult(result) : ValueTask.FromException<ReadResult>(failure);
					}

					_read.Park(cancellationToken);
					core.ProcessInbound(step);
					_read.RegisterCancellation();
				}

				return _read.Task;
			}

			/// <summary>Returns what <see cref="ReadAsync" /> would return at once, without waiting for the transport.</summary>
			public override bool TryRead(out ReadResult result)
			{
				using Step step = core.Gate.Enter();
				ThrowIfReading();
				if (_read.InUse)
				{
					throw new InvalidOperationException("Concurrent reads are not supported.");
				}

				bool taken = TryTakeResult(out result, out Exception? failure);
				return failure is null ? taken : throw failure;
			}

			public override void AdvanceTo(SequencePosition consumed)
			{
				AdvanceTo(consumed, consumed);
			}

			public override void AdvanceTo(SequencePosition consumed, SequencePosition examined)
			{
				using Step step = core.Gate.Enter();
				ThrowIfCompleted();
				if (!_returned)
				{
					throw new InvalidOperationException("No read to advance past: read first.");
				}

				if (_releaseWhenAdvanced)
				{
					_returned = false;
					ReleaseChain();
					return;
				}

				// A default position marks the start of an empty read result.
				if (consumed.GetObject() is Block target)
				{
					int index = consumed.GetInteger();
					if (!Contains(target, index))
					{
						throw new ArgumentOutOfRangeException(nameof(consumed), "The position is not in the result of the last read.");
					}

					Consume(target, index);
				}

				_returned = false;
				_examinedAll = !_produced && (_returnedTail is null || (examined.GetObject() == _returnedTail && examined.GetInteger() >= _returnedEnd));
				_returnedTail = null;
				// Consuming buffered data lets certificate negotiation resume reading the client's response.
				core.WakeInbound(step);
			}

			public override void CancelPendingRead()
			{
				using Step step = core.Gate.Enter();
				if (_read.IsPending)
				{
					_read.Complete(step, Result(canceled: true));
				}
				else
				{
					_cancelRequested = true;
				}
			}

			/// <summary>Discards buffered plaintext and rejects later reads.
			/// The transport remains open and no alert is sent.</summary>
			public override void Complete(Exception? exception = null)
			{
				using Step step = core.Gate.Enter();
				if (_completed)
				{
					return;
				}

				_completed = true;
				_read.Fail(step, new InvalidOperationException("The reader was completed while a read was pending."));
				ReleaseChain();
			}

			public bool Cancel(in Step step, Operation operation)
			{
				if (operation != _read)
				{
					return false;
				}

				_read.Fail(step, new OperationCanceledException(operation.Token));
				return true;
			}

			/// <summary>
			/// Room for a record of <paramref name="openedLength" /> bytes in the tail block, or else in a new block.
			/// </summary>
			public Span<byte> Destination(int openedLength)
			{
				_beforeDestination = _tail;
				if (_tail is { } last && last.Free >= openedLength)
				{
					_destination = last;
					return last.GetFree(openedLength);
				}

				int length = Math.Max(MinimumBlockLength, openedLength);
				long runningIndex = _tail is { } before ? before.RunningIndex + before.End : 0;
				Block block = _spare?.Reuse(core.BlockPool, length, runningIndex) ?? new(core.BlockPool, length, runningIndex);
				_spare = null;
				if (_tail is { } previous)
				{
					previous.Link(block);
				}
				else
				{
					_head = block;
					_headStart = 0;
				}

				_tail = _destination = block;
				return block.GetFree(openedLength);
			}

			public void Delivered(int written)
			{
				if (_destination is not { } block)
				{
					return;
				}

				_destination = null;
				if (written is not 0)
				{
					block.Commit(written);
					Unconsumed += written;
					_produced = true;
					if (!_returned)
					{
						_examinedAll = false;
					}
				}
				else if (block.End is 0)
				{
					// A new block that received nothing, as for a record without data, goes back.
					if (_beforeDestination is { } before)
					{
						before.Unlink();
					}
					else
					{
						_head = null;
					}

					_tail = _beforeDestination;
					Recycle(block);
				}

				if (_completed)
				{
					// What a negotiation decrypts after the application completed the reader goes to no read.
					ReleaseChain();
				}
			}

			public void Ended(in Step step)
			{
				if (!_read.IsPending)
				{
					return;
				}

				if (_produced || core.ReadEnded)
				{
					_read.Complete(step, Result());
				}
				else if (core.Terminal is { } terminal)
				{
					_read.Fail(step, terminal);
				}
			}

			public void Done(in Step step)
			{
				if (_read.IsPending && (_produced || core.ReadEnded))
				{
					_read.Complete(step, Result());
				}
			}

			public void Disposing(in Step step, ObjectDisposedException disposed)
			{
				_read.Fail(step, disposed);
			}

			/// <summary>Releases plaintext at disposal, deferring release until AdvanceTo if the application holds a result.</summary>
			public void Release()
			{
				if (_returned)
				{
					_releaseWhenAdvanced = true;
					return;
				}

				ReleaseChain();
			}

			/// <summary>
			/// Produces a synchronous result for <see cref="ReadAsync" /> and <see cref="TryRead" />.
			/// Reports <paramref name="failure" /> once all preceding data has been examined.
			/// </summary>
			//= 9846-6.1-9
			private bool TryTakeResult(out ReadResult result, out Exception? failure)
			{
				failure = null;
				result = default;
				if (_cancelRequested)
				{
					_cancelRequested = false;
					result = Result(canceled: true);
					return true;
				}

				if ((Unconsumed is not 0 && !_examinedAll) || core.ReadEnded)
				{
					result = Result();
					return true;
				}

				failure = core.Terminal;
				return failure is not null;
			}

			/// <summary>Exposes buffered plaintext until the application calls AdvanceTo.</summary>
			private ReadResult Result(bool canceled = false)
			{
				ReadOnlySequence<byte> buffer = _head is { } head && _tail is { } tail ? new ReadOnlySequence<byte>(head, _headStart, tail, tail.End) : ReadOnlySequence<byte>.Empty;
				_returned = true;
				_returnedTail = _tail;
				_returnedEnd = _tail?.End ?? 0;
				_produced = false;
				return new ReadResult(buffer, canceled, isCompleted: core.ReadEnded);
			}

			/// <summary>Drops the blocks before <paramref name="target" />, and its bytes before <paramref name="index" />; a block consumed whole goes back.</summary>
			private void Consume(Block target, int index)
			{
				while (_head is { } head && head != target)
				{
					Unconsumed -= head.End - _headStart;
					_head = head.NextBlock;
					_headStart = 0;
					Recycle(head);
				}

				Unconsumed -= index - _headStart;
				_headStart = index;
				while (_head is { } first && _headStart == first.End)
				{
					_head = first.NextBlock;
					_headStart = 0;
					if (first == _tail)
					{
						_tail = null;
					}

					Recycle(first);
				}
			}

			/// <summary>Releases a detached <paramref name="block" /> and retains one empty block for reuse.</summary>
			private void Recycle(Block block)
			{
				block.Release();
				block.Unlink();
				_spare ??= block;
			}

			/// <summary>Whether <paramref name="index" /> in <paramref name="block" /> lies in the unconsumed sequence.</summary>
			private bool Contains(Block block, int index)
			{
				for (Block? current = _head; current is not null; current = current.NextBlock)
				{
					if (current == block)
					{
						return index >= (current == _head ? _headStart : 0) && index <= current.End;
					}
				}

				return false;
			}

			private void ThrowIfReading()
			{
				ThrowIfCompleted();
				core.ThrowIfNotUsable();
				if (_returned)
				{
					throw new InvalidOperationException("Reading is already in progress: advance past the result of the last read first.");
				}
			}

			private void ThrowIfCompleted()
			{
				if (_completed)
				{
					throw new InvalidOperationException("Reading is not allowed after the reader was completed.");
				}
			}

			private void ReleaseChain()
			{
				for (Block? block = _head; block is not null; block = block.NextBlock)
				{
					block.Release();
				}

				_head = _tail = _destination = _beforeDestination = _returnedTail = null;
				_headStart = 0;
				Unconsumed = 0;
				_releaseWhenAdvanced = false;
			}
		}

		/// <summary>
		/// The application writes into the last block and commits the written bytes on flush.
		/// The pump seals committed bytes directly into transport memory and returns cleared blocks to the pool.
		/// </summary>
		public sealed class PipeOutput(Core core) : PipeWriter
		{
			/// <summary>
			/// Small size hints borrow at most the default pipe segment size.
			/// Limiting the loan bounds how much memory must be cleared on return.
			/// </summary>
			private const int LendLength = 4096;

			private readonly Operation<FlushResult> _flush = new(core);

			/// <summary>Head and tail of the blocks held for sealing, updated inside connection steps.</summary>
			private WriteBlock? _head;
			private WriteBlock? _tail;

			/// <summary>
			/// The last block while the application may borrow from it; changed in steps.
			/// A flush detaches an unborrowed tail so the pump can release it after sealing.
			/// </summary>
			private WriteBlock? _writable;

			/// <summary>A sealed block without a buffer and out of the application's reach, which the next new block reuses.</summary>
			private WriteBlock? _spare;

			/// <summary>The block and offset committed by the last flush, or null once all committed bytes are sealed.</summary>
			private WriteBlock? _committed;
			private int _committedLength;

			/// <summary>The bytes committed and not sealed yet.</summary>
			private long _committedLeft;

			/// <summary>Uncommitted bytes written by the application; only its calls touch this.</summary>
			private long _unflushed;

			private bool _completed;
			private bool _cancelRequested;

			/// <summary>The wait of CompleteAsync for the transport to take close_notify, which every CompleteAsync during it shares.</summary>
			private Task? _closing;

			public int BlocksHeld
			{
				get
				{
					int count = 0;
					for (WriteBlock? block = _head; block is not null; block = block.Next)
					{
						count += block.IsReleased ? 0 : 1;
					}

					return count;
				}
			}

			public bool HasPlaintext => _committedLeft is not 0;

			public override bool CanGetUnflushedBytes => true;

			public override long UnflushedBytes => _unflushed;

			public override Memory<byte> GetMemory(int sizeHint = 0)
			{
				return Lending(sizeHint).Lend(Math.Max(sizeHint, LendLength));
			}

			public override Span<byte> GetSpan(int sizeHint = 0)
			{
				return Lending(sizeHint).LendSpan(Math.Max(sizeHint, LendLength));
			}

			/// <exception cref="ObjectDisposedException">The pipe was disposed, and <paramref name="bytes" /> is not 0: nothing written is sent.</exception>
			public override void Advance(int bytes)
			{
				core.Gate.ThrowIfCurrent();
				ArgumentOutOfRangeException.ThrowIfNegative(bytes);
				WriteBlock? tail = _writable;
				if (core.IsDisposed || bytes is 0)
				{
					EndLend(tail);
					if (bytes is not 0)
					{
						core.ThrowIfDisposed();
					}

					return;
				}

				ThrowIfCompleted();
				if (tail is null || tail.Lent < bytes)
				{
					throw new ArgumentOutOfRangeException(nameof(bytes), "Advanced past the memory that GetMemory returned.");
				}

				tail.Length += bytes;
				_unflushed += bytes;
				EndLend(tail);
			}

			public override ValueTask<FlushResult> FlushAsync(CancellationToken cancellationToken = default)
			{
				using (Step step = core.Gate.Enter())
				{
					core.ThrowIfDisposed();
					ThrowIfCompleted();
					core.ThrowIfNotUsable();
					if (cancellationToken.IsCancellationRequested)
					{
						// Uncommitted bytes remain available to the next flush.
						return ValueTask.FromCanceled<FlushResult>(cancellationToken);
					}

					if (_cancelRequested)
					{
						_cancelRequested = false;
						return ValueTask.FromResult(new FlushResult(isCanceled: true, isCompleted: false));
					}

					if (!_flush.TryRent())
					{
						throw new InvalidOperationException("Concurrent flushes are not supported.");
					}

					if (core.Terminal is null && core.PeerReadsNoMore)
					{
						_flush.Return();
						DropWritten();
						return ValueTask.FromResult(new FlushResult(isCanceled: false, isCompleted: true));
					}

					if (core.WriteFailure() is { } failure)
					{
						_flush.Return();
						DropWritten();
						return ValueTask.FromException<FlushResult>(failure);
					}

					Commit();
					if (!HasPlaintext)
					{
						_flush.Return();
						ReleaseSealed(byWriter: true);
						return ValueTask.FromResult(default(FlushResult));
					}

					if (_writable is { IsLent: false })
					{
						_writable = null;
					}

					_flush.Park(cancellationToken);
					_flush.RegisterCancellation();
					core.Send(step);
				}

				return _flush.Task;
			}

			public override void CancelPendingFlush()
			{
				using Step step = core.Gate.Enter();
				if (_flush.IsPending)
				{
					// Canceling the wait preserves committed bytes for the outbound pump.
					_flush.Complete(step, new FlushResult(isCanceled: true, isCompleted: false));
				}
				else
				{
					_cancelRequested = true;
				}
			}

			/// <summary>
			/// Without an exception, flushes what was written and sends close_notify, without waiting for the transport to take it; before the handshake completed, close_notify follows the handshake's last messages.
			/// With one, ends the write side: nothing more of the application's goes out, nor close_notify once the handshake completed, so the peer sees a truncation.
			/// </summary>
			public override void Complete(Exception? exception = null)
			{
				using Step step = core.Gate.Enter();
				if (BeginComplete(step, exception))
				{
					core.Close(step);
				}
			}

			/// <summary>
			/// Uses the same completion rules as <see cref="Complete" />.
			/// Without an exception, it waits for the transport to take close_notify and throws the failure of the send, also when an earlier completion asked for the close_notify that is still on its way.
			/// Before the handshake completed, it waits for neither the handshake nor its close_notify.
			/// </summary>
			public override ValueTask CompleteAsync(Exception? exception = null)
			{
				using Step step = core.Gate.Enter();
				bool closes = BeginComplete(step, exception);
				if (exception is not null)
				{
					return default;
				}

				if (_closing is { IsCompleted: false } closing)
				{
					return new ValueTask(closing);
				}

				if (!closes && !core.IsClosing)
				{
					return core.Terminal is { } terminal ? ValueTask.FromException(terminal) : default;
				}

				ValueTask close = core.Close(step, CancellationToken.None);
				if (close.IsCompleted)
				{
					return close;
				}

				// A task, as the calls that come while it waits await it too; observed, as a caller may leave a completion unawaited.
				_closing = close.AsTask();
				ApplicationCall.Observe(_closing);
				return new ValueTask(_closing);
			}

			public bool Cancel(in Step step, Operation operation)
			{
				if (operation != _flush)
				{
					return false;
				}

				_flush.Fail(step, new OperationCanceledException(operation.Token));
				return true;
			}

			/// <summary>
			/// Returns the first span of committed plaintext awaiting encryption.
			/// Releases preceding sealed blocks that the application can no longer borrow.
			/// </summary>
			public bool TryGetPlaintext(out ReadOnlySpan<byte> plaintext)
			{
				while (_committedLeft is not 0 && _head is { } block)
				{
					int limit = block == _committed ? _committedLength : block.Length;
					if (block.Sealed < limit)
					{
						plaintext = block.Array.AsSpan(block.Sealed, limit - block.Sealed);
						return true;
					}

					if (block == _writable)
					{
						break;
					}

					RemoveFirst(block);
					Recycle(block);
				}

				plaintext = default;
				return false;
			}

			public void Sealed(int length)
			{
				if (_head is { } block)
				{
					block.Sealed += length;
					_committedLeft -= length;
					if (_committedLeft is 0)
					{
						_committed = null;
						ReleaseSealed(byWriter: false);
					}
				}
			}

			/// <summary>
			/// Completes the pending flush once the transport accepts all committed bytes.
			/// A sealed block that was the writable one as it was sealed, and that the application has left since, goes back here.
			/// </summary>
			public void Flushed(in Step step)
			{
				if (HasPlaintext)
				{
					return;
				}

				ReleaseSealed(byWriter: false);
				_flush.Complete(step, new FlushResult(isCanceled: false, isCompleted: core.PeerReadsNoMore));
			}

			/// <summary>
			/// Drops unsent committed bytes and completes the pending flush when writing ends.
			/// If the peer has stopped reading, including after TLS 1.2 close_notify, the flush returns IsCompleted.
			/// Other failures propagate to the caller.
			/// </summary>
			//= 5246-7.2.1-1
			public void Ended(in Step step)
			{
				Drop(byWriter: false);
				if (core.Terminal is null && core.PeerReadsNoMore)
				{
					_flush.Complete(step, new FlushResult(isCanceled: false, isCompleted: true));
				}
				else if (core.WriteFailure() is { } failure)
				{
					_flush.Fail(step, failure);
				}
			}

			public void Disposing(in Step step, ObjectDisposedException disposed)
			{
				_flush.Fail(step, disposed);
			}

			/// <summary>Lets go of the blocks once disposing ended.
			/// A last block that GetMemory lent goes once the application advances.</summary>
			public void Release()
			{
				Drop(byWriter: false);
			}

			/// <summary>The last block when the application may lend from it and it has room for <paramref name="sizeHint" />, otherwise a new one.</summary>
			private WriteBlock Lending(int sizeHint)
			{
				core.Gate.ThrowIfCurrent();
				ArgumentOutOfRangeException.ThrowIfNegative(sizeHint);
				core.ThrowIfDisposed();
				ThrowIfCompleted();
				core.ThrowIfNotUsable();
				int needed = Math.Max(sizeHint, 1);
				return _writable is { } writable && writable.Free >= needed && writable.TryLend() ? writable : AddBlock(needed);
			}

			private WriteBlock AddBlock(int needed)
			{
				using Step step = core.Gate.Enter();
				core.ThrowIfDisposed();
				_writable?.EndLend();
				if (_tail is { IsReleased: true })
				{
					// Drop left only the lent tail, which ending the loan just released.
					_head = _tail = null;
				}

				int length = WriteBlockLength(needed);
				WriteBlock block = _spare?.Reuse(core.BlockPool, length) ?? new(core.BlockPool, length);
				_spare = null;
				block.TryLend();
				if (_tail is { } tail)
				{
					tail.Next = block;
				}
				else
				{
					_head = block;
				}

				_tail = _writable = block;
				return block;
			}

			/// <summary>Ends the loan of <paramref name="block" />, which goes back now if a step deferred its release.</summary>
			private void EndLend(WriteBlock? block)
			{
				if (block is not null && block.EndLend())
				{
					using Step step = core.Gate.Enter();
					if (_writable == block)
					{
						_writable = null;
					}

					if (_tail == block)
					{
						_head = _tail = null;
					}
				}
			}

			private void Commit()
			{
				if (_unflushed is 0 || _tail is not { } tail)
				{
					return;
				}

				_committed = tail;
				_committedLength = tail.Length;
				_committedLeft += _unflushed;
				_unflushed = 0;
			}

			/// <summary>
			/// Releases fully sealed blocks from the head.
			/// Only a writer step (<paramref name="byWriter" />) can release the writable block, and only if no loan is outstanding.
			/// </summary>
			private void ReleaseSealed(bool byWriter)
			{
				while (_head is { } block && block.Sealed == block.Length)
				{
					if (block == _writable)
					{
						if (byWriter && block.TryRelease())
						{
							_head = _tail = _writable = null;
						}

						return;
					}

					RemoveFirst(block);
					Recycle(block);
				}
			}

			/// <summary>
			/// Drops committed plaintext and releases unborrowed blocks.
			/// A borrowed tail survives until the application advances.
			/// Outside a step of the writer's own call (<paramref name="byWriter" /> false), it goes once the application advances.
			/// </summary>
			private void Drop(bool byWriter)
			{
				_committed = null;
				_committedLeft = 0;
				for (WriteBlock? block = _head; block is not null && block != _writable; block = block.Next)
				{
					block.Release();
				}

				if (_writable is { } writable && !(byWriter ? writable.TryRelease() : writable.ReleaseUnlessLent()))
				{
					_head = _tail = writable;
				}
				else
				{
					_head = _tail = _writable = null;
				}
			}

			/// <summary>Drops committed and unflushed data in a writer step (<see cref="Drop" />).</summary>
			private void DropWritten()
			{
				Drop(byWriter: true);
				_unflushed = 0;
			}

			/// <summary>Lets go of <paramref name="block" />, which the application cannot reach, and keeps it for the next block when none is kept.</summary>
			private void Recycle(WriteBlock block)
			{
				block.Release();
				_spare ??= block;
			}

			private void RemoveFirst(WriteBlock block)
			{
				_head = block.Next;
				if (_head is null)
				{
					_tail = null;
				}
			}

			/// <summary>
			/// Completes the writer and returns whether pending data and close_notify must be sent.
			/// Before the handshake completed, it asks for the close_notify itself and returns false.
			/// </summary>
			private bool BeginComplete(in Step step, Exception? exception)
			{
				if (_completed)
				{
					return false;
				}

				_completed = true;
				_writable?.EndLend();
				if (exception is not null)
				{
					// Dropped here, in the writer's own call with no loan beside it, every block goes now rather than once the application advances.
					DropWritten();
					core.AbortWrites(step, exception);
					return false;
				}

				if (core.State is not ConnectionState.Open || core.Terminal is not null || core.PeerReadsNoMore)
				{
					DropWritten();
					if (core.State is ConnectionState.New or ConnectionState.Handshaking)
					{
						// Nothing can be written before the handshake completes, so close_notify alone follows it.
						core.Close(step);
					}

					return false;
				}

				Commit();
				_writable = null;
				if (!HasPlaintext)
				{
					ReleaseSealed(byWriter: true);
				}

				return true;
			}

			private void ThrowIfCompleted()
			{
				if (_completed)
				{
					throw new InvalidOperationException("Writing is not allowed after the writer was completed.");
				}
			}
		}
	}

	/// <summary>A buffer from the pool, as a segment of the sequence that the reader returns.</summary>
	private sealed class Block : ReadOnlySequenceSegment<byte>
	{
		private ArrayPool<byte> _pool;
		private byte[]? _array;

		/// <summary>High-water mark for clearing decrypted bytes, including TLS 1.3 content type and padding.</summary>
		private int _dirty;

		public Block(ArrayPool<byte> pool, int minimumLength, long runningIndex)
		{
			Reuse(pool, minimumLength, runningIndex);
		}

		[MemberNotNull(nameof(_pool))]
		public Block Reuse(ArrayPool<byte> pool, int minimumLength, long runningIndex)
		{
			_pool = pool;
			_array = pool.Rent(minimumLength);
			_dirty = 0;
			End = 0;
			Memory = default;
			RunningIndex = runningIndex;
			return this;
		}

		public int End { get; private set; }

		public int Free => (_array?.Length ?? 0) - End;

		public Block? NextBlock => (Block?)Next;

		/// <summary>
		/// The <paramref name="extent" /> bytes after <see cref="End" />, for the engine to write.
		/// No more room than is cleared: TLS 1.2 with no limit negotiated opens a record before it finds it overlong.
		/// </summary>
		public Span<byte> GetFree(int extent)
		{
			byte[] array = _array ?? throw new ObjectDisposedException(typeof(TlsPipe).FullName);
			_dirty = Math.Max(_dirty, End + extent);
			return array.AsSpan(End, extent);
		}

		public void Commit(int length)
		{
			byte[] array = _array ?? throw new ObjectDisposedException(typeof(TlsPipe).FullName);
			End += length;
			_dirty = Math.Max(_dirty, End);
			Memory = array.AsMemory(0, End);
		}

		public void Link(Block next)
		{
			Next = next;
		}

		public void Unlink()
		{
			Next = null;
		}

		/// <summary>Clears what the buffer held and gives it back to the pool, once.</summary>
		public void Release()
		{
			if (Interlocked.Exchange(ref _array, null) is { } array)
			{
				Memory = default;
				CryptographicOperations.ZeroMemory(array.AsSpan(0, Math.Max(_dirty, End)));
				_pool.Return(array);
			}
		}
	}

	/// <summary>
	/// A block of plaintext to seal: the application appends after <see cref="Length" />, and the outbound pump seals from <see cref="Sealed" />.
	/// </summary>
	/// <remarks>
	/// <para>
	/// Borrowing outside connection steps avoids an interlocked operation, which would cost a small write more than the write itself.
	/// It marks the block lent, then checks whether a step asked to let go of it.
	/// </para>
	/// <para>
	/// A releasing step publishes its request, executes a process-wide memory barrier, then checks the borrow flag (<see cref="ReleaseUnlessLent" />).
	/// Either the borrower observes the request or the releasing step observes the flag, so the buffer remains valid throughout the loan.
	/// Only disposal and the end of the write side need this.
	/// A step of the writer's own call reads the flag directly, as no loan runs beside it.
	/// </para>
	/// </remarks>
	private sealed class WriteBlock(ArrayPool<byte> pool, int minimumLength)
	{
		private ArrayPool<byte> _pool = pool;
		private byte[]? _array = pool.Rent(minimumLength);

		/// <summary>Whether the application holds memory of the block; written in its calls only.</summary>
		private bool _lent;

		/// <summary>A step let go of the block, or left it to go once the application advances.</summary>
		private bool _releaseRequested;

		/// <summary>End of the memory to clear, including borrowed bytes the writer never advanced.</summary>
		private int _lentEnd;

		public byte[] Array => _array ?? throw new ObjectDisposedException(typeof(TlsPipe).FullName);

		public WriteBlock? Next { get; set; }

		public WriteBlock Reuse(ArrayPool<byte> pool, int minimumLength)
		{
			_pool = pool;
			_array = pool.Rent(minimumLength);
			_lent = false;
			_releaseRequested = false;
			_lentEnd = 0;
			Next = null;
			Length = 0;
			Sealed = 0;
			return this;
		}

		public int Length { get; set; }

		public int Sealed { get; set; }

		public int Free => (_array?.Length ?? 0) - Length;

		/// <summary>The room lent after <see cref="Length" />, which the application may advance through.</summary>
		public int Lent => Math.Max(_lentEnd - Length, 0);

		public bool IsReleased => Volatile.Read(ref _array) is null;

		/// <summary>Whether the application holds memory of the block, as a step of the writer's own call sees it.</summary>
		public bool IsLent => _lent;

		/// <summary>Has the application hold memory of the block; false once a step let go of it.</summary>
		public bool TryLend()
		{
			Volatile.Write(ref _lent, true);
			if (!Volatile.Read(ref _releaseRequested))
			{
				return true;
			}

			EndLend();
			return false;
		}

		/// <summary>Lends <paramref name="length" /> bytes of the room after <see cref="Length" />, or all there is when less.</summary>
		public Memory<byte> Lend(int length)
		{
			byte[] array = Array;
			return array.AsMemory(Length, MarkLent(array, length));
		}

		/// <inheritdoc cref="Lend" />
		public Span<byte> LendSpan(int length)
		{
			byte[] array = Array;
			return array.AsSpan(Length, MarkLent(array, length));
		}

		/// <summary>Ends the loan; true when the block was released, now or earlier.</summary>
		public bool EndLend()
		{
			Volatile.Write(ref _lent, false);
			if (!Volatile.Read(ref _releaseRequested))
			{
				return false;
			}

			ReturnArray();
			return true;
		}

		/// <summary>Releases an unborrowed block inside a writer step, which cannot overlap a loan request.</summary>
		public bool TryRelease()
		{
			if (_lent)
			{
				return false;
			}

			Release();
			return true;
		}

		/// <summary>Requests release from any step, deferring until the writer advances if a loan is outstanding.
		/// Returns true if the block was released.</summary>
		public bool ReleaseUnlessLent()
		{
			Volatile.Write(ref _releaseRequested, true);
			Interlocked.MemoryBarrierProcessWide();
			if (Volatile.Read(ref _lent))
			{
				return false;
			}

			ReturnArray();
			return true;
		}

		/// <summary>Lets go of a block that the application no longer lends from.</summary>
		public void Release()
		{
			Volatile.Write(ref _releaseRequested, true);
			ReturnArray();
		}

		private int MarkLent(byte[] array, int length)
		{
			int lent = Math.Min(length, array.Length - Length);
			_lentEnd = Math.Max(_lentEnd, Length + lent);
			return lent;
		}

		/// <summary>Clears the plaintext, and all that was lent, and gives the buffer back to the pool, once.</summary>
		private void ReturnArray()
		{
			if (Interlocked.Exchange(ref _array, null) is { } array)
			{
				CryptographicOperations.ZeroMemory(array.AsSpan(0, Math.Max(_lentEnd, Length)));
				_pool.Return(array);
			}
		}
	}
}
