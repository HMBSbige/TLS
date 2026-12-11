using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using Tls.Records;

namespace Tls.Connections;

/// <summary>
/// The transport of a <see cref="StreamConnection" />: what was received, viewed from the start of a record, and room for the records to send.
/// Only the inbound pump receives (<see cref="ReceiveAsync" />, <see cref="ReleaseReceived" />), and only the outbound pump flushes (<see cref="FlushAsync" />), both outside steps.
/// A call of the transport's may end within a step all the same, so an edge leaves it before it calls the transport again (<see cref="StepGate.YieldIfInAnyStep" />).
/// Everything else but disposal (<see cref="StopAsync" />, <see cref="ReleaseAsync" />) runs in steps, the pump's or a call's while the pump is idle, including <see cref="PrepareReceive" />, <see cref="GetSpan" /> and <see cref="Advance" />.
/// </summary>
internal abstract partial class StreamEdge
{
	/// <summary>Maximum TLS wire record size, including the header and TLS 1.2 ciphertext expansion.</summary>
	internal const int MaxRecordLength = RecordProtection.TlsHeaderSize + StreamRecords.MaxCiphertextLength12;

	/// <summary>The bytes received and not consumed, from the start of a record.</summary>
	public abstract ReadOnlySpan<byte> Received { get; }

	/// <summary>Whether the transport ended, with all that remains of it in <see cref="Received" />.</summary>
	public abstract bool Ended { get; }

	/// <summary>The bytes advanced and not flushed.</summary>
	public abstract int Unsent { get; }

	/// <summary>Number of rented buffers held by the edge.</summary>
	public abstract int BuffersHeld { get; }

	/// <summary>Consumes the first <paramref name="bytes" /> of <see cref="Received" />, whole records.</summary>
	public abstract void Consume(int bytes);

	/// <summary>The next read destination, or empty to wait for data before renting a buffer.</summary>
	public abstract Memory<byte> PrepareReceive();

	public abstract ValueTask<int> ReceiveAsync(Memory<byte> into, CancellationToken cancellationToken);

	/// <summary>Takes what <see cref="ReceiveAsync" /> read, in the step that processes it.</summary>
	public abstract void CompleteReceive(int received);

	/// <summary>Ends the receive step's access to borrowed transport memory.</summary>
	public virtual void EndProcessing()
	{
	}

	/// <summary>Returns borrowed memory to the transport outside the step.</summary>
	public virtual void ReleaseReceived()
	{
	}

	/// <summary>
	/// The room that <see cref="GetSpan" /> gives without renting or growing a buffer, which is where it heeds its batch hint.
	/// Unbounded for a transport that takes each record into room of its own.
	/// </summary>
	public virtual int Room => int.MaxValue;

	/// <summary>Room for at least <paramref name="sizeHint" /> bytes after those advanced, with a <paramref name="batchHint" /> for a stream that coalesces writes.</summary>
	public abstract Span<byte> GetSpan(int sizeHint, int batchHint);

	public abstract void Advance(int bytes);

	/// <summary>Drops what was advanced and not flushed, once a send failed, where the transport allows it.</summary>
	public abstract void DiscardUnsent();

	/// <summary>Sends what was advanced and flushes the transport.</summary>
	/// <returns>False once the transport takes nothing more, as a pipe whose reader completed.</returns>
	public abstract ValueTask<bool> FlushAsync(CancellationToken cancellationToken);

	/// <summary>Runs once the connection's lifetime was canceled.
	/// Unblocks calls that heed no token, for example by disposing an owned stream.</summary>
	public abstract ValueTask StopAsync();

	/// <summary>
	/// Completes an owned transport and releases buffers only if <paramref name="pumpsEnded" /> is true, since running pumps may still use them.
	/// A non-null <paramref name="discard" /> requests that pending output be discarded.
	/// </summary>
	public abstract ValueTask ReleaseAsync(Exception? discard, bool pumpsEnded);

	/// <summary>Whether <paramref name="received" /> starts with a record that has arrived whole, by the length in its header (RFC 9846, Section 5.1).</summary>
	public static bool IsWholeRecord(ReadOnlySpan<byte> received, out int fragmentLength)
	{
		fragmentLength = received.Length >= RecordProtection.TlsHeaderSize ? BinaryPrimitives.ReadUInt16BigEndian(received.Slice(3)) : -1;
		return fragmentLength >= 0 && received.Length >= RecordProtection.TlsHeaderSize + fragmentLength;
	}

	/// <summary>
	/// An edge over a <see cref="Stream" /> with pooled receive and send buffers.
	/// An empty read can wait for data before the receive buffer is rented.
	/// </summary>
	/// <remarks>
	/// The buffers hold records, which hold secrets only in protected form, so they go back to the pool uncleared.
	/// The receive buffer starts small and only grows, up to the longest record: a read that fills it doubles the next one, so a read takes several records while more wait, and a partial record grows it to its declared length.
	/// It never shrinks, as an idle connection holds none, and a buffer that followed each short read down would take a full record after it in two reads.
	/// </remarks>
	public sealed class ForStream(Stream inner, bool leaveOpen) : StreamEdge
	{
		private const int MinimumReceiveLength = 4096;

		private byte[]? _received;
		private int _receiveLength = MinimumReceiveLength;
		private int _start;
		private int _end;
		private bool _ended;

		/// <summary>Whether a receive reads into <see cref="_received" />, which must stay until it ends.</summary>
		private bool _inFlight;

		/// <summary>Whether the receive in progress waits for data without a buffer, and whether the last one did.</summary>
		private bool _waiting;
		private bool _waited;

		private byte[]? _unsent;
		private int _unsentLength;

		public override ReadOnlySpan<byte> Received => _received.AsSpan(_start, _end - _start);

		public override bool Ended => _ended;

		public override int Unsent => _unsentLength;

		public override int BuffersHeld => (_received is null ? 0 : 1) + (_unsent is null ? 0 : 1);

		public override int Room => _unsent is null ? 0 : _unsent.Length - _unsentLength;

		public override void Consume(int bytes)
		{
			_start += bytes;
			if (_start == _end && !_inFlight)
			{
				ReturnReceived();
			}
		}

		/// <remarks>
		/// An empty read can wait for data without renting a buffer.
		/// Only the subsequent nonempty read distinguishes end of stream from a stream that completes empty reads immediately.
		/// </remarks>
		public override Memory<byte> PrepareReceive()
		{
			if (_start == _end && !_waited)
			{
				ReturnReceived();
				_waiting = true;
				return Memory<byte>.Empty;
			}

			_waited = false;
			byte[] received = _received ??= StreamBufferPool.Instance.Rent(_receiveLength);
			ReadOnlySpan<byte> pending = received.AsSpan(_start, _end - _start);
			int record = pending.Length < RecordProtection.TlsHeaderSize
				? MinimumReceiveLength
				: Math.Min(MaxRecordLength, RecordProtection.TlsHeaderSize + BinaryPrimitives.ReadUInt16BigEndian(pending.Slice(3)));
			int wanted = Math.Max(record, _receiveLength);
			if (received.Length < wanted)
			{
				_receiveLength = wanted;
				byte[] larger = StreamBufferPool.Instance.Rent(wanted);
				pending.CopyTo(larger);
				StreamBufferPool.Instance.Return(received);
				_received = received = larger;
				_start = 0;
				_end = pending.Length;
			}
			else if (_start is not 0 && (_end == received.Length || received.Length - _start < MaxRecordLength))
			{
				// Once the room after the start may not hold the longest record, the rest of the record moves to the start, so no receive reads a sliver.
				pending.CopyTo(received);
				_start = 0;
				_end = pending.Length;
			}

			_inFlight = true;
			return received.AsMemory(_end);
		}

		public override ValueTask<int> ReceiveAsync(Memory<byte> into, CancellationToken cancellationToken)
		{
			return inner.ReadAsync(into, cancellationToken);
		}

		public override void CompleteReceive(int received)
		{
			if (_waiting)
			{
				_waiting = false;
				_waited = true;
				return;
			}

			_inFlight = false;
			_end += received;
			_ended = received is 0;
			if (_received is { } buffer && _end == buffer.Length)
			{
				// More waited than the buffer took.
				_receiveLength = Math.Min(MaxRecordLength, 2 * buffer.Length);
			}

			if (_start == _end)
			{
				ReturnReceived();
			}
		}

		public override Span<byte> GetSpan(int sizeHint, int batchHint)
		{
			if (_unsent is null)
			{
				_unsent = StreamBufferPool.Instance.Rent(Math.Max(sizeHint, batchHint));
			}
			else if (_unsent.Length - _unsentLength < sizeHint)
			{
				byte[] larger = StreamBufferPool.Instance.Rent(Math.Max(2 * _unsent.Length, _unsentLength + Math.Max(sizeHint, batchHint)));
				_unsent.AsSpan(0, _unsentLength).CopyTo(larger);
				StreamBufferPool.Instance.Return(_unsent);
				_unsent = larger;
			}

			return _unsent.AsSpan(_unsentLength);
		}

		public override void Advance(int bytes)
		{
			_unsentLength += bytes;
		}

		public override void DiscardUnsent()
		{
			ReturnUnsent();
		}

		/// <summary>Coalesces queued records into a single stream write before flushing.</summary>
		[AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
		public override async ValueTask<bool> FlushAsync(CancellationToken cancellationToken)
		{
			try
			{
				if (_unsent is { } unsent && _unsentLength is not 0)
				{
					await inner.WriteAsync(unsent.AsMemory(0, _unsentLength), cancellationToken).ConfigureAwait(false);
					await StepGate.YieldIfInAnyStep();
				}

				await inner.FlushAsync(cancellationToken).ConfigureAwait(false);
			}
			finally
			{
				ReturnUnsent();
			}

			return true;
		}

		public override async ValueTask StopAsync()
		{
			if (!leaveOpen)
			{
				await inner.DisposeAsync().ConfigureAwait(false);
			}
		}

		public override ValueTask ReleaseAsync(Exception? discard, bool pumpsEnded)
		{
			if (pumpsEnded)
			{
				ReturnReceived();
				ReturnUnsent();
			}

			return ValueTask.CompletedTask;
		}

		private void ReturnReceived()
		{
			if (_received is { } received)
			{
				_received = null;
				StreamBufferPool.Instance.Return(received);
			}

			_start = _end = 0;
		}

		private void ReturnUnsent()
		{
			if (_unsent is { } unsent)
			{
				_unsent = null;
				StreamBufferPool.Instance.Return(unsent);
			}

			_unsentLength = 0;
		}
	}
}
