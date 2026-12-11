using System.Buffers;
using System.Buffers.Binary;
using System.IO.Pipelines;
using System.Runtime.CompilerServices;
using Tls.Records;

namespace Tls.Connections;

internal abstract partial class StreamEdge
{
	/// <summary>
	/// An edge over an <see cref="IDuplexPipe" />, which views records in the memory that the reader returned, only in the step that processes a receive, and copies a record only when it spans segments.
	/// Records are sealed straight into the pipe writer.
	/// </summary>
	public sealed class ForPipe(IDuplexPipe transport, bool leaveOpen) : StreamEdge
	{
		private readonly PipeReader _input = transport.Input;
		private readonly PipeWriter _output = transport.Output;

		/// <summary>The pending read result until the receive step takes ownership.</summary>
		private ReadResult _read;

		/// <summary>Unconsumed pipe memory borrowed for the receive step.</summary>
		private ReadOnlySequence<byte> _buffer;
		private bool _ended;

		/// <summary>Pooled storage for a record that spans segments, held until the receive step ends.</summary>
		private byte[]? _scratch;
		private int _copied;

		/// <summary>What <see cref="ReleaseReceived" /> advances the reader to, once due.</summary>
		private SequencePosition _consumed;
		private SequencePosition _examined;
		private bool _releaseDue;

		/// <summary>The bytes that the last release examined to their end, so a canceled read that adds none is read past; -1 when it examined less.</summary>
		private long _examinedLength = -1;

		private int _unsent;

		/// <remarks>
		/// Exposes a contiguous record, copying across segments if needed.
		/// For an incomplete record, the available prefix lets the engine validate its type and length.
		/// </remarks>
		public override ReadOnlySpan<byte> Received
		{
			get
			{
				if (_buffer.IsEmpty)
				{
					return default;
				}

				ReadOnlySpan<byte> first = _buffer.FirstSpan;
				int length = PeekRecordLength(_buffer);
				if (length is 0)
				{
					return first;
				}

				if (length <= first.Length)
				{
					return first.Slice(0, length);
				}

				if (_buffer.Length < length || length > MaxRecordLength)
				{
					// Not whole yet, or longer than any record, which the engine refuses: the header suffices, so nothing is copied twice.
					return first.Length >= RecordProtection.TlsHeaderSize ? first : Copy(RecordProtection.TlsHeaderSize);
				}

				return Copy(length);
			}
		}

		public override bool Ended => _ended;

		public override int Unsent => _unsent;

		public override int BuffersHeld => _scratch is null ? 0 : 1;

		public override void Consume(int bytes)
		{
			if (bytes is not 0)
			{
				_buffer = _buffer.Slice(bytes);
				_copied = 0;
			}
		}

		public override Memory<byte> PrepareReceive()
		{
			return default;
		}

		/// <remarks>Reads past a read that someone else's CancelPendingRead canceled and that returns no new bytes.</remarks>
		public override ValueTask<int> ReceiveAsync(Memory<byte> into, CancellationToken cancellationToken)
		{
			ValueTask<ReadResult> pending = _input.ReadAsync(cancellationToken);
			while (pending.IsCompletedSuccessfully)
			{
				if (TookRead(pending.Result))
				{
					return default;
				}

				pending = _input.ReadAsync(cancellationToken);
			}

			return ReceiveAsyncCore(pending, cancellationToken);
		}

		[AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
		private async ValueTask<int> ReceiveAsyncCore(ValueTask<ReadResult> pending, CancellationToken cancellationToken)
		{
			while (true)
			{
				ReadResult read = await pending.ConfigureAwait(false);
				await StepGate.YieldIfInAnyStep();
				if (TookRead(read))
				{
					return 0;
				}

				pending = _input.ReadAsync(cancellationToken);
			}
		}

		/// <summary>Keeps <paramref name="read" /> for the step; false when it is to be read past.</summary>
		private bool TookRead(ReadResult read)
		{
			if (read is { IsCanceled: true, IsCompleted: false } && read.Buffer.Length <= _examinedLength)
			{
				_input.AdvanceTo(read.Buffer.Start, read.Buffer.End);
				return false;
			}

			_read = read;
			return true;
		}

		public override void CompleteReceive(int received)
		{
			_buffer = _read.Buffer;
			_ended = _read.IsCompleted;
			_read = default;
			_copied = 0;
		}

		/// <summary>
		/// Saves the positions for <see cref="ReleaseReceived" /> and ends access to the current read buffer.
		/// A whole record left unconsumed stays unexamined so the next read can return it immediately, even after the writer completes.
		/// </summary>
		public override void EndProcessing()
		{
			bool whole = PeekRecordLength(_buffer) is not 0 and var length && length <= MaxRecordLength && _buffer.Length >= length;
			_consumed = _buffer.Start;
			_examined = whole ? _buffer.Start : _buffer.End;
			_examinedLength = whole ? -1 : _buffer.Length;
			_releaseDue = true;
			_buffer = default;
			_ended = false;
			_copied = 0;
			if (_scratch is { } scratch)
			{
				_scratch = null;
				StreamBufferPool.Instance.Return(scratch);
			}
		}

		public override void ReleaseReceived()
		{
			if (_releaseDue)
			{
				_releaseDue = false;
				SequencePosition consumed = _consumed;
				SequencePosition examined = _examined;
				_consumed = _examined = default;
				_input.AdvanceTo(consumed, examined);
			}
		}

		public override Span<byte> GetSpan(int sizeHint, int batchHint)
		{
			return _output.GetSpan(sizeHint);
		}

		public override void Advance(int bytes)
		{
			_output.Advance(bytes);
			_unsent += bytes;
		}

		/// <summary>Advanced bytes belong to the pipe writer and cannot be retracted.</summary>
		public override void DiscardUnsent()
		{
			_unsent = 0;
		}

		/// <remarks>
		/// A flush that someone else's CancelPendingFlush ends as canceled is flushed again once, as a Pipe takes what was advanced before it waits for its reader.
		/// One that ends so again is the transport's failure.
		/// </remarks>
		public override ValueTask<bool> FlushAsync(CancellationToken cancellationToken)
		{
			_unsent = 0;
			ValueTask<FlushResult> pending = _output.FlushAsync(cancellationToken);
			if (!pending.IsCompletedSuccessfully)
			{
				return FlushAsyncCore(pending, cancellationToken);
			}

			FlushResult result = pending.Result;
			return result is { IsCanceled: true, IsCompleted: false } ? FlushAgainAsync(cancellationToken) : new ValueTask<bool>(!result.IsCompleted);
		}

		[AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
		private async ValueTask<bool> FlushAsyncCore(ValueTask<FlushResult> pending, CancellationToken cancellationToken)
		{
			FlushResult result = await pending.ConfigureAwait(false);
			return result is { IsCanceled: true, IsCompleted: false } ? await FlushAgainAsync(cancellationToken).ConfigureAwait(false) : !result.IsCompleted;
		}

		[AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
		private async ValueTask<bool> FlushAgainAsync(CancellationToken cancellationToken)
		{
			await StepGate.YieldIfInAnyStep();
			FlushResult result = await _output.FlushAsync(cancellationToken).ConfigureAwait(false);
			if (result is { IsCanceled: true, IsCompleted: false })
			{
				throw new OperationCanceledException("The transport ended its flush as canceled, also once flushed again.");
			}

			return !result.IsCompleted;
		}

		public override ValueTask StopAsync()
		{
			return ValueTask.CompletedTask;
		}

		/// <remarks>
		/// A PipeWriter over a stream, completed without an exception, writes what it holds, which may be the rest of a partly sent record or records that the application gave up.
		/// So the output is completed with <paramref name="discard" /> while it may hold anything.
		/// One that holds nothing, as a Pipe that took all, completes without one, so its reader reads to the end of what it took.
		/// </remarks>
		public override async ValueTask ReleaseAsync(Exception? discard, bool pumpsEnded)
		{
			if (pumpsEnded && _scratch is { } scratch)
			{
				_scratch = null;
				StreamBufferPool.Instance.Return(scratch);
			}

			if (leaveOpen)
			{
				return;
			}

			Exception? completion = null;
			if (discard is not null)
			{
				try
				{
					completion = !_output.CanGetUnflushedBytes || _output.UnflushedBytes is not 0 ? discard : null;
				}
				catch (Exception)
				{
					completion = discard;
				}
			}

			try
			{
				await _input.CompleteAsync().ConfigureAwait(false);
			}
			finally
			{
				await StepGate.YieldIfInAnyStep();
				await _output.CompleteAsync(completion).ConfigureAwait(false);
			}
		}

		/// <summary>The length of the record at the start of <paramref name="buffer" />, from its header, or 0 when the header has not arrived.</summary>
		private static int PeekRecordLength(in ReadOnlySequence<byte> buffer)
		{
			ReadOnlySpan<byte> first = buffer.FirstSpan;
			if (first.Length >= RecordProtection.TlsHeaderSize)
			{
				return RecordProtection.TlsHeaderSize + BinaryPrimitives.ReadUInt16BigEndian(first.Slice(3));
			}

			if (buffer.Length < RecordProtection.TlsHeaderSize)
			{
				return 0;
			}

			Span<byte> header = stackalloc byte[RecordProtection.TlsHeaderSize];
			buffer.Slice(0, RecordProtection.TlsHeaderSize).CopyTo(header);
			return RecordProtection.TlsHeaderSize + BinaryPrimitives.ReadUInt16BigEndian(header.Slice(3));
		}

		/// <summary>The first <paramref name="length" /> bytes of what was received, copied into <see cref="_scratch" /> once.</summary>
		private ReadOnlySpan<byte> Copy(int length)
		{
			byte[]? scratch = _scratch;
			if (scratch is null || scratch.Length < length)
			{
				byte[] larger = StreamBufferPool.Instance.Rent(length);
				if (scratch is not null)
				{
					StreamBufferPool.Instance.Return(scratch);
				}

				_scratch = scratch = larger;
			}

			if (_copied < length)
			{
				_buffer.Slice(0, length).CopyTo(scratch);
				_copied = length;
			}

			return scratch.AsSpan(0, length);
		}
	}
}
