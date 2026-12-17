using System.Buffers;
using System.IO.Pipelines;

namespace Tls.Tests;

/// <summary>
/// One end of a connected pair of in-memory pipes for <see cref="TlsPipe" /> tests: what one end flushes the other reads, in order.
/// Input arrives in fixed-size segments, as a socket transport fills the blocks of its pool, so records span segments.
/// </summary>
/// <remarks>
/// Completing an end's output ends the other end's input after the buffered data.
/// Exceptional completion drops unflushed bytes.
/// <see cref="EndInput" /> ends this end's input the same way.
/// Each end records what it flushes.
/// </remarks>
internal sealed class MemoryDuplexPipe : IDuplexPipe, IAsyncDisposable
{
	/// <summary>The block size of Kestrel's memory pool.</summary>
	public const int DefaultSegmentLength = 4096;

	private readonly Pipe _incoming;
	private readonly Pipe _outgoing;
	private readonly RecordingWriter _output;

	private int _disposed;
	private volatile bool _inputEnded;

	private MemoryDuplexPipe(int segmentLength)
	{
		_incoming = new Pipe(new PipeOptions(pool: new BlockPool(segmentLength), minimumSegmentSize: segmentLength, useSynchronizationContext: false));
		_outgoing = new Pipe(new PipeOptions(useSynchronizationContext: false));
		_output = new RecordingWriter(_outgoing.Writer);
	}

	public static (MemoryDuplexPipe Client, MemoryDuplexPipe Server) CreatePair(int segmentLength = DefaultSegmentLength)
	{
		MemoryDuplexPipe client = new(segmentLength);
		MemoryDuplexPipe server = new(segmentLength);
		client._output.Peer = server;
		server._output.Peer = client;
		_ = Task.Run(() => PumpAsync(client, server));
		_ = Task.Run(() => PumpAsync(server, client));
		return (client, server);
	}

	public PipeReader Input => _incoming.Reader;

	public PipeWriter Output => _output;

	/// <summary>The bytes of each flush of this end, in order.</summary>
	public byte[][] Written => _output.Written;

	public int OutputCompletions => _output.Completions;

	/// <summary>Whether any bytes published by this end have yet to reach the peer's input.</summary>
	public bool DeliveryPending => Interlocked.Read(ref _output.BytesInTransit) is not 0;

	/// <summary>Simulates a disconnected peer by ending input and dropping subsequent peer writes.</summary>
	public void EndInput()
	{
		_inputEnded = true;
		// Wakes the pump that fills this input from its wait on the other end's output, so that it completes the input itself.
		_incoming.Writer.CancelPendingFlush();
		_output.Peer?._outgoing.Reader.CancelPendingRead();
	}

	/// <summary>Simulates a connection reset by failing subsequent flushes with an <see cref="IOException" />.</summary>
	public void FailWrites()
	{
		_output.Fails = true;
	}

	/// <summary>Blocks subsequent flushes until cancellation, disposal or <see cref="ReleaseWrites" /> to simulate a stalled reader.</summary>
	public void HangWrites()
	{
		_output.SetBlocked(true);
	}

	/// <summary>Lets the flushes that <see cref="HangWrites" /> holds go, and those after them.</summary>
	public void ReleaseWrites()
	{
		_output.SetBlocked(false);
	}

	/// <summary>
	/// The next flush delivers buffered bytes before throwing the exception from <paramref name="failure" />, simulating cancellation while waiting for a reader.
	/// Later flushes proceed normally.
	/// </summary>
	public void CutNextFlush(Func<CancellationToken, Exception> failure)
	{
		Volatile.Write(ref _output.CutNext, failure);
	}

	/// <summary>Writes and flushes <paramref name="data" /> past the end's user, as a faulty peer would.</summary>
	public async Task WriteRawAsync(ReadOnlyMemory<byte> data, CancellationToken cancellationToken)
	{
		await _output.WriteAsync(data, cancellationToken);
	}

	/// <summary>Completes this end's input and output, which ends the other end's input after what came before.</summary>
	public async ValueTask DisposeAsync()
	{
		if (Interlocked.Exchange(ref _disposed, 1) is 1)
		{
			return;
		}

		await _incoming.Reader.CompleteAsync();
		await _output.CompleteAsync();
	}

	private static async Task PumpAsync(MemoryDuplexPipe from, MemoryDuplexPipe to)
	{
		PipeReader source = from._outgoing.Reader;
		PipeWriter destination = to._incoming.Writer;
		bool delivering = true;
		try
		{
			while (true)
			{
				ReadResult result = await source.ReadAsync();
				ReadOnlySequence<byte> buffer = result.Buffer;
				if (to._inputEnded && delivering)
				{
					delivering = false;
					await destination.CompleteAsync();
				}

				if (delivering)
				{
					foreach (ReadOnlyMemory<byte> segment in buffer)
					{
						ReadOnlyMemory<byte> rest = segment;
						while (!rest.IsEmpty)
						{
							Memory<byte> block = destination.GetMemory(1);
							int length = Math.Min(block.Length, rest.Length);
							rest.Slice(0, length).CopyTo(block);
							destination.Advance(length);
							rest = rest.Slice(length);
						}
					}

					FlushResult flushed = await destination.FlushAsync();
					Interlocked.Add(ref from._output.BytesInTransit, -buffer.Length);
					if (flushed.IsCompleted)
					{
						delivering = false;
					}
				}

				source.AdvanceTo(buffer.End);
				if (result.IsCompleted)
				{
					break;
				}
			}
		}
		finally
		{
			await source.CompleteAsync();
			await destination.CompleteAsync();
		}
	}

	/// <summary>Records what each flush sends, and fails, hangs or cuts short flushes on demand.</summary>
	private sealed class RecordingWriter(PipeWriter inner) : PipeWriter
	{
		private readonly Lock _sync = new();
		private readonly List<byte[]> _written = [];
		private ArrayBufferWriter<byte>? _unflushed = new();
		private int _recorded;

		private bool _blocked;
		private bool _flushing;
		private TaskCompletionSource<bool>? _held;
		private int _completions;

		public volatile bool Fails;

		public long BytesInTransit;

		public Func<CancellationToken, Exception>? CutNext;

		public MemoryDuplexPipe? Peer { get; set; }

		public byte[][] Written
		{
			get
			{
				lock (_sync)
				{
					return [.. _written];
				}
			}
		}

		public override bool CanGetUnflushedBytes => true;

		public override long UnflushedBytes => _unflushed?.WrittenCount ?? 0;

		private ArrayBufferWriter<byte> Buffer => _unflushed ?? throw new InvalidOperationException("The writer has completed.");

		public override Memory<byte> GetMemory(int sizeHint = 0)
		{
			return Buffer.GetMemory(sizeHint);
		}

		public override Span<byte> GetSpan(int sizeHint = 0)
		{
			return Buffer.GetSpan(sizeHint);
		}

		public override void Advance(int bytes)
		{
			Buffer.Advance(bytes);
		}

		public void SetBlocked(bool blocked)
		{
			lock (_sync)
			{
				_blocked = blocked;
				if (!blocked)
				{
					_held?.TrySetResult(true);
				}
			}
		}

		private TaskCompletionSource<bool> Held => _held ??= new(TaskCreationOptions.RunContinuationsAsynchronously);

		public override async ValueTask<FlushResult> FlushAsync(CancellationToken cancellationToken = default)
		{
			cancellationToken.ThrowIfCancellationRequested();
			Func<CancellationToken, Exception>? cut = Interlocked.Exchange(ref CutNext, null);
			Task<bool>? wait;
			lock (_sync)
			{
				ArrayBufferWriter<byte> buffer = Buffer;
				if (buffer.WrittenCount > _recorded)
				{
					_written.Add(buffer.WrittenSpan.Slice(_recorded).ToArray());
					_recorded = buffer.WrittenCount;
				}

				_flushing = true;
				// A cancellation requested before this flush survives ReleaseWrites.
				wait = _held?.Task ?? (_blocked && cut is null ? Held.Task : null);
			}

			try
			{
				if (cut is not null)
				{
					Publish();
					await inner.FlushAsync(CancellationToken.None);
					throw cut(cancellationToken);
				}

				if (wait is not null && !await wait.WaitAsync(cancellationToken))
				{
					return new FlushResult(isCanceled: true, isCompleted: false);
				}

				if (Fails)
				{
					throw new IOException("The connection was reset by the peer.");
				}

				Publish();
				return await inner.FlushAsync(cancellationToken);
			}
			finally
			{
				lock (_sync)
				{
					_flushing = false;
					_held = null;
				}
			}
		}

		private void Publish()
		{
			if (Buffer is { WrittenCount: > 0 } buffer)
			{
				inner.Write(buffer.WrittenSpan);
				Interlocked.Add(ref BytesInTransit, buffer.WrittenCount);
				buffer.ResetWrittenCount();
				_recorded = 0;
			}
		}

		public override void CancelPendingFlush()
		{
			lock (_sync)
			{
				if (_blocked && (!_flushing || _held is not null))
				{
					Held.TrySetResult(false);
					return;
				}
			}

			inner.CancelPendingFlush();
		}

		public int Completions => Volatile.Read(ref _completions);

		public override void Complete(Exception? exception = null)
		{
			if (Interlocked.Increment(ref _completions) is not 1)
			{
				return;
			}

			lock (_sync)
			{
				if (_held is { Task.IsCompleted: false } held)
				{
					held.SetException(new IOException("The pipe was closed during a flush."));
				}

				if (exception is null && !_blocked && !Fails)
				{
					Publish();
				}

				_unflushed = null;
			}

			// Passing the exception here would hide already flushed bytes from the pump.
			inner.Complete();
		}
	}

	private sealed class BlockPool(int blockLength) : MemoryPool<byte>
	{
		public override int MaxBufferSize => blockLength;

		public override IMemoryOwner<byte> Rent(int minBufferSize = -1)
		{
			return new Owner(new byte[blockLength]);
		}

		protected override void Dispose(bool disposing)
		{
		}

		private sealed class Owner(byte[] array) : IMemoryOwner<byte>
		{
			public Memory<byte> Memory => array;

			public void Dispose()
			{
			}
		}
	}
}
