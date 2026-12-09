using System.Buffers;
using System.Diagnostics.CodeAnalysis;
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

	/// <summary>Canceled once this end is disposed, which ends hanging flushes.</summary>
	[SuppressMessage("Usage", "CA2213", Justification = "Flushes read its token while and after this end is disposed; it has no timer and no linked token, so there is nothing to release.")]
	private readonly CancellationTokenSource _closed = new();

	private volatile bool _inputEnded;
	private long _delivered;

	private MemoryDuplexPipe(int segmentLength)
	{
		_incoming = new Pipe(new PipeOptions(pool: new BlockPool(segmentLength), minimumSegmentSize: segmentLength, useSynchronizationContext: false));
		_outgoing = new Pipe(new PipeOptions(useSynchronizationContext: false));
		_output = new RecordingWriter(this, _outgoing.Writer);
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

	/// <summary>The bytes delivered to this end's input so far.</summary>
	public long Delivered => Interlocked.Read(ref _delivered);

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
		_output.Hangs = true;
	}

	/// <summary>Lets the flushes that <see cref="HangWrites" /> holds go, and those after them.</summary>
	public void ReleaseWrites()
	{
		_output.Hangs = false;
		_output.Released.TrySetResult();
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
		if (_closed.IsCancellationRequested)
		{
			return;
		}

		await _closed.CancelAsync();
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
				ReadResult result;
				try
				{
					result = await source.ReadAsync();
				}
				catch (Exception)
				{
					// Output completed with an exception drops what it held and ends the connection, as a socket transport shuts its socket down when its pipe's writer fails.
					break;
				}

				ReadOnlySequence<byte> buffer = result.Buffer;
				if (delivering && (from._output.Fails || from._output.Hangs))
				{
					// Bytes left by a failed or blocked flush never reach the peer.
					delivering = false;
				}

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
							Interlocked.Add(ref to._delivered, length);
							rest = rest.Slice(length);
						}
					}

					FlushResult flushed = await destination.FlushAsync();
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
	private sealed class RecordingWriter(MemoryDuplexPipe owner, PipeWriter inner) : PipeWriter
	{
		private readonly Lock _sync = new();
		private readonly List<byte[]> _written = [];
		private readonly ArrayBufferWriter<byte> _unflushed = new();
		private Memory<byte> _lent;

		/// <summary>The wait of a hanging flush, which <see cref="CancelPendingFlush" /> ends.</summary>
		private CancellationTokenSource? _hang;

		private int _flushCanceled;
		private int _completions;

		public volatile bool Fails;
		public volatile bool Hangs;

		public TaskCompletionSource Released { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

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

		public override long UnflushedBytes => _unflushed.WrittenCount;

		public override Memory<byte> GetMemory(int sizeHint = 0)
		{
			_lent = inner.GetMemory(sizeHint);
			return _lent;
		}

		public override Span<byte> GetSpan(int sizeHint = 0)
		{
			return GetMemory(sizeHint).Span;
		}

		public override void Advance(int bytes)
		{
			_unflushed.Write(_lent.Span.Slice(0, bytes));
			_lent = _lent.Slice(bytes);
			inner.Advance(bytes);
		}

		public override async ValueTask<FlushResult> FlushAsync(CancellationToken cancellationToken = default)
		{
			cancellationToken.ThrowIfCancellationRequested();
			// Each flush is recorded before it is delivered, fails or hangs, so failed and held flushes are observable too.
			lock (_sync)
			{
				if (_unflushed.WrittenCount is not 0)
				{
					_written.Add(_unflushed.WrittenSpan.ToArray());
				}
			}

			_unflushed.ResetWrittenCount();
			if (Interlocked.Exchange(ref CutNext, null) is { } cut)
			{
				await inner.FlushAsync(CancellationToken.None);
				throw cut(cancellationToken);
			}

			if (Hangs)
			{
				// As a Pipe flush whose reader is behind: CancelPendingFlush ends it as canceled, the token with an exception.
				using CancellationTokenSource either = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, owner._closed.Token);
				Volatile.Write(ref _hang, either);
				try
				{
					if (Interlocked.Exchange(ref _flushCanceled, 0) is 1)
					{
						return new FlushResult(isCanceled: true, isCompleted: false);
					}

					await Released.Task.WaitAsync(either.Token);
				}
				catch (OperationCanceledException) when (Interlocked.Exchange(ref _flushCanceled, 0) is 1 && !cancellationToken.IsCancellationRequested)
				{
					return new FlushResult(isCanceled: true, isCompleted: false);
				}
				catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
				{
					throw new IOException("The pipe was closed during a flush.");
				}
				finally
				{
					Volatile.Write(ref _hang, null);
				}
			}

			if (Fails)
			{
				throw new IOException("The connection was reset by the peer.");
			}

			return await inner.FlushAsync(cancellationToken);
		}

		public override void CancelPendingFlush()
		{
			if (Hangs)
			{
				Interlocked.Exchange(ref _flushCanceled, 1);
				try
				{
					Volatile.Read(ref _hang)?.Cancel();
				}
				catch (ObjectDisposedException)
				{
				}
			}

			inner.CancelPendingFlush();
		}

		public int Completions => Volatile.Read(ref _completions);

		public override void Complete(Exception? exception = null)
		{
			Interlocked.Increment(ref _completions);
			inner.Complete(exception);
		}

		public override ValueTask CompleteAsync(Exception? exception = null)
		{
			Interlocked.Increment(ref _completions);
			return inner.CompleteAsync(exception);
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
