using System.Diagnostics.CodeAnalysis;
using System.Threading.Channels;
using Tls.Engine;

namespace Tls.Tests;

/// <summary>One end of a connected pair of in-memory streams for <see cref="TlsStream" /> tests: what one end writes the other reads, in order.</summary>
/// <remarks>
/// Writes are copied and never wait for the reader.
/// Disposing an end ends the other end's reads after the data before it, and the other end's later writes are lost without an error, as a socket reports a peer's reset only later, if at all.
/// <see cref="EndInput" /> ends this end's input the same way.
/// As on a NetworkStream, one read and one write may run at once, and a call whose token is already canceled transfers nothing, even with bytes waiting.
/// </remarks>
internal sealed class MemoryDuplexStream : Stream
{
	/// <summary>What reaches the other end of a write that <see cref="CutNextWrite" /> cuts short: part of a record header.</summary>
	public const int CutLength = 3;

	private readonly Channel<byte[]> _incoming;
	private readonly Channel<byte[]> _outgoing;
	private byte[] _current = [];
	private int _offset;
	private bool _disposed;
	private readonly TaskCompletionSource _writesReleased = new(TaskCreationOptions.RunContinuationsAsynchronously);
	private volatile bool _writesFail;
	private volatile bool _writesHang;
	private Func<CancellationToken, Exception>? _cutNextWrite;

	/// <summary>Canceled once this end is disposed, which ends hanging writes.</summary>
	[SuppressMessage("Usage", "CA2213", Justification = "Writes read its token while and after this end is disposed; its wait handle, once a write made one, is left to its finalizer.")]
	private readonly CancellationTokenSource _closed = new();

	private MemoryDuplexStream(Channel<byte[]> incoming, Channel<byte[]> outgoing)
	{
		_incoming = incoming;
		_outgoing = outgoing;
	}

	public static (MemoryDuplexStream Client, MemoryDuplexStream Server) CreatePair()
	{
		Channel<byte[]> toServer = Channel.CreateUnbounded<byte[]>(new UnboundedChannelOptions { SingleReader = true });
		Channel<byte[]> toClient = Channel.CreateUnbounded<byte[]>(new UnboundedChannelOptions { SingleReader = true });
		return (new MemoryDuplexStream(toClient, toServer), new MemoryDuplexStream(toServer, toClient));
	}

	/// <summary>Ends local input and discards subsequent peer writes.</summary>
	public void EndInput()
	{
		_incoming.Writer.TryComplete();
	}

	/// <summary>Simulates a reset by failing subsequent writes with an <see cref="IOException" />.</summary>
	public void FailWrites()
	{
		_writesFail = true;
	}

	/// <summary>Blocks subsequent writes until cancellation, disposal or <see cref="ReleaseWrites" /> to simulate a stalled reader.</summary>
	public void HangWrites()
	{
		_writesHang = true;
	}

	/// <summary>Lets the asynchronous writes that <see cref="HangWrites" /> holds go, and the writes after them.</summary>
	public void ReleaseWrites()
	{
		_writesHang = false;
		_writesReleased.TrySetResult();
	}

	/// <summary>
	/// The next write delivers up to <see cref="CutLength" /> bytes before throwing the exception from <paramref name="failure" />.
	/// Later writes proceed normally.
	/// </summary>
	public void CutNextWrite(Func<CancellationToken, Exception> failure)
	{
		Volatile.Write(ref _cutNextWrite, failure);
	}

	/// <summary>Whether a zero-byte read waits for data, as on a NetworkStream, rather than return 0 at once.</summary>
	public bool ZeroByteReadsWait { get; set; }

	/// <summary>Whether a read takes from every write that arrived, as over TCP, rather than from one write at most.</summary>
	public bool CoalescesReads { get; set; }

	public int ReadsWaiting => Volatile.Read(ref _readsWaiting);

	private int _readsWaiting;

	private TaskCompletionSource? _paused;

	/// <summary>Holds this end's reads until <see cref="ResumeReads" />, as a network that holds the bytes back.</summary>
	public void PauseReads()
	{
		Volatile.Write(ref _paused, new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously));
	}

	public void ResumeReads()
	{
		Interlocked.Exchange(ref _paused, null)?.TrySetResult();
	}

	/// <summary>Holds the next read once armed (<see cref="SlowCancellation" />).</summary>
	public SlowCancellation? SlowReads { get; set; }

	public override bool CanRead => !_disposed;

	public override bool CanSeek => false;

	public override bool CanWrite => !_disposed;

	public override long Length => throw new NotSupportedException();

	public override long Position
	{
		get => throw new NotSupportedException();
		set => throw new NotSupportedException();
	}

	public override void Flush()
	{
	}

	public override Task FlushAsync(CancellationToken cancellationToken)
	{
		return Task.CompletedTask;
	}

	public override int Read(byte[] buffer, int offset, int count)
	{
		ValidateBufferArguments(buffer, offset, count);
		return ReadAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();
	}

	public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
	{
		ValidateBufferArguments(buffer, offset, count);
		return ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();
	}

	public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
	{
		ObjectDisposedException.ThrowIf(_disposed, this);
		cancellationToken.ThrowIfCancellationRequested();
		if (SlowReads is { } slow && slow.TakeArmed())
		{
			await slow.HoldAsync(cancellationToken);
		}

		if (Volatile.Read(ref _paused) is { } paused)
		{
			await paused.Task.WaitAsync(cancellationToken);
		}

		if (buffer.IsEmpty && !ZeroByteReadsWait)
		{
			return 0;
		}

		while (_offset == _current.Length)
		{
			Interlocked.Increment(ref _readsWaiting);
			try
			{
				// The token is canceled at any moment, which a .NET 10 channel must not see before it registered it (ChannelCalls).
				(_current, _offset) = (await ChannelCalls.ReadAsync(_incoming.Reader, cancellationToken), 0);
			}
			catch (ChannelClosedException)
			{
				return 0;
			}
			finally
			{
				Interlocked.Decrement(ref _readsWaiting);
			}
		}

		if (buffer.IsEmpty)
		{
			return 0;
		}

		int copied = 0;
		while (true)
		{
			int length = Math.Min(buffer.Length - copied, _current.Length - _offset);
			_current.AsSpan(_offset, length).CopyTo(buffer.Span.Slice(copied));
			_offset += length;
			copied += length;
			// Any space left in the destination means the current chunk is exhausted.
			if (!CoalescesReads || copied == buffer.Length || !_incoming.Reader.TryRead(out byte[]? next))
			{
				return copied;
			}

			(_current, _offset) = (next, 0);
		}
	}

	public override void Write(byte[] buffer, int offset, int count)
	{
		ValidateBufferArguments(buffer, offset, count);
		Write(buffer.AsSpan(offset, count));
	}

	public override void Write(ReadOnlySpan<byte> buffer)
	{
		Write(buffer, CancellationToken.None);
	}

	private void Write(ReadOnlySpan<byte> buffer, CancellationToken cancellationToken)
	{
		ObjectDisposedException.ThrowIf(_disposed, this);
		if (_writesHang)
		{
			_closed.Token.WaitHandle.WaitOne();
			throw new IOException("The stream was closed during a write.");
		}

		if (_writesFail)
		{
			throw new IOException("The connection was reset by the peer.");
		}

		if (Interlocked.Exchange(ref _cutNextWrite, null) is { } cut)
		{
			_outgoing.Writer.TryWrite(buffer.Slice(0, Math.Min(CutLength, buffer.Length)).ToArray());
			throw cut(cancellationToken);
		}

		if (!buffer.IsEmpty)
		{
			// Once the other end is gone the channel refuses the bytes, which are lost as on a closed connection.
			_outgoing.Writer.TryWrite(buffer.ToArray());
		}
	}

	public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
	{
		ValidateBufferArguments(buffer, offset, count);
		return WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();
	}

	public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
	{
		if (cancellationToken.IsCancellationRequested)
		{
			return ValueTask.FromCanceled(cancellationToken);
		}

		if (_writesHang)
		{
			return HangAsync(buffer, cancellationToken);
		}

		Write(buffer.Span, cancellationToken);
		return ValueTask.CompletedTask;
	}

	private async ValueTask HangAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken)
	{
		using CancellationTokenSource either = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _closed.Token);
		try
		{
			await _writesReleased.Task.WaitAsync(either.Token);
			Write(buffer.Span, cancellationToken);
		}
		catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
		{
			throw new IOException("The stream was closed during a write.");
		}
	}

	public override long Seek(long offset, SeekOrigin origin)
	{
		throw new NotSupportedException();
	}

	public override void SetLength(long value)
	{
		throw new NotSupportedException();
	}

	protected override void Dispose(bool disposing)
	{
		if (disposing && !_disposed)
		{
			_disposed = true;
			_outgoing.Writer.TryComplete();
			_incoming.Writer.TryComplete();
			_closed.Cancel();
		}

		base.Dispose(disposing);
	}
}
