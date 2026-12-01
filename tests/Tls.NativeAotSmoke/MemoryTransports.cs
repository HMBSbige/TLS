using System.Collections.Concurrent;
using System.IO.Pipelines;

namespace Tls.NativeAotSmoke;

/// <summary>One end of a pair of datagram transports in memory: what one end sends, the other receives, whole and in order.</summary>
/// <remarks>
/// A semaphore rather than a channel counts the datagrams, as a channel of .NET 10 may lose an item to a read whose token is canceled while it registers (<see href="https://github.com/dotnet/runtime/issues/132094"/>), and the deadlines of the transports cancel their tokens at any moment.
/// </remarks>
internal sealed class MemoryDatagramTransport : IDatagramTransport
{
	private readonly Inbox _incoming;

	private readonly Inbox _outgoing;

	private MemoryDatagramTransport(Inbox incoming, Inbox outgoing)
	{
		_incoming = incoming;
		_outgoing = outgoing;
	}

	public static (MemoryDatagramTransport Client, MemoryDatagramTransport Server) CreatePair()
	{
		Inbox toClient = new();
		Inbox toServer = new();
		return (new MemoryDatagramTransport(toClient, toServer), new MemoryDatagramTransport(toServer, toClient));
	}

	public async ValueTask<int> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
	{
		await _incoming.Available.WaitAsync(cancellationToken);
		if (!_incoming.Datagrams.TryDequeue(out byte[]? datagram))
		{
			throw new InvalidOperationException("The semaphore counted a datagram that the queue does not hold.");
		}

		datagram.CopyTo(buffer);
		return datagram.Length;
	}

	public ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken = default)
	{
		cancellationToken.ThrowIfCancellationRequested();
		_outgoing.Datagrams.Enqueue(datagram.ToArray());
		_outgoing.Available.Release();
		return ValueTask.CompletedTask;
	}

	private sealed class Inbox
	{
		public ConcurrentQueue<byte[]> Datagrams { get; } = new();

		public SemaphoreSlim Available { get; } = new(0);
	}
}

/// <summary>One end of a connection in memory over two pipes: what one end writes, the other reads, in order, as over TCP.</summary>
internal sealed class MemoryStreamEnd(PipeReader input, PipeWriter output) : Stream
{
	private readonly Stream _reads = input.AsStream();

	private readonly Stream _writes = output.AsStream();

	public override bool CanRead => true;

	public override bool CanSeek => false;

	public override bool CanWrite => true;

	public override long Length => throw new NotSupportedException();

	public override long Position
	{
		get => throw new NotSupportedException();
		set => throw new NotSupportedException();
	}

	public static (MemoryStreamEnd Client, MemoryStreamEnd Server) CreatePair()
	{
		Pipe toClient = new();
		Pipe toServer = new();
		return (new MemoryStreamEnd(toClient.Reader, toServer.Writer), new MemoryStreamEnd(toServer.Reader, toClient.Writer));
	}

	public override int Read(byte[] buffer, int offset, int count)
	{
		return _reads.Read(buffer, offset, count);
	}

	public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
	{
		return _reads.ReadAsync(buffer, offset, count, cancellationToken);
	}

	public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
	{
		return _reads.ReadAsync(buffer, cancellationToken);
	}

	public override void Write(byte[] buffer, int offset, int count)
	{
		_writes.Write(buffer, offset, count);
	}

	public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
	{
		return _writes.WriteAsync(buffer, offset, count, cancellationToken);
	}

	public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
	{
		return _writes.WriteAsync(buffer, cancellationToken);
	}

	public override void Flush()
	{
		_writes.Flush();
	}

	public override Task FlushAsync(CancellationToken cancellationToken)
	{
		return _writes.FlushAsync(cancellationToken);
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
		if (disposing)
		{
			_reads.Dispose();
			_writes.Dispose();
		}

		base.Dispose(disposing);
	}
}
