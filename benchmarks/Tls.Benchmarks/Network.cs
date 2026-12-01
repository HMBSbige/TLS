using System.Buffers;
using System.IO.Pipelines;

namespace Tls.Benchmarks;

/// <summary>
/// Connects two duplex pipes in memory.
/// Each pump delivers up to 64 KiB per flush in blocks of <see cref="KestrelBlockLength" /> bytes so TLS records can span segments.
/// </summary>
public sealed class Network : IAsyncDisposable
{
	/// <summary>The size of the blocks that Kestrel's memory pool hands its socket transport.</summary>
	public const int KestrelBlockLength = 4096;

	private readonly List<Task> _pumps = [];

	private readonly List<(PipeWriter Writer, PipeReader Reader)> _ends = [];

	public Network()
	{
		(Pipe clientOutput, Pipe serverInput) = Direction();
		(Pipe serverOutput, Pipe clientInput) = Direction();
		Client = new DuplexPipe(clientInput.Reader, clientOutput.Writer);
		Server = new DuplexPipe(serverInput.Reader, serverOutput.Writer);
	}

	public IDuplexPipe Client { get; }

	public IDuplexPipe Server { get; }

	public async ValueTask DisposeAsync()
	{
		// Only the connection's ends: a pump may be using its own, and a pipe end takes one user at a time.
		// Each pump then ends and completes its own ends.
		foreach ((PipeWriter writer, PipeReader reader) in _ends)
		{
			await writer.CompleteAsync();
			await reader.CompleteAsync();
		}

		await Task.WhenAll(_pumps);
	}

	private (Pipe Writer, Pipe Reader) Direction()
	{
		Pipe written = new(new PipeOptions(useSynchronizationContext: false));
		Pipe received = new(new PipeOptions(useSynchronizationContext: false, minimumSegmentSize: KestrelBlockLength));
		_ends.Add((written.Writer, received.Reader));
		_pumps.Add(Task.Run(() => PumpAsync(written.Reader, received.Writer)));
		return (written, received);
	}

	private static async Task PumpAsync(PipeReader from, PipeWriter to)
	{
		try
		{
			while (true)
			{
				ReadResult result = await from.ReadAsync();
				ReadOnlySequence<byte> data = result.Buffer;
				long take = Math.Min(data.Length, 64 * 1024);
				ReadOnlySequence<byte> receive = data.Slice(0, take);
				while (!receive.IsEmpty)
				{
					Memory<byte> block = to.GetMemory(KestrelBlockLength).Slice(0, KestrelBlockLength);
					int length = (int)Math.Min(receive.Length, block.Length);
					receive.Slice(0, length).CopyTo(block.Span);
					to.Advance(length);
					receive = receive.Slice(length);
				}

				from.AdvanceTo(data.GetPosition(take));
				if (take is not 0 && (await to.FlushAsync()).IsCompleted)
				{
					break;
				}

				if (result.IsCompleted && take == data.Length)
				{
					break;
				}
			}
		}
		catch (Exception)
		{
			// Connection disposal can interrupt a pending pump operation.
		}

		await from.CompleteAsync();
		await to.CompleteAsync();
	}

	private sealed class DuplexPipe(PipeReader input, PipeWriter output) : IDuplexPipe
	{
		public PipeReader Input { get; } = input;

		public PipeWriter Output { get; } = output;
	}
}

/// <summary>The application's plaintext pipe over a TLS stream, as Kestrel's HttpsConnectionMiddleware makes it.</summary>
internal sealed class StreamAdapters(Stream stream) : IDuplexPipe
{
	public PipeReader Input { get; } = PipeReader.Create(stream, new StreamPipeReaderOptions(bufferSize: 4096, minimumReadSize: 2048, leaveOpen: true, useZeroByteReads: true));

	public PipeWriter Output { get; } = PipeWriter.Create(stream, new StreamPipeWriterOptions(leaveOpen: true));

	/// <summary>Completes both adapters and leaves the stream open.</summary>
	public async ValueTask CompleteAsync()
	{
		await Input.CompleteAsync();
		await Output.CompleteAsync();
	}
}

/// <summary>Routes array-based reads and writes through the memory overloads on a non-seekable stream.</summary>
public abstract class ConnectionStream : Stream
{
	public override bool CanRead => true;

	public override bool CanWrite => true;

	public override bool CanSeek => false;

	public override long Length => throw new NotSupportedException();

	public override long Position
	{
		get => throw new NotSupportedException();
		set => throw new NotSupportedException();
	}

	public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
	{
		return ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();
	}

	public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
	{
		return WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();
	}

	public override long Seek(long offset, SeekOrigin origin)
	{
		throw new NotSupportedException();
	}

	public override void SetLength(long value)
	{
		throw new NotSupportedException();
	}
}

/// <summary>Adapts a duplex pipe to a stream with copying reads and a flush per write.</summary>
public sealed class DuplexPipeStream(IDuplexPipe pipe) : ConnectionStream
{
	/// <summary>Counts transport writes, each of which flushes the pipe.</summary>
	public long Writes => Interlocked.Read(ref _writes);

	private long _writes;

	public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
	{
		while (true)
		{
			ReadResult result = await pipe.Input.ReadAsync(cancellationToken);
			ReadOnlySequence<byte> data = result.Buffer;
			if (buffer.IsEmpty)
			{
				// A zero-byte read waits for data and consumes none.
				pipe.Input.AdvanceTo(data.Start);
				return 0;
			}

			if (!data.IsEmpty)
			{
				int length = (int)Math.Min(data.Length, buffer.Length);
				data.Slice(0, length).CopyTo(buffer.Span);
				pipe.Input.AdvanceTo(data.GetPosition(length));
				return length;
			}

			pipe.Input.AdvanceTo(data.End);
			if (result.IsCompleted)
			{
				return 0;
			}
		}
	}

	public override int Read(byte[] buffer, int offset, int count)
	{
		return ReadAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();
	}

	public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
	{
		Interlocked.Increment(ref _writes);
		await pipe.Output.WriteAsync(buffer, cancellationToken);
	}

	public override void Write(byte[] buffer, int offset, int count)
	{
		WriteAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();
	}

	public override Task FlushAsync(CancellationToken cancellationToken)
	{
		return pipe.Output.FlushAsync(cancellationToken).AsTask();
	}

	public override void Flush()
	{
		FlushAsync(CancellationToken.None).GetAwaiter().GetResult();
	}
}
