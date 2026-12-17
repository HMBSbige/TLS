using System.Collections.Concurrent;
using System.Security.Cryptography.X509Certificates;
using static Tls.Connections.Connection;

namespace Tls.Tests;

/// <summary>
/// The connection kernel under TlsStream, over a scripted transport that records what reaches it, with clocks that stand still: the transport's I/O runs only in the pumps, on a token of the connection's own, and only for what the application or the protocol asked for.
/// </summary>
[RunsTls]
public class StreamConnectionTests : IDisposable
{
	/// <summary>How long a test waits for what it expects to happen at once.</summary>
	private static readonly TimeSpan Patience = TimeSpan.FromSeconds(10);

	/// <summary>How long a test waits for what should not happen before it concludes it did not.</summary>
	private static readonly TimeSpan Pause = TimeSpan.FromMilliseconds(200);

	/// <summary>A value of the caller's flow, as a request's Activity or logging scope would be, which the transport records as each of its calls starts.</summary>
	private static readonly AsyncLocal<string?> Flow = new();

	private readonly X509Certificate2 _cert = TestCertificateFactory.CreateEcdsaSelfSigned();

	public void Dispose()
	{
		_cert.Dispose();
		GC.SuppressFinalize(this);
	}

	[Test]
	[Arguments(TlsProtocols.Tls12)]
	[Arguments(TlsProtocols.Tls13)]
	public async Task CallersTokens_NeverReachTheTransport(TlsProtocols protocol, CancellationToken cancellationToken)
	{
		using CancellationTokenSource handshake = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
		using CancellationTokenSource write = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
		using CancellationTokenSource read = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
		using CancellationTokenSource shutdown = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
		await using Connection connection = await ConnectAsync(protocol, handshake.Token);
		await connection.Client.WriteAsync("ping"u8.ToArray(), write.Token);
		byte[] atServer = await ReadExactlyAsync(connection.Server, 4, cancellationToken);
		await connection.Server.WriteAsync("pong"u8.ToArray(), cancellationToken);
		byte[] atClient = await ReadExactlyAsync(connection.Client, 4, read.Token);
		await connection.Client.ShutdownAsync(shutdown.Token);
		await handshake.CancelAsync();
		await write.CancelAsync();
		await read.CancelAsync();
		await shutdown.CancelAsync();
		CancellationToken[] callers = [handshake.Token, write.Token, read.Token, shutdown.Token];
		CancellationToken[] seen = connection.Transport.Tokens;

		// Transport I/O uses a connection-owned token independent of caller cancellation.
		await Assert.That(atServer).IsSequenceEqualTo("ping"u8.ToArray());
		await Assert.That(atClient).IsSequenceEqualTo("pong"u8.ToArray());
		await Assert.That(seen).IsNotEmpty();
		await Assert.That(seen.Any(token => callers.Contains(token))).IsFalse();
		await Assert.That(seen.Any(static token => token.IsCancellationRequested)).IsFalse();
	}

	[Test]
	[Arguments(TlsProtocols.Tls12)]
	[Arguments(TlsProtocols.Tls13)]
	public async Task Transport_IsReadOnlyAsTheApplicationReads(TlsProtocols protocol, CancellationToken cancellationToken)
	{
		await using Connection connection = await ConnectAsync(protocol, cancellationToken);
		// A round trip, after which the client took what the server sent after the handshake.
		await connection.Client.WriteAsync("ping"u8.ToArray(), cancellationToken);
		await ReadExactlyAsync(connection.Server, 4, cancellationToken);
		await connection.Server.WriteAsync("pong"u8.ToArray(), cancellationToken);
		await ReadExactlyAsync(connection.Client, 4, cancellationToken);
		int readsBefore = connection.Transport.Reads;

		await connection.Server.WriteAsync("data"u8.ToArray(), cancellationToken);
		await Task.Delay(Pause, cancellationToken);
		int readsWhileIdle = connection.Transport.Reads;
		byte[] data = await ReadExactlyAsync(connection.Client, 4, cancellationToken).WaitAsync(Patience, cancellationToken);

		// Unread application data stays in the transport until the application issues a read.
		await Assert.That(readsWhileIdle).IsEqualTo(readsBefore);
		await Assert.That(connection.Transport.Reads).IsGreaterThan(readsBefore);
		await Assert.That(data).IsSequenceEqualTo("data"u8.ToArray());
	}

	[Test]
	[Arguments(TlsProtocols.Tls12)]
	[Arguments(TlsProtocols.Tls13)]
	public async Task Transport_IsCalledInNoCallersFlow_ThoughTheCallsRunThePumpsOnTheirThreads(TlsProtocols protocol, CancellationToken cancellationToken)
	{
		// The handshake and the reads after it are called from flows that hold values of their own, and each finds the inbound pump idle and runs its receive on the calling thread.
		Flow.Value = "the handshake's caller";
		await using Connection connection = await ConnectAsync(protocol, cancellationToken);
		Flow.Value = "a reader";
		for (int round = 0; round < 3; ++round)
		{
			Task<byte[]> read = ReadExactlyAsync(connection.Client, 4, cancellationToken);
			await connection.Server.WriteAsync("ping"u8.ToArray(), cancellationToken);
			await read.WaitAsync(Patience, cancellationToken);
		}

		Flow.Value = null;
		string?[] seen = connection.Transport.Flows;

		// The pumps run in a context of their own, whoever woke them, so nothing a caller's flow holds stays with the connection.
		await Assert.That(seen).IsNotEmpty();
		await Assert.That(seen.All(static value => value is null)).IsTrue().Because($"the transport saw {string.Join(", ", seen.Select(static value => value ?? "nothing"))}");
	}

	[Test]
	[Arguments(TlsProtocols.Tls12)]
	[Arguments(TlsProtocols.Tls13)]
	public async Task DisposeAsync_OverATransportThatTakesNothing_EndsWithinItsBounds(TlsProtocols protocol, CancellationToken cancellationToken)
	{
		await using Connection connection = await ConnectAsync(protocol, cancellationToken);
		ManualTimeProvider closing = new();
		connection.Client.ClosingClock = closing;
		Task held = connection.Transport.HoldWrites();
		try
		{
			Task disposing = connection.Client.DisposeAsync().AsTask();
			await held.WaitAsync(Patience, cancellationToken);

			// The write ignores cancellation, so both close_notify and the outbound pump exhaust their bounds.
			for (int wait = 0; wait < 2; ++wait)
			{
				await closing.WaitUntilArmedAsync(ClosingTimeout, cancellationToken);
				closing.Advance(ClosingTimeout);
			}

			await disposing.WaitAsync(Patience, cancellationToken);
			await Assert.That(connection.Transport.Disposals).IsEqualTo(1);
		}
		finally
		{
			connection.Transport.ReleaseWrites();
		}
	}

	[Test]
	[Arguments(TlsProtocols.Tls12)]
	[Arguments(TlsProtocols.Tls13)]
	public async Task Read_OfPlaintextThatWaits_CompletesAsItIsCalled(TlsProtocols protocol, CancellationToken cancellationToken)
	{
		await using Connection connection = await ConnectAsync(protocol, cancellationToken);
		await connection.Server.WriteAsync("ab"u8.ToArray(), cancellationToken);
		byte[] first = new byte[1];
		int read = await connection.Client.ReadAsync(first, cancellationToken);
		int readsBefore = connection.Transport.Reads;

		byte[] second = new byte[1];
		ValueTask<int> next = connection.Client.ReadAsync(second, cancellationToken);
		bool completedAtOnce = next.IsCompletedSuccessfully;
		int readNext = await next;

		// The next read can consume the buffered record tail without reading the transport.
		await Assert.That(read).IsEqualTo(1);
		await Assert.That(completedAtOnce).IsTrue();
		await Assert.That(readNext).IsEqualTo(1);
		await Assert.That(connection.Transport.Reads).IsEqualTo(readsBefore);
		await Assert.That((char)first[0]).IsEqualTo('a');
		await Assert.That((char)second[0]).IsEqualTo('b');
	}

	/// <summary>A client over a scripted transport and a server over the other end, both on a clock that stands still, after their handshake.</summary>
	private async Task<Connection> ConnectAsync(TlsProtocols protocol, CancellationToken cancellationToken)
	{
		(MemoryDuplexStream clientInner, MemoryDuplexStream serverInner) = MemoryDuplexStream.CreatePair();
		ScriptedStream transport = new(clientInner);
		TlsConfiguration client = TlsConfiguration.CreateClient(new TlsClientOptions { TargetHost = "localhost", CertificateValidator = TestValidators.Trusting(_cert), EnabledProtocols = protocol });
		TlsConfiguration server = TlsConfiguration.CreateServer(new TlsServerOptions { ServerCertificateContexts = [TestCredentials.Context(_cert)] });
		Connection connection = new(new TlsStream(transport, client, options: new TlsEngineOptions { TimeProvider = new ManualTimeProvider() }), new TlsStream(serverInner, server, options: new TlsEngineOptions { TimeProvider = new ManualTimeProvider() }), transport, serverInner);
		try
		{
			await Task.WhenAll(connection.Client.HandshakeAsync(cancellationToken).AsTask(), connection.Server.HandshakeAsync(cancellationToken).AsTask()).WaitAsync(Patience, cancellationToken);
			return connection;
		}
		catch
		{
			await connection.DisposeAsync();
			throw;
		}
	}

	private static async Task<byte[]> ReadExactlyAsync(Stream stream, int length, CancellationToken cancellationToken)
	{
		byte[] buffer = new byte[length];
		await stream.ReadExactlyAsync(buffer, cancellationToken);
		return buffer;
	}

	private sealed record Connection(TlsStream Client, TlsStream Server, ScriptedStream Transport, MemoryDuplexStream ServerInner) : IAsyncDisposable
	{
		public async ValueTask DisposeAsync()
		{
			await Client.DisposeAsync();
			await Server.DisposeAsync();
		}
	}

	/// <summary>
	/// A stream over another that records the token and the flow of each of its reads, writes and flushes, counts its reads and the bytes it was given, and can hold writes through cancellation and disposal.
	/// </summary>
	private sealed class ScriptedStream(Stream inner) : Stream
	{
		private readonly ConcurrentQueue<CancellationToken> _tokens = new();
		private readonly ConcurrentQueue<string?> _flows = new();
		private readonly TaskCompletionSource _released = new(TaskCreationOptions.RunContinuationsAsynchronously);
		private volatile TaskCompletionSource? _held;
		private int _reads;
		private long _written;
		private int _disposals;

		public CancellationToken[] Tokens => [.. _tokens];

		/// <summary>What <see cref="Flow" /> held as each read, write and flush started.</summary>
		public string?[] Flows => [.. _flows];

		public int Reads => Volatile.Read(ref _reads);

		public long Written => Interlocked.Read(ref _written);

		public int Disposals => Volatile.Read(ref _disposals);

		public override bool CanRead => true;

		public override bool CanSeek => false;

		public override bool CanWrite => true;

		public override long Length => throw new NotSupportedException();

		public override long Position
		{
			get => throw new NotSupportedException();
			set => throw new NotSupportedException();
		}

		public Task HoldWrites()
		{
			_held = new(TaskCreationOptions.RunContinuationsAsynchronously);
			return _held.Task;
		}

		public void ReleaseWrites()
		{
			_released.TrySetResult();
		}

		public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
		{
			_tokens.Enqueue(cancellationToken);
			_flows.Enqueue(Flow.Value);
			Interlocked.Increment(ref _reads);
			return inner.ReadAsync(buffer, cancellationToken);
		}

		public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
		{
			return ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();
		}

		public override int Read(byte[] buffer, int offset, int count)
		{
			throw new NotSupportedException("The connection reads its transport asynchronously.");
		}

		public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
		{
			_tokens.Enqueue(cancellationToken);
			_flows.Enqueue(Flow.Value);
			if (_held is { } held)
			{
				held.TrySetResult();
				return new ValueTask(_released.Task);
			}

			Interlocked.Add(ref _written, buffer.Length);
			return inner.WriteAsync(buffer, cancellationToken);
		}

		public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
		{
			return WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();
		}

		public override void Write(byte[] buffer, int offset, int count)
		{
			throw new NotSupportedException("The connection writes its transport asynchronously.");
		}

		public override Task FlushAsync(CancellationToken cancellationToken)
		{
			_tokens.Enqueue(cancellationToken);
			_flows.Enqueue(Flow.Value);
			return inner.FlushAsync(cancellationToken);
		}

		public override void Flush()
		{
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
				Interlocked.Increment(ref _disposals);
				inner.Dispose();
			}

			base.Dispose(disposing);
		}
	}
}
