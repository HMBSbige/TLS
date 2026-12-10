using System.Buffers;
using System.Diagnostics.CodeAnalysis;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Tls.Connections;
using Tls.Protocol;
using Tls.Tests.Conformance;
using TUnit.Assertions.Enums;

namespace Tls.Tests;

[RunsTls]
public class TlsStreamTests : IDisposable
{
	private readonly X509Certificate2 _cert = TestCertificateFactory.CreateEcdsaSelfSigned();

	public void Dispose()
	{
		_cert.Dispose();
		GC.SuppressFinalize(this);
	}

	/// <summary>A client and a server over TCP on the loopback, after their handshake.</summary>
	private static async Task<Ends> ConnectAsync(Configurations configurations, CancellationToken cancellationToken)
	{
		(NetworkStream clientTcp, NetworkStream serverTcp) = await TcpStreams.ConnectAsync(cancellationToken);
		Ends ends = new(new TlsStream(clientTcp, configurations.Client), new TlsStream(serverTcp, configurations.Server));
		try
		{
			await HandshakeAsync(ends.Client, ends.Server, cancellationToken);
			return ends;
		}
		catch
		{
			await ends.DisposeAsync();
			throw;
		}
	}

	/// <summary>
	/// A client that trusts the test's certificate, and a server that presents it; with <paramref name="clientCertificate" />, the client offers it and the server trusts it.
	/// </summary>
	private Configurations Configure(TlsProtocols protocols = TlsProtocols.Tls12 | TlsProtocols.Tls13, X509Certificate2? clientCertificate = null)
	{
		return new Configurations(
			TlsConfiguration.CreateClient(new TlsClientOptions
			{
				TargetHost = "localhost",
				CertificateValidator = TestValidators.Trusting(_cert),
				EnabledProtocols = protocols,
				ClientCertificateContexts = clientCertificate is null ? null : [TestCredentials.Context(clientCertificate)]
			}),
			TlsConfiguration.CreateServer(new TlsServerOptions
			{
				ServerCertificateContexts = [TestCredentials.Context(_cert)],
				CertificateValidator = clientCertificate is null ? null : TestValidators.Trusting(clientCertificate)
			}));
	}

	private sealed record Configurations(TlsConfiguration Client, TlsConfiguration Server) : IDisposable
	{
		public void Dispose()
		{
			Client.Dispose();
			Server.Dispose();
		}
	}

	private sealed record Ends(TlsStream Client, TlsStream Server) : IAsyncDisposable
	{
		public async ValueTask DisposeAsync()
		{
			await Client.DisposeAsync();
			await Server.DisposeAsync();
		}
	}

	private static async Task<byte[]> ReadExactlyAsync(Stream stream, int length, CancellationToken cancellationToken)
	{
		byte[] buffer = new byte[length];
		await stream.ReadExactlyAsync(buffer, cancellationToken);
		return buffer;
	}

	/// <summary>Whether <paramref name="error" /> is the cancellation of <paramref name="token" />, as a call with a token canceled before it throws.</summary>
	private static bool CanceledBy(Exception? error, CancellationToken token)
	{
		return error is OperationCanceledException canceled && canceled.CancellationToken == token;
	}

	/// <summary>How long a test waits for what it expects to happen at once.</summary>
	private static readonly TimeSpan Patience = TimeSpan.FromSeconds(10);

	/// <summary>How long a test waits for what should not happen before it concludes it did not.</summary>
	private static readonly TimeSpan Pause = TimeSpan.FromMilliseconds(200);

	/// <summary>Longer than the records sealed before a flush, so that a write given up while its first chunk waits in the inner stream is given up partway.</summary>
	private const int PartwayLength = 256 * 1024;

	private static async Task HandshakeAsync(TlsStream client, TlsStream server, CancellationToken cancellationToken)
	{
		await Task.WhenAll(client.HandshakeAsync(cancellationToken).AsTask(), server.HandshakeAsync(cancellationToken).AsTask()).WaitAsync(Patience, cancellationToken);
	}

	/// <summary>A client and a server over streams in memory, whose reads of no bytes wait for data when <paramref name="zeroByteReadsWait" />, as a socket's do.</summary>
	private static async Task<InMemory> ConnectInMemoryAsync(Configurations configurations, bool zeroByteReadsWait, CancellationToken cancellationToken, TlsEngineOptions? options = null, CheckingPool? pool = null)
	{
		(MemoryDuplexStream clientInner, MemoryDuplexStream serverInner) = MemoryDuplexStream.CreatePair();
		clientInner.ZeroByteReadsWait = zeroByteReadsWait;
		serverInner.ZeroByteReadsWait = zeroByteReadsWait;
		RecordingStream clientBytes = new(clientInner);
		InMemory connection = new(new TlsStream(clientBytes, configurations.Client, options: options), new TlsStream(serverInner, configurations.Server, options: options), clientInner, serverInner, clientBytes);
		if (pool is not null)
		{
			connection.Client.PlaintextPool = pool;
			connection.Server.PlaintextPool = pool;
		}

		await HandshakeAsync(connection.Client, connection.Server, cancellationToken);
		return connection;
	}

	/// <summary>A client and a server over streams in memory, each over a <see cref="TurnstileStream" /> that can hold its writes, after their handshake.</summary>
	private static async Task<Turnstiles> ConnectThroughTurnstilesAsync(Configurations configurations, CancellationToken cancellationToken)
	{
		(MemoryDuplexStream clientInner, MemoryDuplexStream serverInner) = MemoryDuplexStream.CreatePair();
		TurnstileStream clientWrites = new(clientInner);
		TurnstileStream serverWrites = new(serverInner);
		Turnstiles connection = new(new TlsStream(clientWrites, configurations.Client), new TlsStream(serverWrites, configurations.Server), clientWrites, serverWrites);
		try
		{
			await HandshakeAsync(connection.Client, connection.Server, cancellationToken);
			return connection;
		}
		catch
		{
			await connection.DisposeAsync();
			throw;
		}
	}

	private sealed record Turnstiles(TlsStream Client, TlsStream Server, TurnstileStream ClientWrites, TurnstileStream ServerWrites) : IAsyncDisposable
	{
		public async ValueTask DisposeAsync()
		{
			ClientWrites.Open();
			ServerWrites.Open();
			await Client.DisposeAsync();
			await Server.DisposeAsync();
		}
	}

	/// <summary>Two ends of <see cref="ConnectInMemoryAsync" />, with the streams under them; what the client writes is recorded.</summary>
	private sealed record InMemory(TlsStream Client, TlsStream Server, MemoryDuplexStream ClientInner, MemoryDuplexStream ServerInner, RecordingStream ClientBytes) : IAsyncDisposable
	{
		public async ValueTask DisposeAsync()
		{
			await Client.DisposeAsync();
			await Server.DisposeAsync();
		}
	}

	/// <summary>Waits until <paramref name="inner" /> has a read that waits for the other end, or <paramref name="read" /> ended.</summary>
	private static async Task WaitUntilReadWaitsAsync(MemoryDuplexStream inner, Task read)
	{
		if (!SpinWait.SpinUntil(() => inner.ReadsWaiting > 0 || read.IsCompleted, Patience))
		{
			throw new TimeoutException("The read did not reach the inner stream.");
		}

		await Assert.That(read.IsCompleted).IsFalse();
	}

	/// <summary>Writes <paramref name="length" /> bytes from the client and reads them at the server in reads of <paramref name="readLength" /> bytes, as they come.</summary>
	private static async Task<byte[]> SendAsync(InMemory connection, int length, int readLength, CancellationToken cancellationToken)
	{
		byte[] data = RandomNumberGenerator.GetBytes(length);
		Task write = connection.Client.WriteAsync(data, cancellationToken).AsTask();
		byte[] received = new byte[length];
		for (int offset = 0; offset < length;)
		{
			int read = await connection.Server.ReadAsync(received.AsMemory(offset, Math.Min(readLength, length - offset)), cancellationToken);
			offset += read is not 0 ? read : throw new EndOfStreamException();
		}

		await write;
		await Assert.That(received.AsSpan().SequenceEqual(data)).IsTrue();
		return received;
	}

	[Test]
	[Arguments(100, false)]
	[Arguments(100, true)]
	[Arguments(TlsEngine.MaxPlaintextRecordSize, false)]
	public async Task IdleConnection_HoldsNoBuffer_WhileItsReadWaitsForTheInnerStream(int readLength, bool blocking, CancellationToken cancellationToken)
	{
		using Configurations configurations = Configure();
		await using InMemory connection = await ConnectInMemoryAsync(configurations, zeroByteReadsWait: true, cancellationToken);
		// Records of all sizes, read in pieces and whole, so that every buffer was used.
		await SendAsync(connection, 100_000, readLength, cancellationToken);
		int afterReads = connection.Server.BuffersHeld;

		byte[] buffer = new byte[readLength];
		Task<int> read = blocking ? Task.Run(() => connection.Server.Read(buffer), cancellationToken) : connection.Server.ReadAsync(buffer, cancellationToken).AsTask();
		await WaitUntilReadWaitsAsync(connection.ServerInner, read);
		int whileWaiting = connection.Server.BuffersHeld;
		await connection.Client.WriteAsync("x"u8.ToArray(), cancellationToken);
		int received = await read.WaitAsync(Patience, cancellationToken);

		// The read waits for the inner stream with a read of no bytes, and rents a buffer only once there is something to read into it.
		await Assert.That(afterReads).IsEqualTo(0);
		await Assert.That(connection.Client.BuffersHeld).IsEqualTo(0);
		await Assert.That(whileWaiting).IsEqualTo(0);
		await Assert.That(received).IsEqualTo(1);
		await Assert.That(buffer[0]).IsEqualTo((byte)'x');
		await Assert.That(connection.Server.BuffersHeld).IsEqualTo(0);
	}

	[Test]
	public async Task ReadThatWaits_OverAStreamWhoseZeroByteReadsReturnAtOnce_ReadsTheData(CancellationToken cancellationToken)
	{
		using Configurations configurations = Configure();
		await using InMemory connection = await ConnectInMemoryAsync(configurations, zeroByteReadsWait: false, cancellationToken);

		Task<int> read = connection.Server.ReadAsync(new byte[16], cancellationToken).AsTask();
		await WaitUntilReadWaitsAsync(connection.ServerInner, read);
		int whileWaiting = connection.Server.BuffersHeld;
		await connection.Client.WriteAsync("x"u8.ToArray(), cancellationToken);

		// The 0 that the read of no bytes returns at once is not the end of the stream: the read waits with a buffer instead, as it must for such a stream.
		await Assert.That(await read.WaitAsync(Patience, cancellationToken)).IsEqualTo(1);
		await Assert.That(whileWaiting).IsEqualTo(1);
		await Assert.That(connection.Server.BuffersHeld).IsEqualTo(0);
	}

	[Test]
	public async Task ReceiveThatACallPreparesAsThePumpWakesForAnEarlierCall_IsTheOneThePumpMakes_SoThatTheConnectionReadsOn(CancellationToken cancellationToken)
	{
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		using Configurations configurations = new(
			TlsConfiguration.CreateClient(new TlsClientOptions { TargetHost = "localhost", CertificateValidator = TestValidators.Trusting(_cert), EnabledProtocols = TlsProtocols.Tls13, ClientCertificateContexts = [TestCredentials.Context(clientCertificate)] }),
			TlsConfiguration.CreateServer(new TlsServerOptions { ServerCertificateContexts = [TestCredentials.Context(_cert)], CertificateValidator = TestValidators.Trusting(clientCertificate) }));
		await using InMemory connection = await ConnectInMemoryAsync(configurations, zeroByteReadsWait: false, cancellationToken);
		using CancellationTokenSource timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
		timeout.CancelAfter(Patience);
		GatedPool pool = new();
		connection.Server.PlaintextPool = pool;
		GatedContext context = new();

		// A read that the pump receives for, canceled; the read after it finds the pump receiving, whose wake-up it leaves for the pump's next wait.
		using (CancellationTokenSource canceled = CancellationTokenSource.CreateLinkedTokenSource(timeout.Token))
		{
			Task<int> first = connection.Server.ReadAsync(new byte[16], canceled.Token).AsTask();
			await WaitUntilReadWaitsAsync(connection.ServerInner, first);
			await canceled.CancelAsync();
			await Assert.That(CanceledBy(await ProtocolTransports.CaptureAsync(first), canceled.Token)).IsTrue();
		}

		byte[] buffer = new byte[TlsEngine.MaxPlaintextRecordSize];
		Task<int> second = ReadInContextAsync(connection.Server, buffer, context);
		// Two records in one write: the first ends the read, and the second waits in what the pump received.
		// The pump fires the read's completion into the context, which holds it there, once its step found nothing more to receive for.
		byte[] data = RandomNumberGenerator.GetBytes(2000);
		Task write = Task.Run(async () => await connection.Client.WriteAsync(data, timeout.Token), timeout.Token);
		await context.Posted.WaitAsync(timeout.Token);
		await write.WaitAsync(timeout.Token);

		// The negotiation's step decrypts the waiting record into a pool buffer, whose rent holds the step; meanwhile the pump takes the read's wake-up, finds no receive prepared and waits for the step, which prepares one, as the pump was idle.
		pool.HoldNextRent();
		Task negotiation = Task.Run(async () => await connection.Server.NegotiateClientCertificateAsync(timeout.Token), timeout.Token);
		await pool.Rented.WaitAsync(timeout.Token);
		context.Release();
		await Task.Delay(Pause, timeout.Token);
		pool.Release();
		int firstRecord = await second.WaitAsync(timeout.Token);

		// The client answers the request as it reads, and sends more once the negotiation is done.
		Task<Exception?> answering = ProtocolTransports.CaptureAsync(connection.Client.ReadAsync(new byte[16], timeout.Token).AsTask());
		await negotiation.WaitAsync(timeout.Token);
		byte[] more = RandomNumberGenerator.GetBytes(100);
		await connection.Client.WriteAsync(more, timeout.Token);
		Exception? error = null;
		byte[] rest = [];
		try
		{
			rest = await ReadExactlyAsync(connection.Server, data.Length - firstRecord + more.Length, timeout.Token);
		}
		catch (Exception exception)
		{
			error = exception;
		}

		// The pump received once into what the step prepared, rather than prepare another beside it and leave the step's for later, as a zero-byte read that looks like the end of the inner stream, or into a buffer that went back.
		await Assert.That(error).IsNull();
		await Assert.That(rest).IsEquivalentTo((byte[])[.. data.AsSpan(firstRecord), .. more], EqualityComparer<byte>.Default, CollectionOrdering.Matching);
		await Assert.That(buffer.AsSpan(0, firstRecord).SequenceEqual(data.AsSpan(0, firstRecord))).IsTrue();
		await Assert.That(answering.IsCompleted).IsFalse();
	}

	/// <summary>Starts a read of <paramref name="stream" /> whose continuation goes to <paramref name="context" />, as a read awaited there does.</summary>
	private static Task<int> ReadInContextAsync(TlsStream stream, Memory<byte> buffer, SynchronizationContext context)
	{
		SynchronizationContext? previous = SynchronizationContext.Current;
		SynchronizationContext.SetSynchronizationContext(context);
		try
		{
			return ReadAsync();
		}
		finally
		{
			SynchronizationContext.SetSynchronizationContext(previous);
		}

		async Task<int> ReadAsync()
		{
			return await stream.ReadAsync(buffer);
		}
	}

	private static Task<int> ReadNothingAsync(TlsStream stream, bool blocking, CancellationToken cancellationToken)
	{
		return blocking ? Task.Run(() => stream.Read([]), cancellationToken) : stream.ReadAsync(Memory<byte>.Empty, cancellationToken).AsTask();
	}

	[Test]
	[Arguments(true, false)]
	[Arguments(true, true)]
	[Arguments(false, false)]
	[Arguments(false, true)]
	public async Task ZeroByteRead_WaitsForData_ThenReturnsZero_AndLeavesTheDataToTheNextRead(bool zeroByteReadsWait, bool blocking, CancellationToken cancellationToken)
	{
		using Configurations configurations = Configure();
		await using InMemory connection = await ConnectInMemoryAsync(configurations, zeroByteReadsWait, cancellationToken);

		Task<int> read = ReadNothingAsync(connection.Server, blocking, cancellationToken);
		await WaitUntilReadWaitsAsync(connection.ServerInner, read);
		int whileWaiting = connection.Server.BuffersHeld;
		await connection.Client.WriteAsync("hello"u8.ToArray(), cancellationToken);
		int returned = await read.WaitAsync(Patience, cancellationToken);
		int afterIt = connection.Server.BuffersHeld;
		byte[] buffer = new byte[16];
		int next = await connection.Server.ReadAsync(buffer, cancellationToken).AsTask().WaitAsync(Patience, cancellationToken);

		// The read of no bytes returns once a record delivered data, which it keeps for the next read, decrypted.
		// Over an inner stream whose reads of no bytes wait, nothing is held until then.
		await Assert.That(returned).IsEqualTo(0);
		await Assert.That(whileWaiting).IsEqualTo(zeroByteReadsWait ? 0 : 1);
		await Assert.That(afterIt).IsEqualTo(1);
		await Assert.That(next).IsEqualTo(5);
		await Assert.That(buffer.AsMemory(0, next)).IsEquivalentTo("hello"u8.ToArray(), EqualityComparer<byte>.Default, CollectionOrdering.Matching);
		await Assert.That(connection.Server.BuffersHeld).IsEqualTo(0);
	}

	[Test]
	[Arguments(false)]
	[Arguments(true)]
	public async Task ZeroByteRead_ReturnsAtOnce_WhenDataWaits(bool blocking, CancellationToken cancellationToken)
	{
		using Configurations configurations = Configure();
		await using InMemory connection = await ConnectInMemoryAsync(configurations, zeroByteReadsWait: true, cancellationToken);
		await connection.Client.WriteAsync("ab"u8.ToArray(), cancellationToken);
		byte[] buffer = new byte[1];
		await connection.Server.ReadExactlyAsync(buffer, cancellationToken);

		int returned = await ReadNothingAsync(connection.Server, blocking, cancellationToken).WaitAsync(Patience, cancellationToken);
		int next = await connection.Server.ReadAsync(buffer, cancellationToken).AsTask().WaitAsync(Patience, cancellationToken);

		await Assert.That(returned).IsEqualTo(0);
		await Assert.That(next).IsEqualTo(1);
		await Assert.That(buffer[0]).IsEqualTo((byte)'b');
	}

	[Test]
	[Arguments(true)]
	[Arguments(false)]
	public async Task BeginReadOrBeginWrite_FromCodeThatRunsUnderTheLockOfTheStream_IsRefused_AsItsAsynchronousCallIs(bool read, CancellationToken cancellationToken)
	{
		using Configurations configurations = Configure();
		await using InMemory connection = await ConnectInMemoryAsync(configurations, zeroByteReadsWait: true, cancellationToken);
		TlsStream client = connection.Client;
		byte[] buffer = new byte[16];
		Exception? error = null;
		// As from the clock or the logger that the stream runs within one of its steps.
		client.WithCore(core =>
		{
			try
			{
				_ = read ? client.BeginRead(buffer, 0, buffer.Length, null, null) : client.BeginWrite("ping"u8.ToArray(), 0, 4, null, null);
			}
			catch (Exception exception)
			{
				error = exception;
			}
		});

		await connection.Server.WriteAsync("pong"u8.ToArray(), cancellationToken);
		int received = await client.ReadAsync(buffer, cancellationToken).AsTask().WaitAsync(Patience, cancellationToken);
		await client.WriteAsync("next"u8.ToArray(), cancellationToken);
		byte[] atServer = await ReadExactlyAsync(connection.Server, 4, cancellationToken).WaitAsync(Patience, cancellationToken);

		// Refused as it is begun, before it reads or writes anything, as the asynchronous call is, and the connection goes on as if it had not come.
		await Assert.That(error).IsTypeOf<InvalidOperationException>();
		await Assert.That(Encoding.ASCII.GetString(buffer, 0, received)).IsEqualTo("pong");
		await Assert.That(atServer).IsEquivalentTo("next"u8.ToArray(), EqualityComparer<byte>.Default, CollectionOrdering.Matching);
	}

	[Test]
	public async Task ZeroByteRead_GoesOnWaiting_AfterARecordWithoutData(CancellationToken cancellationToken)
	{
		using Configurations configurations = Configure();
		await using InMemory connection = await ConnectInMemoryAsync(configurations, zeroByteReadsWait: true, cancellationToken);
		TaskCompletionSource<TlsAlert> alert = new(TaskCreationOptions.RunContinuationsAsynchronously);
		connection.Server.OnAlertReceived(received => alert.TrySetResult(received));
		byte[] userCanceled = [];
		connection.Client.WithCore(core => userCanceled = core.ProtectRecord(ContentType.Alert, [1, (byte)TlsAlertDescription.UserCanceled]));

		Task<int> read = ReadNothingAsync(connection.Server, blocking: false, cancellationToken);
		await WaitUntilReadWaitsAsync(connection.ServerInner, read);
		// A warning, which carries no data, and which the read processes as it arrives.
		await connection.ClientBytes.WriteAsync(userCanceled, cancellationToken);
		TlsAlert seen = await alert.Task.WaitAsync(Patience, cancellationToken);
		await WaitUntilReadWaitsAsync(connection.ServerInner, read);
		await connection.Client.WriteAsync("x"u8.ToArray(), cancellationToken);

		await Assert.That(seen.Description).IsEqualTo(TlsAlertDescription.UserCanceled);
		await Assert.That(await read.WaitAsync(Patience, cancellationToken)).IsEqualTo(0);
		await Assert.That(connection.Server.BuffersHeld).IsEqualTo(1);
	}

	[Test]
	[Covers("9846-6.1-9")]
	[Arguments(true, false)]
	[Arguments(true, true)]
	[Arguments(false, false)]
	public async Task ZeroByteRead_EndsAsAReadOfBytes(bool zeroByteReadsWait, bool truncated, CancellationToken cancellationToken)
	{
		using Configurations configurations = Configure();
		await using InMemory connection = await ConnectInMemoryAsync(configurations, zeroByteReadsWait, cancellationToken);

		Task<int> read = ReadNothingAsync(connection.Server, blocking: false, cancellationToken);
		await WaitUntilReadWaitsAsync(connection.ServerInner, read);
		if (truncated)
		{
			connection.ServerInner.EndInput();
		}
		else
		{
			await connection.Client.ShutdownAsync(cancellationToken);
		}

		// RFC 9846, Section 6.1: close_notify ends the data, and the end of the inner stream without it is a truncation, for a read of no bytes too.
		if (truncated)
		{
			await Assert.That(async () => await read.WaitAsync(Patience, cancellationToken)).Throws<IOException>();
		}
		else
		{
			await Assert.That(await read.WaitAsync(Patience, cancellationToken)).IsEqualTo(0);
			await Assert.That(await connection.Server.ReadAsync(new byte[16], cancellationToken)).IsEqualTo(0);
		}
	}

	[Test]
	[Covers("9846-6-1")]
	[Arguments(TlsProtocols.Tls12)]
	[Arguments(TlsProtocols.Tls13)]
	public async Task ZeroByteReadThatCloseNotifyEnded_LeavesTheEndToTheNextRead_ThoughTheConnectionFailedSince(TlsProtocols protocol, CancellationToken cancellationToken)
	{
		using Configurations configurations = Configure(protocol);
		await using InMemory connection = await ConnectInMemoryAsync(configurations, zeroByteReadsWait: true, cancellationToken);
		using CancellationTokenSource timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
		timeout.CancelAfter(Patience);
		connection.ServerInner.FailWrites();

		Task<int> read = ReadNothingAsync(connection.Server, blocking: false, timeout.Token);
		await WaitUntilReadWaitsAsync(connection.ServerInner, read);
		await connection.Client.ShutdownAsync(timeout.Token);
		int waited = await read.WaitAsync(timeout.Token);
		// The inner stream refuses the answer to close_notify in TLS 1.2, and in TLS 1.3 the server's own close_notify, which the shutdown sends.
		Exception? failure;
		while ((failure = await ProtocolTransports.CaptureAsync(connection.Server.ShutdownAsync(timeout.Token))) is null)
		{
			await Task.Delay(10, timeout.Token);
		}

		int next = await connection.Server.ReadAsync(new byte[16], timeout.Token);

		// A read of no bytes returns 0 for data too, so the first read of bytes is what tells the application that the data ended.
		await Assert.That(waited).IsEqualTo(0);
		await Assert.That(failure).IsTypeOf<IOException>();
		await Assert.That(next).IsEqualTo(0);
	}

	/// <summary>The lengths of the records of application data that the client wrote since it had made <paramref name="before" /> writes, without their headers.</summary>
	private static List<int> RecordsSince(InMemory connection, int before)
	{
		return [.. ConformanceHandshake.TlsRecords(connection.ClientBytes.Written.AsSpan(before).ToArray()).Where(static record => record.Type is ContentType.ApplicationData).Select(static record => record.Payload.Length)];
	}

	private static int ApplicationRecordOverhead(TlsStream stream)
	{
		int overhead = 0;
		stream.WithCore(core => overhead = core.ApplicationRecordOverhead);
		return overhead;
	}

	[Test]
	[Covers("9846-5.1-14")]
	[Arguments(TlsProtocols.Tls13, false)]
	[Arguments(TlsProtocols.Tls13, true)]
	[Arguments(TlsProtocols.Tls12, false)]
	public async Task Records_StartAtOneTcpSegment_AndGrowToFullOnes(TlsProtocols protocol, bool blocking, CancellationToken cancellationToken)
	{
		using Configurations configurations = Configure(protocol);
		await using InMemory connection = await ConnectInMemoryAsync(configurations, zeroByteReadsWait: true, cancellationToken, new TlsEngineOptions { TimeProvider = new ManualTimeProvider() });
		int overhead = ApplicationRecordOverhead(connection.Client);
		int before = connection.ClientBytes.Written.Length;
		const int length = 300_000;
		byte[] data = RandomNumberGenerator.GetBytes(length);
		Task write = blocking ? Task.Run(() => connection.Client.Write(data), cancellationToken) : connection.Client.WriteAsync(data, cancellationToken).AsTask();
		await connection.Server.ReadExactlyAsync(new byte[length], cancellationToken).AsTask().WaitAsync(Patience, cancellationToken);
		await write.WaitAsync(Patience, cancellationToken);

		// Records grow as in TlsPipe, across the chunks that one write seals.
		await Assert.That(connection.Client.ConnectionInfo?.Protocol).IsEqualTo(protocol);
		await Assert.That(string.Join(",", RecordsSince(connection, before))).IsEqualTo(string.Join(",", TlsPipeTests.GrowingRecords([length], overhead)));
	}

	[Test]
	public async Task Records_StartAtOneTcpSegmentAgain_AfterHalfASecondWithoutData(CancellationToken cancellationToken)
	{
		using Configurations configurations = Configure();
		ManualTimeProvider time = new();
		await using InMemory connection = await ConnectInMemoryAsync(configurations, zeroByteReadsWait: true, cancellationToken, new TlsEngineOptions { TimeProvider = time });
		await SendAsync(connection, 300_000, TlsEngine.MaxPlaintextRecordSize, cancellationToken);

		// Records stay full until half a second has passed since the last send ended; then the connection is idle, as TCP takes a path of a short round trip to be, and records start again from a segment's worth.
		time.Advance(TimeSpan.FromMilliseconds(500) - TimeSpan.FromTicks(1));
		int busy = connection.ClientBytes.Written.Length;
		await SendAsync(connection, 40_000, TlsEngine.MaxPlaintextRecordSize, cancellationToken);
		time.Advance(TimeSpan.FromMilliseconds(500));
		int idle = connection.ClientBytes.Written.Length;
		await SendAsync(connection, 40_000, TlsEngine.MaxPlaintextRecordSize, cancellationToken);
		int overhead = ApplicationRecordOverhead(connection.Client);

		await Assert.That(RecordsSince(connection, busy)[0]).IsEqualTo(TlsEngine.MaxPlaintextRecordSize + overhead - TlsRecord.HeaderLength);
		await Assert.That(RecordsSince(connection, idle)[0]).IsEqualTo(RecordSizer.TcpSegmentEstimate - TlsRecord.HeaderLength);
	}

	[Test]
	public async Task PartialRecordPartwayIntoTheReceiveBuffer_MovesToItsStart_SoOneReadTakesAllThatFollows(CancellationToken cancellationToken)
	{
		const int content = 4096;
		using Configurations configurations = Configure(TlsProtocols.Tls13);
		(MemoryDuplexStream clientInner, MemoryDuplexStream serverInner) = MemoryDuplexStream.CreatePair();
		clientInner.ZeroByteReadsWait = true;
		serverInner.ZeroByteReadsWait = true;
		CountingReadStream counted = new(serverInner);
		await using TlsStream client = new(clientInner, configurations.Client);
		await using TlsStream server = new(counted, configurations.Server);
		await HandshakeAsync(client, server, cancellationToken);
		client.SizesRecords = false;
		// More than the receive buffer holds waits before the server reads, which grows the buffer to its largest.
		await client.WriteAsync(new byte[10 * TlsEngine.MaxPlaintextRecordSize], cancellationToken);
		await ReadExactlyAsync(server, 10 * TlsEngine.MaxPlaintextRecordSize, cancellationToken).WaitAsync(Patience, cancellationToken);
		byte[] records = [];
		client.WithCore(core => records = [.. Enumerable.Range(0, 11).SelectMany(_ => core.ProtectRecord(ContentType.ApplicationData, new byte[content]))]);
		int record = records.Length / 11;
		int cut = (5 * record) - 100;

		// Four records and most of a fifth: the server takes the four, and the fifth waits partway into the buffer.
		Task<byte[]> first = ReadExactlyAsync(server, 4 * content, cancellationToken);
		await clientInner.WriteAsync(records.AsMemory(0, cut), cancellationToken);
		await first.WaitAsync(Patience, cancellationToken);
		int before = counted.DataReads;
		// The rest of the fifth and six more, less than the buffer holds past the part of the fifth, but more than the room after where that part lay.
		Task<byte[]> rest = ReadExactlyAsync(server, 7 * content, cancellationToken);
		await clientInner.WriteAsync(records.AsMemory(cut), cancellationToken);
		await rest.WaitAsync(Patience, cancellationToken);

		await Assert.That(counted.DataReads - before).IsEqualTo(1);
	}

	[Test]
	public async Task FullRecordAfterAShortOne_IsReceivedInOneRead(CancellationToken cancellationToken)
	{
		using Configurations configurations = Configure();
		(MemoryDuplexStream clientInner, MemoryDuplexStream serverInner) = MemoryDuplexStream.CreatePair();
		clientInner.ZeroByteReadsWait = true;
		serverInner.ZeroByteReadsWait = true;
		CountingReadStream counted = new(serverInner);
		await using TlsStream client = new(clientInner, configurations.Client);
		await using TlsStream server = new(counted, configurations.Server);
		await HandshakeAsync(client, server, cancellationToken);
		client.SizesRecords = false;

		// A full record, which grows the receive buffer to hold it, then a short one, which must not shrink it again.
		await client.WriteAsync(new byte[TlsEngine.MaxPlaintextRecordSize], cancellationToken);
		await ReadExactlyAsync(server, TlsEngine.MaxPlaintextRecordSize, cancellationToken).WaitAsync(Patience, cancellationToken);
		await client.WriteAsync(new byte[10], cancellationToken);
		await ReadExactlyAsync(server, 10, cancellationToken).WaitAsync(Patience, cancellationToken);
		int before = counted.DataReads;
		await client.WriteAsync(new byte[TlsEngine.MaxPlaintextRecordSize], cancellationToken);
		await ReadExactlyAsync(server, TlsEngine.MaxPlaintextRecordSize, cancellationToken).WaitAsync(Patience, cancellationToken);

		await Assert.That(counted.DataReads - before).IsEqualTo(1);
	}

	[Test]
	public async Task FirstWriteOfTls12_JustUnderAChunk_GoesOutFromABufferOfItsOwnLength(CancellationToken cancellationToken)
	{
		using Configurations configurations = Configure(TlsProtocols.Tls12);
		(MemoryDuplexStream clientInner, MemoryDuplexStream serverInner) = MemoryDuplexStream.CreatePair();
		clientInner.ZeroByteReadsWait = true;
		serverInner.ZeroByteReadsWait = true;
		WriteRecordingStream writes = new(clientInner);
		// A clock that stands still: a pause of half a second between two records would start their sizes over.
		await using TlsStream client = new(writes, configurations.Client, options: new TlsEngineOptions { TimeProvider = new ManualTimeProvider() });
		await using TlsStream server = new(serverInner, configurations.Server);
		await HandshakeAsync(client, server, cancellationToken);
		int overhead = ApplicationRecordOverhead(client);
		int before = writes.Writes.Length;

		// Eleven records that grow from one segment's worth: 65,000 bytes and eleven times the 29 that AES-GCM adds in TLS 1.2.
		await client.WriteAsync(new byte[65_000], cancellationToken);
		await ReadExactlyAsync(server, 65_000, cancellationToken).WaitAsync(Patience, cancellationToken);
		(int Length, int Capacity)[] sent = writes.Writes[before..];

		// One write of the records, from the array that holds just them: an estimate with room to spare would take the next size up.
		await Assert.That(overhead).IsEqualTo(29);
		await Assert.That(sent.Length).IsEqualTo(1);
		await Assert.That(sent[0].Length).IsEqualTo(65_319);
		// At least the write's length, which also tells that the write came from an array at all.
		await Assert.That(sent[0].Capacity).IsGreaterThanOrEqualTo(sent[0].Length);
		await Assert.That(sent[0].Capacity).IsLessThan(128 * 1024);
	}

	[Test]
	public async Task Records_AreFull_WhileSizingIsOff(CancellationToken cancellationToken)
	{
		using Configurations configurations = Configure();
		await using InMemory connection = await ConnectInMemoryAsync(configurations, zeroByteReadsWait: true, cancellationToken, new TlsEngineOptions { TimeProvider = new ManualTimeProvider() });
		int before = connection.ClientBytes.Written.Length;
		connection.Client.SizesRecords = false;
		await SendAsync(connection, 40_000, TlsEngine.MaxPlaintextRecordSize, cancellationToken);

		await Assert.That(RecordsSince(connection, before)[0]).IsEqualTo(TlsEngine.MaxPlaintextRecordSize + ApplicationRecordOverhead(connection.Client) - TlsRecord.HeaderLength);
	}

	[Test]
	[Covers("9846-5.1-14")]
	public async Task WriteThatTheInnerStreamTook_StopsNoSends_WhenTheClockThrowsAsTheSendEnds(CancellationToken cancellationToken)
	{
		using Configurations configurations = Configure();
		FailingClock time = new();
		await using InMemory connection = await ConnectInMemoryAsync(configurations, zeroByteReadsWait: true, cancellationToken, new TlsEngineOptions { TimeProvider = time });
		// The clock of the client's engine throws as the inner stream takes the write, whose end the stream then notes for the size of the records that follow.
		connection.ClientBytes.Writing = () => time.Fails = true;
		byte[] first = RandomNumberGenerator.GetBytes(1000);
		Exception? writing = await ProtocolTransports.CaptureAsync(connection.Client.WriteAsync(first, cancellationToken).AsTask());
		connection.ClientBytes.Writing = null;
		time.Fails = false;
		byte[] second = RandomNumberGenerator.GetBytes(1000);
		Exception? next = await ProtocolTransports.CaptureAsync(connection.Client.WriteAsync(second, cancellationToken).AsTask());

		// The write went through and stands: it returns and the next goes out after it, rather than both throw as for a write that left part of a record behind.
		await Assert.That(writing).IsNull();
		await Assert.That(next).IsNull();
		byte[] received = await ReadExactlyAsync(connection.Server, first.Length + second.Length, cancellationToken).WaitAsync(Patience, cancellationToken);
		await Assert.That(received).IsEquivalentTo((byte[])[.. first, .. second], EqualityComparer<byte>.Default, CollectionOrdering.Matching);
	}

	[Test]
	[Arguments(false)]
	[Arguments(true)]
	public async Task Disposing_ReturnsTheBuffersThatHoldUnreadData_Cleared(bool blocking, CancellationToken cancellationToken)
	{
		using Configurations configurations = Configure();
		CheckingPool pool = new();
		int held;
		await using (InMemory connection = await ConnectInMemoryAsync(configurations, zeroByteReadsWait: true, cancellationToken, pool: pool))
		{
			await SendAsync(connection, 50_000, 100, cancellationToken);
			// Records of one write, of which the server reads part of the first: the rest of it waits in plaintext, the others as records.
			await connection.Client.WriteAsync(new byte[TlsEngine.MaxPlaintextRecordSize + 10], cancellationToken);
			await connection.Server.ReadExactlyAsync(new byte[10], cancellationToken);
			held = connection.Server.BuffersHeld;

			if (blocking)
			{
				// The blocking case is of the synchronous Dispose.
#pragma warning disable CA1849
				connection.Server.Dispose();
#pragma warning restore CA1849
			}
			else
			{
				await connection.Server.DisposeAsync();
			}

			await Assert.That(connection.Server.BuffersHeld).IsEqualTo(0);
		}

		// Every buffer of plaintext went back, the one that held what was not read included, and none with plaintext left in it.
		await Assert.That(held).IsEqualTo(2);
		await Assert.That(pool.Rented).IsGreaterThan(0);
		await Assert.That(pool.Returned).IsEqualTo(pool.Rented);
		await Assert.That(pool.ReturnedDirty).IsEqualTo(0);
	}

	[Test]
	public async Task ARecordOfTls12_LongerThanARecordMayBe_LeavesNoPlaintextInTheBufferItOpenedInto(CancellationToken cancellationToken)
	{
		using Configurations configurations = Configure(TlsProtocols.Tls12);
		// Arrays longer than asked for, with room for more than a record may hold.
		CheckingPool pool = new(slack: 1024);
		Exception? error;
		await using (InMemory connection = await ConnectInMemoryAsync(configurations, zeroByteReadsWait: true, cancellationToken, pool: pool))
		{
			byte[] content = new byte[TlsEngine.MaxPlaintextRecordSize + 300];
			content.AsSpan().Fill(0xA5);
			byte[] record = [];
			connection.Client.WithCore(core => record = core.ProtectRecord(ContentType.ApplicationData, content));
			connection.Server.WithCore(ProtocolTransports.LiftReadLimit);

			// A buffer too short for the record, which opens into one of the pool: with no limit negotiated, TLS 1.2 finds a record overlong only once it is open.
			Task<int> read = connection.Server.ReadAsync(new byte[1], cancellationToken).AsTask();
			await connection.ClientBytes.WriteAsync(record, cancellationToken);
			error = await ProtocolTransports.CaptureAsync(read.WaitAsync(Patience, cancellationToken));
		}

		await Assert.That((error as TlsException)?.Alert).IsEqualTo(TlsAlertDescription.RecordOverflow);
		await Assert.That(pool.Returned).IsEqualTo(pool.Rented);
		await Assert.That(pool.ReturnedDirty).IsEqualTo(0);
	}

	[Test]
	[Arguments(false)]
	[Arguments(true)]
	public async Task Disposing_OverAnInnerStreamWhoseDisposeThrows_ReturnsTheBuffersCleared_AndThrowsIt(bool blocking, CancellationToken cancellationToken)
	{
		using Configurations configurations = Configure();
		CheckingPool pool = new();
		IOException failure = new("The inner stream failed to close.");
		(MemoryDuplexStream clientInner, MemoryDuplexStream serverInner) = MemoryDuplexStream.CreatePair();
		await using TlsStream client = new(clientInner, configurations.Client);
		TlsStream server = new(new FailingCloseStream(serverInner, failure), configurations.Server) { PlaintextPool = pool };
		await HandshakeAsync(client, server, cancellationToken);
		// Part of a record read: the rest of its plaintext waits in a buffer of the pool.
		await client.WriteAsync("abc"u8.ToArray(), cancellationToken);
		await server.ReadExactlyAsync(new byte[1], cancellationToken);
		int held = server.BuffersHeld;

		// What the inner stream throws reaches the caller, and none of the steps of disposing is left out for it.
		Exception? error = blocking
			? await ProtocolTransports.CaptureAsync(Task.Run(server.Dispose, cancellationToken))
			: await ProtocolTransports.CaptureAsync(server.DisposeAsync().AsTask());

		await Assert.That(held).IsEqualTo(1);
		await Assert.That(error).IsSameReferenceAs(failure);
		await Assert.That(server.BuffersHeld).IsEqualTo(0);
		await Assert.That(pool.LargestRent).IsLessThan(TlsEngine.MaxPlaintextRecordSize);
		await Assert.That(pool.Returned).IsEqualTo(pool.Rented);
		await Assert.That(pool.ReturnedDirty).IsEqualTo(0);
	}

	[Test]
	[Arguments(false)]
	[Arguments(true)]
	public async Task Disposing_WhileARead_WhoseTokenTheInnerStreamHasHandlersThatThrowOrBlockOn_EndsAtOnceAndThrowsNothing(bool blocking, CancellationToken cancellationToken)
	{
		using Configurations configurations = Configure();
		(MemoryDuplexStream clientInner, MemoryDuplexStream serverInner) = MemoryDuplexStream.CreatePair();
		CancellationHandlingStream handling = new(serverInner);
		await using TlsStream client = new(clientInner, configurations.Client);
		TlsStream server = new(handling, configurations.Server);
		await HandshakeAsync(client, server, cancellationToken);
		handling.Arm();
		Task<int> read = server.ReadAsync(new byte[16]).AsTask();
		Exception? error;
		try
		{
			await handling.ReadWaits.WaitAsync(Patience, cancellationToken);
			// If cancellation starts the blocking handler, disposal must finish before the test releases it.
			// Disposing the inner stream can end the read before cancellation invokes the handler.
			Task disposing = blocking ? Task.Run(server.Dispose, CancellationToken.None) : server.DisposeAsync().AsTask();
			error = await ProtocolTransports.CaptureAsync(disposing.WaitAsync(Patience, cancellationToken));
		}
		finally
		{
			handling.Release();
		}

		Exception? readError = await ProtocolTransports.CaptureAsync(read.WaitAsync(Patience, cancellationToken));

		// Disposing cancels the waiting read's token in the background, so the handlers the inner stream registered on it hold up no step of disposing and throw into nothing it waits for; the read throws as one that disposing ends.
		await Assert.That(error).IsNull();
		await Assert.That(readError).IsTypeOf<ObjectDisposedException>();
	}

	[Test]
	public async Task Disposing_WhileAReadWithATokenOfItsCaller_WhoseInnerStreamBlocksAtTheCancellationOnceTheReadEnded_EndsTheReadAtOnce(CancellationToken cancellationToken)
	{
		using Configurations configurations = Configure();
		(MemoryDuplexStream clientInner, MemoryDuplexStream serverInner) = MemoryDuplexStream.CreatePair();
		using ManualResetEventSlim release = new();
		SlowCancellation slow = new(release);
		serverInner.SlowReads = slow;
		await using TlsStream client = new(clientInner, configurations.Client);
		TlsStream server = new(serverInner, configurations.Server);
		await HandshakeAsync(client, server, cancellationToken);
		slow.Arm();
		using CancellationTokenSource caller = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
		Task<Exception?> read = ProtocolTransports.CaptureAsync(server.ReadAsync(new byte[16], caller.Token).AsTask());
		Exception? readError;
		bool stillBlocking;
		try
		{
			// The read of the inner stream waits until disposing cancels it, which ends it on the thread pool, and then blocks in another handler that the inner stream registered on its token.
			await slow.Held.Task.WaitAsync(Patience, cancellationToken);
			Task disposing = server.DisposeAsync().AsTask();
			await slow.Blocking.Task.WaitAsync(Patience, cancellationToken);
			readError = await read.WaitAsync(Patience, cancellationToken);
			await disposing.WaitAsync(Patience, cancellationToken);
			stillBlocking = !release.IsSet;
		}
		finally
		{
			release.Set();
			await server.DisposeAsync();
		}

		// The read, whose token links its caller's to disposing, throws as one that disposing ends once the inner read ended, rather than wait for the handler that disposing's cancellation runs in the background, as disposing the linked source then would.
		await Assert.That(readError).IsTypeOf<ObjectDisposedException>();
		await Assert.That(stillBlocking).IsTrue();
	}

	[Test]
	public async Task Streams_CarryDataBothWays_AndEndWithCloseNotify(CancellationToken cancellationToken)
	{
		using Configurations configurations = Configure();
		await using Ends ends = await ConnectAsync(configurations, cancellationToken);
		(TlsStream client, TlsStream server) = ends;
		await client.WriteAsync("hello"u8.ToArray(), cancellationToken);
		byte[] request = await ReadExactlyAsync(server, 5, cancellationToken);
		await server.WriteAsync(request, cancellationToken);
		byte[] response = await ReadExactlyAsync(client, 5, cancellationToken);
		await client.ShutdownAsync(cancellationToken);
		int end = await server.ReadAsync(new byte[16], cancellationToken);

		await Assert.That(client.ConnectionInfo?.Protocol).IsEqualTo(TlsProtocols.Tls13);
		await Assert.That(server.ConnectionInfo?.RemoteCertificate).IsNull();
		await Assert.That(client.ConnectionInfo?.RemoteCertificate?.Thumbprint).IsEqualTo(_cert.Thumbprint);
		await Assert.That(Convert.ToHexString(response)).IsEqualTo(Convert.ToHexString("hello"u8));
		await Assert.That(end).IsEqualTo(0);
	}

	[Test]
	public async Task BlockingWritesAndSmallReads_CarryTheDataInOrder(CancellationToken cancellationToken)
	{
		using Configurations configurations = Configure();
		await using Ends ends = await ConnectAsync(configurations, cancellationToken);
		(TlsStream client, TlsStream server) = ends;
		byte[] data = RandomNumberGenerator.GetBytes(150_000);

		Task write = Task.Run(() =>
		{
			client.Write(data.AsSpan(0, 1));
			client.Write(data.AsSpan(1));
		}, cancellationToken);
		byte[] received = new byte[data.Length];
		int offset = 0;
		while (offset < received.Length)
		{
			// A buffer smaller than a record forces partial reads.
			offset += server.Read(received.AsSpan(offset, Math.Min(100, received.Length - offset)));
		}

		await write;

		await Assert.That(Convert.ToHexString(SHA256.HashData(received))).IsEqualTo(Convert.ToHexString(SHA256.HashData(data)));
	}

	[Test]
	public async Task LargeWritesBothWaysAtOnce_Complete(CancellationToken cancellationToken)
	{
		using Configurations configurations = Configure();
		await using Ends ends = await ConnectAsync(configurations, cancellationToken);
		(TlsStream client, TlsStream server) = ends;
		byte[] toServer = RandomNumberGenerator.GetBytes(1_000_000);
		byte[] toClient = RandomNumberGenerator.GetBytes(1_000_000);

		Task clientWrite = client.WriteAsync(toServer, cancellationToken).AsTask();
		Task serverWrite = server.WriteAsync(toClient, cancellationToken).AsTask();
		Task<byte[]> atServer = ReadExactlyAsync(server, toServer.Length, cancellationToken);
		Task<byte[]> atClient = ReadExactlyAsync(client, toClient.Length, cancellationToken);
		await Task.WhenAll(clientWrite, serverWrite, atServer, atClient);

		await Assert.That(Convert.ToHexString(SHA256.HashData(await atServer))).IsEqualTo(Convert.ToHexString(SHA256.HashData(toServer)));
		await Assert.That(Convert.ToHexString(SHA256.HashData(await atClient))).IsEqualTo(Convert.ToHexString(SHA256.HashData(toClient)));
	}

	[Test]
	[Covers("9846-6.1-9")]
	public async Task EndWithoutCloseNotify_IsATruncation(CancellationToken cancellationToken)
	{
		using Configurations configurations = Configure();
		(NetworkStream clientTcp, NetworkStream serverTcp) = await TcpStreams.ConnectAsync(cancellationToken);
		// The server's TLS leaves the connection open for the test to end, or for this to end once the test has.
		await using NetworkStream serverConnection = serverTcp;
		await using TlsStream client = new(clientTcp, configurations.Client);
		await using TlsStream server = new(serverTcp, configurations.Server, leaveInnerStreamOpen: true);
		await HandshakeAsync(client, server, cancellationToken);

		// The connection ends under the server's TLS, which sends nothing.
		await serverTcp.DisposeAsync();

		await Assert.That(async () => await client.ReadAsync(new byte[16], cancellationToken)).Throws<IOException>();
	}

	[Test]
	[Covers("9846-6.1-7")]
	public async Task Dispose_SendsCloseNotify(CancellationToken cancellationToken)
	{
		using Configurations configurations = Configure();
		await using Ends ends = await ConnectAsync(configurations, cancellationToken);
		(TlsStream client, TlsStream server) = ends;
		// The test is of the synchronous Dispose; ConnectionContractTests covers DisposeAsync.
#pragma warning disable CA1849
		server.Dispose();
#pragma warning restore CA1849

		int end = await client.ReadAsync(new byte[16], cancellationToken);

		await Assert.That(end).IsEqualTo(0);
	}

	[Test]
	public async Task AsyncCalls_WithATokenCanceledBeforeThem_AreCanceled_WhateverTheyWouldDoOtherwise(CancellationToken cancellationToken)
	{
		using Configurations configurations = Configure();
		await using InMemory connection = await ConnectInMemoryAsync(configurations, zeroByteReadsWait: false, cancellationToken);
		await connection.Client.WriteAsync("ping"u8.ToArray(), cancellationToken).AsTask().WaitAsync(Patience, cancellationToken);
		// Reading part of a record leaves buffered plaintext.
		byte[] first = new byte[1];
		await connection.Server.ReadExactlyAsync(first, cancellationToken).AsTask().WaitAsync(Patience, cancellationToken);
		CancellationToken canceled = new(true);

		// As those of a MemoryStream, a NetworkStream or a Pipe: a read though plaintext waits, a write of nothing, and a flush.
		Exception? read = await ProtocolTransports.CaptureAsync(connection.Server.ReadAsync(new byte[16], canceled).AsTask());
		Exception? readArray = await ProtocolTransports.CaptureAsync(connection.Server.ReadAsync(new byte[16], 0, 16, canceled));
		Exception? write = await ProtocolTransports.CaptureAsync(connection.Client.WriteAsync(ReadOnlyMemory<byte>.Empty, canceled).AsTask());
		Exception? flush = await ProtocolTransports.CaptureAsync(connection.Client.FlushAsync(canceled));
		byte[] rest = new byte[3];
		await connection.Server.ReadExactlyAsync(rest, cancellationToken).AsTask().WaitAsync(Patience, cancellationToken);

		await Assert.That(CanceledBy(read, canceled)).IsTrue();
		await Assert.That(CanceledBy(readArray, canceled)).IsTrue();
		await Assert.That(CanceledBy(write, canceled)).IsTrue();
		await Assert.That(CanceledBy(flush, canceled)).IsTrue();
		await Assert.That(Encoding.ASCII.GetString(rest)).IsEqualTo("ing");
	}

	[Test]
	public async Task HandshakeAsync_WithATokenCanceledBeforeIt_StartsNothing_AndTheHandshakeRunsLater(CancellationToken cancellationToken)
	{
		using Configurations configurations = Configure();
		(MemoryDuplexStream clientInner, MemoryDuplexStream serverInner) = MemoryDuplexStream.CreatePair();
		await using TlsStream client = new(clientInner, configurations.Client);
		await using TlsStream server = new(serverInner, configurations.Server);
		CancellationToken canceled = new(true);

		Exception? clientError = await ProtocolTransports.CaptureAsync(client.HandshakeAsync(canceled));
		Exception? serverError = await ProtocolTransports.CaptureAsync(server.HandshakeAsync(canceled));
		await HandshakeAsync(client, server, cancellationToken);

		await Assert.That(CanceledBy(clientError, canceled)).IsTrue();
		await Assert.That(CanceledBy(serverError, canceled)).IsTrue();
		await Assert.That(client.ConnectionInfo).IsNotNull();
		await Assert.That(server.ConnectionInfo).IsNotNull();
	}

	[Test]
	[Covers("5246-6.2.1-6")]
	[Covers("9846-4.7.3-5")]
	public async Task Write_SendsTheRecordsThatAConcurrentReadQueued_BeforeItsOwn(CancellationToken cancellationToken)
	{
		using Configurations configurations = Configure();
		(MemoryDuplexStream clientInner, MemoryDuplexStream serverInner) = MemoryDuplexStream.CreatePair();
		GatedStream gated = new(clientInner);
		await using TlsStream client = new(gated, configurations.Client);
		await using TlsStream server = new(serverInner, configurations.Server);
		await HandshakeAsync(client, server, cancellationToken);
		byte[] data = RandomNumberGenerator.GetBytes(200_000);

		// The first chunk of the write waits in the inner stream while a client read takes the server's KeyUpdate request, which switches the client's keys and queues its own KeyUpdate under the old ones.
		gated.HoldWrites();
		Task write = client.WriteAsync(data, cancellationToken).AsTask();
		await gated.WriteHeld.WaitAsync(Patience, cancellationToken);
		server.WithCore(static core => core.UpdateKeys(requestPeerUpdate: true));
		await server.WriteAsync(new byte[] { 1 }, cancellationToken);
		await client.ReadExactlyAsync(new byte[1], cancellationToken).AsTask().WaitAsync(Patience, cancellationToken);
		gated.ReleaseWrites();
		// The server can decrypt later chunks only if the reply KeyUpdate precedes records protected with the updated keys.
		byte[] received = await ReadExactlyAsync(server, data.Length, cancellationToken);
		await write.WaitAsync(Patience, cancellationToken);

		await Assert.That(Convert.ToHexString(SHA256.HashData(received))).IsEqualTo(Convert.ToHexString(SHA256.HashData(data)));
	}

	[Test]
	[Arguments(false)]
	[Arguments(true)]
	public async Task Flush_AfterDisposing_ThrowsObjectDisposedException_ThoughTheInnerStreamIsLeftOpen(bool blocking, CancellationToken cancellationToken)
	{
		using Configurations configurations = Configure();
		(MemoryDuplexStream clientInner, MemoryDuplexStream serverInner) = MemoryDuplexStream.CreatePair();
		using (clientInner)
		{
			TlsStream client = new(clientInner, configurations.Client, leaveInnerStreamOpen: true);
			await using TlsStream server = new(serverInner, configurations.Server);
			await HandshakeAsync(client, server, cancellationToken);

			await client.DisposeAsync();
			Exception? flush = blocking ? await ProtocolTransports.CaptureAsync(Task.Run(client.Flush, CancellationToken.None)) : await ProtocolTransports.CaptureAsync(client.FlushAsync(cancellationToken));

			// As Stream.Flush has it for a disposed stream, though the inner stream is still open.
			await Assert.That(flush).IsTypeOf<ObjectDisposedException>();
		}
	}

	[Test]
	public async Task Write_WhoseInnerFlushFails_FailsTheConnection_WithWhatTheInnerStreamThrewInside(CancellationToken cancellationToken)
	{
		using Configurations configurations = Configure();
		(MemoryDuplexStream clientInner, MemoryDuplexStream serverInner) = MemoryDuplexStream.CreatePair();
		GatedStream gated = new(clientInner);
		await using TlsStream client = new(gated, configurations.Client);
		await using TlsStream server = new(serverInner, configurations.Server);
		await HandshakeAsync(client, server, cancellationToken);

		// The flush of the inner stream fails once, as one that a buffered stream ends while it writes what it buffered, part of which may have gone out.
		IOException failure = new("The connection was reset.");
		gated.FailNextFlush(failure);
		Exception? write = await ProtocolTransports.CaptureAsync(client.WriteAsync("ping"u8.ToArray(), cancellationToken).AsTask());
		Exception? next = await ProtocolTransports.CaptureAsync(client.WriteAsync("pong"u8.ToArray(), cancellationToken).AsTask());
		Exception? shutdown = await ProtocolTransports.CaptureAsync(client.ShutdownAsync(cancellationToken));

		// The write throws what the inner stream threw inside an IOException, the failure of the connection, after which nothing goes out: the next write and the shutdown throw it too.
		await Assert.That(write).IsTypeOf<IOException>();
		await Assert.That(write?.InnerException).IsSameReferenceAs(failure);
		await Assert.That(next).IsSameReferenceAs(write);
		await Assert.That(shutdown).IsSameReferenceAs(write);
	}

	[Test]
	public async Task BlockingReadOfAWholeRecordsRoom_ReturnsItsBufferCleared(CancellationToken cancellationToken)
	{
		using Configurations configurations = Configure(TlsProtocols.Tls13);
		(MemoryDuplexStream clientInner, MemoryDuplexStream serverInner) = MemoryDuplexStream.CreatePair();
		CheckingPool pool = new();
		await using TlsStream client = new(clientInner, configurations.Client) { PlaintextPool = pool };
		await using TlsStream server = new(serverInner, configurations.Server);
		await HandshakeAsync(client, server, cancellationToken);
		await server.WriteAsync("data"u8.ToArray(), cancellationToken);

		byte[] buffer = new byte[TlsEngine.MaxPlaintextRecordSize];
		int read = await Task.Run(() => client.Read(buffer), cancellationToken).WaitAsync(Patience, cancellationToken);

		// The read opens TLS 1.3 records in place, so its buffer holds more than the data: the content type after it, and records that delivered none.
		await Assert.That(read).IsEqualTo(4);
		await Assert.That(pool.Rented).IsGreaterThan(0);
		await Assert.That(pool.Returned).IsEqualTo(pool.Rented);
		await Assert.That(pool.ReturnedDirty).IsEqualTo(0);
	}

	[Test]
	public async Task ReadAwaitedAgain_Throws_AndLeavesTheReadThatHoldsTheOperationAlone(CancellationToken cancellationToken)
	{
		using Configurations configurations = Configure(TlsProtocols.Tls13);
		await using InMemory connection = await ConnectInMemoryAsync(configurations, zeroByteReadsWait: false, cancellationToken);
		ValueTask<int> first = connection.Server.ReadAsync(new byte[16], cancellationToken);
		await connection.Client.WriteAsync("a"u8.ToArray(), cancellationToken);
		await Assert.That(await first.AsTask().WaitAsync(Patience, cancellationToken)).IsEqualTo(1);
		ValueTask<int> second = connection.Server.ReadAsync(new byte[16], cancellationToken);

		await Assert.That(() => first.GetAwaiter().GetResult()).Throws<InvalidOperationException>();
		await connection.Client.WriteAsync("b"u8.ToArray(), cancellationToken);
		await Assert.That(await second.AsTask().WaitAsync(Patience, cancellationToken)).IsEqualTo(1);
	}

	[Test]
	[Arguments(TlsProtocols.Tls12)]
	[Arguments(TlsProtocols.Tls13)]
	public async Task ShutdownThatWaitsBehindAWriteGivenUpPartway_ThrowsTheEndOfTheWriteSide(TlsProtocols protocol, CancellationToken cancellationToken)
	{
		using Configurations configurations = Configure(protocol);
		await using Turnstiles connection = await ConnectThroughTurnstilesAsync(configurations, cancellationToken);
		connection.ClientWrites.Hold();

		// A write sealed whole and given up while the inner stream holds it keeps the outbound pump busy, so the shutdown after it waits for the pump.
		using (CancellationTokenSource first = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken))
		{
			Task small = connection.Client.WriteAsync(new byte[16], first.Token).AsTask();
			await connection.ClientWrites.HeldWriteAsync(cancellationToken);
			await first.CancelAsync();
			await Assert.That(async () => await small).Throws<OperationCanceledException>();
		}

		Task shutdown = connection.Client.ShutdownAsync(cancellationToken).AsTask();
		using CancellationTokenSource second = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
		Task large = connection.Client.WriteAsync(new byte[PartwayLength], second.Token).AsTask();
		connection.ClientWrites.Pass();
		await connection.ClientWrites.HeldWriteAsync(cancellationToken);
		await second.CancelAsync();
		await Assert.That(async () => await large).Throws<OperationCanceledException>();

		// No close_notify follows a write given up partway, so the shutdown that waited for one throws rather than wait on.
		await Assert.That(async () => await shutdown.WaitAsync(Patience, cancellationToken)).Throws<IOException>();
	}

	[Test]
	[Covers("9846-6.1-9")]
	public async Task NegotiationGivenUpAfterAWriteGivenUpPartway_SendsNoCloseNotify_SoThePeerSeesTheTruncation(CancellationToken cancellationToken)
	{
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		using Configurations configurations = Configure(TlsProtocols.Tls13, clientCertificate);
		await using Turnstiles connection = await ConnectThroughTurnstilesAsync(configurations, cancellationToken);

		// The client reads nothing until the end, so it does not answer the request.
		using CancellationTokenSource negotiationToken = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
		connection.ServerWrites.Hold();
		Task negotiation = connection.Server.NegotiateClientCertificateAsync(negotiationToken.Token).AsTask();
		// The request goes out, so that the write held next is of the large one.
		await connection.ServerWrites.HeldWriteAsync(cancellationToken);
		connection.ServerWrites.Pass();
		using (CancellationTokenSource writeToken = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken))
		{
			Task large = connection.Server.WriteAsync(new byte[PartwayLength], writeToken.Token).AsTask();
			await connection.ServerWrites.HeldWriteAsync(cancellationToken);
			await writeToken.CancelAsync();
			await Assert.That(async () => await large).Throws<OperationCanceledException>();
		}

		await negotiationToken.CancelAsync();
		connection.ServerWrites.Open();
		await Assert.That(async () => await negotiation.WaitAsync(Patience, cancellationToken)).Throws<OperationCanceledException>();
		await connection.Server.DisposeAsync();

		long received = 0;
		Exception? end = null;
		byte[] buffer = new byte[TlsEngine.MaxPlaintextRecordSize];
		try
		{
			int read;
			while ((read = await connection.Client.ReadAsync(buffer, cancellationToken).AsTask().WaitAsync(Patience, cancellationToken)) is not 0)
			{
				received += read;
			}
		}
		catch (IOException exception)
		{
			end = exception;
		}

		// RFC 9846, Section 6.1: what went out of the write given up must not read as the whole data.
		await Assert.That(received).IsGreaterThan(0).And.IsLessThan(PartwayLength);
		await Assert.That(end).IsTypeOf<IOException>();
	}

	[Test]
	public async Task UntrustedCertificate_FailsTheHandshakeOnBothSides(CancellationToken cancellationToken)
	{
		using X509Certificate2 other = TestCertificateFactory.CreateEcdsaSelfSigned();
		using Configurations configurations = new(
			TlsConfiguration.CreateClient(new TlsClientOptions { TargetHost = "localhost", CertificateValidator = TestValidators.Trusting(other) }),
			TlsConfiguration.CreateServer(new TlsServerOptions { ServerCertificateContexts = [TestCredentials.Context(_cert)] }));
		(NetworkStream clientTcp, NetworkStream serverTcp) = await TcpStreams.ConnectAsync(cancellationToken);
		await using TlsStream client = new(clientTcp, configurations.Client);
		await using TlsStream server = new(serverTcp, configurations.Server);

		Task clientHandshake = client.HandshakeAsync(cancellationToken).AsTask();
		Task serverHandshake = server.HandshakeAsync(cancellationToken).AsTask();

		await Assert.That(async () => await clientHandshake).Throws<System.Security.Authentication.AuthenticationException>();
		await Assert.That(async () => await serverHandshake).Throws<Exception>();
	}

	[Test]
	public async Task ServerConfigurationSelector_ChoosesByServerName(CancellationToken cancellationToken)
	{
		using TlsConfiguration named = TlsConfiguration.CreateServer(new TlsServerOptions { ServerCertificateContexts = [TestCredentials.Context(_cert)] });
		string? asked = null;
		using TlsConfiguration router = TlsConfiguration.CreateServer(new TlsServerOptions
		{
			ServerConfigurationSelector = (hello, _) =>
			{
				asked = hello.ServerName;
				return ValueTask.FromResult<TlsConfiguration?>(named);
			}
		});
		using Configurations configurations = new(TlsConfiguration.CreateClient(new TlsClientOptions { TargetHost = "localhost", CertificateValidator = TestValidators.Trusting(_cert) }), router);

		await using Ends ends = await ConnectAsync(configurations, cancellationToken);

		await Assert.That(asked).IsEqualTo("localhost");
		await Assert.That(ends.Client.ConnectionInfo).IsNotNull();
	}

	[Test]
	public async Task Dispose_WhoseBufferPoolThrows_StillDisposesTheEngine(CancellationToken cancellationToken)
	{
		using Configurations configurations = Configure();
		await using InMemory connection = await ConnectInMemoryAsync(configurations, zeroByteReadsWait: false, cancellationToken);
		FailingReturnPool pool = new();
		connection.Client.PlaintextPool = pool;
		await connection.Server.WriteAsync(new byte[10], cancellationToken);
		// One byte read, so that the rest waits in a pool buffer, which disposing gives back.
		await Assert.That(await connection.Client.ReadAsync(new byte[1], cancellationToken)).IsEqualTo(1);

		pool.FailsReturns = true;
		await connection.Client.DisposeAsync();

		await Assert.That(pool.FailedReturns).IsGreaterThan(0);
		await Assert.That(ProtocolTransports.Capture(() => connection.Client.WithCore(static core => core.DrainPendingOutput(new byte[64], out _)))).IsTypeOf<ObjectDisposedException>();
	}

	/// <summary>A pool of new arrays whose next rent, once armed, waits until released, as the stream's buffers are rented within a step.</summary>
	private sealed class GatedPool : ArrayPool<byte>
	{
		private readonly TaskCompletionSource _rented = new(TaskCreationOptions.RunContinuationsAsynchronously);
		private readonly ManualResetEventSlim _release = new();
		private int _armed;

		/// <summary>Completes once the armed rent waits.</summary>
		public Task Rented => _rented.Task;

		public void HoldNextRent()
		{
			Volatile.Write(ref _armed, 1);
		}

		public void Release()
		{
			_release.Set();
		}

		public override byte[] Rent(int minimumLength)
		{
			if (Interlocked.Exchange(ref _armed, 0) is 1)
			{
				_rented.TrySetResult();
				_release.Wait(Patience);
			}

			return new byte[minimumLength];
		}

		public override void Return(byte[] array, bool clearArray = false)
		{
		}
	}

	/// <summary>A pool of new arrays whose returns throw once <see cref="FailsReturns" /> is set.</summary>
	private sealed class FailingReturnPool : ArrayPool<byte>
	{
		private int _failedReturns;

		public bool FailsReturns { get; set; }

		public int FailedReturns => Volatile.Read(ref _failedReturns);

		public override byte[] Rent(int minimumLength)
		{
			return new byte[minimumLength];
		}

		public override void Return(byte[] array, bool clearArray = false)
		{
			if (FailsReturns)
			{
				Interlocked.Increment(ref _failedReturns);
				throw new InvalidOperationException("The pool takes no array back.");
			}
		}
	}

	/// <summary>A context that runs what is posted to it on the thread pool, once the first post, which waits on the thread that posts it, was released.</summary>
	private sealed class GatedContext : SynchronizationContext
	{
		private readonly TaskCompletionSource _posted = new(TaskCreationOptions.RunContinuationsAsynchronously);
		private readonly ManualResetEventSlim _release = new();

		/// <summary>Completes once a post waits.</summary>
		public Task Posted => _posted.Task;

		public void Release()
		{
			_release.Set();
		}

		public override void Post(SendOrPostCallback d, object? state)
		{
			_posted.TrySetResult();
			_release.Wait(Patience);
			ThreadPool.QueueUserWorkItem(static work => work.d(work.state), (d, state), preferLocal: false);
		}
	}

	/// <summary>An inner stream that passes all to <paramref name="inner" />, for a test's stream to change what it looks at.</summary>
	private abstract class PassingStream(Stream inner) : Stream
	{
		protected Stream Inner { get; } = inner;

		public override bool CanRead => Inner.CanRead;

		public override bool CanSeek => false;

		public override bool CanWrite => Inner.CanWrite;

		public override long Length => throw new NotSupportedException();

		public override long Position
		{
			get => throw new NotSupportedException();
			set => throw new NotSupportedException();
		}

		public override void Flush()
		{
			Inner.Flush();
		}

		public override Task FlushAsync(CancellationToken cancellationToken)
		{
			return Inner.FlushAsync(cancellationToken);
		}

		public override int Read(byte[] buffer, int offset, int count)
		{
			return Read(buffer.AsSpan(offset, count));
		}

		public override int Read(Span<byte> buffer)
		{
			return Inner.Read(buffer);
		}

		public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
		{
			return Inner.ReadAsync(buffer, cancellationToken);
		}

		public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
		{
			return ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();
		}

		public override void Write(byte[] buffer, int offset, int count)
		{
			Write(buffer.AsSpan(offset, count));
		}

		public override void Write(ReadOnlySpan<byte> buffer)
		{
			Inner.Write(buffer);
		}

		public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
		{
			return Inner.WriteAsync(buffer, cancellationToken);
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

		protected override void Dispose(bool disposing)
		{
			if (disposing)
			{
				Inner.Dispose();
			}

			base.Dispose(disposing);
		}
	}

	/// <summary>
	/// Passes all to <paramref name="inner" />; once armed, a read that waits registers on its token, after the inner stream did, a handler that throws and then one that blocks until released, which run first, as an inner stream whose cleanup at a cancellation fails or blocks may.
	/// </summary>
	private sealed class CancellationHandlingStream(Stream inner) : PassingStream(inner)
	{
		private readonly TaskCompletionSource _readWaits = new(TaskCreationOptions.RunContinuationsAsynchronously);
		private readonly TaskCompletionSource _released = new(TaskCreationOptions.RunContinuationsAsynchronously);
		private volatile bool _armed;

		/// <summary>Completes once an armed read waits.</summary>
		public Task ReadWaits => _readWaits.Task;

		public void Arm()
		{
			_armed = true;
		}

		/// <summary>Lets the handler that blocks go on.</summary>
		public void Release()
		{
			_released.TrySetResult();
		}

		public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
		{
			ValueTask<int> read = Inner.ReadAsync(buffer, cancellationToken);
			if (!_armed || read.IsCompleted)
			{
				return await read;
			}

			using CancellationTokenRegistration throwing = cancellationToken.Register(static () => throw new InvalidOperationException("The stream's cleanup at the cancellation failed."));
			using CancellationTokenRegistration blocking = cancellationToken.Register(() => _released.Task.Wait(TimeSpan.FromSeconds(30)));
			_readWaits.TrySetResult();
			return await read;
		}
	}

	/// <summary>Passes all to <paramref name="inner" />; once told, holds its writes until let go, as a stream whose peer reads slowly, or fails its next flush.</summary>
	private sealed class GatedStream(Stream inner) : PassingStream(inner)
	{
		private readonly TaskCompletionSource _writeHeld = new(TaskCreationOptions.RunContinuationsAsynchronously);
		private TaskCompletionSource? _release;
		private Exception? _nextFlushFailure;

		/// <summary>Completes once a write is held.</summary>
		public Task WriteHeld => _writeHeld.Task;

		/// <summary>Has the writes from now on wait, before they write anything, until <see cref="ReleaseWrites" />.</summary>
		public void HoldWrites()
		{
			Volatile.Write(ref _release, new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously));
		}

		public void ReleaseWrites()
		{
			Interlocked.Exchange(ref _release, null)?.TrySetResult();
		}

		public void FailNextFlush(Exception failure)
		{
			Volatile.Write(ref _nextFlushFailure, failure);
		}

		public override void Flush()
		{
			if (Interlocked.Exchange(ref _nextFlushFailure, null) is { } failure)
			{
				throw failure;
			}

			Inner.Flush();
		}

		public override Task FlushAsync(CancellationToken cancellationToken)
		{
			return Interlocked.Exchange(ref _nextFlushFailure, null) is { } failure ? Task.FromException(failure) : Inner.FlushAsync(cancellationToken);
		}

		public override void Write(ReadOnlySpan<byte> buffer)
		{
			if (Volatile.Read(ref _release) is { } release)
			{
				_writeHeld.TrySetResult();
				release.Task.Wait(Patience);
			}

			Inner.Write(buffer);
		}

		public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
		{
			if (Volatile.Read(ref _release) is { } release)
			{
				_writeHeld.TrySetResult();
				await release.Task.WaitAsync(cancellationToken);
			}

			await Inner.WriteAsync(buffer, cancellationToken);
		}
	}

	/// <summary>Passes all to <paramref name="inner" />; once told to hold, has each write wait for <see cref="Pass" /> or <see cref="Open" />.</summary>
	private sealed class TurnstileStream(Stream inner) : PassingStream(inner)
	{
		[SuppressMessage("Usage", "CA2213", Justification = "Writes may still wait on it or be let go while or after the stream is disposed; it has no wait handle to release.")]
		private readonly SemaphoreSlim _passes = new(0);

		[SuppressMessage("Usage", "CA2213", Justification = "Writes may still signal it while or after the stream is disposed; it has no wait handle to release.")]
		private readonly SemaphoreSlim _held = new(0);
		private volatile bool _holding;

		public void Hold()
		{
			_holding = true;
		}

		/// <summary>Lets the write that waits go on.</summary>
		public void Pass()
		{
			_passes.Release();
		}

		/// <summary>Lets the write that waits go on, and those after it.</summary>
		public void Open()
		{
			if (_holding)
			{
				_holding = false;
				_passes.Release();
			}
		}

		/// <summary>Completes once another write waits.</summary>
		public async Task HeldWriteAsync(CancellationToken cancellationToken)
		{
			if (!await _held.WaitAsync(Patience, cancellationToken))
			{
				throw new TimeoutException("No write was held.");
			}
		}

		public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
		{
			if (_holding)
			{
				_held.Release();
				await _passes.WaitAsync(cancellationToken);
			}

			await Inner.WriteAsync(buffer, cancellationToken);
		}
	}

	/// <summary>A stream that passes all to <paramref name="inner" /> and notes, of each write, its length and the length of the array it came from.</summary>
	private sealed class WriteRecordingStream(Stream inner) : PassingStream(inner)
	{
		private readonly Lock _sync = new();
		private readonly List<(int Length, int Capacity)> _writes = [];

		public (int Length, int Capacity)[] Writes
		{
			get
			{
				lock (_sync)
				{
					return [.. _writes];
				}
			}
		}

		public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
		{
			int capacity = MemoryMarshal.TryGetArray(buffer, out ArraySegment<byte> segment) && segment.Array is { } array ? array.Length : -1;
			lock (_sync)
			{
				_writes.Add((buffer.Length, capacity));
			}

			return Inner.WriteAsync(buffer, cancellationToken);
		}
	}

	/// <summary>A stream that passes all to <paramref name="inner" /> and counts the reads that returned data.</summary>
	private sealed class CountingReadStream(Stream inner) : PassingStream(inner)
	{
		private int _dataReads;

		public int DataReads => Volatile.Read(ref _dataReads);

		public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
		{
			int read = await Inner.ReadAsync(buffer, cancellationToken);
			if (read is not 0)
			{
				Interlocked.Increment(ref _dataReads);
			}

			return read;
		}
	}

	/// <summary>A stream that passes all to <paramref name="inner" />, and throws <paramref name="failure" /> once it disposed it, as one whose close fails.</summary>
	private sealed class FailingCloseStream(Stream inner, Exception failure) : PassingStream(inner)
	{
		protected override void Dispose(bool disposing)
		{
			base.Dispose(disposing);
			if (disposing)
			{
				throw failure;
			}
		}
	}
}
