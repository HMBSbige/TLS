using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;

namespace Tls.Tests;

/// <summary>
/// Reads, writes, key updates, cancellations, shutdowns and disposals of TlsStream, TlsPipe, DtlsTransport and DtlsListener at seeded random moments, both ways at once: every operation ends with a result or an exception the contract names, frames arrive whole and in order where the transport preserves it, pooled buffers go back cleared, and disposal ends within its bound.
/// </summary>
public class StressTests : DtlsTestBase
{
	private const int FramesPerSender = 400;

	/// <summary>How long a test waits for the operations to end once both ends are disposed.</summary>
	private static readonly TimeSpan Patience = TimeSpan.FromSeconds(10);

	/// <summary>Allows a second each for the closing alerts, cancellation handlers and pumps, plus time for scheduling and cleanup.</summary>
	private static readonly TimeSpan DisposeBound = TimeSpan.FromSeconds(5);

	public static IEnumerable<(TestProtocol Protocol, int Seed)> Cases()
	{
		foreach (TestProtocol protocol in (TestProtocol[])[TestProtocol.Tls12, TestProtocol.Tls13, TestProtocol.TlsPipe12, TestProtocol.TlsPipe13])
		{
			for (int seed = 1; seed <= 4; ++seed)
			{
				yield return (protocol, seed);
			}
		}
	}

	[Test]
	[RunsTls]
	[MethodDataSource(nameof(Cases))]
	public async Task RandomOperations_EachEnd_EndWithinTheContract(TestProtocol protocol, int seed, CancellationToken cancellationToken)
	{
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, ClientOptions(protocol), ServerOptions(), cancellationToken);
		CheckingPool clientPool = UsePool(transports.Client);
		CheckingPool serverPool = UsePool(transports.Server);
		Random random = new(seed);
		Run run = new();
		const int largest = 3 * TlsEngine.MaxPlaintextRecordSize;
		bool updates = protocol.Versions is DtlsProtocols.Dtls13;
		Task clientWrites = SendAsync(transports.Client.SendAsync, 0, largest, new Random(random.Next()), run, () => run.ClientWritesStop, updates ? transports.Client.UpdateKeys : null);
		Task[] loops =
		[
			clientWrites,
			SendAsync(transports.Server.SendAsync, 0, largest, new Random(random.Next()), run, static () => false, updates ? transports.Server.UpdateKeys : null),
			ReadAsync(transports.Server, new Random(random.Next()), run),
			ReadAsync(transports.Client, new Random(random.Next()), run)
		];

		IAsyncDisposable client = Connection(transports.Client);
		IAsyncDisposable server = Connection(transports.Server);
		(bool exchanged, TimeSpan[] disposing) = await EndAsync(run, random, () => ShutdownThenDisposeAsync(transports.Client.ShutdownAsync, client, clientWrites, run), client, server, cancellationToken);
		Exception? ended = await ProtocolTransports.CaptureAsync(Task.WhenAll(loops).WaitAsync(Patience, cancellationToken));

		await AssertWithinTheContractAsync(exchanged, ended, run, disposing, clientPool, serverPool);
	}

	public static IEnumerable<(DtlsProtocols Protocol, int Seed)> DatagramCases()
	{
		foreach (DtlsProtocols protocol in (DtlsProtocols[])[DtlsProtocols.Dtls12, DtlsProtocols.Dtls13])
		{
			for (int seed = 1; seed <= 10; ++seed)
			{
				yield return (protocol, seed);
			}
		}
	}

	/// <summary>
	/// Over DTLS, two loops of sends and two of receives on each end at once, over a network that loses datagrams: each message arrives whole or not at all, those of one sender in their order to each loop, as the receives take them in the order they were made.
	/// </summary>
	[Test]
	[MethodDataSource(nameof(DatagramCases))]
	public async Task RandomDatagramOperations_EachEnd_EndWithinTheContract(DtlsProtocols protocol, int seed, CancellationToken cancellationToken)
	{
		using DtlsConfiguration clientContext = ClientContext(protocol);
		using DtlsConfiguration serverContext = ServerContext();
		Random random = new(seed);
		(IDatagramTransport clientInner, IDatagramTransport serverInner) = ChannelDatagramTransport.CreatePair();
		LossyTransport clientSide = new(clientInner, random.Next());
		LossyTransport serverSide = new(serverInner, random.Next());
		CheckingPool clientPool = new();
		CheckingPool serverPool = new();
		DtlsTransport client = new(clientSide, clientContext) { PlaintextPool = clientPool };
		DtlsTransport server = new(serverSide, serverContext) { PlaintextPool = serverPool };
		await using (client)
		await using (server)
		{
			await Task.WhenAll(client.HandshakeAsync(cancellationToken).AsTask(), server.HandshakeAsync(cancellationToken).AsTask());
			clientSide.Loss = serverSide.Loss = 0.1;
			Run run = new();
			int largest = Math.Min(client.MaxApplicationDataSize, server.MaxApplicationDataSize);
			bool updates = protocol is DtlsProtocols.Dtls13;
			Task clientSends = Task.WhenAll(SendDatagramsAsync(client, 0, largest, new Random(random.Next()), run, () => run.ClientWritesStop, updates), SendDatagramsAsync(client, 1, largest, new Random(random.Next()), run, () => run.ClientWritesStop, updates));
			Task[] loops =
			[
				clientSends,
				SendDatagramsAsync(server, 0, largest, new Random(random.Next()), run, static () => false, updates),
				SendDatagramsAsync(server, 1, largest, new Random(random.Next()), run, static () => false, updates),
				ReceiveDatagramsAsync(server, largest, random, run, inOrder: true),
				ReceiveDatagramsAsync(client, largest, random, run, inOrder: true)
			];

			(bool exchanged, TimeSpan[] disposing) = await EndAsync(run, random, () => ShutdownThenDisposeAsync(client, clientSends, run), client, server, cancellationToken);
			Exception? ended = await ProtocolTransports.CaptureAsync(Task.WhenAll(loops).WaitAsync(Patience, cancellationToken));

			await AssertWithinTheContractAsync(exchanged, ended, run, disposing, clientPool, serverPool);
		}
	}

	public static IEnumerable<(DtlsProtocols Protocol, int Seed)> ListenerCases()
	{
		foreach (DtlsProtocols protocol in (DtlsProtocols[])[DtlsProtocols.Dtls12, DtlsProtocols.Dtls13])
		{
			for (int seed = 1; seed <= 5; ++seed)
			{
				yield return (protocol, seed);
			}
		}
	}

	/// <summary>
	/// Through a DtlsListener, over a network that loses datagrams once the handshakes completed: clients connect at random moments, exchange messages each way and leave, by close_notify or by disposing either end, while the listener is disposed at a random moment, which races with handshakes, exchanges and the ends of connections.
	/// UDP can reorder messages. Each received frame must still be whole and arrive only once at its destination.
	/// Every operation ends within the contract, the buffers of the listener and of the clients all go back, and no disposal takes longer than its bound.
	/// </summary>
	[Test]
	[MethodDataSource(nameof(ListenerCases))]
	public async Task RandomConnectionsThroughAListener_EndWithinTheContract(DtlsProtocols protocol, int seed, CancellationToken cancellationToken)
	{
		const int clientCount = 6;
		const int largest = 512;
		using DtlsConfiguration clientContext = ClientContext(protocol);
		using DtlsConfiguration serverContext = ServerContext();
		Random random = new(seed);
		CheckingPool datagrams = new();
		DtlsListener listener = DtlsListener.Listen(new IPEndPoint(IPAddress.Loopback, 0), serverContext);
		listener.DatagramPool = datagrams;
		// Each client's run and the seed of its server side, by the client address the listener sees.
		ConcurrentDictionary<string, (Run Run, int Seed)> pairs = new();
		ConcurrentQueue<Task> loops = new();
		ConcurrentQueue<DtlsTransport> servers = new();
		ConcurrentQueue<Task<TimeSpan>> disposals = new();
		ConcurrentQueue<CheckingPool> plaintextPools = new();
		using CancellationTokenSource ending = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
		Task accepting = AcceptAsync();
		Task[] clients = [.. Enumerable.Range(0, clientCount).Select(_ => ClientAsync(random.Next(), random.Next(0, 250)))];

		// The listener ends a little after the first messages arrived, as clients still connect and exchange.
		bool exchanged = await WaitForAsync(() => pairs.Values.Sum(static pair => Volatile.Read(ref pair.Run.Frames)) is not 0, cancellationToken, attempts: 500);
		await Task.Delay(random.Next(0, 150), cancellationToken);
		Task<TimeSpan> listenerDisposal = DisposeTimedAsync(listener);
		await accepting.WaitAsync(Patience, cancellationToken);
		// A client whose handshake the listener's end left without an answer gives up at the test's end.
		await ending.CancelAsync();
		Exception? clientsEnded = await ProtocolTransports.CaptureAsync(Task.WhenAll(clients).WaitAsync(Patience, cancellationToken));
		foreach (DtlsTransport server in servers)
		{
			disposals.Enqueue(DisposeTimedAsync(server));
		}

		TimeSpan[] disposing = [await listenerDisposal.WaitAsync(Patience, cancellationToken), .. await Task.WhenAll(disposals).WaitAsync(Patience, cancellationToken)];
		Exception? loopsEnded = await ProtocolTransports.CaptureAsync(Task.WhenAll(loops).WaitAsync(Patience, cancellationToken));

		await Assert.That(exchanged).IsTrue();
		await Assert.That(clientsEnded).IsNull();
		await Assert.That(loopsEnded).IsNull();
		await Assert.That(string.Join(Environment.NewLine, pairs.Values.SelectMany(static pair => pair.Run.Unexpected))).IsEmpty();
		await Assert.That(disposing.Max()).IsLessThan(DisposeBound);
		// A connection whose start the listener's end overtook is released in the background.
		await Assert.That(await WaitForAsync(() => datagrams.HeldBytes is 0, cancellationToken)).IsTrue();
		await Assert.That(plaintextPools.Sum(static pool => pool.HeldBytes)).IsEqualTo(0L);
		await Assert.That(plaintextPools.Sum(static pool => pool.ReturnedDirty)).IsEqualTo(0);

		async Task AcceptAsync()
		{
			while (true)
			{
				DtlsTransport server;
				try
				{
					server = await listener.AcceptAsync(cancellationToken);
				}
				catch (ObjectDisposedException)
				{
					return;
				}

				servers.Enqueue(server);
				(Run run, int serverSeed) = pairs[server.RemoteEndPoint?.ToString() ?? ""];
				Random serverRandom = new(serverSeed);
				loops.Enqueue(SendDatagramsAsync(server, 0, largest, new Random(serverRandom.Next()), run, static () => false));
				loops.Enqueue(SendDatagramsAsync(server, 1, largest, new Random(serverRandom.Next()), run, static () => false));
				loops.Enqueue(ReceiveDatagramsAsync(server, largest, serverRandom, run, inOrder: false));
				if (serverRandom.Next(3) is 0)
				{
					// The server ends some connections itself, with close_notify.
					disposals.Enqueue(DisposeLaterAsync(server, serverRandom.Next(0, 200)));
				}
			}
		}

		async Task ClientAsync(int clientSeed, int start)
		{
			Random clientRandom = new(clientSeed);
			await Task.Delay(start, cancellationToken);
			using UdpClient udp = new(new IPEndPoint(IPAddress.Loopback, 0));
			// Either end may send close_notify at any moment, as may the listener's end for a connection nobody accepted yet, after which a send throws an InvalidOperationException in DTLS 1.2.
			Run run = new() { ShutDown = true };
			pairs[udp.Client.LocalEndPoint?.ToString() ?? ""] = (run, clientRandom.Next());
			LossyTransport lossy = new(new UdpDatagramTransport(udp, listener.LocalEndPoint), clientRandom.Next());
			CheckingPool plaintext = new();
			plaintextPools.Enqueue(plaintext);
			DtlsTransport client = new(lossy, clientContext) { PlaintextPool = plaintext };
			try
			{
				await client.HandshakeAsync(ending.Token);
			}
			catch (Exception exception) when (exception is TlsException or IOException || (exception is OperationCanceledException canceled && canceled.CancellationToken == ending.Token))
			{
				// The listener ended before the handshake completed: it told the client, or the network did, or nothing answered until the test's end.
				disposals.Enqueue(DisposeTimedAsync(client));
				return;
			}

			lossy.Loss = lossy.ReceiveLoss = 0.1;
			Task sends = Task.WhenAll(SendDatagramsAsync(client, 0, largest, new Random(clientRandom.Next()), run, () => run.ClientWritesStop), SendDatagramsAsync(client, 1, largest, new Random(clientRandom.Next()), run, () => run.ClientWritesStop));
			Task receives = ReceiveDatagramsAsync(client, largest, clientRandom, run, inOrder: false);
			loops.Enqueue(sends);
			loops.Enqueue(receives);
			await Task.Delay(clientRandom.Next(20, 200), cancellationToken);
			Task<TimeSpan> disposal = clientRandom.Next(2) is 0 ? ShutdownThenDisposeAsync(client, sends, run) : DisposeTimedAsync(client);
			disposals.Enqueue(disposal);
			// The socket goes once the client's loops ended, which disposing the client ends.
			await Task.WhenAll(disposal, sends, receives).WaitAsync(Patience, cancellationToken).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
		}
	}

	/// <summary>
	/// Ends a run at random moments once frames arrive, however long the exchange takes to start under load: the client sends close_notify and goes, or either end or both are disposed, and then both are disposed as well.
	/// Whether frames arrived, and how long each disposal took.
	/// </summary>
	private static async Task<(bool Exchanged, TimeSpan[] Disposing)> EndAsync(Run run, Random random, Func<Task<TimeSpan>> shutdownClient, IAsyncDisposable client, IAsyncDisposable server, CancellationToken cancellationToken)
	{
		bool exchanged = await WaitForAsync(() => Volatile.Read(ref run.Frames) is not 0, cancellationToken, attempts: 500);
		await Task.Delay(random.Next(10, 150), cancellationToken);
		List<Task<TimeSpan>> disposals = random.Next(4) switch
		{
			0 => [shutdownClient()],
			1 => [DisposeEndAsync(client)],
			2 => [DisposeEndAsync(server)],
			_ => [DisposeEndAsync(client), DisposeEndAsync(server)]
		};
		await Task.Delay(random.Next(0, 50), cancellationToken);
		disposals.Add(DisposeEndAsync(client));
		disposals.Add(DisposeEndAsync(server));
		return (exchanged, await Task.WhenAll(disposals).WaitAsync(Patience, cancellationToken));

		Task<TimeSpan> DisposeEndAsync(IAsyncDisposable end)
		{
			if (end is DtlsTransport { ConnectionInfo.Protocol: DtlsProtocols.Dtls12 })
			{
				// Disposing sends close_notify, which closes the peer's write side in DTLS 1.2.
				run.ShutDown = true;
			}

			return DisposeTimedAsync(end);
		}
	}

	private static async Task AssertWithinTheContractAsync(bool exchanged, Exception? ended, Run run, TimeSpan[] disposing, CheckingPool clientPool, CheckingPool serverPool)
	{
		await Assert.That(exchanged).IsTrue();
		await Assert.That(ended).IsNull();
		await Assert.That(string.Join(Environment.NewLine, run.Unexpected)).IsEmpty();
		await Assert.That(disposing.Max()).IsLessThan(DisposeBound);
		await Assert.That(clientPool.HeldBytes + serverPool.HeldBytes).IsEqualTo(0L);
		await Assert.That(clientPool.ReturnedDirty + serverPool.ReturnedDirty).IsEqualTo(0);
	}

	/// <summary>Disposes <paramref name="end" /> after <paramref name="delay" /> milliseconds, which sends close_notify, and returns how long disposing took.</summary>
	private static async Task<TimeSpan> DisposeLaterAsync(DtlsTransport end, int delay)
	{
		await Task.Delay(delay);
		return await DisposeTimedAsync(end);
	}

	private static async Task<TimeSpan> DisposeTimedAsync(IAsyncDisposable end)
	{
		long start = Stopwatch.GetTimestamp();
		await end.DisposeAsync();
		return Stopwatch.GetElapsedTime(start);
	}

	/// <summary>Whether <paramref name="exception" /> tells that the connection went or broke off, as the ends of a run have it do, rather than that one end failed it with an alert, as neither end has a reason to.</summary>
	private static bool IsEnd(Exception exception)
	{
		return exception is ObjectDisposedException or (IOException and not TlsException { Alert: not null });
	}

	private static Task SendDatagramsAsync(DtlsTransport end, int sender, int largest, Random random, Run run, Func<bool> stop, bool updatesKeys = false)
	{
		return SendAsync(end.SendAsync, sender, largest - 8, random, run, stop, updatesKeys ? end.UpdateKeys : null);
	}

	/// <summary>
	/// Sends frames of random sizes, numbered after <paramref name="sender" />, until a send throws what ends the sends, <paramref name="stop" /> says so or a few hundred went, each with no token, one canceled before it or one canceled soon.
	/// With <paramref name="updateKeys" />, half of the sends have a KeyUpdate of the end beside them.
	/// </summary>
	private static async Task SendAsync(Func<ReadOnlyMemory<byte>, CancellationToken, ValueTask> send, int sender, int largest, Random random, Run run, Func<bool> stop, Func<bool, bool>? updateKeys = null)
	{
		for (int sequence = 0; sequence < FramesPerSender && !stop(); ++sequence)
		{
			byte[] frame = Frame((sender << 24) | sequence, random.Next(0, largest));
			(CancellationTokenSource? source, CancellationToken token) = Token(random);
			Task updating = updateKeys is not null && random.Next(2) is 0 ? UpdateKeysAsync(updateKeys, random.Next(2) is 0, run) : Task.CompletedTask;
			try
			{
				await send(frame, token);
			}
			catch (OperationCanceledException canceled) when (token.IsCancellationRequested && canceled.CancellationToken == token)
			{
				// The datagram went out or not, as any; the write had no effect, or aborted the write side, which the next write tells.
			}
			catch (Exception exception) when (IsEnd(exception) || (exception is InvalidOperationException && run.ShutDown))
			{
				return;
			}
			catch (Exception exception)
			{
				run.Unexpected.Enqueue($"Send: {exception}");
				return;
			}
			finally
			{
				source?.Dispose();
				await updating;
			}
		}
	}

	/// <summary>
	/// Updates the keys of an end on another thread, asking the peer to when <paramref name="requestPeerUpdate" />.
	/// An end that did so on its own time, rather than beside its writes, could send 33 KeyUpdates with no application data between them, over which a TLS peer ends the connection.
	/// </summary>
	private static Task UpdateKeysAsync(Func<bool, bool> updateKeys, bool requestPeerUpdate, Run run)
	{
		return Task.Run(() =>
		{
			try
			{
				_ = updateKeys(requestPeerUpdate);
			}
			catch (Exception exception) when (IsEnd(exception) || exception is InvalidOperationException { Message: "The connection is closed." })
			{
				// The connection ended, which the write beside it tells too.
			}
			catch (Exception exception)
			{
				run.Unexpected.Enqueue($"UpdateKeys: {exception}");
			}
		});
	}

	private static Task ReceiveDatagramsAsync(DtlsTransport end, int largest, Random random, Run run, bool inOrder)
	{
		int[] received = new int[2 * FramesPerSender];
		return Task.WhenAll(ReceiveDatagramLoopAsync(end, largest, new Random(random.Next()), run, inOrder, received), ReceiveDatagramLoopAsync(end, largest, new Random(random.Next()), run, inOrder, received));
	}

	private static async Task ReceiveDatagramLoopAsync(DtlsTransport end, int largest, Random random, Run run, bool inOrder, int[] received)
	{
		byte[] buffer = new byte[largest];
		int[] lastSequence = [-1, -1];
		while (true)
		{
			bool tooShort = random.Next(8) is 0;
			Memory<byte> destination = buffer.AsMemory(0, tooShort ? 4 : largest);
			(CancellationTokenSource? source, CancellationToken token) = Token(random);
			int length;
			try
			{
				length = await end.ReceiveAsync(destination, token);
			}
			catch (OperationCanceledException canceled) when (token.IsCancellationRequested && canceled.CancellationToken == token)
			{
				continue;
			}
			catch (ArgumentException) when (tooShort)
			{
				// A short receive buffer leaves the datagram queued for the next receive.
				continue;
			}
			catch (Exception exception) when (IsEnd(exception))
			{
				return;
			}
			catch (Exception exception)
			{
				run.Unexpected.Enqueue($"Receive: {exception}");
				return;
			}
			finally
			{
				source?.Dispose();
			}

			if (length is -1)
			{
				return;
			}

			if (length < 8 || length > destination.Length)
			{
				run.Unexpected.Enqueue($"Receive returned a frame length of {length} for a {destination.Length}-byte buffer.");
				return;
			}

			int frame = BinaryPrimitives.ReadInt32LittleEndian(buffer);
			int sender = frame >>> 24;
			int sequence = frame & 0xffffff;
			if (sender > 1 || sequence >= FramesPerSender || !buffer.AsSpan(0, length).SequenceEqual(Frame(frame, length - 8)))
			{
				run.Unexpected.Enqueue($"Frame {sequence} of {length} bytes from sender {sender} differs from the sent frame.");
				return;
			}

			if (Interlocked.Exchange(ref received[sender * FramesPerSender + sequence], 1) is not 0)
			{
				run.Unexpected.Enqueue($"Frame {sequence} from sender {sender} arrived more than once.");
				return;
			}

			if (inOrder && sequence <= lastSequence[sender])
			{
				run.Unexpected.Enqueue($"Frame {sequence} from sender {sender} arrived after frame {lastSequence[sender]} in the same receive loop.");
				return;
			}

			lastSequence[sender] = sequence;
			Interlocked.Increment(ref run.Frames);
		}
	}

	private static Task<TimeSpan> ShutdownThenDisposeAsync(DtlsTransport end, Task sends, Run run)
	{
		return ShutdownThenDisposeAsync(async token => await end.ShutdownAsync(token), end, sends, run);
	}

	/// <summary>Stops the sends of an end, as an application ends what it sends, sends close_notify and disposes it.</summary>
	private static async Task<TimeSpan> ShutdownThenDisposeAsync(Func<CancellationToken, Task> shutdown, IAsyncDisposable end, Task sends, Run run)
	{
		run.ClientWritesStop = true;
		await sends.WaitAsync(Patience);
		run.ShutDown = true;
		using CancellationTokenSource bounded = new(Patience);
		try
		{
			await shutdown(bounded.Token);
		}
		catch (Exception exception) when (IsEnd(exception))
		{
			// The connection ended, as a write given up partway that aborted the write side, which sends no close_notify, or the disposal that the test starts meanwhile began.
		}
		catch (Exception exception)
		{
			run.Unexpected.Enqueue($"Shutdown: {exception}");
		}

		return await DisposeTimedAsync(end);
	}

	/// <summary>Reads into buffers of random sizes until the data ends or a read throws what ends the reads, checking that whole frames arrive in order.</summary>
	private static async Task ReadAsync(ProtocolTransport end, Random random, Run run)
	{
		Received received = new();
		int lastSequence = -1;
		while (true)
		{
			Memory<byte> buffer = received.Room(random.Next(1, 2 * TlsEngine.MaxPlaintextRecordSize));
			(CancellationTokenSource? source, CancellationToken token) = Token(random);
			int read;
			try
			{
				read = await end.ReceiveAsync(buffer, token);
			}
			catch (OperationCanceledException canceled) when (token.IsCancellationRequested && canceled.CancellationToken == token)
			{
				continue;
			}
			catch (Exception exception) when (IsEnd(exception))
			{
				return;
			}
			catch (Exception exception)
			{
				run.Unexpected.Enqueue($"Receive: {exception}");
				return;
			}
			finally
			{
				source?.Dispose();
			}

			if (read < 0)
			{
				return;
			}

			received.Advance(read);
			if (!TakeFrames(received, ref lastSequence, run))
			{
				return;
			}
		}
	}

	/// <summary>Takes the whole frames at the start of <paramref name="received" />; false, noted, when one is out of order or not as it was written.</summary>
	private static bool TakeFrames(Received received, ref int lastSequence, Run run)
	{
		while (received.Data.Length >= 8)
		{
			int sequence = BinaryPrimitives.ReadInt32LittleEndian(received.Data.Span);
			int length = BinaryPrimitives.ReadInt32LittleEndian(received.Data.Span.Slice(4));
			if (received.Data.Length < 8 + length)
			{
				return true;
			}

			bool intact = received.Data.Span.Slice(0, 8 + length).SequenceEqual(Frame(sequence, length));
			received.Consume(8 + length);
			if (sequence <= lastSequence || !intact)
			{
				run.Unexpected.Enqueue($"Frame {sequence} of {length} bytes after {lastSequence} is not as written.");
				return false;
			}

			lastSequence = sequence;
			Interlocked.Increment(ref run.Frames);
		}

		return true;
	}

	private static byte[] Frame(int sequence, int length)
	{
		byte[] frame = new byte[8 + length];
		BinaryPrimitives.WriteInt32LittleEndian(frame, sequence);
		BinaryPrimitives.WriteInt32LittleEndian(frame.AsSpan(4), length);
		for (int i = 0; i < length; ++i)
		{
			frame[8 + i] = (byte)((sequence * 31) + i);
		}

		return frame;
	}

	/// <summary>No token, one canceled before the call, or one canceled within a few milliseconds.</summary>
	private static (CancellationTokenSource? Source, CancellationToken Token) Token(Random random)
	{
		switch (random.Next(4))
		{
			case 0:
				return (null, new CancellationToken(canceled: true));
			case 1:
				CancellationTokenSource soon = new(TimeSpan.FromMilliseconds(random.Next(0, 3)));
				return (soon, soon.Token);
			default:
				return (null, CancellationToken.None);
		}
	}

	/// <summary>The stream or the pipe of <paramref name="end" />, without what it runs over.</summary>
	private static IAsyncDisposable Connection(ProtocolTransport end)
	{
		return (IAsyncDisposable?)end.Pipe ?? end.Tls ?? throw new InvalidOperationException("No TLS transport.");
	}

	private static CheckingPool UsePool(ProtocolTransport end)
	{
		CheckingPool pool = new();
		if (end.Tls is { } stream)
		{
			stream.PlaintextPool = pool;
		}
		else
		{
			(end.Pipe ?? throw new InvalidOperationException("No TLS transport.")).BlockPool = pool;
		}

		return pool;
	}

	/// <summary>Loses each datagram sent with the probability of <see cref="Loss" />, and each received with that of <see cref="ReceiveLoss" />, from a seed.</summary>
	private sealed class LossyTransport(IDatagramTransport inner, int seed) : IDatagramTransport
	{
		private readonly Random _random = new(seed);
		private readonly Lock _sync = new();

		public double Loss { get; set; }

		public double ReceiveLoss { get; set; }

		public async ValueTask<int> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
		{
			while (true)
			{
				int length = await inner.ReceiveAsync(buffer, cancellationToken);
				if (length < 0 || !Lose(ReceiveLoss))
				{
					return length;
				}
			}
		}

		public ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken = default)
		{
			return Lose(Loss) ? ValueTask.CompletedTask : inner.SendAsync(datagram, cancellationToken);
		}

		private bool Lose(double probability)
		{
			lock (_sync)
			{
				return _random.NextDouble() < probability;
			}
		}
	}

	private sealed class Run
	{
		public readonly ConcurrentQueue<string> Unexpected = new();

		/// <summary>The frames that arrived whole, either way.</summary>
		public int Frames;

		public volatile bool ShutDown;
		public volatile bool ClientWritesStop;
	}

	/// <summary>What a read loop received and has not taken as frames yet, with room for the next read after it.</summary>
	private sealed class Received
	{
		private byte[] _buffer = new byte[1 << 16];
		private int _start;
		private int _end;

		public ReadOnlyMemory<byte> Data => _buffer.AsMemory(_start, _end - _start);

		public Memory<byte> Room(int length)
		{
			if (_buffer.Length - _end < length)
			{
				int held = _end - _start;
				byte[] buffer = held + length > _buffer.Length ? new byte[Math.Max(2 * _buffer.Length, held + length)] : _buffer;
				_buffer.AsSpan(_start, held).CopyTo(buffer);
				(_buffer, _start, _end) = (buffer, 0, held);
			}

			return _buffer.AsMemory(_end, length);
		}

		public void Advance(int length)
		{
			_end += length;
		}

		public void Consume(int length)
		{
			_start += length;
		}
	}
}
