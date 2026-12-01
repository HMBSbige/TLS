using Microsoft.Extensions.Logging;
using System.Text;

namespace Tls.Tests;

/// <summary>
/// The connection under DtlsTransport over a path of the test's (<see cref="TestPath" />), on clocks that move only when the test says: one timer for all the deadlines, which never interrupts a receive of the path, receives served in the order they came, a bounded queue of the messages that no receive takes, and the path released once.
/// </summary>
public class DatagramConnectionTests : DtlsTestBase
{
	/// <summary>How long a test waits for what it expects to happen at once.</summary>
	private static readonly TimeSpan Patience = TimeSpan.FromSeconds(10);

	[Test]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task Connection_KeepsOneTimer_WhichItArmsAgainForEachDeadline(DtlsProtocols protocol, CancellationToken cancellationToken)
	{
		using CancellationTokenSource timeout = Within(Patience, cancellationToken);
		TimerCountingClock time = new();
		using DtlsConfiguration clientContext = ClientContext(protocol);
		using DtlsConfiguration serverContext = ServerContext();
		(IDatagramTransport clientInner, IDatagramTransport serverInner) = ChannelDatagramTransport.CreatePair();
		await using DtlsTransport client = new(new TestPath(clientInner), clientContext, new DtlsEngineOptions { TimeProvider = time });
		await using DtlsTransport server = new(serverInner, serverContext);
		await Task.WhenAll(client.HandshakeAsync(timeout.Token).AsTask(), server.HandshakeAsync(timeout.Token).AsTask());
		await AssertRoundTripAsync(client, server, timeout.Token);
		// The deadlines after the handshake come due, as the retirement of the handshake's keys.
		time.Advance(TimeSpan.FromMinutes(5));
		await AssertRoundTripAsync(client, server, timeout.Token);

		// The deadlines of the handshake and those after it take the one timer of the connection, armed again for each; a cache of the configuration's keeps one of its own.
		await Assert.That(time.TimersCreated).IsEqualTo(1);
		await Assert.That(time.TimerChanges).IsGreaterThan(1);
	}

	[Test]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task TimerThatFires_LeavesTheReceiveOfThePathAlone(DtlsProtocols protocol, CancellationToken cancellationToken)
	{
		using CancellationTokenSource timeout = Within(Patience, cancellationToken);
		TimerCountingClock time = new();
		using DtlsConfiguration clientContext = ClientContext(protocol);
		// Nothing answers the client.
		(IDatagramTransport clientInner, _) = ChannelDatagramTransport.CreatePair();
		TestPath path = new(clientInner);
		await using DtlsTransport client = new(path, clientContext, new DtlsEngineOptions { TimeProvider = time });
		Task<Exception?> handshake = ProtocolTransports.CaptureAsync(client.HandshakeAsync(timeout.Token).AsTask());
		bool sent = await WaitForAsync(() => path.Sent is 1 && path.Receives is 1, timeout.Token);
		// The timeouts of the flight, 1, 2 and 4 seconds, within the deadline of the handshake.
		for (int retransmission = 1; retransmission <= 3; ++retransmission)
		{
			time.Advance(TimeSpan.FromSeconds(5));
			_ = await WaitForAsync(() => path.Sent > retransmission, timeout.Token);
		}

		int sentAgain = path.Sent;
		int receives = path.Receives;
		await client.DisposeAsync();
		Exception? error = await handshake;

		// The flight goes out again on each timeout of the one timer of the connection, while the one receive of the path waits on, as no timer ends it.
		await Assert.That(sent).IsTrue();
		await Assert.That(sentAgain).IsEqualTo(4);
		await Assert.That(receives).IsEqualTo(1);
		await Assert.That(time.TimersCreated).IsEqualTo(1);
		await Assert.That(error).IsTypeOf<ObjectDisposedException>();
	}

	[Test]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task ReceivesThatWait_AreServedInTheOrderTheyCame_AndOneCanceledTakesNothing(DtlsProtocols protocol, CancellationToken cancellationToken)
	{
		using CancellationTokenSource timeout = Within(Patience, cancellationToken);
		using DtlsConfiguration clientContext = ClientContext(protocol);
		using DtlsConfiguration serverContext = ServerContext();
		(DtlsTransport client, DtlsTransport server) = await ConnectOverTestPathAsync(clientContext, serverContext, timeout.Token);
		await using (client)
		await using (server)
		{
			using CancellationTokenSource giveUp = CancellationTokenSource.CreateLinkedTokenSource(timeout.Token);
			byte[] first = new byte[16];
			byte[] second = new byte[16];
			byte[] third = new byte[16];
			Task<int> firstReceive = client.ReceiveAsync(first, timeout.Token).AsTask();
			Task<Exception?> secondReceive = ProtocolTransports.CaptureAsync(client.ReceiveAsync(second, giveUp.Token).AsTask());
			Task<int> thirdReceive = client.ReceiveAsync(third, timeout.Token).AsTask();
			await giveUp.CancelAsync();
			Exception? canceled = await secondReceive;
			await server.SendAsync("one"u8.ToArray(), timeout.Token);
			await server.SendAsync("two"u8.ToArray(), timeout.Token);

			await Assert.That(canceled is OperationCanceledException { } exception && exception.CancellationToken == giveUp.Token).IsTrue();
			await Assert.That(Encoding.ASCII.GetString(first, 0, await firstReceive)).IsEqualTo("one");
			await Assert.That(Encoding.ASCII.GetString(third, 0, await thirdReceive)).IsEqualTo("two");
			await Assert.That(client.QueuedMessageCount).IsEqualTo(0);
		}
	}

	[Test]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task MessagesThatNoReceiveTakes_WaitUpToTheCapacityOfTheQueue_AndTheRestAreDropped(DtlsProtocols protocol, CancellationToken cancellationToken)
	{
		const int capacity = 256;
		const int sent = capacity + 44;
		using CancellationTokenSource timeout = Within(Patience, cancellationToken);
		CapturingLoggerProvider log = new();
		using ILoggerFactory loggerFactory = log.CreateFactory();
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.LoggerFactory = loggerFactory;
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(clientOptions);
		using DtlsConfiguration serverContext = ServerContext();
		(DtlsTransport client, DtlsTransport server) = await ConnectOverTestPathAsync(clientContext, serverContext, timeout.Token);
		await using (client)
		await using (server)
		{
			for (int index = 0; index < sent; ++index)
			{
				await server.SendAsync(Encoding.ASCII.GetBytes($"m{index}"), timeout.Token);
			}

			// Event 106: a message dropped, as the queue was full.
			bool dropped = await WaitForAsync(() => log.WithId(106).Count is sent - capacity, timeout.Token);
			int queued = client.QueuedMessageCount;
			List<string> received = [];
			byte[] buffer = new byte[16];
			for (int index = 0; index < capacity; ++index)
			{
				received.Add(Encoding.ASCII.GetString(buffer, 0, await client.ReceiveAsync(buffer, timeout.Token)));
			}

			// The queue holds the first messages, which the receives take in order; those that came while it was full are lost, as datagrams may be.
			await Assert.That(dropped).IsTrue();
			await Assert.That(queued).IsEqualTo(capacity);
			await Assert.That(string.Join(",", received)).IsEqualTo(string.Join(",", Enumerable.Range(0, capacity).Select(static index => $"m{index}")));
			await Assert.That(client.QueuedMessageCount).IsEqualTo(0);
		}
	}

	[Test]
	public async Task Path_IsReleasedOnce_HoweverOftenTheTransportIsDisposed(CancellationToken cancellationToken)
	{
		using CancellationTokenSource timeout = Within(Patience, cancellationToken);
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls13);
		using DtlsConfiguration serverContext = ServerContext();
		(IDatagramTransport clientInner, IDatagramTransport serverInner) = ChannelDatagramTransport.CreatePair();
		TestPath path = new(clientInner);
		DtlsTransport client = new(path, clientContext, null);
		await using DtlsTransport server = new(serverInner, serverContext);
		await Task.WhenAll(client.HandshakeAsync(timeout.Token).AsTask(), server.HandshakeAsync(timeout.Token).AsTask());

		await Task.WhenAll(client.DisposeAsync().AsTask(), client.DisposeAsync().AsTask());
		await client.DisposeAsync();
		int end = await server.ReceiveAsync(new byte[16], timeout.Token);

		// Disposing sends close_notify, which ends the peer's data, and releases the path once its pumps stopped.
		await Assert.That(path.Released).IsEqualTo(1);
		await Assert.That(end).IsEqualTo(-1);
	}

	/// <summary>A client over a <see cref="TestPath" /> and a server, connected in memory, on clocks that stand.</summary>
	private static async Task<(DtlsTransport Client, DtlsTransport Server)> ConnectOverTestPathAsync(DtlsConfiguration clientContext, DtlsConfiguration serverContext, CancellationToken cancellationToken)
	{
		(IDatagramTransport clientInner, IDatagramTransport serverInner) = ChannelDatagramTransport.CreatePair();
		DtlsTransport client = new(new TestPath(clientInner), clientContext, new DtlsEngineOptions { TimeProvider = new ManualTimeProvider() });
		DtlsTransport server = new(serverInner, serverContext, new DtlsEngineOptions { TimeProvider = new ManualTimeProvider() });
		try
		{
			await Task.WhenAll(client.HandshakeAsync(cancellationToken).AsTask(), server.HandshakeAsync(cancellationToken).AsTask());
			return (client, server);
		}
		catch
		{
			await client.DisposeAsync();
			await server.DisposeAsync();
			throw;
		}
	}

	/// <summary>A manual clock that counts the timers made from it and their changes.</summary>
	private sealed class TimerCountingClock : TimeProvider
	{
		private readonly ManualTimeProvider _time = new();
		private int _created;
		private int _changes;

		public int TimersCreated => Volatile.Read(ref _created);

		public int TimerChanges => Volatile.Read(ref _changes);

		public override long TimestampFrequency => _time.TimestampFrequency;

		public void Advance(TimeSpan delta)
		{
			_time.Advance(delta);
		}

		public override long GetTimestamp()
		{
			return _time.GetTimestamp();
		}

		public override DateTimeOffset GetUtcNow()
		{
			return _time.GetUtcNow();
		}

		public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
		{
			ITimer timer = _time.CreateTimer(callback, state, dueTime, period);
			if (state is not Connections.DatagramConnection)
			{
				return timer;
			}

			Interlocked.Increment(ref _created);
			return new CountingTimer(this, timer);
		}

		private void NoteChange()
		{
			Interlocked.Increment(ref _changes);
		}

		private sealed class CountingTimer(TimerCountingClock clock, ITimer inner) : ITimer
		{
			public bool Change(TimeSpan dueTime, TimeSpan period)
			{
				clock.NoteChange();
				return inner.Change(dueTime, period);
			}

			public void Dispose()
			{
				inner.Dispose();
			}

			public ValueTask DisposeAsync()
			{
				return inner.DisposeAsync();
			}
		}
	}
}
