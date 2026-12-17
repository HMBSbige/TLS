using Tls.Connections;

namespace Tls.Tests;

public partial class ConnectionContractTests
{
	[Test]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	[Arguments(TestProtocol.TlsPipe12)]
	[Arguments(TestProtocol.TlsPipe13)]
	public async Task DisposeAsync_FailsAPendingReceiveWithObjectDisposedException(TestProtocol protocol, CancellationToken cancellationToken)
	{
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, ClientOptions(protocol), ServerOptions(), cancellationToken);
		using CancellationTokenSource timeout = Within(Patience, cancellationToken);
		Task<int> pending = transports.Server.ReceiveAsync(new byte[16], timeout.Token).AsTask();
		bool waited = !pending.IsCompleted;

		await transports.Server.Connection.DisposeAsync().AsTask().WaitAsync(timeout.Token);
		Exception? error = await ProtocolTransports.CaptureAsync(pending).WaitAsync(timeout.Token);

		await Assert.That(waited).IsTrue();
		await Assert.That(error).IsTypeOf<ObjectDisposedException>();
	}

	[Test]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	[Arguments(TestProtocol.TlsPipe12)]
	[Arguments(TestProtocol.TlsPipe13)]
	public async Task CallsAfterDisposeAsync_ThrowObjectDisposedException(TestProtocol protocol, CancellationToken cancellationToken)
	{
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, ClientOptions(protocol), ServerOptions(), cancellationToken);
		using CancellationTokenSource timeout = Within(Patience, cancellationToken);
		ProtocolTransport client = transports.Client;
		await client.Connection.DisposeAsync();

		List<(string Name, Exception? Error)> calls =
		[
			("ReceiveAsync", await ProtocolTransports.CaptureAsync(client.ReceiveAsync(new byte[16], timeout.Token))),
			("SendAsync", await ProtocolTransports.CaptureAsync(client.SendAsync("late"u8.ToArray(), timeout.Token))),
			("HandshakeAsync", await ProtocolTransports.CaptureAsync(client.HandshakeAsync(timeout.Token)))
		];
		if (client.Pipe is null)
		{
			// Completing the disposed pipe's output again succeeds.
			calls.Add(("ShutdownAsync", await ProtocolTransports.CaptureAsync(client.ShutdownAsync(timeout.Token))));
		}

		await Assert.That(calls.Select(static call => $"{call.Name}: {call.Error?.GetType().Name}")).IsSequenceEqualTo(calls.Select(static call => $"{call.Name}: {nameof(ObjectDisposedException)}"));
	}

	[Test]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	[Arguments(TestProtocol.TlsPipe12)]
	[Arguments(TestProtocol.TlsPipe13)]
	public async Task DisposeAsync_CalledAgainAndFromSeveralThreadsAtOnce_EndsTheConnectionOnce(TestProtocol protocol, CancellationToken cancellationToken)
	{
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, ClientOptions(protocol), ServerOptions(), cancellationToken);
		using CancellationTokenSource timeout = Within(Patience, cancellationToken);

		Exception? concurrent = await ProtocolTransports.CaptureAsync(Task.WhenAll(Enumerable.Range(0, 4).Select(_ => Task.Run(async () => await transports.Client.Connection.DisposeAsync(), timeout.Token)))).WaitAsync(timeout.Token);
		int sent = transports.Client.Sent.Length;
		Exception? again = await ProtocolTransports.CaptureAsync(transports.Client.Connection.DisposeAsync()).WaitAsync(timeout.Token);
		int end = await transports.Server.ReceiveAsync(new byte[16], timeout.Token);

		await Assert.That(concurrent).IsNull();
		await Assert.That(again).IsNull();
		await Assert.That(end).IsEqualTo(-1);
		await Assert.That(transports.Client.Sent.Length).IsEqualTo(sent);
	}

	[Test]
	[Covers("9846-6.1-7")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	[Arguments(TestProtocol.TlsPipe12)]
	[Arguments(TestProtocol.TlsPipe13)]
	public async Task DisposeAsync_OfAnOpenConnection_SendsCloseNotify(TestProtocol protocol, CancellationToken cancellationToken)
	{
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, ClientOptions(protocol), ServerOptions(), cancellationToken);
		using CancellationTokenSource timeout = Within(Patience, cancellationToken);
		await transports.Client.SendAsync("last"u8.ToArray(), timeout.Token);

		await transports.Client.Connection.DisposeAsync();
		byte[] last = await transports.Server.ReceiveAsync(timeout.Token);
		int end = await transports.Server.ReceiveAsync(new byte[16], timeout.Token);

		await Assert.That(last.AsSpan().SequenceEqual("last"u8)).IsTrue();
		await Assert.That(end).IsEqualTo(-1);
	}

	[Test]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	[Arguments(TestProtocol.TlsPipe12)]
	[Arguments(TestProtocol.TlsPipe13)]
	public async Task DisposeAsync_WhoseCloseNotifyTheTransportHoldsUp_EndsWithinItsBound(TestProtocol protocol, CancellationToken cancellationToken)
	{
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, ClientOptions(protocol), ServerOptions(), cancellationToken, ProtocolTransports.StillClock(protocol));
		using CancellationTokenSource timeout = Within(Patience, cancellationToken);
		await transports.AssertRoundTripAsync(timeout.Token);
		ManualTimeProvider closing = new();
		transports.Client.ClosingClock = closing;
		Task closeNotifySealed = CloseNotifySealedAsync(transports.Client);
		transports.Client.HangSends();
		try
		{
			Task disposing = transports.Client.Connection.DisposeAsync().AsTask();
			await closeNotifySealed.WaitAsync(timeout.Token);
			await closing.WaitUntilArmedAsync(Connection.ClosingTimeout, timeout.Token);
			await Assert.That(disposing.IsCompleted).IsFalse();
			closing.Advance(Connection.ClosingTimeout);
			await disposing.WaitAsync(timeout.Token);
		}
		finally
		{
			transports.Client.ReleaseSends();
		}
	}

	[Test]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	[Arguments(TestProtocol.TlsPipe12)]
	[Arguments(TestProtocol.TlsPipe13)]
	public async Task DisposeAsync_OverATransportThatFailsItsSends_ThrowsNothing(TestProtocol protocol, CancellationToken cancellationToken)
	{
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, ClientOptions(protocol), ServerOptions(), cancellationToken);
		await transports.AssertRoundTripAsync(cancellationToken);
		transports.Client.FailSends();

		Exception? error = await ProtocolTransports.CaptureAsync(transports.Client.Connection.DisposeAsync().AsTask().WaitAsync(Patience, cancellationToken));

		await Assert.That(error).IsNull();
	}

	[Test]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.TlsPipe12)]
	public async Task DisposeAsync_OfAConnectionWhosePumpThrew_LeavesOutNoneOfItsSteps_AndThrowsWhatThePumpThrew(TestProtocol protocol, CancellationToken cancellationToken)
	{
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, ClientOptions(protocol), ServerOptions(), cancellationToken);
		using CancellationTokenSource timeout = Within(Patience, cancellationToken);
		InvalidOperationException thrown = new("The handler of the server's alerts threw.");
		TaskCompletionSource thrownTwice = new(TaskCreationOptions.RunContinuationsAsynchronously);
		int alerts = 0;
		// The client's close_notify and the server's answer to it are observed apart: the first in the step of the inbound pump that read the one, the second in the step in which the pump fails the connection for what the first threw.
		// The handler throws in that one too, so the pump ends with what it threw.
		void Throw(object? sender, TlsAlert alert)
		{
			if (Interlocked.Increment(ref alerts) is 2)
			{
				thrownTwice.SetResult();
			}

			throw thrown;
		}

		transports.Server.AlertReceived += Throw;
		transports.Server.AlertSent += Throw;
		Task<Exception?> reading = ProtocolTransports.CaptureAsync(transports.Server.ReceiveAsync(new byte[16], timeout.Token));
		await transports.Client.ShutdownAsync(timeout.Token);
		await thrownTwice.Task.WaitAsync(timeout.Token);
		_ = await reading;
		bool heldSecrets = false;
		transports.Server.WithCore(core => heldSecrets = core.HoldsExporterSecret);

		Exception? error = await ProtocolTransports.CaptureAsync(transports.Server.Connection.DisposeAsync().AsTask().WaitAsync(Patience, cancellationToken));
		bool holdsSecrets = true;
		transports.Server.WithCore(core => holdsSecrets = core.HoldsExporterSecret);

		// The transport is released and the engine disposed before what the pump threw comes out.
		await Assert.That(heldSecrets).IsTrue();
		await Assert.That(error).IsSameReferenceAs(thrown);
		await Assert.That(holdsSecrets).IsFalse();
		await Assert.That(transports.Server.TransportCompletions).IsEqualTo(transports.Server.Pipe is null ? 0 : 1);
	}

	[Test]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	[Arguments(TestProtocol.TlsPipe)]
	public async Task DisposeAsync_BeforeTheHandshake_SendsNothing(TestProtocol protocol, CancellationToken cancellationToken)
	{
		await using ProtocolTransports transports = new(protocol, ClientOptions(protocol), ServerOptions());

		Exception? client = await ProtocolTransports.CaptureAsync(transports.Client.Connection.DisposeAsync().AsTask().WaitAsync(Patience, cancellationToken));
		Exception? server = await ProtocolTransports.CaptureAsync(transports.Server.Connection.DisposeAsync().AsTask().WaitAsync(Patience, cancellationToken));

		await Assert.That(client).IsNull();
		await Assert.That(server).IsNull();
		await Assert.That(transports.Client.Sent).IsEmpty();
		await Assert.That(transports.Server.Sent).IsEmpty();
	}
}
