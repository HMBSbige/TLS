using Microsoft.Extensions.Logging;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;

namespace Tls.Tests;

/// <summary>
/// What a DtlsListener offers a server in a cluster: connection IDs that the application fills, as for a router that routes records by the server they name, and a way out of service that keeps the connections it has (StopAccepting).
/// </summary>
public class ListenerClusterTests : DtlsTestBase
{
	/// <summary>The number of the server, which the generator puts first in each connection ID.</summary>
	private const byte Node = 0x42;

	[Test]
	[Covers("9147-9-11")]
	public async Task ConnectionIdGenerator_FillsTheConnectionIdOfTheHandshake_AndTheSpares(CancellationToken cancellationToken)
	{
		ConcurrentQueue<byte[]> generated = new();
		using DtlsConfiguration serverContext = ServerContext();
		await using DtlsListener listener = DtlsListener.Listen(new IPEndPoint(IPAddress.Loopback, 0), serverContext, new DtlsListenerOptions
		{
			ConnectionIdGenerator = connectionId =>
			{
				connectionId[0] = Node;
				RandomNumberGenerator.Fill(connectionId.Slice(1));
				generated.Enqueue(connectionId.ToArray());
				return true;
			}
		});
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls13);
		DtlsEngineOptions options = new() { ConnectionId = new byte[] { 0xC1, 0xC2, 0xC3, 0xC4 } };

		await using DtlsTransport client = await DtlsTransport.ConnectAsync(listener.LocalEndPoint, clientContext, options, cancellationToken);
		await using DtlsTransport server = await listener.AcceptAsync(cancellationToken);
		bool spares = await WaitForAsync(() => SpareCount(client) is 2, cancellationToken, attempts: 200);
		byte[] written = [];
		client.WithSession(session => written = session.PeerConnectionId.ToArray());

		// The client writes the connection ID of the handshake, which the connection gives as the one it receives, and holds two spares; the generator filled all three, which route to the connection.
		await Assert.That(spares).IsTrue();
		await Assert.That(written is [Node, ..]).IsTrue();
		await Assert.That(Convert.ToHexString(server.Info.LocalConnectionId.Span)).IsEqualTo(Convert.ToHexString(written));
		await Assert.That(generated.Count).IsEqualTo(3);
		await Assert.That(generated.All(static id => id is [Node, _, _, _, _, _, _, _])).IsTrue();
		await Assert.That(listener.ConnectionIdCount).IsEqualTo(3);
		await AssertRoundTripAsync(client, server, cancellationToken);
	}

	[Test]
	[Covers("9146-3-5")]
	public async Task ConnectionIdGenerator_ThatGivesNone_LeavesTheConnectionToItsAddress(CancellationToken cancellationToken)
	{
		using DtlsConfiguration serverContext = ServerContext();
		await using DtlsListener listener = DtlsListener.Listen(new IPEndPoint(IPAddress.Loopback, 0), serverContext, new DtlsListenerOptions { ConnectionIdGenerator = static _ => false });
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls13);

		await using DtlsTransport client = await DtlsTransport.ConnectAsync(listener.LocalEndPoint, clientContext, cancellationToken: cancellationToken);
		await using DtlsTransport server = await listener.AcceptAsync(cancellationToken);
		int written = -1;
		client.WithSession(session => written = session.PeerConnectionId.Length);

		await Assert.That(written).IsEqualTo(0);
		await Assert.That(listener.ConnectionIdCount).IsEqualTo(0);
		await AssertRoundTripAsync(client, server, cancellationToken);
	}

	[Test]
	public async Task ConnectionIdGenerator_ThatFails_DropsTheHandshake_UntilTheClientRetries(CancellationToken cancellationToken)
	{
		using CapturingLoggerProvider logs = new();
		using ILoggerFactory loggerFactory = logs.CreateFactory();
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.LoggerFactory = loggerFactory;
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(serverOptions);
		int calls = 0;
		// A single handshake slot exposes a leak when the client retransmits its ClientHello.
		await using DtlsListener listener = DtlsListener.Listen(new IPEndPoint(IPAddress.Loopback, 0), serverContext, new DtlsListenerOptions
		{
			MaxPendingHandshakes = 1,
			ConnectionIdGenerator = connectionId =>
			{
				if (Interlocked.Increment(ref calls) is 1)
				{
					throw new InvalidOperationException("The table of servers is not ready.");
				}

				connectionId[0] = Node;
				RandomNumberGenerator.Fill(connectionId.Slice(1));
				return true;
			}
		});
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls13);
		DtlsEngineOptions options = new() { HandshakeTimeout = TimeSpan.FromSeconds(10) };

		await using DtlsTransport client = await DtlsTransport.ConnectAsync(listener.LocalEndPoint, clientContext, options, cancellationToken);
		await using DtlsTransport server = await listener.AcceptAsync(cancellationToken);
		LogEntry failure = logs.WithId(212).Single();
		byte[] written = [];
		client.WithSession(session => written = session.PeerConnectionId.ToArray());

		// The connection ID is the one the generator gave the retransmitted ClientHello, not one filled in at random for the first.
		await Assert.That(failure.Level).IsEqualTo(LogLevel.Error);
		await Assert.That(failure["Consequence"]).IsEqualTo("the handshake was dropped");
		await Assert.That(written is [Node, ..]).IsTrue();
		await AssertRoundTripAsync(client, server, cancellationToken);
	}

	[Test]
	[Covers("9147-9-13")]
	public async Task ConnectionIdGenerator_ThatFailsForTheSpares_HandsOutNone_AndKeepsTheConnection(CancellationToken cancellationToken)
	{
		using CapturingLoggerProvider logs = new();
		using ILoggerFactory loggerFactory = logs.CreateFactory();
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.LoggerFactory = loggerFactory;
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(serverOptions);
		int calls = 0;
		await using DtlsListener listener = DtlsListener.Listen(new IPEndPoint(IPAddress.Loopback, 0), serverContext, new DtlsListenerOptions
		{
			ConnectionIdGenerator = connectionId =>
			{
				if (Interlocked.Increment(ref calls) > 1)
				{
					throw new InvalidOperationException("The table of servers is not ready.");
				}

				RandomNumberGenerator.Fill(connectionId);
				return true;
			}
		});
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls13);

		await using DtlsTransport client = await DtlsTransport.ConnectAsync(listener.LocalEndPoint, clientContext, cancellationToken: cancellationToken);
		await using DtlsTransport server = await listener.AcceptAsync(cancellationToken);
		// The client asks for spares once its last flight is acknowledged; the answer holds none.
		bool answered = await WaitForAsync(() => logs.WithId(212).Count > 0, cancellationToken, attempts: 200);

		await Assert.That(answered).IsTrue();
		await Assert.That(logs.WithId(212)[0]["Consequence"]).IsEqualTo("the next spare connection ID was not issued");
		await Assert.That(listener.ConnectionIdCount).IsEqualTo(1);
		await AssertRoundTripAsync(client, server, cancellationToken);
		await Assert.That(SpareCount(client)).IsEqualTo(0);
	}

	[Test]
	public async Task ConnectionIdGenerator_ThatGivesTakenConnectionIds_DropsTheHandshake(CancellationToken cancellationToken)
	{
		using CapturingLoggerProvider logs = new();
		using ILoggerFactory loggerFactory = logs.CreateFactory();
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.LoggerFactory = loggerFactory;
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(serverOptions);
		byte[] constant = [Node, 1, 2, 3, 4, 5, 6, 7];
		await using DtlsListener listener = DtlsListener.Listen(new IPEndPoint(IPAddress.Loopback, 0), serverContext, new DtlsListenerOptions
		{
			ConnectionIdGenerator = connectionId =>
			{
				constant.CopyTo(connectionId);
				return true;
			}
		});
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls13);
		await using DtlsTransport first = await DtlsTransport.ConnectAsync(listener.LocalEndPoint, clientContext, cancellationToken: cancellationToken);
		await using DtlsTransport accepted = await listener.AcceptAsync(cancellationToken);
		Exception? refused = null;
		try
		{
			await using DtlsTransport second = await DtlsTransport.ConnectAsync(listener.LocalEndPoint, clientContext, new DtlsEngineOptions { HandshakeTimeout = TimeSpan.FromSeconds(2) }, cancellationToken);
		}
		catch (Exception exception) when (exception is TlsException or TimeoutException)
		{
			refused = exception;
		}

		// The first connection holds the one connection ID the generator gives; the second gets none it could route, and no handshake.
		await Assert.That(refused).IsNotNull();
		await Assert.That(logs.WithId(212)).Any(static entry => entry["Consequence"] is "the handshake was dropped");
		await AssertRoundTripAsync(first, accepted, cancellationToken);
	}

	[Test]
	public async Task ConnectionIdGenerator_NeedsAConnectionIdLength()
	{
		using DtlsConfiguration serverContext = ServerContext();
		DtlsListenerOptions options = new() { ConnectionIdLength = 0, ConnectionIdGenerator = static _ => true };

		await Assert.That(() => DtlsListener.Listen(new IPEndPoint(IPAddress.Loopback, 0), serverContext, options)).Throws<ArgumentException>().WithParameterName(nameof(DtlsListenerOptions.ConnectionIdGenerator));
	}

	[Test]
	public async Task StopAccepting_KeepsTheConnections_AndAnswersNoNewClient(CancellationToken cancellationToken)
	{
		using DtlsConfiguration serverContext = ServerContext();
		await using DtlsListener listener = DtlsListener.Listen(new IPEndPoint(IPAddress.Loopback, 0), serverContext);
		using DtlsConfiguration clientContext = ClientContext();
		await using DtlsTransport client = await DtlsTransport.ConnectAsync(listener.LocalEndPoint, clientContext, cancellationToken: cancellationToken);
		await using DtlsTransport server = await listener.AcceptAsync(cancellationToken);
		using UdpClient udp = new(new IPEndPoint(IPAddress.Loopback, 0));
		UdpDatagramTransport other = new(udp, listener.LocalEndPoint);
		using DtlsEngine hello = new(clientContext);
		hello.Handshake([], out _);
		List<byte[]> clientHello = SessionPump.Drain(hello);
		await SendAllAsync(other, clientHello, cancellationToken);
		// Before, the ClientHello of a new client is answered, with a cookie to return.
		byte[] answer = await TransportLifecycleTests.ReceiveAsync(other, cancellationToken);

		listener.StopAccepting();
		listener.StopAccepting();
		await SendAllAsync(other, clientHello, cancellationToken);

		// After, the same ClientHello gets no answer; the connection goes on, and AcceptAsync says that nothing more comes, on every call, at once, so that a loop of accepts ends rather than wait or spin.
		await Assert.That(answer.Length).IsGreaterThan(0);
		await Assert.That(async () => await TransportLifecycleTests.ReceiveAsync(other, cancellationToken, TimeSpan.FromMilliseconds(500))).Throws<TimeoutException>();
		await AssertRoundTripAsync(client, server, cancellationToken);
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(10), cancellationToken);
		await Assert.That(async () => await listener.AcceptAsync(timeout.Token)).Throws<InvalidOperationException>();
		await Assert.That(async () => await listener.AcceptAsync(timeout.Token)).Throws<InvalidOperationException>();
	}

	[Test]
	public async Task StopAccepting_LetsTheHandshakesInProgressComplete(CancellationToken cancellationToken)
	{
		TaskCompletionSource reached = new(TaskCreationOptions.RunContinuationsAsynchronously);
		TaskCompletionSource release = new(TaskCreationOptions.RunContinuationsAsynchronously);
		using DtlsConfiguration selected = ServerContext();
		using DtlsConfiguration routing = DtlsConfiguration.CreateServer(new DtlsServerOptions
		{
			ServerConfigurationSelector = async (_, token) =>
			{
				reached.TrySetResult();
				await release.Task.WaitAsync(token);
				return selected;
			}
		});
		await using DtlsListener listener = DtlsListener.Listen(new IPEndPoint(IPAddress.Loopback, 0), routing);
		using DtlsConfiguration clientContext = ClientContext();
		Task<DtlsTransport> connecting = DtlsTransport.ConnectAsync(listener.LocalEndPoint, clientContext, cancellationToken: cancellationToken).AsTask();

		// The handshake has begun when the server stops accepting; it completes, and AcceptAsync returns it before it ends.
		await reached.Task.WaitAsync(cancellationToken);
		listener.StopAccepting();
		release.SetResult();
		await using DtlsTransport client = await connecting;
		await using DtlsTransport server = await listener.AcceptAsync(cancellationToken);

		await AssertRoundTripAsync(client, server, cancellationToken);
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(10), cancellationToken);
		await Assert.That(async () => await listener.AcceptAsync(timeout.Token)).Throws<InvalidOperationException>();
	}

	[Test]
	public async Task StopAccepting_ReportsAHandshakeInProgressThatFails_BeforeAcceptAsyncEnds(CancellationToken cancellationToken)
	{
		HandshakeFailures failures = new();
		TaskCompletionSource reached = new(TaskCreationOptions.RunContinuationsAsynchronously);
		TaskCompletionSource release = new(TaskCreationOptions.RunContinuationsAsynchronously);
		// The selector throws the same exception type that AcceptAsync uses to signal listener shutdown.
		InvalidOperationException refusal = new("The routing table is gone.");
		using DtlsConfiguration routing = DtlsConfiguration.CreateServer(new DtlsServerOptions
		{
			LoggerFactory = failures.Factory,
			ServerConfigurationSelector = async (_, token) =>
			{
				reached.TrySetResult();
				await release.Task.WaitAsync(token);
				throw refusal;
			}
		});
		await using DtlsListener listener = DtlsListener.Listen(new IPEndPoint(IPAddress.Loopback, 0), routing);
		using DtlsConfiguration clientContext = ClientContext();
		Task<Exception?> connecting = ProtocolTransports.CaptureAsync(DtlsTransport.ConnectAsync(listener.LocalEndPoint, clientContext, cancellationToken: cancellationToken).AsTask());
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(10), cancellationToken);

		// The handshake has begun when the server stops accepting, so AcceptAsync waits for it; it fails, and only then does AcceptAsync end.
		await reached.Task.WaitAsync(timeout.Token);
		listener.StopAccepting();
		Task<DtlsTransport> accepting = listener.AcceptAsync(timeout.Token).AsTask();
		bool waited = !accepting.IsCompleted;
		release.SetResult();
		Exception? ended = await ProtocolTransports.CaptureAsync(accepting);
		int reported = failures.Count;
		HandshakeFailure failure = await failures.NextAsync(timeout.Token);

		// The log has the selector's exception by the time AcceptAsync throws its own, which says that the listener accepts nothing more.
		await Assert.That(waited).IsTrue();
		await Assert.That(reported).IsEqualTo(1);
		await Assert.That(failure.Exception).IsSameReferenceAs(refusal);
		await Assert.That(ended?.GetType()).IsEqualTo(typeof(InvalidOperationException));
		await Assert.That(ended).IsNotSameReferenceAs(refusal);
		await Assert.That(await connecting.WaitAsync(timeout.Token)).IsNotNull();
	}

	private static async Task SendAllAsync(UdpDatagramTransport transport, List<byte[]> datagrams, CancellationToken cancellationToken)
	{
		foreach (byte[] datagram in datagrams)
		{
			await transport.SendAsync(datagram, cancellationToken);
		}
	}
}
