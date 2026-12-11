using System.IO.Pipelines;
using System.Security.Cryptography;
using TUnit.Assertions.Enums;

namespace Tls.Tests;

/// <summary>
/// The rules that TlsStream, TlsPipe and DtlsTransport share as connections, stated through their public members over <see cref="ProtocolTransports" />: data, the end of the data, cancellation, disposal, failures and what the application's code throws, keying material, and for DTLS loss, connection IDs, the datagram size and the errors of the network.
/// </summary>
public partial class ConnectionContractTests : DtlsTestBase
{
	/// <summary>How long a test waits for what it expects to happen at once.</summary>
	private static readonly TimeSpan Patience = TimeSpan.FromSeconds(10);

	[Test]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	[Arguments(TestProtocol.TlsPipe12)]
	[Arguments(TestProtocol.TlsPipe13)]
	public async Task Messages_GoBothWaysIntact(TestProtocol protocol, CancellationToken cancellationToken)
	{
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, ClientOptions(protocol), ServerOptions(), cancellationToken);
		using CancellationTokenSource timeout = Within(Patience, cancellationToken);

		for (int round = 0; round < 3; ++round)
		{
			byte[] message = [.. "message "u8, (byte)('0' + round)];
			(byte[] atServer, byte[] atClient) = await transports.ExchangeAsync(message, timeout.Token);

			await Assert.That(atServer).IsEquivalentTo(message, EqualityComparer<byte>.Default, CollectionOrdering.Matching);
			await Assert.That(atClient).IsEquivalentTo(message, EqualityComparer<byte>.Default, CollectionOrdering.Matching);
		}
	}

	[Test]
	[MatrixDataSource]
	public async Task Messages_GoBothWaysIntact_ThoughAPumpWasWokenBeforeTheHandshakeStartedIt(
		[Matrix(TestProtocol.Tls12, TestProtocol.Tls13, TestProtocol.Dtls12, TestProtocol.Dtls13, TestProtocol.TlsPipe12, TestProtocol.TlsPipe13)] TestProtocol protocol,
		[Matrix] bool outbound,
		CancellationToken cancellationToken)
	{
		await using ProtocolTransports transports = new(protocol, ClientOptions(protocol), ServerOptions());
		using CancellationTokenSource timeout = Within(Patience, cancellationToken);
		byte[] message = "message"u8.ToArray();

		transports.Client.WakePump(outbound);
		transports.Server.WakePump(outbound);
		await transports.HandshakeAsync(timeout.Token);
		(byte[] atServer, byte[] atClient) = await transports.ExchangeAsync(message, timeout.Token);

		// The pump finds its signal set as the step of the handshake starts it, and leaves that step rather than go on within it, where it can enter none of its own.
		await Assert.That(atServer).IsEquivalentTo(message, EqualityComparer<byte>.Default, CollectionOrdering.Matching);
		await Assert.That(atClient).IsEquivalentTo(message, EqualityComparer<byte>.Default, CollectionOrdering.Matching);
	}

	[Test]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	[Arguments(TestProtocol.TlsPipe12)]
	[Arguments(TestProtocol.TlsPipe13)]
	public async Task LargeData_ArrivesWholeAndInOrder_BothWaysAtOnce(TestProtocol protocol, CancellationToken cancellationToken)
	{
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, ClientOptions(protocol), ServerOptions(), cancellationToken);
		using CancellationTokenSource timeout = Within(Patience, cancellationToken);
		// A TLS write spans many records; DTLS sends one message per datagram, as many as its queue of received messages holds unread.
		int length = protocol.IsStream ? 1 << 20 : 64 * (transports.Client.Dtls?.MaxApplicationDataSize ?? 0);
		byte[] fromClient = RandomNumberGenerator.GetBytes(length);
		byte[] fromServer = RandomNumberGenerator.GetBytes(length);

		Task<byte[]> atServer = ReceiveExactlyAsync(transports.Server, length, timeout.Token);
		Task<byte[]> atClient = ReceiveExactlyAsync(transports.Client, length, timeout.Token);
		await Task.WhenAll(SendAllAsync(transports.Client, fromClient, timeout.Token), SendAllAsync(transports.Server, fromServer, timeout.Token));

		await Assert.That((await atServer).AsSpan().SequenceEqual(fromClient)).IsTrue();
		await Assert.That((await atClient).AsSpan().SequenceEqual(fromServer)).IsTrue();
	}

	[Test]
	[Covers("9846-6-1")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	[Arguments(TestProtocol.TlsPipe12)]
	[Arguments(TestProtocol.TlsPipe13)]
	public async Task CloseNotify_EndsTheDataAtThePeer_AfterWhatCameBeforeIt(TestProtocol protocol, CancellationToken cancellationToken)
	{
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, ClientOptions(protocol), ServerOptions(), cancellationToken);
		using CancellationTokenSource timeout = Within(Patience, cancellationToken);

		await transports.Client.SendAsync("last"u8.ToArray(), timeout.Token);
		await transports.Client.ShutdownAsync(timeout.Token);
		byte[] last = await transports.Server.ReceiveAsync(timeout.Token);
		int end = await transports.Server.ReceiveAsync(new byte[16], timeout.Token);
		int again = await transports.Server.ReceiveAsync(new byte[16], timeout.Token);

		// ReceiveAsync of the seam returns -1 for the end of the data: 0 from TlsStream, IsCompleted from TlsPipe.
		await Assert.That(last).IsEquivalentTo("last"u8.ToArray(), EqualityComparer<byte>.Default, CollectionOrdering.Matching);
		await Assert.That(end).IsEqualTo(-1);
		await Assert.That(again).IsEqualTo(-1);
	}

	[Test]
	[Covers("9846-6-1")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	[Arguments(TestProtocol.TlsPipe12)]
	[Arguments(TestProtocol.TlsPipe13)]
	public async Task EndOfTheData_StaysTheEnd_WhenTheConnectionFailsAfterIt(TestProtocol protocol, CancellationToken cancellationToken)
	{
		// DTLS on a clock that stands still, so that no retransmission meets the failing sends before close_notify arrives.
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, ClientOptions(protocol), ServerOptions(), cancellationToken, ProtocolTransports.StillClock(protocol));
		using CancellationTokenSource timeout = Within(Patience, cancellationToken);
		transports.Server.FailSends();

		await transports.Client.SendAsync("last"u8.ToArray(), timeout.Token);
		await transports.Client.ShutdownAsync(timeout.Token);
		byte[] last = await transports.Server.ReceiveAsync(timeout.Token);
		int end = await transports.Server.ReceiveAsync(new byte[16], timeout.Token);
		Exception failure = await FailureAsync(transports.Server, timeout.Token);
		int again = await transports.Server.ReceiveAsync(new byte[16], timeout.Token);

		// A peer may close its transport once it sent close_notify (RFC 5246, Section 7.2.1), so a send after it, the answer to close_notify in 1.2 or this end's own close_notify in 1.3, often fails: the failure ends the connection, and the data, which ended before it, stays ended.
		await Assert.That(last).IsEquivalentTo("last"u8.ToArray(), EqualityComparer<byte>.Default, CollectionOrdering.Matching);
		await Assert.That(end).IsEqualTo(-1);
		await Assert.That(failure).IsAssignableTo<IOException>();
		await Assert.That(again).IsEqualTo(-1);
	}

	[Test]
	[Covers("9846-6.1-9")]
	[Arguments(TestProtocol.Tls12, false)]
	[Arguments(TestProtocol.Tls13, false)]
	[Arguments(TestProtocol.Tls13, true)]
	[Arguments(TestProtocol.Dtls12, false)]
	[Arguments(TestProtocol.Dtls13, false)]
	[Arguments(TestProtocol.Dtls13, true)]
	[Arguments(TestProtocol.TlsPipe12, false)]
	[Arguments(TestProtocol.TlsPipe13, false)]
	[Arguments(TestProtocol.TlsPipe13, true)]
	public async Task TransportEndingWithoutCloseNotify_FailsTheReceivesWithIOException(TestProtocol protocol, bool pending, CancellationToken cancellationToken)
	{
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, ClientOptions(protocol), ServerOptions(), cancellationToken);
		using CancellationTokenSource timeout = Within(Patience, cancellationToken);
		Task<int>? waiting = pending ? transports.Server.ReceiveAsync(new byte[16], timeout.Token).AsTask() : null;

		transports.Server.EndInnerTransport();
		Exception? first = await ProtocolTransports.CaptureAsync(waiting ?? transports.Server.ReceiveAsync(new byte[16], timeout.Token).AsTask());
		Exception? later = await ProtocolTransports.CaptureAsync(transports.Server.ReceiveAsync(new byte[16], timeout.Token).AsTask());

		// A truncation is no end of the data.
		await Assert.That(first).IsAssignableTo<IOException>();
		await Assert.That(later).IsAssignableTo<IOException>();
	}

	[Test]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	[Arguments(TestProtocol.TlsPipe13)]
	public async Task PeerOfAnEndThatClosedItsWriteSide_StillSendsToIt(TestProtocol protocol, CancellationToken cancellationToken)
	{
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, ClientOptions(protocol), ServerOptions(), cancellationToken);
		using CancellationTokenSource timeout = Within(Patience, cancellationToken);

		await transports.Client.ShutdownAsync(timeout.Token);
		int end = await transports.Server.ReceiveAsync(new byte[16], timeout.Token);
		await transports.Server.SendAsync("late"u8.ToArray(), timeout.Token);
		byte[] late = await transports.Client.ReceiveAsync(timeout.Token);

		await Assert.That(end).IsEqualTo(-1);
		await Assert.That(late).IsEquivalentTo("late"u8.ToArray(), EqualityComparer<byte>.Default, CollectionOrdering.Matching);
	}

	[Test]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.TlsPipe12)]
	[Arguments(TestProtocol.TlsPipe13)]
	public async Task SecondReadWhileOneWaits_IsRefused_AndTheFirstGetsTheData(TestProtocol protocol, CancellationToken cancellationToken)
	{
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, ClientOptions(protocol), ServerOptions(), cancellationToken);
		using CancellationTokenSource timeout = Within(Patience, cancellationToken);

		Task<byte[]> first = transports.Server.ReceiveAsync(timeout.Token);
		Exception? second = await ProtocolTransports.CaptureAsync(transports.Server.ReceiveAsync(new byte[16], timeout.Token).AsTask());
		await transports.Client.SendAsync("ping"u8.ToArray(), timeout.Token);
		byte[] atServer = await first.WaitAsync(timeout.Token);

		// One read at a time: TlsStream refuses another with NotSupportedException, and a PipeReader with InvalidOperationException.
		await Assert.That(second?.GetType()).IsEqualTo(protocol.IsPipe ? typeof(InvalidOperationException) : typeof(NotSupportedException));
		await Assert.That(atServer).IsEquivalentTo("ping"u8.ToArray(), EqualityComparer<byte>.Default, CollectionOrdering.Matching);
	}

	[Test]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.TlsPipe12)]
	[Arguments(TestProtocol.TlsPipe13)]
	public async Task SecondWriteWhileOneWaitsForTheTransport_IsRefused(TestProtocol protocol, CancellationToken cancellationToken)
	{
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, ClientOptions(protocol), ServerOptions(), cancellationToken);
		using CancellationTokenSource timeout = Within(Patience, cancellationToken);
		transports.Client.HangSends();

		Task first = transports.Client.SendAsync("held"u8.ToArray(), timeout.Token).AsTask();
		Exception? second = await ProtocolTransports.CaptureAsync(transports.Client.SendAsync("next"u8.ToArray(), timeout.Token).AsTask());
		bool firstWaits = !first.IsCompleted;
		await DisposeConnectionAsync(transports.Client);
		Exception? held = await ProtocolTransports.CaptureAsync(first).WaitAsync(timeout.Token);

		// One write at a time: TlsStream refuses another with NotSupportedException, and a PipeWriter a flush with InvalidOperationException.
		// The first waits on, until disposing ends it.
		await Assert.That(firstWaits).IsTrue();
		await Assert.That(second?.GetType()).IsEqualTo(protocol.IsPipe ? typeof(InvalidOperationException) : typeof(NotSupportedException));
		await Assert.That(held).IsAssignableTo<ObjectDisposedException>();
	}

	[Test]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task SecondShutdownWhileOneWaitsForTheTransport_IsRefused(TestProtocol protocol, CancellationToken cancellationToken)
	{
		// DTLS 1.2, whose client has nothing else to send once its handshake is done, on a clock that stands still: the datagram that the transport holds is the close_notify.
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, ClientOptions(protocol), ServerOptions(), cancellationToken, ProtocolTransports.StillClock(protocol));
		using CancellationTokenSource timeout = Within(Patience, cancellationToken);
		Task closeNotifySealed = CloseNotifySealedAsync(transports.Client);
		transports.Client.HangSends();

		Task first = transports.Client.ShutdownAsync(timeout.Token);
		await closeNotifySealed.WaitAsync(timeout.Token);
		Exception? second = await ProtocolTransports.CaptureAsync(transports.Client.ShutdownAsync(timeout.Token));
		bool firstWaits = !first.IsCompleted;
		transports.Client.ReleaseSends();
		await first.WaitAsync(timeout.Token);
		int end = await transports.Server.ReceiveAsync(new byte[16], timeout.Token);

		// One shutdown at a time, also once close_notify is sealed and only the transport is waited for: the first waits on, until the transport took it.
		await Assert.That(second).IsTypeOf<NotSupportedException>();
		await Assert.That(firstWaits).IsTrue();
		await Assert.That(end).IsEqualTo(-1);
	}

	[Test]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task ShutdownAfterOneCanceledWithItsCloseNotifySealed_WaitsForTheTransportToTakeIt(TestProtocol protocol, CancellationToken cancellationToken)
	{
		// As above, the datagram that the transport holds is the close_notify.
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, ClientOptions(protocol), ServerOptions(), cancellationToken, ProtocolTransports.StillClock(protocol));
		using CancellationTokenSource timeout = Within(Patience, cancellationToken);
		using CancellationTokenSource giveUp = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
		Task closeNotifySealed = CloseNotifySealedAsync(transports.Client);
		transports.Client.HangSends();

		Task<Exception?> first = ProtocolTransports.CaptureAsync(transports.Client.ShutdownAsync(giveUp.Token));
		await closeNotifySealed.WaitAsync(timeout.Token);
		await giveUp.CancelAsync();
		Exception? canceled = await first.WaitAsync(timeout.Token);
		Task second = transports.Client.ShutdownAsync(timeout.Token);
		bool secondWaits = !second.IsCompleted;
		transports.Client.ReleaseSends();
		await second.WaitAsync(timeout.Token);
		int end = await transports.Server.ReceiveAsync(new byte[16], timeout.Token);

		// The cancellation came too late to withdraw the close_notify, which is on its way: the next shutdown completes once the transport took it, not while the transport still holds it.
		await Assert.That(canceled is OperationCanceledException).IsTrue();
		await Assert.That(secondWaits).IsTrue();
		await Assert.That(end).IsEqualTo(-1);
	}

	[Test]
	[Arguments(TestProtocol.TlsPipe12, false)]
	[Arguments(TestProtocol.TlsPipe12, true)]
	[Arguments(TestProtocol.TlsPipe13, false)]
	[Arguments(TestProtocol.TlsPipe13, true)]
	public async Task CompleteAsyncOfAPipesOutputThatAnEarlierCompletionClosed_WaitsForTheTransportToTakeCloseNotify(TestProtocol protocol, bool firstWaits, CancellationToken cancellationToken)
	{
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, ClientOptions(protocol), ServerOptions(), cancellationToken);
		using CancellationTokenSource timeout = Within(Patience, cancellationToken);
		PipeWriter output = (transports.Client.Pipe ?? throw new InvalidOperationException("No TlsPipe.")).Output;
		Task closeNotifySealed = CloseNotifySealedAsync(transports.Client);
		transports.Client.HangSends();

		Task? first = null;
		if (firstWaits)
		{
			first = output.CompleteAsync().AsTask();
		}
		else
		{
			// The test is of the synchronous Complete too, which does not wait.
#pragma warning disable CA1849
			output.Complete();
#pragma warning restore CA1849
		}

		await closeNotifySealed.WaitAsync(timeout.Token);
		Task again = output.CompleteAsync().AsTask();
		bool waits = !again.IsCompleted && first is not { IsCompleted: true };
		transports.Client.ReleaseSends();
		await again.WaitAsync(timeout.Token);
		await (first ?? Task.CompletedTask).WaitAsync(timeout.Token);
		int end = await transports.Server.ReceiveAsync(new byte[16], timeout.Token);

		// Completing a PipeWriter again is no error, so each CompleteAsync waits for the one close_notify, whichever completion asked for it, until the transport took it.
		await Assert.That(waits).IsTrue();
		await Assert.That(end).IsEqualTo(-1);
	}

	[Test]
	[NotInParallel]
	public async Task CompleteAsyncOfAPipesOutputLeftUnawaited_LeavesNoExceptionUnobserved_WhenDisposingEndsIt(CancellationToken cancellationToken)
	{
		(Exception? error, Exception[] unobserved) = await TransportLifecycleTests.UnobservedAsync(async () =>
		{
			(WeakReference<TlsPipe> pipe, Exception? thrown) = await CompleteAndDisposeAsync(cancellationToken);
			// The pipe goes, and with it the wait that its completions share.
			await CollectAsync(() => pipe.TryGetTarget(out _), cancellationToken);
			return thrown;
		}, static exception => exception is ObjectDisposedException disposed && disposed.ObjectName == typeof(TlsPipe).FullName);

		// The wait that the completions share is a task of the pipe's own, whose failure the pipe observes, as nobody need await a completion.
		await Assert.That(error).IsNull();
		await Assert.That(unobserved).IsEmpty();
	}

	/// <summary>Disposes a pipe whose output was completed without awaiting the completion, which waits for a transport that takes nothing, and returns what disposing throws.</summary>
	private async Task<(WeakReference<TlsPipe> Pipe, Exception? Thrown)> CompleteAndDisposeAsync(CancellationToken cancellationToken)
	{
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(TestProtocol.TlsPipe13, ClientOptions(TestProtocol.TlsPipe13), ServerOptions(), cancellationToken);
		TlsPipe pipe = transports.Client.Pipe ?? throw new InvalidOperationException("No TlsPipe.");
		transports.Client.HangSends();
		_ = pipe.Output.CompleteAsync();
		return (new WeakReference<TlsPipe>(pipe), await ProtocolTransports.CaptureAsync(pipe.DisposeAsync().AsTask()));
	}

	/// <summary>Completes once <paramref name="end" /> sealed its close_notify, after which only its transport is waited for.</summary>
	private static Task CloseNotifySealedAsync(ProtocolTransport end)
	{
		TaskCompletionSource closeNotifySealed = new(TaskCreationOptions.RunContinuationsAsynchronously);
		end.AlertSent += (_, alert) =>
		{
			if (alert.Description is TlsAlertDescription.CloseNotify)
			{
				closeNotifySealed.TrySetResult();
			}
		};
		return closeNotifySealed.Task;
	}

	/// <summary>Shuts <paramref name="end" /> down until a shutdown throws, as it does once the connection failed, and returns what it threw.</summary>
	private static async Task<Exception> FailureAsync(ProtocolTransport end, CancellationToken cancellationToken)
	{
		while (true)
		{
			if (await ProtocolTransports.CaptureAsync(end.ShutdownAsync(cancellationToken)) is { } failure)
			{
				return failure;
			}

			await Task.Delay(10, cancellationToken);
		}
	}

	/// <summary>Sends <paramref name="data" />: in one write over TLS, and over DTLS in messages as long as one send takes.</summary>
	private static async Task SendAllAsync(ProtocolTransport end, byte[] data, CancellationToken cancellationToken)
	{
		int chunk = end.Dtls?.MaxApplicationDataSize ?? data.Length;
		for (int offset = 0; offset < data.Length; offset += chunk)
		{
			await end.SendAsync(data.AsMemory(offset, Math.Min(chunk, data.Length - offset)), cancellationToken);
		}
	}

	/// <summary>Receives until <paramref name="length" /> bytes arrived.</summary>
	/// <exception cref="EndOfStreamException">The data ended before.</exception>
	private static async Task<byte[]> ReceiveExactlyAsync(ProtocolTransport end, int length, CancellationToken cancellationToken)
	{
		byte[] received = new byte[length];
		int total = 0;
		while (total < length)
		{
			int read = await end.ReceiveAsync(received.AsMemory(total), cancellationToken);
			if (read < 0)
			{
				throw new EndOfStreamException($"The data ended after {total} of {length} bytes.");
			}

			total += read;
		}

		return received;
	}

	/// <summary>Disposes the stream, the pipe or the transport of an end, without what it runs over.</summary>
	private static ValueTask DisposeConnectionAsync(ProtocolTransport end)
	{
		return end.Dtls is { } dtls ? dtls.DisposeAsync() : end.Pipe is { } pipe ? pipe.DisposeAsync() : (end.Tls ?? throw new InvalidOperationException("No TlsStream.")).DisposeAsync();
	}

	private static string Describe(IEnumerable<TlsAlert> alerts)
	{
		return string.Join(", ", alerts.Select(static alert => $"{alert.Level} {alert.Description}"));
	}
}
