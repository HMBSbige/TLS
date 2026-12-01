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
