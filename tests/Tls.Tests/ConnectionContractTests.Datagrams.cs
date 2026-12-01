using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using Tls.Protocol;

namespace Tls.Tests;

public partial class ConnectionContractTests
{
	[Test]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task HandshakeThatLosesDatagramsEachWay_CompletesByRetransmission(TestProtocol protocol, CancellationToken cancellationToken)
	{
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(ClientOptions(protocol));
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(ServerOptions());
		using CancellationTokenSource timeout = Within(Patience, cancellationToken);
		DtlsEngineOptions options = new() { InitialRetransmissionTimeout = TimeSpan.FromMilliseconds(100) };

		// The client's first ClientHello and the server's second datagram are lost.
		(DtlsTransport client, DtlsTransport server) = await ConnectAsync(clientContext, serverContext, timeout.Token, options, wrapClient: inner => new DropNthSendTransport(inner, 0), wrapServer: inner => new DropNthSendTransport(inner, 1));
		await using (client)
		await using (server)
		{
			await AssertRoundTripAsync(client, server, timeout.Token);
		}
	}

	[Test]
	[Covers("6347-4.1.2.7-1")]
	[Covers("9147-4.5.2-1")]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task CorruptDatagram_IsDiscarded_AndTheConnectionGoesOn(TestProtocol protocol, CancellationToken cancellationToken)
	{
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, ClientOptions(protocol), ServerOptions(), cancellationToken);
		using CancellationTokenSource timeout = Within(Patience, cancellationToken);

		// An application_data record of epoch 1 whose ciphertext the server's keys cannot open.
		await transports.Client.SendRawAsync([(byte)ContentType.ApplicationData, 254, 253, 0, 1, 0, 0, 0, 0, 0, 9, 0, 32, .. RandomNumberGenerator.GetBytes(32)], timeout.Token);

		await transports.AssertRoundTripAsync(timeout.Token);
	}

	[Test]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task Messages_KeepTheirBoundaries(TestProtocol protocol, CancellationToken cancellationToken)
	{
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, ClientOptions(protocol), ServerOptions(), cancellationToken);
		using CancellationTokenSource timeout = Within(Patience, cancellationToken);
		string[] messages = ["one", "two", "", "three"];

		foreach (string message in messages)
		{
			await transports.Client.SendAsync(Encoding.ASCII.GetBytes(message), timeout.Token);
		}

		List<string> received = [];
		foreach (string _ in messages)
		{
			received.Add(Encoding.ASCII.GetString(await transports.Server.ReceiveAsync(timeout.Token)));
		}

		await Assert.That(string.Join("|", received)).IsEqualTo(string.Join("|", messages));
	}

	[Test]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task OverlappingReceivesAndSends_EachTakeOneMessage_InTheOrderTheyWereMade(TestProtocol protocol, CancellationToken cancellationToken)
	{
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, ClientOptions(protocol), ServerOptions(), cancellationToken);
		using CancellationTokenSource timeout = Within(Patience, cancellationToken);
		DtlsTransport client = transports.Client.Dtls ?? throw new InvalidOperationException("DTLS only.");
		DtlsTransport server = transports.Server.Dtls ?? throw new InvalidOperationException("DTLS only.");
		string[] messages = [.. Enumerable.Range(0, 8).Select(static index => $"m{index}")];

		byte[][] buffers = [.. messages.Select(static _ => new byte[16])];
		Task<int>[] receives = [.. buffers.Select(buffer => server.ReceiveAsync(buffer, timeout.Token).AsTask())];
		bool allWaited = receives.All(static receive => !receive.IsCompleted);
		await Task.WhenAll(messages.Select(message => client.SendAsync(Encoding.ASCII.GetBytes(message), timeout.Token).AsTask())).WaitAsync(timeout.Token);
		int[] lengths = await Task.WhenAll(receives).WaitAsync(timeout.Token);

		// The in-memory path preserves send order, so completion order exposes whether pending receives are served FIFO.
		await Assert.That(allWaited).IsTrue();
		await Assert.That(string.Join(",", lengths.Select((length, index) => Encoding.ASCII.GetString(buffers[index], 0, length)))).IsEqualTo(string.Join(",", messages));
	}

	[Test]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task InnerTransportThatFailsASend_FailsTheConnectionWithIOException_AroundTheTransportsException(TestProtocol protocol, CancellationToken cancellationToken)
	{
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, ClientOptions(protocol), ServerOptions(), cancellationToken);
		using CancellationTokenSource timeout = Within(Patience, cancellationToken);
		InvalidDataException failure = new("The inner transport failed.");
		Task<Exception?> pending = ProtocolTransports.CaptureAsync(transports.Client.ReceiveAsync(new byte[16], timeout.Token).AsTask());
		transports.Client.FailNextSend(_ => failure);

		Exception? send = await ProtocolTransports.CaptureAsync(transports.Client.SendAsync("lost"u8.ToArray(), timeout.Token).AsTask());
		Exception? receive = await pending.WaitAsync(timeout.Token);
		Exception? sendAgain = await ProtocolTransports.CaptureAsync(transports.Client.SendAsync("after"u8.ToArray(), timeout.Token).AsTask());

		// The datagram may have gone out in part, so nothing follows it: the connection fails with an IOException that holds what the transport threw, which the send, the receive that waited and every later call throw.
		await Assert.That(send).IsTypeOf<IOException>();
		await Assert.That(send?.InnerException).IsSameReferenceAs(failure);
		await Assert.That(receive).IsSameReferenceAs(send);
		await Assert.That(sendAgain).IsSameReferenceAs(send);
	}

	[Test]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ConnectionIds_AreThoseAskedFor_AndTheRecordsCarryThem(TestProtocol protocol, CancellationToken cancellationToken)
	{
		byte[] clientId = [1, 2, 3, 4];
		byte[] serverId = [5, 6, 7, 8, 9];
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, ClientOptions(protocol), ServerOptions(), cancellationToken, new DtlsEngineOptions { ConnectionId = clientId }, serverEngineOptions: new DtlsEngineOptions { ConnectionId = serverId });
		using CancellationTokenSource timeout = Within(Patience, cancellationToken);
		DtlsTransport client = transports.Client.Dtls ?? throw new InvalidOperationException("DTLS only.");
		DtlsTransport server = transports.Server.Dtls ?? throw new InvalidOperationException("DTLS only.");

		await transports.AssertRoundTripAsync(timeout.Token);
		byte[] toServer = transports.Client.Sent.Last(IsProtectedRecord);
		byte[] toClient = transports.Server.Sent.Last(IsProtectedRecord);

		await Assert.That(Convert.ToHexString(client.Info.LocalConnectionId.Span)).IsEqualTo(Convert.ToHexString(clientId));
		await Assert.That(Convert.ToHexString(client.Info.PeerConnectionId.Span)).IsEqualTo(Convert.ToHexString(serverId));
		await Assert.That(Convert.ToHexString(server.Info.LocalConnectionId.Span)).IsEqualTo(Convert.ToHexString(serverId));
		await Assert.That(Convert.ToHexString(server.Info.PeerConnectionId.Span)).IsEqualTo(Convert.ToHexString(clientId));
		await Assert.That(ConnectionIdOf(toServer, serverId.Length)).IsEqualTo(Convert.ToHexString(serverId));
		await Assert.That(ConnectionIdOf(toClient, clientId.Length)).IsEqualTo(Convert.ToHexString(clientId));

		bool IsProtectedRecord(byte[] datagram)
		{
			return protocol is TestProtocol.Dtls12 ? datagram[0] is (byte)ContentType.Tls12Cid : (datagram[0] & 0b1110_0000) is 0b0010_0000;
		}

		string ConnectionIdOf(byte[] datagram, int length)
		{
			// DTLS 1.2: the CID follows the type, version, epoch and sequence number (RFC 9146, Section 4); DTLS 1.3: the first byte of the unified header, whose C bit says it is there (RFC 9147, Section 4).
			int offset = protocol is TestProtocol.Dtls12 ? 11 : (datagram[0] & 0b0001_0000) is 0 ? -1 : 1;
			return offset < 0 ? "" : Convert.ToHexString(datagram.AsSpan(offset, length));
		}
	}

	[Test]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task DatagramMtu_BoundsEveryDatagram_AndMaxApplicationDataSizeIsTheLongestMessage(TestProtocol protocol, CancellationToken cancellationToken)
	{
		const int mtu = 400;
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, ClientOptions(protocol), ServerOptions(), cancellationToken, new DtlsEngineOptions { DatagramMtu = mtu });
		using CancellationTokenSource timeout = Within(Patience, cancellationToken);
		DtlsTransport client = transports.Client.Dtls ?? throw new InvalidOperationException("DTLS only.");
		int longest = client.MaxApplicationDataSize;
		byte[] message = RandomNumberGenerator.GetBytes(longest);

		await transports.Client.SendAsync(message, timeout.Token);
		byte[] received = await transports.Server.ReceiveAsync(timeout.Token);
		Exception? tooLong = await ProtocolTransports.CaptureAsync(transports.Client.SendAsync(new byte[longest + 1], timeout.Token).AsTask());

		await Assert.That(client.DatagramMtu).IsEqualTo(mtu);
		await Assert.That(longest).IsGreaterThan(0);
		await Assert.That(longest).IsLessThan(mtu);
		await Assert.That(received.AsSpan().SequenceEqual(message)).IsTrue();
		await Assert.That(transports.Client.Sent.Concat(transports.Server.Sent).Max(static datagram => datagram.Length)).IsLessThanOrEqualTo(mtu);
		await Assert.That(tooLong).IsAssignableTo<ArgumentException>();
		await transports.AssertRoundTripAsync(timeout.Token);
	}

	[Test]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task DatagramMtuLoweredAfterTheHandshake_LowersMaxApplicationDataSize(TestProtocol protocol, CancellationToken cancellationToken)
	{
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, ClientOptions(protocol), ServerOptions(), cancellationToken);
		using CancellationTokenSource timeout = Within(Patience, cancellationToken);
		DtlsTransport client = transports.Client.Dtls ?? throw new InvalidOperationException("DTLS only.");
		int before = client.MaxApplicationDataSize;

		client.DatagramMtu = 500;
		int after = client.MaxApplicationDataSize;
		int sent = transports.Client.Sent.Length;
		await transports.Client.SendAsync(new byte[after], timeout.Token);
		byte[] received = await transports.Server.ReceiveAsync(timeout.Token);

		await Assert.That(after).IsLessThan(before);
		await Assert.That(after).IsLessThan(500);
		await Assert.That(received.Length).IsEqualTo(after);
		await Assert.That(transports.Client.Sent.Skip(sent).Max(static datagram => datagram.Length)).IsLessThanOrEqualTo(500);
		await Assert.That(client.TryGetPathMtu(out _)).IsFalse();
	}

	[Test]
	[Covers("6347-4.1.1.1-6")]
	[Arguments(TestProtocol.Dtls)]
	[Timeout(30_000)]
	public async Task PortUnreachable_IsTheInnerExceptionOfAHandshakeThatTimesOut(TestProtocol protocol, CancellationToken cancellationToken)
	{
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(ClientOptions(protocol));
		IPEndPoint closed = ClosedLoopbackPort();
		DtlsEngineOptions options = new() { HandshakeTimeout = TimeSpan.FromSeconds(3), InitialRetransmissionTimeout = TimeSpan.FromMilliseconds(200) };

		Exception? error = await ProtocolTransports.CaptureAsync(DtlsTransport.ConnectAsync(closed, clientContext, options, cancellationToken).AsTask());

		await Assert.That((error as TlsException)?.Error).IsEqualTo(TlsError.HandshakeTimeout);
		await Assert.That((error?.InnerException as SocketException)?.SocketErrorCode).IsEqualTo(OperatingSystem.IsWindows() ? SocketError.ConnectionReset : SocketError.ConnectionRefused);
	}

	/// <summary>A loopback UDP port that no socket is bound to, so ICMP answers datagrams sent to it.</summary>
	/// <remarks>The port is drawn from 10000 through 19999, below the default ephemeral ports, so that no other test takes it meanwhile.</remarks>
	private static IPEndPoint ClosedLoopbackPort()
	{
		for (int attempt = 0; ; ++attempt)
		{
			try
			{
				using Socket placeholder = new(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
				placeholder.Bind(new IPEndPoint(IPAddress.Loopback, Random.Shared.Next(10000, 20000)));
				return (IPEndPoint)(placeholder.LocalEndPoint ?? throw new InvalidOperationException("Not bound."));
			}
			catch (SocketException) when (attempt < 32)
			{
				// Taken or reserved; another will do.
			}
		}
	}
}
