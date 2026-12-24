using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;

namespace Interop;

/// <summary>
/// Relays DTLS datagrams, counts ClientHellos and bytes in both directions, and drops selected datagrams to trigger retransmission.
/// </summary>
internal sealed class UdpProxy : IAsyncDisposable
{
	private readonly Socket _front;

	private readonly IPEndPoint _server;

	private readonly Dictionary<EndPoint, Socket> _backs = [];

	private readonly HashSet<int> _dropFromClient;

	private readonly HashSet<int> _dropFromServer;

	private readonly CancellationTokenSource _stopping = new();

	private readonly List<Task> _loops = [];

	private readonly HashSet<(EndPoint Client, ushort Sequence)> _clientHellos = [];

	private readonly Lock _gate = new();

	private int _fromClient;

	private int _fromServer;

	private volatile bool _dropping = true;

	public UdpProxy(IPEndPoint server, IEnumerable<int> dropFromClient, IEnumerable<int> dropFromServer)
	{
		_server = server;
		_dropFromClient = [.. dropFromClient];
		_dropFromServer = [.. dropFromServer];
		_front = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
		_front.Bind(new IPEndPoint(IPAddress.Loopback, 0));
		_loops.Add(FrontLoopAsync());
	}

	public int Port => _front.LocalEndPoint is IPEndPoint endPoint ? endPoint.Port : throw new InvalidOperationException("The proxy has no local address.");

	/// <summary>The ClientHellos that clients sent, each counted once however many fragments and retransmissions carried it.</summary>
	public int ClientHellos => _clientHellos.Count;

	public int Dropped { get; private set; }

	public long BytesFromServer { get; private set; }

	public long BytesFromClient { get; private set; }

	/// <summary>Stops injecting loss once a handshake completes so application data can pass.</summary>
	public void StopDropping()
	{
		_dropping = false;
	}

	public async ValueTask DisposeAsync()
	{
		await _stopping.CancelAsync();
		_front.Dispose();
		Task[] loops;
		lock (_gate)
		{
			foreach (Socket back in _backs.Values)
			{
				back.Dispose();
			}

			loops = [.. _loops];
		}

		try
		{
			await Task.WhenAll(loops).WaitAsync(TimeSpan.FromSeconds(5));
		}
		catch (Exception exception) when (exception is OperationCanceledException or SocketException or ObjectDisposedException or TimeoutException)
		{
			// Disposal closes sockets while the receive loops are active.
		}

		_stopping.Dispose();
	}

	/// <summary>
	/// The message_seq of the ClientHello that the datagram carries, whole or in part, or null when it carries none.
	/// A plaintext record of content type 22 has the handshake header after its own 13 bytes: the type, 1 for a ClientHello, a length of three bytes and the message_seq.
	/// </summary>
	private static ushort? ClientHelloSequence(ReadOnlySpan<byte> datagram)
	{
		return datagram.Length >= 19 && datagram[0] is 22 && datagram[13] is 1 ? BinaryPrimitives.ReadUInt16BigEndian(datagram.Slice(17)) : null;
	}

	private async Task FrontLoopAsync()
	{
		byte[] buffer = new byte[65536];
		while (!_stopping.IsCancellationRequested)
		{
			SocketReceiveFromResult received;
			try
			{
				received = await _front.ReceiveFromAsync(buffer, new IPEndPoint(IPAddress.Any, 0), _stopping.Token);
			}
			catch (SocketException exception) when (exception.SocketErrorCode is SocketError.ConnectionReset)
			{
				// A Windows UDP socket reports an earlier ICMP port-unreachable error on receive.
				continue;
			}

			ReadOnlyMemory<byte> datagram = buffer.AsMemory(0, received.ReceivedBytes);
			Socket back;
			int index;
			lock (_gate)
			{
				// A datagram that arrives during disposal gets no socket that the disposal would miss.
				if (_stopping.IsCancellationRequested)
				{
					return;
				}

				if (_backs.TryGetValue(received.RemoteEndPoint, out Socket? existing))
				{
					back = existing;
				}
				else
				{
					back = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
					// The lock admits no await, and a UDP connect only sets the default peer without waiting on the network.
#pragma warning disable CA1849
					back.Connect(_server);
#pragma warning restore CA1849
					_backs[received.RemoteEndPoint] = back;
					_loops.Add(BackLoopAsync(back, received.RemoteEndPoint));
				}

				index = _fromClient++;
				if (ClientHelloSequence(datagram.Span) is { } sequence)
				{
					_ = _clientHellos.Add((received.RemoteEndPoint, sequence));
				}

				BytesFromClient += datagram.Length;
				if (_dropping && _dropFromClient.Contains(index))
				{
					Dropped++;
					continue;
				}
			}

			try
			{
				await back.SendAsync(datagram, _stopping.Token);
			}
			catch (SocketException)
			{
				// The client can retransmit while the server is unavailable.
			}
		}
	}

	private async Task BackLoopAsync(Socket back, EndPoint client)
	{
		byte[] buffer = new byte[65536];
		while (!_stopping.IsCancellationRequested)
		{
			int length;
			try
			{
				length = await back.ReceiveAsync(buffer, _stopping.Token);
			}
			catch (SocketException)
			{
				continue;
			}

			lock (_gate)
			{
				int index = _fromServer++;
				BytesFromServer += length;
				if (_dropping && _dropFromServer.Contains(index))
				{
					Dropped++;
					continue;
				}
			}

			await _front.SendToAsync(buffer.AsMemory(0, length), client, _stopping.Token);
		}
	}
}
