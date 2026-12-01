using System.Net.Sockets;

namespace Tls.BogoShim;

/// <summary>The TCP connection to the runner, which carries a TLS test's records as they are and a DTLS test's datagrams in frames (<see cref="PacketAdapter" />).</summary>
internal class RunnerConnection(Socket socket) : IDisposable
{
	private readonly Socket _socket = socket;

	/// <summary>
	/// Whether the runner closed the connection.
	/// It does so once it has its verdict, which can come before the shim stops writing, such as the ACKs that the library sends at once and bssl_shim on a timer, so later writes are dropped and the verdict decides the test.
	/// </summary>
	private bool _closed;

	protected NetworkStream Stream { get; } = new NetworkStream(socket, ownsSocket: false);

	/// <summary>Reads what the runner sent, up to the length of <paramref name="buffer" />; 0 once it closed or reset the connection.</summary>
	public int Read(Span<byte> buffer)
	{
		try
		{
			int read = Stream.Read(buffer);
			_closed |= read is 0;
			return read;
		}
		catch (IOException)
		{
			_closed = true;
			return 0;
		}
	}

	public void Write(ReadOnlySpan<byte> data)
	{
		if (_closed)
		{
			return;
		}

		try
		{
			Stream.Write(data);
		}
		catch (IOException)
		{
			_closed = true;
		}
	}

	protected void MarkClosed()
	{
		_closed = true;
	}

	/// <summary>Half-closes the connection and reads until the runner closes it too.</summary>
	/// <remarks>
	/// Draining unread input avoids a Windows TCP reset that could discard the shim's final alert.
	/// </remarks>
	public void Close()
	{
		try
		{
			_socket.Shutdown(SocketShutdown.Send);
			Span<byte> sink = stackalloc byte[4096];
			while (_socket.Receive(sink) > 0)
			{
			}
		}
		catch (SocketException)
		{
			// The runner reset the connection; nothing is left to deliver.
		}
	}

	public virtual void Dispose()
	{
		Stream.Dispose();
		_socket.Dispose();
	}
}
