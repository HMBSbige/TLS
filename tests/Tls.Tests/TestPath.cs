using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using Tls.Connections;

namespace Tls.Tests;

/// <summary>
/// A path over an inner transport, as the socket of ConnectAsync is over UDP, whose next send can lose its datagram with a reported error and whose next receive can first report errors, as a socket does for ICMP reports on earlier datagrams.
/// </summary>
internal sealed class TestPath(IDatagramTransport inner) : DatagramPath
{
	private readonly ConcurrentQueue<SocketError> _receiveErrors = new();
	private readonly byte[] _buffer = new byte[ushort.MaxValue];
	private int _length;
	private int _sendError;
	private int _sent;
	private int _receives;
	private int _released;

	public override ReadOnlyMemory<byte> Datagram => _buffer.AsMemory(0, _length);

	/// <summary>Runs within a send once it lost its datagram and reported the error.</summary>
	public Action? Lost { get; set; }

	public int Sent => Volatile.Read(ref _sent);

	public int Receives => Volatile.Read(ref _receives);

	public int Released => Volatile.Read(ref _released);

	/// <summary>Has the next send lose its datagram and report <paramref name="error" />.</summary>
	public void LoseNextSend(SocketError error)
	{
		Volatile.Write(ref _sendError, (int)error);
	}

	/// <summary>Has the next receive report <paramref name="errors" />, in their order, before it receives.</summary>
	public void FailNextReceives(params SocketError[] errors)
	{
		foreach (SocketError error in errors)
		{
			_receiveErrors.Enqueue(error);
		}
	}

	public override async ValueTask<int> ReceiveAsync(CancellationToken cancellationToken)
	{
		Interlocked.Increment(ref _receives);
		while (_receiveErrors.TryDequeue(out SocketError error))
		{
			ErrorReported?.Invoke(new SocketException((int)error));
		}

		_length = 0;
		int length = await inner.ReceiveAsync(_buffer, cancellationToken);
		_length = Math.Max(length, 0);
		return length;
	}

	public override ValueTask SendAsync(ReadOnlyMemory<byte> datagram, SocketAddress? destination, CancellationToken cancellationToken)
	{
		if (Interlocked.Exchange(ref _sendError, 0) is var error and not 0)
		{
			ErrorReported?.Invoke(new SocketException(error));
			Lost?.Invoke();
			return ValueTask.CompletedTask;
		}

		Interlocked.Increment(ref _sent);
		return inner.SendAsync(datagram, cancellationToken);
	}

	public override void Release(bool received)
	{
		Interlocked.Increment(ref _released);
	}
}
