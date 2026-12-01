using System.Buffers;
using System.Net;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using Tls.Engine;

namespace Tls.Connections;

/// <summary>
/// Datagram I/O for a <see cref="DatagramConnection" /> over an application transport, a connected UDP socket, or a <see cref="DtlsListener" /> association.
/// Only the connection's pumps receive and send, one each.
/// </summary>
/// <remarks>
/// Library UDP sockets lose a datagram, rather than fail, for an ICMP report or a transient refusal (<see cref="UdpSocketErrors" />), and report the error to <see cref="ErrorReported" />.
/// A datagram too big for the path throws a <see cref="SocketException" /> of <see cref="SocketError.MessageSize" />, as from any transport, so the engine can lower its MTU.
/// </remarks>
internal abstract class DatagramPath
{
	/// <summary>A bound on any UDP payload, as the UDP length field has 16 bits.</summary>
	public const int MaxDatagramSize = ushort.MaxValue;

	/// <summary>Reports an error that lost a datagram without ending the connection (RFC 6347, Section 4.1.1.1).</summary>
	public Action<SocketException>? ErrorReported { get; set; }

	/// <summary>The datagram that the last receive returned, valid until the next receive or <see cref="Release" />.</summary>
	public abstract ReadOnlyMemory<byte> Datagram { get; }

	/// <summary>Where the last datagram came from, for a path that sees it; null otherwise.</summary>
	public virtual SocketAddress? Sender => null;

	/// <summary>The address datagrams go to, for a path that can follow the peer to another (<see cref="Adopt" />); null otherwise.</summary>
	public virtual SocketAddress? Peer => null;

	public virtual EndPoint? RemoteEndPoint => Peer is { } peer ? SocketAddresses.ToEndPoint(peer) : null;

	/// <summary>Whether the path is one connection of a listener, which answers clients that start over itself (RFC 9147, Section 5.11).</summary>
	public virtual bool RoutesNewAssociations => false;

	/// <summary>How a peer that appears at a new address is checked before the connection follows it, over a path that sees addresses.</summary>
	public virtual DtlsPeerAddressValidation PeerAddressValidation => DtlsPeerAddressValidation.ReturnRoutabilityCheck;

	/// <summary>Tests: the socket that the path owns and closes once released; null for a path of another kind.</summary>
	public virtual Socket? OwnedSocket => null;

	/// <summary>Receives the next datagram into <see cref="Datagram" />; returns its length, or -1 once the path ended.</summary>
	public abstract ValueTask<int> ReceiveAsync(CancellationToken cancellationToken);

	/// <summary>Sends one datagram, to the peer or to <paramref name="destination" />.</summary>
	public abstract ValueTask SendAsync(ReadOnlyMemory<byte> datagram, SocketAddress? destination, CancellationToken cancellationToken);

	/// <summary>Makes <paramref name="address" /> the peer's, for a path that follows the peer.</summary>
	public virtual void Adopt(SocketAddress address)
	{
	}

	/// <summary>Reads the IP layer's estimate of the path MTU to the peer (RFC 9147, Section 4.4); false where there is none.</summary>
	public virtual bool TryGetPathMtu(out int pathMtu)
	{
		pathMtu = 0;
		return false;
	}

	/// <summary>Interrupts a pending receive during disposal if the transport ignores cancellation.</summary>
	public virtual void Stop()
	{
	}

	/// <summary>
	/// Stops queuing input when the connection no longer reads and may wake a pending receive.
	/// </summary>
	public virtual void ReceivingStopped()
	{
	}

	/// <summary>
	/// Wraps a transport send or receive failure in an <see cref="IOException" />.
	/// </summary>
	public virtual Exception Failure(Exception exception, bool sending)
	{
		return new IOException(sending ? "The transport failed as the connection sent." : "The transport failed as the connection received.", exception);
	}

	/// <summary>
	/// Has the peer's datagrams answered with <paramref name="alert" /> of a failed session once the connection is released, until <paramref name="deadline" />, a timestamp of <paramref name="time" /> that <paramref name="now" /> read; false when the path does not.
	/// </summary>
	public virtual bool HandOff(FailureAlert alert, long deadline, long now, TimeProvider time)
	{
		return false;
	}

	/// <summary>Releases path resources, retaining the receive buffer while a receive may still use it.</summary>
	public virtual void Release(bool received)
	{
	}

	public static DatagramPath ForTransport(IDatagramTransport transport)
	{
		return new Transport(transport);
	}

	/// <summary>The path over the connected UDP socket that <see cref="DtlsTransport.ConnectAsync" /> created, which it owns.</summary>
	public static DatagramPath ForSocket(Socket socket)
	{
		return new UdpSocket(socket);
	}

	/// <summary>A datagram transport of the application's, received into a buffer of the path's own.</summary>
	private sealed class Transport(IDatagramTransport transport) : DatagramPath
	{
		private byte[]? _buffer;
		private int _length;

		public override ReadOnlyMemory<byte> Datagram => _buffer.AsMemory(0, _length);

		[AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
		public override async ValueTask<int> ReceiveAsync(CancellationToken cancellationToken)
		{
			_buffer ??= ArrayPool<byte>.Shared.Rent(MaxDatagramSize);
			_length = 0;
			int length = await transport.ReceiveAsync(_buffer, cancellationToken).ConfigureAwait(false);
			_length = Math.Max(length, 0);
			return length;
		}

		public override ValueTask SendAsync(ReadOnlyMemory<byte> datagram, SocketAddress? destination, CancellationToken cancellationToken)
		{
			return transport.SendAsync(datagram, cancellationToken);
		}

		public override void Release(bool received)
		{
			if (received && _buffer is { } buffer)
			{
				_buffer = null;
				ArrayPool<byte>.Shared.Return(buffer);
			}
		}
	}

	/// <summary>
	/// A connected UDP socket, which keeps the ICMP reports of its one peer: a send or a receive that one fails loses a datagram, which goes to <see cref="ErrorReported" />, and the path goes on (RFC 8085, Section 5.2).
	/// </summary>
	private sealed class UdpSocket(Socket socket) : DatagramPath
	{
		private byte[]? _buffer;
		private int _length;
		private bool _handedOff;

		public override Socket OwnedSocket => socket;

		public override ReadOnlyMemory<byte> Datagram => _buffer.AsMemory(0, _length);

		public override EndPoint? RemoteEndPoint => socket.RemoteEndPoint;

		[AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
		public override async ValueTask<int> ReceiveAsync(CancellationToken cancellationToken)
		{
			_buffer ??= ArrayPool<byte>.Shared.Rent(MaxDatagramSize);
			_length = 0;
			while (true)
			{
				try
				{
					_length = await socket.ReceiveAsync(_buffer, SocketFlags.None, cancellationToken).ConfigureAwait(false);
					return _length;
				}
				catch (ObjectDisposedException)
				{
					return -1;
				}
				//= 6347-4.1.1.1-6
				catch (SocketException exception) when (UdpSocketErrors.IsTransientOnReceive(exception) && !cancellationToken.IsCancellationRequested)
				{
					ErrorReported?.Invoke(exception);
				}
			}
		}

		//= 6347-4.1.1.1-6 9147-4.4-8
		[AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder))]
		public override async ValueTask SendAsync(ReadOnlyMemory<byte> datagram, SocketAddress? destination, CancellationToken cancellationToken)
		{
			try
			{
				await socket.SendAsync(datagram, SocketFlags.None, cancellationToken).ConfigureAwait(false);
			}
			catch (SocketException exception) when (UdpSocketErrors.IsTransient(exception))
			{
				// Lost like any other datagram; one too big for the path is not, as its sender is to learn of it (RFC 9147, Section 4.4).
				ErrorReported?.Invoke(exception);
			}
		}

		//= 9147-4.4-2
		public override bool TryGetPathMtu(out int pathMtu)
		{
			return UdpSocketOptions.TryGetPathMtu(socket, socket.RemoteEndPoint, out pathMtu);
		}

		/// <summary>Transfers the socket to an alert responder that closes it when the deadline expires.</summary>
		//= 6347-4.2.7-1 9147-5.10-1
		public override bool HandOff(FailureAlert alert, long deadline, long now, TimeProvider time)
		{
			TimeSpan remaining = Timestamps.Until(time, now, deadline);
			if (remaining <= TimeSpan.Zero)
			{
				return false;
			}

			_handedOff = true;
			_ = Task.Run(() => AnswerWithAlertAsync(alert, remaining, time), CancellationToken.None);
			return true;
		}

		public override void Release(bool received)
		{
			if (received && _buffer is { } buffer)
			{
				_buffer = null;
				ArrayPool<byte>.Shared.Return(buffer);
			}

			if (!_handedOff)
			{
				socket.Dispose();
			}
		}

		private async Task AnswerWithAlertAsync(FailureAlert alert, TimeSpan remaining, TimeProvider time)
		{
			byte[] buffer = ArrayPool<byte>.Shared.Rent(MaxDatagramSize);
			try
			{
				using CancellationTokenSource deadline = new(remaining, time);
				while (true)
				{
					try
					{
						await socket.ReceiveAsync(buffer, SocketFlags.None, deadline.Token).ConfigureAwait(false);
					}
					catch (SocketException exception) when (UdpSocketErrors.IsTransientOnReceive(exception) && !deadline.IsCancellationRequested)
					{
						continue;
					}

					if (alert.TryResend(time, time.GetTimestamp()))
					{
						await socket.SendAsync(alert.Datagram, SocketFlags.None, deadline.Token).ConfigureAwait(false);
					}
				}
			}
			catch (Exception)
			{
				// Alert retransmission ends at the deadline or on socket failure.
			}
			finally
			{
				ArrayPool<byte>.Shared.Return(buffer);
				socket.Dispose();
			}
		}
	}
}
