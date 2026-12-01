using System.Net.Sockets;

namespace Tls.Engine;

/// <summary>Socket errors that lose one datagram without ending a UDP association (RFC 8085, Section 5.2).</summary>
/// <remarks>
/// DTLS retransmits a lost handshake flight, and DtlsTransport.NetworkErrors reports the error (RFC 6347, Section 4.1.1.1).
/// The connected socket of DtlsTransport.ConnectAsync and the shared socket of DtlsListener use the same list, so both treat a send error the same way.
/// </remarks>
internal static class UdpSocketErrors
{
	/// <summary>Whether the error reports an ICMP message about an earlier datagram, which anyone can forge.</summary>
	/// <remarks>Port unreachable is ConnectionReset on Windows and ConnectionRefused elsewhere.
	/// An expired time to live is NetworkReset on Windows.</remarks>
	public static bool IsIcmpReport(SocketException exception)
	{
		return exception.SocketErrorCode is SocketError.ConnectionReset or SocketError.ConnectionRefused or SocketError.NetworkReset or SocketError.HostUnreachable
			or SocketError.NetworkUnreachable or SocketError.HostDown;
	}

	/// <summary>Whether the error is an ICMP report or a momentary refusal of a send: network down, full buffer, or firewall.</summary>
	/// <remarks>A listener's shared socket survives only ICMP reports and oversized datagrams on receive; other receive errors there name no connection and end the listener.</remarks>
	public static bool IsTransient(SocketException exception)
	{
		return IsIcmpReport(exception) || exception.SocketErrorCode is SocketError.NetworkDown or SocketError.NoBufferSpaceAvailable or SocketError.AccessDenied;
	}

	/// <summary>Whether a receive on the connected socket failed for one datagram only, including a datagram longer than the buffer.</summary>
	public static bool IsTransientOnReceive(SocketException exception)
	{
		return IsTransient(exception) || exception.SocketErrorCode is SocketError.MessageSize;
	}
}
