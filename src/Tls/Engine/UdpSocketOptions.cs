using System.Net;
using System.Net.Sockets;

namespace Tls.Engine;

/// <summary>UDP socket options for DTLS path MTU handling and ICMP errors (RFC 9147, Section 4.4).</summary>
internal static class UdpSocketOptions
{
	/// <summary>Windows reports ICMP port unreachable as a reset on the next receive unless SIO_UDP_CONNRESET is off.</summary>
	private const int SioUdpConnectionReset = unchecked((int)0x9800000C);

	private const int IPProtocolIP = 0;
	private const int IPProtocolIPv6 = 41;

	/// <summary>IPV6_DONTFRAG of Linux and macOS, which .NET does not map from <see cref="SocketOptionName.DontFragment" /> at the IPv6 level.</summary>
	private const int IPv6DontFragment = 62;

	/// <summary>Turns off ICMP port unreachable reports on Windows, for a shared socket where a report names no peer.</summary>
	public static void DisableConnectionReset(Socket socket)
	{
		if (OperatingSystem.IsWindows())
		{
			socket.IOControl(SioUdpConnectionReset, [0, 0, 0, 0], null);
		}
	}

	/// <summary>Sets the DF bit on IPv4 and prohibits local fragmentation on IPv6, where the system allows it.</summary>
	/// <remarks>
	/// .NET maps IPV6_DONTFRAG only on Windows, so Linux and macOS set it raw.
	/// A dual-mode socket sets the IPv4 option only on Windows and Linux.
	/// macOS rejects IPv4-level options on an IPv6 socket with EINVAL, so a dual-mode socket there, and on other systems, keeps the default for its IPv4 traffic.
	/// </remarks>
	//= 6347-4.1.1.1-8 9147-4.4-10
	public static void SetDontFragment(Socket socket)
	{
		if (socket.AddressFamily is AddressFamily.InterNetwork || socket is { AddressFamily: AddressFamily.InterNetworkV6, DualMode: true } && (OperatingSystem.IsWindows() || OperatingSystem.IsLinux()))
		{
			socket.DontFragment = true;
		}

		if (socket.AddressFamily is AddressFamily.InterNetworkV6)
		{
			if (OperatingSystem.IsWindows())
			{
				socket.SetSocketOption(SocketOptionLevel.IPv6, SocketOptionName.DontFragment, true);
			}
			else if (OperatingSystem.IsLinux() || OperatingSystem.IsMacOS())
			{
				socket.SetRawSocketOption(IPProtocolIPv6, IPv6DontFragment, BitConverter.GetBytes(1));
			}
		}
	}

	/// <summary>
	/// Reads the system's path MTU estimate for a connected socket's peer (IP_MTU or IPV6_MTU, Windows and Linux only).
	/// <paramref name="pathMtu" /> receives the largest IP packet, headers included.
	/// </summary>
	//= 6347-4.1.1.1-2 9147-4.4-2
	public static bool TryGetPathMtu(Socket socket, EndPoint? peer, out int pathMtu)
	{
		pathMtu = 0;
		(int ipMtu, int ipv6Mtu) = OperatingSystem.IsWindows() ? (73, 72) : OperatingSystem.IsLinux() ? (14, 24) : (0, 0);
		if (ipMtu is 0)
		{
			return false;
		}

		// A dual-mode socket reaches an IPv4 peer over IPv4.
		bool ipv4 = socket.AddressFamily is AddressFamily.InterNetwork || peer is IPEndPoint { Address.IsIPv4MappedToIPv6: true };
		Span<byte> value = stackalloc byte[4];
		try
		{
			if (socket.GetRawSocketOption(ipv4 ? IPProtocolIP : IPProtocolIPv6, ipv4 ? ipMtu : ipv6Mtu, value) is not 4)
			{
				return false;
			}
		}
		catch (SocketException)
		{
			// A Windows version without the option, or a socket that is not connected.
			return false;
		}

		pathMtu = BitConverter.ToInt32(value);
		return pathMtu > 0;
	}

	/// <summary>Reads the path MTU to an address through a short-lived connected socket, because a shared socket has no single peer.</summary>
	/// <remarks>The IP layer keeps its estimate per destination, so the probe sees what the shared socket's datagrams established.</remarks>
	//= 6347-4.1.1.1-2 9147-4.4-2
	public static bool TryGetPathMtu(Socket shared, SocketAddress peer, out int pathMtu)
	{
		using Socket probe = new(shared.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
		if (shared is { AddressFamily: AddressFamily.InterNetworkV6, DualMode: true })
		{
			probe.DualMode = true;
		}

		EndPoint destination = SocketAddresses.ToEndPoint(peer);
		try
		{
			probe.Connect(destination);
		}
		catch (SocketException)
		{
			pathMtu = 0;
			return false;
		}

		return TryGetPathMtu(probe, destination, out pathMtu);
	}
}
