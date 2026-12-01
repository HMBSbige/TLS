using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;

namespace Tls.Engine;

internal static class SocketAddresses
{
	/// <summary>Copies an address that a receive loop is about to reuse.</summary>
	public static SocketAddress Clone(SocketAddress address)
	{
		SocketAddress copy = new(address.Family, address.Size);
		GetBytes(address).CopyTo(copy.Buffer.Span);
		return copy;
	}

	/// <summary>The bytes that cookies are bound to.</summary>
	/// <remarks>A cookie from VerifyClientHello verifies in a session only if both read the address through this method.</remarks>
	public static ReadOnlySpan<byte> GetBytes(SocketAddress address)
	{
		return address.Buffer.Span.Slice(0, address.Size);
	}

	/// <summary>
	/// Whether a peer can send from <paramref name="address" /> and receive there: not from port 0, nor from an unspecified, multicast or limited broadcast address, which only an injected datagram names and to which a send fails or reaches others.
	/// </summary>
	/// <remarks>Reads the native socket address: the port at offset 2, the IPv4 address at 4, and the IPv6 address at 8.</remarks>
	public static bool CanBePeer(SocketAddress address)
	{
		ReadOnlySpan<byte> bytes = GetBytes(address);
		return address.Family switch
		{
			AddressFamily.InterNetwork when bytes.Length >= 8 => BinaryPrimitives.ReadUInt16BigEndian(bytes.Slice(2)) is not 0 && CanBePeerV4(bytes.Slice(4, 4)),
			AddressFamily.InterNetworkV6 when bytes.Length >= 24 => BinaryPrimitives.ReadUInt16BigEndian(bytes.Slice(2)) is not 0 && CanBePeerV6(bytes.Slice(8, 16)),
			_ => true
		};

		static bool CanBePeerV6(ReadOnlySpan<byte> ip)
		{
			// An IPv4 address mapped into IPv6, as a dual-mode socket reports one.
			if (ip.Slice(0, 10).IndexOfAnyExcept((byte)0) < 0 && ip[10] is 0xFF && ip[11] is 0xFF)
			{
				return CanBePeerV4(ip.Slice(12));
			}

			// Unspecified (::) and multicast (ff00::/8).
			return ip.IndexOfAnyExcept((byte)0) >= 0 && ip[0] is not 0xFF;
		}

		static bool CanBePeerV4(ReadOnlySpan<byte> ipv4)
		{
			// Unspecified (0.0.0.0), multicast (224.0.0.0/4) and the limited broadcast (255.255.255.255).
			return ipv4.IndexOfAnyExcept((byte)0) >= 0 && ipv4[0] is < 224 or > 239 && ipv4.IndexOfAnyExcept((byte)0xFF) >= 0;
		}
	}

	public static IPEndPoint ToEndPoint(SocketAddress address)
	{
		IPEndPoint template = address.Family is AddressFamily.InterNetworkV6 ? new IPEndPoint(IPAddress.IPv6Any, 0) : new IPEndPoint(IPAddress.Any, 0);
		return (IPEndPoint)template.Create(address);
	}
}
