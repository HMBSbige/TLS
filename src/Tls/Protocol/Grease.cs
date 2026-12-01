//= 8701-3.1-1
using System.Net.Security;
using System.Security.Cryptography;

namespace Tls.Protocol;

/// <summary>The GREASE values (RFC 8701) of one handshake.</summary>
/// <remarks>
/// A per-handshake random seed picks the values, so peers cannot come to rely on any of them (RFC 8701, Section 5).
/// Both ClientHellos reuse the same GREASE values across a HelloRetryRequest (RFC 9846, Section 4.2.2).
/// </remarks>
internal sealed class Grease
{
	//= 8701-5-1
	private readonly byte[] _seed = RandomNumberGenerator.GetBytes(8);

	//= 8701-3.1-2
	public ushort CipherSuite => Value(0);

	/// <summary>The group for supported_groups and, in 1.3, its key share.</summary>
	//= 8701-3.1-4
	public ushort Group => Value(1);

	/// <summary>The type of the empty first extension.</summary>
	//= 8701-3.1-3 8701-5-2
	public ushort FirstExtension => Value(2);

	/// <summary>The type of the GREASE extension with a one-byte payload.</summary>
	/// <remarks>It differs from <see cref="FirstExtension" />, as an extension block may not repeat a type (RFC 8701, Section 5; RFC 9846, Section 4.3).</remarks>
	//= 8701-3.1-3 8701-5-2 9846-4.3-10
	public ushort SecondExtension => Value(3) == FirstExtension ? (ushort)(Value(3) ^ 0x1010) : Value(3);

	//= 8701-3.1-8
	public ushort Version => Value(4);

	/// <summary>The scheme for signature_algorithms and signature_algorithms_cert.</summary>
	//= 8701-3.1-7
	public ushort SignatureScheme => Value(5);

	/// <summary>One of the eight PskKeyExchangeMode values of RFC 8701, Section 2: 0x0B plus a multiple of 0x1F.</summary>
	//= 8701-3.1-9
	public byte PskKeyExchangeMode => (byte)(0x0B + 0x1F * (_seed[6] & 7));

	//= 8701-3.1-10
	public SslApplicationProtocol ApplicationProtocol => new([(byte)Value(7), (byte)Value(7)]);

	/// <summary>Whether a 16-bit code point is one of the sixteen GREASE values 0x0A0A to 0xFAFA.</summary>
	public static bool IsReserved(ushort value)
	{
		return (value & 0x0F0F) is 0x0A0A && value >> 8 == (value & 0xFF);
	}

	/// <summary>Whether an ALPN protocol name is one of the sixteen GREASE identifiers {0x0A,0x0A} to {0xFA,0xFA}.</summary>
	public static bool IsReserved(ReadOnlySpan<byte> applicationProtocol)
	{
		return applicationProtocol is [var first, var second] && IsReserved((ushort)(first << 8 | second));
	}

	/// <summary>The 0x?A?A value that seed byte <paramref name="index" /> picks.</summary>
	//= 8701-5-1
	private ushort Value(int index)
	{
		int value = (_seed[index] & 0xF0) | 0x0A;
		return (ushort)(value << 8 | value);
	}
}
