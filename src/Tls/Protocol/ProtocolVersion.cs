namespace Tls.Protocol;

internal static class ProtocolVersion
{
	public const ushort Dtls10 = 0xfeff;
	public const ushort Dtls12 = 0xfefd;
	//= 9147-5.3-C1
	public const ushort Dtls13 = 0xfefc;

	/// <summary>SSL 3.0, the lowest version a TLS ClientHello names.</summary>
	public const ushort Ssl30 = 0x0300;

	/// <summary>TLS 1.0, the legacy_record_version of an initial ClientHello (RFC 9846, Section 5.1).</summary>
	public const ushort Tls10 = 0x0301;

	public const ushort Tls12 = 0x0303;
	public const ushort Tls13 = 0x0304;

	/// <summary>The 1.2 wire version, also the legacy_version of 1.3 hellos (RFC 9846, Section 4.2.2; RFC 9147, Section 5.3).</summary>
	//= 8996-4-3 8996-4-4
	public static ushort Version12(bool stream)
	{
		return stream ? Tls12 : Dtls12;
	}

	/// <summary>The 1.3 wire version, as supported_versions carries it.</summary>
	public static ushort Version13(bool stream)
	{
		return stream ? Tls13 : Dtls13;
	}

	/// <summary>The DTLS wire version of a protocol, also used to store the version of either protocol.</summary>
	public static ushort ToWire(Versions protocol)
	{
		return protocol switch
		{
			Versions.V12 => Dtls12,
			Versions.V13 => Dtls13,
			_ => throw new ArgumentOutOfRangeException(nameof(protocol))
		};
	}

	/// <summary>Maps a DTLS wire version to its protocol, or to <see cref="Versions.None" /> otherwise.</summary>
	public static Versions FromWire(ushort version)
	{
		return version switch
		{
			Dtls12 => Versions.V12,
			Dtls13 => Versions.V13,
			_ => Versions.None
		};
	}
}
