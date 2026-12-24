namespace Tls.Protocol;

internal static class HelloVerifyRequest
{
	/// <summary>The longest cookie: opaque cookie&lt;0..2^8-1&gt; (RFC 6347, Section 4.2.1).</summary>
	public const int MaxCookieLength = byte.MaxValue;

	/// <summary>RFC 6347, Section 4.2.1: servers SHOULD send DTLS 1.0 regardless of the version to be negotiated.</summary>
	//= 6347-4.2.1-3 6347-4.2.1-8
	public static byte[] Encode(ReadOnlySpan<byte> cookie)
	{
		BufferWriter writer = new(3 + cookie.Length);
		writer.WriteUInt16(ProtocolVersion.Dtls10);
		writer.WriteVector8(cookie);
		return writer.ToArray();
	}

	/// <summary>Reads the cookie, which may be empty.</summary>
	//= 6347-4.2.1-2 6347-4.2.1-4 6347-4.2.1-9
	public static byte[] ParseCookie(ReadOnlySpan<byte> body)
	{
		BufferReader reader = new(body);
		ushort version = reader.ReadUInt16();
		if (version is not (ProtocolVersion.Dtls10 or ProtocolVersion.Dtls12))
		{
			throw AlertException.IllegalParameter("Unexpected HelloVerifyRequest version.");
		}

		byte[] cookie = reader.ReadVector8().ToArray();
		reader.EnsureEmpty();
		return cookie;
	}
}
