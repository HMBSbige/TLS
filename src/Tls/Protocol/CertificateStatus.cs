namespace Tls.Protocol;

/// <summary>
/// RFC 6066, Section 8 status_request: the ClientHello's CertificateStatusRequest, and the server's CertificateStatus as a 1.2 handshake message or in a 1.3 CertificateEntry (RFC 9846, Section 4.5.1.1).
/// </summary>
internal static class CertificateStatus
{
	/// <summary>The OCSP status type, the only one RFC 6066 defines.</summary>
	public const byte Ocsp = 1;

	/// <summary>
	/// The longest OCSP response a 1.3 CertificateEntry can carry: 2^16-1 bytes of extensions, less the extension header and the status type and response length (RFC 9846, Section 4.5.1).
	/// </summary>
	public const int MaxResponseLength13 = ushort.MaxValue - (Extension.HeaderSize + 4);

	/// <summary>
	/// The data of a client's status_request for OCSP.
	/// An empty responder_id_list leaves responder selection to the server.
	/// Empty request_extensions omit the nonce so a server can staple a cached response.
	/// </summary>
	//= 6066-8-2 6066-8-3
	public static byte[] EncodeOcspRequest()
	{
		return [Ocsp, 0, 0, 0, 0];
	}

	/// <summary>Whether the data of a ClientHello's status_request asks for an OCSP response.</summary>
	/// <remarks>
	/// Requests of other status types are not read.
	/// The server checks the TLS framing of responder IDs and request extensions and ignores their contents because the application supplies the stapled response.
	/// </remarks>
	/// <exception cref="AlertException">decode_error: the request does not parse.</exception>
	//= 6066-8-2
	public static bool RequestsOcsp(ReadOnlySpan<byte> extensionData)
	{
		BufferReader reader = new(extensionData);
		if (reader.ReadUInt8() is not Ocsp)
		{
			return false;
		}

		BufferReader responders = new(reader.ReadVector16());
		while (!responders.IsEmpty)
		{
			// opaque ResponderID<1..2^16-1>.
			if (responders.ReadVector16().IsEmpty)
			{
				throw AlertException.Decode("An empty ResponderID.");
			}
		}

		reader.ReadVector16();
		reader.EnsureEmpty();
		return true;
	}

	/// <summary>Reads a server's CertificateStatus, the body of a 1.2 message or the data of a 1.3 status_request, and returns its OCSPResponse.</summary>
	/// <remarks>
	/// The response is not checked here; the validator receives it through <see cref="CryptoBase.X509.CertificateValidationContext.StapledOcspResponse" />.
	/// Only the requested OCSP status type has a defined response body.
	/// </remarks>
	/// <returns>The DER OCSPResponse, within <paramref name="data" />.</returns>
	/// <exception cref="AlertException">decode_error for a malformed status, a type other than ocsp, or an empty OCSPResponse&lt;1..2^24-1&gt;.</exception>
	//= 9846-4.5.1.1-1
	public static ReadOnlySpan<byte> ReadOcspResponse(ReadOnlySpan<byte> data)
	{
		BufferReader reader = new(data);
		if (reader.ReadUInt8() is not Ocsp)
		{
			throw AlertException.Decode("The CertificateStatus is not of the ocsp type, the one that the client asked for (RFC 6066, Section 8).");
		}

		ReadOnlySpan<byte> response = reader.ReadVector24();
		reader.EnsureEmpty();
		if (response.IsEmpty)
		{
			throw AlertException.Decode("The CertificateStatus carries an empty OCSPResponse (RFC 6066, Section 8).");
		}

		return response;
	}

	public static byte[] Encode(ReadOnlySpan<byte> ocspResponse)
	{
		BufferWriter writer = new(4 + ocspResponse.Length);
		Write(writer, ocspResponse);
		return writer.ToArray();
	}

	public static void Write(BufferWriter writer, ReadOnlySpan<byte> ocspResponse)
	{
		writer.WriteUInt8(Ocsp);
		writer.WriteVector24(ocspResponse);
	}
}
