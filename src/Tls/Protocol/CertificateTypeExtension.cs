using System.Runtime.InteropServices;

namespace Tls.Protocol;

/// <summary>The client_certificate_type and server_certificate_type extensions (RFC 7250, Section 3), and the 1.2 raw public key Certificate body.</summary>
internal static class CertificateTypeExtension
{
	/// <summary>Writes a ClientHello's certificate types, in preference order.</summary>
	//= 7250-C1 9846-4.5.1-15
	public static byte[] WriteList(IEnumerable<TlsCertificateType> types)
	{
		return ExtensionCodec.WriteByteList([.. types.Select(static type => (byte)type)]);
	}

	/// <summary>Reads a ClientHello's certificate type list, unknown values included.</summary>
	/// <exception cref="AlertException">decode_error for a missing or inconsistent length prefix or an empty list.</exception>
	//= 7250-C1 9846-4.5.1-15
	public static ReadOnlySpan<TlsCertificateType> ParseList(ReadOnlySpan<byte> data)
	{
		return MemoryMarshal.Cast<byte, TlsCertificateType>(ExtensionCodec.ParseByteList(data));
	}

	//= 7250-C1 9846-4.5.1-15
	public static byte[] Write(TlsCertificateType type)
	{
		return [(byte)type];
	}

	/// <exception cref="AlertException">decode_error: the answer is not one byte.</exception>
	//= 7250-C1 9846-4.5.1-15
	public static byte Parse(ReadOnlySpan<byte> data)
	{
		return data is [var type] ? type : throw AlertException.Decode("A certificate type answer holds one byte.");
	}

	/// <summary>Encodes a single uint24-length-prefixed SubjectPublicKeyInfo in a 1.2 raw public key Certificate (RFC 7250, Section 3).</summary>
	/// <param name="subjectPublicKeyInfo">The DER SubjectPublicKeyInfo, or empty when the client declines authentication, which the format, despite its &lt;1..2^24-1&gt; bound, has no other way to express.</param>
	public static byte[] EncodeRawPublicKey12(ReadOnlySpan<byte> subjectPublicKeyInfo)
	{
		return BufferWriter.EncodeVector(subjectPublicKeyInfo, 3);
	}

	/// <returns>The SubjectPublicKeyInfo in a list of one, or an empty list when the client declined.</returns>
	public static List<byte[]> ParseRawPublicKey12(ReadOnlySpan<byte> body)
	{
		ReadOnlySpan<byte> subjectPublicKeyInfo = BufferReader.ParseVector(body, 3);
		return subjectPublicKeyInfo.IsEmpty ? [] : [subjectPublicKeyInfo.ToArray()];
	}
}
