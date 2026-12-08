using CryptoBase.X509;

namespace Tls.Protocol;

/// <summary>
/// RFC 6962, Section 3.3: the SignedCertificateTimestampList of signed_certificate_timestamp, which a server sends in a 1.2 ServerHello (Section 3.3.1) or in the CertificateEntry of its leaf in 1.3 (RFC 9846, Section 4.5.1.1), and which a ClientHello asks for with empty extension_data.
/// </summary>
internal static class SignedCertificateTimestampList
{
	/// <summary>The longest list one extension carries: 2^16-1 bytes of extensions, less the extension header (RFC 9846, Section 4.5.1).</summary>
	public const int MaxLength = ushort.MaxValue - Extension.HeaderSize;

	/// <summary>Reads the list of a server's signed_certificate_timestamp.</summary>
	/// <remarks>CryptoBase decodes each timestamp of version 1 and leaves out those of a version that it does not know, which clients skip (RFC 6962, Section 3.3).</remarks>
	/// <returns>The timestamps of version 1, in the order of the list.</returns>
	/// <exception cref="AlertException">decode_error for a list that is empty or has data after it, an empty SerializedSCT, or a timestamp of version 1 that does not decode.</exception>
	//= 6962-3.3-1 6962-3.3-C1
	public static IReadOnlyList<SignedCertificateTimestamp> Read(ReadOnlySpan<byte> data)
	{
		try
		{
			return SignedCertificateTimestamp.DecodeList(data);
		}
		catch (ArgumentException)
		{
			throw AlertException.Decode("The signed_certificate_timestamp extension does not hold a SignedCertificateTimestampList with a timestamp at least (RFC 6962, Section 3.3).");
		}
	}
}
