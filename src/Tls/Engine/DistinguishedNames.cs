using System.Formats.Asn1;

namespace Tls.Engine;

/// <summary>Checks the distinguished names that CertificateRequests list (RFC 9846, Section 4.3.4; RFC 5246, Section 7.4.4).</summary>
internal static class DistinguishedNames
{
	/// <summary>
	/// Whether <paramref name="source" /> is exactly one DER Name (RFC 5280, Section 4.1.2.4): a SEQUENCE OF RelativeDistinguishedName, each a nonempty SET OF SEQUENCE { type OBJECT IDENTIFIER, value ANY }.
	/// </summary>
	/// <remarks>
	/// Values are not checked beyond being one DER element, matching what CryptoBase.X509 accepts, so the <c>Certificate.Subject</c> of any decoded certificate passes.
	/// </remarks>
	//= 9846-4.3.4-3
	public static bool IsDerName(ReadOnlySpan<byte> source)
	{
		try
		{
			AsnDecoder.ReadSequence(source, AsnEncodingRules.DER, out int offset, out int length, out int consumed);
			if (consumed != source.Length)
			{
				return false;
			}

			ReadOnlySpan<byte> name = source.Slice(offset, length);
			while (!name.IsEmpty)
			{
				AsnDecoder.ReadSetOf(name, AsnEncodingRules.DER, out offset, out length, out consumed);
				ReadOnlySpan<byte> relativeName = name.Slice(offset, length);
				name = name.Slice(consumed);
				if (relativeName.IsEmpty)
				{
					return false;
				}

				while (!relativeName.IsEmpty)
				{
					AsnDecoder.ReadSequence(relativeName, AsnEncodingRules.DER, out offset, out length, out consumed);
					ReadOnlySpan<byte> attribute = relativeName.Slice(offset, length);
					relativeName = relativeName.Slice(consumed);
					_ = AsnDecoder.ReadObjectIdentifier(attribute, AsnEncodingRules.DER, out consumed);
					attribute = attribute.Slice(consumed);
					AsnDecoder.ReadEncodedValue(attribute, AsnEncodingRules.DER, out _, out _, out consumed);
					if (consumed != attribute.Length)
					{
						return false;
					}
				}
			}

			return true;
		}
		catch (AsnContentException)
		{
			return false;
		}
	}
}
