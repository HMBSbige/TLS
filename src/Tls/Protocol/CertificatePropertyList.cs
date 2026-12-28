using CryptoBase.X509;

namespace Tls.Protocol;

/// <summary>The properties of a certification path that the library reads from a CertificatePropertyList (draft-ietf-tls-trust-anchor-ids-08, Section 7).</summary>
//= draft-ietf-tls-trust-anchor-ids-08-7-1
internal sealed record CertificatePropertyList(TrustAnchorId? TrustAnchorId, IReadOnlyList<TrustAnchorIdPattern>? TrustAnchorGroups)
{
	/// <summary>The label of the PEM block that holds the structure (Section 7.3).</summary>
	//= draft-ietf-tls-trust-anchor-ids-08-7.3-C1
	public const string PemLabel = "CERTIFICATE PROPERTIES";

	private enum PropertyType : ushort
	{
		TrustAnchorId = 0,
		TrustAnchorGroups = 1
	}

	/// <exception cref="AlertException">decode_error: the structure, an ID or a pattern does not decode, or the types are not in ascending order, each once.</exception>
	//= draft-ietf-tls-trust-anchor-ids-08-7-2 draft-ietf-tls-trust-anchor-ids-08-7-3 draft-ietf-tls-trust-anchor-ids-08-7-6
	//= draft-ietf-tls-trust-anchor-ids-08-7-7 draft-ietf-tls-trust-anchor-ids-08-7.1-C1 draft-ietf-tls-trust-anchor-ids-08-7.2-C1
	public static CertificatePropertyList Parse(ReadOnlySpan<byte> data)
	{
		BufferReader list = new(BufferReader.ParseVector(data));
		TrustAnchorId? id = null;
		List<TrustAnchorIdPattern>? groups = null;
		int previous = -1;
		while (!list.IsEmpty)
		{
			ushort type = list.ReadUInt16();
			if (type <= previous)
			{
				throw AlertException.Decode("The certificate properties are not in ascending order of type, each once.");
			}

			previous = type;
			ReadOnlySpan<byte> property = list.ReadVector16();
			switch ((PropertyType)type)
			{
				case PropertyType.TrustAnchorId:
					id = ExtensionCodec.DecodeTrustAnchorId(property);
					break;
				case PropertyType.TrustAnchorGroups:
					groups = ParsePatterns(property);
					break;
			}
		}

		return new CertificatePropertyList(id, groups);
	}

	/// <summary>Reads a TrustAnchorIDPatternList&lt;1..2^16-1&gt; (Section 7.2).</summary>
	//= draft-ietf-tls-trust-anchor-ids-08-5.3.1-1
	private static List<TrustAnchorIdPattern> ParsePatterns(ReadOnlySpan<byte> data)
	{
		BufferReader list = new(BufferReader.ParseVector(data));
		if (list.IsEmpty)
		{
			throw AlertException.Decode("Empty list of trust anchor ID patterns.");
		}

		List<TrustAnchorIdPattern> patterns = [];
		while (!list.IsEmpty)
		{
			ReadOnlySpan<byte> pattern = list.ReadVector8();
			try
			{
				patterns.Add(TrustAnchorIdPattern.Decode(pattern));
			}
			catch (ArgumentException)
			{
				throw AlertException.Decode("A trust anchor ID pattern does not decode.");
			}
		}

		return patterns;
	}
}
