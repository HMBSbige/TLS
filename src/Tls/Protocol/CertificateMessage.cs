using CryptoBase.X509;

namespace Tls.Protocol;

/// <summary>The Certificate message in its 1.2 (RFC 5246, Section 7.4.2) and 1.3 (RFC 9846, Section 4.5.1) forms.</summary>
internal static class CertificateMessage
{
	public static byte[] Encode12(IReadOnlyList<byte[]> chain)
	{
		BufferWriter writer = new(1024);
		int list = writer.BeginVector(3);
		foreach (byte[] certificate in chain)
		{
			writer.WriteVector24(certificate);
		}

		writer.EndVector(list, 3);
		return writer.ToArray();
	}

	/// <summary>
	/// An upper bound on the length of a Certificate carrying <paramref name="chain" />: the 1.3 form with a 255-byte certificate_request_context, as a post-handshake request may set, and maximal leaf extensions, as a stapled OCSP response and signed certificate timestamps may need (RFC 9846, Section 4.5.1).
	/// </summary>
	public static long GetLongestLength(IReadOnlyList<byte[]> chain)
	{
		// certificate_request_context<0..2^8-1>, the length of certificate_list<0..2^24-1>, and the leaf's extensions<0..2^16-1>.
		long length = 1 + byte.MaxValue + 3 + ushort.MaxValue;
		foreach (byte[] certificate in chain)
		{
			// cert_data<1..2^24-1> and the entry's extensions length.
			length += 3 + certificate.Length + 2;
		}

		return length;
	}

	public static List<byte[]> Parse12(ReadOnlySpan<byte> body)
	{
		BufferReader list = new(BufferReader.ParseVector(body, 3));
		List<byte[]> chain = [];
		while (!list.IsEmpty)
		{
			chain.Add(ReadCertificate(ref list));
		}

		return chain;
	}

	/// <param name="context">The certificate_request_context of the CertificateRequest that the message answers; empty for a server's.</param>
	/// <param name="chain">The DER certificate chain in leaf-first order, a single DER SubjectPublicKeyInfo, or an empty list for a client without a credential.</param>
	/// <param name="leaf">The extensions of the first entry; ignored for an empty list.</param>
	//= 9846-4.3-5 9846-4.5.1-6 9846-4.5.1-7 9846-4.5.1-8 9846-4.5.1.1-1 9846-4.5.1.1-3 9846-4.5.1.1-7
	//= draft-ietf-tls-trust-anchor-ids-08-5.1-2 draft-ietf-tls-trust-anchor-ids-08-5.1-3
	public static byte[] Encode13(ReadOnlySpan<byte> context, IReadOnlyList<byte[]> chain, LeafExtensions leaf = default)
	{
		BufferWriter writer = new(1024 + (leaf.OcspResponse?.Length ?? 0) + (leaf.TimestampList?.Length ?? 0));
		writer.WriteVector8(context);
		int list = writer.BeginVector(3);
		for (int i = 0; i < chain.Count; ++i)
		{
			writer.WriteVector24(chain[i]);
			int extensions = writer.BeginVector(2);
			if (i is 0)
			{
				WriteExtensions(writer, leaf);
			}

			writer.EndVector(extensions, 2);
		}

		writer.EndVector(list, 3);
		return writer.ToArray();
	}

	private static void WriteExtensions(BufferWriter writer, LeafExtensions leaf)
	{
		if (leaf.OcspResponse is { } ocspResponse)
		{
			writer.WriteUInt16((ushort)ExtensionType.StatusRequest);
			int status = writer.BeginVector(2);
			CertificateStatus.Write(writer, ocspResponse);
			writer.EndVector(status, 2);
		}

		if (leaf.TimestampList is { } timestampList)
		{
			writer.WriteUInt16((ushort)ExtensionType.SignedCertificateTimestamp);
			writer.WriteVector16(timestampList);
		}

		if (leaf.MatchesTrustAnchors)
		{
			writer.WriteUInt16((ushort)ExtensionType.TrustAnchors);
			writer.WriteVector16([]);
		}
	}

	/// <returns>The request context, the encoded certificate entries in wire order, and the extensions of the first, whose SignedCertificateTimestampList decodes.</returns>
	/// <remarks>
	/// <paramref name="requested" /> holds the extensions that the entries may answer (RFC 9846, Section 4.5.1): the ClientHello's for a server's Certificate, the CertificateRequest's for a client's.
	/// status_request, signed_certificate_timestamp and trust_anchors are the only extensions that a request can make acceptable in an entry.
	/// The first two of a later entry are read and dropped, as they serve the leaf alone: the validator takes only the leaf's response (<see cref="CertificateValidationContext.StapledOcspResponse" />), and the timestamps that count are those of the end-entity certificate (RFC 6962, Section 3.3).
	/// trust_anchors speaks for the whole path, so only the first entry may hold it (draft-ietf-tls-trust-anchor-ids-08, Section 5.1).
	/// </remarks>
	//= 8701-3.1-15 8701-4.1-5 8701-4.1-6 9846-4.3-6 9846-4.5.1-6 9846-4.5.1.1-1
	//= draft-ietf-tls-trust-anchor-ids-08-5.1-2 draft-ietf-tls-trust-anchor-ids-08-5.1-3
	public static (byte[] Context, List<byte[]> Chain, LeafExtensions Leaf) Parse13(ReadOnlySpan<byte> body, IReadOnlyList<Extension> requested)
	{
		BufferReader reader = new(body);
		byte[] context = reader.ReadVector8().ToArray();
		BufferReader list = new(reader.ReadVector24());
		reader.EnsureEmpty();
		List<byte[]> chain = [];
		LeafExtensions leaf = default;
		while (!list.IsEmpty)
		{
			chain.Add(ReadCertificate(ref list));
			foreach (Extension extension in Extension.ParseList(list.ReadVector16()))
			{
				ExtensionRules.CheckAnswer(extension, ExtensionContext.Certificate, requested);
				switch ((ExtensionType)extension.Type)
				{
					case ExtensionType.StatusRequest:
						ReadOnlySpan<byte> response = CertificateStatus.ReadOcspResponse(extension.Data);
						if (chain.Count is 1)
						{
							leaf = leaf with { OcspResponse = response.ToArray() };
						}

						break;
					case ExtensionType.SignedCertificateTimestamp:
						_ = SignedCertificateTimestampList.Read(extension.Data);
						if (chain.Count is 1)
						{
							leaf = leaf with { TimestampList = extension.Data };
						}

						break;
					case ExtensionType.TrustAnchors:
						leaf = chain.Count is 1 ? leaf with { MatchesTrustAnchors = true } : throw new AlertException(TlsAlertDescription.UnsupportedExtension, "trust_anchors is in a CertificateEntry other than the first.");
						break;
				}
			}
		}

		return (context, chain, leaf);
	}

	private static byte[] ReadCertificate(ref BufferReader reader)
	{
		ReadOnlySpan<byte> certificate = reader.ReadVector24();
		if (certificate.Length is 0)
		{
			throw AlertException.Decode("Empty certificate.");
		}

		return certificate.ToArray();
	}
}
