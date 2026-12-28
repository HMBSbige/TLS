namespace Tls.Protocol;

/// <summary>The handshake messages that carry extensions.</summary>
[Flags]
internal enum ExtensionContext
{
	ClientHello = 1,
	ServerHello12 = 2,
	ServerHello13 = 4,
	HelloRetryRequest = 8,
	EncryptedExtensions = 16,
	CertificateRequest = 32,
	Certificate = 64,
	NewSessionTicket = 128
}

/// <summary>Where the extensions this implementation knows may appear (RFC 9846, Section 4.3; RFC 5246, Section 7.4.1.4; RFC 9146).</summary>
internal static class ExtensionRules
{
	/// <summary>Throws illegal_parameter for a known extension in a message that cannot carry it (RFC 9846, Section 4.3); unknown ones pass.</summary>
	//= 8701-3.2-1 8701-4.2-1 9846-4.3-7 9846-4.4.1-3 9846-4.4.2-7 9846-9.3-6
	public static void CheckContext(Extension extension, ExtensionContext context)
	{
		if (AllowedIn((ExtensionType)extension.Type) is not 0 and var allowed && (allowed & context) is 0)
		{
			throw AlertException.IllegalParameter($"Extension {extension.Type} is not allowed in this message.");
		}
	}

	/// <remarks>
	/// A known extension in the wrong message is an illegal_parameter.
	/// An unrequested one is an unsupported_extension, except a HelloRetryRequest cookie (RFC 9846, Section 4.3).
	/// One that is both is an illegal_parameter in 1.3, but an unsupported_extension in a 1.2 ServerHello, for which RFC 5246, Section 7.4.1.4 names no other alert.
	/// An unknown type counts as unrequested even if it echoes a GREASE extension (RFC 8701, Section 3.1).
	/// A non-empty answer where an empty one is required is a decode_error.
	/// </remarks>
	//= 5246-7.4.1.4-2 6066-3-11 8701-3.1-11 8701-3.1-14 8701-3.1-15 9846-4.3-6 9846-4.4.1-2 9847-D2 9847-D3
	public static void CheckAnswer(Extension extension, ExtensionContext context, IReadOnlyList<Extension> requested)
	{
		ExtensionType type = (ExtensionType)extension.Type;
		bool answers = (AllowedIn(type) is not 0 && Extension.Find(requested, type) is not null) || (context is ExtensionContext.HelloRetryRequest && type is ExtensionType.Cookie);
		if (answers || context is not ExtensionContext.ServerHello12)
		{
			CheckContext(extension, context);
		}

		if (!answers)
		{
			throw new AlertException(TlsAlertDescription.UnsupportedExtension, $"Extension {extension.Type} answers no request.");
		}

		if (extension.Data.Length is not 0 && IsEmptyAnswer(type, context))
		{
			throw AlertException.Decode($"Extension {extension.Type} must be empty in an answer.");
		}
	}

	/// <summary>
	/// Whether an answer to the extension must carry no data (RFC 6066, RFC 7627, RFC 5077, RFC 9853).
	/// status_request must be empty only in a 1.2 ServerHello, as a 1.3 CertificateEntry carries the OCSP response in it (RFC 6066, Section 8; RFC 9846, Section 4.5.1.1).
	/// trust_anchors must be empty only in a Certificate, as EncryptedExtensions carry a list in it (draft-ietf-tls-trust-anchor-ids-08, Section 5.1).
	/// </summary>
	//= 6066-3-11 6066-8-6 draft-ietf-tls-trust-anchor-ids-08-5.1-2
	private static bool IsEmptyAnswer(ExtensionType type, ExtensionContext context)
	{
		return type is ExtensionType.ServerName or ExtensionType.ExtendedMasterSecret or ExtensionType.SessionTicket or ExtensionType.ReturnRoutabilityCheck
			|| (type is ExtensionType.StatusRequest && context is ExtensionContext.ServerHello12)
			|| (type is ExtensionType.TrustAnchors && context is ExtensionContext.Certificate);
	}

	//= 5246-7.4.1.4.1-6 7250-C2 7301-3.1-6 8879-3-1 9846-4.3-7 9846-4.3.7-C1 draft-ietf-tls-trust-anchor-ids-08-12.1-C1
	private static ExtensionContext AllowedIn(ExtensionType type)
	{
		return type switch
		{
			// RFC 9846, Table 1: a CertificateRequest may carry server_name too (RFC 9261).
			ExtensionType.ServerName => ExtensionContext.ClientHello | ExtensionContext.ServerHello12 | ExtensionContext.EncryptedExtensions | ExtensionContext.CertificateRequest,
			ExtensionType.UseSrtp or ExtensionType.ApplicationLayerProtocolNegotiation => ExtensionContext.ClientHello | ExtensionContext.ServerHello12 | ExtensionContext.EncryptedExtensions,
			// RFC 9846, Section 4.3.7 lets only a 1.3 server send it, and RFC 8422, Section 5.2 defines no answer in the 1.2 ServerHello.
			ExtensionType.SupportedGroups => ExtensionContext.ClientHello | ExtensionContext.EncryptedExtensions,
			// RFC 8449, Section 7 and RFC 9846, Table 1 place record_size_limit in 1.3 EncryptedExtensions.
			// RFC 8446, Section 4.2 places max_fragment_length there too, although RFC 9846 does not list it.
			ExtensionType.MaxFragmentLength or ExtensionType.RecordSizeLimit => ExtensionContext.ClientHello | ExtensionContext.ServerHello12 | ExtensionContext.EncryptedExtensions,
			// In a 1.2 ServerHello, an empty answer (RFC 6066, Section 8) or the list (RFC 6962, Section 3.3.1); "CH, CR, CT" in 1.3, by RFC 9846, Table 1 for status_request and RFC 8446, Section 4.2 for signed_certificate_timestamp, whose row RFC 9846 gives to transparency_info.
			ExtensionType.StatusRequest or ExtensionType.SignedCertificateTimestamp => ExtensionContext.ClientHello | ExtensionContext.ServerHello12 | ExtensionContext.CertificateRequest | ExtensionContext.Certificate,
			// RFC 7250, Section 4; RFC 9846, Table 1.
			ExtensionType.ClientCertificateType or ExtensionType.ServerCertificateType => ExtensionContext.ClientHello | ExtensionContext.ServerHello12 | ExtensionContext.EncryptedExtensions,
			ExtensionType.EcPointFormats or ExtensionType.ExtendedMasterSecret or ExtensionType.SessionTicket or ExtensionType.RenegotiationInfo
				=> ExtensionContext.ClientHello | ExtensionContext.ServerHello12,
			ExtensionType.SignatureAlgorithms or ExtensionType.SignatureAlgorithmsCert or ExtensionType.CertificateAuthorities => ExtensionContext.ClientHello | ExtensionContext.CertificateRequest,
			ExtensionType.PreSharedKey => ExtensionContext.ClientHello | ExtensionContext.ServerHello13,
			ExtensionType.SupportedVersions or ExtensionType.KeyShare => ExtensionContext.ClientHello | ExtensionContext.ServerHello13 | ExtensionContext.HelloRetryRequest,
			ExtensionType.Cookie => ExtensionContext.ClientHello | ExtensionContext.HelloRetryRequest,
			// RFC 9846, Table 1 and RFC 9849, Section 11.1: "CH".
			// ech_outer_extensions is valid only in an EncodedClientHelloInner, where decoding the inner ClientHello replaces it.
			ExtensionType.PskKeyExchangeModes or ExtensionType.PostHandshakeAuth or ExtensionType.Padding or ExtensionType.EchOuterExtensions => ExtensionContext.ClientHello,
			// The client tolerates an echoed compress_certificate in a 1.2 ServerHello and ignores it (RFC 8879, Section 3).
			ExtensionType.CompressCertificate => ExtensionContext.ClientHello | ExtensionContext.ServerHello12 | ExtensionContext.CertificateRequest,
			ExtensionType.ConnectionId or ExtensionType.ReturnRoutabilityCheck => ExtensionContext.ClientHello | ExtensionContext.ServerHello12 | ExtensionContext.ServerHello13,
			// draft-ietf-tls-trust-anchor-ids-08, Section 12.1: "CH, EE, CR, CT".
			ExtensionType.TrustAnchors => ExtensionContext.ClientHello | ExtensionContext.EncryptedExtensions | ExtensionContext.CertificateRequest | ExtensionContext.Certificate,
			// RFC 9849, Section 11.1: "CH, HRR, EE" in TLS 1.3, and nothing in TLS 1.2.
			ExtensionType.EncryptedClientHello => ExtensionContext.ClientHello | ExtensionContext.HelloRetryRequest | ExtensionContext.EncryptedExtensions,
			_ => 0
		};
	}
}
