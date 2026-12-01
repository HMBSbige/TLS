namespace Tls;

/// <summary>The ClientHello fields that carry a GREASE value (RFC 8701, Section 3.1) when UseGrease is set, as <see cref="TlsClientHelloLayout.GreaseFields" /> selects.</summary>
/// <remarks>GREASE entries precede ordinary list entries, except for the trailing GREASE extension.</remarks>
[Flags]
public enum TlsGreaseFields
{
	/// <summary>No field, so UseGrease sends no GREASE value.</summary>
	None = 0,

	/// <summary>A reserved cipher suite.</summary>
	CipherSuites = 1,

	/// <summary>
	/// Two reserved extensions: an empty one first and one with a byte of data last, followed only by the padding (unless ExtensionOrder places it) and pre_shared_key.
	/// </summary>
	Extensions = 2,

	/// <summary>A reserved version in supported_versions, beside (D)TLS 1.3.</summary>
	SupportedVersions = 4,

	/// <summary>A reserved group in supported_groups.</summary>
	SupportedGroups = 8,

	/// <summary>A key share of one byte for the reserved group of supported_groups, in (D)TLS 1.3, which needs <see cref="SupportedGroups" /> (RFC 8701, Section 3.1).</summary>
	KeyShare = 16,

	/// <summary>A reserved scheme in signature_algorithms.</summary>
	SignatureAlgorithms = 32,

	/// <summary>A reserved scheme in signature_algorithms_cert.</summary>
	CertificateSignatureAlgorithms = 64,

	/// <summary>A reserved mode in psk_key_exchange_modes.</summary>
	PskKeyExchangeModes = 128,

	/// <summary>A reserved ALPN identifier, when ApplicationProtocols is set.</summary>
	ApplicationProtocols = 256,

	/// <summary>Every field, which UseGrease fills without a layout.</summary>
	All = CipherSuites | Extensions | SupportedVersions | SupportedGroups | KeyShare | SignatureAlgorithms | CertificateSignatureAlgorithms | PskKeyExchangeModes | ApplicationProtocols
}
