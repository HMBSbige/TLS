namespace Tls.Protocol;

/// <summary>The algorithm lists of a ClientHello as the client sent them, unknown values and GREASE included; null for an extension that it left out.</summary>
internal sealed record ClientHelloAlgorithms(IReadOnlyList<TlsKeyExchangeGroup>? SupportedGroups, IReadOnlyList<TlsSignatureScheme>? SignatureAlgorithms, IReadOnlyList<TlsSignatureScheme>? CertificateSignatureAlgorithms)
{
	/// <summary>The schemes for the server's certificates: signature_algorithms where the client sent no signature_algorithms_cert (RFC 9846, Section 4.3.3; RFC 5246, Section 7.4.2).</summary>
	//= 5246-7.4.2-13 9846-4.3.3-4
	public IReadOnlyList<TlsSignatureScheme> ForCertificates => CertificateSignatureAlgorithms ?? SignatureAlgorithms ?? [];

	/// <exception cref="AlertException">decode_error: a list is empty, of odd length or followed by data.</exception>
	//= 5246-7.4.1.4.1-7 8701-3.2-2 8701-3.2-3 9846-4.3-2 9846-6-9
	public static ClientHelloAlgorithms Parse(ClientHello hello)
	{
		return new ClientHelloAlgorithms(
			hello.FindExtension(ExtensionType.SupportedGroups) is { } groups ? ExtensionCodec.ParseCodePoints<TlsKeyExchangeGroup>(groups) : null,
			hello.FindExtension(ExtensionType.SignatureAlgorithms) is { } schemes ? ExtensionCodec.ParseCodePoints<TlsSignatureScheme>(schemes) : null,
			hello.FindExtension(ExtensionType.SignatureAlgorithmsCert) is { } certificateSchemes ? ExtensionCodec.ParseCodePoints<TlsSignatureScheme>(certificateSchemes) : null);
	}
}
