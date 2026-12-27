using CryptoBase.X509;
using Tls.Protocol;

//= 9846-4.3.4-1 9846-4.5.1.2-5
namespace Tls;

/// <summary>The parts of a ClientHello that a server selects its configuration by (<see cref="TlsServerConfigurationSelector" />, <see cref="DtlsServerConfigurationSelector" />).</summary>
public readonly struct TlsClientHelloInfo
{
	private readonly ReadOnlyMemory<byte>? _trustAnchors;

	internal TlsClientHelloInfo(EngineCore core, ClientHelloAlgorithms algorithms)
	{
		ServerName = core.TargetHostName;
		SignatureAlgorithms = algorithms.SignatureAlgorithms;
		CertificateSignatureAlgorithms = algorithms.CertificateSignatureAlgorithms;
		SupportedGroups = algorithms.SupportedGroups;
		AcceptableIssuers = core.GetAcceptableIssuers();
		_trustAnchors = core.ClientHelloTrustAnchors;
		ClientHelloBytes = core.ClientHelloBody;
		ClientHelloOuterBytes = core.ClientHelloOuterBody;
	}

	/// <summary>The SNI host name (RFC 6066, Section 3), lowercased as host names compare case-insensitively (RFC 4343); null when the client sent none.</summary>
	public string? ServerName { get; }

	/// <summary>The schemes of signature_algorithms, which the client accepts in the server's handshake signature, in its order; null when absent.</summary>
	/// <remarks>Unknown values and GREASE (RFC 8701) stay in place, here and in the other lists, so a value may be none that the enum defines.</remarks>
	public IReadOnlyList<TlsSignatureScheme>? SignatureAlgorithms { get; }

	/// <summary>The schemes of signature_algorithms_cert, which the client accepts in the server's certificates; null when absent, and <see cref="SignatureAlgorithms" /> then covers certificates too (RFC 9846, Section 4.3.3).</summary>
	public IReadOnlyList<TlsSignatureScheme>? CertificateSignatureAlgorithms { get; }

	/// <summary>The groups of supported_groups, in the client's order of preference; null when absent.</summary>
	public IReadOnlyList<TlsKeyExchangeGroup>? SupportedGroups { get; }

	/// <summary>
	/// The distinguished names of certificate_authorities (RFC 9846, Section 4.3.4) as the client sent them, or null when absent.
	/// Prefer a chain issued by one of these CAs (Section 4.5.1.2).
	/// Same format as <see cref="TlsEngineBase.GetAcceptableIssuers" />.
	/// </summary>
	public IReadOnlyList<ReadOnlyMemory<byte>>? AcceptableIssuers { get; }

	/// <summary>
	/// The whole ClientHello, from legacy_version through its extensions, as <see cref="TlsEngineBase.TryGetClientHelloBytes" /> copies it, such as for fingerprinting.
	/// It is the ClientHelloInner when the server accepted Encrypted Client Hello (RFC 9849), otherwise the ClientHello as received.
	/// </summary>
	/// <remarks>The memory is the engine's and never changes, so it stays valid after the selector returns without a copy.</remarks>
	public ReadOnlyMemory<byte> ClientHelloBytes { get; }

	/// <summary>
	/// The ClientHelloOuter the network saw, as <see cref="TlsEngineBase.TryGetClientHelloOuterBytes" /> copies it, when the server accepted Encrypted Client Hello (RFC 9849).
	/// Empty otherwise, including when the server rejected ECH or is the backend of a client-facing server.
	/// </summary>
	/// <remarks>The memory is the engine's, like that of <see cref="ClientHelloBytes" />.</remarks>
	public ReadOnlyMemory<byte> ClientHelloOuterBytes { get; }

	/// <summary>
	/// The trust anchor IDs, of CAs or of groups of them, that the client asks for certificates of in trust_anchors (draft-ietf-tls-trust-anchor-ids-08), in its order, such as to select a configuration by with <see cref="TlsCertificateContext.MatchesTrustAnchorIds" />.
	/// </summary>
	/// <remarks>Each call decodes the list anew, as the IDs take many times the bytes that the client sent.</remarks>
	/// <returns>Null when the client sent no trust_anchors or (D)TLS 1.2 was negotiated, and until the handshake has read them, as before a second ClientHello; an empty list for an empty one.</returns>
	public IReadOnlyList<TrustAnchorId>? GetTrustAnchorIds()
	{
		return _trustAnchors is { } data ? ExtensionCodec.ParseTrustAnchorIds(data.Span, allowEmpty: true) : null;
	}
}
