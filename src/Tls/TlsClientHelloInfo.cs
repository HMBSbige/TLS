using Tls.Protocol;

//= 9846-4.3.4-1 9846-4.5.1.2-5
namespace Tls;

/// <summary>The parts of a ClientHello that a server selects its configuration by (<see cref="TlsServerConfigurationSelector" />, <see cref="DtlsServerConfigurationSelector" />).</summary>
public readonly struct TlsClientHelloInfo
{
	internal TlsClientHelloInfo(EngineCore core, ClientHelloAlgorithms algorithms)
	{
		ServerName = core.TargetHostName;
		SignatureAlgorithms = algorithms.SignatureAlgorithms;
		CertificateSignatureAlgorithms = algorithms.CertificateSignatureAlgorithms;
		SupportedGroups = algorithms.SupportedGroups;
		AcceptableIssuers = core.GetAcceptableIssuers();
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
}
