using CryptoBase.X509;

namespace Tls.Engine;

/// <summary>What the peer says of the certificates that it takes, by which either side chooses its own.</summary>
/// <param name="Protocol">The negotiated version.</param>
/// <param name="SignatureSchemes">signature_algorithms_cert, or signature_algorithms without it.</param>
/// <param name="Authorities">The DER names of certificate_authorities; null for none.</param>
/// <param name="TrustAnchorIds">The IDs of trust_anchors; null without it, as always in 1.2.</param>
/// <param name="Time">The engine's clock now, read only for a peer that sent trust_anchors.</param>
internal readonly record struct CertificateCriteria(Versions Protocol, IReadOnlyList<TlsSignatureScheme> SignatureSchemes, IReadOnlyList<ReadOnlyMemory<byte>>? Authorities, IReadOnlyList<TrustAnchorId>? TrustAnchorIds, DateTimeOffset Time);

/// <summary>What tells that a peer accepts an issuer of a chain, best first.</summary>
//= draft-ietf-tls-trust-anchor-ids-08-5.4-1 draft-ietf-tls-trust-anchor-ids-08-5.4-2
internal enum IssuerSignal
{
	/// <summary>The peer asks for the trust anchor of the chain (draft-ietf-tls-trust-anchor-ids-08, Section 5.3).</summary>
	TrustAnchorId,

	/// <summary>The peer names the issuer of a certificate of the chain (RFC 9846, Section 4.3.4).</summary>
	DistinguishedName,

	None
}

/// <summary>How well a chain suits a peer, the best being the least; the first field that differs decides.</summary>
/// <param name="Unlisted">The peer does not list how a certificate of the chain is signed (RFC 9846, Section 4.5.1.2).</param>
/// <param name="Signal">What tells that the peer accepts an issuer.</param>
/// <param name="Unnamed">Server: the leaf does not name the server name, as AllowUnrecognizedServerName allows.</param>
/// <param name="Doubtful">The peer is likely to refuse the chain: it asks for its trust anchor but the chain has expired, or it does not ask for that of the Merkle Tree proof in it.</param>
//= draft-ietf-plants-merkle-tree-certs-09-8.1-3 draft-ietf-plants-merkle-tree-certs-09-8.2-3
internal readonly record struct CertificateRank(bool Unlisted, IssuerSignal Signal, bool Unnamed, bool Doubtful) : IComparable<CertificateRank>
{
	public static CertificateRank RawPublicKey => new(Unlisted: false, IssuerSignal.None, Unnamed: false, Doubtful: false);

	public int CompareTo(CertificateRank other)
	{
		return (Unlisted, Signal, Unnamed, Doubtful).CompareTo((other.Unlisted, other.Signal, other.Unnamed, other.Doubtful));
	}
}
