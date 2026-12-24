using CryptoBase.X509;
using Tls.Crypto;

namespace Tls.Engine;

/// <summary>What a peer's Certificate names: a chain, the leaf first and never empty, or a raw public key.</summary>
internal readonly union PeerIdentity(IReadOnlyList<Certificate>, SubjectPublicKeyInfo);

/// <summary>The identity in a peer's Certificate and the key that its handshake signature is to verify with.</summary>
internal readonly record struct PeerCredential(PeerIdentity Identity, CertificateKey Key);

/// <summary>What a peer authenticated with: the identity in its Certificate and the scheme of the signature that proved it.</summary>
/// <remarks>
/// A verified signature makes one (<see cref="HandshakeContext.AuthenticatePeer" />), or the session state of a server that verified it (<see cref="SessionTicketState.Decode" />).
/// It holds no secret and never changes, so a connection, its tickets and their resumptions share it.
/// </remarks>
internal readonly record struct PeerAuthentication(PeerIdentity Identity, TlsSignatureScheme Scheme)
{
	public TlsCertificateType Type => Identity switch
	{
		SubjectPublicKeyInfo => TlsCertificateType.RawPublicKey,
		IReadOnlyList<Certificate> => TlsCertificateType.X509
	};

	/// <summary>The DER of the leaf certificate or of the raw public key.</summary>
	public ReadOnlyMemory<byte> Encoded => Identity switch
	{
		SubjectPublicKeyInfo raw => raw.Encoded,
		IReadOnlyList<Certificate> chain => chain[0].Encoded
	};

	/// <summary>The same without the certificates after the leaf, which a server's session state leaves out.</summary>
	public PeerAuthentication WithLeafAlone()
	{
		return Identity is IReadOnlyList<Certificate> { Count: > 1 } chain ? this with { Identity = new PeerIdentity([chain[0]]) } : this;
	}
}
