//= 7250-C1 9846-4.5.1-15
namespace Tls;

/// <summary>IANA TLS certificate types, which the client_certificate_type and server_certificate_type extensions negotiate (RFC 7250).</summary>
public enum TlsCertificateType : byte
{
	/// <summary>An X.509 certificate chain, the default certificate type.</summary>
	X509 = 0,

	/// <summary>A raw public key: the DER SubjectPublicKeyInfo alone, which only the application can vouch for (RFC 7250, Sections 4.3 and 4.4).</summary>
	RawPublicKey = 2
}
