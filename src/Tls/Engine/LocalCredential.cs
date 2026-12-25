using Tls.Crypto;
using Tls.Protocol;

namespace Tls.Engine;

/// <summary>The signing key and the Certificate entries it authenticates: a chain or one raw public key.</summary>
internal closed class LocalCredential(CertificateKey key, byte[][] entries)
{
	public CertificateKey Key { get; } = key;

	/// <summary>Whether this credential meets the SM2 requirements of RFC 8998, Section 3.3.3.</summary>
	public abstract bool FitsShangMi { get; }

	/// <summary>The DER entries in wire order, shared by all handshakes using this credential.</summary>
	//= 7250-4.2-5 9846-4.5.1-14
	public byte[][] Entries { get; } = entries;

	public TlsCertificateType Type => this switch
	{
		LocalIdentity => TlsCertificateType.X509,
		LocalRawPublicKey => TlsCertificateType.RawPublicKey
	};

	/// <summary>In 1.2 a raw public key has a single length prefix, without the enclosing list (RFC 7250, Section 3).</summary>
	//= 7250-4.2-5
	public byte[] Encode12()
	{
		return Type is TlsCertificateType.RawPublicKey
			? CertificateTypeExtension.EncodeRawPublicKey12(Entries[0])
			: CertificateMessage.Encode12(Entries);
	}
}

/// <summary>A local credential, the scheme that it signs the handshake with, and the one to turn to if its key then fails to make RSASSA-PSS.</summary>
internal readonly record struct SigningCredential(LocalCredential Credential, TlsSignatureScheme Scheme, TlsSignatureScheme? Fallback = null);
