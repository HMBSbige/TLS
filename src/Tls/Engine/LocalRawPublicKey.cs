using CryptoBase.Abstractions.Signatures;
using CryptoBase.X509;
using Tls.Crypto;

namespace Tls.Engine;

/// <summary>A local raw public key (RFC 7250), sent in Certificate in place of a chain.</summary>
/// <remarks>The caller retains ownership of the private key.</remarks>
internal sealed class LocalRawPublicKey
{
	private LocalRawPublicKey(CertificateKey key, SubjectPublicKeyInfo publicKey)
	{
		Key = key;
		PublicKey = publicKey;
		SubjectPublicKeyInfo = publicKey.Encoded.ToArray();
	}

	/// <summary>The DER SubjectPublicKeyInfo to send (RFC 7250, Section 3).</summary>
	public byte[] SubjectPublicKeyInfo { get; }

	public SubjectPublicKeyInfo PublicKey { get; }

	public CertificateKey Key { get; }

	/// <inheritdoc cref="CertificateKey.FromLocalKey" />
	//= 7250-3-1
	public static LocalRawPublicKey Create(ISignatureKey key, string paramName)
	{
		CertificateKey loaded = CertificateKey.FromLocalKey(key, paramName, "The raw public key's");
		byte[] encoded = new byte[key.SubjectPublicKeyInfoLength];
		int length = key.ExportSubjectPublicKeyInfo(encoded);
		return new LocalRawPublicKey(loaded, CryptoBase.X509.SubjectPublicKeyInfo.Decode(encoded.AsSpan(0, length)));
	}
}
