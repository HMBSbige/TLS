using CryptoBase.Abstractions.Signatures;
using CryptoBase.X509;
using Tls.Crypto;

namespace Tls.Engine;

/// <summary>A local raw public key (RFC 7250), sent in Certificate in place of a chain.</summary>
/// <remarks>The caller retains ownership of the private key.</remarks>
internal sealed class LocalRawPublicKey : LocalCredential
{
	private LocalRawPublicKey(CertificateKey key, SubjectPublicKeyInfo publicKey, byte[] encoded) : base(key, [encoded])
	{
		PublicKey = publicKey;
	}

	public SubjectPublicKeyInfo PublicKey { get; }

	public override bool FitsShangMi => Key.KeyAlgorithm is PublicKeyAlgorithm.SM2;

	/// <inheritdoc cref="CertificateKey.FromLocalRawKey" />
	//= 7250-3-1
	public static LocalRawPublicKey Create(ISignatureKey key, string paramName)
	{
		(CertificateKey loaded, SubjectPublicKeyInfo publicKey, byte[] encoded) = CertificateKey.FromLocalRawKey(key, paramName);
		return new LocalRawPublicKey(loaded, publicKey, encoded);
	}
}
