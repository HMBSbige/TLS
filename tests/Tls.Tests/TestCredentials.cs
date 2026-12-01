using CryptoBase.Abstractions.Signatures;
using CryptoBase.Signatures;
using CryptoBase.X509;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Tls.Tests;

/// <summary>Credentials from BCL certificates and keys.</summary>
/// <remarks>
/// The keys returned are left to the garbage collector, as the contexts and sessions that use them, which the tests do not track, keep them by reference.
/// </remarks>
internal static class TestCredentials
{
	/// <summary>A context for <paramref name="leaf" /> and its private key, with <paramref name="intermediates" /> after it.</summary>
	public static TlsCertificateContext Context(X509Certificate2 leaf, IEnumerable<X509Certificate2>? intermediates = null)
	{
		return TlsCertificateContext.Create(Chain(leaf, intermediates), PrivateKey(leaf));
	}

	/// <summary>The certificates as CryptoBase.X509 decodes them, the leaf first.</summary>
	public static Certificate[] Chain(X509Certificate2 leaf, IEnumerable<X509Certificate2>? intermediates = null)
	{
		return [Decode(leaf), .. (intermediates ?? []).Select(Decode)];
	}

	public static Certificate Decode(X509Certificate2 certificate)
	{
		return Certificate.Decode(certificate.RawData);
	}

	/// <summary>The private key of <paramref name="certificate" />: a CryptoBase key when TestCertificateFactory keeps it, otherwise a platform key.</summary>
	public static ISignatureKey PrivateKey(X509Certificate2 certificate)
	{
		return TestCertificateFactory.TryGetPrivateKey(certificate, out byte[]? pkcs8) ? SignatureKey.ImportPkcs8PrivateKey(pkcs8) : certificate.GetSignaturePrivateKey();
	}

	/// <summary>A CryptoBase copy of <paramref name="key" />.</summary>
	public static ISignatureKey Key(AsymmetricAlgorithm key)
	{
		byte[] pkcs8 = key.ExportPkcs8PrivateKey();
		try
		{
			return SignatureKey.ImportPkcs8PrivateKey(pkcs8);
		}
		finally
		{
			CryptographicOperations.ZeroMemory(pkcs8);
		}
	}

	/// <summary>
	/// <paramref name="key" /> as a CryptoBase id-RSASSA-PSS key with <paramref name="parameters" />, which .NET cannot open, matching the certificate that TestCertificateFactory.CreatePssCertificate issues for them.
	/// </summary>
	public static ISignatureKey PssKey(RSA key, byte[]? parameters)
	{
		byte[] pkcs8 = TestCertificateFactory.PssPrivateKeyInfo(key, parameters);
		try
		{
			return SignatureKey.ImportPkcs8PrivateKey(pkcs8);
		}
		finally
		{
			CryptographicOperations.ZeroMemory(pkcs8);
		}
	}

	/// <summary>A context for a certificate that TestCertificateFactory.CreatePssCertificate issued for <paramref name="key" /> and <paramref name="parameters" />.</summary>
	public static TlsCertificateContext PssContext(X509Certificate2 certificate, RSA key, byte[]? parameters)
	{
		return TlsCertificateContext.Create([Decode(certificate)], PssKey(key, parameters));
	}

	extension(Certificate certificate)
	{
		/// <summary>The upper-case hex SHA-1 of the encoding, as X509Certificate2.Thumbprint gives it.</summary>
		public string Thumbprint => Convert.ToHexString(SHA1.HashData(certificate.Encoded.Span));
	}

	/// <summary>The SubjectPublicKeyInfo of <paramref name="key" />, as the library represents a raw public key.</summary>
	public static SubjectPublicKeyInfo PublicKey(AsymmetricAlgorithm key)
	{
		return SubjectPublicKeyInfo.Decode(key.ExportSubjectPublicKeyInfo());
	}
}
