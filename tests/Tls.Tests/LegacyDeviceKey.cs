using CryptoBase.Abstractions.Signatures;
using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Tls.Tests;

/// <summary>
/// An RSA key on a device that makes RSASSA-PKCS1-v1_5 signatures alone, as some TPMs and smart cards do: RSASSA-PSS fails when it signs or, unless <c>failsOnlyWhenSigning</c>, already in <see cref="Supports" />.
/// </summary>
/// <remarks>
/// <paramref name="certificate" /> supplies the RSA private key for signatures with omitted NULL parameters.
/// Setting <paramref name="withoutNullParameters" /> omits the required NULL parameters from DigestInfo (RFC 9963, Section 4).
/// </remarks>
internal sealed class LegacyDeviceKey(ISignatureKey key, bool failsOnlyWhenSigning, X509Certificate2? certificate = null, bool withoutNullParameters = false) : ISignatureKey
{
	/// <summary>Counts failed RSASSA-PSS signing attempts.</summary>
	public int PssAttempts { get; private set; }

	public bool HasPrivateKey => key.HasPrivateKey;

	public int SubjectPublicKeyInfoLength => key.SubjectPublicKeyInfoLength;

	public int Pkcs8PrivateKeyLength => key.Pkcs8PrivateKeyLength;

	/// <summary>Wraps the certificate's private key as a PKCS#1 v1.5-only device key.</summary>
	public static LegacyDeviceKey ForCertificate(X509Certificate2 certificate, bool failsOnlyWhenSigning, bool withoutNullParameters = false)
	{
		return new LegacyDeviceKey(TestCredentials.PrivateKey(certificate), failsOnlyWhenSigning, certificate, withoutNullParameters);
	}

	/// <summary>A copy of <paramref name="key" /> on such a device, for a raw public key.</summary>
	public static LegacyDeviceKey ForKey(RSA key, bool failsOnlyWhenSigning)
	{
		return new LegacyDeviceKey(TestCredentials.Key(key), failsOnlyWhenSigning);
	}

	/// <summary>A context for <paramref name="certificate" />, whose private key this is; <see cref="PssAttempts" /> restarts after the context's test signature.</summary>
	public TlsCertificateContext CreateContext(X509Certificate2 certificate)
	{
		TlsCertificateContext context = TlsCertificateContext.Create(TestCredentials.Chain(certificate), this);
		PssAttempts = 0;
		return context;
	}

	public bool Supports(SignatureAlgorithm algorithm)
	{
		return key.Supports(algorithm) && (failsOnlyWhenSigning || !IsPss(algorithm));
	}

	public int GetMaxSignatureLength(SignatureAlgorithm algorithm)
	{
		return key.GetMaxSignatureLength(algorithm);
	}

	public int Sign(SignatureAlgorithm algorithm, ReadOnlySpan<byte> message, Span<byte> destination)
	{
		if (IsPss(algorithm))
		{
			++PssAttempts;
			throw new CryptographicException("The device does not make RSASSA-PSS signatures.");
		}

		return withoutNullParameters ? SignWithoutNullParameters(algorithm, message, destination) : key.Sign(algorithm, message, destination);
	}

	public bool Verify(SignatureAlgorithm algorithm, ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature)
	{
		return key.Verify(algorithm, message, signature);
	}

	public int ExportSubjectPublicKeyInfo(Span<byte> destination)
	{
		return key.ExportSubjectPublicKeyInfo(destination);
	}

	public int ExportPkcs8PrivateKey(Span<byte> destination)
	{
		return key.ExportPkcs8PrivateKey(destination);
	}

	public void Dispose()
	{
		key.Dispose();
	}

	private static bool IsPss(SignatureAlgorithm algorithm)
	{
		return algorithm is SignatureAlgorithm.RsaPssSha256 or SignatureAlgorithm.RsaPssSha384 or SignatureAlgorithm.RsaPssSha512;
	}

	// EM = 0x00 || 0x01 || PS || 0x00 || DigestInfo (RFC 8017, Section 9.2) with the DigestInfo of RFC 8017, Section 9.2, Note 1 less its NULL parameters, then RSASP1: EM^d mod n (Section 5.2.1).
	private int SignWithoutNullParameters(SignatureAlgorithm algorithm, ReadOnlySpan<byte> message, Span<byte> destination)
	{
		(HashAlgorithmName hash, byte[] prefix) = algorithm switch
		{
			SignatureAlgorithm.RsaPkcs1Sha256 => (HashAlgorithmName.SHA256, Convert.FromHexString("302F300B0609608648016503040201" + "0420")),
			SignatureAlgorithm.RsaPkcs1Sha384 => (HashAlgorithmName.SHA384, Convert.FromHexString("303F300B0609608648016503040202" + "0430")),
			_ => (HashAlgorithmName.SHA512, Convert.FromHexString("304F300B0609608648016503040203" + "0440"))
		};
		using RSA rsa = (certificate is null ? null : TestCertificateFactory.PrivateRsaKey(certificate)) ?? throw new InvalidOperationException("No RSA private key.");
		RSAParameters parameters = rsa.ExportParameters(includePrivateParameters: true);
		byte[] modulus = parameters.Modulus ?? throw new InvalidOperationException();
		byte[] digestInfo = [.. prefix, .. CryptographicOperations.HashData(hash, message)];
		byte[] encoded = new byte[modulus.Length];
		encoded[1] = 0x01;
		encoded.AsSpan(2, encoded.Length - digestInfo.Length - 3).Fill(0xFF);
		digestInfo.CopyTo(encoded.AsSpan(encoded.Length - digestInfo.Length));
		BigInteger n = new(modulus, isUnsigned: true, isBigEndian: true);
		BigInteger d = new(parameters.D, isUnsigned: true, isBigEndian: true);
		BigInteger s = BigInteger.ModPow(new BigInteger(encoded, isUnsigned: true, isBigEndian: true), d, n);
		destination.Slice(0, modulus.Length).Clear();
		s.TryWriteBytes(destination.Slice(modulus.Length - s.GetByteCount(isUnsigned: true), s.GetByteCount(isUnsigned: true)), out _, isUnsigned: true, isBigEndian: true);
		return modulus.Length;
	}
}
