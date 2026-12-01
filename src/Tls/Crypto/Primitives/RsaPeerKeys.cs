using CryptoBase.Abstractions.Signatures;
using CryptoBase.Rsa;
using CryptoBase.X509;
using System.Formats.Asn1;
using System.Numerics;
using System.Security.Cryptography;

namespace Tls.Crypto.Primitives;

/// <summary>Peer RSA keys: CryptoBase's <see cref="RsaKey" /> plus the checks that TLS adds.</summary>
/// <remarks>
/// <para>
/// The platform plays no part in verification, so every platform accepts the same signatures.
/// </para>
/// <para>
/// <see cref="RsaKey" /> accepts RSASSA-PKCS1-v1_5 DigestInfo with or without NULL parameters (RFC 5246, Section 4.7), and refuses an algorithm whose encoding the modulus cannot hold.
/// </para>
/// <para>
/// TLS also requires the key's AlgorithmIdentifier to be rsaEncryption with NULL parameters (RFC 3279, Section 2.3.1), or id-RSASSA-PSS with no parameters or with those TLS 1.3 allows (RFC 9846, Section 4.3.3); <see cref="RsaKey" /> alone would accept a shorter salt.
/// The RFC 9963 legacy code points require NULL parameters (<see cref="VerifyPkcs1WithNullParameters" />).
/// </para>
/// </remarks>
internal static class RsaPeerKeys
{
	public const string RsaEncryptionOid = "1.2.840.113549.1.1.1";
	public const string RsassaPssOid = "1.2.840.113549.1.1.10";

	// The DER DigestInfo prefix of each hash, with NULL parameters (RFC 8017, Section 9.2, Note 1).
	private static ReadOnlySpan<byte> Sha256DigestInfo => [0x30, 0x31, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20];

	private static ReadOnlySpan<byte> Sha384DigestInfo => [0x30, 0x41, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05, 0x00, 0x04, 0x30];

	private static ReadOnlySpan<byte> Sha512DigestInfo => [0x30, 0x51, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05, 0x00, 0x04, 0x40];

	/// <summary>Imports a peer's rsaEncryption or id-RSASSA-PSS key.</summary>
	/// <exception cref="ArgumentException">The key is malformed, or its AlgorithmIdentifier is not one that TLS allows.</exception>
	/// <exception cref="NotSupportedException"><see cref="RsaKey" /> does not support the key, such as a modulus under 512 bits.</exception>
	public static RsaKey ImportSubjectPublicKeyInfo(SubjectPublicKeyInfo key)
	{
		if (!HasAllowedAlgorithm(key.Algorithm))
		{
			throw new ArgumentException("The key's AlgorithmIdentifier is not one that TLS allows.", nameof(key));
		}

		return RsaKey.ImportSubjectPublicKeyInfo(key.Encoded.Span);
	}

	/// <summary>
	/// Verifies an RSASSA-PKCS1-v1_5 signature whose DigestInfo must have NULL parameters (RFC 9963, Section 4), unlike <see cref="RsaKey.Verify" />.
	/// </summary>
	/// <remarks>
	/// Compares the result of the RSA public operation byte for byte with the expected encoding (RFC 8017, Section 8.2.2), so no parser decides which bytes count.
	/// All inputs are public, so the computation need not be constant-time.
	/// </remarks>
	/// <exception cref="ArgumentException"><paramref name="algorithm" /> is not RSASSA-PKCS1-v1_5, or the key does not support it.</exception>
	//= 9963-4-1 9963-4-3
	public static bool VerifyPkcs1WithNullParameters(RsaKey key, SignatureAlgorithm algorithm, ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature)
	{
		HashAlgorithmName hash = algorithm switch
		{
			SignatureAlgorithm.RsaPkcs1Sha256 => HashAlgorithmName.SHA256,
			SignatureAlgorithm.RsaPkcs1Sha384 => HashAlgorithmName.SHA384,
			SignatureAlgorithm.RsaPkcs1Sha512 => HashAlgorithmName.SHA512,
			_ => throw new ArgumentException("The algorithm is not RSASSA-PKCS1-v1_5.", nameof(algorithm))
		};
		if (!key.Supports(algorithm))
		{
			throw new ArgumentException("The key does not support the signature algorithm.", nameof(algorithm));
		}

		int length = key.ModulusLength;
		if (signature.Length != length)
		{
			return false;
		}

		byte[] publicKey = new byte[key.RsaPublicKeyLength];
		key.ExportRsaPublicKey(publicKey);
		(BigInteger modulus, BigInteger exponent) = ReadRsaPublicKey(publicKey);
		BigInteger representative = new(signature, isUnsigned: true, isBigEndian: true);
		if (representative >= modulus)
		{
			return false;
		}

		// RSAVP1 and I2OSP (RFC 8017, Sections 5.2.2 and 4.1); the result is below the modulus, so it fits in length bytes.
		BigInteger encodedRepresentative = BigInteger.ModPow(representative, exponent, modulus);
		byte[] encoded = new byte[length];
		encodedRepresentative.TryWriteBytes(encoded.AsSpan(length - encodedRepresentative.GetByteCount(isUnsigned: true)), out _, isUnsigned: true, isBigEndian: true);
		ReadOnlySpan<byte> digestInfo = algorithm switch
		{
			SignatureAlgorithm.RsaPkcs1Sha256 => Sha256DigestInfo,
			SignatureAlgorithm.RsaPkcs1Sha384 => Sha384DigestInfo,
			_ => Sha512DigestInfo
		};
		return IsEncoding(encoded, digestInfo, CryptographicOperations.HashData(hash, message));
	}

	private static (BigInteger Modulus, BigInteger Exponent) ReadRsaPublicKey(ReadOnlySpan<byte> source)
	{
		AsnDecoder.ReadSequence(source, AsnEncodingRules.DER, out int offset, out int length, out _);
		ReadOnlySpan<byte> contents = source.Slice(offset, length);
		ReadOnlySpan<byte> modulus = AsnDecoder.ReadIntegerBytes(contents, AsnEncodingRules.DER, out int consumed);
		ReadOnlySpan<byte> exponent = AsnDecoder.ReadIntegerBytes(contents.Slice(consumed), AsnEncodingRules.DER, out _);
		return (new BigInteger(modulus, isUnsigned: true, isBigEndian: true), new BigInteger(exponent, isUnsigned: true, isBigEndian: true));
	}

	// Whether encoded is EM = 0x00 || 0x01 || PS || 0x00 || T (RFC 8017, Section 9.2).
	// A key that supports the algorithm leaves room for at least 8 bytes of PS.
	private static bool IsEncoding(ReadOnlySpan<byte> encoded, ReadOnlySpan<byte> digestInfo, ReadOnlySpan<byte> digest)
	{
		int length = encoded.Length;
		int digestInfoLength = digestInfo.Length + digest.Length;
		byte[] expected = new byte[length];
		expected[1] = 0x01;
		expected.AsSpan(2, length - digestInfoLength - 3).Fill(0xFF);
		digestInfo.CopyTo(expected.AsSpan(length - digestInfoLength));
		digest.CopyTo(expected.AsSpan(length - digest.Length));
		return encoded.SequenceEqual(expected);
	}

	/// <summary>
	/// Whether TLS allows a key's AlgorithmIdentifier: rsaEncryption with NULL parameters, or id-RSASSA-PSS with absent parameters or parameters that <see cref="AlgorithmIdentifier.TryGetSignatureAlgorithm" /> reads.
	/// Those name SHA-256, SHA-384 or SHA-512, MGF1 with the same hash, a hash-length salt and trailer field 1, as RFC 9846, Section 4.3.3 requires.
	/// </summary>
	//= 9846-4.3.3-9 9846-4.3.3-12
	private static bool HasAllowedAlgorithm(AlgorithmIdentifier algorithm)
	{
		return algorithm.Oid switch
		{
			RsaEncryptionOid => algorithm.Parameters.Span is [0x05, 0x00],
			RsassaPssOid => algorithm.Parameters.IsEmpty || algorithm.TryGetSignatureAlgorithm(out _),
			_ => false
		};
	}
}
