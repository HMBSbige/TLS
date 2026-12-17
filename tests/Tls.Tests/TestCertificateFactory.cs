using CryptoBase.Abstractions.Signatures;
using CryptoBase.Signatures.EdDsa;
using CryptoBase.SM2;
using CryptoBase.X509;
using System.Buffers.Binary;
using System.Diagnostics.CodeAnalysis;
using System.Formats.Asn1;
using System.Numerics;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Tls.Tests;

/// <remarks>
/// Certificates hold only their public key; the factory keeps each private key beside its certificate as PKCS #8, for <see cref="PrivateEcdsaKey" />, <see cref="PrivateRsaKey" /> and TestCredentials.PrivateKey.
/// On macOS, CopyWithPrivateKey creates a temporary keychain, through securityd, for a private key that no keychain holds, and a test run creates thousands of certificates.
/// The library signs with any ISignatureKey, so handshakes sign with CryptoBase keys, and only the tests of platform keys pair a certificate with its key.
/// </remarks>
internal static class TestCertificateFactory
{
	private const string RsassaPssOid = "1.2.840.113549.1.1.10";

	private static readonly ConditionalWeakTable<X509Certificate2, byte[]> PrivateKeys = new();

	/// <summary>
	/// A public-only copy of <paramref name="certificate" /> with a copy of <paramref name="key" /> kept beside it: CopyWithPrivateKey without a macOS keychain.
	/// </summary>
	public static X509Certificate2 WithPrivateKey(X509Certificate2 certificate, AsymmetricAlgorithm key)
	{
		X509Certificate2 publicOnly = X509CertificateLoader.LoadCertificate(certificate.RawDataMemory.Span);
		PrivateKeys.Add(publicOnly, key.ExportPkcs8PrivateKey());
		return publicOnly;
	}

	/// <summary>The PKCS #8 private key kept for <paramref name="certificate" />, which the caller must not change.</summary>
	public static bool TryGetPrivateKey(X509Certificate2 certificate, [NotNullWhen(true)] out byte[]? pkcs8)
	{
		return PrivateKeys.TryGetValue(certificate, out pkcs8);
	}

	/// <summary>The private key of <paramref name="certificate" /> as GetECDsaPrivateKey gives it, from the factory or else the platform; null for none.</summary>
	public static ECDsa? PrivateEcdsaKey(X509Certificate2 certificate)
	{
		if (!PrivateKeys.TryGetValue(certificate, out byte[]? pkcs8))
		{
			return certificate.GetECDsaPrivateKey();
		}

		using ECDsa? publicKey = certificate.GetECDsaPublicKey();
		return publicKey is null ? null : ImportPrivateKey(ECDsa.Create(), pkcs8);
	}

	/// <summary>The private key of <paramref name="certificate" /> as GetRSAPrivateKey gives it, from the factory or else the platform; null for none.</summary>
	public static RSA? PrivateRsaKey(X509Certificate2 certificate)
	{
		if (!PrivateKeys.TryGetValue(certificate, out byte[]? pkcs8))
		{
			return certificate.GetRSAPrivateKey();
		}

		using RSA? publicKey = certificate.GetRSAPublicKey();
		return publicKey is null ? null : ImportPrivateKey(RSA.Create(), pkcs8);
	}

	public static T ImportPrivateKey<T>(T key, ReadOnlySpan<byte> pkcs8) where T : AsymmetricAlgorithm
	{
		try
		{
			key.ImportPkcs8PrivateKey(pkcs8, out _);
			return key;
		}
		catch
		{
			key.Dispose();
			throw;
		}
	}

	public static X509Certificate2 CreateEcdsaSelfSigned()
	{
		return CreateEcdsaSelfSigned("CN=localhost", static names => names.AddDnsName("localhost"));
	}

	public static X509Certificate2 CreateEcdsaSelfSigned(string subject, Action<SubjectAlternativeNameBuilder> addNames)
	{
		return CreateEcdsaSelfSigned(subject, addNames, TimeSpan.FromDays(1));
	}

	public static X509Certificate2 CreateEcdsaSelfSigned(TimeSpan validity)
	{
		return CreateEcdsaSelfSigned("CN=localhost", static names => names.AddDnsName("localhost"), validity);
	}

	/// <remarks>
	/// <paramref name="subject" /> should differ from that of any other self-signed certificate the same validator trusts.
	/// On Linux, X509Chain uses OpenSSL, which looks up issuer candidates by name and key identifiers, and these certificates have no key identifiers.
	/// OpenSSL may select another trusted certificate with the same subject first and then reject this one.
	/// </remarks>
	public static X509Certificate2 CreateEcdsaSelfSigned(ECDsa key, string subject = "CN=localhost")
	{
		CertificateRequest request = new(subject, key, HashAlgorithmName.SHA256);
		request.CertificateExtensions.Add(LocalhostName());
		return CreateSelfSigned(request, key, TimeSpan.FromDays(1));
	}

	/// <summary>A localhost certificate for a new RSA key, self-signed with RSASSA-PKCS1-v1_5 and SHA-256.</summary>
	public static X509Certificate2 CreateRsaSelfSigned(int keySize = 2048)
	{
		using RSA key = RSA.Create(keySize);
		CertificateRequest request = new("CN=localhost", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
		request.CertificateExtensions.Add(LocalhostName());
		return CreateSelfSigned(request, key, TimeSpan.FromDays(1));
	}

	/// <summary>A self-signed localhost certificate (RSA for key encipherment, P-256 otherwise) with a critical key usage extension of <paramref name="usages" />.</summary>
	public static X509Certificate2 CreateSelfSignedWithKeyUsage(X509KeyUsageFlags usages)
	{
		using AsymmetricAlgorithm key = usages.HasFlag(X509KeyUsageFlags.KeyEncipherment) ? RSA.Create(2048) : ECDsa.Create(ECCurve.NamedCurves.nistP256);
		CertificateRequest request = key is RSA rsaKey ? new CertificateRequest("CN=localhost", rsaKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1) : new CertificateRequest("CN=localhost", (ECDsa)key, HashAlgorithmName.SHA256);
		request.CertificateExtensions.Add(LocalhostName());
		request.CertificateExtensions.Add(new X509KeyUsageExtension(usages, true));
		return CreateSelfSigned(request, key, TimeSpan.FromDays(1));
	}

	/// <summary>A localhost certificate lengthened by a private extension of <paramref name="paddingLength" /> bytes.</summary>
	public static X509Certificate2 CreateLong(int paddingLength)
	{
		using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		CertificateRequest request = new("CN=localhost", key, HashAlgorithmName.SHA256);
		request.CertificateExtensions.Add(LocalhostName());
		AsnWriter padding = new(AsnEncodingRules.DER);
		padding.WriteOctetString(new byte[paddingLength]);
		request.CertificateExtensions.Add(new X509Extension("1.3.6.1.4.1.55555.1", padding.Encode(), critical: false));
		return CreateSelfSigned(request, key, TimeSpan.FromDays(1));
	}

	/// <summary>
	/// A public-only self-signed localhost certificate whose subjectAltName holds a SEQUENCE of an INTEGER where GeneralNames belong: X509Certificate2 loads it and throws only when asked for the names.
	/// </summary>
	/// <remarks>macOS refuses to pair such a certificate with a private key, so a test sends it in place of a sound one for the same key.</remarks>
	public static X509Certificate2 CreateWithMalformedSubjectAltName(ECDsa key)
	{
		CertificateRequest request = new("CN=localhost", key, HashAlgorithmName.SHA256);
		request.CertificateExtensions.Add(new X509Extension("2.5.29.17", [0x30, 0x03, 0x02, 0x01, 0x05], critical: false));
		DateTimeOffset now = DateTimeOffset.UtcNow;
		return request.Create(request.SubjectName, X509SignatureGenerator.CreateForECDsa(key), now.AddMinutes(-1), now.AddDays(1), [1, 2, 3, 4]);
	}

	/// <summary>A self-signed localhost certificate made by CryptoBase.X509, as CertificateRequest takes no Ed25519 key.</summary>
	public static Certificate CreateEd25519SelfSigned(Ed25519 key)
	{
		return CreateEdDsaSelfSigned(key, SignatureAlgorithm.Ed25519);
	}

	/// <summary>A self-signed localhost certificate made by CryptoBase.X509, as CertificateRequest takes no Ed448 key.</summary>
	public static Certificate CreateEd448SelfSigned(Ed448 key)
	{
		return CreateEdDsaSelfSigned(key, SignatureAlgorithm.Ed448);
	}

	private static Certificate CreateEdDsaSelfSigned(ISignatureKey key, SignatureAlgorithm algorithm)
	{
		DateTimeOffset now = DateTimeOffset.UtcNow;
		return LocalhostBuilder().CreateSelfSigned(key, algorithm, now.AddMinutes(-1), now.AddDays(1));
	}

	/// <summary>
	/// A self-signed SM2-with-SM3 localhost certificate of <paramref name="key" /> made by CryptoBase.X509 with the default signer ID, as CertificateRequest takes no SM2 key.
	/// <paramref name="keyUsage" /> holds the usages of a critical key usage extension, or null for none.
	/// </summary>
	public static Certificate CreateSm2SelfSigned(SM2Key key, X509KeyUsageFlags? keyUsage = null)
	{
		CertificateBuilder builder = LocalhostBuilder();
		if (keyUsage is { } usages)
		{
			X509KeyUsageExtension extension = new(usages, true);
			builder.Extensions.Add(new CertificateExtension("2.5.29.15", extension.Critical, extension.RawData));
		}

		DateTimeOffset now = DateTimeOffset.UtcNow;
		return builder.CreateSelfSigned(key, SignatureAlgorithm.SM2SM3, now.AddMinutes(-1), now.AddDays(1));
	}

	/// <summary>A self-signed CA certificate made by CryptoBase.X509.</summary>
	public static Certificate CreateRoot(ISignatureKey key, SignatureAlgorithm algorithm)
	{
		X509BasicConstraintsExtension basicConstraints = new(true, false, 0, true);
		CertificateBuilder builder = new(new X500DistinguishedName(UniqueCaName("CN=Test Root")).RawData);
		builder.Extensions.Add(new CertificateExtension("2.5.29.19", basicConstraints.Critical, basicConstraints.RawData));
		DateTimeOffset now = DateTimeOffset.UtcNow;
		return builder.CreateSelfSigned(key, algorithm, now.AddMinutes(-1), now.AddDays(1));
	}

	/// <summary>A localhost certificate that <paramref name="root" /> issues by CryptoBase.X509, for keys that CertificateRequest does not take, such as SM2 ones.</summary>
	/// <remarks>
	/// It ends exactly when the root does, as CryptoBase.X509 rejects a leaf that outlives its issuer; a day from now, computed again, would pass the root's end whenever a second began in between.
	/// </remarks>
	public static Certificate CreateLeaf(Certificate root, ISignatureKey rootKey, SignatureAlgorithm algorithm, ISignatureKey key)
	{
		byte[] subjectPublicKeyInfo = new byte[key.SubjectPublicKeyInfoLength];
		int length = key.ExportSubjectPublicKeyInfo(subjectPublicKeyInfo);
		DateTimeOffset now = DateTimeOffset.UtcNow;
		return LocalhostBuilder().CreateSigned(root, rootKey, algorithm, SubjectPublicKeyInfo.Decode(subjectPublicKeyInfo.AsSpan(0, length)), now.AddMinutes(-1), root.NotAfter);
	}

	private static CertificateBuilder LocalhostBuilder()
	{
		X509Extension subjectAlternativeName = LocalhostName();
		CertificateBuilder builder = new(new X500DistinguishedName("CN=localhost").RawData);
		builder.Extensions.Add(new CertificateExtension(subjectAlternativeName.Oid?.Value ?? "2.5.29.17", subjectAlternativeName.Critical, subjectAlternativeName.RawData));
		return builder;
	}

	/// <summary>A P-256 CA certificate with its private key.</summary>
	public static X509Certificate2 CreateEcdsaRoot()
	{
		using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		CertificateRequest request = new($"CN=Test Root {Guid.NewGuid():N}", key, HashAlgorithmName.SHA256);
		request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
		return CreateSelfSigned(request, key, TimeSpan.FromDays(1));
	}

	/// <summary>An RSA CA certificate with its private key, self-signed with RSASSA-PKCS1-v1_5 and SHA-256.</summary>
	public static X509Certificate2 CreateRsaRoot(int keySize = 2048)
	{
		using RSA key = RSA.Create(keySize);
		CertificateRequest request = new($"CN=Test RSA Root {Guid.NewGuid():N}", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
		request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
		return CreateSelfSigned(request, key, TimeSpan.FromDays(1));
	}

	/// <summary>A certificate that <paramref name="generator" /> signs as <paramref name="issuer" />: a localhost certificate for CN=localhost, else a CA certificate.</summary>
	public static X509Certificate2 Create(string subject, PublicKey key, X500DistinguishedName issuer, X509SignatureGenerator generator)
	{
		CertificateRequest request = new(new X500DistinguishedName(subject), key, HashAlgorithmName.SHA256);
		if (subject is "CN=localhost")
		{
			request.CertificateExtensions.Add(LocalhostName());
		}
		else
		{
			request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
		}

		DateTimeOffset now = DateTimeOffset.UtcNow;
		return request.Create(issuer, generator, now.AddMinutes(-1), now.AddDays(1), RandomNumberGenerator.GetBytes(8));
	}

	/// <summary>
	/// A self-signed localhost certificate of X.509 version 1 or 2, which CertificateRequest does not make; neither version has extensions (RFC 5280, Section 4.1), so it has no subjectAltName.
	/// </summary>
	public static X509Certificate2 CreateOldVersion(ECDsa key, int version)
	{
		byte[] signatureAlgorithm = AlgorithmIdentifier("1.2.840.10045.4.3.2", nullParameters: false);
		byte[] name = new X500DistinguishedName("CN=localhost").RawData;
		DateTimeOffset now = DateTimeOffset.UtcNow;
		AsnWriter tbs = new(AsnEncodingRules.DER);
		using (tbs.PushSequence())
		{
			// version [0] EXPLICIT Version DEFAULT v1: a v1 certificate leaves it out, and v2 is 1.
			if (version is 2)
			{
				using (tbs.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true)))
				{
					tbs.WriteInteger(1);
				}
			}

			tbs.WriteInteger(0x0102030405060708);
			tbs.WriteEncodedValue(signatureAlgorithm);
			tbs.WriteEncodedValue(name);
			using (tbs.PushSequence())
			{
				tbs.WriteUtcTime(now.AddMinutes(-1));
				tbs.WriteUtcTime(now.AddDays(1));
			}

			tbs.WriteEncodedValue(name);
			tbs.WriteEncodedValue(key.ExportSubjectPublicKeyInfo());
		}

		byte[] toBeSigned = tbs.Encode();
		AsnWriter certificate = new(AsnEncodingRules.DER);
		using (certificate.PushSequence())
		{
			certificate.WriteEncodedValue(toBeSigned);
			certificate.WriteEncodedValue(signatureAlgorithm);
			certificate.WriteBitString(key.SignData(toBeSigned, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence));
		}

		using X509Certificate2 publicOnly = X509CertificateLoader.LoadCertificate(certificate.Encode());
		return WithPrivateKey(publicOnly, key);
	}

	public static byte[] AlgorithmIdentifier(string oid, bool nullParameters)
	{
		AsnWriter writer = new(AsnEncodingRules.DER);
		using (writer.PushSequence())
		{
			writer.WriteObjectIdentifier(oid);
			if (nullParameters)
			{
				writer.WriteNull();
			}
		}

		return writer.Encode();
	}

	/// <summary>An id-RSASSA-PSS AlgorithmIdentifier with <paramref name="parameters" />, or without when null.</summary>
	public static byte[] PssAlgorithmIdentifier(byte[]? parameters)
	{
		AsnWriter writer = new(AsnEncodingRules.DER);
		using (writer.PushSequence())
		{
			writer.WriteObjectIdentifier(RsassaPssOid);
			if (parameters is not null)
			{
				writer.WriteEncodedValue(parameters);
			}
		}

		return writer.Encode();
	}

	/// <summary>The SubjectPublicKeyInfo of <paramref name="key" /> as an id-RSASSA-PSS key with <paramref name="parameters" />, or without when null.</summary>
	public static byte[] PssSubjectPublicKeyInfo(RSA key, byte[]? parameters)
	{
		AsnWriter writer = new(AsnEncodingRules.DER);
		using (writer.PushSequence())
		{
			writer.WriteEncodedValue(PssAlgorithmIdentifier(parameters));
			writer.WriteBitString(key.ExportRSAPublicKey());
		}

		return writer.Encode();
	}

	/// <summary>
	/// A PrivateKeyInfo (RFC 5958) of <paramref name="key" /> as an id-RSASSA-PSS key with <paramref name="parameters" />, which .NET exports only as rsaEncryption.
	/// </summary>
	public static byte[] PssPrivateKeyInfo(RSA key, byte[]? parameters)
	{
		byte[] rsaPrivateKey = key.ExportRSAPrivateKey();
		try
		{
			AsnWriter writer = new(AsnEncodingRules.DER);
			using (writer.PushSequence())
			{
				writer.WriteInteger(0);
				writer.WriteEncodedValue(PssAlgorithmIdentifier(parameters));
				writer.WriteOctetString(rsaPrivateKey);
			}

			return writer.Encode();
		}
		finally
		{
			CryptographicOperations.ZeroMemory(rsaPrivateKey);
		}
	}

	/// <summary>A localhost certificate that <paramref name="root" /> issues for <paramref name="key" /> as an id-RSASSA-PSS key; TestCredentials.PssKey gives its private key.</summary>
	public static X509Certificate2 CreatePssCertificate(RSA key, byte[]? parameters, X509Certificate2 root)
	{
		PublicKey publicKey = new(new Oid(RsassaPssOid), parameters is null ? null : new AsnEncodedData(parameters), new AsnEncodedData(key.ExportRSAPublicKey()));
		return Issue(new CertificateRequest(new X500DistinguishedName("CN=localhost"), publicKey, HashAlgorithmName.SHA256), root);
	}

	/// <summary>A localhost certificate that <paramref name="root" /> issues for a public key of any algorithm.</summary>
	public static X509Certificate2 CreateCertificate(byte[] subjectPublicKeyInfo, X509Certificate2 root)
	{
		PublicKey publicKey = PublicKey.CreateFromSubjectPublicKeyInfo(subjectPublicKeyInfo, out _);
		return Issue(new CertificateRequest(new X500DistinguishedName("CN=localhost"), publicKey, HashAlgorithmName.SHA256), root);
	}

	/// <summary>RSASSA-PSS-params (RFC 4055, Section 3.1); TLS takes only MGF1 with the same hash and a salt as long as the hash.</summary>
	public static byte[] PssParameters(string hashOid, string mgfHashOid, int saltLength)
	{
		AsnWriter writer = new(AsnEncodingRules.DER);
		using (writer.PushSequence())
		{
			using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true)))
			{
				WriteHashAlgorithm(writer, hashOid);
			}

			using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 1, true)))
			{
				using (writer.PushSequence())
				{
					writer.WriteObjectIdentifier("1.2.840.113549.1.1.8");
					WriteHashAlgorithm(writer, mgfHashOid);
				}
			}

			using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 2, true)))
			{
				writer.WriteInteger(saltLength);
			}
		}

		return writer.Encode();
	}

	/// <summary>
	/// Signs with <paramref name="key" /> by RSASSA-PSS with SHA-256, MGF1 with SHA-256 and a salt of <paramref name="saltLength" /> bytes (RFC 8017, Section 8.1.1), which RSASignaturePadding.Pss makes only as long as the hash, and which the library verifies only so.
	/// </summary>
	public static SignatureGenerator PssSha256Generator(RSA key, int saltLength)
	{
		const string sha256Oid = "2.16.840.1.101.3.4.2.1";
		return new SignatureGenerator(key, PssAlgorithmIdentifier(PssParameters(sha256Oid, sha256Oid, saltLength)), data =>
		{
			RSAParameters parameters = key.ExportParameters(true);
			BigInteger modulus = new(parameters.Modulus, isUnsigned: true, isBigEndian: true);
			int encodedBits = (int)modulus.GetBitLength() - 1;
			int encodedLength = (encodedBits + 7) / 8;
			byte[] salt = RandomNumberGenerator.GetBytes(saltLength);
			byte[] hash = SHA256.HashData([.. new byte[8], .. SHA256.HashData(data), .. salt]);
			// EMSA-PSS-ENCODE (RFC 8017, Section 9.1.1): DB = PS || 0x01 || salt, masked by MGF1 of the hash (Appendix B.2.1).
			byte[] block = new byte[encodedLength - hash.Length - 1];
			block[^(saltLength + 1)] = 1;
			salt.CopyTo(block, block.Length - saltLength);
			byte[] seed = [.. hash, 0, 0, 0, 0];
			for (int offset = 0, counter = 0; offset < block.Length; offset += hash.Length, ++counter)
			{
				BinaryPrimitives.WriteInt32BigEndian(seed.AsSpan(hash.Length), counter);
				byte[] mask = SHA256.HashData(seed);
				for (int i = 0; i < mask.Length && offset + i < block.Length; ++i)
				{
					block[offset + i] ^= mask[i];
				}
			}

			block[0] &= (byte)(0xFF >> ((8 * encodedLength) - encodedBits));
			BigInteger signature = BigInteger.ModPow(new BigInteger([.. block, .. hash, 0xBC], isUnsigned: true, isBigEndian: true), new BigInteger(parameters.D, isUnsigned: true, isBigEndian: true), modulus);
			byte[] encoded = new byte[parameters.Modulus!.Length];
			_ = signature.TryWriteBytes(encoded.AsSpan(encoded.Length - signature.GetByteCount(isUnsigned: true)), out _, isUnsigned: true, isBigEndian: true);
			return encoded;
		});
	}

	private static X509Certificate2 CreateEcdsaSelfSigned(string subject, Action<SubjectAlternativeNameBuilder> addNames, TimeSpan validity)
	{
		using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		CertificateRequest request = new(subject, key, HashAlgorithmName.SHA256);
		SubjectAlternativeNameBuilder names = new();
		addNames(names);
		request.CertificateExtensions.Add(names.Build());
		return CreateSelfSigned(request, key, validity);
	}

	private static X509Certificate2 Issue(CertificateRequest request, X509Certificate2 root)
	{
		using ECDsa rootKey = PrivateEcdsaKey(root) ?? throw new ArgumentException("The root has no ECDSA private key.", nameof(root));
		request.CertificateExtensions.Add(LocalhostName());
		DateTimeOffset now = DateTimeOffset.UtcNow;
		return request.Create(root.SubjectName, X509SignatureGenerator.CreateForECDsa(rootKey), now.AddMinutes(-1), now.AddDays(1), RandomNumberGenerator.GetBytes(8));
	}

	private static X509Extension LocalhostName()
	{
		SubjectAlternativeNameBuilder names = new();
		names.AddDnsName("localhost");
		return names.Build();
	}

	private static void WriteHashAlgorithm(AsnWriter writer, string oid)
	{
		using (writer.PushSequence())
		{
			writer.WriteObjectIdentifier(oid);
			writer.WriteNull();
		}
	}

	/// <summary>
	/// Creates a self-signed certificate valid from one minute ago until <paramref name="validity" /> from now, storing its private key separately.
	/// </summary>
	public static X509Certificate2 CreateSelfSigned(CertificateRequest request, AsymmetricAlgorithm key, TimeSpan validity)
	{
		X509SignatureGenerator generator = key is RSA rsa ? X509SignatureGenerator.CreateForRSA(rsa, RSASignaturePadding.Pkcs1) : X509SignatureGenerator.CreateForECDsa((ECDsa)key);
		DateTimeOffset now = DateTimeOffset.UtcNow;
		using X509Certificate2 certificate = request.Create(request.SubjectName, generator, now.AddMinutes(-1), now + validity, RandomNumberGenerator.GetBytes(8));
		return WithPrivateKey(certificate, key);
	}

	/// <summary>Signs with <paramref name="sign" /> under <paramref name="algorithmIdentifier" />, whatever hash .NET asks for, for algorithms .NET no longer signs with.</summary>
	public sealed class SignatureGenerator(AsymmetricAlgorithm key, byte[] algorithmIdentifier, Func<byte[], byte[]> sign) : X509SignatureGenerator
	{
		public override byte[] GetSignatureAlgorithmIdentifier(HashAlgorithmName hashAlgorithm)
		{
			return algorithmIdentifier;
		}

		public override byte[] SignData(byte[] data, HashAlgorithmName hashAlgorithm)
		{
			return sign(data);
		}

		protected override PublicKey BuildPublicKey()
		{
			return new PublicKey(key);
		}
	}

	/// <summary>A unique CA name, so the platform's chain engine cannot mix the CA up with those of other tests or earlier runs.</summary>
	public static string UniqueCaName(string prefix)
	{
		return $"{prefix} {Guid.NewGuid():N}";
	}
}
