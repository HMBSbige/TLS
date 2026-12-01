using CryptoBase.Abstractions.Signatures;
using CryptoBase.Rsa;
using System.Formats.Asn1;
using System.Numerics;
using System.Security.Cryptography;
using Tls.Crypto.Primitives;

namespace Tls.Tests.Primitives;

/// <summary>id-RSASSA-PSS parameters, encoded, or <see langword="null" /> for none, and the algorithms a key with them supports, or <see langword="null" /> if it is refused.</summary>
public sealed record PssParametersCase(string Name, byte[]? Parameters, SignatureAlgorithm[]? Supported)
{
	public override string ToString()
	{
		return Name;
	}
}

/// <summary>
/// Peer RSA keys, CryptoBase's <see cref="RsaKey" /> behind <see cref="RsaPeerKeys" />: id-RSASSA-PSS keys are accepted only with the parameters that TLS 1.3 allows, and RSASSA-PKCS1-v1_5 verifies as RFC 5246 and RFC 9963 require.
/// </summary>
/// <remarks>These test what RsaPeerKeys adds and the behavior of RsaKey that a TLS requirement rests on; CryptoBase tests the rest of RsaKey.</remarks>
[RunsTls]
[RunsDtls]
public class RsaPeerKeysTests
{
	private const string Sha256Oid = "2.16.840.1.101.3.4.2.1";
	private const string Sha384Oid = "2.16.840.1.101.3.4.2.2";
	private const string Sha512Oid = "2.16.840.1.101.3.4.2.3";
	private const string Sha1Oid = "1.3.14.3.2.26";
	private const string Mgf1Oid = "1.2.840.113549.1.1.8";

	private static readonly SignatureAlgorithm[] PssAlgorithms = [SignatureAlgorithm.RsaPssSha256, SignatureAlgorithm.RsaPssSha384, SignatureAlgorithm.RsaPssSha512];
	private static readonly SignatureAlgorithm[] RsaAlgorithms = [SignatureAlgorithm.RsaPkcs1Sha256, SignatureAlgorithm.RsaPkcs1Sha384, SignatureAlgorithm.RsaPkcs1Sha512, .. PssAlgorithms];
	private static readonly byte[] Pkcs8 = CreatePkcs8(2048);

	public static IEnumerable<Func<PssParametersCase>> PssParameterCases()
	{
		PssParameters sha256 = new(Sha256Oid, Sha256Oid, 32);

		yield return () => new PssParametersCase("absent", null, PssAlgorithms);
		yield return () => new PssParametersCase("SHA-256", sha256.Encode(), [SignatureAlgorithm.RsaPssSha256]);
		yield return () => new PssParametersCase("SHA-384", new PssParameters(Sha384Oid, Sha384Oid, 48).Encode(), [SignatureAlgorithm.RsaPssSha384]);
		yield return () => new PssParametersCase("SHA-512", new PssParameters(Sha512Oid, Sha512Oid, 64).Encode(), [SignatureAlgorithm.RsaPssSha512]);
		yield return () => new PssParametersCase("hashes without NULL", (sha256 with { NullHashParameters = false }).Encode(), [SignatureAlgorithm.RsaPssSha256]);
		yield return () => new PssParametersCase("explicit trailer field 1", (sha256 with { TrailerField = 1 }).Encode(), [SignatureAlgorithm.RsaPssSha256]);
		yield return () => new PssParametersCase("NULL", [0x05, 0x00], null);
		yield return () => new PssParametersCase("all defaults, which name SHA-1", new PssParameters(null, null, null).Encode(), null);
		yield return () => new PssParametersCase("SHA-1", new PssParameters(Sha1Oid, Sha1Oid, 20).Encode(), null);
		yield return () => new PssParametersCase("SHA-224", new PssParameters("2.16.840.1.101.3.4.2.4", "2.16.840.1.101.3.4.2.4", 28).Encode(), null);
		yield return () => new PssParametersCase("salt shorter than the hash", (sha256 with { SaltLength = 20 }).Encode(), null);
		yield return () => new PssParametersCase("salt longer than the hash", (sha256 with { SaltLength = 64 }).Encode(), null);
		yield return () => new PssParametersCase("MGF1 with SHA-1", (sha256 with { MgfHash = Sha1Oid }).Encode(), null);
		yield return () => new PssParametersCase("MGF1 with another hash", new PssParameters(Sha512Oid, Sha256Oid, 64).Encode(), null);
		yield return () => new PssParametersCase("no hash", (sha256 with { Hash = null }).Encode(), null);
		yield return () => new PssParametersCase("no mask generation function", (sha256 with { MgfHash = null }).Encode(), null);
		yield return () => new PssParametersCase("no salt length", (sha256 with { SaltLength = null }).Encode(), null);
		yield return () => new PssParametersCase("trailer field 2", (sha256 with { TrailerField = 2 }).Encode(), null);
		yield return () => new PssParametersCase("another mask generation function", (sha256 with { Mgf = "1.2.840.113549.1.1.9" }).Encode(), null);
		yield return () => new PssParametersCase("hash with an INTEGER parameter", (sha256 with { IntegerHashParameter = true }).Encode(), null);
		yield return () => new PssParametersCase("fields out of order", (sha256 with { MgfFirst = true }).Encode(), null);
		yield return () => new PssParametersCase("extra field", (sha256 with { ExtraField = true }).Encode(), null);
		yield return () => new PssParametersCase("trailing data", [.. sha256.Encode(), 0x05, 0x00], null);
	}

	[Test]
	[Covers("9846-4.3.3-9")]
	[MethodDataSource(nameof(PssParameterCases))]
	public async Task PssKey_IsTakenOnlyWithTheParametersThatTlsAllows(PssParametersCase parameters)
	{
		using RSA bcl = RSA.Create();
		bcl.ImportPkcs8PrivateKey(Pkcs8, out _);
		byte[] subjectPublicKeyInfo = SubjectPublicKeyInfo(PssAlgorithmIdentifier(parameters.Parameters), bcl.ExportRSAPublicKey());

		if (parameters.Supported is not { } supported)
		{
			await Assert.That(() => Import(subjectPublicKeyInfo)).Throws<ArgumentException>();
			return;
		}

		using RsaKey key = Import(subjectPublicKeyInfo);

		await Assert.That(Supported(key)).IsEqualTo(Names(supported));
		await Assert.That(Convert.ToHexString(ExportSubjectPublicKeyInfo(key))).IsEqualTo(Convert.ToHexString(subjectPublicKeyInfo));

		foreach (SignatureAlgorithm algorithm in supported)
		{
			(HashAlgorithmName hash, RSASignaturePadding padding) = ToBcl(algorithm);

			await Assert.That(key.Verify(algorithm, [1], bcl.SignData((byte[])[1], hash, padding))).IsTrue();
		}
	}

	[Test]
	public async Task Import_RefusesWhatTlsDoesNotAllow()
	{
		using RSA bcl = RSA.Create();
		bcl.ImportPkcs8PrivateKey(Pkcs8, out _);
		byte[] rsaPublicKey = bcl.ExportRSAPublicKey();
		using ECDsa ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		byte[] absentParameters = [0x30, 0x0B, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01];
		byte[] shortModulus = new byte[48];
		shortModulus.AsSpan().Fill(0xC3);
		List<byte[]> invalid =
		[
			[],
			ecdsa.ExportSubjectPublicKeyInfo(),
			SubjectPublicKeyInfo(absentParameters, rsaPublicKey),
			[.. bcl.ExportSubjectPublicKeyInfo(), 0]
		];

		foreach (byte[] source in invalid)
		{
			await Assert.That(() => Import(source)).Throws<ArgumentException>();
		}

		// RsaKey takes no modulus under 512 bits; CertificateKey refuses such a peer key as it does any under 2048.
		await Assert.That(() => Import(SubjectPublicKeyInfo(RsaEncryption(), RsaPublicKey(shortModulus, [1, 0, 1])))).Throws<NotSupportedException>();
	}

	[Test]
	public async Task VerifyPkcs1WithNullParameters_RejectsMalformedSignaturesWithoutThrowing()
	{
		using RsaKey key = RsaKey.ImportPkcs8PrivateKey(Pkcs8);
		byte[] message = "message"u8.ToArray();
		byte[] pkcs1 = Sign(key, SignatureAlgorithm.RsaPkcs1Sha256, message);
		byte[] ones = new byte[256];
		ones.AsSpan().Fill(0xFF);
		using RSA bcl = RSA.Create();
		bcl.ImportPkcs8PrivateKey(Pkcs8, out _);
		byte[] modulus = bcl.ExportParameters(false).Modulus ?? [];
		Dictionary<string, (SignatureAlgorithm Algorithm, byte[] Signature)> invalid = new()
		{
			["empty"] = (SignatureAlgorithm.RsaPkcs1Sha256, []),
			["one byte short"] = (SignatureAlgorithm.RsaPkcs1Sha256, pkcs1.AsSpan(1).ToArray()),
			["one byte long"] = (SignatureAlgorithm.RsaPkcs1Sha256, [0, .. pkcs1]),
			["zero"] = (SignatureAlgorithm.RsaPkcs1Sha256, new byte[256]),
			["all ones, above the modulus"] = (SignatureAlgorithm.RsaPkcs1Sha256, ones),
			["the modulus"] = (SignatureAlgorithm.RsaPkcs1Sha256, modulus),
			["RSASSA-PSS"] = (SignatureAlgorithm.RsaPkcs1Sha256, Sign(key, SignatureAlgorithm.RsaPssSha256, message)),
			["another hash"] = (SignatureAlgorithm.RsaPkcs1Sha384, pkcs1)
		};

		await Assert.That(RsaPeerKeys.VerifyPkcs1WithNullParameters(key, SignatureAlgorithm.RsaPkcs1Sha256, message, pkcs1)).IsTrue();

		foreach ((string name, (SignatureAlgorithm algorithm, byte[] signature)) in invalid)
		{
			await Assert.That(RsaPeerKeys.VerifyPkcs1WithNullParameters(key, algorithm, message, signature)).IsFalse().Because(name);
		}
	}

	// RFC 5246, Section 4.7 requires accepting the DigestInfo with and without the NULL parameters.
	// RsaKey verifies both, which CryptoBase tests; this pins what TLS asks of it, should it come to take the encoding with NULL alone.
	[Test]
	[Covers("5246-4.7-3")]
	[Arguments(SignatureAlgorithm.RsaPkcs1Sha256)]
	[Arguments(SignatureAlgorithm.RsaPkcs1Sha384)]
	[Arguments(SignatureAlgorithm.RsaPkcs1Sha512)]
	public async Task Pkcs1Signature_VerifiesWithTheDigestInfoWithOrWithoutNullParameters(SignatureAlgorithm algorithm)
	{
		using RsaKey key = RsaKey.ImportPkcs8PrivateKey(Pkcs8);
		using RsaKey peer = Import(ExportSubjectPublicKeyInfo(key));
		byte[] message = "message"u8.ToArray();
		byte[] withNull = SignWithDigestInfo(algorithm, message, nullParameters: true);
		byte[] withoutNull = SignWithDigestInfo(algorithm, message, nullParameters: false);

		await Assert.That(Convert.ToHexString(withNull)).IsEqualTo(Convert.ToHexString(Sign(key, algorithm, message)));
		await Assert.That(peer.Verify(algorithm, message, withNull)).IsTrue();
		await Assert.That(peer.Verify(algorithm, message, withoutNull)).IsTrue();
		await Assert.That(peer.Verify(algorithm, "massage"u8, withoutNull)).IsFalse();
	}

	// RFC 9963, Section 4: the legacy code points of 1.3 take only the DigestInfo with the NULL parameters, so a signature without them fails.
	[Test]
	[Covers("9963-4-1")]
	[Covers("9963-4-3")]
	[Arguments(SignatureAlgorithm.RsaPkcs1Sha256)]
	[Arguments(SignatureAlgorithm.RsaPkcs1Sha384)]
	[Arguments(SignatureAlgorithm.RsaPkcs1Sha512)]
	public async Task VerifyPkcs1WithNullParameters_TakesTheDigestInfoWithNullParametersAlone(SignatureAlgorithm algorithm)
	{
		using RsaKey key = RsaKey.ImportPkcs8PrivateKey(Pkcs8);
		using RsaKey peer = Import(ExportSubjectPublicKeyInfo(key));
		byte[] message = "message"u8.ToArray();
		byte[] withNull = SignWithDigestInfo(algorithm, message, nullParameters: true);

		await Assert.That(Convert.ToHexString(withNull)).IsEqualTo(Convert.ToHexString(Sign(key, algorithm, message)));
		await Assert.That(RsaPeerKeys.VerifyPkcs1WithNullParameters(peer, algorithm, message, withNull)).IsTrue();
		await Assert.That(RsaPeerKeys.VerifyPkcs1WithNullParameters(peer, algorithm, message, SignWithDigestInfo(algorithm, message, nullParameters: false))).IsFalse();
		await Assert.That(RsaPeerKeys.VerifyPkcs1WithNullParameters(peer, algorithm, "massage"u8, withNull)).IsFalse();
	}

	[Test]
	[Covers("9963-4-1")]
	public async Task VerifyPkcs1WithNullParameters_TakesRsaPkcs1Alone()
	{
		using RsaKey key = RsaKey.ImportPkcs8PrivateKey(Pkcs8);
		byte[] message = "message"u8.ToArray();

		await Assert.That(() => RsaPeerKeys.VerifyPkcs1WithNullParameters(key, SignatureAlgorithm.RsaPssSha256, message, Sign(key, SignatureAlgorithm.RsaPssSha256, message))).Throws<ArgumentException>();
	}

	private static RsaKey Import(byte[] subjectPublicKeyInfo)
	{
		return RsaPeerKeys.ImportSubjectPublicKeyInfo(CryptoBase.X509.SubjectPublicKeyInfo.Decode(subjectPublicKeyInfo));
	}

	/// <summary>
	/// Builds an RSASSA-PKCS1-v1_5 signature using <see cref="Pkcs8" /> so the DigestInfo AlgorithmIdentifier can be tested with and without its NULL parameters (RFC 8017, Sections 8.2.1 and 9.2, Note 1).
	/// With the NULL, the signature is the one that RsaKey makes, which the tests check, so the encoding without it differs from a right one in the parameters alone.
	/// </summary>
	private static byte[] SignWithDigestInfo(SignatureAlgorithm algorithm, ReadOnlySpan<byte> message, bool nullParameters)
	{
		(HashAlgorithmName hash, byte hashNode) = algorithm switch
		{
			SignatureAlgorithm.RsaPkcs1Sha256 => (HashAlgorithmName.SHA256, (byte)0x01),
			SignatureAlgorithm.RsaPkcs1Sha384 => (HashAlgorithmName.SHA384, (byte)0x02),
			_ => (HashAlgorithmName.SHA512, (byte)0x03)
		};
		byte[] digest = CryptographicOperations.HashData(hash, message);
		byte[] hashOid = [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, hashNode];
		byte[] algorithmIdentifier = nullParameters ? [0x30, 0x0D, .. hashOid, 0x05, 0x00] : [0x30, 0x0B, .. hashOid];
		byte[] digestInfo = [0x30, (byte)(algorithmIdentifier.Length + 2 + digest.Length), .. algorithmIdentifier, 0x04, (byte)digest.Length, .. digest];

		using RSA bcl = RSA.Create();
		bcl.ImportPkcs8PrivateKey(Pkcs8, out _);
		RSAParameters parameters = bcl.ExportParameters(true);
		byte[] modulus = parameters.Modulus ?? throw new InvalidOperationException("No modulus.");
		byte[] privateExponent = parameters.D ?? throw new InvalidOperationException("No private exponent.");

		// EM = 0x00 || 0x01 || PS || 0x00 || T, with PS all 0xFF (RFC 8017, Section 9.2).
		byte[] encoded = new byte[modulus.Length];
		encoded[1] = 0x01;
		encoded.AsSpan(2, encoded.Length - digestInfo.Length - 3).Fill(0xFF);
		digestInfo.CopyTo(encoded.AsSpan(encoded.Length - digestInfo.Length));
		BigInteger representative = BigInteger.ModPow(new BigInteger(encoded, isUnsigned: true, isBigEndian: true), new BigInteger(privateExponent, isUnsigned: true, isBigEndian: true), new BigInteger(modulus, isUnsigned: true, isBigEndian: true));
		byte[] signature = new byte[modulus.Length];
		representative.TryWriteBytes(signature.AsSpan(signature.Length - representative.GetByteCount(isUnsigned: true)), out _, isUnsigned: true, isBigEndian: true);
		return signature;
	}

	private static byte[] CreatePkcs8(int keySizeInBits)
	{
		using RSA rsa = RSA.Create(keySizeInBits);
		return rsa.ExportPkcs8PrivateKey();
	}

	private static string Supported(ISignatureKey key)
	{
		return Names(RsaAlgorithms.Where(key.Supports));
	}

	private static string Names(IEnumerable<SignatureAlgorithm> algorithms)
	{
		return string.Join(", ", algorithms.Order());
	}

	private static (HashAlgorithmName Hash, RSASignaturePadding Padding) ToBcl(SignatureAlgorithm algorithm)
	{
		return algorithm switch
		{
			SignatureAlgorithm.RsaPkcs1Sha256 => (HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1),
			SignatureAlgorithm.RsaPkcs1Sha384 => (HashAlgorithmName.SHA384, RSASignaturePadding.Pkcs1),
			SignatureAlgorithm.RsaPkcs1Sha512 => (HashAlgorithmName.SHA512, RSASignaturePadding.Pkcs1),
			SignatureAlgorithm.RsaPssSha256 => (HashAlgorithmName.SHA256, RSASignaturePadding.Pss),
			SignatureAlgorithm.RsaPssSha384 => (HashAlgorithmName.SHA384, RSASignaturePadding.Pss),
			_ => (HashAlgorithmName.SHA512, RSASignaturePadding.Pss)
		};
	}

	private static byte[] Sign(ISignatureKey key, SignatureAlgorithm algorithm, ReadOnlySpan<byte> message)
	{
		byte[] signature = new byte[key.GetMaxSignatureLength(algorithm)];
		return signature.AsSpan(0, key.Sign(algorithm, message, signature)).ToArray();
	}

	private static byte[] ExportSubjectPublicKeyInfo(ISignatureKey key)
	{
		byte[] buffer = new byte[key.SubjectPublicKeyInfoLength];
		key.ExportSubjectPublicKeyInfo(buffer);
		return buffer;
	}

	private static byte[] RsaEncryption()
	{
		return [0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01, 0x05, 0x00];
	}

	// AlgorithmIdentifier of id-RSASSA-PSS followed by the parameters as they are, which keep the contents under 128 bytes.
	private static byte[] PssAlgorithmIdentifier(byte[]? parameters)
	{
		byte[] contents = [0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0A, .. parameters ?? []];
		return [0x30, (byte)contents.Length, .. contents];
	}

	private static byte[] SubjectPublicKeyInfo(ReadOnlySpan<byte> algorithmIdentifier, ReadOnlySpan<byte> rsaPublicKey)
	{
		AsnWriter writer = new(AsnEncodingRules.DER);

		using (writer.PushSequence())
		{
			writer.WriteEncodedValue(algorithmIdentifier);
			writer.WriteBitString(rsaPublicKey);
		}

		return writer.Encode();
	}

	// RSAPublicKey with INTEGER contents given as they are.
	private static byte[] RsaPublicKey(ReadOnlySpan<byte> modulus, ReadOnlySpan<byte> exponent)
	{
		AsnWriter writer = new(AsnEncodingRules.DER);

		using (writer.PushSequence())
		{
			writer.WriteIntegerUnsigned(modulus);
			writer.WriteInteger(exponent);
		}

		return writer.Encode();
	}

	/// <summary>RSASSA-PSS-params (RFC 4055, Section 3.1) with explicit tags; a null field is left out, and the other properties break the encoding in the ways their names say.</summary>
	private sealed record PssParameters(string? Hash, string? MgfHash, int? SaltLength)
	{
		public int? TrailerField { get; init; }

		public bool NullHashParameters { get; init; } = true;

		public bool IntegerHashParameter { get; init; }

		public string Mgf { get; init; } = Mgf1Oid;

		public bool MgfFirst { get; init; }

		public bool ExtraField { get; init; }

		public byte[] Encode()
		{
			AsnWriter writer = new(AsnEncodingRules.DER);

			using (writer.PushSequence())
			{
				if (MgfFirst)
				{
					WriteMgf(writer);
					WriteHash(writer);
				}
				else
				{
					WriteHash(writer);
					WriteMgf(writer);
				}

				WriteInteger(writer, 2, SaltLength);
				WriteInteger(writer, 3, TrailerField);
				WriteInteger(writer, 4, ExtraField ? 0 : null);
			}

			return writer.Encode();
		}

		private static void WriteInteger(AsnWriter writer, int tagNumber, int? value)
		{
			if (value is not { } integer)
			{
				return;
			}

			using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, tagNumber, true)))
			{
				writer.WriteInteger(integer);
			}
		}

		private void WriteHash(AsnWriter writer)
		{
			if (Hash is null)
			{
				return;
			}

			using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true)))
			{
				WriteHashAlgorithm(writer, Hash);
			}
		}

		private void WriteMgf(AsnWriter writer)
		{
			if (MgfHash is null)
			{
				return;
			}

			using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 1, true)))
			{
				using (writer.PushSequence())
				{
					writer.WriteObjectIdentifier(Mgf);
					WriteHashAlgorithm(writer, MgfHash);
				}
			}
		}

		private void WriteHashAlgorithm(AsnWriter writer, string oid)
		{
			using (writer.PushSequence())
			{
				writer.WriteObjectIdentifier(oid);

				if (IntegerHashParameter)
				{
					writer.WriteInteger(0);
				}
				else if (NullHashParameters)
				{
					writer.WriteNull();
				}
			}
		}
	}
}
