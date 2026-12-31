using CryptoBase.Abstractions.Signatures;
using CryptoBase.Signatures;
using CryptoBase.Signatures.Ecdsa;
using CryptoBase.Signatures.EdDsa;
using CryptoBase.Signatures.MLDsa;
using CryptoBase.X509;
using System.Formats.Asn1;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Tls;

namespace Interop;

internal sealed record Authority(Certificate Certificate, string File)
{
	/// <param name="checksRevocation">Enables offline revocation checking, which requires a staple because the test trust store has no CRLs.</param>
	public ICertificateValidator CreateValidator(bool checksRevocation = false)
	{
		return new TrustAnchorCertificateValidator([Certificate], static subjectPublicKeyInfo => SignatureKey.ImportSubjectPublicKeyInfo(subjectPublicKeyInfo))
		{
			RevocationMode = checksRevocation ? X509RevocationMode.Offline : X509RevocationMode.NoCheck
		};
	}
}

/// <summary>A certificate chain and private key in library and PEM formats.</summary>
internal sealed record Credential(Certificate Certificate, ISignatureKey Key, string CertificateFile, string KeyFile, Authority? Intermediate = null)
{
	public TlsCertificateContext Context()
	{
		return TlsCertificateContext.Create(Intermediate is null ? [Certificate] : [Certificate, Intermediate.Certificate], Key);
	}
}

internal sealed record OcspResponseFile(byte[] Encoded, string File);

/// <summary>Roots made fresh for each run, and the credentials they issue.</summary>
internal sealed class Credentials
{
	public const string ServerName = "interop.test";

	public const string EchPublicName = "public.example";

	/// <summary>Leaf used for both the good and revoked stapled responses.</summary>
	public const CredentialKind StapledKind = CredentialKind.EcdsaP256;

	private const string EcdsaWithSha256Oid = "1.2.840.10045.4.3.2";

	private const string BasicOcspResponseOid = "1.3.6.1.5.5.7.48.1.1";

	private readonly Dictionary<CredentialKind, Credential> _servers = [];

	private readonly Dictionary<CredentialKind, Credential> _clients = [];

	private readonly Authority _root;

	private readonly MLDsaCredentials _mlDsa;

	public Credentials(string directory)
	{
		Directory.CreateDirectory(directory);
		DateTimeOffset now = DateTimeOffset.UtcNow;
		using EcdsaP256 rootKey = EcdsaP256.GenerateKey();
		_root = CreateRoot(directory, "root", now, rootKey);
		foreach (CredentialKind kind in Enum.GetValues<CredentialKind>())
		{
			_servers[kind] = Issue(directory, $"server-{kind}", kind, _root.Certificate, rootKey, "localhost");
		}

		foreach (CredentialKind kind in (CredentialKind[])[CredentialKind.EcdsaP256, CredentialKind.Rsa, CredentialKind.MLDsa87])
		{
			_clients[kind] = Issue(directory, $"client-{kind}", kind, _root.Certificate, rootKey, "client");
		}

		Certificate stapled = _servers[StapledKind].Certificate;
		GoodOcspResponse = WriteOcspResponse(directory, "ocsp-good.der", stapled, _root.Certificate, rootKey, revoked: false, now);
		RevokedOcspResponse = WriteOcspResponse(directory, "ocsp-revoked.der", stapled, _root.Certificate, rootKey, revoked: true, now);
		TrustAnchors = new TrustAnchorCredentials(directory, now, _servers[CredentialKind.EcdsaP256], _clients[CredentialKind.EcdsaP256]);
		_mlDsa = CreateMLDsaChains(directory, now, _root.Certificate, rootKey);
	}

	/// <summary>Good status for the <see cref="StapledKind" /> leaf, valid from one hour before generation until one day after.</summary>
	public OcspResponseFile GoodOcspResponse { get; }

	/// <summary>Revoked status with the same validity window as <see cref="GoodOcspResponse" /> and revocation time equal to thisUpdate.</summary>
	public OcspResponseFile RevokedOcspResponse { get; }

	public TrustAnchorCredentials TrustAnchors { get; }

	public (Authority Root, Credential Server, Credential? Client) For(InteropCase @case)
	{
		return @case.Parameter switch
		{
			InteropCase.MLDsaChain => (_mlDsa.Root, _mlDsa.Server, @case.ClientCredential is null ? null : _mlDsa.Client),
			InteropCase.CrossSigned or InteropCase.CrossSignedStrict => (_root, _mlDsa.CrossSignedServer, null),
			_ => (_root, _servers[@case.ServerCredential], @case.ClientCredential is { } kind ? _clients[kind] : null)
		};
	}

	private sealed record MLDsaCredentials(Authority Root, Credential Server, Credential Client, Credential CrossSignedServer);

	private static MLDsaCredentials CreateMLDsaChains(string directory, DateTimeOffset now, Certificate ecdsaRoot, ISignatureKey ecdsaKey)
	{
		using MLDsa65 rootKey = MLDsa65.GenerateKey();
		Authority root = CreateRoot(directory, "mldsa-root", now, rootKey);
		using MLDsa65 intermediateKey = MLDsa65.GenerateKey();
		byte[] subject = new X500DistinguishedName("CN=Interop ML-DSA Intermediate").RawData;
		SubjectPublicKeyInfo publicKey = PublicKey(intermediateKey);
		Authority intermediate = WriteAuthority(directory, "mldsa-intermediate", CertifyAuthority(root.Certificate, rootKey, subject, publicKey));
		// Reuse the leaf and its issuer's key so only the signature on the intermediate needs ECDSA.
		Authority crossSigned = WriteAuthority(directory, "mldsa-cross-signed", CertifyAuthority(ecdsaRoot, ecdsaKey, subject, publicKey));
		Credential server = Issue(directory, "server-mldsa-chain", CredentialKind.MLDsa65, intermediate.Certificate, intermediateKey, "localhost") with { Intermediate = intermediate };
		Credential client = Issue(directory, "client-mldsa-chain", CredentialKind.MLDsa65, intermediate.Certificate, intermediateKey, "client") with { Intermediate = intermediate };
		return new MLDsaCredentials(root, server, client, server with { Intermediate = crossSigned });
	}

	public static Authority CreateRoot(string directory, string name, DateTimeOffset now, ISignatureKey key)
	{
		CertificateBuilder builder = new(new X500DistinguishedName($"CN=Interop Root {Guid.NewGuid():N}").RawData);
		AddExtension(builder, new X509BasicConstraintsExtension(true, false, 0, true));
		AddExtension(builder, new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
		Certificate certificate = builder.CreateSelfSigned(key, IssuerAlgorithm(key), now.AddHours(-1), now.AddDays(2));
		return WriteAuthority(directory, name, certificate);
	}

	private static Authority WriteAuthority(string directory, string name, Certificate certificate)
	{
		string file = Path.Combine(directory, name + ".pem");
		File.WriteAllText(file, PemEncoding.WriteString("CERTIFICATE", certificate.Encoded.Span));
		return new Authority(certificate, file);
	}

	public static Certificate CertifyAuthority(Certificate root, ISignatureKey rootKey, ReadOnlySpan<byte> subject, SubjectPublicKeyInfo publicKeyInfo, params ReadOnlySpan<CertificateExtension> extensions)
	{
		CertificateBuilder builder = new(subject);
		AddExtension(builder, new X509BasicConstraintsExtension(true, false, 0, true));
		AddExtension(builder, new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
		foreach (CertificateExtension extension in extensions)
		{
			builder.Extensions.Add(extension);
		}

		return builder.CreateSigned(root, rootKey, IssuerAlgorithm(rootKey), publicKeyInfo, root.NotBefore, root.NotAfter);
	}

	private static SignatureAlgorithm IssuerAlgorithm(ISignatureKey key)
	{
		return key.Supports(SignatureAlgorithm.MLDsa65) ? SignatureAlgorithm.MLDsa65 : SignatureAlgorithm.EcdsaSha256;
	}

	public static Credential Issue(string directory, string name, CredentialKind kind, Certificate issuer, ISignatureKey issuerKey, string commonName)
	{
		byte[] pkcs8 = kind switch
		{
			CredentialKind.EcdsaP256 or CredentialKind.Large => EcdsaPkcs8(ECCurve.NamedCurves.nistP256),
			CredentialKind.EcdsaP384 => EcdsaPkcs8(ECCurve.NamedCurves.nistP384),
			CredentialKind.Rsa => RsaPkcs8(),
			CredentialKind.Ed25519 => Pkcs8(Ed25519.GenerateKey()),
			CredentialKind.Ed448 => Pkcs8(Ed448.GenerateKey()),
			CredentialKind.MLDsa44 => Pkcs8(MLDsa44.GenerateKey()),
			CredentialKind.MLDsa65 => Pkcs8(MLDsa65.GenerateKey()),
			CredentialKind.MLDsa87 => Pkcs8(MLDsa87.GenerateKey())
		};
		ISignatureKey key = SignatureKey.ImportPkcs8PrivateKey(pkcs8);

		CertificateBuilder builder = new(new X500DistinguishedName($"CN={commonName}").RawData);
		builder.SerialNumber = RandomNumberGenerator.GetBytes(8);
		SubjectAlternativeNameBuilder names = new();
		names.AddDnsName("localhost");
		names.AddDnsName(ServerName);
		names.AddDnsName(EchPublicName);
		names.AddIpAddress(IPAddress.Loopback);
		AddExtension(builder, names.Build());
		if (kind is CredentialKind.Large)
		{
			AsnWriter padding = new(AsnEncodingRules.DER);
			padding.WriteOctetString(new byte[16 * 1024]);
			builder.Extensions.Add(new CertificateExtension("1.3.6.1.4.1.55555.1", false, padding.Encode()));
		}

		DateTimeOffset now = DateTimeOffset.UtcNow;
		SignatureAlgorithm algorithm = kind is CredentialKind.EcdsaP384 ? SignatureAlgorithm.EcdsaSha384 : IssuerAlgorithm(issuerKey);
		Certificate certificate = builder.CreateSigned(issuer, issuerKey, algorithm, PublicKey(key), now.AddHours(-1), issuer.NotAfter);
		string certificateFile = Path.Combine(directory, name + ".pem");
		string keyFile = Path.Combine(directory, name + ".key");
		File.WriteAllText(certificateFile, PemEncoding.WriteString("CERTIFICATE", certificate.Encoded.Span));
		File.WriteAllText(keyFile, PemEncoding.WriteString("PRIVATE KEY", pkcs8));
		return new Credential(certificate, key, certificateFile, keyFile);
	}

	private static OcspResponseFile WriteOcspResponse(string directory, string name, Certificate certificate, Certificate issuer, ISignatureKey issuerKey, bool revoked, DateTimeOffset now)
	{
		byte[] encoded = EncodeOcspResponse(certificate, issuer, issuerKey, revoked, now);
		string file = Path.Combine(directory, name);
		File.WriteAllBytes(file, encoded);
		return new OcspResponseFile(encoded, file);
	}

	/// <summary>
	/// Encodes a successful basic OCSP response (RFC 6960, Section 4.2.1) that <paramref name="issuer" /> signs as its own responder, named by its subject.
	/// The good or revoked status for <paramref name="certificate" /> covers one hour before <paramref name="now" /> through one day after it.
	/// </summary>
	private static byte[] EncodeOcspResponse(Certificate certificate, Certificate issuer, ISignatureKey issuerKey, bool revoked, DateTimeOffset now)
	{
		OcspCertificateId id = OcspRequest.Create(certificate, issuer, [], HashAlgorithmName.SHA1).CertificateId;
		DateTimeOffset thisUpdate = now.AddHours(-1);
		AsnWriter data = new(AsnEncodingRules.DER);
		using (data.PushSequence())
		{
			using (data.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 1)))
			{
				data.WriteEncodedValue(issuer.Subject.Span);
			}

			data.WriteGeneralizedTime(now, omitFractionalSeconds: true);
			using (data.PushSequence())
			using (data.PushSequence())
			{
				using (data.PushSequence())
				{
					data.WriteEncodedValue(id.HashAlgorithm.Encoded.Span);
					data.WriteOctetString(id.IssuerNameHash.Span);
					data.WriteOctetString(id.IssuerKeyHash.Span);
					data.WriteInteger(id.SerialNumber.Span);
				}

				if (revoked)
				{
					using (data.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 1)))
					{
						data.WriteGeneralizedTime(thisUpdate, omitFractionalSeconds: true);
					}
				}
				else
				{
					data.WriteNull(new Asn1Tag(TagClass.ContextSpecific, 0));
				}

				data.WriteGeneralizedTime(thisUpdate, omitFractionalSeconds: true);
				using (data.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0)))
				{
					data.WriteGeneralizedTime(now.AddDays(1), omitFractionalSeconds: true);
				}
			}
		}

		byte[] responseData = data.Encode();
		byte[] signature = new byte[issuerKey.GetMaxSignatureLength(SignatureAlgorithm.EcdsaSha256)];
		int signatureLength = issuerKey.Sign(SignatureAlgorithm.EcdsaSha256, responseData, signature);
		AsnWriter basic = new(AsnEncodingRules.DER);
		using (basic.PushSequence())
		{
			basic.WriteEncodedValue(responseData);
			using (basic.PushSequence())
			{
				basic.WriteObjectIdentifier(EcdsaWithSha256Oid);
			}

			basic.WriteBitString(signature.AsSpan(0, signatureLength));
		}

		AsnWriter response = new(AsnEncodingRules.DER);
		using (response.PushSequence())
		{
			response.WriteEnumeratedValue(OcspResponseStatus.Successful);
			using (response.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0)))
			using (response.PushSequence())
			{
				response.WriteObjectIdentifier(BasicOcspResponseOid);
				response.WriteOctetString(basic.Encode());
			}
		}

		return response.Encode();
	}

	private static void AddExtension(CertificateBuilder builder, X509Extension extension)
	{
		string oid = extension.Oid?.Value ?? throw new ArgumentException("The extension has no OID.", nameof(extension));
		builder.Extensions.Add(new CertificateExtension(oid, extension.Critical, extension.RawData));
	}

	public static SubjectPublicKeyInfo PublicKey(ISignatureKey key)
	{
		byte[] encoded = new byte[key.SubjectPublicKeyInfoLength];
		return SubjectPublicKeyInfo.Decode(encoded.AsSpan(0, key.ExportSubjectPublicKeyInfo(encoded)));
	}

	private static byte[] EcdsaPkcs8(ECCurve curve)
	{
		using ECDsa key = ECDsa.Create(curve);
		return key.ExportPkcs8PrivateKey();
	}

	private static byte[] RsaPkcs8()
	{
		using RSA key = RSA.Create(2048);
		return key.ExportPkcs8PrivateKey();
	}

	/// <summary>Exports the key and disposes it.</summary>
	private static byte[] Pkcs8(ISignatureKey key)
	{
		using (key)
		{
			byte[] pkcs8 = new byte[key.Pkcs8PrivateKeyLength];
			_ = key.ExportPkcs8PrivateKey(pkcs8);
			return pkcs8;
		}
	}
}
