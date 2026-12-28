using CryptoBase.Abstractions.Signatures;
using CryptoBase.Signatures;
using CryptoBase.Signatures.EdDsa;
using CryptoBase.Signatures.MLDsa;
using CryptoBase.X509;
using System.Formats.Asn1;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Tls;

namespace Interop;

/// <summary>A certificate and private key in library and PEM formats.</summary>
internal sealed record Credential(Certificate Certificate, ISignatureKey Key, string CertificateFile, string KeyFile)
{
	public TlsCertificateContext Context()
	{
		return TlsCertificateContext.Create([Certificate], Key);
	}
}

internal sealed record OcspResponseFile(byte[] Encoded, string File);

/// <summary>A root made fresh for each run, so that no peer trusts anything but this run's root, and the leaves it issues.</summary>
internal sealed class Credentials
{
	public const string ServerName = "interop.test";

	public const string EchPublicName = "public.example";

	/// <summary>Leaf used for both the good and revoked stapled responses.</summary>
	public const CredentialKind StapledKind = CredentialKind.EcdsaP256;

	private const string EcdsaWithSha256Oid = "1.2.840.10045.4.3.2";

	private const string BasicOcspResponseOid = "1.3.6.1.5.5.7.48.1.1";

	private readonly Dictionary<CredentialKind, Credential> _servers;

	private readonly Dictionary<CredentialKind, Credential> _clients;

	private Credentials(Certificate root, string rootFile, Dictionary<CredentialKind, Credential> servers, Dictionary<CredentialKind, Credential> clients, OcspResponseFile goodOcspResponse, OcspResponseFile revokedOcspResponse, TrustAnchorCredentials trustAnchors)
	{
		Root = root;
		RootFile = rootFile;
		_servers = servers;
		_clients = clients;
		GoodOcspResponse = goodOcspResponse;
		RevokedOcspResponse = revokedOcspResponse;
		TrustAnchors = trustAnchors;
	}

	public Certificate Root { get; }

	public string RootFile { get; }

	/// <summary>Good status for the <see cref="StapledKind" /> leaf, valid from one hour before generation until one day after.</summary>
	public OcspResponseFile GoodOcspResponse { get; }

	/// <summary>Revoked status with the same validity window as <see cref="GoodOcspResponse" /> and revocation time equal to thisUpdate.</summary>
	public OcspResponseFile RevokedOcspResponse { get; }

	public TrustAnchorCredentials TrustAnchors { get; }

	/// <param name="checksRevocation">
	/// Enables offline revocation checking, which requires a staple because the test trust store has no CRLs.
	/// </param>
	public ICertificateValidator CreateValidator(bool checksRevocation = false)
	{
		return new TrustAnchorCertificateValidator([Root], static subjectPublicKeyInfo => SignatureKey.ImportSubjectPublicKeyInfo(subjectPublicKeyInfo))
		{
			RevocationMode = checksRevocation ? X509RevocationMode.Offline : X509RevocationMode.NoCheck
		};
	}

	public Credential Server(CredentialKind kind)
	{
		return _servers[kind];
	}

	public Credential Client(CredentialKind kind)
	{
		return _clients[kind];
	}

	public static Credentials Create(string directory)
	{
		Directory.CreateDirectory(directory);
		DateTimeOffset now = DateTimeOffset.UtcNow;
		(Certificate root, ISignatureKey rootKey, string rootFile) = CreateRoot(directory, "root", now);
		Dictionary<CredentialKind, Credential> servers = [];
		foreach (CredentialKind kind in Enum.GetValues<CredentialKind>())
		{
			servers[kind] = Issue(directory, $"server-{kind}", kind, root, rootKey, "localhost");
		}

		Certificate stapled = servers[StapledKind].Certificate;
		OcspResponseFile good = WriteOcspResponse(directory, "ocsp-good.der", stapled, root, rootKey, revoked: false, now);
		OcspResponseFile revoked = WriteOcspResponse(directory, "ocsp-revoked.der", stapled, root, rootKey, revoked: true, now);
		Dictionary<CredentialKind, Credential> clients = [];
		foreach (CredentialKind kind in (CredentialKind[])[CredentialKind.EcdsaP256, CredentialKind.Rsa, CredentialKind.MLDsa87])
		{
			clients[kind] = Issue(directory, $"client-{kind}", kind, root, rootKey, "client");
		}

		TrustAnchorCredentials trustAnchors = new(directory, now, servers[CredentialKind.EcdsaP256], clients[CredentialKind.EcdsaP256]);
		return new Credentials(root, rootFile, servers, clients, good, revoked, trustAnchors);
	}

	public static (Certificate Certificate, ISignatureKey Key, string File) CreateRoot(string directory, string name, DateTimeOffset now)
	{
		ISignatureKey key = ImportPkcs8(EcdsaPkcs8(ECCurve.NamedCurves.nistP256), out _);
		CertificateBuilder builder = new(new X500DistinguishedName($"CN=Interop Root {Guid.NewGuid():N}").RawData);
		AddExtension(builder, new X509BasicConstraintsExtension(true, false, 0, true));
		AddExtension(builder, new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
		Certificate certificate = builder.CreateSelfSigned(key, SignatureAlgorithm.EcdsaSha256, now.AddHours(-1), now.AddDays(2));
		string file = Path.Combine(directory, name + ".pem");
		File.WriteAllText(file, PemEncoding.WriteString("CERTIFICATE", certificate.Encoded.Span));
		return (certificate, key, file);
	}

	public static Credential Issue(string directory, string name, CredentialKind kind, Certificate root, ISignatureKey rootKey, string commonName)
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
		ISignatureKey key = ImportPkcs8(pkcs8, out byte[] subjectPublicKeyInfo);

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
		Certificate certificate = builder.CreateSigned(root, rootKey, kind is CredentialKind.EcdsaP384 ? SignatureAlgorithm.EcdsaSha384 : SignatureAlgorithm.EcdsaSha256, SubjectPublicKeyInfo.Decode(subjectPublicKeyInfo), now.AddHours(-1), root.NotAfter);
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

	public static void AddExtension(CertificateBuilder builder, X509Extension extension)
	{
		string oid = extension.Oid?.Value ?? throw new ArgumentException("The extension has no OID.", nameof(extension));
		builder.Extensions.Add(new CertificateExtension(oid, extension.Critical, extension.RawData));
	}

	private static ISignatureKey ImportPkcs8(byte[] pkcs8, out byte[] subjectPublicKeyInfo)
	{
		ISignatureKey key = SignatureKey.ImportPkcs8PrivateKey(pkcs8);
		subjectPublicKeyInfo = new byte[key.SubjectPublicKeyInfoLength];
		subjectPublicKeyInfo = subjectPublicKeyInfo.AsSpan(0, key.ExportSubjectPublicKeyInfo(subjectPublicKeyInfo)).ToArray();
		return key;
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
