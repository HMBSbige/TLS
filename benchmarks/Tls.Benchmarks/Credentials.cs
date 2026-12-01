using CryptoBase.Abstractions.Signatures;
using CryptoBase.Signatures;
using CryptoBase.X509;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Tls.Benchmarks;

/// <summary>Provides TLS 1.3 configurations and a self-signed P-256 localhost certificate for TLS and SslStream benchmarks.</summary>
/// <remarks>
/// Disposing leaves the key and validator alive, as DTLS configurations from <see cref="CreateDtls" /> can outlive this instance.
/// </remarks>
public sealed class Credentials : IDisposable
{
	private readonly byte[] _pfx;
	private readonly TlsCertificateContext _context;
	private readonly ICertificateValidator _validator;

	/// <param name="path">Path to a PFX from <see cref="Save" />, or null to generate a certificate.</param>
	public Credentials(string? path = null)
	{
		if (path is null)
		{
			using ECDsa ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
			CertificateRequest request = new("CN=localhost", ecdsa, HashAlgorithmName.SHA256);
			SubjectAlternativeNameBuilder names = new();
			names.AddDnsName("localhost");
			request.CertificateExtensions.Add(names.Build());
			using X509Certificate2 created = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
			_pfx = created.Export(X509ContentType.Pfx);
		}
		else
		{
			_pfx = File.ReadAllBytes(path);
		}

		// SChannel takes a server key from a PFX, not an ephemeral one.
		Platform = X509CertificateLoader.LoadPkcs12(_pfx, null, X509KeyStorageFlags.Exportable);
		ISignatureKey key;
		using (ECDsa platformKey = Platform.GetECDsaPrivateKey() ?? throw new InvalidOperationException("The certificate has no P-256 key."))
		{
			byte[] pkcs8 = platformKey.ExportPkcs8PrivateKey();
			try
			{
				key = SignatureKey.ImportPkcs8PrivateKey(pkcs8);
			}
			finally
			{
				CryptographicOperations.ZeroMemory(pkcs8);
			}
		}

		Certificate certificate = Certificate.Decode(Platform.RawData);
		_context = TlsCertificateContext.Create([certificate], key);
		_validator = new TrustAnchorCertificateValidator([certificate], static spki => SignatureKey.ImportSubjectPublicKeyInfo(spki));
		Server = TlsConfiguration.CreateServer(new TlsServerOptions { EnabledProtocols = TlsProtocols.Tls13, ServerCertificateContexts = [_context] });
		Client = TlsConfiguration.CreateClient(new TlsClientOptions { EnabledProtocols = TlsProtocols.Tls13, TargetHost = "localhost", CertificateValidator = _validator });
	}

	/// <summary>The certificate with its private key, for SslStream.</summary>
	public X509Certificate2 Platform { get; }

	public TlsConfiguration Server { get; }

	public TlsConfiguration Client { get; }

	/// <summary>Creates caller-owned client and server configurations for <paramref name="protocol" />.</summary>
	public (DtlsConfiguration Client, DtlsConfiguration Server) CreateDtls(DtlsProtocols protocol)
	{
		DtlsConfiguration server = DtlsConfiguration.CreateServer(new DtlsServerOptions { EnabledProtocols = protocol, ServerCertificateContexts = [_context] });
		DtlsConfiguration client = DtlsConfiguration.CreateClient(new DtlsClientOptions { EnabledProtocols = protocol, TargetHost = "localhost", CertificateValidator = _validator });
		return (client, server);
	}

	/// <summary>Saves the certificate and private key to a temporary PFX and returns its path.</summary>
	public string Save()
	{
		string path = Path.Combine(Path.GetTempPath(), $"Tls.Benchmarks.{Environment.ProcessId}.pfx");
		File.WriteAllBytes(path, _pfx);
		return path;
	}

	public void Dispose()
	{
		Server.Dispose();
		Client.Dispose();
		Platform.Dispose();
	}
}
