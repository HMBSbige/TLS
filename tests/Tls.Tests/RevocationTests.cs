using CryptoBase.X509;
using System.Net;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Tls.Engine;

namespace Tls.Tests;

/// <summary>Revocation checking, which is off by default, and the validator that turns it on (RFC 9325, Section 7.5).</summary>
public class RevocationTests : DtlsTestBase
{
	[Test]
	[Covers("9325-7.5-1")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task DefaultValidator_ChecksNoRevocation(TestProtocol protocol)
	{
		// RFC 9325, Section 7.5 notes that CRLs and OCSP depend on connectivity that some nodes lack.
		// The default validator takes the system's trusted roots without revocation checks.
		await Assert.That(Validators(protocol, new DtlsClientOptions(), new DtlsServerOptions { ServerCertificateContexts = [TestCredentials.Context(Cert)] })).IsEqualTo((CertificateValidation.DefaultValidator, CertificateValidation.DefaultValidator));
		await Assert.That(CertificateValidation.DefaultValidator).IsTypeOf<PlatformCertificateValidator>();
	}

	[Test]
	[Covers("9325-7.5-1")]
	// The test calls the default validator itself, which contexts of both protocols take, with a context that names no protocol.
	[RunsTls]
	[RunsDtls]
	public async Task DefaultValidator_DownloadsNoMissingIssuer(CancellationToken cancellationToken)
	{
		// The leaf names a server of this test as where its issuer's certificate is (RFC 5280, Section 4.2.2.1), and the peer does not send that certificate.
		using TcpListener issuerServer = new(IPAddress.Loopback, 0);
		issuerServer.Start();
		using X509Certificate2 root = TestCertificateFactory.CreateEcdsaRoot();
		using X509Certificate2 leaf = IssueNamingTheIssuerAt(root, $"http://127.0.0.1:{((IPEndPoint)issuerServer.LocalEndpoint).Port}/issuer.cer");
		CertificateValidationContext context = new([Certificate.Decode(leaf.RawData)], CertificateUsage.ServerAuthentication) { Deadline = DateTimeOffset.UtcNow.AddSeconds(5) };

		CertificateValidationResult result = await CertificateValidation.DefaultValidator.ValidateAsync(context, cancellationToken);

		// Unlike a PlatformCertificateValidator without a policy, the default validator downloads no missing issuer, so the chain ends there and nothing contacts the test server.
		await Assert.That(result.PathEnd).IsEqualTo(CertificatePathEnd.MissingIssuer);
		await Assert.That(issuerServer.Pending()).IsFalse();
	}

	[Test]
	[Covers("9325-7.5-1")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task GivenValidator_IsTheOneThatValidates(TestProtocol protocol)
	{
		X509ChainPolicy policy = Trust(Cert);
		policy.RevocationMode = X509RevocationMode.Online;
		ICertificateValidator validator = new PlatformCertificateValidator(policy);

		// A validator with an X509ChainPolicy that checks revocation turns the check on.
		await Assert.That(Validators(protocol, new DtlsClientOptions { CertificateValidator = validator }, new DtlsServerOptions { ServerCertificateContexts = [TestCredentials.Context(Cert)], CertificateValidator = validator })).IsEqualTo((validator, validator));
	}

	[Test]
	[Covers("5246-D.2-C1")]
	[Covers("9325-7.5-1")]
	[Covers("9846-4.5.1.2-14")]
	[Arguments(TestProtocol.Tls13, false)]
	[Arguments(TestProtocol.Tls13, true)]
	[Arguments(TestProtocol.Dtls13, false)]
	[Arguments(TestProtocol.Dtls13, true)]
	public async Task UnknownRevocationStatus_FailsValidationUnlessIgnored(TestProtocol protocol, bool softFail)
	{
		using X509Certificate2 root = TestCertificateFactory.CreateEcdsaRoot();
		using X509Certificate2 leaf = IssueWithPrivateKey(root);
		X509ChainPolicy policy = Trust(root);
		// The leaf names no CRL and no OCSP responder, and nothing is cached, so its status cannot be told, as when a responder cannot be reached.
		policy.RevocationMode = X509RevocationMode.Offline;
		if (softFail)
		{
			policy.VerificationFlags = X509VerificationFlags.IgnoreEndRevocationUnknown | X509VerificationFlags.IgnoreCertificateAuthorityRevocationUnknown;
		}

		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.CertificateValidator = new PlatformCertificateValidator(policy);
		using ProtocolPeers peers = new(protocol, clientOptions, new DtlsServerOptions { ServerCertificateContexts = [TestCredentials.Context(leaf)] });

		// Validation fails closed when the status is unknown, which keeps a revoked certificate out but lets whoever blocks the responder deny service; the verification flags make it fail open instead, which lets whoever blocks the responder pass a revoked certificate.
		if (softFail)
		{
			peers.Handshake();
			await Assert.That(peers.Client.GetRemoteCertificate()?.Thumbprint).IsEqualTo(leaf.Thumbprint);
		}
		else
		{
			AuthenticationException? failure = await Assert.That(peers.Handshake).Throws<AuthenticationException>();
			// RFC 9846, Section 6.2: a status that cannot be told is "Some other (unspecified) issue", not a revocation.
			await Assert.That((failure?.InnerException as TlsException)?.Alert).IsEqualTo(TlsAlertDescription.CertificateUnknown);
		}
	}

	[Test]
	[Covers("9325-7.5-1")]
	[Arguments(0, 30)]
	[Arguments(12, 30)]
	public async Task ValidationDeadline_IsWhenTheHandshakeTimesOut(int elapsedSeconds, int handshakeSeconds)
	{
		ManualTimeProvider time = new();
		CertificateValidationContext? seen = null;
		DateTimeOffset? now = null;
		DtlsClientOptions clientOptions = ClientOptions(DtlsProtocols.Dtls13);
		clientOptions.CertificateValidator = new TestValidators.Wrapping(Trusting(Cert), (context, result) =>
		{
			(seen, now) = (context, time.GetUtcNow());
			return result;
		});
		using DtlsEngine client = ClientEngine(clientOptions, new DtlsEngineOptions { HandshakeTimeout = TimeSpan.FromSeconds(handshakeSeconds), TimeProvider = time });
		using DtlsEngine server = ServerEngine();
		// The handshake starts before the clock moves on, so validation gets only the time left of the handshake timeout.
		client.Handshake([], out _);
		time.Advance(TimeSpan.FromSeconds(elapsedSeconds));
		new SessionPump(client, server).Handshake();

		// The validator receives the session's clock and the handshake's deadline for network operations, so that no download outlasts the handshake.
		await Assert.That(seen?.Deadline).IsEqualTo(now + TimeSpan.FromSeconds(handshakeSeconds - elapsedSeconds));
		await Assert.That(seen?.TimeProvider).IsSameReferenceAs(time);
		await Assert.That(seen?.Usage).IsEqualTo(CertificateUsage.ServerAuthentication);
		await Assert.That(seen?.HostName).IsEqualTo("localhost");
	}

	[Test]
	[Covers("9325-7.5-1")]
	public async Task ValidationDeadline_InTls_CountsFromTheValidation()
	{
		ManualTimeProvider time = new();
		CertificateValidationContext? seen = null;
		DateTimeOffset? now = null;
		DtlsClientOptions clientOptions = ClientOptions(DtlsProtocols.Dtls13);
		clientOptions.CertificateValidator = new TestValidators.Wrapping(Trusting(Cert), (context, result) =>
		{
			(seen, now) = (context, time.GetUtcNow());
			return result;
		});
		using ProtocolPeers peers = new(TestProtocol.Tls, clientOptions, ServerOptions(), new DtlsEngineOptions { TimeProvider = time });
		peers.Client.Handshake([], out _);
		time.Advance(TimeSpan.FromMinutes(1));
		peers.Handshake();

		// TLS has no engine handshake timeout, so validation still gets its full 40-second network deadline after a minute of handshake time.
		await Assert.That(seen?.Deadline).IsEqualTo(now + TimeSpan.FromSeconds(40));
		await Assert.That(seen?.TimeProvider).IsSameReferenceAs(time);
	}

	/// <summary>The validators that a client and a server context of <paramref name="protocol" /> validate with.</summary>
	private static (ICertificateValidator Client, ICertificateValidator Server) Validators(TestProtocol protocol, DtlsClientOptions clientOptions, DtlsServerOptions serverOptions)
	{
		using TlsConfigurationBase clientContext = ProtocolPeers.CreateClientConfiguration(protocol, clientOptions);
		using TlsConfigurationBase serverContext = ProtocolPeers.CreateServerConfiguration(protocol, serverOptions);
		ContextSettings client = AcquireSettings(clientContext);
		ContextSettings server = AcquireSettings(serverContext);
		try
		{
			return (client.CertificateValidator, server.CertificateValidator);
		}
		finally
		{
			client.Release();
			server.Release();
		}
	}

	private static ContextSettings AcquireSettings(TlsConfigurationBase configuration)
	{
		return configuration switch
		{
			TlsConfiguration tls => tls.AcquireSettings(),
			DtlsConfiguration dtls => dtls.AcquireSettings(),
			_ => throw new ArgumentException("Not a configuration.", nameof(configuration))
		};
	}

	/// <summary>A certificate that <paramref name="root" /> issues, whose authority information access names <paramref name="issuerUri" /> for the certificate of its issuer.</summary>
	private static X509Certificate2 IssueNamingTheIssuerAt(X509Certificate2 root, string issuerUri)
	{
		using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		using ECDsa rootKey = TestCertificateFactory.PrivateEcdsaKey(root) ?? throw new InvalidOperationException("No ECDSA key.");
		CertificateRequest request = new("CN=localhost", key, HashAlgorithmName.SHA256);
		request.CertificateExtensions.Add(new X509AuthorityInformationAccessExtension(null, [issuerUri]));
		DateTimeOffset now = DateTimeOffset.UtcNow;
		return request.Create(root.SubjectName, X509SignatureGenerator.CreateForECDsa(rootKey), now.AddMinutes(-1), now.AddDays(1), RandomNumberGenerator.GetBytes(8));
	}

	/// <summary>A localhost certificate with its new ECDSA P-256 key, which <paramref name="root" /> issues.</summary>
	private static X509Certificate2 IssueWithPrivateKey(X509Certificate2 root)
	{
		using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		using ECDsa rootKey = TestCertificateFactory.PrivateEcdsaKey(root) ?? throw new InvalidOperationException("No ECDSA key.");
		using X509Certificate2 issued = TestCertificateFactory.Create("CN=localhost", new PublicKey(key), root.SubjectName, X509SignatureGenerator.CreateForECDsa(rootKey));
		return TestCertificateFactory.WithPrivateKey(issued, key);
	}
}
