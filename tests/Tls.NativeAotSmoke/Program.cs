using CryptoBase.Abstractions.Signatures;
using CryptoBase.Signatures;
using CryptoBase.Signatures.MLDsa;
using CryptoBase.X509;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Tls;
using Tls.NativeAotSmoke;

try
{
	using CancellationTokenSource timeout = new(TimeSpan.FromSeconds(30));
	await RunAsync(CreateEcdsaCertificate(), TlsSignatureScheme.EcdsaSecp256r1Sha256, null, timeout.Token);
	await RunAsync(CreateMLDsaCertificate(), TlsSignatureScheme.MLDsa44, TlsKeyExchangeGroup.MLKEM768, timeout.Token);

	if (RuntimeFeature.IsDynamicCodeSupported)
	{
		await Console.Error.WriteLineAsync("The handshakes and the data transfer succeeded, but with a JIT: publish the program with NativeAOT, as scripts/test-native-aot.ps1 does.");
		return 1;
	}

	Console.WriteLine("TLS 1.3 and DTLS 1.3 handshakes and data transfer succeeded under NativeAOT.");
	return 0;
}
catch (Exception exception)
{
	await Console.Error.WriteLineAsync(exception.ToString());
	return 1;
}

// Runs both protocols with the certificate, which signs with the scheme, and the group alone, or the default groups for null.
static async Task RunAsync((Certificate Certificate, ISignatureKey Key) credential, TlsSignatureScheme scheme, TlsKeyExchangeGroup? group, CancellationToken cancellationToken)
{
	(Certificate certificate, ISignatureKey key) = credential;
	using (key)
	using (TrustAnchorCertificateValidator validator = new([certificate], static subjectPublicKeyInfo => SignatureKey.ImportSubjectPublicKeyInfo(subjectPublicKeyInfo)))
	{
		TlsCertificateContext context = TlsCertificateContext.Create([certificate], key);
		await TlsAsync(certificate, context, validator, scheme, group, cancellationToken);
		await DtlsAsync(certificate, context, validator, scheme, group, cancellationToken);
	}
}

static async Task TlsAsync(Certificate certificate, TlsCertificateContext context, ICertificateValidator validator, TlsSignatureScheme scheme, TlsKeyExchangeGroup? group, CancellationToken cancellationToken)
{
	List<TlsKeyExchangeGroup>? groups = group is { } only ? [only] : null;
	using TlsConfiguration clientConfiguration = TlsConfiguration.CreateClient(new TlsClientOptions { TargetHost = "localhost", CertificateValidator = validator, EnabledProtocols = TlsProtocols.Tls13, KeyExchangeGroups = groups });
	using TlsConfiguration serverConfiguration = TlsConfiguration.CreateServer(new TlsServerOptions { ServerCertificateContexts = [context], EnabledProtocols = TlsProtocols.Tls13, KeyExchangeGroups = groups });
	(MemoryStreamEnd clientStream, MemoryStreamEnd serverStream) = MemoryStreamEnd.CreatePair();
	await using TlsStream client = new(clientStream, clientConfiguration);
	await using TlsStream server = new(serverStream, serverConfiguration);
	await Task.WhenAll(client.HandshakeAsync(cancellationToken).AsTask(), server.HandshakeAsync(cancellationToken).AsTask());
	Check(client.ConnectionInfo is { Protocol: TlsProtocols.Tls13 } && server.ConnectionInfo is { Protocol: TlsProtocols.Tls13 }, "TLS did not negotiate TLS 1.3.");
	Check(client.ConnectionInfo?.RemoteCertificate is { } remote && remote.Encoded.Span.SequenceEqual(certificate.Encoded.Span), "The TLS client did not get the server's certificate.");
	CheckAlgorithms(client.ConnectionInfo, server.ConnectionInfo, scheme, group);

	foreach ((TlsStream sender, TlsStream receiver, string message) in new[] { (client, server, "TLS from the client"), (server, client, "TLS from the server") })
	{
		byte[] sent = System.Text.Encoding.UTF8.GetBytes(message);
		await sender.WriteAsync(sent, cancellationToken);
		await sender.FlushAsync(cancellationToken);
		byte[] received = new byte[sent.Length];
		await receiver.ReadExactlyAsync(received, cancellationToken);
		Check(received.AsSpan().SequenceEqual(sent), $"TLS delivered other bytes than \"{message}\".");
	}
}

static async Task DtlsAsync(Certificate certificate, TlsCertificateContext context, ICertificateValidator validator, TlsSignatureScheme scheme, TlsKeyExchangeGroup? group, CancellationToken cancellationToken)
{
	List<TlsKeyExchangeGroup>? groups = group is { } only ? [only] : null;
	using DtlsConfiguration clientConfiguration = DtlsConfiguration.CreateClient(new DtlsClientOptions { TargetHost = "localhost", CertificateValidator = validator, EnabledProtocols = DtlsProtocols.Dtls13, KeyExchangeGroups = groups });
	using DtlsConfiguration serverConfiguration = DtlsConfiguration.CreateServer(new DtlsServerOptions { ServerCertificateContexts = [context], EnabledProtocols = DtlsProtocols.Dtls13, KeyExchangeGroups = groups });
	(MemoryDatagramTransport clientDatagrams, MemoryDatagramTransport serverDatagrams) = MemoryDatagramTransport.CreatePair();
	await using DtlsTransport client = new(clientDatagrams, clientConfiguration);
	await using DtlsTransport server = new(serverDatagrams, serverConfiguration);
	await Task.WhenAll(client.HandshakeAsync(cancellationToken).AsTask(), server.HandshakeAsync(cancellationToken).AsTask());
	Check(client.ConnectionInfo is { Protocol: DtlsProtocols.Dtls13 } && server.ConnectionInfo is { Protocol: DtlsProtocols.Dtls13 }, "DTLS did not negotiate DTLS 1.3.");
	Check(client.ConnectionInfo?.RemoteCertificate is { } remote && remote.Encoded.Span.SequenceEqual(certificate.Encoded.Span), "The DTLS client did not get the server's certificate.");
	CheckAlgorithms(client.ConnectionInfo, server.ConnectionInfo, scheme, group);

	byte[] buffer = new byte[DtlsEngine.MaxPlaintextRecordSize];
	foreach ((DtlsTransport sender, DtlsTransport receiver, string message) in new[] { (client, server, "DTLS from the client"), (server, client, "DTLS from the server") })
	{
		byte[] sent = System.Text.Encoding.UTF8.GetBytes(message);
		await sender.SendAsync(sent, cancellationToken);
		int length = await receiver.ReceiveAsync(buffer, cancellationToken);
		Check(length >= 0 && buffer.AsSpan(0, length).SequenceEqual(sent), $"DTLS delivered other bytes than \"{message}\".");
	}
}

static (Certificate Certificate, ISignatureKey Key) CreateEcdsaCertificate()
{
	using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
	CertificateRequest request = new("CN=localhost", key, HashAlgorithmName.SHA256);
	SubjectAlternativeNameBuilder names = new();
	names.AddDnsName("localhost");
	request.CertificateExtensions.Add(names.Build());
	DateTimeOffset now = DateTimeOffset.UtcNow;
	using X509Certificate2 certificate = request.CreateSelfSigned(now.AddMinutes(-1), now.AddDays(1));
	byte[] pkcs8 = key.ExportPkcs8PrivateKey();
	try
	{
		return (Certificate.Decode(certificate.RawData), SignatureKey.ImportPkcs8PrivateKey(pkcs8));
	}
	finally
	{
		CryptographicOperations.ZeroMemory(pkcs8);
	}
}

static (Certificate Certificate, ISignatureKey Key) CreateMLDsaCertificate()
{
	SubjectAlternativeNameBuilder names = new();
	names.AddDnsName("localhost");
	X509Extension extension = names.Build();
	CertificateBuilder builder = new(new X500DistinguishedName("CN=localhost").RawData);
	builder.Extensions.Add(new CertificateExtension("2.5.29.17", extension.Critical, extension.RawData));
	DateTimeOffset now = DateTimeOffset.UtcNow;
	MLDsa44 key = MLDsa44.GenerateKey();
	return (builder.CreateSelfSigned(key, SignatureAlgorithm.MLDsa44, now.AddMinutes(-1), now.AddDays(1)), key);
}

static void CheckAlgorithms(TlsConnectionInfoBase? client, TlsConnectionInfoBase? server, TlsSignatureScheme scheme, TlsKeyExchangeGroup? group)
{
	Check(client?.RemoteSignatureScheme == scheme && server?.LocalSignatureScheme == scheme, $"The server did not sign with {scheme}.");
	Check(group is null || (client?.KeyExchangeGroup == group && server?.KeyExchangeGroup == group), $"The key exchange did not use {group}.");
}

static void Check(bool condition, string failure)
{
	if (!condition)
	{
		throw new InvalidOperationException(failure);
	}
}
