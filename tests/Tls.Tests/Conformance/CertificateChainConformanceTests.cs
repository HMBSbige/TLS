using CryptoBase.X509;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Tls.Protocol;

namespace Tls.Tests.Conformance;

/// <summary>
/// Both peers send chains containing three intermediates in issuer order, including an ECDSA certificate signed by an RSA key (RFC 5246, Section 7.4.2 and RFC 7925, Section 4.4.4).
/// </summary>
public sealed class CertificateChainConformanceTests : IDisposable
{
	private readonly List<IDisposable> _owned = [];

	public void Dispose()
	{
		foreach (IDisposable owned in _owned)
		{
			owned.Dispose();
		}
	}

	[Test]
	[Covers("5246-7.4.2-4")]
	[Covers("5246-7.4.2-5")]
	[Covers("5246-7.4.2-14")]
	[Covers("7925-4.4.4-2")]
	[Covers("7925-4.4.4-4")]
	[Arguments(TestProtocol.Tls12, false)]
	[Arguments(TestProtocol.Tls13, false)]
	[Arguments(TestProtocol.Tls12, true)]
	[Arguments(TestProtocol.Tls13, true)]
	[Arguments(TestProtocol.Dtls12, false)]
	[Arguments(TestProtocol.Dtls13, false)]
	[Arguments(TestProtocol.Dtls12, true)]
	[Arguments(TestProtocol.Dtls13, true)]
	public async Task ChainOfThreeIntermediates_GoesInOrderAndValidates(TestProtocol protocol, bool fromClient)
	{
		(X509Certificate2 root, X509Certificate2 leaf, X509Certificate2[] intermediates) = CreateChain();
		X509Certificate2 otherLeaf = Own(TestCertificateFactory.CreateEcdsaSelfSigned());
		// The chain goes as given, each certificate followed by its issuer, without the root.
		TlsCertificateContext chain = TestCredentials.Context(leaf, [intermediates[2], intermediates[1], intermediates[0]]);
		DtlsClientOptions clientOptions = new() { TargetHost = "localhost", EnabledProtocols = protocol.Versions, CertificateValidator = TestValidators.Trusting(fromClient ? otherLeaf : root) };
		DtlsServerOptions serverOptions = new() { ServerCertificateContexts = [fromClient ? TestCredentials.Context(otherLeaf) : chain] };
		if (fromClient)
		{
			clientOptions.ClientCertificateContexts = [chain];
			serverOptions.ClientCertificateRequired = true;
			serverOptions.CertificateValidator = TestValidators.Trusting(root);
		}

		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		List<byte[]> sent = [];
		(fromClient ? peers.Client : peers.Server).Core.OutgoingMessageFilter = (type, body) =>
		{
			if (type is HandshakeType.Certificate)
			{
				sent = protocol.Versions is DtlsProtocols.Dtls12 ? CertificateMessage.Parse12(body) : CertificateMessage.Parse13(body).Chain;
			}

			return body;
		};

		peers.Handshake();

		// 7925-4.4.4-2: "IoT devices MUST provide support for a server certificate chain of at least 3, not including the trust anchor"; 7925-4.4.4-4: "IoT devices MAY have client certificate chains of any length".
		// 5246-7.4.2-4: "Each following certificate MUST directly certify the one preceding it"; 5246-7.4.2-5: the root "MAY be omitted", and is.
		// 5246-7.4.2-14: a certificate "MAY be signed using a different signature algorithm", as the ECDSA certificate of the third intermediate is with the RSA key of the second.
		TlsEngineBase receiver = fromClient ? peers.Server : peers.Client;
		Certificate validated = receiver.GetRemoteCertificate() ?? throw new InvalidOperationException("No peer certificate.");
		await Assert.That(validated.Thumbprint).IsEqualTo(leaf.Thumbprint);
		string expected = string.Join(",", new[] { leaf, intermediates[2], intermediates[1], intermediates[0] }.Select(static certificate => Convert.ToHexString(certificate.RawData)));
		await Assert.That(string.Join(",", sent.Select(Convert.ToHexString))).IsEqualTo(expected);
		// The receiver gives every certificate it got, the leaf first, as CertificateValidationContext.PresentedCertificates takes them.
		await Assert.That(string.Join(",", receiver.GetRemoteCertificates()?.Select(static certificate => Convert.ToHexString(certificate.Encoded.Span)) ?? [])).IsEqualTo(expected);
	}

	[Test]
	[Covers("5246-7.4.2-4")]
	// TlsCertificateContext, which the options of both protocols take, checks the order when it is created, before any protocol.
	[RunsTls]
	[RunsDtls]
	public async Task ChainOutOfOrder_IsRefused()
	{
		(_, X509Certificate2 leaf, X509Certificate2[] intermediates) = CreateChain();

		// 5246-7.4.2-4: "Each following certificate MUST directly certify the one preceding it"; the context sends the chain as given, so it checks the order.
		await Assert.That(() => TestCredentials.Context(leaf, [intermediates[1], intermediates[2], intermediates[0]])).Throws<ArgumentException>().WithMessageContaining("index 1");
		await Assert.That(() => TestCredentials.Context(leaf, [intermediates[1]])).Throws<ArgumentException>();
		await Assert.That(TestCredentials.Context(leaf, [intermediates[2]]).IntermediateCertificates).HasSingleItem();
	}

	/// <summary>A root, three intermediates under it in order, the second with an RSA key, and a localhost leaf with its private key under the third.</summary>
	private (X509Certificate2 Root, X509Certificate2 Leaf, X509Certificate2[] Intermediates) CreateChain()
	{
		// Each chain gets names of its own.
		// On Linux, X509Chain uses OpenSSL, which looks up issuer candidates by name and key identifiers, and these certificates have no key identifiers.
		// With names shared between chains, OpenSSL may select a certificate of another chain first.
		string unique = Guid.NewGuid().ToString("N");
		ECDsa rootKey = Own(ECDsa.Create(ECCurve.NamedCurves.nistP256));
		CertificateRequest rootRequest = new($"CN=Conformance Root {unique}", rootKey, HashAlgorithmName.SHA256);
		rootRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
		X509Certificate2 root = Own(TestCertificateFactory.CreateSelfSigned(rootRequest, rootKey, TimeSpan.FromDays(1)));

		X509Certificate2 issuer = root;
		X509SignatureGenerator signer = X509SignatureGenerator.CreateForECDsa(rootKey);
		X509Certificate2[] intermediates = new X509Certificate2[3];
		for (int i = 0; i < 3; ++i)
		{
			AsymmetricAlgorithm key = Own<AsymmetricAlgorithm>(i is 1 ? RSA.Create(2048) : ECDsa.Create(ECCurve.NamedCurves.nistP256));
			PublicKey publicKey = key is RSA rsa ? new PublicKey(rsa) : new PublicKey((ECDsa)key);
			intermediates[i] = Own(TestCertificateFactory.Create($"CN=Conformance Intermediate {i + 1} {unique}", publicKey, issuer.SubjectName, signer));
			issuer = intermediates[i];
			signer = key is RSA rsaSigner ? X509SignatureGenerator.CreateForRSA(rsaSigner, RSASignaturePadding.Pkcs1) : X509SignatureGenerator.CreateForECDsa((ECDsa)key);
		}

		ECDsa leafKey = Own(ECDsa.Create(ECCurve.NamedCurves.nistP256));
		using X509Certificate2 leafPublic = TestCertificateFactory.Create("CN=localhost", new PublicKey(leafKey), issuer.SubjectName, signer);
		return (root, Own(TestCertificateFactory.WithPrivateKey(leafPublic, leafKey)), intermediates);
	}

	private T Own<T>(T owned) where T : IDisposable
	{
		_owned.Add(owned);
		return owned;
	}
}
