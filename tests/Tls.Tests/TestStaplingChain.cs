using CryptoBase.Signatures;
using CryptoBase.X509;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Tls.Tests;

/// <summary>Issues a server certificate and signs its stapled OCSP responses with the root key.</summary>
/// <remarks>
/// Offline validation trusts only the root and has no CRLs, so the leaf's status comes from its staple; the root, a trust anchor, has none checked.
/// </remarks>
internal sealed class TestStaplingChain : IDisposable
{
	private readonly ECDsa _rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);

	/// <param name="names">The DNS names of the leaf; localhost for none.</param>
	public TestStaplingChain(params string[] names)
	{
		X500DistinguishedName rootName = new(TestCertificateFactory.UniqueCaName("CN=Test OCSP Root"));
		Root = TestCertificateFactory.Create(rootName.Name, new PublicKey(_rootKey), rootName, X509SignatureGenerator.CreateForECDsa(_rootKey));
		Leaf = names.Length is 0 ? Issue() : Issue(names);
	}

	public X509Certificate2 Root { get; }

	public X509Certificate2 Leaf { get; }

	/// <summary>Another localhost certificate of the root, with its private key.</summary>
	public X509Certificate2 Issue()
	{
		using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		using X509Certificate2 issued = TestCertificateFactory.Create("CN=localhost", new PublicKey(key), Root.SubjectName, X509SignatureGenerator.CreateForECDsa(_rootKey));
		return TestCertificateFactory.WithPrivateKey(issued, key);
	}

	private X509Certificate2 Issue(string[] names)
	{
		using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		CertificateRequest request = new($"CN={names[0]}", key, HashAlgorithmName.SHA256);
		SubjectAlternativeNameBuilder alternativeNames = new();
		foreach (string name in names)
		{
			alternativeNames.AddDnsName(name);
		}

		request.CertificateExtensions.Add(alternativeNames.Build());
		DateTimeOffset now = DateTimeOffset.UtcNow;
		using X509Certificate2 issued = request.Create(Root.SubjectName, X509SignatureGenerator.CreateForECDsa(_rootKey), now.AddMinutes(-1), now.AddDays(1), RandomNumberGenerator.GetBytes(8));
		return TestCertificateFactory.WithPrivateKey(issued, key);
	}

	/// <summary>The response of <paramref name="template" />, a good status by default, for <paramref name="certificate" />, the leaf by default.</summary>
	public byte[] Response(TestOcspResponse? template = null, X509Certificate2? certificate = null)
	{
		return (template ?? new TestOcspResponse()).Encode(certificate ?? Leaf, Root, Root, _rootKey);
	}

	public TrustAnchorCertificateValidator Validator(bool ignoreRevocationUnknown = false, bool ignoreStapledOcspResponse = false)
	{
		return new TrustAnchorCertificateValidator([TestCredentials.Decode(Root)], static subjectPublicKeyInfo => SignatureKey.ImportSubjectPublicKeyInfo(subjectPublicKeyInfo))
		{
			RevocationMode = X509RevocationMode.Offline,
			IgnoreRevocationUnknown = ignoreRevocationUnknown,
			IgnoreStapledOcspResponse = ignoreStapledOcspResponse
		};
	}

	/// <summary>A server context for the leaf that staples <paramref name="response" /> unchecked, or nothing for null.</summary>
	public TlsCertificateContext Context(byte[]? response)
	{
		TlsCertificateContext context = TestCredentials.Context(Leaf);
		if (response is not null)
		{
			context.UpdateOcspResponseUnchecked(response);
		}

		return context;
	}

	public void Dispose()
	{
		Leaf.Dispose();
		Root.Dispose();
		_rootKey.Dispose();
	}
}
