using CryptoBase.Abstractions.Signatures;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Tls.Tests.Conformance;

namespace Tls.Tests;

/// <summary>
/// rsaEncryption keys that sign with only some of the algorithms of RSA, as a key in a KMS or an HSM may under its owner's policy: the library takes such a key whichever of the algorithms of its RSA schemes it allows, and a handshake signs with that one where the protocol and the peer allow it.
/// </summary>
public class RestrictedRsaKeyTests : ProtocolTestBase
{
	private readonly X509Certificate2 _rsaCertificate = TestCertificateFactory.CreateRsaSelfSigned();
	private readonly RSA _rawKey = RSA.Create(2048);

	[After(Test)]
	public void DisposeKeys()
	{
		_rsaCertificate.Dispose();
		_rawKey.Dispose();
	}

	[Test]
	[Covers("9846-4.5.1.2-4")]
	// The test signature of a local key comes before any protocol, and both protocols take the key alike.
	[RunsTls]
	[RunsDtls]
	[Arguments(new[] { SignatureAlgorithm.RsaPssSha384 }, false, "RsaPssSha384")]
	[Arguments(new[] { SignatureAlgorithm.RsaPssSha512 }, false, "RsaPssSha512")]
	[Arguments(new[] { SignatureAlgorithm.RsaPkcs1Sha384 }, false, "RsaPkcs1Sha384")]
	[Arguments(new[] { SignatureAlgorithm.RsaPkcs1Sha512 }, false, "RsaPkcs1Sha512")]
	[Arguments(new[] { SignatureAlgorithm.RsaPssSha384, SignatureAlgorithm.RsaPkcs1Sha512 }, false, "RsaPssSha384")]
	[Arguments(new[] { SignatureAlgorithm.RsaPssSha384, SignatureAlgorithm.RsaPssSha512, SignatureAlgorithm.RsaPkcs1Sha512 }, true, "RsaPssSha384,RsaPkcs1Sha512")]
	public async Task KeyOfSomeRsaAlgorithms_IsTakenForACertificateAndARawPublicKey(SignatureAlgorithm[] allowed, bool pssFailsWhenSigning, string signed)
	{
		RestrictedKey certificateKey = new(TestCredentials.PrivateKey(_rsaCertificate), allowed, pssFailsWhenSigning);
		RestrictedKey rawKey = new(TestCredentials.Key(_rawKey), allowed, pssFailsWhenSigning);

		TlsCertificateContext context = TlsCertificateContext.Create(TestCredentials.Chain(_rsaCertificate), certificateKey);
		DtlsConfiguration.CreateServer(new DtlsServerOptions { ServerRawPublicKeys = [rawKey] }).Dispose();

		// RFC 9846, Section 4.5.1.2: the key is compatible with a scheme of the library, rsa_pss_rsae_* or rsa_pkcs1_* with any of its hashes, so the context takes it, and proves the private key by signing once with the first that the key allows, RSASSA-PSS before RSASSA-PKCS1-v1_5.
		// A key that fails RSASSA-PSS only when it signs, as a device does, turns to RSASSA-PKCS1-v1_5 at once, rather than try each hash, so that a key that prompts the user prompts twice at most.
		await Assert.That(context.TargetCertificate.Encoded.Span.SequenceEqual(_rsaCertificate.RawData)).IsTrue();
		await Assert.That(string.Join(",", certificateKey.Signed)).IsEqualTo(signed);
		await Assert.That(string.Join(",", rawKey.Signed)).IsEqualTo(signed);
	}

	[Test]
	[Covers("9846-4.5.1.2-4")]
	[RunsTls]
	[RunsDtls]
	public async Task KeyOfNoRsaAlgorithmOfTheLibrary_IsRefused()
	{
		RestrictedKey key = new(TestCredentials.PrivateKey(_rsaCertificate), [], pssFailsWhenSigning: false);

		// The key is compatible with no scheme of the library, which the message names by the algorithms that the key would need one of, RSASSA-PSS first.
		await Assert.That(() => TlsCertificateContext.Create(TestCredentials.Chain(_rsaCertificate), key)).Throws<NotSupportedException>().WithMessageContaining("RsaPssSha256, RsaPssSha384, RsaPssSha512, RsaPkcs1Sha256, RsaPkcs1Sha384, RsaPkcs1Sha512");
		await Assert.That(key.Signed).IsEmpty();
	}

	[Test]
	[Covers("9846-4.5.1.2-4")]
	[Arguments(TestProtocol.Tls12, SignatureAlgorithm.RsaPssSha384, "0x0805")]
	[Arguments(TestProtocol.Tls13, SignatureAlgorithm.RsaPssSha384, "0x0805")]
	[Arguments(TestProtocol.Dtls12, SignatureAlgorithm.RsaPssSha384, "0x0805")]
	[Arguments(TestProtocol.Dtls13, SignatureAlgorithm.RsaPssSha384, "0x0805")]
	[Arguments(TestProtocol.Tls13, SignatureAlgorithm.RsaPssSha512, "0x0806")]
	[Arguments(TestProtocol.Dtls13, SignatureAlgorithm.RsaPssSha512, "0x0806")]
	[Arguments(TestProtocol.Tls12, SignatureAlgorithm.RsaPkcs1Sha512, "0x0601")]
	[Arguments(TestProtocol.Dtls12, SignatureAlgorithm.RsaPkcs1Sha512, "0x0601")]
	[Arguments(TestProtocol.Tls13, SignatureAlgorithm.RsaPkcs1Sha512, "HandshakeFailure")]
	[Arguments(TestProtocol.Dtls13, SignatureAlgorithm.RsaPkcs1Sha512, "HandshakeFailure")]
	public async Task ServerKeyOfOneRsaAlgorithm_SignsWithItsScheme(TestProtocol protocol, SignatureAlgorithm algorithm, string expected)
	{
		DtlsClientOptions clientOptions = new() { TargetHost = "localhost", CertificateValidator = Trusting(_rsaCertificate), EnabledProtocols = protocol.Versions };
		RestrictedKey key = new(TestCredentials.PrivateKey(_rsaCertificate), [algorithm], pssFailsWhenSigning: false);
		using ProtocolPeers peers = new(protocol, clientOptions, new DtlsServerOptions { ServerCertificateContexts = [TlsCertificateContext.Create(TestCredentials.Chain(_rsaCertificate), key)] });
		List<ushort> schemes = HandshakeEdits.RecordSchemes(peers.Server);

		TlsAlertDescription? alert = ConformanceHandshake.Refusal(peers, peers.Server);

		// The server signs with the scheme of the one algorithm that the key allows, whose hash the client lists by default: rsa_pss_rsae_sha384 or rsa_pss_rsae_sha512 in either version, rsa_pkcs1_sha512 in 1.2 alone, as a 1.3 server signs no handshake with RSASSA-PKCS1-v1_5 (RFC 9963, Section 4), which leaves that key nothing to sign a 1.3 handshake with.
		await Assert.That(alert is { } refused ? refused.ToString() : string.Join(",", schemes.Select(static scheme => $"0x{scheme:x4}"))).IsEqualTo(expected);
	}

	/// <summary>
	/// An RSA key that makes only <paramref name="allowed" /> of the algorithms of <paramref name="key" />, as a KMS or an HSM may under a policy, and reports the others as unsupported; with <paramref name="pssFailsWhenSigning" />, it reports RSASSA-PSS but fails to make it, as a device may.
	/// </summary>
	private sealed class RestrictedKey(ISignatureKey key, SignatureAlgorithm[] allowed, bool pssFailsWhenSigning) : ISignatureKey
	{
		/// <summary>The algorithms that the key was asked to sign with, in order, whether it made the signature or not.</summary>
		public List<SignatureAlgorithm> Signed { get; } = [];

		public bool HasPrivateKey => key.HasPrivateKey;

		public int SubjectPublicKeyInfoLength => key.SubjectPublicKeyInfoLength;

		public int Pkcs8PrivateKeyLength => key.Pkcs8PrivateKeyLength;

		public bool Supports(SignatureAlgorithm algorithm)
		{
			return Array.IndexOf(allowed, algorithm) >= 0 && key.Supports(algorithm);
		}

		public int GetMaxSignatureLength(SignatureAlgorithm algorithm)
		{
			return key.GetMaxSignatureLength(algorithm);
		}

		public int Sign(SignatureAlgorithm algorithm, ReadOnlySpan<byte> message, Span<byte> destination)
		{
			Signed.Add(algorithm);
			if (!Supports(algorithm))
			{
				throw new NotSupportedException($"The policy of the key does not allow {algorithm}.");
			}

			if (pssFailsWhenSigning && algorithm is SignatureAlgorithm.RsaPssSha256 or SignatureAlgorithm.RsaPssSha384 or SignatureAlgorithm.RsaPssSha512)
			{
				throw new CryptographicException("The device does not make RSASSA-PSS signatures.");
			}

			return key.Sign(algorithm, message, destination);
		}

		public bool Verify(SignatureAlgorithm algorithm, ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature)
		{
			return Supports(algorithm) && key.Verify(algorithm, message, signature);
		}

		public int ExportSubjectPublicKeyInfo(Span<byte> destination)
		{
			return key.ExportSubjectPublicKeyInfo(destination);
		}

		public int ExportPkcs8PrivateKey(Span<byte> destination)
		{
			return key.ExportPkcs8PrivateKey(destination);
		}

		public void Dispose()
		{
			key.Dispose();
		}
	}
}
