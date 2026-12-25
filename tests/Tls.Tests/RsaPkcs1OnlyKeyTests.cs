using CryptoBase.Abstractions.Signatures;
using CryptoBase.X509;
using System.Security.Cryptography;
using Tls.Protocol;
using Tls.Tests.Conformance;

namespace Tls.Tests;

/// <summary>
/// RSA keys that make RSASSA-PKCS1-v1_5 signatures alone, as some TPMs and smart cards do, signing DTLS 1.2 handshakes with rsa_pkcs1_* (RFC 5246, Section 7.4.1.4.1), and as raw public keys (RFC 7250).
/// The DTLS 1.3 client certificates that sign with RFC 9963's code points are in Rfc9963LegacyRsaPkcs1Tests.
/// </summary>
public class RsaPkcs1OnlyKeyTests : RsaTestBase
{
	private const ushort RsaPkcs1Sha256 = (ushort)TlsSignatureScheme.RsaPkcs1Sha256;
	private const ushort RsaPssRsaeSha256 = (ushort)TlsSignatureScheme.RsaPssRsaeSha256;

	private static readonly SignatureAlgorithm[] Pkcs1Algorithms = [SignatureAlgorithm.RsaPkcs1Sha256, SignatureAlgorithm.RsaPkcs1Sha384, SignatureAlgorithm.RsaPkcs1Sha512];

	/// <summary>The RSA schemes that a peer lists: those it lists by default, which put RSASSA-PSS first, or RSASSA-PKCS1-v1_5 or RSASSA-PSS alone.</summary>
	public enum Listed
	{
		Both,
		Pkcs1,
		Pss
	}

	[Test]
	[Covers("5246-7.4.3-2")]
	[Covers("9846-4.3.3-18")]
	[Arguments(false, Listed.Both, "0x0401")]
	[Arguments(true, Listed.Both, "0x0401")]
	[Arguments(false, Listed.Pkcs1, "0x0401")]
	[Arguments(true, Listed.Pkcs1, "0x0401")]
	[Arguments(false, Listed.Pss, "HandshakeFailure")]
	[Arguments(true, Listed.Pss, "InternalError")]
	public async Task Dtls12Server_SignsWithRsaPkcs1(bool failsOnlyWhenSigning, Listed listed, string expected)
	{
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(new DtlsClientOptions { TargetHost = "localhost", CertificateValidator = Trusting(RsaCertificate), EnabledProtocols = DtlsProtocols.Dtls12 });
		using LegacyDeviceKey key = LegacyDeviceKey.ForCertificate(RsaCertificate, failsOnlyWhenSigning);
		using DtlsEngine client = new(clientContext);
		using DtlsEngine server = ServerEngine(new DtlsServerOptions { ServerCertificateContexts = [key.CreateContext(RsaCertificate)] });
		ListInClientHello(client, listed);
		List<ushort> schemes = HandshakeEdits.RecordSchemes(server);

		string outcome = Outcome(new SessionPump(client, server), schemes);

		// RFC 5246, Section 7.4.3: the ServerKeyExchange signs with a pair the client lists, and rsa_pkcs1_* is one in DTLS 1.2 (RFC 9846, Section 4.3.3).
		// A key that fails RSASSA-PSS only when it signs, such as a PlatformRsaKey whose caller names its algorithms, falls back to PKCS#1 v1.5 once.
		// A key that advertises only PKCS#1 v1.5 skips the PSS attempt.
		// Without rsa_pkcs1_* in the list, the one that says so has no suite to negotiate, and the other fails to sign.
		await Assert.That(outcome).IsEqualTo(expected);
		await Assert.That(key.PssAttempts).IsEqualTo(failsOnlyWhenSigning && listed is not Listed.Pkcs1 ? 1 : 0);
	}

	[Test]
	[Covers("5246-7.4.8-2")]
	[Covers("9846-4.3.3-18")]
	[Arguments(false, Listed.Both, "0x0401")]
	[Arguments(true, Listed.Both, "0x0401")]
	[Arguments(false, Listed.Pkcs1, "0x0401")]
	[Arguments(true, Listed.Pkcs1, "0x0401")]
	[Arguments(false, Listed.Pss, "HandshakeFailure")]
	[Arguments(true, Listed.Pss, "InternalError")]
	public async Task Dtls12ClientCertificate_SignsWithRsaPkcs1(bool failsOnlyWhenSigning, Listed listed, string expected)
	{
		using LegacyDeviceKey key = LegacyDeviceKey.ForCertificate(RsaCertificate, failsOnlyWhenSigning);
		DtlsClientOptions clientOptions = ClientOptions(DtlsProtocols.Dtls12);
		clientOptions.ClientCertificateContexts = [key.CreateContext(RsaCertificate)];
		using DtlsEngine client = ClientEngine(clientOptions);
		using DtlsEngine server = ServerEngine(ServerOptionsTrusting(RsaCertificate, required: true));
		ListInCertificateRequest(server, listed);
		List<ushort> schemes = HandshakeEdits.RecordSchemes(client);

		string outcome = Outcome(new SessionPump(client, server), schemes);

		// RFC 5246, Section 7.4.8: the CertificateVerify signs with a pair the CertificateRequest lists.
		// Without rsa_pkcs1_* in it, the key that says it makes no RSASSA-PSS sends no certificate, which this server requires (Section 7.4.6), and the other fails to sign.
		await Assert.That(outcome).IsEqualTo(expected);
		await Assert.That(key.PssAttempts).IsEqualTo(failsOnlyWhenSigning && listed is not Listed.Pkcs1 ? 1 : 0);
		await Assert.That(server.GetRemoteCertificate()?.Thumbprint).IsEqualTo(expected is "0x0401" ? RsaCertificate.Thumbprint : null);
	}

	[Test]
	[Arguments(false)]
	[Arguments(true)]
	public async Task Pkcs1OnlyRawPublicKey_PassesTheTestSignature(bool failsOnlyWhenSigning)
	{
		using RSA serverKey = RSA.Create(2048);
		using LegacyDeviceKey pkcs1Only = LegacyDeviceKey.ForKey(serverKey, failsOnlyWhenSigning);
		using Pkcs1OnlyRsa platform = new(serverKey, hasPrivateKey: true);
		using Pkcs1OnlyRsa publicOnly = new(serverKey, hasPrivateKey: false);

		// A successful test signature proves possession of the private key.
		// PKCS#1 v1.5 can prove possession when PSS is unavailable or fails at signing time.
		// A public-only key fails both attempts.
		// Supplying the supported algorithms avoids probing the platform key during wrapper construction.
		DtlsConfiguration.CreateServer(new DtlsServerOptions { ServerRawPublicKeys = [pkcs1Only] }).Dispose();
		DtlsConfiguration.CreateServer(new DtlsServerOptions { ServerRawPublicKeys = [new PlatformRsaKey(platform, Pkcs1Algorithms)] }).Dispose();
		await Assert.That(() => DtlsConfiguration.CreateServer(new DtlsServerOptions { ServerRawPublicKeys = [new PlatformRsaKey(publicOnly, Pkcs1Algorithms)] })).Throws<ArgumentException>().WithMessageContaining("needs its private key");
		await Assert.That(pkcs1Only.PssAttempts).IsEqualTo(failsOnlyWhenSigning ? 1 : 0);
		await Assert.That(platform.Pkcs1Signatures).IsEqualTo(1);
	}

	[Test]
	[Covers("5246-7.4.3-2")]
	[Arguments(false)]
	[Arguments(true)]
	public async Task Dtls12RawPublicKeyServer_SignsWithRsaPkcs1(bool failsOnlyWhenSigning)
	{
		using RSA serverKey = RSA.Create(2048);
		using DtlsEngine client = ClientEngine(RpkClientOptions(serverKey, DtlsProtocols.Dtls12));
		using DtlsEngine server = ServerEngine(new DtlsServerOptions { ServerRawPublicKeys = [LegacyDeviceKey.ForKey(serverKey, failsOnlyWhenSigning)] });
		List<ushort> schemes = HandshakeEdits.RecordSchemes(server);

		string outcome = Outcome(new SessionPump(client, server), schemes);

		await Assert.That(outcome).IsEqualTo("0x0401");
		await Assert.That(client.GetRemoteRawPublicKey()?.Encoded ?? default).IsSequenceEqualTo(serverKey.ExportSubjectPublicKeyInfo());
	}

	[Test]
	[Covers("5246-7.4.8-2")]
	[Covers("9963-3-5")]
	[Arguments(DtlsProtocols.Dtls12, false, true, "0x0401")]
	[Arguments(DtlsProtocols.Dtls12, true, true, "0x0401")]
	[Arguments(DtlsProtocols.Dtls12, true, false, "0x0401")]
	[Arguments(DtlsProtocols.Dtls13, false, true, "0x0420")]
	[Arguments(DtlsProtocols.Dtls13, true, true, "0x0420")]
	[Arguments(DtlsProtocols.Dtls13, false, false, "UnsupportedCertificate")]
	[Arguments(DtlsProtocols.Dtls13, true, false, "InternalError")]
	public async Task RawPublicKeyClient_SignsWithRsaPkcs1(DtlsProtocols protocol, bool failsOnlyWhenSigning, bool allowLegacy, string expected)
	{
		using RSA serverKey = RSA.Create(2048);
		using RSA clientKey = RSA.Create(2048);
		DtlsClientOptions clientOptions = RpkClientOptions(serverKey, protocol);
		clientOptions.ClientRawPublicKeys = [LegacyDeviceKey.ForKey(clientKey, failsOnlyWhenSigning)];
		clientOptions.AllowLegacyRsaPkcs1ClientSignatures = allowLegacy;
		DtlsServerOptions serverOptions = new()
		{
			ServerRawPublicKeys = [TestCredentials.Key(serverKey)],
			ClientCertificateRequired = true,
			AcceptedCertificateTypes = [TlsCertificateType.RawPublicKey],
			RawPublicKeyValidationCallback = Pin(clientKey),
			AllowLegacyRsaPkcs1ClientSignatures = true
		};
		using DtlsEngine client = ClientEngine(clientOptions);
		using DtlsEngine server = ServerEngine(serverOptions);
		List<ushort> schemes = HandshakeEdits.RecordSchemes(client);

		string outcome = Outcome(new SessionPump(client, server), schemes);

		// DTLS 1.2 signs with rsa_pkcs1_* whatever the option says.
		// RFC 9963, Section 3 permits these client CertificateVerify schemes with either certificate type, including a negotiated raw public key.
		// When the client does not, the key that says it makes no RSASSA-PSS signs nothing, so the client lists no raw public key, which this server requires (RFC 7250, Section 4.2), and the other fails to sign.
		await Assert.That(outcome).IsEqualTo(expected);
		if (expected.StartsWith("0x", StringComparison.Ordinal))
		{
			await Assert.That(server.GetRemoteRawPublicKey()?.Encoded ?? default).IsSequenceEqualTo(clientKey.ExportSubjectPublicKeyInfo());
		}
		else
		{
			await Assert.That(server.GetRemoteRawPublicKey()).IsNull();
		}
	}

	[Test]
	[Arguments(false, "HandshakeFailure")]
	[Arguments(true, "InternalError")]
	public async Task Dtls13RawPublicKeyServer_DoesNotSignWithRsaPkcs1(bool failsOnlyWhenSigning, string expected)
	{
		using RSA serverKey = RSA.Create(2048);
		DtlsClientOptions clientOptions = RpkClientOptions(serverKey, DtlsProtocols.Dtls13);
		using DtlsEngine client = ClientEngine(clientOptions);
		// A client that lists rsa_pss_rsae_sha256 and, against RFC 9963, Section 3, rsa_pkcs1_sha256_legacy.
		client.Core.OutgoingMessageFilter = ConformanceHandshake.EditClientHelloExtensions(static extensions => HandshakeEdits.Replace(extensions, new Extension(ExtensionType.SignatureAlgorithms, ExtensionCodec.WriteUInt16List([0x0804, 0x0420]))));
		using DtlsEngine server = ServerEngine(new DtlsServerOptions { ServerRawPublicKeys = [LegacyDeviceKey.ForKey(serverKey, failsOnlyWhenSigning)], AllowLegacyRsaPkcs1ClientSignatures = true });
		List<ushort> schemes = HandshakeEdits.RecordSchemes(server);

		string outcome = Outcome(new SessionPump(client, server), schemes);

		// RFC 9963's code points are for the client alone (Sections 3 and 4), and DTLS 1.3 takes no rsa_pkcs1_* (RFC 9846, Section 4.3.3), so the server has nothing to sign with.
		// The key that says it makes no RSASSA-PSS fits no other scheme that the client lists, and the other fails to sign.
		await Assert.That(outcome).IsEqualTo(expected);
		await Assert.That(schemes).IsEmpty();
		// The error blames the key, as no list of the client would do.
		await Assert.That(server.Core.Failure?.Message.StartsWith("No raw public key of the server", StringComparison.Ordinal)).IsEqualTo(!failsOnlyWhenSigning);
	}

	/// <summary>Client options that take the server's raw public key alone and pin it.</summary>
	private static DtlsClientOptions RpkClientOptions(RSA serverKey, DtlsProtocols protocols)
	{
		return new DtlsClientOptions { EnabledProtocols = protocols, AcceptedCertificateTypes = [TlsCertificateType.RawPublicKey], RawPublicKeyValidationCallback = Pin(serverKey) };
	}

	private static TlsRawPublicKeyValidationCallback Pin(AsymmetricAlgorithm expected)
	{
		byte[] pinned = expected.ExportSubjectPublicKeyInfo();
		return (key, _) => key.Encoded.Span.SequenceEqual(pinned);
	}

	/// <summary>The schemes the session signed with, as hex code points, once the handshake completes, or the alert that ended it.</summary>
	private static string Outcome(SessionPump pump, List<ushort> schemes)
	{
		return ConformanceHandshake.Refusal(pump.Handshake) is { } alert ? alert.ToString() : string.Join(",", schemes.Select(static scheme => $"0x{scheme:x4}"));
	}

	/// <summary>Makes a client list <paramref name="listed" /> in signature_algorithms; <see cref="Listed.Both" /> leaves its list as it is.</summary>
	private static void ListInClientHello(DtlsEngine client, Listed listed)
	{
		if (Schemes(listed) is not { } schemes)
		{
			return;
		}

		client.Core.OutgoingMessageFilter = ConformanceHandshake.EditClientHelloExtensions(extensions => HandshakeEdits.Replace(extensions, new Extension(ExtensionType.SignatureAlgorithms, ExtensionCodec.WriteUInt16List(schemes))));
	}

	/// <summary>Makes a server list <paramref name="listed" /> in the signature_algorithms of its CertificateRequest; <see cref="Listed.Both" /> leaves it as it is.</summary>
	private static void ListInCertificateRequest(DtlsEngine server, Listed listed)
	{
		if (Schemes(listed) is not { } schemes)
		{
			return;
		}

		server.Core.OutgoingMessageFilter = (type, body) =>
		{
			if (type is not HandshakeType.CertificateRequest)
			{
				return body;
			}

			CertificateRequestMessage request = CertificateRequestMessage.Parse12(body);
			return new CertificateRequestMessage { CertificateTypes = request.CertificateTypes, SignatureSchemes = [.. schemes.Select(static code => (TlsSignatureScheme)code)], CertificateAuthorities = request.CertificateAuthorities }.Encode12();
		};
	}

	private static ushort[]? Schemes(Listed listed)
	{
		return listed switch
		{
			Listed.Pkcs1 => [RsaPkcs1Sha256],
			Listed.Pss => [RsaPssRsaeSha256],
			_ => null
		};
	}

	/// <summary>
	/// An RSA key that the platform keeps and that makes RSASSA-PKCS1-v1_5 signatures alone, as a TPM or smart card may: it exports neither its private key nor PKCS #8, and RSASSA-PSS fails.
	/// With <c>hasPrivateKey</c> false it holds a public key, and every signature fails.
	/// </summary>
	private sealed class Pkcs1OnlyRsa : RSA
	{
		private readonly RSA _key;
		private readonly bool _hasPrivateKey;

		public Pkcs1OnlyRsa(RSA key, bool hasPrivateKey)
		{
			_key = Create(key.ExportParameters(includePrivateParameters: hasPrivateKey));
			_hasPrivateKey = hasPrivateKey;
			KeySizeValue = key.KeySize;
		}

		public int Pkcs1Signatures { get; private set; }

		public override RSAParameters ExportParameters(bool includePrivateParameters)
		{
			return includePrivateParameters ? throw new CryptographicException("The key cannot be exported.") : _key.ExportParameters(false);
		}

		public override void ImportParameters(RSAParameters parameters)
		{
			throw new NotSupportedException();
		}

		public override byte[] SignHash(byte[] hash, HashAlgorithmName hashAlgorithm, RSASignaturePadding padding)
		{
			if (!_hasPrivateKey || padding != RSASignaturePadding.Pkcs1)
			{
				throw new CryptographicException(_hasPrivateKey ? "The device does not make RSASSA-PSS signatures." : "The key has no private key.");
			}

			++Pkcs1Signatures;
			return _key.SignHash(hash, hashAlgorithm, padding);
		}

		public override bool VerifyHash(byte[] hash, byte[] signature, HashAlgorithmName hashAlgorithm, RSASignaturePadding padding)
		{
			return _key.VerifyHash(hash, signature, hashAlgorithm, padding);
		}

		protected override void Dispose(bool disposing)
		{
			if (disposing)
			{
				_key.Dispose();
			}

			base.Dispose(disposing);
		}
	}
}
