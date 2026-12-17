using CryptoBase.Abstractions.Signatures;
using CryptoBase.X509;
using System.Security.Cryptography.X509Certificates;
using Tls.Crypto;
using Tls.Engine;
using Tls.Protocol;
using Tls.Tests.Conformance;

namespace Tls.Tests;

/// <summary>
/// EdDSA keys in certificates and as raw public keys, which sign with their own scheme alone in both versions: through the ECDHE_ECDSA suites in 1.2 (RFC 8422, Sections 2.1, 5.1.3 and 5.9) and through any suite in 1.3 (RFC 9846, Section 4.3.3), over TLS and DTLS.
/// </summary>
/// <remarks>
/// <paramref name="scheme" /> is the code of the key's scheme, as <see cref="SignatureScheme" /> is internal and cannot type a parameter of a public class.
/// </remarks>
public abstract class EdDsaSignatureTests<TKey>(Func<TKey> generate, Func<TKey, Certificate> selfSigned, ushort scheme, string publicKeyPrefix) : DtlsTestBase where TKey : ISignatureKey
{
	protected async Task AssertServerSignsWithItsSchemeAsync(TestProtocol protocol)
	{
		using TKey serverKey = generate();
		Certificate certificate = selfSigned(serverKey);
		using ProtocolPeers peers = new(protocol, new DtlsClientOptions { TargetHost = "localhost", CertificateValidator = TestValidators.TrustAnchor(certificate), EnabledProtocols = protocol.Versions }, ServerOptionsWith(certificate, serverKey, protocol));
		List<ushort> schemes = HandshakeEdits.RecordSchemes(peers.Server);
		peers.Handshake();

		// RFC 8422, Sections 2.1, 5.9 and 5.10: an EdDSA key takes the ECDHE_ECDSA suites in 1.2, and signs the ServerKeyExchange or the CertificateVerify with its scheme, the Intrinsic hash 8 and its own signature value, in either version; the client's defaults offer it.
		await Assert.That(peers.Client.NegotiatedProtocol).IsEqualTo(protocol);
		await Assert.That(peers.Client.NegotiatedCipherSuite.ToString()).StartsWith(protocol.Versions is DtlsProtocols.Dtls12 ? "TLS_ECDHE_ECDSA_" : "TLS_");
		await Assert.That(schemes).IsSequenceEqualTo([scheme]);
		await Assert.That(peers.Client.GetRemoteCertificate()?.Thumbprint).IsEqualTo(certificate.Thumbprint);
		await AssertRoundTripAsync(peers);
	}

	protected async Task AssertClientSignsItsCertificateVerifyWithItsSchemeAsync(TestProtocol protocol)
	{
		using TKey clientKey = generate();
		Certificate certificate = selfSigned(clientKey);
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.ClientCertificateContexts = [TlsCertificateContext.Create([certificate], clientKey)];
		DtlsServerOptions serverOptions = ServerOptions(protocol.Versions);
		serverOptions.ClientCertificateRequired = true;
		serverOptions.CertificateValidator = TestValidators.TrustAnchor(certificate);
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		List<ushort> schemes = HandshakeEdits.RecordSchemes(peers.Client);
		peers.Handshake();

		// RFC 8422, Sections 3 and 5.5: in 1.2 the client answers ecdsa_sign with its EdDSA certificate.
		await Assert.That(peers.Client.NegotiatedProtocol).IsEqualTo(protocol);
		await Assert.That(schemes).IsSequenceEqualTo([scheme]);
		await Assert.That(peers.Server.GetRemoteCertificate()?.Thumbprint).IsEqualTo(certificate.Thumbprint);
		await AssertRoundTripAsync(peers);
	}

	protected async Task AssertRawPublicKeysAuthenticateBothSidesAsync(TestProtocol protocol)
	{
		using TKey serverKey = generate();
		using TKey clientKey = generate();
		byte[] serverPublicKey = ExportPublicKey(serverKey);
		byte[] clientPublicKey = ExportPublicKey(clientKey);
		DtlsClientOptions clientOptions = new()
		{
			EnabledProtocols = protocol.Versions,
			ServerCertificateTypes = [TlsCertificateType.RawPublicKey],
			RawPublicKeyValidationCallback = (key, _) => key.Encoded.Span.SequenceEqual(serverPublicKey),
			ClientRawPublicKeys = [clientKey]
		};
		DtlsServerOptions serverOptions = new()
		{
			EnabledProtocols = protocol.Versions,
			ServerRawPublicKeys = [serverKey],
			ClientCertificateRequired = true,
			ClientCertificateTypes = [TlsCertificateType.RawPublicKey],
			RawPublicKeyValidationCallback = (key, _) => key.Encoded.Span.SequenceEqual(clientPublicKey)
		};
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		List<ushort> serverSchemes = HandshakeEdits.RecordSchemes(peers.Server);
		List<ushort> clientSchemes = HandshakeEdits.RecordSchemes(peers.Client);
		peers.Handshake();

		// RFC 7250, Section 3: a raw public key is a SubjectPublicKeyInfo, here of id-Ed25519 or id-Ed448 (RFC 8410), and signs as a certificate's key would.
		await Assert.That(serverSchemes).IsSequenceEqualTo([scheme]);
		await Assert.That(clientSchemes).IsSequenceEqualTo([scheme]);
		await Assert.That(peers.Client.GetRemoteRawPublicKey()?.Encoded ?? default).IsSequenceEqualTo(serverPublicKey);
		await Assert.That(peers.Server.GetRemoteRawPublicKey()?.Encoded ?? default).IsSequenceEqualTo(clientPublicKey);
		await AssertRoundTripAsync(peers);
	}

	protected async Task AssertLeafOfAnEcdsaRootIsValidatedByThePlatformAsync(TestProtocol protocol)
	{
		// The platform validates the root's ECDSA signature on the leaf certificate, as Windows builds no chain with an EdDSA signature.
		// The peer verifies the handshake signature with the leaf's EdDSA key.
		using TKey serverKey = generate();
		using X509Certificate2 root = TestCertificateFactory.CreateEcdsaRoot();
		using X509Certificate2 leaf = TestCertificateFactory.CreateCertificate(ExportPublicKey(serverKey), root);
		using ProtocolPeers peers = new(protocol, new DtlsClientOptions { TargetHost = "localhost", CertificateValidator = Trusting(root), EnabledProtocols = protocol.Versions }, new DtlsServerOptions { ServerCertificateContexts = [TlsCertificateContext.Create(TestCredentials.Chain(leaf), serverKey)], EnabledProtocols = protocol.Versions });
		List<ushort> schemes = HandshakeEdits.RecordSchemes(peers.Server);
		peers.Handshake();

		await Assert.That(schemes).IsSequenceEqualTo([scheme]);
		await Assert.That(peers.Client.GetRemoteCertificate()?.Thumbprint).IsEqualTo(leaf.Thumbprint);
		await AssertRoundTripAsync(peers);
	}

	protected async Task AssertClientThatListsNoSchemeOfTheServerIsRefusedAsync(TestProtocol protocol)
	{
		using TKey serverKey = generate();
		Certificate certificate = selfSigned(serverKey);
		using ProtocolPeers peers = new(protocol, new DtlsClientOptions { TargetHost = "localhost", CertificateValidator = TestValidators.TrustAnchor(certificate), EnabledProtocols = protocol.Versions }, ServerOptionsWith(certificate, serverKey, protocol));
		peers.Client.Core.OutgoingMessageFilter = (type, body) => type is HandshakeType.ClientHello ? WithoutItsScheme(body, protocol.IsStream) : body;

		// An EdDSA key signs with its own scheme alone (RFC 8422, Section 5.9), so the server has no signature that such a client takes.
		TlsException? failure = await Assert.That(() => peers.Handshake()).Throws<TlsException>();

		await Assert.That(failure?.Alert).IsEqualTo(TlsAlertDescription.HandshakeFailure);
	}

	private protected async Task AssertOwnSchemeOnlyAsync(DtlsProtocols protocol, CertificateKeyType type, SignatureScheme other, string publicKey)
	{
		using CertificateKey key = PeerKey(publicKey);
		ushort[] offered = SignatureSchemes.Codes12;

		// RFC 8422, Section 5.9: neither the other EdDSA scheme nor an ECDSA one fits, even in 1.2.
		await Assert.That(key.Type).IsEqualTo(type);
		await Assert.That(key.Curve).IsNull();
		await Assert.That(offered.Where(code => SignatureSchemes.Fits((SignatureScheme)code, key, (Versions)protocol))).IsSequenceEqualTo([scheme]);
		await Assert.That(SignatureSchemes.Select(offered, key, (Versions)protocol)).IsEqualTo((SignatureScheme)scheme);
		await Assert.That(SignatureSchemes.Select([0x0403, 0x0503, 0x0603, (ushort)other], key, (Versions)protocol)).IsNull();
	}

	protected async Task AssertSignatureAsync(TKey signer, string publicKey, string message, string signature)
	{
		// RFC 8032, Sections 7.1 and 7.4: PureEdDSA signs the whole message deterministically, with the empty context for Ed448.
		using CertificateKey local = CertificateKey.FromLocalRawKey(signer, nameof(signer)).Key;
		using CertificateKey peer = PeerKey(publicKey);
		byte[] content = Convert.FromHexString(message);
		byte[] expected = Convert.FromHexString(signature);

		await Assert.That(local.Sign((SignatureScheme)scheme, content)).IsSequenceEqualTo(expected);
		await Assert.That(peer.Verify((SignatureScheme)scheme, content, expected)).IsTrue();
		expected[0] ^= 1;
		await Assert.That(peer.Verify((SignatureScheme)scheme, content, expected)).IsFalse();
	}

	protected async Task AssertInvalidSignatureRefusedAsync(DtlsProtocols protocol, byte highBits)
	{
		using TKey signer = generate();
		(CertificateKey local, SubjectPublicKeyInfo publicKey, _) = CertificateKey.FromLocalRawKey(signer, nameof(signer));
		using CertificateKey key = CertificateKey.FromSubjectPublicKeyInfo(publicKey) ?? throw new InvalidOperationException("The key is not supported.");
		byte[] signature = local.Sign((SignatureScheme)scheme, "content"u8);
		byte[] tampered = [.. signature];
		tampered[0] ^= 1;
		byte[] beyondTheOrder = [.. signature];
		// Set high bits of S in the last byte to put it beyond the order (RFC 8032, Sections 5.1.7 and 5.2.7).
		beyondTheOrder[^1] |= highBits;
		(string Name, byte[] Variant)[] invalid =
		[
			("empty", []),
			("tampered", tampered),
			("S beyond the order", beyondTheOrder),
			("short", signature[..^1]),
			("long", [.. signature, 0])
		];

		Verify(signature);
		foreach ((string name, byte[] variant) in invalid)
		{
			AlertException? failure = await Assert.That(() => Verify(variant)).Throws<AlertException>();
			await Assert.That(failure?.Alert).IsEqualTo(TlsAlertDescription.DecryptError).Because(name);
		}

		void Verify(byte[] value)
		{
			HandshakeContext.VerifySignature(key, new SignedData(scheme, value), "content"u8, (Versions)protocol, SignatureSchemes.Codes12);
		}
	}

	private protected CertificateKey PeerKey(string publicKey)
	{
		// RFC 8410, Section 4: the DER prefix includes an AlgorithmIdentifier without parameters.
		SubjectPublicKeyInfo info = SubjectPublicKeyInfo.Decode(Convert.FromHexString(publicKeyPrefix + publicKey));
		return CertificateKey.FromSubjectPublicKeyInfo(info) ?? throw new InvalidOperationException("The key is not supported.");
	}

	private static DtlsServerOptions ServerOptionsWith(Certificate certificate, TKey serverKey, TestProtocol protocol)
	{
		return new DtlsServerOptions { ServerCertificateContexts = [TlsCertificateContext.Create([certificate], serverKey)], EnabledProtocols = protocol.Versions };
	}

	/// <summary>A ClientHello whose signature_algorithms leaves out the scheme of the key; a TLS one when <paramref name="stream" /> says so.</summary>
	private byte[] WithoutItsScheme(byte[] body, bool stream)
	{
		ClientHello hello = ClientHello.Parse(body, stream);
		int index = hello.Extensions.FindIndex(static extension => extension.Type is (ushort)ExtensionType.SignatureAlgorithms);
		List<ushort> schemes = ExtensionCodec.ParseUInt16List(hello.Extensions[index].Data);
		schemes.Remove(scheme);
		hello.Extensions[index] = new Extension(ExtensionType.SignatureAlgorithms, ExtensionCodec.WriteUInt16List(schemes));
		return hello.Encode();
	}

	private static byte[] ExportPublicKey(ISignatureKey key)
	{
		byte[] encoded = new byte[key.SubjectPublicKeyInfoLength];
		Array.Resize(ref encoded, key.ExportSubjectPublicKeyInfo(encoded));
		return encoded;
	}
}
