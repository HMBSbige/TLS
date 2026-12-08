using CryptoBase.Abstractions.Signatures;
using CryptoBase.X509;
using System.Security.Cryptography.X509Certificates;
using Tls.Crypto;
using Tls.Protocol;
using Tls.Tests.Conformance;

namespace Tls.Tests;

/// <summary>
/// EdDSA keys in certificates and as raw public keys, which sign with their own scheme alone in both versions: through the ECDHE_ECDSA suites in 1.2 (RFC 8422, Sections 2.1, 5.1.3 and 5.9) and through any suite in 1.3 (RFC 9846, Section 4.3.3), over TLS and DTLS.
/// </summary>
/// <remarks>
/// <paramref name="scheme" /> is the code of the key's scheme, as <see cref="SignatureScheme" /> is internal and cannot type a parameter of a public class.
/// </remarks>
public abstract class EdDsaSignatureTests<TKey>(Func<TKey> generate, Func<TKey, Certificate> selfSigned, ushort scheme) : DtlsTestBase where TKey : ISignatureKey, IDisposable
{
	private readonly TKey _serverKey = generate();
	private readonly TKey _clientKey = generate();
	private readonly string _code = $"{scheme:X4}";

	[After(Test)]
	public void DisposeKeys()
	{
		_serverKey.Dispose();
		_clientKey.Dispose();
	}

	protected async Task AssertServerSignsWithItsSchemeAsync(TestProtocol protocol)
	{
		Certificate certificate = selfSigned(_serverKey);
		using ProtocolPeers peers = new(protocol, new DtlsClientOptions { TargetHost = "localhost", CertificateValidator = TestValidators.TrustAnchor(certificate), EnabledProtocols = protocol.Versions }, ServerOptionsWith(certificate, protocol));
		List<ushort> schemes = HandshakeEdits.RecordSchemes(peers.Server);
		peers.Handshake();

		// RFC 8422, Sections 2.1, 5.9 and 5.10: an EdDSA key takes the ECDHE_ECDSA suites in 1.2, and signs the ServerKeyExchange or the CertificateVerify with its scheme, the Intrinsic hash 8 and its own signature value, in either version; the client's defaults offer it.
		await Assert.That(peers.Client.NegotiatedProtocol).IsEqualTo(protocol);
		await Assert.That(peers.Client.NegotiatedCipherSuite.ToString()).StartsWith(protocol.Versions is DtlsProtocols.Dtls12 ? "TLS_ECDHE_ECDSA_" : "TLS_");
		await Assert.That(Ed25519SignatureTests.Codes(schemes)).IsEqualTo(_code);
		await Assert.That(peers.Client.GetRemoteCertificate()?.Thumbprint).IsEqualTo(certificate.Thumbprint);
		await AssertRoundTripAsync(peers);
	}

	protected async Task AssertClientSignsItsCertificateVerifyWithItsSchemeAsync(TestProtocol protocol)
	{
		Certificate certificate = selfSigned(_clientKey);
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.ClientCertificateContexts = [TlsCertificateContext.Create([certificate], _clientKey)];
		DtlsServerOptions serverOptions = ServerOptions(protocol.Versions);
		serverOptions.ClientCertificateRequired = true;
		serverOptions.CertificateValidator = TestValidators.TrustAnchor(certificate);
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		List<ushort> schemes = HandshakeEdits.RecordSchemes(peers.Client);
		peers.Handshake();

		// RFC 8422, Sections 3 and 5.5: in 1.2 the client answers ecdsa_sign with its EdDSA certificate.
		await Assert.That(peers.Client.NegotiatedProtocol).IsEqualTo(protocol);
		await Assert.That(Ed25519SignatureTests.Codes(schemes)).IsEqualTo(_code);
		await Assert.That(peers.Server.GetRemoteCertificate()?.Thumbprint).IsEqualTo(certificate.Thumbprint);
		await AssertRoundTripAsync(peers);
	}

	protected async Task AssertRawPublicKeysAuthenticateBothSidesAsync(TestProtocol protocol)
	{
		byte[] serverPublicKey = SubjectPublicKeyInfo(_serverKey);
		byte[] clientPublicKey = SubjectPublicKeyInfo(_clientKey);
		DtlsClientOptions clientOptions = new()
		{
			EnabledProtocols = protocol.Versions,
			ServerCertificateTypes = [TlsCertificateType.RawPublicKey],
			RawPublicKeyValidationCallback = (key, _) => key.Encoded.Span.SequenceEqual(serverPublicKey),
			ClientRawPublicKeys = [_clientKey]
		};
		DtlsServerOptions serverOptions = new()
		{
			EnabledProtocols = protocol.Versions,
			ServerRawPublicKeys = [_serverKey],
			ClientCertificateRequired = true,
			ClientCertificateTypes = [TlsCertificateType.RawPublicKey],
			RawPublicKeyValidationCallback = (key, _) => key.Encoded.Span.SequenceEqual(clientPublicKey)
		};
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		List<ushort> serverSchemes = HandshakeEdits.RecordSchemes(peers.Server);
		List<ushort> clientSchemes = HandshakeEdits.RecordSchemes(peers.Client);
		peers.Handshake();

		// RFC 7250, Section 3: a raw public key is a SubjectPublicKeyInfo, here of id-Ed25519 or id-Ed448 (RFC 8410), and signs as a certificate's key would.
		await Assert.That(Ed25519SignatureTests.Codes(serverSchemes)).IsEqualTo(_code);
		await Assert.That(Ed25519SignatureTests.Codes(clientSchemes)).IsEqualTo(_code);
		await Assert.That(Convert.ToHexString(peers.Client.GetRemoteRawPublicKey()?.Encoded.ToArray() ?? [])).IsEqualTo(Convert.ToHexString(serverPublicKey));
		await Assert.That(Convert.ToHexString(peers.Server.GetRemoteRawPublicKey()?.Encoded.ToArray() ?? [])).IsEqualTo(Convert.ToHexString(clientPublicKey));
		await AssertRoundTripAsync(peers);
	}

	protected async Task AssertLeafOfAnEcdsaRootIsValidatedByThePlatformAsync(TestProtocol protocol)
	{
		// The platform validates the root's ECDSA signature on the leaf certificate, as Windows builds no chain with an EdDSA signature.
		// The peer verifies the handshake signature with the leaf's EdDSA key.
		using X509Certificate2 root = TestCertificateFactory.CreateEcdsaRoot();
		using X509Certificate2 leaf = TestCertificateFactory.CreateCertificate(SubjectPublicKeyInfo(_serverKey), root);
		using ProtocolPeers peers = new(protocol, new DtlsClientOptions { TargetHost = "localhost", CertificateValidator = Trusting(root), EnabledProtocols = protocol.Versions }, new DtlsServerOptions { ServerCertificateContexts = [TlsCertificateContext.Create(TestCredentials.Chain(leaf), _serverKey)], EnabledProtocols = protocol.Versions });
		List<ushort> schemes = HandshakeEdits.RecordSchemes(peers.Server);
		peers.Handshake();

		await Assert.That(Ed25519SignatureTests.Codes(schemes)).IsEqualTo(_code);
		await Assert.That(peers.Client.GetRemoteCertificate()?.Thumbprint).IsEqualTo(leaf.Thumbprint);
		await AssertRoundTripAsync(peers);
	}

	protected async Task AssertClientThatListsNoSchemeOfTheServerIsRefusedAsync(TestProtocol protocol)
	{
		Certificate certificate = selfSigned(_serverKey);
		using ProtocolPeers peers = new(protocol, new DtlsClientOptions { TargetHost = "localhost", CertificateValidator = TestValidators.TrustAnchor(certificate), EnabledProtocols = protocol.Versions }, ServerOptionsWith(certificate, protocol));
		peers.Client.Core.OutgoingMessageFilter = (type, body) => type is HandshakeType.ClientHello ? WithoutItsScheme(body, protocol.IsStream) : body;

		// An EdDSA key signs with its own scheme alone (RFC 8422, Section 5.9), so the server has no signature that such a client takes.
		TlsException? failure = await Assert.That(() => peers.Handshake()).Throws<TlsException>();

		await Assert.That(failure?.Alert).IsEqualTo(TlsAlertDescription.HandshakeFailure);
	}

	private DtlsServerOptions ServerOptionsWith(Certificate certificate, TestProtocol protocol)
	{
		return new DtlsServerOptions { ServerCertificateContexts = [TlsCertificateContext.Create([certificate], _serverKey)], EnabledProtocols = protocol.Versions };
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

	private static byte[] SubjectPublicKeyInfo(ISignatureKey key)
	{
		byte[] encoded = new byte[key.SubjectPublicKeyInfoLength];
		return encoded.AsSpan(0, key.ExportSubjectPublicKeyInfo(encoded)).ToArray();
	}
}
