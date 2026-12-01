using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Tls.Engine;
using Tls.Protocol;
using static Tls.Tests.Conformance.ConformanceHandshake;
using static Tls.Tests.Conformance.HandshakeEdits;

namespace Tls.Tests.Conformance;

/// <summary>
/// The rsa_pkcs1_*_legacy code points of RFC 9963 (0x0420, 0x0520, 0x0620), which the default configuration neither offers nor takes.
/// Valid RSASSA-PKCS1-v1_5 CertificateVerify signatures isolate the rejected code point, in both TLS and DTLS.
/// </summary>
public class Rfc9963LegacyRsaSchemeTests : DtlsTestBase
{
	private readonly X509Certificate2 _rsaCertificate = TestCertificateFactory.CreateRsaSelfSigned();

	[After(Test)]
	public void DisposeRsaCertificate()
	{
		_rsaCertificate.Dispose();
	}

	[Test]
	[Covers("9963-3-2")]
	[Arguments(TestProtocol.Tls13, (ushort)0x0420, false)]
	[Arguments(TestProtocol.Tls13, (ushort)0x0520, false)]
	[Arguments(TestProtocol.Tls13, (ushort)0x0620, false)]
	[Arguments(TestProtocol.Tls13, (ushort)0x0420, true)]
	[Arguments(TestProtocol.Dtls13, (ushort)0x0420, false)]
	[Arguments(TestProtocol.Dtls13, (ushort)0x0520, false)]
	[Arguments(TestProtocol.Dtls13, (ushort)0x0620, false)]
	[Arguments(TestProtocol.Dtls13, (ushort)0x0420, true)]
	public async Task ServerCertificateVerifyWithALegacyCodePoint_IsRefusedWithIllegalParameter(TestProtocol protocol, ushort scheme, bool clientAllowsThem)
	{
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.CertificateValidator = Trusting(_rsaCertificate);
		clientOptions.AllowLegacyRsaPkcs1ClientSignatures = clientAllowsThem;
		DtlsServerOptions serverOptions = new() { ServerCertificateContexts = [TestCredentials.Context(_rsaCertificate)], EnabledProtocols = protocol.Versions };
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		peers.Server.Core.OutgoingMessageFilter = (type, body) => type is HandshakeType.CertificateVerify ? SignLegacy(peers.Server, _rsaCertificate, scheme, nullParameters: true) : body;

		// 9963-3-2: clients "MUST NOT accept these values in the server CertificateVerify message", although the signature verifies, also one that may sign its own CertificateVerify with them.
		await Assert.That(Refusal(peers, peers.Client)).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Covers("9963-3-4")]
	[Covers("9963-4-3")]
	[Arguments(TestProtocol.Tls13, (ushort)0x0420, true)]
	[Arguments(TestProtocol.Tls13, (ushort)0x0520, true)]
	[Arguments(TestProtocol.Tls13, (ushort)0x0620, true)]
	[Arguments(TestProtocol.Tls13, (ushort)0x0420, false)]
	[Arguments(TestProtocol.Dtls13, (ushort)0x0420, true)]
	[Arguments(TestProtocol.Dtls13, (ushort)0x0520, true)]
	[Arguments(TestProtocol.Dtls13, (ushort)0x0620, true)]
	[Arguments(TestProtocol.Dtls13, (ushort)0x0420, false)]
	public async Task ClientCertificateVerifyWithALegacyCodePoint_IsRefusedWithIllegalParameter(TestProtocol protocol, ushort scheme, bool nullParameters)
	{
		using ProtocolPeers peers = new(protocol, ClientOptionsWithCertificate(_rsaCertificate, protocol), ServerOptionsTrusting(_rsaCertificate, required: true));
		peers.Client.Core.OutgoingMessageFilter = (type, body) => type is HandshakeType.CertificateVerify ? SignLegacy(peers.Client, _rsaCertificate, scheme, nullParameters) : body;
		List<ushort> requested = [];
		peers.Server.Core.OutgoingMessageFilter = (type, body) =>
		{
			requested.AddRange(type is HandshakeType.CertificateRequest ? CertificateRequestMessage.Parse13(body).SignatureSchemes : []);
			return body;
		};

		TlsAlertDescription? alert = Refusal(peers, peers.Server);

		// 9963-3-4: "Servers MUST NOT accept these code points if not offered in the CertificateRequest message", and this one offers none.
		// 9963-4-3: "Servers MUST reject signatures which do not meet these requirements", such as one whose DigestInfo lacks the NULL parameters.
		await Assert.That(requested).IsNotEmpty().And.DoesNotContain(scheme);
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Covers("9963-3-6")]
	[MatrixDataSource]
	public async Task CertificateRequestListingLegacyCodePoints_GetsNoLegacySignature([Matrix(TestProtocol.Tls13, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix(true, false)] bool withRsaPss)
	{
		DtlsServerOptions serverOptions = ServerOptionsTrusting(_rsaCertificate, required: false);
		serverOptions.ClientCertificateRequested = true;
		using ProtocolPeers peers = new(protocol, ClientOptionsWithCertificate(_rsaCertificate, protocol), serverOptions);
		// The server asks for the legacy code points ahead of rsa_pss_rsae_sha256, or for them alone.
		// signature_algorithms_cert stays, so that the client's certificate, signed with rsa_pkcs1_sha256, still fits the request.
		Extension schemes = new(ExtensionType.SignatureAlgorithms, ExtensionCodec.WriteUInt16List(withRsaPss ? [0x0420, 0x0520, 0x0620, 0x0804] : [0x0420, 0x0520, 0x0620]));
		int requests = 0;
		peers.Server.Core.OutgoingMessageFilter = (type, body) =>
		{
			if (type is not HandshakeType.CertificateRequest)
			{
				return body;
			}

			++requests;
			return EncodeCertificateRequest13(body[1..(1 + body[0])], Replace(HandshakeEdits.ExtensionsOf(type, body), schemes));
		};
		List<(HandshakeType Type, byte[] Body)> answer = HandshakeEdits.RecordMessages(peers.Client);

		peers.Handshake();
		List<ushort> signedWith = [.. answer.Where(static message => message.Type is HandshakeType.CertificateVerify).Select(static message => SignedData.Parse(message.Body).Scheme)];

		// 9963-3-6: "Clients SHOULD NOT negotiate the use of these signature algorithms with keys that support RSASSA-PSS".
		// This key does, so the client signs with RSASSA-PSS when it may, and otherwise answers with an empty Certificate.
		await Assert.That(requests).IsEqualTo(1);
		await Assert.That(answer).Any(static message => message.Type is HandshakeType.Certificate or HandshakeType.CompressedCertificate);
		await Assert.That(string.Join(",", signedWith.Select(static scheme => $"{scheme:X4}"))).IsEqualTo(withRsaPss ? "0804" : "");
		await Assert.That(peers.Server.GetRemoteCertificate()?.Thumbprint).IsEqualTo(withRsaPss ? _rsaCertificate.Thumbprint : null);
	}

	/// <summary>A 1.3 CertificateRequest: certificate_request_context, then the extensions (RFC 9846, Section 4.4.2).</summary>
	private static byte[] EncodeCertificateRequest13(ReadOnlySpan<byte> context, List<Extension> extensions)
	{
		BufferWriter writer = new(256);
		writer.WriteVector8(context);
		Extension.WriteList(writer, extensions);
		return writer.ToArray();
	}

	/// <summary>
	/// A CertificateVerify of <paramref name="session" /> labelled <paramref name="scheme" />, whose RSASSA-PKCS1-v1_5 signature of the 1.3 content uses the hash of the code point (RFC 9963, Section 3), with or without the NULL parameters in the DigestInfo (Section 4).
	/// </summary>
	private static byte[] SignLegacy(TlsEngineBase session, X509Certificate2 certificate, ushort scheme, bool nullParameters)
	{
		HandshakeContext context = HandshakeContextOf(session);
		byte[] content = context.CertificateVerifyContent13(context.IsServer);
		using RSA rsa = TestCertificateFactory.PrivateRsaKey(certificate) ?? throw new InvalidOperationException("No RSA key.");
		(HashAlgorithmName hash, string oid) = scheme switch
		{
			0x0420 => (HashAlgorithmName.SHA256, "608648016503040201"),
			0x0520 => (HashAlgorithmName.SHA384, "608648016503040202"),
			_ => (HashAlgorithmName.SHA512, "608648016503040203")
		};
		if (nullParameters)
		{
			return new SignedData(scheme, rsa.SignData(content, hash, RSASignaturePadding.Pkcs1)).Encode();
		}

		// EM = 0x00 || 0x01 || PS || 0x00 || DigestInfo (RFC 8017, Section 9.2), with an AlgorithmIdentifier that leaves out the parameters, signed as s = EM^d mod n (Section 5.2.1).
		byte[] digest = CryptographicOperations.HashData(hash, content);
		byte[] algorithm = [0x30, 11, 0x06, 9, .. Convert.FromHexString(oid)];
		byte[] digestInfo = [0x30, (byte)(algorithm.Length + 2 + digest.Length), .. algorithm, 0x04, (byte)digest.Length, .. digest];
		RSAParameters parameters = rsa.ExportParameters(includePrivateParameters: true);
		byte[] modulus = parameters.Modulus ?? throw new InvalidOperationException();
		byte[] encoded = [0x00, 0x01, .. Enumerable.Repeat((byte)0xFF, modulus.Length - 3 - digestInfo.Length), 0x00, .. digestInfo];
		BigInteger signature = BigInteger.ModPow(new BigInteger(encoded, isUnsigned: true, isBigEndian: true), new BigInteger(parameters.D, isUnsigned: true, isBigEndian: true), new BigInteger(modulus, isUnsigned: true, isBigEndian: true));
		byte[] bytes = new byte[modulus.Length];
		signature.TryWriteBytes(bytes.AsSpan(bytes.Length - signature.GetByteCount(isUnsigned: true)), out _, isUnsigned: true, isBigEndian: true);
		return new SignedData(scheme, bytes).Encode();
	}
}
