using System.Buffers.Binary;
using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Tls.Protocol;
using static Tls.Tests.Conformance.ConformanceHandshake;
using static Tls.Tests.Conformance.HandshakeEdits;

namespace Tls.Tests.Conformance;

/// <summary>
/// Recovering the encoded RSA message (RFC 8017, Section 9.2) exposes the DER DigestInfo and its required NULL algorithm parameters in TLS and DTLS 1.2 signatures (RFC 5246, Section 4.7).
/// </summary>
public class Rfc5246DigestInfoTests : DtlsTestBase
{
	private readonly X509Certificate2 _rsaCertificate = TestCertificateFactory.CreateRsaSelfSigned();

	[After(Test)]
	public void DisposeRsaCertificate()
	{
		_rsaCertificate.Dispose();
	}

	[Test]
	[Covers("5246-4.7-1")]
	[Covers("5246-4.7-2")]
	[Arguments(TestProtocol.Tls12, (ushort)0x0401, "3031300D060960864801650304020105000420")]
	[Arguments(TestProtocol.Tls12, (ushort)0x0501, "3041300D060960864801650304020205000430")]
	[Arguments(TestProtocol.Tls12, (ushort)0x0601, "3051300D060960864801650304020305000440")]
	[Arguments(TestProtocol.Dtls12, (ushort)0x0401, "3031300D060960864801650304020105000420")]
	[Arguments(TestProtocol.Dtls12, (ushort)0x0501, "3041300D060960864801650304020205000430")]
	[Arguments(TestProtocol.Dtls12, (ushort)0x0601, "3051300D060960864801650304020305000440")]
	public async Task ServerKeyExchangeOf12_SignsADerDigestInfoWithNullParameters(TestProtocol protocol, ushort scheme, string digestInfoPrefix)
	{
		DtlsClientOptions clientOptions = new() { TargetHost = "localhost", CertificateValidator = Trusting(_rsaCertificate), EnabledProtocols = protocol.Versions };
		DtlsServerOptions serverOptions = new() { ServerCertificateContexts = [TestCredentials.Context(_rsaCertificate)] };
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		// The client accepts one RSASSA-PKCS1-v1_5 scheme alone.
		peers.Client.Core.OutgoingMessageFilter = EditClientHelloExtensions(extensions => Replace(extensions, new Extension(ExtensionType.SignatureAlgorithms, [0, 2, (byte)(scheme >> 8), (byte)scheme])), protocol.IsStream);
		peers.Handshake();
		byte[] clientRandom = ClientHello.Parse(LastMessage(protocol, peers.ClientSent, HandshakeType.ClientHello), protocol.IsStream).Random;
		byte[] serverRandom = ServerHello.Parse(LastMessage(protocol, peers.ServerSent, HandshakeType.ServerHello)).Random;
		byte[] serverKeyExchange = LastMessage(protocol, peers.ServerSent, HandshakeType.ServerKeyExchange);

		// ServerECDHParams (curve_type, named curve, point), then the scheme and the signature (RFC 8422, Section 5.4; RFC 5246, Section 4.7).
		int parametersLength = 4 + serverKeyExchange[3];
		byte[] parameters = serverKeyExchange.AsSpan(0, parametersLength).ToArray();
		ushort signedWith = BinaryPrimitives.ReadUInt16BigEndian(serverKeyExchange.AsSpan(parametersLength));
		byte[] signature = serverKeyExchange.AsSpan(parametersLength + 4, BinaryPrimitives.ReadUInt16BigEndian(serverKeyExchange.AsSpan(parametersLength + 2))).ToArray();
		HashAlgorithmName hash = scheme switch { 0x0401 => HashAlgorithmName.SHA256, 0x0501 => HashAlgorithmName.SHA384, _ => HashAlgorithmName.SHA512 };
		byte[] digest = CryptographicOperations.HashData(hash, [.. clientRandom, .. serverRandom, .. parameters]);

		// 5246-4.7-1: "the DigestInfo MUST be DER-encoded"; 5246-4.7-2: "the DigestInfo.AlgorithmIdentifier.parameters field MUST be NULL" (05 00).
		// EM = 0x00 || 0x01 || PS || 0x00 || DigestInfo, with PS all 0xFF (RFC 8017, Section 9.2).
		byte[] encoded = Recover(signature);
		int padding = encoded.Length - 3 - digestInfoPrefix.Length / 2 - digest.Length;
		string expected = "0001" + new string('F', 2 * padding) + "00" + digestInfoPrefix + Convert.ToHexString(digest);
		await Assert.That(signedWith).IsEqualTo(scheme);
		await Assert.That(Convert.ToHexString(encoded)).IsEqualTo(expected);
	}

	[Test]
	[Covers("5246-4.7-1")]
	[Covers("5246-4.7-2")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task ClientCertificateVerifyOf12_SignsADerDigestInfoWithNullParameters(TestProtocol protocol)
	{
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateRsaSelfSigned();
		using ProtocolPeers peers = new(protocol, ClientOptionsWithCertificate(clientCertificate, protocol), ServerOptionsTrusting(clientCertificate, required: true));
		// The server takes rsa_pkcs1_sha256 alone in client signatures.
		peers.Server.Core.OutgoingMessageFilter = static (type, body) => type is HandshakeType.CertificateRequest ? new CertificateRequestMessage { SignatureSchemes = [TlsSignatureScheme.RsaPkcs1Sha256] }.Encode12() : body;
		byte[]? certificateVerify = null;
		peers.Client.Core.OutgoingMessageFilter = (type, body) =>
		{
			certificateVerify = type is HandshakeType.CertificateVerify ? body : certificateVerify;
			return body;
		};
		peers.Handshake();
		byte[] body = certificateVerify ?? throw new InvalidOperationException("No CertificateVerify.");

		// The scheme, then signature<0..2^16-1>.
		byte[] signature = body.AsSpan(4, BinaryPrimitives.ReadUInt16BigEndian(body.AsSpan(2))).ToArray();
		byte[] encoded = Recover(signature, clientCertificate);

		// 5246-4.7-1, 5246-4.7-2, for the client: a SHA-256 DigestInfo of the transcript, whose digest the server checked by verifying the signature.
		await Assert.That(BinaryPrimitives.ReadUInt16BigEndian(body)).IsEqualTo((ushort)0x0401);
		string hex = Convert.ToHexString(encoded);
		// The SHA-256 DigestInfo is 19 bytes of prefix and the 32-byte digest.
		string padding = hex.Substring(0, hex.Length - 2 * (19 + 32));
		await Assert.That(padding).IsEqualTo("0001" + new string('F', padding.Length - 6) + "00");
		await Assert.That(hex.Substring(padding.Length, 2 * 19)).IsEqualTo("3031300D060960864801650304020105000420");
	}

	/// <summary>Undoes an RSA signature with the server certificate's public key: s^e mod n (RFC 8017, Section 5.2.2).</summary>
	private byte[] Recover(byte[] signature)
	{
		return Recover(signature, _rsaCertificate);
	}

	private static byte[] Recover(byte[] signature, X509Certificate2 certificate)
	{
		using RSA key = certificate.GetRSAPublicKey() ?? throw new InvalidOperationException("Not an RSA certificate.");
		RSAParameters parameters = key.ExportParameters(includePrivateParameters: false);
		byte[] modulus = parameters.Modulus ?? throw new InvalidOperationException();
		BigInteger n = new(modulus, isUnsigned: true, isBigEndian: true);
		BigInteger e = new(parameters.Exponent, isUnsigned: true, isBigEndian: true);
		BigInteger m = BigInteger.ModPow(new BigInteger(signature, isUnsigned: true, isBigEndian: true), e, n);
		byte[] encoded = new byte[modulus.Length];
		m.TryWriteBytes(encoded.AsSpan(encoded.Length - m.GetByteCount(isUnsigned: true)), out _, isUnsigned: true, isBigEndian: true);
		return encoded;
	}
}
