using System.Formats.Asn1;
using System.Security.Cryptography.X509Certificates;
using Tls.Protocol;
using static Tls.Tests.Conformance.ConformanceHandshake;

namespace Tls.Tests.Conformance;

/// <summary>
/// A TLS 1.2 or DTLS 1.2 client that authenticates as fixed DH does (RFC 5246, Section 7.4.8; RFC 10015, Section 2): a certificate without a CertificateVerify, or a certificate whose key is a DH key.
/// The client sends an empty Certificate, which the test replaces, so that the client never signs.
/// </summary>
public class Rfc10015FixedDhCertificateTests : DtlsTestBase
{
	[Test]
	[Covers("10015-2-6")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task ClientCertificateOf12WithoutCertificateVerify_IsRefusedWithUnexpectedMessage(TestProtocol protocol)
	{
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptionsTrusting(clientCertificate, required: true));
		List<HandshakeType> sent = [];
		peers.Client.Core.OutgoingMessageFilter = (type, body) =>
		{
			sent.Add(type);
			return type is HandshakeType.Certificate ? CertificateMessage.Encode12([clientCertificate.RawData]) : body;
		};

		TlsAlertDescription? alert = Refusal(peers, peers.Server);

		// 10015-2-6: "servers SHOULD NOT accept certificates with fixed DH parameters".
		// Fixed DH proves possession through key exchange alone, but the signing certificate presented here requires CertificateVerify before Finished.
		await Assert.That(sent).Contains(HandshakeType.Certificate).And.DoesNotContain(HandshakeType.CertificateVerify);
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.UnexpectedMessage);
	}

	[Test]
	[Covers("10015-2-6")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task ClientCertificateOf12WithADhKey_IsRefusedWithUnsupportedCertificate(TestProtocol protocol)
	{
		using X509Certificate2 root = TestCertificateFactory.CreateEcdsaRoot();
		using X509Certificate2 dhCertificate = TestCertificateFactory.CreateCertificate(DhSubjectPublicKeyInfo(), root);
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.ClientCertificateRequired = true;
		serverOptions.CertificateValidator = Trusting(root);
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), serverOptions);
		peers.Client.Core.OutgoingMessageFilter = (type, body) => type is HandshakeType.Certificate ? CertificateMessage.Encode12([dhCertificate.RawData]) : body;

		TlsAlertDescription? alert = Refusal(peers, peers.Server);

		// 10015-2-6: the server does not accept a certificate with a DH key (dhpublicnumber), whose chain is otherwise valid.
		await Assert.That(dhCertificate.PublicKey.Oid.Value).IsEqualTo("1.2.840.10046.2.1");
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.UnsupportedCertificate);
	}

	/// <summary>
	/// A SubjectPublicKeyInfo of algorithm dhpublicnumber with DomainParameters (p, g, q) and the public value y (RFC 3279, Section 2.3.3).
	/// The group is a toy one, p = 23 = 2q + 1 with g = 4 of order q = 11 and y = g^3, as the library refuses the algorithm before it reads any parameter.
	/// </summary>
	private static byte[] DhSubjectPublicKeyInfo()
	{
		AsnWriter publicValue = new(AsnEncodingRules.DER);
		publicValue.WriteInteger(18);
		AsnWriter writer = new(AsnEncodingRules.DER);
		using (writer.PushSequence())
		{
			using (writer.PushSequence())
			{
				writer.WriteObjectIdentifier("1.2.840.10046.2.1");
				using (writer.PushSequence())
				{
					writer.WriteInteger(23);
					writer.WriteInteger(4);
					writer.WriteInteger(11);
				}
			}

			writer.WriteBitString(publicValue.Encode());
		}

		return writer.Encode();
	}
}
