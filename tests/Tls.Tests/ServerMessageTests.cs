using CryptoBase.X509;
using System.Security.Cryptography.X509Certificates;
using Tls.Engine;
using Tls.Protocol;
using static Tls.Tests.Conformance.ConformanceHandshake;
using static Tls.Tests.Conformance.HandshakeEdits;

namespace Tls.Tests;

/// <summary>How a client checks the server's messages and their extensions (RFC 9846, Sections 4.2 and 4.3; RFC 5246, Section 7.4.1.4), over TLS and DTLS.</summary>
public class ServerMessageTests : DtlsTestBase
{
	[Test]
	[Covers("5246-E.1-1")]
	[Covers("8701-3.1-12")]
	[Covers("8996-5-2")]
	[Covers("8996-5-5")]
	[Covers("8996-6-3")]
	[Covers("9147-5.4-C1")]
	[Covers("9325-3.1.2-1")]
	[CoversIndirectly("9846-4.2.3-1")]
	[Covers("9846-4.2.3-2")]
	[CoversIndirectly("9846-4.3.1-14")]
	[Covers("9846-4.3.1-16")]
	[Covers("9846-E.1-3")]
	[Covers("9846-E.5-8")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ServerHelloSelecting13WithAnotherLegacyVersion_IsRefusedWithProtocolVersion(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptions());
		// An older version in legacy_version, while supported_versions selects 1.3.
		ushort older = OlderVersion(protocol);
		peers.Server.Core.OutgoingMessageFilter = (message, body) => message is HandshakeType.ServerHello ? [(byte)(older >> 8), (byte)older, .. body.AsSpan(2)] : body;

		TlsAlertDescription? alert = Refusal(peers, peers.Client);

		// RFC 9846, Section 4.2.3: legacy_version is 1.2, {3,3} in TLS and {254,253} in DTLS (RFC 9147, Section 5.4), even though supported_versions alone selects the version.
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.ProtocolVersion);
	}

	[Test]
	[Covers("8996-5-5")]
	[Covers("9147-5.4-C1")]
	[Covers("9846-4.2.4-4")]
	[Covers("9846-9.2-9")]
	[Covers("9846-E.5-9")]
	[Arguments(TestProtocol.Tls13, true, TlsAlertDescription.ProtocolVersion)]
	[Arguments(TestProtocol.Tls13, false, TlsAlertDescription.IllegalParameter)]
	[Arguments(TestProtocol.Dtls13, true, TlsAlertDescription.ProtocolVersion)]
	[Arguments(TestProtocol.Dtls13, false, TlsAlertDescription.IllegalParameter)]
	public async Task HelloRetryRequestWithAnInvalidFixedField_IsRefused(TestProtocol protocol, bool version, TlsAlertDescription expected)
	{
		// RFC 9846, Section 4.2.4: legacy_version must be 1.2 and legacy_compression_method 0, as in a ServerHello (Section 4.2.3).
		TlsAlertDescription? alert = ClientRefusal(protocol, hello => hello.IsHelloRetryRequest ? With(hello, version: version ? OlderVersion(protocol) : null, compression: version ? null : 1) : null, retry: true);

		await Assert.That(alert).IsEqualTo(expected);
	}

	[Test]
	[Covers("9846-4.2.4-13")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ServerHelloWithoutSupportedVersionsAfterAHelloRetryRequest_IsRefusedWithIllegalParameter(TestProtocol protocol)
	{
		// The ServerHello that follows the HelloRetryRequest drops the supported_versions that selected 1.3.
		TlsAlertDescription? alert = ClientRefusal(protocol, static hello => hello.IsHelloRetryRequest ? null : With(hello, extensions: [.. hello.Extensions.Where(static extension => extension.Type is not (ushort)ExtensionType.SupportedVersions)]), retry: true);

		// RFC 9846, Section 4.2.4: the ServerHello keeps the selected_version of the HelloRetryRequest.
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Covers("9846-4.3.1-18")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task SupportedVersionsSelecting13ToA12Client_IsRefusedWithIllegalParameter(TestProtocol protocol)
	{
		// The 1.2 client omits supported_versions, so the server's selection of 1.3 was never offered (RFC 9846, Section 4.3.1).
		TlsAlertDescription? alert = ClientRefusal(protocol, hello => With(hello, extensions: [.. hello.Extensions, new Extension(ExtensionType.SupportedVersions, ExtensionCodec.WriteUInt16(ProtocolVersion.Version13(protocol.IsStream)))]));

		await Assert.That(alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Covers("9147-5.3-C2")]
	[Covers("9325-3.1.2-4")]
	[Covers("9846-4.2.3-16")]
	[Covers("9846-4.2.3-18")]
	[Arguments(TestProtocol.Tls, (byte)0)]
	[Arguments(TestProtocol.Tls, (byte)1)]
	[Arguments(TestProtocol.Dtls, (byte)0)]
	[Arguments(TestProtocol.Dtls, (byte)1)]
	public async Task ServerHelloSelecting12WithADowngradeSentinel_IsRefusedWithIllegalParameter(TestProtocol protocol, byte last)
	{
		// RFC 9846, Section 4.2.3: a client that offered 1.3 checks for both sentinels when the server picks 1.2.
		TlsAlertDescription? alert = ClientRefusal(protocol, hello => With(hello, random: [.. hello.Random.AsSpan(0, 24), 0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x44, last]), negotiated: DtlsProtocols.Dtls12);

		await Assert.That(alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Covers("9846-4.3.9-8")]
	[Covers("9846-4.3.11-15")]
	[Covers("9846-4.3.11-16")]
	[Covers("9846-9.2-12")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task PskAcceptedWithoutAKeyShare_IsRefusedWhenOnlyPskDheKeWasOffered(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, PskClientOptions(protocol), PskServerOptions());
		peers.Server.Core.OutgoingMessageFilter = static (message, body) =>
		{
			if (message is not HandshakeType.ServerHello)
			{
				return body;
			}

			ServerHello hello = ServerHello.Parse(body);
			return With(hello, extensions: [.. hello.Extensions.Where(static extension => extension.Type is not (ushort)ExtensionType.KeyShare)]).Encode();
		};

		TlsAlertDescription? alert = Refusal(peers, peers.Client);

		// RFC 9846, Section 4.3.11: psk_dhe_ke takes a key share from both sides, so accepting the PSK without one is inconsistent.
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Covers("9846-6-9")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ServerKeyShareWithoutAKey_IsRefusedWithDecodeError(TestProtocol protocol)
	{
		// RFC 9846, Section 4.3.8: key_exchange<1..2^16-1>, here empty for the P-256 group.
		TlsAlertDescription? alert = ClientRefusal(protocol, static hello => hello.IsHelloRetryRequest ? null : With(hello, extensions: [.. hello.Extensions.Where(static extension => extension.Type is not (ushort)ExtensionType.KeyShare), new Extension(ExtensionType.KeyShare, [0x00, 0x17, 0x00, 0x00])]));

		await Assert.That(alert).IsEqualTo(TlsAlertDescription.DecodeError);
	}

	[Test]
	[Covers("6347-4.2.1-2")]
	public async Task HelloVerifyRequestWithAnEmptyCookie_GetsTheClientHelloAgain()
	{
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls12);
		client.Handshake([], out _);
		ClientHello first = ClientHelloVerifier.TryParse(SessionPump.Drain(client).Single())?.Hello ?? throw new InvalidOperationException("Not a ClientHello.");

		// RFC 6347, Section 4.2.1: opaque cookie<0..2^8-1>, so an empty cookie is one to send back like any other.
		SessionPump.Receive(client, [ClientHelloVerifier.EncodePlaintextRecord(HandshakeType.HelloVerifyRequest, 0, HelloVerifyRequest.Encode([]), 0)]);
		ClientHelloVerifier.InitialHello second = ClientHelloVerifier.TryParse(SessionPump.Drain(client).Single()) ?? throw new InvalidOperationException("Not a ClientHello.");

		await Assert.That(second.MessageSequence).IsEqualTo((ushort)1);
		await Assert.That(second.Hello.Cookie).IsEmpty();
		await Assert.That(second.Hello.Random).IsSequenceEqualTo(first.Random);
		await Assert.That(second.Hello.CipherSuites).IsSequenceEqualTo(first.CipherSuites);
	}

	[Test]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task ServerHelloDoneWithContent_IsRefusedWithDecodeError(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptions());
		peers.Server.Core.OutgoingMessageFilter = static (message, body) => message is HandshakeType.ServerHelloDone ? [0] : body;

		TlsAlertDescription? alert = Refusal(peers, peers.Client);

		// RFC 5246, Section 7.4.5: struct { } ServerHelloDone, so a byte of content makes the message the wrong length (Section 7.2.2).
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.DecodeError);
	}

	[Test]
	[Covers("8422-5.2-3")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task PointFormatsWithoutUncompressed_IsRefusedWithIllegalParameter(TestProtocol protocol)
	{
		// RFC 8422, Section 5.2: the server must parse uncompressed points, the only ones the client sends.
		TlsAlertDescription? alert = ClientRefusal(protocol, static hello => With(hello, extensions: [.. hello.Extensions.Where(static extension => extension.Type is not (ushort)ExtensionType.EcPointFormats), new Extension(ExtensionType.EcPointFormats, [1, 1])]));

		await Assert.That(alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Covers("7301-3.1-6")]
	[CoversIndirectly("9846-4.2.3-10")]
	[Covers("9846-4.3-7")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ServerHelloSelecting13WithAlpn_IsRefusedWithIllegalParameter(TestProtocol protocol)
	{
		// 1.3 negotiates ALPN in EncryptedExtensions.
		TlsAlertDescription? alert = ClientRefusal(protocol, static hello => hello.IsHelloRetryRequest ? null : With(hello, extensions: [.. hello.Extensions, new Extension(ExtensionType.ApplicationLayerProtocolNegotiation, [0x00, 0x03, 0x02, 0x68, 0x33])]));

		await Assert.That(alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Covers("9846-6-10")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-12.1-C1")]
	[Arguments(TestProtocol.Tls, (ushort)ExtensionType.KeyShare, new byte[] { 0x00, 0x17, 0x00, 0x01, 0x04 })]
	[Arguments(TestProtocol.Tls, (ushort)ExtensionType.TrustAnchors, new byte[] { })]
	[Arguments(TestProtocol.Dtls, (ushort)ExtensionType.KeyShare, new byte[] { 0x00, 0x17, 0x00, 0x01, 0x04 })]
	[Arguments(TestProtocol.Dtls, (ushort)ExtensionType.TrustAnchors, new byte[] { })]
	public async Task ServerHelloSelecting12WithAnExtensionOf13_ThatWasRequested_IsRefusedWithIllegalParameter(TestProtocol protocol, ushort type, byte[] data)
	{
		// The client sent the extension, but for 1.3 only.
		TlsAlertDescription? alert = ClientRefusal(protocol, hello => With(hello, extensions: [.. hello.Extensions, new Extension(type, data)]), negotiated: DtlsProtocols.Dtls12, trustAnchorIds: []);

		await Assert.That(alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Covers("9846-4.3-7")]
	[Covers("9846-4.3.7-C1")]
	[Arguments(TestProtocol.Tls12, false)]
	[Arguments(TestProtocol.Dtls12, false)]
	[Arguments(TestProtocol.Tls13, false)]
	[Arguments(TestProtocol.Tls13, true)]
	[Arguments(TestProtocol.Dtls13, false)]
	[Arguments(TestProtocol.Dtls13, true)]
	public async Task ServerHelloOrHelloRetryRequestWithSupportedGroups_IsRefusedWithIllegalParameter(TestProtocol protocol, bool retry)
	{
		// The client sent supported_groups, so the answer is to a request, but in a message that cannot carry it.
		TlsAlertDescription? alert = ClientRefusal(protocol, hello => hello.IsHelloRetryRequest == retry ? With(hello, extensions: [.. hello.Extensions, new Extension(ExtensionType.SupportedGroups, [0, 2, 0, 0x17])]) : null, retry: retry);

		// RFC 9846, Table 1: a 1.3 server sends supported_groups in EncryptedExtensions alone; RFC 8422, Section 5.2 defines no answer in the 1.2 ServerHello.
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Covers("5246-7.4.1.4-2")]
	[Covers("6066-3-8")]
	[CoversIndirectly("8701-3.1-14")]
	[Covers("9846-4.3-6")]
	[Covers("9846-6.2-5")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task ServerNameAnswer_WithoutServerNameIndication_IsRefusedWithUnsupportedExtension(TestProtocol protocol)
	{
		// An IP address goes without server_name (RFC 6066, Section 3), so the server has nothing to acknowledge.
		TlsAlertDescription? alert = ClientRefusal(protocol, static hello => With(hello, extensions: [.. hello.Extensions, new Extension(ExtensionType.ServerName, [])]), targetHost: "127.0.0.1");

		await Assert.That(alert).IsEqualTo(TlsAlertDescription.UnsupportedExtension);
	}

	[Test]
	[Covers("5246-7.4.1.2-10")]
	[Covers("5746-3.4-3")]
	[Covers("5746-3.4-4")]
	[Covers("5746-3.4-5")]
	[Covers("5746-4.1-1")]
	[Covers("9325-3.5-1")]
	[Covers("9325-3.5-3")]
	[MatrixDataSource]
	public async Task ServerHelloSelecting12WithoutAnEmptyRenegotiationInfo_IsRefusedWithHandshakeFailure([Matrix(TestProtocol.Tls12, TestProtocol.Dtls12)] TestProtocol protocol, [Matrix] bool missing)
	{
		Extension renegotiationInfo = new(ExtensionType.RenegotiationInfo, [0x01, 0x42]);
		TlsAlertDescription? alert = ClientRefusal(protocol, hello => With(hello, extensions: [.. hello.Extensions.Where(static extension => extension.Type is not (ushort)ExtensionType.RenegotiationInfo), .. missing ? [] : new[] { renegotiationInfo }]));

		// RFC 9325, Section 3.5, and RFC 5746, Section 3.4.
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.HandshakeFailure);
	}

	[Test]
	[CoversIndirectly("8701-3.1-15")]
	[Covers("9846-4.4.1-2")]
	[Covers("9846-4.4.1-3")]
	[Arguments(TestProtocol.Tls13, (ushort)ExtensionType.ServerName, TlsAlertDescription.UnsupportedExtension)]
	[Arguments(TestProtocol.Tls13, (ushort)ExtensionType.KeyShare, TlsAlertDescription.IllegalParameter)]
	[Arguments(TestProtocol.Tls13, (ushort)ExtensionType.Padding, TlsAlertDescription.IllegalParameter)]
	[Arguments(TestProtocol.Tls13, (ushort)ExtensionType.EchOuterExtensions, TlsAlertDescription.IllegalParameter)]
	[Arguments(TestProtocol.Dtls13, (ushort)ExtensionType.ServerName, TlsAlertDescription.UnsupportedExtension)]
	[Arguments(TestProtocol.Dtls13, (ushort)ExtensionType.KeyShare, TlsAlertDescription.IllegalParameter)]
	[Arguments(TestProtocol.Dtls13, (ushort)ExtensionType.Padding, TlsAlertDescription.IllegalParameter)]
	[Arguments(TestProtocol.Dtls13, (ushort)ExtensionType.EchOuterExtensions, TlsAlertDescription.IllegalParameter)]
	public async Task EncryptedExtensionsExtension_IsRefused(TestProtocol protocol, ushort type, TlsAlertDescription expected)
	{
		// The client sends no server_name to an IP address, so the server has none to acknowledge; key_share belongs in the ServerHello, and padding and ech_outer_extensions in a ClientHello alone (RFC 9846, Table 1; RFC 9849, Section 11.1).
		DtlsClientOptions options = ClientOptions(protocol);
		options.TargetHost = "127.0.0.1";
		using ProtocolPeers peers = new(protocol, options, ServerOptions());
		peers.Server.Core.OutgoingMessageFilter = (message, body) => message is HandshakeType.EncryptedExtensions ? [0, 4, (byte)(type >> 8), (byte)type, 0, 0] : body;

		TlsAlertDescription? alert = Refusal(peers, peers.Client);

		await Assert.That(alert).IsEqualTo(expected);
	}

	[Test]
	[Covers("5764-4.1.3-6")]
	[Covers("5764-4.1.3-7")]
	public async Task SrtpAnswerWithAnMki_IsRefusedWithIllegalParameter()
	{
		DtlsClientOptions clientOptions = ClientOptions(DtlsProtocols.Dtls13);
		clientOptions.SrtpProfiles = [DtlsSrtpProfile.AeadAes128Gcm];
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.SrtpProfiles = [DtlsSrtpProfile.AeadAes128Gcm];
		using DtlsEngine client = ClientEngine(clientOptions);
		using DtlsEngine server = ServerEngine(serverOptions);
		// EncryptedExtensions with use_srtp: the profile the client offered, then a one-byte MKI although the client offered none.
		server.Core.OutgoingMessageFilter = static (message, body) => message is HandshakeType.EncryptedExtensions ? [0, 10, 0, 14, 0, 6, 0, 2, 0, 7, 1, 0x42] : body;

		TlsAlertDescription? alert = Refusal(() => new SessionPump(client, server).Handshake());

		// RFC 5764, Section 4.1.3.
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Covers("9846-4.5.1.3-1")]
	[Covers("9846-4.5.1-5")]
	[Arguments(TestProtocol.Tls13, true, TlsAlertDescription.DecodeError)]
	[Arguments(TestProtocol.Tls13, false, TlsAlertDescription.IllegalParameter)]
	[Arguments(TestProtocol.Dtls13, true, TlsAlertDescription.DecodeError)]
	[Arguments(TestProtocol.Dtls13, false, TlsAlertDescription.IllegalParameter)]
	public async Task ServerCertificateOf13_EmptyOrWithAContext_IsRefused(TestProtocol protocol, bool empty, TlsAlertDescription expected)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptions());
		// No certificate at all, or the certificate with a certificate_request_context that only answers a CertificateRequest has.
		peers.Server.Core.OutgoingMessageFilter = (message, body) => message is HandshakeType.Certificate ? empty ? [0, 0, 0, 0] : [1, 0x2a, .. body.AsSpan(1)] : body;

		TlsAlertDescription? alert = Refusal(peers, peers.Client);

		// RFC 9846, Sections 4.5.1 and 4.5.1.3.
		await Assert.That(alert).IsEqualTo(expected);
	}

	[Test]
	[Covers("8701-4.2-1")]
	[Covers("8701-4.2-3")]
	[Covers("9846-4.7.1-18")]
	[Covers("9846-9.3-6")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-12.1-C1")]
	[Arguments(TestProtocol.Tls13, (ushort)ExtensionType.KeyShare, true)]
	[Arguments(TestProtocol.Tls13, (ushort)ExtensionType.Padding, true)]
	[Arguments(TestProtocol.Tls13, (ushort)ExtensionType.TrustAnchors, true)]
	[Arguments(TestProtocol.Tls13, (ushort)ExtensionType.EchOuterExtensions, true)]
	[Arguments(TestProtocol.Tls13, (ushort)0x1234, false)]
	[Arguments(TestProtocol.Dtls13, (ushort)ExtensionType.KeyShare, true)]
	[Arguments(TestProtocol.Dtls13, (ushort)ExtensionType.Padding, true)]
	[Arguments(TestProtocol.Dtls13, (ushort)ExtensionType.TrustAnchors, true)]
	[Arguments(TestProtocol.Dtls13, (ushort)ExtensionType.EchOuterExtensions, true)]
	[Arguments(TestProtocol.Dtls13, (ushort)0x1234, false)]
	public async Task NewSessionTicketExtension_IsRefusedWhenKnownAndIgnoredOtherwise(TestProtocol protocol, ushort type, bool refused)
	{
		using ProtocolPeers peers = Connect(protocol);

		// lifetime, age_add, nonce, ticket, then one empty extension (RFC 9846, Section 4.7.1).
		peers.Server.Core.SendPostHandshakeMessage(HandshakeType.NewSessionTicket, [0, 0, 0, 60, 0, 0, 0, 7, 1, 1, 0, 4, 1, 2, 3, 4, 0, 4, (byte)(type >> 8), (byte)type, 0, 0]);
		TlsAlertDescription? alert = Refusal(peers.DeliverPending);

		await Assert.That(alert).IsEqualTo(refused ? TlsAlertDescription.IllegalParameter : null);
		await Assert.That(peers.Client.Core.IsFaulted).IsEqualTo(refused);
	}

	[Test]
	[Covers("9846-4.7.1-3")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task NewSessionTicket_IsIgnoredUnreadByAClientThatDoesNotResume(TestProtocol protocol)
	{
		DtlsClientOptions options = ClientOptions(protocol);
		options.AllowResumption = false;
		using ProtocolPeers peers = new(protocol, options, ServerOptions());
		peers.Handshake();

		// A ticket with key_share among its extensions, which a client that reads it refuses (RFC 9846, Section 4.7.1).
		peers.Server.Core.SendPostHandshakeMessage(HandshakeType.NewSessionTicket, [0, 0, 0, 60, 0, 0, 0, 7, 1, 1, 0, 4, 1, 2, 3, 4, 0, 4, 0, 51, 0, 0]);
		peers.DeliverPending();

		// RFC 9846, Section 4.7.1: a client that does not support resumption ignores the message silently.
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("5246-7.3-2")]
	[Covers("5246-7.4.2-6")]
	[Covers("5246-7.4.4-3")]
	[Covers("5246-7.4.6-1")]
	[Covers("5246-7.4.6-2")]
	[Covers("8422-3-1")]
	[Covers("8422-3.1-1")]
	[Covers("8422-3-2")]
	[Covers("8422-3-3")]
	[Covers("8422-5.6-1")]
	[Covers("9847-D9")]
	[Covers("10015-2-5")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task CertificateRequestOf12WithoutEcdsaSign_GetsNoClientCertificate(TestProtocol protocol)
	{
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		using ProtocolPeers peers = new(protocol, ClientOptionsWithCertificate(clientCertificate, protocol), ServerOptionsTrusting(clientCertificate, required: true));
		// certificate_types holds rsa_sign (1) alone in place of rsa_sign and ecdsa_sign.
		peers.Server.Core.OutgoingMessageFilter = static (message, body) => message is HandshakeType.CertificateRequest ? [1, 1, .. body.AsSpan(1 + body[0])] : body;

		TlsAlertDescription? alert = Refusal(peers, peers.Server);

		// RFC 5246, Section 7.4.4: the client's key must fit certificate_types, so the ECDSA client sends no certificate (RFC 8422, Section 3), which this server, requiring one, refuses.
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.HandshakeFailure);
	}

	[Test]
	[Covers("9846-4.3-7")]
	[Arguments(TestProtocol.Tls13, (ushort)ExtensionType.KeyShare)]
	[Arguments(TestProtocol.Tls13, (ushort)ExtensionType.Padding)]
	[Arguments(TestProtocol.Tls13, (ushort)ExtensionType.EchOuterExtensions)]
	[Arguments(TestProtocol.Dtls13, (ushort)ExtensionType.KeyShare)]
	[Arguments(TestProtocol.Dtls13, (ushort)ExtensionType.Padding)]
	[Arguments(TestProtocol.Dtls13, (ushort)ExtensionType.EchOuterExtensions)]
	public async Task CertificateRequestWithAnExtensionOfAnotherMessage_IsRefusedWithIllegalParameter(TestProtocol protocol, ushort type)
	{
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		using ProtocolPeers peers = new(protocol, ClientOptionsWithCertificate(clientCertificate, protocol), ServerOptionsTrusting(clientCertificate, required: false));
		peers.Handshake();

		// A post-handshake CertificateRequest with signature_algorithms and an empty extension that belongs in the ServerHello, or in a ClientHello alone (RFC 9846, Section 4.4.2 and Table 1; RFC 9849, Section 11.1).
		peers.Server.Core.SendPostHandshakeMessage(HandshakeType.CertificateRequest, [1, 0x2a, 0, 12, 0, 13, 0, 4, 0, 2, 4, 3, (byte)(type >> 8), (byte)type, 0, 0]);
		TlsAlertDescription? alert = Refusal(peers.DeliverPending);

		await Assert.That(alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
		await Assert.That(peers.Client.Core.IsFaulted).IsTrue();
	}

	[Test]
	[Covers("9846-4.3-7")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task CertificateRequestWithServerName_IsAnswered(TestProtocol protocol)
	{
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		using ProtocolPeers peers = new(protocol, ClientOptionsWithCertificate(clientCertificate, protocol), ServerOptionsTrusting(clientCertificate, required: true));
		peers.Server.Core.OutgoingMessageFilter = static (message, body) => message is HandshakeType.CertificateRequest ? WithCertificateRequestExtension(body, new Extension(ExtensionType.ServerName, ExtensionCodec.WriteServerName("localhost"))) : body;

		peers.Handshake();

		// RFC 9846, Table 1: server_name may appear in a CertificateRequest (RFC 9261), so the client ignores it and answers.
		await Assert.That(peers.Server.GetRemoteCertificate()?.Thumbprint).IsEqualTo(clientCertificate.Thumbprint);
	}

	[Test]
	[Covers("9846-4.3.4-1")]
	[Arguments(TestProtocol.Tls13, new byte[] { 0, 0 })]
	[Arguments(TestProtocol.Tls13, new byte[] { 0, 2, 0, 0 })]
	[Arguments(TestProtocol.Dtls13, new byte[] { 0, 0 })]
	[Arguments(TestProtocol.Dtls13, new byte[] { 0, 2, 0, 0 })]
	public async Task CertificateRequestWithoutACertificateAuthority_IsRefusedWithDecodeError(TestProtocol protocol, byte[] authorities)
	{
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		using ProtocolPeers peers = new(protocol, ClientOptionsWithCertificate(clientCertificate, protocol), ServerOptionsTrusting(clientCertificate, required: true));
		// certificate_authorities with an empty list, or with one empty distinguished name.
		peers.Server.Core.OutgoingMessageFilter = (message, body) => message is HandshakeType.CertificateRequest ? WithCertificateRequestExtension(body, new Extension(ExtensionType.CertificateAuthorities, authorities)) : body;

		TlsAlertDescription? alert = Refusal(peers, peers.Client);

		// RFC 9846, Section 4.3.4: DistinguishedName authorities<3..2^16-1> and opaque DistinguishedName<1..2^16-1>.
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.DecodeError);
	}

	[Test]
	[Covers("5246-7.4.4-1")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task CertificateRequestOf12WithAnEmptyDistinguishedName_IsRefusedWithDecodeError(TestProtocol protocol)
	{
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		using ProtocolPeers peers = new(protocol, ClientOptionsWithCertificate(clientCertificate, protocol), ServerOptionsTrusting(clientCertificate, required: true));
		// The empty certificate_authorities list, which ends the request, becomes a list of one empty distinguished name.
		peers.Server.Core.OutgoingMessageFilter = static (message, body) => message is HandshakeType.CertificateRequest ? [.. body.AsSpan(0, body.Length - 2), 0, 2, 0, 0] : body;

		TlsAlertDescription? alert = Refusal(peers, peers.Client);

		// RFC 5246, Section 7.4.4: opaque DistinguishedName<1..2^16-1>, while the list itself, DistinguishedName certificate_authorities<0..2^16-1>, may be empty.
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.DecodeError);
	}

	[Test]
	[CoversIndirectly("8701-3.1-15")]
	[CoversIndirectly("8701-4.1-5")]
	[CoversIndirectly("8701-4.1-6")]
	[Covers("9846-4.3-6")]
	[Covers("9846-4.5.1-6")]
	[Covers("9846-4.5.1-7")]
	[RunsTls]
	[RunsDtls]
	[Arguments((ushort)ExtensionType.ServerName, TlsAlertDescription.IllegalParameter)]
	[Arguments((ushort)5, TlsAlertDescription.UnsupportedExtension)]
	public async Task CertificateEntryExtension_IsRefused(ushort type, TlsAlertDescription expected)
	{
		// One certificate entry of three bytes with one empty extension: server_name cannot appear there, and status_request (5) was not asked for.
		// TLS and DTLS 1.3 share the Certificate message body parsed here.
		byte[] body = [0, 0, 0, 12, 0, 0, 3, 1, 2, 3, 0, 4, (byte)(type >> 8), (byte)type, 0, 0];

		AlertException? failure = await Assert.That(() => CertificateMessage.Parse13(body, [])).Throws<AlertException>();

		await Assert.That(failure?.Alert).IsEqualTo(expected);
	}

	/// <summary>An older version than 1.2 for a legacy_version: TLS 1.1, or DTLS 1.0, which is based on it (RFC 4347, Section 1).</summary>
	private static ushort OlderVersion(TestProtocol protocol)
	{
		return protocol.IsStream ? (ushort)0x0302 : (ushort)0xfeff;
	}

	/// <summary>Runs a handshake until <paramref name="edit" /> rewrites a ServerHello or HelloRetryRequest, and returns the alert the client refuses that with.</summary>
	/// <remarks>
	/// <paramref name="edit" /> returns the rewritten message, or null to pass the message on unchanged.
	/// <paramref name="negotiated" /> are the versions the server enables, by default those of <paramref name="protocol" />.
	/// <paramref name="retry" /> tells whether the server asks for another key share with a HelloRetryRequest, which a TLS server sends for no cookie.
	/// <paramref name="trustAnchorIds" /> are those of the client's trust_anchors, null for none.
	/// </remarks>
	private TlsAlertDescription? ClientRefusal(TestProtocol protocol, Func<ServerHello, ServerHello?> edit, DtlsProtocols? negotiated = null, string targetHost = "localhost", bool retry = false, List<TrustAnchorId>? trustAnchorIds = null)
	{
		DtlsClientOptions options = ClientOptions(protocol);
		options.TargetHost = targetHost;
		options.RequestedTrustAnchorIds = trustAnchorIds;
		// A P-256 share keeps the ServerHello in one record; a server that supports P-384 alone asks for that share, which keeps it in one too.
		options.KeyExchangeGroups = retry ? [TlsKeyExchangeGroup.Secp256r1, TlsKeyExchangeGroup.Secp384r1] : [TlsKeyExchangeGroup.Secp256r1];
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.EnabledProtocols = negotiated ?? protocol.Versions;
		serverOptions.KeyExchangeGroups = retry ? [TlsKeyExchangeGroup.Secp384r1] : null;
		using ProtocolPeers peers = new(protocol, options, serverOptions);
		return Conformance.ConformanceHandshake.ClientRefusal(peers, edit);
	}
}
