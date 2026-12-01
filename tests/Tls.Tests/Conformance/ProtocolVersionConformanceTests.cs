using System.Net.Security;
using Tls.Protocol;
using static Tls.Tests.Conformance.ConformanceHandshake;
using static Tls.Tests.Conformance.HandshakeEdits;

namespace Tls.Tests.Conformance;

/// <summary>
/// No version below 1.2 is offered, chosen or fallen back to (RFC 8996, Section 5, applied to DTLS 1.0 too; RFC 9325, Section 3.1.3; RFC 7925, Section 18; RFC 7627, Section 6.4), and TLS_FALLBACK_SCSV is never sent (RFC 7507, Sections 3 and 4).
/// </summary>
public class ProtocolVersionConformanceTests : DtlsTestBase
{
	private const ushort FallbackScsv = 0x5600;

	[Test]
	[Covers("5246-7.4.1.4.1-5")]
	[Covers("5246-E.1-6")]
	[Covers("7507-4-4")]
	[Covers("7925-18-2")]
	[Covers("8996-5-3")]
	[Covers("9147-1-C1")]
	[Covers("9325-3.1.3-1")]
	[Covers("9846-4.2.2-6")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	[Arguments(TestProtocol.Dtls)]
	public async Task ClientHello_Says12AndOffersNoLowerVersion(TestProtocol protocol)
	{
		WireMessage message = PlaintextMessages(protocol, ProtocolPeers.FirstFlight(protocol, ClientOptions(protocol))).Single();
		ClientHello hello = ClientHello.Parse(message.Body, protocol.IsStream);
		ushort version12 = ProtocolVersion.Version12(protocol.IsStream);

		// 8996-5-3, 7925-18-2, 9325-3.1.3-1: no ClientHello says {03,02}, or DTLS 1.0 ({254,255}) in DTLS: legacy_version is 1.2, and supported_versions lists 1.3 and 1.2 only.
		// The initial record uses the 1.0 wire version for compatibility (RFC 9846, Section 5.1, RFC 9147, Section 4 and 5246-E.1-6).
		// The ClientHello fields carry the version offer.
		// 9846-4.2.2-6: in a ClientHello that offers 1.3 "the legacy_version field MUST be set to 0x0303", {254,253} in DTLS (RFC 9147, Section 5.3).
		await Assert.That(hello.LegacyVersion).IsEqualTo(version12);
		await Assert.That(message.RecordVersion).IsEqualTo(protocol.IsStream ? ProtocolVersion.Tls10 : ProtocolVersion.Dtls10);
		if (hello.FindExtension(ExtensionType.SupportedVersions) is { } versions)
		{
			await Assert.That(ExtensionCodec.ParseUInt16List(versions, lengthSize: 1).Except([ProtocolVersion.Version13(protocol.IsStream), version12])).IsEmpty();
		}

		// 5246-7.4.1.4.1-5: signature_algorithms goes only with no prior version offered, as here.
		await Assert.That(hello.FindExtension(ExtensionType.SignatureAlgorithms)).IsNotNull();
		// 7507-4-4: "If a client sets ClientHello.client_version to its highest supported protocol version, it MUST NOT include TLS_FALLBACK_SCSV".
		await Assert.That(hello.CipherSuites).DoesNotContain(FallbackScsv);
	}

	[Test]
	[Covers("7507-4-3")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task ResumingClientHello_OffersNoFallbackScsv(TestProtocol protocol)
	{
		using ProtocolEndpoints endpoints = new(protocol, ClientOptions(protocol), ServerOptions());
		endpoints.Connect().Dispose();

		ClientHello hello = ClientHelloIn(protocol, ProtocolPeers.FirstFlight(endpoints.ClientConfiguration));

		// 7507-4-3: a client that "intends to resume a session and sets ClientHello.client_version to the protocol version negotiated for that session ... MUST NOT include TLS_FALLBACK_SCSV".
		await Assert.That(hello.FindExtension(ExtensionType.SessionTicket)).IsNotNull().And.IsNotEmpty();
		await Assert.That(hello.LegacyVersion).IsEqualTo(ProtocolVersion.Version12(protocol.IsStream));
		await Assert.That(hello.CipherSuites).DoesNotContain(FallbackScsv);
	}

	[Test]
	[Covers("7507-4-3")]
	[Covers("7507-4-4")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task FallbackScsv_CannotBeConfigured(TestProtocol protocol)
	{
		DtlsClientOptions options = ClientOptions(protocol);
		options.CipherSuites = [(TlsCipherSuite)FallbackScsv];

		// 7507-4-3 and 7507-4-4 forbid TLS_FALLBACK_SCSV in a ClientHello that resumes at the session's version or offers the client's highest version.
		// The ClientHello offers only configured suites, and the SCSV cannot be configured.
		await Assert.That(() => ProtocolPeers.CreateClientConfiguration(protocol, options)).Throws<NotSupportedException>();
	}

	[Test]
	[Covers("8996-5-4")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task ServerHelloOf12_Says12(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptions());
		peers.Handshake();
		WireMessage message = PlaintextMessages(protocol, peers.ServerSent).Single(static message => message.Type is HandshakeType.ServerHello);

		// 8996-5-4: "servers MUST NOT send a ServerHello with ServerHello.server_version set to {03,02}", or DTLS 1.0 in DTLS.
		await Assert.That(ServerHello.Parse(message.Body).LegacyVersion).IsEqualTo(ProtocolVersion.Version12(protocol.IsStream));
		await Assert.That(message.RecordVersion).IsEqualTo(ProtocolVersion.Version12(protocol.IsStream));
	}

	[Test]
	[Covers("7925-18-4")]
	[Covers("8996-5-5")]
	[Covers("8996-6-3")]
	[Covers("9147-1-C1")]
	[Covers("9325-3.1.2-1")]
	[Covers("9846-E.2-3")]
	[Covers("9846-E.5-4")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls)]
	public async Task PlainClientHelloOfTheVersionBefore12_IsRefusedWithProtocolVersion(TestProtocol serverProtocol)
	{
		// TLS 1.1 ({03,02}), or DTLS 1.0 in DTLS, its counterpart (RFC 8996, Section 6), in legacy_version and no supported_versions: a client of that version alone.
		TestProtocol clientProtocol = serverProtocol.WithVersions(DtlsProtocols.Dtls12);
		ushort before12 = serverProtocol.IsStream ? (ushort)0x0302 : ProtocolVersion.Dtls10;
		byte[] body = With(FirstClientHello(clientProtocol, ClientOptions(clientProtocol)), version: before12).Encode();
		using ProtocolPeers peers = new(serverProtocol, ClientOptions(clientProtocol), ServerOptions(serverProtocol.Versions));

		TlsAlertDescription? alert = Refusal(() => peers.DeliverTo(peers.Server, [EncodePlaintextMessage(serverProtocol, HandshakeType.ClientHello, body)]));

		// 8996-5-5: "Any party receiving a Hello message with the protocol version set to {03,02} MUST respond with a "protocol_version" alert message and close the connection."
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.ProtocolVersion);
		await Assert.That(AlertRecords(serverProtocol, peers.Drain(peers.Server))).IsEqualTo($"{ProtocolVersion.Version12(serverProtocol.IsStream):X4}:02{(byte)TlsAlertDescription.ProtocolVersion:X2}");
	}

	[Test]
	[Covers("8996-4-5")]
	[Covers("8996-5-5")]
	[Covers("9846-4.2.2-7")]
	[Covers("9846-4.3.1-4")]
	[Covers("9846-E.2-2")]
	[Covers("9846-E.2-3")]
	[Covers("9846-E.5-9")]
	[MatrixDataSource]
	public async Task ClientHello_IsRefusedWithProtocolVersionUnlessItsLegacyVersionIs12(
		[Matrix(TestProtocol.Tls, TestProtocol.Dtls)] TestProtocol protocol,
		[Matrix(ProtocolVersion.Ssl30, ProtocolVersion.Tls10, (ushort)0x0302, ProtocolVersion.Tls12, ProtocolVersion.Tls13, (ushort)0x0400, (ushort)0x1234, ProtocolVersion.Dtls10,
			ProtocolVersion.Dtls12, ProtocolVersion.Dtls13, (ushort)0xFE00, (ushort)0xFDFF)] ushort version,
		[Matrix(false, true)] bool withSupportedVersions)
	{
		// The ClientHello of a client of both versions, which offers them in supported_versions, or of one of 1.2 alone, which sends no supported_versions, with legacy_version set to versions below 1.2, 1.2 itself, versions above it, and the 1.2 of the other protocol.
		TestProtocol clientProtocol = withSupportedVersions ? protocol : protocol.WithVersions(DtlsProtocols.Dtls12);
		ClientHello offer = FirstClientHello(clientProtocol, ClientOptions(clientProtocol));
		byte[] body = With(offer, version: version).Encode();
		using ProtocolPeers peers = new(protocol, ClientOptions(clientProtocol), ServerOptions());
		List<byte[]> answer = [];

		TlsAlertDescription? alert = Refusal(() => answer = peers.DeliverTo(peers.Server, [EncodePlaintextMessage(protocol, HandshakeType.ClientHello, body)]));
		answer.AddRange(peers.Drain(peers.Server));
		List<HandshakeType> messages = [.. PlaintextMessages(protocol, answer).Select(static message => message.Type)];

		await Assert.That(offer.FindExtension(ExtensionType.SupportedVersions) is not null).IsEqualTo(withSupportedVersions);
		ushort version12 = ProtocolVersion.Version12(protocol.IsStream);
		if (version == version12)
		{
			// 9846-E.2-2 as erratum 9040 has it: "If the "supported_versions" extension is absent and the ClientHello.legacy_version is TLS 1.2, then the server MUST proceed with TLS 1.2"; with it, supported_versions decides.
			await Assert.That(alert).IsNull();
			await Assert.That(messages).IsNotEmpty();
			await Assert.That(messages[0] is HandshakeType.ServerHello or HandshakeType.HelloVerifyRequest).IsTrue();
			return;
		}

		// 9846-4.2.2-7: "A server which receives a legacy_version value not equal to 0x0303 MUST abort the handshake with a "protocol_version" alert", {254, 253} in DTLS (RFC 9147, Section 5.3), whether or not supported_versions follows; 9846-E.5-9: Hello messages "with other version numbers"; 9846-E.2-3 as erratum 9040 has it: without supported_versions and with another legacy_version, "Otherwise, the server MUST abort the handshake with a "protocol_version" alert", which 9846-4.3.1-4 allows for 0x0304 or later; 8996-4-5 and 8996-5-5 for {03,01} and {03,02}.
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.ProtocolVersion);
		await Assert.That(peers.Server.Core.IsFaulted).IsTrue();
		await Assert.That(messages).IsEmpty();
		await Assert.That(AlertRecords(protocol, answer)).IsEqualTo($"{version12:X4}:02{(byte)TlsAlertDescription.ProtocolVersion:X2}");
	}

	[Test]
	[Covers("9846-4.2.2-7")]
	[Covers("9846-E.5-9")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task ClientHelloAfterARetryWhoseLegacyVersionIsNot12_IsRefusedWithProtocolVersion(TestProtocol protocol)
	{
		// The server answers the first ClientHello with a HelloRetryRequest, as a client of 1.3 sends no key share, or in DTLS 1.2 with a HelloVerifyRequest; the second ClientHello says 1.3 in legacy_version, the rest unchanged.
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		if (protocol.Versions is DtlsProtocols.Dtls13)
		{
			clientOptions.InitialKeyShareGroups = [];
		}

		using ProtocolPeers peers = new(protocol, clientOptions, WithCookie(protocol, ServerOptions(), cookieRequired: true));
		int sent = 0;
		peers.Client.Core.OutgoingMessageFilter = (type, body) => type is HandshakeType.ClientHello && ++sent is 2
			? With(ClientHello.Parse(body, protocol.IsStream), version: ProtocolVersion.Version13(protocol.IsStream)).Encode()
			: body;

		TlsAlertDescription? alert = Refusal(peers, peers.Server);

		// 9846-4.2.2-7 and 9846-E.5-9 hold for each ClientHello: the second gets protocol_version as the first would, rather than the ServerHello.
		await Assert.That(sent).IsEqualTo(2);
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.ProtocolVersion);
		await Assert.That(peers.Server.IsHandshakeComplete).IsFalse();
	}

	[Test]
	[Covers("9846-4.2.4-12")]
	[Arguments(TestProtocol.Tls)]
	public async Task ClientHelloAfterARetryThatSelects12_IsRefusedWithIllegalParameter(TestProtocol protocol)
	{
		// The client sends no key share, so the server answers with a HelloRetryRequest.
		// The second ClientHello leaves out supported_versions, which selects 1.2.
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.InitialKeyShareGroups = [];
		using ProtocolPeers peers = new(protocol, clientOptions, ServerOptions());
		int sent = 0;
		peers.Client.Core.OutgoingMessageFilter = (type, body) =>
		{
			if (type is not HandshakeType.ClientHello || ++sent is not 2)
			{
				return body;
			}

			ClientHello hello = ClientHello.Parse(body, protocol.IsStream);
			return With(hello, extensions: Without(hello.Extensions, ExtensionType.SupportedVersions)).Encode();
		};

		List<byte[]> retry = peers.DeliverTo(peers.Server, peers.Start());
		List<byte[]> second = peers.DeliverTo(peers.Client, retry);
		TlsAlertDescription? alert = Refusal(() => peers.DeliverTo(peers.Server, second));
		List<byte[]> answer = peers.Drain(peers.Server);

		// 9846-4.2.4-12: the version the HelloRetryRequest selected must be that of the ServerHello, so the server cannot go on with 1.2.
		// Nor can it answer with a HelloVerifyRequest, which only DTLS has.
		await Assert.That(sent).IsEqualTo(2);
		await Assert.That(string.Join(", ", PlaintextMessages(protocol, retry).Select(static message => message.Type))).IsEqualTo(nameof(HandshakeType.ServerHello));
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
		await Assert.That(peers.Server.Core.IsFaulted).IsTrue();
		await Assert.That(PlaintextMessages(protocol, answer)).IsEmpty();
		await Assert.That(AlertRecords(protocol, answer)).IsEqualTo($"{ProtocolVersion.Version12(protocol.IsStream):X4}:02{(byte)TlsAlertDescription.IllegalParameter:X2}");
	}

	[Test]
	[Covers("7507-3-2")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task InappropriateFallbackAlert_GoesInARecordOf12(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), WithCookie(protocol, ServerOptions(), cookieRequired: false));
		ClientHello hello = FirstClientHello(protocol, ClientOptions(protocol));
		byte[] body = With(hello, cipherSuites: [.. hello.CipherSuites, FallbackScsv]).Encode();

		TlsAlertDescription? alert = Refusal(() => peers.DeliverTo(peers.Server, [EncodePlaintextMessage(protocol, HandshakeType.ClientHello, body)]));

		// 7507-3-2: "The record layer version number for this alert MUST be set to either ClientHello.client_version ... or to the record layer version number used by the client": 1.2, the client_version, here.
		await Assert.That(hello.LegacyVersion).IsEqualTo(ProtocolVersion.Version12(protocol.IsStream));
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.InappropriateFallback);
		await Assert.That(AlertRecords(protocol, peers.Drain(peers.Server))).IsEqualTo($"{ProtocolVersion.Version12(protocol.IsStream):X4}:02{(byte)TlsAlertDescription.InappropriateFallback:X2}");
	}

	[Test]
	[Covers("7925-6-6")]
	[Covers("7925-18-3")]
	[Covers("9325-3.1.3-1")]
	[Covers("9846-E.1-4")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls)]
	public async Task RefusedVersion_IsNotRetriedLower(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptions());
		peers.Start();
		// A fatal protocol_version alert in an unprotected record of 1.2, epoch 0 in DTLS, as a server that wants an older version answers (RFC 5246, Section 7.2).
		byte[] alertRecord = protocol.IsStream
			? [21, 0x03, 0x03, 0, 2, 2, (byte)TlsAlertDescription.ProtocolVersion]
			: [21, 0xFE, 0xFD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 2, (byte)TlsAlertDescription.ProtocolVersion];

		TlsAlertDescription? alert = Refusal(() => peers.DeliverTo(peers.Client, [alertRecord]));

		// 7925-18-3: "Clients MUST NOT retry a failed negotiation offering a TLS/DTLS version lower than 1.2"; 9325-3.1.3-1: "TLS/DTLS 1.2 clients MUST NOT fall back to earlier TLS versions".
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.ProtocolVersion);
		await Assert.That(peers.Client.Core.IsFaulted).IsTrue();
		await Assert.That(PlaintextMessages(protocol, peers.Drain(peers.Client))).IsEmpty();
	}

	/// <summary>The version and content of each unprotected alert record that a peer sent, as "FEFD:0246".</summary>
	private static string AlertRecords(TestProtocol protocol, List<byte[]> sent)
	{
		return string.Join(",", UnprotectedAlerts(protocol, sent).Select(static alert => $"{alert.Version:X4}:{Convert.ToHexString(alert.Payload)}"));
	}
}
