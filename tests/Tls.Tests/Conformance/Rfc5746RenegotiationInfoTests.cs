using Tls.Protocol;
using static Tls.Tests.Conformance.ConformanceHandshake;
using static Tls.Tests.Conformance.HandshakeEdits;

namespace Tls.Tests.Conformance;

/// <summary>How a TLS 1.2 or DTLS 1.2 client and server treat the renegotiation indication of an initial handshake (RFC 5746, Sections 3.4 and 3.6).</summary>
public class Rfc5746RenegotiationInfoTests : DtlsTestBase
{
	/// <summary>TLS_EMPTY_RENEGOTIATION_INFO_SCSV (RFC 5746, Section 3.3).</summary>
	private const ushort RenegotiationScsv = 0x00FF;

	[Test]
	[Covers("5746-3.4-1")]
	[Covers("5746-3.4-2")]
	[Covers("9325-3.5-2")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task ClientHello_CarriesTheExtensionWithoutTheScsv(TestProtocol protocol)
	{
		ClientHello hello = FirstClientHello(protocol, ClientOptions(protocol));

		// The client sends the empty renegotiation_info extension required by RFC 9325, Section 3.5 and omits the redundant SCSV as recommended by RFC 5746, Section 3.4.
		await Assert.That(Hex(hello.FindExtension(ExtensionType.RenegotiationInfo))).IsEqualTo("00");
		await Assert.That(hello.CipherSuites).DoesNotContain(RenegotiationScsv);
	}

	[Test]
	[Covers("5746-3.6-1")]
	[Covers("5746-3.6-5")]
	[Covers("5746-4.3-1")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task ClientHelloWithTheScsvAlone_GetsAnEmptyRenegotiationInfo(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptions());
		// The SCSV in place of the extension (RFC 5746, Section 3.3).
		peers.Client.Core.OutgoingMessageFilter = EditClientHello(static hello => With(hello, extensions: Without(hello.Extensions, ExtensionType.RenegotiationInfo), cipherSuites: [.. hello.CipherSuites, RenegotiationScsv]), protocol.IsStream);

		peers.Handshake();

		// 5746-3.6-1 treats TLS_EMPTY_RENEGOTIATION_INFO_SCSV as a secure renegotiation indication and requires an empty renegotiation_info response in the initial ServerHello (Section 3.6).
		ServerHello serverHello = ServerHello.Parse(LastMessage(protocol, peers.ServerSent, HandshakeType.ServerHello));
		await Assert.That(Hex(serverHello.FindExtension(ExtensionType.RenegotiationInfo))).IsEqualTo("00");
	}

	[Test]
	[Covers("5746-3.6-2")]
	[Covers("5746-3.6-3")]
	[Covers("5746-3.6-4")]
	[Arguments(TestProtocol.Tls12, new byte[] { 1, 0x42 })]
	[Arguments(TestProtocol.Tls12, new byte[] { 12, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 })]
	[Arguments(TestProtocol.Dtls12, new byte[] { 1, 0x42 })]
	[Arguments(TestProtocol.Dtls12, new byte[] { 12, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 })]
	public async Task ClientHelloRenegotiatingAConnection_IsRefusedWithHandshakeFailure(TestProtocol protocol, byte[] renegotiationInfo)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptions());
		// renegotiated_connection<0..255> holding a client verify_data, as in a renegotiation (RFC 5746, Section 3.2).
		peers.Client.Core.OutgoingMessageFilter = EditClientHelloExtensions(extensions => Replace(extensions, new Extension(ExtensionType.RenegotiationInfo, renegotiationInfo)), protocol.IsStream);

		TlsAlertDescription? alert = Refusal(peers, peers.Server);

		// 5746-3.6-3, 5746-3.6-4: "The server MUST then verify that the length of the "renegotiated_connection" field is zero, and if it is not, MUST abort the handshake", which Section 3.4 does with a fatal handshake_failure alert.
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.HandshakeFailure);
	}

	[Test]
	[Covers("5746-3.6-6")]
	[Covers("8701-3.2-1")]
	[Covers("8701-3.2-2")]
	[Covers("8701-3.2-3")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task ClientHelloWithUnknownExtensions_CompletesWithoutThem(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptions());
		// Two unassigned types, one empty and one with data.
		peers.Client.Core.OutgoingMessageFilter = EditClientHelloExtensions(static extensions => [new Extension(0x7a7a, []), .. extensions, new Extension(0xfe42, [1, 2, 3])], protocol.IsStream);

		peers.Handshake();

		// 5746-3.6-6: "TLS servers implementing this specification MUST ignore any unknown extensions offered by the client"; the ServerHello answers only extensions the client offered and the server understands (RFC 5246, Section 7.4.1.4).
		ServerHello serverHello = ServerHello.Parse(LastMessage(protocol, peers.ServerSent, HandshakeType.ServerHello));
		await Assert.That(serverHello.Extensions.Select(static extension => extension.Type)).DoesNotContain(0x7a7a).And.DoesNotContain(0xfe42);
		await AssertRoundTripAsync(peers);
	}
}
