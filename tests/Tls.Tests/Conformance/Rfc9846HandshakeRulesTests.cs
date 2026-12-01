using System.Net.Security;
using Tls.Protocol;

namespace Tls.Tests.Conformance;

/// <summary>The order of extensions (RFC 9846, Section 4.3) and the server name a resumption reports (Section 4.7.1).</summary>
public class Rfc9846HandshakeRulesTests : DtlsTestBase
{
	[Test]
	[Covers("9846-4.3-8")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ExtensionsInReverseOrder_AreRead(TestProtocol protocol)
	{
		// ALPN and record_size_limit ensure EncryptedExtensions contains multiple extensions.
		// DTLS also negotiates use_srtp.
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.ApplicationProtocols = [new SslApplicationProtocol("x")];
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.ApplicationProtocols = clientOptions.ApplicationProtocols;
		if (!protocol.IsStream)
		{
			clientOptions.SrtpProfiles = [DtlsSrtpProfile.AeadAes128Gcm];
			serverOptions.SrtpProfiles = clientOptions.SrtpProfiles;
		}

		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		List<int> reversed = [];
		peers.Client.Core.OutgoingMessageFilter = (type, body) => type is HandshakeType.ClientHello ? HandshakeEdits.With(ClientHello.Parse(body, protocol.IsStream), extensions: Reverse(ClientHello.Parse(body, protocol.IsStream).Extensions)).Encode() : body;
		peers.Server.Core.OutgoingMessageFilter = (type, body) => type switch
		{
			HandshakeType.ServerHello when ServerHello.Parse(body) is { IsHelloRetryRequest: false } hello => HandshakeEdits.With(hello, extensions: Reverse(hello.Extensions)).Encode(),
			HandshakeType.EncryptedExtensions => HandshakeEdits.EncodeExtensions(Reverse(HandshakeEdits.ParseEncryptedExtensions(body))),
			_ => body
		};

		peers.Handshake();

		// 9846-4.3-8: "When multiple extensions of different types are present, the extensions MAY appear in any order", but for pre_shared_key, which none of these has: those of the ClientHello, the ServerHello and the EncryptedExtensions, and in DTLS of the ClientHello that answers the cookie too.
		await Assert.That(reversed).Count().IsGreaterThanOrEqualTo(protocol.IsStream ? 3 : 4);
		await Assert.That(reversed).All(static count => count >= 2);
		await Assert.That(peers.Server.NegotiatedApplicationProtocol.ToString()).IsEqualTo("x");
		if (peers.Client is DtlsEngine client)
		{
			await Assert.That(client.NegotiatedSrtpProfile).IsEqualTo(DtlsSrtpProfile.AeadAes128Gcm);
		}

		List<Extension> Reverse(List<Extension> extensions)
		{
			reversed.Add(extensions.Count);
			return [.. Enumerable.Reverse(extensions)];
		}
	}

	[Test]
	[CoversIndirectly("9846-4.7.1-10")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task Resumption_ReportsTheServerNameOfItsOwnClientHello(TestProtocol protocol)
	{
		using ProtocolEndpoints endpoints = new(protocol, ClientOptions(protocol), ServerOptions());
		endpoints.Connect().Dispose();

		using ProtocolPeers peers = endpoints.CreatePeers();
		peers.Client.TargetHostName = "LocalHost";
		peers.Handshake();

		// 9846-4.7.1-10 requires reporting the SNI from the resumption ClientHello.
		// The client normalizes both spellings to "localhost" before sending SNI.
		// A ticket keeps only a hash of the server name, so the server has no other name to report.
		await Assert.That(peers.Server.IsResumed).IsTrue();
		await Assert.That(peers.Server.TargetHostName).IsEqualTo("localhost");
	}
}
