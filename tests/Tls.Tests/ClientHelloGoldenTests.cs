using System.Net.Security;
using System.Text;
using Tls.Protocol;
using Tls.Tests.Conformance;
using static Tls.Tests.Conformance.HandshakeEdits;

namespace Tls.Tests;

/// <summary>
/// Golden files capture the default and configured ClientHello layouts and the JA3 and JA4 fingerprints computed by <see cref="ClientHelloFingerprint" />.
/// </summary>
/// <remarks>
/// A change to the fingerprint, extension order included, is deliberate.
/// It rewrites the golden files (see <see cref="GoldenFiles" />), whose diff shows the change.
/// </remarks>
public class ClientHelloGoldenTests : ProtocolTestBase
{
	[Test]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task Defaults(TestProtocol protocol)
	{
		PermutedClientHellos.SkipWhenOn();
		ClientHello hello = ConformanceHandshake.FirstClientHello(protocol, ClientOptions(protocol));

		await GoldenFiles.AssertMatchesAsync($"defaults-{protocol}", ClientHelloFingerprint.Shape(hello));
	}

	// Both cases of a protocol write the same golden file.
	[Test]
	[NotInParallel(nameof(GreaseAndApplicationProtocols))]
	[MatrixDataSource]
	public async Task GreaseAndApplicationProtocols([Matrix(TestProtocol.Tls, TestProtocol.Dtls)] TestProtocol protocol, [Matrix] bool allGreaseFields)
	{
		// TlsGreaseFields.All, which a layout of its own keeps out of a run of permuted ClientHellos, gives the ClientHello of UseGrease alone.
		DtlsClientOptions options = ClientOptions(protocol);
		options.UseGrease = true;
		options.ApplicationProtocols = [SslApplicationProtocol.Http2, SslApplicationProtocol.Http11];
		if (allGreaseFields)
		{
			options.ClientHelloLayout = new TlsClientHelloLayout { GreaseFields = TlsGreaseFields.All };
		}
		else
		{
			PermutedClientHellos.SkipWhenOn();
		}

		ClientHello hello = ConformanceHandshake.FirstClientHello(protocol, options);

		await GoldenFiles.AssertMatchesAsync($"grease-alpn-{protocol}", ClientHelloFingerprint.Shape(hello));
	}

	[Test]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task HelloRetryRequest(TestProtocol protocol)
	{
		PermutedClientHellos.SkipWhenOn();
		// A server that takes secp256r1 alone asks for its key share, and its HelloRetryRequest carries a cookie as well.
		DtlsServerOptions server = ServerOptions();
		server.KeyExchangeGroups = [TlsKeyExchangeGroup.Secp256r1];
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), server);
		List<(HandshakeType Type, byte[] Body)> sent = RecordMessages(peers.Client);

		peers.Handshake();

		await GoldenFiles.AssertMatchesAsync($"hrr-{protocol}", Shapes(protocol, sent));
	}

	[Test]
	[Arguments(TestProtocol.Dtls12)]
	public async Task HelloVerifyRequest(TestProtocol protocol)
	{
		PermutedClientHellos.SkipWhenOn();
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), WithCookie(protocol, ServerOptions(), cookieRequired: true));
		List<(HandshakeType Type, byte[] Body)> sent = RecordMessages(peers.Client);

		peers.Handshake();

		await GoldenFiles.AssertMatchesAsync($"hvr-{protocol}", Shapes(protocol, sent));
	}

	[Test]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task Resumption(TestProtocol protocol)
	{
		PermutedClientHellos.SkipWhenOn();
		using ProtocolEndpoints endpoints = new(protocol, ClientOptions(protocol), ServerOptions());
		using (ProtocolPeers first = endpoints.CreatePeers())
		{
			first.Handshake();
		}

		using ProtocolPeers second = endpoints.CreatePeers();
		List<(HandshakeType Type, byte[] Body)> sent = RecordMessages(second.Client);
		second.Handshake();

		await Assert.That(second.Client.IsResumed).IsTrue();
		await GoldenFiles.AssertMatchesAsync($"resumption-{protocol}", Shapes(protocol, sent));
	}

	internal static string Shapes(TestProtocol protocol, List<(HandshakeType Type, byte[] Body)> sent)
	{
		StringBuilder text = new();
		int index = 0;
		foreach (ClientHello hello in ClientHellos(protocol, sent))
		{
			text.Append("# ClientHello ").Append(++index).Append('\n').Append(ClientHelloFingerprint.Shape(hello));
		}

		return text.ToString();
	}
}

/// <summary>Pins the ClientHelloOuter of Encrypted Client Hello, which is what observers see of a client that uses it.</summary>
public class ClientHelloEchGoldenTests : EncryptedClientHelloTestBase
{
	[Test]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task Outer(TestProtocol protocol)
	{
		PermutedClientHellos.SkipWhenOn();
		DtlsClientOptions options = ClientOptions(ConfigList, protocol);
		options.ApplicationProtocols = [SslApplicationProtocol.Http2, SslApplicationProtocol.Http11];
		ClientHello outer = ConformanceHandshake.FirstClientHello(protocol, options);

		await GoldenFiles.AssertMatchesAsync($"ech-outer-{protocol}", ClientHelloFingerprint.Shape(outer, realEch: true));
	}
}
