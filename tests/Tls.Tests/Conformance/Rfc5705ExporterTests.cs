using System.Net.Security;
using System.Security.Cryptography;
using System.Text;
using Tls.Protocol;
using static Tls.Tests.Conformance.ConformanceHandshake;

namespace Tls.Tests.Conformance;

/// <summary>
/// The oracle recomputes TLS and DTLS 1.2 exporter output from the PSK handshake transcript and randoms using the PRF (RFC 5246, Section 5), extended master secret (RFC 7627, Section 4) and exporter seed (RFC 5705, Section 4).
/// </summary>
public class Rfc5705ExporterTests : DtlsTestBase
{
	[Test]
	[Covers("5246-5-C1")]
	[Covers("5705-4-1")]
	[Covers("5705-4-4")]
	[Covers("5705-5-1")]
	[Covers("6347-4.2.6-2")]
	[Covers("7627-5.1-1")]
	[Covers("7627-6.2-1")]
	[Arguments(TestProtocol.Tls12, TlsCipherSuite.TLS_PSK_WITH_AES_128_GCM_SHA256, "EXPORTER-Test-Label", null)]
	[Arguments(TestProtocol.Tls12, TlsCipherSuite.TLS_PSK_WITH_AES_128_GCM_SHA256, "EXPORTER-Test-Label", "")]
	[Arguments(TestProtocol.Tls12, TlsCipherSuite.TLS_PSK_WITH_AES_128_GCM_SHA256, "EXPORTER-Test-Label", "context value")]
	[Arguments(TestProtocol.Tls12, TlsCipherSuite.TLS_PSK_WITH_AES_256_GCM_SHA384, "EXPORTER-Test-Label", "context value")]
	[Arguments(TestProtocol.Tls12, TlsCipherSuite.TLS_PSK_WITH_AES_128_GCM_SHA256, "EXPERIMENTAL-private-use", null)]
	[Arguments(TestProtocol.Tls12, TlsCipherSuite.TLS_PSK_WITH_AES_128_GCM_SHA256, "EXPORTER-Test-Label\0", null)]
	[Arguments(TestProtocol.Dtls12, TlsCipherSuite.TLS_PSK_WITH_AES_128_GCM_SHA256, "EXPORTER-Test-Label", null)]
	[Arguments(TestProtocol.Dtls12, TlsCipherSuite.TLS_PSK_WITH_AES_128_GCM_SHA256, "EXPORTER-Test-Label", "")]
	[Arguments(TestProtocol.Dtls12, TlsCipherSuite.TLS_PSK_WITH_AES_128_GCM_SHA256, "EXPORTER-Test-Label", "context value")]
	[Arguments(TestProtocol.Dtls12, TlsCipherSuite.TLS_PSK_WITH_AES_256_GCM_SHA384, "EXPORTER-Test-Label", "context value")]
	[Arguments(TestProtocol.Dtls12, TlsCipherSuite.TLS_PSK_WITH_AES_128_GCM_SHA256, "EXPERIMENTAL-private-use", null)]
	[Arguments(TestProtocol.Dtls12, TlsCipherSuite.TLS_PSK_WITH_AES_128_GCM_SHA256, "EXPORTER-Test-Label\0", null)]
	public async Task ExporterOf12_MatchesThePrfOfRfc5246(TestProtocol protocol, TlsCipherSuite suite, string label, string? context)
	{
		using ProtocolPeers peers = new(protocol, PskClientOptions(protocol, suite), PskServerOptions(suite));
		peers.Handshake();
		byte[] labelBytes = Encoding.ASCII.GetBytes(label);
		byte[]? contextBytes = context is null ? null : Encoding.ASCII.GetBytes(context);
		byte[] fromClient = new byte[100];
		byte[] fromServer = new byte[100];
		if (contextBytes is null)
		{
			peers.Client.ExportKeyingMaterial(labelBytes, fromClient);
			peers.Server.ExportKeyingMaterial(labelBytes, fromServer);
		}
		else
		{
			peers.Client.ExportKeyingMaterial(labelBytes, contextBytes, fromClient);
			peers.Server.ExportKeyingMaterial(labelBytes, contextBytes, fromServer);
		}

		// RFC 4279, Section 2: other_secret is as many zero bytes as the PSK has.
		byte[] premaster = [(byte)(PskKey.Length >> 8), (byte)PskKey.Length, .. new byte[PskKey.Length], (byte)(PskKey.Length >> 8), (byte)PskKey.Length, .. PskKey];
		byte[] expected = ExpectedExport(peers, suite is TlsCipherSuite.TLS_PSK_WITH_AES_256_GCM_SHA384 ? HashAlgorithmName.SHA384 : HashAlgorithmName.SHA256, premaster, labelBytes, contextBytes, fromClient.Length);

		// RFC 5705, Section 4: PRF(SecurityParameters.master_secret, label, SecurityParameters.client_random + SecurityParameters.server_random [+ context_value_length + context_value])[length].
		// 5705-4-4: "The context MAY be zero length", which still writes its length, so it differs from no context.
		// 5705-4-1: "Label values beginning with "EXPERIMENTAL" MAY be used for private use without registration."
		// The oracle hashes the transcript with the PRF hash of the suite, SHA-256 or SHA-384, and 7627-6.2-1 has MD5 and SHA-1 "NOT RECOMMENDED" for the session hash; in DTLS it starts at the ClientHello with the cookie, as 6347-4.2.6-2 has it: "the initial ClientHello and HelloVerifyRequest MUST NOT be included in the CertificateVerify or Finished MAC computations", whose transcript the session hash is.
		await Assert.That(protocol.IsStream || PlaintextMessages(peers.ServerSent).Exists(static message => message.Type is HandshakeType.HelloVerifyRequest)).IsTrue();
		await Assert.That(peers.Client.NegotiatedCipherSuite).IsEqualTo(suite);
		await Assert.That(Convert.ToHexString(fromClient)).IsEqualTo(Convert.ToHexString(expected));
		await Assert.That(Convert.ToHexString(fromServer)).IsEqualTo(Convert.ToHexString(expected));
	}

	[Test]
	[Covers("5705-1-C1")]
	[Covers("5705-4-4")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task EmptyContext_DiffersFromNoContext(TestProtocol protocol)
	{
		using ProtocolPeers peers = Connect(protocol);
		byte[] withoutContext = new byte[32];
		byte[] emptyContext = new byte[32];
		peers.Client.ExportKeyingMaterial("EXPORTER-Test-Label"u8, withoutContext);
		peers.Client.ExportKeyingMaterial("EXPORTER-Test-Label"u8, [], emptyContext);

		// 5705-4-4 distinguishes an empty context, encoded with a zero length, from an absent context.
		await Assert.That(Convert.ToHexString(emptyContext)).IsNotEqualTo(Convert.ToHexString(withoutContext));
	}

	[Test]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task TlsExporterChannelBindingOf13_AgreesOnBothSides_WithOrWithoutTheEmptyContext(TestProtocol protocol)
	{
		using ProtocolPeers peers = Connect(protocol);
		byte[] fromClient = new byte[32];
		byte[] fromServer = new byte[32];
		byte[] withoutContext = new byte[32];
		peers.Client.ExportKeyingMaterial("EXPORTER-Channel-Binding"u8, [], fromClient);
		peers.Server.ExportKeyingMaterial("EXPORTER-Channel-Binding"u8, [], fromServer);
		peers.Client.ExportKeyingMaterial("EXPORTER-Channel-Binding"u8, withoutContext);

		// RFC 9266, Section 2 defines tls-exporter with the label "EXPORTER-Channel-Binding", an empty context and 32 bytes of output.
		// In 1.3 a missing context hashes as an empty one (RFC 9846, Section 7.5); 1.2 tells them apart, as EmptyContext_DiffersFromNoContext checks.
		await Assert.That(Convert.ToHexString(fromServer)).IsEqualTo(Convert.ToHexString(fromClient));
		await Assert.That(Convert.ToHexString(withoutContext)).IsEqualTo(Convert.ToHexString(fromClient));
	}

	/// <summary>
	/// Recomputes the exporter output of a full 1.2 handshake of <paramref name="peers" /> without client authentication from its messages on the wire and its premaster secret.
	/// </summary>
	internal static byte[] ExpectedExport(ProtocolPeers peers, HashAlgorithmName hash, byte[] premaster, byte[] label, byte[]? context, int length)
	{
		(byte[] randoms, byte[] sessionHash) = WireTranscript(peers, hash);
		// RFC 7627, Section 4.
		byte[] masterSecret = Tls12KeyDerivation.Prf(hash, premaster, "extended master secret"u8, sessionHash, 48);
		byte[] seed = context is null ? randoms : [.. randoms, (byte)(context.Length >> 8), (byte)context.Length, .. context];
		return Tls12KeyDerivation.Prf(hash, masterSecret, label, seed, length);
	}

	/// <summary>
	/// The client and server randoms of a full 1.2 handshake of <paramref name="peers" /> without client authentication, and the hash of its messages on the wire through the ClientKeyExchange.
	/// </summary>
	internal static (byte[] Randoms, byte[] SessionHash) WireTranscript(ProtocolPeers peers, HashAlgorithmName hash)
	{
		List<WireMessage> client = PlaintextMessages(peers.Protocol, peers.ClientSent);
		List<WireMessage> server = PlaintextMessages(peers.Protocol, peers.ServerSent);
		// The transcript starts at the ClientHello that the server answered with a ServerHello, in DTLS the one that carries the cookie (RFC 6347, Section 4.2.1).
		WireMessage clientHello = client.FindLast(static message => message.Type is HandshakeType.ClientHello) ?? throw new InvalidOperationException("No ClientHello.");
		List<WireMessage> transcript = [clientHello, .. server.Where(static message => message.Type is HandshakeType.ServerHello or HandshakeType.Certificate or HandshakeType.CertificateStatus or HandshakeType.ServerKeyExchange or HandshakeType.ServerHelloDone), client.Single(static message => message.Type is HandshakeType.ClientKeyExchange)];
		using IncrementalHash sessionHash = IncrementalHash.CreateHash(hash);
		foreach (WireMessage message in transcript)
		{
			sessionHash.AppendData(Tls12KeyDerivation.TranscriptHeader(peers.Protocol.IsStream, message.Type, message.MessageSequence, message.Body.Length));
			sessionHash.AppendData(message.Body);
		}

		return ([.. clientHello.Body.AsSpan(2, 32), .. transcript[1].Body.AsSpan(2, 32)], sessionHash.GetHashAndReset());
	}
}
