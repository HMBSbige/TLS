using System.Net.Security;
using System.Security.Cryptography;
using Tls.Crypto;
using Tls.Engine;
using Tls.Protocol;
using Tls.Records;
using static Tls.Tests.Conformance.ConformanceHandshake;

namespace Tls.Tests.Conformance;

/// <summary>
/// The premaster secret of a 1.2 handshake goes once the master secret derives from it (RFC 5246, Section 8.1).
/// The tests retain the buffer that holds the premaster secret, or the ECDH shared secret it is made of, to check its erasure after master secret derivation.
/// </summary>
public class Rfc5246PremasterSecretTests : DtlsTestBase
{
	[Test]
	[Covers("5246-8.1-C1")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task EcdhePremasterSecretOfTheClient_IsZeroedOnceTheMasterSecretIsComputed(TestProtocol protocol)
	{
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.CipherSuites = [TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256];
		using ProtocolPeers peers = new(protocol, clientOptions, ServerOptions());
		HandshakeContext context = HandshakeContextOf(peers.Client);
		byte[]? premaster = null;
		byte[]? whileHeld = null;
		bool zeroedAtFinished = false;
		peers.Client.Core.OutgoingMessageFilter = (type, body) =>
		{
			// ClientKeyExchange precedes key derivation and Finished follows it (RFC 5246, Section 7.4.9).
			if (type is HandshakeType.ClientKeyExchange)
			{
				premaster = SharedSecret12Of(context);
				whileHeld = premaster?.ToArray();
			}
			else if (type is HandshakeType.Finished && premaster is not null)
			{
				zeroedAtFinished = premaster.All(static value => value is 0);
			}

			return body;
		};

		peers.Handshake();
		byte[] exported = new byte[32];
		peers.Client.ExportKeyingMaterial("EXPORTER-Test-Label"u8, exported);
		byte[] expected = Rfc5705ExporterTests.ExpectedExport(peers, HashAlgorithmName.SHA256, whileHeld ?? [], "EXPORTER-Test-Label"u8.ToArray(), null, exported.Length);

		// The buffer held the premaster secret, the ECDH shared secret itself for an ECDHE suite (RFC 8422, Section 5.10), from which an oracle of RFC 7627 and RFC 5705 gives the exporter of the connection.
		// 5246-8.1-C1 calls for erasing the premaster secret after master secret derivation, so the original buffer contains only zeros by Finished.
		await Assert.That(whileHeld).IsNotNull().And.Any(static value => value is not 0);
		await Assert.That(Convert.ToHexString(exported)).IsEqualTo(Convert.ToHexString(expected));
		await Assert.That(zeroedAtFinished).IsTrue();
		await Assert.That(SharedSecret12Of(context)).IsNull();
	}

	[Test]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task EcdhePskSharedSecretOfTheServer_IsZeroedOnceTheMasterSecretIsComputed(TestProtocol protocol)
	{
		const TlsCipherSuite suite = TlsCipherSuite.TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256;
		ProtocolPeers? running = null;
		byte[]? sharedSecret = null;
		byte[]? whileHeld = null;
		DtlsServerOptions serverOptions = PskServerOptions(suite);
		serverOptions.PskKeyResolver = (identity, _) =>
		{
			// The server retains the ECDH shared secret while resolving the PSK needed to form the premaster secret (RFC 5489, Section 2).
			sharedSecret = SharedSecret12Of(HandshakeContextOf((running ?? throw new InvalidOperationException()).Server));
			whileHeld = sharedSecret?.ToArray();
			return ValueTask.FromResult(identity.Span.SequenceEqual("device-1"u8) ? new ReadOnlyMemory<byte>?(PskKey) : null);
		};
		using ProtocolPeers peers = new(protocol, PskClientOptions(protocol, suite), serverOptions);
		running = peers;
		bool zeroedAtFinished = false;
		peers.Server.Core.OutgoingMessageFilter = (type, body) =>
		{
			if (type is HandshakeType.Finished && sharedSecret is not null)
			{
				zeroedAtFinished = sharedSecret.All(static value => value is 0);
			}

			return body;
		};

		peers.Handshake();

		// The premaster secret of ECDHE_PSK is made of the shared secret and the PSK, and the shared secret is all zeros once the master secret is computed, when the server writes its Finished.
		// EcdhePskPremasterSecret_IsZeroedOnceTheMasterSecretIsComputed checks the premaster secret itself, a separate array.
		await Assert.That(peers.Server.NegotiatedCipherSuite).IsEqualTo(suite);
		await Assert.That(whileHeld).IsNotNull().And.Any(static value => value is not 0);
		await Assert.That(zeroedAtFinished).IsTrue();
	}

	[Test]
	[Covers("5246-8.1-C1")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task EcdhePskPremasterSecret_IsZeroedOnceTheMasterSecretIsComputed(TestProtocol protocol)
	{
		using HandshakeContext context = new(isServer: true)
		{
			IsStream = protocol.IsStream,
			NegotiatedSuite = CipherSuiteInfo.Find((ushort)TlsCipherSuite.TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256),
			ClientRandom = RandomNumberGenerator.GetBytes(32),
			ServerRandom = RandomNumberGenerator.GetBytes(32)
		};
		// The premaster secret of ECDHE_PSK (RFC 5489, Section 2) from a nonzero ECDH shared secret and the PSK, in a buffer of its own, as the handshake passes it to the derivation.
		byte[] sharedSecret = [.. Enumerable.Range(1, 32).Select(static value => (byte)value)];
		byte[] premaster = HandshakeContext.PskPreMasterSecret(sharedSecret, PskKey);
		byte[] whileHeld = premaster.ToArray();

		(RecordProtection write, RecordProtection read) = context.DeriveKeys12(premaster);
		// Read before the keys are disposed of, as erasure left to their disposal would come after the derivation returns.
		bool zeroedOnReturn = premaster.All(static value => value is 0);
		write.Dispose();
		read.Dispose();
		// The session hash of an empty transcript (RFC 7627, Section 3).
		byte[] expectedMaster = Tls12KeyDerivation.Prf(HashAlgorithmName.SHA256, whileHeld, "extended master secret"u8, SHA256.HashData([]), 48);

		// 5246-8.1-C1: the master secret derives from the premaster secret, and the array that held the premaster secret is all zeros once the derivation returns.
		await Assert.That(whileHeld).Any(static value => value is not 0);
		await Assert.That(Convert.ToHexString(context.MasterSecret12 ?? [])).IsEqualTo(Convert.ToHexString(expectedMaster));
		await Assert.That(zeroedOnReturn).IsTrue();
	}
}
