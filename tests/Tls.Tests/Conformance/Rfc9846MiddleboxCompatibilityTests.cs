using System.Numerics;
using Tls.Protocol;
using static Tls.Tests.Conformance.ConformanceHandshake;
using static Tls.Tests.Conformance.StreamFlights;

namespace Tls.Tests.Conformance;

/// <summary>
/// The legacy_session_id of a TLS 1.3 ClientHello, which the ServerHello and HelloRetryRequest echo, and the ChangeCipherSpecs of middlebox compatibility mode that a stateless server ignores (RFC 9846, Sections 4.2.2, 4.2.3 and 4.3.2; Appendix E.4).
/// DTLS 1.3 has no such mode (RFC 9147, Section 5).
/// </summary>
public class Rfc9846MiddleboxCompatibilityTests : DtlsTestBase
{
	[Test]
	[Covers("9846-4.2.2-10")]
	[Covers("9846-4.2.2-11")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Tls)]
	public async Task LegacySessionId_IsANewUnpredictableValueOf32BytesInEachClientHello(TestProtocol protocol)
	{
		using ProtocolEndpoints endpoints = new(protocol, ClientOptions(protocol), ServerOptions());
		List<ClientHello> hellos = [.. Enumerable.Range(0, 16).Select(_ => ClientHelloIn(protocol, ProtocolPeers.FirstFlight(endpoints.ClientConfiguration)))];
		using (ProtocolPeers first = endpoints.Connect())
		{
			hellos.Add(ClientHelloIn(protocol, first.ClientSent));
		}

		// The second connection resumes with a ticket of 1.3, which is no session of an earlier version either.
		using ProtocolPeers resumed = endpoints.Connect();
		ClientHello resuming = ClientHelloIn(protocol, resumed.ClientSent);
		hellos.Add(resuming);

		// 9846-4.2.2-10: in middlebox compatibility mode "a client not offering a pre-TLS 1.3 session MUST generate a new 32-byte value", for each ClientHello of the same configuration, the one that resumes a ticket of 1.3 included.
		// 9846-4.2.2-11: "This value need not be random but SHOULD be unpredictable": no two values share more bits than independent random ones would, which a counter, a clock or a value made from the ClientHello's own random would, nor is any value the random it goes with.
		await Assert.That(resumed.Client.IsResumed).IsTrue();
		await Assert.That(resuming.FindExtension(ExtensionType.PreSharedKey)).IsNotNull();
		await Assert.That(hellos).All(static hello => hello.SessionId.Length is 32);
		await Assert.That(hellos.Select(static hello => Convert.ToHexString(hello.SessionId)).Distinct()).Count().IsEqualTo(hellos.Count);
		for (int i = 0; i < hellos.Count; ++i)
		{
			await Assert.That(DifferingBits(hellos[i].SessionId, hellos[i].Random)).IsGreaterThanOrEqualTo(64).And.IsLessThanOrEqualTo(192);
			for (int j = i + 1; j < hellos.Count; ++j)
			{
				// Two independent values of 256 bits differ in 128 of them, give or take 8; 64 either way is 8 standard deviations.
				await Assert.That(DifferingBits(hellos[i].SessionId, hellos[j].SessionId)).IsGreaterThanOrEqualTo(64).And.IsLessThanOrEqualTo(192);
			}
		}
	}

	[Test]
	[Covers("9846-4.2.3-6")]
	[MatrixDataSource]
	public async Task ServerHelloThatDoesNotEchoTheSessionId_IsRefusedWithIllegalParameter(
		[Matrix(TestProtocol.Tls13, TestProtocol.Tls)] TestProtocol protocol,
		[Matrix("ServerHello", "HelloRetryRequest", "ServerHello after a HelloRetryRequest")] string message,
		[Matrix("another", "empty")] string echo)
	{
		// A server of secp256r1 alone asks with a HelloRetryRequest for a key share of it, which the client did not send first.
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.KeyExchangeGroups = message is "ServerHello" ? null : [TlsKeyExchangeGroup.Secp256r1];
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), serverOptions);
		List<string> seen = [];

		TlsAlertDescription? alert = ClientRefusal(peers, (offered, hello) =>
		{
			seen.Add(hello.IsHelloRetryRequest ? "HelloRetryRequest" : "ServerHello");
			bool target = message switch
			{
				"HelloRetryRequest" => hello.IsHelloRetryRequest,
				"ServerHello" => !hello.IsHelloRetryRequest,
				_ => !hello.IsHelloRetryRequest && seen.Count is 2
			};
			if (!target || !hello.SessionId.AsSpan().SequenceEqual(offered.SessionId))
			{
				return null;
			}

			byte[] sessionId = echo is "empty" ? [] : [.. hello.SessionId];
			if (sessionId.Length is not 0)
			{
				sessionId[^1] ^= 1;
			}

			return new ServerHello
			{
				LegacyVersion = hello.LegacyVersion,
				Random = hello.Random,
				SessionId = sessionId,
				CipherSuite = hello.CipherSuite,
				CompressionMethod = hello.CompressionMethod,
				Extensions = hello.Extensions
			};
		});

		// 9846-4.2.3-6: "A client which receives a legacy_session_id_echo field that does not match what it sent in the ClientHello MUST abort the handshake with an "illegal_parameter" alert", the field of a HelloRetryRequest too, which is a ServerHello (Section 4.2.4).
		await Assert.That(string.Join(",", seen)).IsEqualTo(message switch
		{
			"ServerHello" => "ServerHello",
			"HelloRetryRequest" => "HelloRetryRequest",
			_ => "HelloRetryRequest,ServerHello"
		});
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
		await Assert.That(peers.Client.Core.IsFaulted).IsTrue();
	}

	[Test]
	[Covers("9846-4.3.2-4")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Tls)]
	public async Task ChangeCipherSpecsBetweenTheClientHellos_AreIgnoredByTheStatelessServer(TestProtocol protocol)
	{
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.Secp256r1];
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), serverOptions);
		List<byte[]> retry = peers.DeliverTo(peers.Server, peers.Start());
		ServerHello helloRetryRequest = ReadServerHello(protocol, retry[0]) ?? throw new InvalidOperationException("No HelloRetryRequest.");
		List<TlsRecord> secondFlight = TlsRecords(peers.DeliverTo(peers.Client, retry));
		TlsRecord changeCipherSpec = new(ContentType.ChangeCipherSpec, ProtocolVersion.Tls12, [1]);

		// The client's dummy ChangeCipherSpec of middlebox compatibility mode, then two more, ahead of the second ClientHello.
		Complete(peers, [Encode([changeCipherSpec, changeCipherSpec, .. secondFlight])]);

		// The HelloRetryRequest carries the state of the server in its cookie, which the second ClientHello brings back (RFC 9846, Section 4.3.2), so the server answers it statelessly.
		// 9846-4.3.2-4: "Servers operating statelessly MUST ignore these records", the ChangeCipherSpecs between the HelloRetryRequest and the second ClientHello, which the handshake goes on past.
		await Assert.That(helloRetryRequest.IsHelloRetryRequest).IsTrue();
		await Assert.That(helloRetryRequest.FindExtension(ExtensionType.Cookie)).IsNotNull();
		await Assert.That(secondFlight[0].Type).IsEqualTo(ContentType.ChangeCipherSpec);
		await Assert.That(peers.Server.NegotiatedProtocol).IsEqualTo(TestProtocol.Tls13);
		await AssertRoundTripAsync(peers);
	}

	private static int DifferingBits(byte[] first, byte[] second)
	{
		int bits = 0;
		for (int i = 0; i < first.Length; ++i)
		{
			bits += BitOperations.PopCount((uint)(first[i] ^ second[i]));
		}

		return bits;
	}
}
