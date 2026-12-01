using System.Security.Cryptography;
using Tls.Protocol;
using static Tls.Tests.Conformance.ConformanceHandshake;
using static Tls.Tests.Conformance.HandshakeEdits;

namespace Tls.Tests.Conformance;

/// <summary>
/// Checks TLS 1.2 ticket protection (RFC 5077, Section 5.4) by independently decrypting and resealing the state with AES-256-GCM and <see cref="TlsResumptionKeyRing" /> key material.
/// </summary>
public class Rfc5077TicketVerificationTests : DtlsTestBase
{
	private static readonly byte[] Scope = "tests-v1"u8.ToArray();

	/// <summary>The marker of a ticket and the name of its key, before the nonce, the sealed state and the tag.</summary>
	private const int HeaderLength = 2 + TlsResumptionKey.NameLength;

	[Test]
	[Covers("5077-5.4-C1")]
	[Arguments(TestProtocol.Tls12, false)]
	[Arguments(TestProtocol.Tls12, true)]
	[Arguments(TestProtocol.Dtls12, false)]
	[Arguments(TestProtocol.Dtls12, true)]
	public async Task Ticket_IsVerifiedByOneSymmetricDecryption(TestProtocol protocol, bool damagedTag)
	{
		ManualTimeProvider time = new();
		DtlsEngineOptions options = new() { TimeProvider = time };
		byte[] material = RandomNumberGenerator.GetBytes(TlsResumptionKey.KeyLength);
		DateTimeOffset start = time.GetUtcNow();
		using TlsResumptionKeyRing ring = new([new TlsResumptionKey(RandomNumberGenerator.GetBytes(TlsResumptionKey.NameLength), material, start, start + TimeSpan.FromDays(1), start + TimeSpan.FromDays(2))], time);
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.ResumptionKeys = ring;
		serverOptions.ResumptionScope = Scope;
		using ProtocolEndpoints endpoints = new(protocol, ClientOptions(protocol), serverOptions);
		byte[] ticket;
		using (ProtocolPeers first = endpoints.CreatePeers(options))
		{
			List<(HandshakeType Type, byte[] Body)> issued = HandshakeEdits.RecordMessages(first.Server);
			first.Handshake();
			ticket = NewSessionTicketMessage.Parse12(HandshakeEdits.Single(issued, HandshakeType.NewSessionTicket)).Ticket;
		}

		// A second server sharing the HKDF-SHA256 ticket key can decrypt the state and reseal it with AES-256-GCM under a fresh nonce.
		byte[] key = HKDF.Expand(HashAlgorithmName.SHA256, HKDF.Extract(HashAlgorithmName.SHA256, material, []), 32, "dtls resumption ticket"u8.ToArray());
		byte[] associatedData = [.. ticket.AsSpan(0, HeaderLength), (byte)Scope.Length, .. Scope, 0];
		byte[] state = new byte[ticket.Length - HeaderLength - 12 - 16];
		byte[] nonce = RandomNumberGenerator.GetBytes(12);
		byte[] resealed = new byte[ticket.Length];
		using (AesGcm gcm = new(key, 16))
		{
			gcm.Decrypt(ticket.AsSpan(HeaderLength, 12), ticket.AsSpan(HeaderLength + 12, state.Length), ticket.AsSpan(HeaderLength + 12 + state.Length), state, associatedData);
			ticket.AsSpan(0, HeaderLength).CopyTo(resealed);
			nonce.CopyTo(resealed, HeaderLength);
			gcm.Encrypt(nonce, state, resealed.AsSpan(HeaderLength + 12, state.Length), resealed.AsSpan(HeaderLength + 12 + state.Length), associatedData);
		}

		if (damagedTag)
		{
			resealed[^1] ^= 1;
		}

		using ProtocolPeers second = endpoints.CreatePeers(options);
		second.Client.Core.OutgoingMessageFilter = EditClientHelloExtensions(extensions => Replace(extensions, new Extension(ExtensionType.SessionTicket, resealed)), protocol.IsStream);
		second.Handshake();
		ClientHello offer = ClientHelloIn(protocol, second.ClientSent);

		// 5077-5.4-C1 recommends lightweight ticket verification.
		// A ticket that the oracle resealed with that one cipher resumes the session, so the server verifies it by the decryption alone, and a damaged tag fails it into a full handshake.
		await Assert.That(Convert.ToHexString(offer.FindExtension(ExtensionType.SessionTicket) ?? [])).IsEqualTo(Convert.ToHexString(resealed));
		await Assert.That(second.Server.IsResumed).IsEqualTo(!damagedTag);
		await Assert.That(second.Client.IsResumed).IsEqualTo(!damagedTag);
		await AssertRoundTripAsync(second);
	}
}
