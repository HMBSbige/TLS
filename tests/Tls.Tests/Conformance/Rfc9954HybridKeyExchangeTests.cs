using Tls.Crypto;
using Tls.Protocol;
using static Tls.Tests.Conformance.HandshakeEdits;

namespace Tls.Tests.Conformance;

/// <summary>
/// How the hybrid key shares of RFC 9954 are made: each part of each share anew, and every encapsulation with fresh randomness (Sections 2 and 3.2), over TLS and DTLS.
/// What it asks of the KEM holds for ML-KEM alone too.
/// </summary>
public class Rfc9954HybridKeyExchangeTests : DtlsTestBase
{
	private const int X25519Length = 32;
	private const int MlKem768EncapsulationKeyLength = 1184;
	private const int MlKem768CiphertextLength = 1088;

	[Test]
	[Covers("9954-2-3")]
	[Covers("9954-3.2-3")]
	[Covers("9954-3.2-4")]
	[Covers("9954-3.2-5")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task X25519MlKem768Shares_AreNewInBothPartsForEachConnection(TestProtocol protocol)
	{
		(ReadOnlyMemory<byte> firstClient, ReadOnlyMemory<byte> firstServer) = Shares(protocol);
		(ReadOnlyMemory<byte> secondClient, ReadOnlyMemory<byte> secondServer) = Shares(protocol);

		// X25519MLKEM768 places the ML-KEM component before X25519 in both shares (RFC 10024, Sections 4.1 and 4.2).
		// Comparing the components separately detects reuse of either component across connections.
		// 9954-2-3: "Implementations MUST NOT reuse randomness in the generation of KEM ciphertexts."
		// 9954-3.2-4: "key_exchange values for different algorithms MUST be generated independently."
		await Assert.That(firstClient.Span.Slice(0, MlKem768EncapsulationKeyLength).SequenceEqual(secondClient.Span.Slice(0, MlKem768EncapsulationKeyLength))).IsFalse();
		await Assert.That(X25519(firstClient).SequenceEqual(X25519(secondClient))).IsFalse();
		await Assert.That(firstServer.Span.Slice(0, MlKem768CiphertextLength).SequenceEqual(secondServer.Span.Slice(0, MlKem768CiphertextLength))).IsFalse();
		await Assert.That(X25519(firstServer).SequenceEqual(X25519(secondServer))).IsFalse();
	}

	[Test]
	[Covers("9954-3.2-5")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task HybridShareAfterAHelloRetryRequest_DoesNotReuseTheX25519ShareOfTheFirstClientHello(TestProtocol protocol)
	{
		// The client starts with X25519, its first ECDHE group, as a DTLS client does by default, and the server asks for X25519MLKEM768, which it prefers (both default lists).
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.InitialKeyShareGroups = [TlsKeyExchangeGroup.X25519];
		DtlsServerOptions serverOptions = ServerOptions(protocol.Versions);
		if (!protocol.IsStream)
		{
			serverOptions.CookieRequired = false;
		}

		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		List<(HandshakeType Type, byte[] Body)> sent = RecordMessages(peers.Client);
		peers.Handshake();
		KeyShareEntry first = ClientShare(sent[0].Body, protocol.IsStream);
		KeyShareEntry second = ClientShare(sent.Last(static message => message.Type is HandshakeType.ClientHello).Body, protocol.IsStream);

		// 9954-3.2-5: the hybrid share is made "Fully independently" of the other key_exchange values the client sends, here that of the first ClientHello, rather than reusing its X25519 component.
		await Assert.That(first.Group).IsEqualTo((ushort)TlsKeyExchangeGroup.X25519);
		await Assert.That(second.Group).IsEqualTo((ushort)TlsKeyExchangeGroup.X25519MLKEM768);
		await Assert.That(X25519(second.KeyExchange).SequenceEqual(first.KeyExchange.Span)).IsFalse();
	}

	[Test]
	[Covers("9954-2-3")]
	[Covers("draft-ietf-tls-mlkem-11-4.2-4")]
	[Covers("draft-ietf-tls-mlkem-11-4.2-5")]
	// KeyShare is the key exchange of both protocols, which frame neither its shares nor its secrets (KeyShareTests).
	[RunsTls]
	[RunsDtls]
	[Arguments(TlsKeyExchangeGroup.X25519MLKEM768, 0, 0, MlKem768CiphertextLength)]
	[Arguments(TlsKeyExchangeGroup.SecP256r1MLKEM768, 65, 32, MlKem768CiphertextLength)]
	[Arguments(TlsKeyExchangeGroup.SecP384r1MLKEM1024, 97, 48, 1568)]
	[Arguments(TlsKeyExchangeGroup.MLKEM512, 0, 0, 768)]
	[Arguments(TlsKeyExchangeGroup.MLKEM768, 0, 0, MlKem768CiphertextLength)]
	[Arguments(TlsKeyExchangeGroup.MLKEM1024, 0, 0, 1568)]
	public async Task EncapsulationsToTheSameKey_HaveDifferentCiphertexts(TlsKeyExchangeGroup group, int ciphertextOffset, int kemSecretOffset, int ciphertextLength)
	{
		using KeyShare client = KeyShare.Generate(group);
		(byte[] firstShare, byte[] firstSecret) = KeyShare.Respond(group, client.PublicKey) ?? throw new InvalidOperationException("The server rejected a valid key share.");
		(byte[] secondShare, byte[] secondSecret) = KeyShare.Respond(group, client.PublicKey) ?? throw new InvalidOperationException("The server rejected a valid key share.");

		// 9954-2-3: two encapsulations to one encapsulation key share no randomness, so neither their ciphertexts nor their ML-KEM secrets agree.
		// Decapsulation with the same client key must recover each server's corresponding secret.
		await Assert.That(firstShare.AsSpan(ciphertextOffset, ciphertextLength).SequenceEqual(secondShare.AsSpan(ciphertextOffset, ciphertextLength))).IsFalse();
		await Assert.That(firstSecret.AsSpan(kemSecretOffset, 32).SequenceEqual(secondSecret.AsSpan(kemSecretOffset, 32))).IsFalse();
		await Assert.That(client.DeriveSharedSecret(firstShare)).IsSequenceEqualTo(firstSecret);
		await Assert.That(client.DeriveSharedSecret(secondShare)).IsSequenceEqualTo(secondSecret);
	}

	[Test]
	[Covers("9954-2-1")]
	[Covers("9954-6-1")]
	// As EncapsulationsToTheSameKey_HaveDifferentCiphertexts.
	[RunsTls]
	[RunsDtls]
	[Arguments(TlsKeyExchangeGroup.X25519MLKEM768, 0, 0)]
	[Arguments(TlsKeyExchangeGroup.SecP256r1MLKEM768, 65, 32)]
	[Arguments(TlsKeyExchangeGroup.SecP384r1MLKEM1024, 97, 48)]
	[Arguments(TlsKeyExchangeGroup.MLKEM512, 0, 0)]
	[Arguments(TlsKeyExchangeGroup.MLKEM768, 0, 0)]
	[Arguments(TlsKeyExchangeGroup.MLKEM1024, 0, 0)]
	public async Task CiphertextChangedInItsLowestBit_DecapsulatesToAnotherSecret(TlsKeyExchangeGroup group, int ciphertextOffset, int kemSecretOffset)
	{
		using KeyShare client = KeyShare.Generate(group);
		(byte[] share, byte[] secret) = KeyShare.Respond(group, client.PublicKey) ?? throw new InvalidOperationException("The server rejected a valid key share.");
		// The lowest bit of the first compressed coefficient of u (FIPS 203, Algorithm 14) moves it by about q / 2^du, 3 or 2, far less than the noise that decryption tolerates.
		// A KEM without the re-encryption check of the Fujisaki-Okamoto transform would recover the same message, and so the same secret; ML-KEM finds that the ciphertext is not the one the message encrypts to and rejects it implicitly (FIPS 203, Algorithm 18).
		share[ciphertextOffset] ^= 1;

		byte[] derived = client.DeriveSharedSecret(share) ?? throw new InvalidOperationException("The client refused a ciphertext of the right length.");

		// 9954-2-1 and 9954-6-1: the KEM is "designed to be secure in the event that the public key is reused, such as achieving IND-CCA2 security or having a transform like the Fujisaki-Okamoto transform applied".
		// Only the ML-KEM part of the secret changes.
		await Assert.That(derived.AsSpan(kemSecretOffset, 32).SequenceEqual(secret.AsSpan(kemSecretOffset, 32))).IsFalse();
		await Assert.That(derived.AsSpan(0, kemSecretOffset).SequenceEqual(secret.AsSpan(0, kemSecretOffset))).IsTrue();
		await Assert.That(derived.AsSpan(kemSecretOffset + 32).SequenceEqual(secret.AsSpan(kemSecretOffset + 32))).IsTrue();
	}

	/// <summary>The key_exchange of the client's X25519MLKEM768 share and of the server's answer, in a handshake of <paramref name="protocol" /> of new configurations.</summary>
	private (ReadOnlyMemory<byte> Client, ReadOnlyMemory<byte> Server) Shares(TestProtocol protocol)
	{
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.X25519MLKEM768];
		DtlsServerOptions serverOptions = ServerOptions(protocol.Versions);
		serverOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.X25519MLKEM768];
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		List<(HandshakeType Type, byte[] Body)> clientSent = RecordMessages(peers.Client);
		List<(HandshakeType Type, byte[] Body)> serverSent = RecordMessages(peers.Server);
		peers.Handshake();
		KeyShareEntry clientShare = ClientShare(clientSent.Last(static message => message.Type is HandshakeType.ClientHello).Body, protocol.IsStream);
		ServerHello serverHello = ServerHello.Parse(Single(serverSent, HandshakeType.ServerHello));
		KeyShareEntry serverShare = ExtensionCodec.ParseServerKeyShare(serverHello.FindExtension(ExtensionType.KeyShare) ?? []);
		return clientShare.Group is (ushort)TlsKeyExchangeGroup.X25519MLKEM768 && serverShare.Group == clientShare.Group
			? (clientShare.KeyExchange, serverShare.KeyExchange)
			: throw new InvalidOperationException("The handshake used another group.");
	}

	private static KeyShareEntry ClientShare(byte[] clientHello, bool stream)
	{
		return ExtensionCodec.ParseClientKeyShares(ClientHello.Parse(clientHello, stream).FindExtension(ExtensionType.KeyShare) ?? []).Single();
	}

	private static ReadOnlySpan<byte> X25519(ReadOnlyMemory<byte> share)
	{
		return share.Span.Slice(share.Length - X25519Length);
	}
}
