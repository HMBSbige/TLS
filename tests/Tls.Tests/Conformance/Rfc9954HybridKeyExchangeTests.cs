using Tls.Crypto;
using Tls.Protocol;
using static Tls.Tests.Conformance.HandshakeEdits;

namespace Tls.Tests.Conformance;

/// <summary>
/// How the hybrid key shares of RFC 9954 are made: each part of each share anew, and every encapsulation with fresh randomness (Sections 2 and 3.2), over TLS and DTLS.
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
		List<(byte[] Client, byte[] Server)> shares = [Shares(protocol), Shares(protocol)];

		// X25519MLKEM768 places the ML-KEM component before X25519 in both shares (RFC 10024, Sections 4.1 and 4.2).
		// Comparing the components separately detects reuse of either component across connections.
		// 9954-2-3: "Implementations MUST NOT reuse randomness in the generation of KEM ciphertexts."
		// 9954-3.2-4: "key_exchange values for different algorithms MUST be generated independently."
		await Assert.That(Hex(shares[0].Client[..MlKem768EncapsulationKeyLength])).IsNotEqualTo(Hex(shares[1].Client[..MlKem768EncapsulationKeyLength]));
		await Assert.That(Hex(shares[0].Client[^X25519Length..])).IsNotEqualTo(Hex(shares[1].Client[^X25519Length..]));
		await Assert.That(Hex(shares[0].Server[..MlKem768CiphertextLength])).IsNotEqualTo(Hex(shares[1].Server[..MlKem768CiphertextLength]));
		await Assert.That(Hex(shares[0].Server[^X25519Length..])).IsNotEqualTo(Hex(shares[1].Server[^X25519Length..]));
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
		List<KeyShareEntry> first = ClientShares(sent[0].Body, protocol.IsStream);
		List<KeyShareEntry> second = ClientShares(sent.Last(static message => message.Type is HandshakeType.ClientHello).Body, protocol.IsStream);

		// 9954-3.2-5: the hybrid share is made "Fully independently" of the other key_exchange values the client sends, here that of the first ClientHello, rather than reusing its X25519 component.
		await Assert.That(first.Single().Group).IsEqualTo((ushort)TlsKeyExchangeGroup.X25519);
		await Assert.That(second.Single().Group).IsEqualTo((ushort)TlsKeyExchangeGroup.X25519MLKEM768);
		await Assert.That(Hex(second.Single().KeyExchange.Span[^X25519Length..])).IsNotEqualTo(Hex(first.Single().KeyExchange.Span));
	}

	[Test]
	[Covers("9954-2-3")]
	// KeyShare is the key exchange of both protocols, which frame neither its shares nor its secrets (KeyShareTests).
	[RunsTls]
	[RunsDtls]
	[Arguments(TlsKeyExchangeGroup.X25519MLKEM768, 0, 0, MlKem768CiphertextLength)]
	[Arguments(TlsKeyExchangeGroup.SecP256r1MLKEM768, 65, 32, MlKem768CiphertextLength)]
	[Arguments(TlsKeyExchangeGroup.SecP384r1MLKEM1024, 97, 48, 1568)]
	public async Task EncapsulationsToTheSameKey_HaveDifferentCiphertexts(TlsKeyExchangeGroup group, int ciphertextOffset, int kemSecretOffset, int ciphertextLength)
	{
		using KeyShare client = KeyShare.Generate(group);
		(byte[] firstShare, byte[] firstSecret) = KeyShare.Respond(group, client.PublicKey) ?? throw new InvalidOperationException("The server rejected a valid key share.");
		(byte[] secondShare, byte[] secondSecret) = KeyShare.Respond(group, client.PublicKey) ?? throw new InvalidOperationException("The server rejected a valid key share.");

		// 9954-2-3: two encapsulations to one encapsulation key share no randomness, so neither their ciphertexts nor their ML-KEM secrets agree.
		// Decapsulation with the same client key must recover each server's corresponding secret.
		await Assert.That(Hex(firstShare.AsSpan(ciphertextOffset, ciphertextLength))).IsNotEqualTo(Hex(secondShare.AsSpan(ciphertextOffset, ciphertextLength)));
		await Assert.That(Hex(firstSecret.AsSpan(kemSecretOffset, 32))).IsNotEqualTo(Hex(secondSecret.AsSpan(kemSecretOffset, 32)));
		await Assert.That(Hex(client.DeriveSharedSecret(firstShare))).IsEqualTo(Hex(firstSecret));
		await Assert.That(Hex(client.DeriveSharedSecret(secondShare))).IsEqualTo(Hex(secondSecret));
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
	public async Task CiphertextChangedInItsLowestBit_DecapsulatesToAnotherSecret(TlsKeyExchangeGroup group, int ciphertextOffset, int kemSecretOffset)
	{
		using KeyShare client = KeyShare.Generate(group);
		(byte[] share, byte[] secret) = KeyShare.Respond(group, client.PublicKey) ?? throw new InvalidOperationException("The server rejected a valid key share.");
		// The lowest bit of the first compressed coefficient of u (FIPS 203, Algorithm 14) moves it by about q / 2^du, 3 or 2, far less than the noise that decryption tolerates.
		// A KEM without the re-encryption check of the Fujisaki-Okamoto transform would recover the same message, and so the same secret; ML-KEM finds that the ciphertext is not the one the message encrypts to and rejects it implicitly (FIPS 203, Algorithm 18).
		byte[] changed = [.. share];
		changed[ciphertextOffset] ^= 1;

		byte[] derived = client.DeriveSharedSecret(changed) ?? throw new InvalidOperationException("The client refused a ciphertext of the right length.");

		// 9954-2-1 and 9954-6-1: the KEM is "designed to be secure in the event that the public key is reused, such as achieving IND-CCA2 security or having a transform like the Fujisaki-Okamoto transform applied".
		// Only the ML-KEM part of the secret changes.
		await Assert.That(Hex(derived.AsSpan(kemSecretOffset, 32))).IsNotEqualTo(Hex(secret.AsSpan(kemSecretOffset, 32)));
		await Assert.That(Hex([.. derived.AsSpan(0, kemSecretOffset), .. derived.AsSpan(kemSecretOffset + 32)])).IsEqualTo(Hex([.. secret.AsSpan(0, kemSecretOffset), .. secret.AsSpan(kemSecretOffset + 32)]));
	}

	/// <summary>The key_exchange of the client's X25519MLKEM768 share and of the server's answer, in a handshake of <paramref name="protocol" /> of new configurations.</summary>
	private (byte[] Client, byte[] Server) Shares(TestProtocol protocol)
	{
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.X25519MLKEM768];
		DtlsServerOptions serverOptions = ServerOptions(protocol.Versions);
		serverOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.X25519MLKEM768];
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		List<(HandshakeType Type, byte[] Body)> clientSent = RecordMessages(peers.Client);
		List<(HandshakeType Type, byte[] Body)> serverSent = RecordMessages(peers.Server);
		peers.Handshake();
		KeyShareEntry clientShare = ClientShares(clientSent.Last(static message => message.Type is HandshakeType.ClientHello).Body, protocol.IsStream).Single();
		ServerHello serverHello = ServerHello.Parse(Single(serverSent, HandshakeType.ServerHello));
		KeyShareEntry serverShare = ExtensionCodec.ParseServerKeyShare(serverHello.FindExtension(ExtensionType.KeyShare) ?? []);
		return clientShare.Group is (ushort)TlsKeyExchangeGroup.X25519MLKEM768 && serverShare.Group == clientShare.Group
			? (clientShare.KeyExchange.ToArray(), serverShare.KeyExchange.ToArray())
			: throw new InvalidOperationException("The handshake used another group.");
	}

	private static List<KeyShareEntry> ClientShares(byte[] clientHello, bool stream)
	{
		return ExtensionCodec.ParseClientKeyShares(ClientHello.Parse(clientHello, stream).FindExtension(ExtensionType.KeyShare) ?? []);
	}

	private static string Hex(ReadOnlySpan<byte> bytes)
	{
		return Convert.ToHexString(bytes);
	}
}
