using Tls.Crypto;
using Tls.Protocol;

namespace Tls.Tests.Conformance;

/// <summary>Encrypted Client Hello with each DHKEM of RFC 9180 (RFC 9849, Sections 4, 6.1 and 7.1.1; RFC 9180, Sections 7.1 and 9.3), over TLS and DTLS.</summary>
public class Rfc9849EchKemTests : EncryptedClientHelloTestBase
{
	[Test]
	[Covers("9849-4-2")]
	[Covers("9849-6.1-1")]
	[Covers("9849-7.1.1-3")]
	[Arguments(TestProtocol.Tls, TlsHpkeKem.DhKemP256)]
	[Arguments(TestProtocol.Tls, TlsHpkeKem.DhKemP384)]
	[Arguments(TestProtocol.Tls, TlsHpkeKem.DhKemP521)]
	[Arguments(TestProtocol.Tls, TlsHpkeKem.DhKemX25519)]
	[Arguments(TestProtocol.Tls, TlsHpkeKem.DhKemX448)]
	[Arguments(TestProtocol.Dtls, TlsHpkeKem.DhKemP256)]
	[Arguments(TestProtocol.Dtls, TlsHpkeKem.DhKemP384)]
	[Arguments(TestProtocol.Dtls, TlsHpkeKem.DhKemP521)]
	[Arguments(TestProtocol.Dtls, TlsHpkeKem.DhKemX25519)]
	[Arguments(TestProtocol.Dtls, TlsHpkeKem.DhKemX448)]
	public async Task EchOfEachKem_IsAcceptedAcrossAStatelessHelloRetryRequest(TestProtocol protocol, TlsHpkeKem kem)
	{
		// The server keeps the enc of the first ClientHelloOuter, as long as the KEM makes it, in the cookie of its HelloRetryRequest, and sets up the same context from it for the second (RFC 9849, Section 7.1.1).
		// In DTLS that is the path of DtlsListener: VerifyClientHello decrypts the first ClientHelloOuter with the key of the config and answers it, and a session takes the second.
		// A TLS server answers the first itself, with a HelloRetryRequest for a key share it lacks, and opens the second ClientHelloOuter with the enc of its cookie all the same.
		TlsEncryptedClientHelloKey key = TlsEncryptedClientHelloKey.Generate(PublicName, 9, maximumNameLength: 32, kem: kem);
		HpkeKem hpkeKem = HpkeKem.Find((ushort)kem) ?? throw new InvalidOperationException("Not a KEM of the library.");
		using TlsConfigurationBase serverConfiguration = ProtocolPeers.CreateServerConfiguration(protocol, protocol.IsStream ? RetryingServerOptions(protocol, [key]) : ServerOptions(protocol, keys: [key]));
		using TlsConfigurationBase clientConfiguration = ProtocolPeers.CreateClientConfiguration(protocol, ClientOptions(TlsEncryptedClientHelloKey.CreateConfigList([key]), protocol));
		// In DTLS each ClientHello in one datagram, as DtlsListener hands the session a second ClientHello whole once it verified its cookie.
		(DtlsEngineOptions? clientEngine, DtlsEngineOptions? serverEngine) = protocol.IsStream ? (null, null) : (new DtlsEngineOptions { DatagramMtu = 4096 }, new DtlsEngineOptions { RemoteAddress = Address });
		using ProtocolPeers peers = new(protocol, clientConfiguration, serverConfiguration, clientEngine, serverEngine) { SelectConfiguration = Select };
		byte[] firstHello = peers.Start().Single();
		EchClientHello offer = Offer(protocol, firstHello);
		List<byte[]> toServer = protocol.IsStream ? [firstHello] : peers.DeliverTo(peers.Client, [Answer((DtlsConfiguration)serverConfiguration, firstHello)]);
		Drive(peers, toServer);

		await Assert.That(offer.Enc.Length).IsEqualTo(hpkeKem.PublicKeyLength);
		await Assert.That(offer.CipherSuite.Kdf).IsEqualTo(hpkeKem.KdfId);
		if (protocol.IsStream)
		{
			await Assert.That(ConformanceHandshake.ReadServerHello(protocol, peers.ServerSent[0])?.IsHelloRetryRequest).IsTrue();
		}

		await Assert.That(peers.Server.IsHandshakeComplete).IsTrue();
		await Assert.That(peers.Server.IsEncryptedClientHelloAccepted).IsTrue();
		await Assert.That(peers.Client.IsEncryptedClientHelloAccepted).IsTrue();
		await Assert.That(peers.Server.TargetHostName).IsEqualTo(SecretName);
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("9849-10.8-1")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task HelloRetryRequest_TakesTheRoomOfTheLongestEncOfTheKeys_WhateverTheOutcome(TestProtocol protocol)
	{
		// RFC 9849, Section 10.10.4: the HelloRetryRequests of an accepted ECH with either key and of a rejected one, real or GREASE, have one length, as the cookie keeps room for the 133-byte enc of P-521, the longest KEM of the keys; a ring of X25519 keys alone keeps the 32 bytes of its enc.
		// DTLS requests a cookie through VerifyClientHello.
		// TLS requests a secp256r1 key share.
		TlsEncryptedClientHelloKey p521 = TlsEncryptedClientHelloKey.Generate(PublicName, 9, maximumNameLength: 32, kem: TlsHpkeKem.DhKemP521);
		using TlsConfigurationBase mixed = ProtocolPeers.CreateServerConfiguration(protocol, RetryingServerOptions(protocol, [Key, p521]));
		using TlsConfigurationBase x25519Only = ProtocolPeers.CreateServerConfiguration(protocol, RetryingServerOptions(protocol, [Key]));
		using TlsConfigurationBase acceptedX25519 = ProtocolPeers.CreateClientConfiguration(protocol, ClientOptions(ConfigList, protocol));
		using TlsConfigurationBase acceptedP521 = ProtocolPeers.CreateClientConfiguration(protocol, ClientOptions(TlsEncryptedClientHelloKey.CreateConfigList([p521]), protocol));
		using TlsConfigurationBase stale = ProtocolPeers.CreateClientConfiguration(protocol, ClientOptions(TlsEncryptedClientHelloKey.CreateConfigList([TlsEncryptedClientHelloKey.Generate(PublicName, 10, maximumNameLength: 32)]), protocol));
		using TlsConfigurationBase grease = ProtocolPeers.CreateClientConfiguration(protocol, ClientOptions(ReadOnlyMemory<byte>.Empty, protocol));

		List<int> lengths = [.. new[] { acceptedX25519, acceptedP521, stale, grease }.Select(configuration => HelloRetryRequestLength(protocol, configuration, mixed))];

		await Assert.That(lengths.Distinct()).HasSingleItem();
		await Assert.That(lengths[0] - HelloRetryRequestLength(protocol, acceptedX25519, x25519Only)).IsEqualTo(HpkeKem.P521.PublicKeyLength - HpkeKem.X25519.PublicKeyLength);
	}

	[Test]
	[Covers("9180-9.3-1")]
	[Covers("9180-9.3-2")]
	[Arguments(TestProtocol.Tls, true)]
	[Arguments(TestProtocol.Tls, false)]
	[Arguments(TestProtocol.Dtls, true)]
	[Arguments(TestProtocol.Dtls, false)]
	public async Task Client_TakesTheFirstCipherSuiteWhoseKdfIsAsStrongAsTheKem(TestProtocol protocol, bool listsOne)
	{
		// RFC 9180, Section 9.3: a P-384 config that lists HKDF-SHA256 first and HKDF-SHA384 next gets the second, whose KDF is as strong as the KEM; one that lists HKDF-SHA256 alone still gets it, as the client cannot mend the server's config and the suite still serves.
		HpkeKem kem = HpkeKem.P384;
		byte[] publicKey = new byte[kem.PublicKeyLength];
		kem.GenerateKeyPair(publicKey, new byte[kem.PrivateKeyLength]);
		EchCipherSuite weak = new(Hpke.HkdfSha256, Hpke.Aes128Gcm);
		EchCipherSuite fitting = new(Hpke.HkdfSha384, Hpke.Aes256Gcm);
		byte[] config = EchConfig.Encode(4, kem.Id, publicKey, listsOne ? [weak, fitting] : [weak], 32, PublicName);
		using TlsConfigurationBase clientConfiguration = ProtocolPeers.CreateClientConfiguration(protocol, ClientOptions(EchConfig.EncodeList([config]), protocol));
		EchClientHello offer = Offer(protocol, FirstHello(clientConfiguration));

		await Assert.That(offer.CipherSuite).IsEqualTo(listsOne ? fitting : weak);
		await Assert.That(offer.Enc.Length).IsEqualTo(kem.PublicKeyLength);
	}

	/// <summary>The outer encrypted_client_hello of the first ClientHello of a client of <paramref name="protocol" />.</summary>
	private static EchClientHello Offer(TestProtocol protocol, byte[] sent)
	{
		return EchClientHello.Parse(ReadClientHelloWithBody(protocol, sent).Hello.FindExtension(ExtensionType.EncryptedClientHello) ?? throw new InvalidOperationException("No encrypted_client_hello."));
	}

	/// <summary>
	/// The length of the HelloRetryRequest that a server sends to the first ClientHello of a client: in DTLS the stateless one of VerifyClientHello, in TLS the bytes of the server's turn, the ChangeCipherSpec of middlebox compatibility mode included.
	/// </summary>
	private static int HelloRetryRequestLength(TestProtocol protocol, TlsConfigurationBase clientConfiguration, TlsConfigurationBase serverConfiguration)
	{
		if (!protocol.IsStream)
		{
			return Answer((DtlsConfiguration)serverConfiguration, FirstHello(clientConfiguration)).Length;
		}

		using ProtocolPeers peers = new(protocol, clientConfiguration, serverConfiguration);
		byte[] answer = peers.DeliverTo(peers.Server, peers.Start()).Single();
		return ConformanceHandshake.ReadServerHello(protocol, answer)?.IsHelloRetryRequest is true ? answer.Length : throw new InvalidOperationException("No HelloRetryRequest.");
	}
}
