using CryptoBase.X509;
using Tls.Crypto;
using Tls.Engine;

namespace Tls.Tests;

/// <summary>The signature scheme that a resumption takes from its session, wherever the session was kept, and what the session state must hold of the client's credential.</summary>
public class AuthenticationSchemeResumptionTests : RsaTestBase
{
	[Test]
	[Arguments(TestProtocol.Tls12, true)]
	[Arguments(TestProtocol.Tls12, false)]
	[Arguments(TestProtocol.Dtls12, true)]
	[Arguments(TestProtocol.Dtls12, false)]
	[Arguments(TestProtocol.Tls13, false)]
	[Arguments(TestProtocol.Dtls13, false)]
	public async Task ServersThatShareTheirSessions_GiveTheSchemeOfTheFirstHandshake(TestProtocol protocol, bool stored)
	{
		DtlsServerOptions[] servers = [ServerOptionsTrusting(RsaCertificate, required: true), ServerOptionsTrusting(RsaCertificate, required: true), ServerOptionsTrusting(RsaCertificate, required: true)];

		List<(bool Resumed, AuthenticationSchemes Schemes)> seen = Connect(protocol, ClientOptionsWithCertificate(RsaCertificate, protocol), stored, servers);

		AuthenticationSchemes resumed = AuthenticationSchemes.Resumed(client: TlsSignatureScheme.RsaPssRsaeSha256, server: TlsSignatureScheme.EcdsaSecp256r1Sha256);
		await Assert.That(seen).IsSequenceEqualTo([(false, AuthenticationSchemes.Signed(client: TlsSignatureScheme.RsaPssRsaeSha256, server: TlsSignatureScheme.EcdsaSecp256r1Sha256)), (true, resumed), (true, resumed)]);
	}

	[Test]
	[Arguments(TestProtocol.Tls12, true)]
	[Arguments(TestProtocol.Tls12, false)]
	[Arguments(TestProtocol.Dtls12, true)]
	[Arguments(TestProtocol.Dtls12, false)]
	[Arguments(TestProtocol.Tls13, false)]
	[Arguments(TestProtocol.Dtls13, false)]
	public async Task ServerThatNoLongerAcceptsTheSchemeOfASession_MakesAFullHandshake(TestProtocol protocol, bool stored)
	{
		// The client's certificate is signed with rsa_pkcs1_sha256, which the 1.2 request then has to list.
		List<TlsSignatureScheme>?[] accepted = [null, [TlsSignatureScheme.RsaPssRsaeSha256, TlsSignatureScheme.RsaPkcs1Sha256], [TlsSignatureScheme.RsaPssRsaeSha384, TlsSignatureScheme.RsaPkcs1Sha256], [TlsSignatureScheme.RsaPssRsaeSha384, TlsSignatureScheme.RsaPkcs1Sha256]];
		DtlsServerOptions[] servers = [.. accepted.Select(schemes =>
		{
			DtlsServerOptions options = ServerOptionsTrusting(RsaCertificate, required: true);
			options.AcceptedSignatureAlgorithms = schemes;
			return options;
		})];

		List<(bool Resumed, AuthenticationSchemes Schemes)> seen = Connect(protocol, ClientOptionsWithCertificate(RsaCertificate, protocol), stored, servers);

		// The session of the first handshake resumes while its scheme is accepted; the client then signs anew, with a scheme of the list, and that session resumes too.
		await Assert.That(seen).IsSequenceEqualTo(
		[
			(false, AuthenticationSchemes.Signed(client: TlsSignatureScheme.RsaPssRsaeSha256, server: TlsSignatureScheme.EcdsaSecp256r1Sha256)),
			(true, AuthenticationSchemes.Resumed(client: TlsSignatureScheme.RsaPssRsaeSha256, server: TlsSignatureScheme.EcdsaSecp256r1Sha256)),
			(false, AuthenticationSchemes.Signed(client: TlsSignatureScheme.RsaPssRsaeSha384, server: TlsSignatureScheme.EcdsaSecp256r1Sha256)),
			(true, AuthenticationSchemes.Resumed(client: TlsSignatureScheme.RsaPssRsaeSha384, server: TlsSignatureScheme.EcdsaSecp256r1Sha256))
		]);
	}

	[Test]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ServerThatNoLongerAllowsTheLegacySchemes_MakesAFullHandshake(TestProtocol protocol)
	{
		using LegacyDeviceKey device = LegacyDeviceKey.ForCertificate(RsaCertificate, failsOnlyWhenSigning: false);
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.ClientCertificateContexts = [device.CreateContext(RsaCertificate)];
		clientOptions.AllowLegacyRsaPkcs1ClientSignatures = true;
		DtlsServerOptions[] servers = [.. new[] { true, true, false }.Select(allowed =>
		{
			DtlsServerOptions options = ServerOptionsTrusting(RsaCertificate, required: false);
			options.ClientCertificateRequested = true;
			options.AllowLegacyRsaPkcs1ClientSignatures = allowed;
			return options;
		})];

		List<(bool Resumed, AuthenticationSchemes Schemes)> seen = Connect(protocol, clientOptions, stored: false, servers);

		// The client signs with nothing that the last server accepts, so the session must not carry its certificate there: the handshake goes on without one.
		await Assert.That(seen).IsSequenceEqualTo(
		[
			(false, AuthenticationSchemes.Signed(client: TlsSignatureScheme.RsaPkcs1Sha256Legacy, server: TlsSignatureScheme.EcdsaSecp256r1Sha256)),
			(true, AuthenticationSchemes.Resumed(client: TlsSignatureScheme.RsaPkcs1Sha256Legacy, server: TlsSignatureScheme.EcdsaSecp256r1Sha256)),
			(false, AuthenticationSchemes.Signed(client: null, server: TlsSignatureScheme.EcdsaSecp256r1Sha256))
		]);
	}

	[Test]
	[Arguments(TestProtocol.Tls12, TlsSignatureScheme.RsaPkcs1Sha256)]
	[Arguments(TestProtocol.Dtls12, TlsSignatureScheme.RsaPkcs1Sha256)]
	[Arguments(TestProtocol.Tls13, TlsSignatureScheme.RsaPssRsaeSha384)]
	[Arguments(TestProtocol.Dtls13, TlsSignatureScheme.RsaPssRsaeSha384)]
	public async Task Resumption_KeepsTheSchemeOfItsSession_ButNotTheGroup(TestProtocol protocol, TlsSignatureScheme scheme)
	{
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.ServerCertificateContexts = [TestCredentials.Context(RsaCertificate)];
		using TlsConfigurationBase server = ProtocolPeers.CreateServerConfiguration(protocol, serverOptions);
		using TlsConfigurationBase client = ProtocolPeers.CreateClientConfiguration(protocol, Listing(scheme, TlsKeyExchangeGroup.X25519));
		// This client lists neither the scheme nor the group of the first handshake.
		using TlsConfigurationBase later = ProtocolPeers.CreateClientConfiguration(protocol, Listing(TlsSignatureScheme.RsaPssRsaeSha256, TlsKeyExchangeGroup.Secp256r1));
		using (ProtocolPeers first = new(protocol, client, server))
		{
			first.Handshake();
		}

		ProtocolPeers.MoveTickets(client, later);
		using ProtocolPeers peers = new(protocol, later, server);
		peers.Handshake();
		// A 1.2 resumption exchanges no keys.
		TlsKeyExchangeGroup? group = protocol.Versions is DtlsProtocols.Dtls12 ? null : TlsKeyExchangeGroup.Secp256r1;

		await Assert.That(peers.Client.IsResumed).IsTrue();
		await Assert.That(AuthenticationSchemes.Of(peers)).IsEqualTo(AuthenticationSchemes.Resumed(client: null, server: scheme));
		await Assert.That((peers.Client.NegotiatedKeyExchangeGroup, peers.Server.NegotiatedKeyExchangeGroup)).IsEqualTo((group, group));

		DtlsClientOptions Listing(TlsSignatureScheme listed, TlsKeyExchangeGroup offered)
		{
			DtlsClientOptions options = ClientOptions(protocol);
			options.CertificateValidator = Trusting(RsaCertificate);
			options.AcceptedSignatureAlgorithms = [listed];
			options.AcceptedCertificateSignatureAlgorithms = [TlsSignatureScheme.RsaPkcs1Sha256];
			options.KeyExchangeGroups = [offered];
			return options;
		}
	}

	[Test]
	[Arguments(DtlsProtocols.Dtls12, TlsSignatureScheme.EcdsaSecp256r1Sha256)]
	[Arguments(DtlsProtocols.Dtls12, TlsSignatureScheme.RsaPkcs1Sha256)]
	[Arguments(DtlsProtocols.Dtls13, TlsSignatureScheme.EcdsaSecp256r1Sha256)]
	[Arguments(DtlsProtocols.Dtls13, TlsSignatureScheme.RsaPkcs1Sha256Legacy)]
	[Arguments(DtlsProtocols.Dtls13, TlsSignatureScheme.Sm2SigSm3)]
	[Arguments(DtlsProtocols.Dtls13, TlsSignatureScheme.MLDsa44)]
	[Arguments(DtlsProtocols.Dtls13, TlsSignatureScheme.MLDsa65)]
	[Arguments(DtlsProtocols.Dtls13, TlsSignatureScheme.MLDsa87)]
	public async Task SessionState_KeepsTheCredentialAndItsScheme(DtlsProtocols protocol, TlsSignatureScheme scheme)
	{
		Certificate certificate = TestCredentials.Decode(Cert);
		foreach (PeerIdentity identity in (PeerIdentity[])[new PeerIdentity([certificate]), certificate.PublicKeyInfo])
		{
			SessionTicketState state = StateOf(protocol, new PeerAuthentication(identity, scheme));
			byte[] encoded = state.Encode();
			PeerAuthentication? decoded = SessionTicketState.Decode(encoded)?.Peer;

			await Assert.That(encoded.Length).IsEqualTo(state.EncodedLength);
			await Assert.That(decoded?.Scheme).IsEqualTo(scheme);
			await Assert.That(decoded?.Type).IsEqualTo(state.Peer?.Type);
			await Assert.That(decoded?.Encoded ?? default).IsSequenceEqualTo((state.Peer?.Encoded ?? default).ToArray());
		}
	}

	[Test]
	[Arguments(DtlsProtocols.Dtls12, TlsSignatureScheme.RsaPkcs1Sha256Legacy)]
	[Arguments(DtlsProtocols.Dtls12, TlsSignatureScheme.Sm2SigSm3)]
	[Arguments(DtlsProtocols.Dtls12, TlsSignatureScheme.MLDsa65)]
	[Arguments(DtlsProtocols.Dtls13, TlsSignatureScheme.RsaPkcs1Sha256)]
	[Arguments(DtlsProtocols.Dtls12, (TlsSignatureScheme)0x6A6A)]
	[Arguments(DtlsProtocols.Dtls13, (TlsSignatureScheme)0x6A6A)]
	[Arguments(DtlsProtocols.Dtls12, default(TlsSignatureScheme))]
	[Arguments(DtlsProtocols.Dtls13, default(TlsSignatureScheme))]
	public async Task SessionStateWithASchemeThatSignsNoHandshakeOfItsVersion_DoesNotOpen(DtlsProtocols protocol, TlsSignatureScheme scheme)
	{
		SessionTicketState state = StateOf(protocol, new PeerAuthentication(new PeerIdentity([TestCredentials.Decode(Cert)]), scheme));

		await Assert.That(SessionTicketState.Decode(state.Encode())).IsNull();
	}

	[Test]
	[Arguments("nothing", true)]
	[Arguments("a scheme", false)]
	[Arguments("a type", false)]
	[Arguments("a credential that is not DER", false)]
	[Arguments("a credential of no known type", false)]
	[Arguments("a trailing byte", false)]
	[Arguments("the format before the scheme", false)]
	public async Task SessionStateWithoutACredential_OpensOnlyWithNothingOfOne(string with, bool opens)
	{
		SessionTicketState state = StateOf(DtlsProtocols.Dtls13, null);
		byte[] encoded = state.Encode();
		// The type and scheme follow the credential's 24-bit length and precede the empty PSK identity and the resumption identity.
		int type = encoded.Length - SessionTicketState.ResumptionIdentityLength - 2 - 2 - 1;
		switch (with)
		{
			case "a scheme":
				(encoded[type + 1], encoded[type + 2]) = (0x04, 0x03);
				break;
			case "a type":
				encoded[type] = (byte)TlsCertificateType.RawPublicKey;
				break;
			case "a credential that is not DER":
				encoded = WithCredential([0x30, 0x80, 0x00, 0x00], TlsCertificateType.X509);
				break;
			case "a credential of no known type":
				encoded = WithCredential(Cert.RawData, (TlsCertificateType)1);
				break;
			case "a trailing byte":
				encoded = [.. encoded, 0];
				break;
			case "the format before the scheme":
				encoded[0] = 6;
				break;
		}

		await Assert.That(SessionTicketState.Decode(encoded) is not null).IsEqualTo(opens);

		byte[] WithCredential(byte[] credential, TlsCertificateType of)
		{
			return [.. encoded[..(type - 3)], (byte)(credential.Length >> 16), (byte)(credential.Length >> 8), (byte)credential.Length, .. credential, (byte)of, 0x04, 0x03, .. encoded[(type + 3)..]];
		}
	}

	/// <summary>Connects one client in turn to servers of <paramref name="servers" />, which share their sessions, in a store when <paramref name="stored" /> and in tickets otherwise.</summary>
	private static List<(bool Resumed, AuthenticationSchemes Schemes)> Connect(TestProtocol protocol, DtlsClientOptions clientOptions, bool stored, DtlsServerOptions[] servers)
	{
		DateTimeOffset now = DateTimeOffset.UtcNow;
		using TlsResumptionKeyRing keys = new([TlsResumptionKey.Generate(now, now.AddDays(1), now.AddDays(2))]);
		TlsMemorySessionStore store = new();
		using TlsConfigurationBase client = ProtocolPeers.CreateClientConfiguration(protocol, clientOptions);
		List<(bool Resumed, AuthenticationSchemes Schemes)> seen = [];
		// A server of its own for each connection, so that only the ticket or the stored session carries the scheme over.
		foreach (DtlsServerOptions options in servers)
		{
			options.ResumptionKeys = keys;
			options.ResumptionScope = "tests"u8.ToArray();
			if (stored)
			{
				options.SessionStore = store;
				options.TicketsPerHandshake = 0;
			}

			using TlsConfigurationBase server = ProtocolPeers.CreateServerConfiguration(protocol, options);
			using ProtocolPeers peers = new(protocol, client, server);
			peers.Handshake();
			seen.Add((peers.Server.IsResumed, AuthenticationSchemes.Of(peers)));
		}

		return seen;
	}

	private static SessionTicketState StateOf(DtlsProtocols protocol, PeerAuthentication? peer)
	{
		Versions version = (Versions)protocol;
		return new SessionTicketState
		{
			Protocol = version,
			Suite = CipherSuiteInfo.All.First(suite => suite.Protocol == version),
			AuthenticatedAt = 1,
			ExpiresAt = 2,
			ResumableUntil = 3,
			Secret = new byte[32],
			Peer = peer,
			ResumptionIdentity = new byte[SessionTicketState.ResumptionIdentityLength]
		};
	}
}
