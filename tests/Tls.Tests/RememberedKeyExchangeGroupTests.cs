using CryptoBase.X509;
using System.Net.Security;
using Tls.Engine;
using Tls.Protocol;
using Tls.Records;
using Tls.Tests.Conformance;
using static Tls.Tests.Conformance.ConformanceHandshake;

namespace Tls.Tests;

/// <summary>The key share a client sends a server that it completed a 1.3 handshake with before (RFC 9846, Section 4.3.7).</summary>
public class RememberedKeyExchangeGroupTests : DtlsTestBase
{
	[Test]
	[Covers("9846-4.3.7-4")]
	[Covers("9846-4.3.8-6")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task GroupAskedForByAHelloRetryRequest_IsSentFirstNextTime(TestProtocol protocol)
	{
		// The default DTLS client sends an X25519 share and the default server asks for X25519MLKEM768; without the cookie exchange only for the group.
		// The default TLS client sends that hybrid share too, so a server that prefers secp256r1 asks for it.
		using TlsConfigurationBase clientConfiguration = ProtocolPeers.CreateClientConfiguration(protocol, ClientOptions(protocol));
		using TlsConfigurationBase serverConfiguration = ProtocolPeers.CreateServerConfiguration(protocol, RetryingServerOptions(protocol));
		(string KeyShares, TlsKeyExchangeGroup Group) asked = protocol.IsStream ? ("Secp256r1:65", TlsKeyExchangeGroup.Secp256r1) : ("X25519MLKEM768:1216", TlsKeyExchangeGroup.X25519MLKEM768);

		Attempt first = Connect(protocol, clientConfiguration, serverConfiguration);
		Attempt second = Connect(protocol, clientConfiguration, serverConfiguration);

		// 9846-4.3.7-4: a client "MAY use the information learned from a successfully completed handshake to change what groups they use in their "key_share" extension in subsequent connections".
		// In DTLS the hybrid share takes the first ClientHello over one datagram, and supported_groups keeps the configured list.
		await Assert.That((first.KeyShares, first.Retried, first.Group)).IsEqualTo((ConfiguredKeyShares(protocol), true, asked.Group));
		await Assert.That((second.KeyShares, second.Retried, second.Group)).IsEqualTo((asked.KeyShares, false, asked.Group));
		await Assert.That(second.SupportedGroups).IsEqualTo(first.SupportedGroups);
		await Assert.That(second.FirstFlightDatagrams).IsEqualTo(protocol.IsStream ? 1 : 2);
	}

	[Test]
	[Covers("9846-4.3.7-4")]
	[Arguments(null, "X25519:32")]
	[Arguments("localhost", "X25519MLKEM768:1216")]
	public async Task GroupOfAServerWithoutAName_IsNotRemembered(string? targetHost, string expected)
	{
		// Without a name every server would share one entry, as tickets would (RFC 9846, Appendix C.4); the caller pins the server's certificate in place of the name check.
		DtlsClientOptions clientOptions = ClientOptions(DtlsProtocols.Dtls13);
		clientOptions.TargetHost = targetHost;
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(clientOptions);
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(ServerOptionsWithoutCookies());
		CertificateValidationResult pinned = TestValidators.TrustItself(TestCredentials.Decode(Cert));

		Connect(clientContext, serverContext, pinned);
		Attempt second = Connect(clientContext, serverContext, pinned);

		await Assert.That(second.KeyShares).IsEqualTo(expected);
	}

	[Test]
	[Covers("9846-4.3.7-4")]
	public async Task ServerPreferenceOutsideTheClientGroups_IsNotRemembered()
	{
		// The server prefers SecP384r1MLKEM1024, which the client does not list, so it asks for X25519MLKEM768 and lists its groups in EncryptedExtensions (RFC 9846, Section 4.3.7).
		DtlsClientOptions clientOptions = ClientOptions(DtlsProtocols.Dtls13);
		clientOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.X25519MLKEM768, TlsKeyExchangeGroup.X25519];
		DtlsServerOptions serverOptions = ServerOptionsWithoutCookies();
		serverOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.SecP384r1MLKEM1024, TlsKeyExchangeGroup.X25519MLKEM768, TlsKeyExchangeGroup.X25519];
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(clientOptions);
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(serverOptions);

		Attempt first = Connect(clientContext, serverContext);
		Attempt second = Connect(clientContext, serverContext);

		// A share for SecP384r1MLKEM1024 would be for a group outside supported_groups, which the server refuses (RFC 9846, Section 4.3.8).
		await Assert.That(first.ServerGroups).IsEqualTo("SecP384r1MLKEM1024,X25519MLKEM768,X25519");
		await Assert.That((second.KeyShares, second.Retried)).IsEqualTo(("X25519MLKEM768:1216", false));
	}

	[Test]
	[Covers("9846-4.3.7-3")]
	[Arguments(TestProtocol.Tls13, true)]
	[Arguments(TestProtocol.Tls13, false)]
	[Arguments(TestProtocol.Dtls13, true)]
	[Arguments(TestProtocol.Dtls13, false)]
	public async Task GroupsInEncryptedExtensions_CountOnlyOnceTheHandshakeCompletes(TestProtocol protocol, bool completes)
	{
		// The server takes the client's X25519 share without a retry and says it prefers SecP256r1MLKEM768, as RFC 9846, Section 4.3.7 lets it.
		using TlsConfigurationBase clientConfiguration = ProtocolPeers.CreateClientConfiguration(protocol, ClientOptions(protocol));
		DtlsServerOptions serverOptions = WithCookie(protocol, ServerOptions(), cookieRequired: false);
		serverOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.X25519, TlsKeyExchangeGroup.SecP256r1MLKEM768];
		using TlsConfigurationBase serverConfiguration = ProtocolPeers.CreateServerConfiguration(protocol, serverOptions);
		Extension preference = new(ExtensionType.SupportedGroups, ExtensionCodec.WriteUInt16List([(ushort)TlsKeyExchangeGroup.SecP256r1MLKEM768, (ushort)TlsKeyExchangeGroup.X25519]));

		TlsAlertDescription? refusal = Refusal(() => Connect(protocol, clientConfiguration, serverConfiguration, completes ? null : CertificateValidationResult.Invalid(CertificateValidationError.Unspecified), serverFilter: (type, body) => type is HandshakeType.EncryptedExtensions ? HandshakeEdits.EncodeExtensions([.. Extension.ParseList(body.AsSpan(2)), preference]) : body));
		Attempt second = Connect(protocol, clientConfiguration, serverConfiguration);

		// 9846-4.3.7-3: "Clients MUST NOT act upon any information found in "supported_groups" prior to successful completion of the handshake"; a handshake that fails at the server's certificate, after EncryptedExtensions, leaves the next key share as configured.
		await Assert.That(refusal).IsEqualTo(completes ? null : TlsAlertDescription.CertificateUnknown);
		await Assert.That(second.KeyShares).IsEqualTo(completes ? "SecP256r1MLKEM768:1249" : ConfiguredKeyShares(protocol));
	}

	[Test]
	[Covers("9846-4.3.7-4")]
	public async Task LaterChoiceOfTheServer_ReplacesTheRememberedGroup()
	{
		// The second server has the same name but supports X25519 alone, so it asks for X25519 with a HelloRetryRequest.
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls13);
		using DtlsConfiguration hybridServer = DtlsConfiguration.CreateServer(ServerOptionsWithoutCookies());
		DtlsServerOptions classicalOptions = ServerOptionsWithoutCookies();
		classicalOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.X25519];
		using DtlsConfiguration classicalServer = DtlsConfiguration.CreateServer(classicalOptions);

		Connect(clientContext, hybridServer);
		Attempt moved = Connect(clientContext, classicalServer);
		Attempt settled = Connect(clientContext, classicalServer);

		await Assert.That((moved.KeyShares, moved.Retried)).IsEqualTo(("X25519MLKEM768:1216", true));
		await Assert.That((settled.KeyShares, settled.Retried)).IsEqualTo(("X25519:32", false));
	}

	[Test]
	[Covers("9846-4.3.7-4")]
	public async Task Dtls12Handshake_ForgetsTheRememberedGroup()
	{
		// Negotiating DTLS 1.2 clears the remembered DTLS 1.3 group, so the next ClientHello fits in one datagram.
		using DtlsConfiguration clientContext = ClientContext();
		using DtlsConfiguration hybridServer = DtlsConfiguration.CreateServer(ServerOptionsWithoutCookies());
		using DtlsConfiguration dtls12Server = ServerContext(DtlsProtocols.Dtls12);

		Connect(clientContext, hybridServer);
		Attempt downgraded = Connect(clientContext, dtls12Server);
		Attempt next = Connect(clientContext, hybridServer);

		await Assert.That((downgraded.KeyShares, downgraded.Protocol)).IsEqualTo(("X25519MLKEM768:1216", DtlsProtocols.Dtls12));
		await Assert.That((next.KeyShares, next.Retried)).IsEqualTo(("X25519:32", true));
	}

	[Test]
	[Covers("9846-4.3.7-4")]
	[Arguments(true, "X25519:32")]
	[Arguments(false, "X25519MLKEM768:1216")]
	public async Task HandshakeThatFails_ForgetsTheRememberedGroupOnlyBeforeTheServerAnswers(bool beforeAnswer, string expected)
	{
		// A server that cannot take the larger ClientHello fails before it answers; one with ALPN the client lacks does so too (RFC 7301, Section 3.2).
		// A certificate that the client refuses fails the handshake after the server answered, for a reason the group has no part in; without tickets the client validates the certificate in each handshake.
		DtlsClientOptions clientOptions = ClientOptions(DtlsProtocols.Dtls13);
		clientOptions.ApplicationProtocols = [new SslApplicationProtocol("a")];
		clientOptions.AllowResumption = false;
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(clientOptions);
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(ServerOptionsWithoutCookies());
		DtlsServerOptions alpnOptions = ServerOptionsWithoutCookies();
		alpnOptions.ApplicationProtocols = [new SslApplicationProtocol("b")];
		using DtlsConfiguration alpnServer = DtlsConfiguration.CreateServer(alpnOptions);
		Connect(clientContext, serverContext);

		TlsAlertDescription? refusal = Refusal(() => Connect(clientContext, beforeAnswer ? alpnServer : serverContext, beforeAnswer ? null : CertificateValidationResult.Invalid(CertificateValidationError.Unspecified)));
		Attempt next = Connect(clientContext, serverContext);

		await Assert.That(refusal).IsEqualTo(beforeAnswer ? TlsAlertDescription.NoApplicationProtocol : TlsAlertDescription.CertificateUnknown);
		await Assert.That(next.KeyShares).IsEqualTo(expected);
	}

	[Test]
	[Covers("9846-4.3.7-4")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task RememberKeyExchangeGroupsOff_KeepsTheConfiguredKeyShare(TestProtocol protocol)
	{
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.RememberKeyExchangeGroups = false;
		using TlsConfigurationBase clientConfiguration = ProtocolPeers.CreateClientConfiguration(protocol, clientOptions);
		using TlsConfigurationBase serverConfiguration = ProtocolPeers.CreateServerConfiguration(protocol, RetryingServerOptions(protocol));

		Connect(protocol, clientConfiguration, serverConfiguration);
		Attempt second = Connect(protocol, clientConfiguration, serverConfiguration);

		await Assert.That((second.KeyShares, second.Retried)).IsEqualTo((ConfiguredKeyShares(protocol), true));
	}

	[Test]
	public async Task Cache_HoldsAtMostItsLimitAndDropsTheOldestEntry()
	{
		ServerGroupCache cache = new();
		for (int i = 0; i <= ServerGroupCache.MaxEntries; ++i)
		{
			cache.Set($"server{i}.example", TlsKeyExchangeGroup.X25519MLKEM768);
		}

		await Assert.That(cache.Count).IsEqualTo(ServerGroupCache.MaxEntries);
		await Assert.That(cache.Find("server0.example")).IsNull();
		await Assert.That(cache.Find("SERVER1.example")).IsEqualTo(TlsKeyExchangeGroup.X25519MLKEM768);
		await Assert.That(cache.Find(null)).IsNull();
	}

	[Test]
	public async Task Cache_RemovesAGroupOnlyWhileItIsStillTheRememberedOne()
	{
		ServerGroupCache cache = new();
		cache.Set("a.example", TlsKeyExchangeGroup.X25519MLKEM768);
		cache.Set("a.example", TlsKeyExchangeGroup.X25519);

		// A handshake that started with the hybrid fails after another one remembered X25519, which stays.
		cache.Remove("a.example", TlsKeyExchangeGroup.X25519MLKEM768);
		TlsKeyExchangeGroup? kept = cache.Find("a.example");
		cache.Remove("a.example", TlsKeyExchangeGroup.X25519);

		await Assert.That(kept).IsEqualTo(TlsKeyExchangeGroup.X25519);
		await Assert.That(cache.Find("a.example")).IsNull();
	}

	private DtlsServerOptions ServerOptionsWithoutCookies()
	{
		DtlsServerOptions options = ServerOptions();
		options.CookieRequired = false;
		return options;
	}

	/// <summary>
	/// Options of a server of <paramref name="protocol" /> that answers the configured key shares of the client with a HelloRetryRequest for another group, without the cookie exchange: in DTLS the default one, which asks for X25519MLKEM768; in TLS, whose client sends that hybrid share too, one that prefers secp256r1.
	/// </summary>
	private DtlsServerOptions RetryingServerOptions(TestProtocol protocol)
	{
		DtlsServerOptions options = WithCookie(protocol, ServerOptions(), cookieRequired: false);
		if (protocol.IsStream)
		{
			options.KeyExchangeGroups = [TlsKeyExchangeGroup.Secp256r1, TlsKeyExchangeGroup.X25519MLKEM768, TlsKeyExchangeGroup.X25519];
		}

		return options;
	}

	/// <summary>The key shares of the first ClientHello of a default client of <paramref name="protocol" />, as <see cref="Attempt.KeyShares" /> gives them.</summary>
	private static string ConfiguredKeyShares(TestProtocol protocol)
	{
		return protocol.IsStream ? "X25519MLKEM768:1216,X25519:32" : "X25519:32";
	}

	/// <summary>What one connection's first ClientHello offered and how the handshake went.</summary>
	/// <param name="KeyShares">The key shares of the first ClientHello, each as its group and the length of its key exchange, such as X25519:32.</param>
	/// <param name="SupportedGroups">The supported_groups extension of the first ClientHello in hex, or null without one.</param>
	/// <param name="Retried">Whether the client sent a second ClientHello.</param>
	/// <param name="FirstFlightDatagrams">How many datagrams carry a fragment of the first ClientHello.</param>
	/// <param name="Group">The key exchange group that the client negotiated.</param>
	/// <param name="Protocol">The version that the client negotiated.</param>
	/// <param name="ServerGroups">The groups of the supported_groups extension in the server's EncryptedExtensions, or null without one.</param>
	/// <param name="RetryKeyShares">The key shares of the second ClientHello, or null without a HelloRetryRequest.</param>
	/// <param name="KeySharesRepeated">Whether the second ClientHello carries the key_share of the first, byte for byte.</param>
	internal sealed record Attempt(string KeyShares, string? SupportedGroups, bool Retried, int FirstFlightDatagrams, TlsKeyExchangeGroup? Group, DtlsProtocols Protocol, string? ServerGroups, string? RetryKeyShares, bool KeySharesRepeated);

	/// <summary>
	/// Runs a handshake between new sessions of <paramref name="clientContext" /> and <paramref name="serverContext" />.
	/// <paramref name="validation" /> is the client's certificate validation result; null runs the default validation.
	/// </summary>
	internal static Attempt Connect(DtlsConfiguration clientContext, DtlsConfiguration serverContext, CertificateValidationResult? validation = null, Func<HandshakeType, byte[], byte[]>? serverFilter = null)
	{
		return Connect(TestProtocol.Dtls, clientContext, serverContext, validation, serverFilter);
	}

	/// <summary>Runs a handshake between new engines of configurations of <paramref name="protocol" /> that <see cref="ProtocolPeers" /> made.</summary>
	/// <remarks>
	/// <paramref name="validation" /> is the client's certificate validation result; null runs the default validation.
	/// In TLS, whose first ClientHello goes in one stream, <see cref="Attempt.FirstFlightDatagrams" /> is 1.
	/// </remarks>
	internal static Attempt Connect(TestProtocol protocol, TlsConfigurationBase clientConfiguration, TlsConfigurationBase serverConfiguration, CertificateValidationResult? validation = null, Func<HandshakeType, byte[], byte[]>? serverFilter = null)
	{
		using ProtocolPeers peers = new(protocol, clientConfiguration, serverConfiguration) { ValidationResult = validation };
		TlsEngineBase client = peers.Client;
		TlsEngineBase server = peers.Server;
		List<byte[]> hellos = [];
		client.Core.OutgoingMessageFilter = (type, body) =>
		{
			if (type is HandshakeType.ClientHello)
			{
				hellos.Add(body);
			}

			return body;
		};
		string? serverGroups = null;
		server.Core.OutgoingMessageFilter = (type, body) =>
		{
			body = serverFilter?.Invoke(type, body) ?? body;
			if (type is HandshakeType.EncryptedExtensions && Extension.Find(Extension.ParseList(body.AsSpan(2)), ExtensionType.SupportedGroups) is { } groups)
			{
				serverGroups = string.Join(",", ExtensionCodec.ParseUInt16List(groups).Select(static group => (TlsKeyExchangeGroup)group));
			}

			return body;
		};
		try
		{
			peers.Handshake();
		}
		catch (Exception) when (server.Core.IsFaulted && !client.Core.IsFaulted)
		{
			// The server's alert reaches the client, as it would over the network, and fails it too.
			peers.DeliverTo(client, peers.Drain(server));
			throw;
		}

		ClientHello first = ClientHello.Parse(hellos[0], protocol.IsStream);
		byte[] keyShare = first.FindExtension(ExtensionType.KeyShare) ?? [];
		byte[]? retryKeyShare = hellos.Count > 1 ? ClientHello.Parse(hellos[1], protocol.IsStream).FindExtension(ExtensionType.KeyShare) ?? [] : null;
		return new Attempt(Describe(keyShare), Hex(first.FindExtension(ExtensionType.SupportedGroups)), hellos.Count > 1, protocol.IsStream ? 1 : FirstClientHelloDatagrams(peers.ClientSent), client.Core.KeyExchangeGroup, (DtlsProtocols)client.Core.NegotiatedProtocol, serverGroups,
			retryKeyShare is null ? null : Describe(retryKeyShare), retryKeyShare is not null && keyShare.AsSpan().SequenceEqual(retryKeyShare));

		static string Describe(byte[] keyShare)
		{
			return string.Join(",", ExtensionCodec.ParseClientKeyShares(keyShare).Select(static share => $"{(TlsKeyExchangeGroup)share.Group}:{share.KeyExchange.Length}"));
		}
	}

	/// <summary>The datagrams that carry a fragment of the first ClientHello, message_seq 0 (RFC 9147, Section 5.2).</summary>
	private static int FirstClientHelloDatagrams(List<byte[]> datagrams)
	{
		return datagrams.Count(static datagram =>
		{
			ReadOnlySpan<byte> rest = datagram;
			while (RecordFramer.TryRead(rest, 0, out RawRecord record) && record.IsPlaintextHandshake)
			{
				BufferReader reader = new(record.Payload);
				if (HandshakeMessage.ReadHeader(ref reader) is { Type: HandshakeType.ClientHello, Sequence: 0 })
				{
					return true;
				}

				rest = rest.Slice(record.Length);
			}

			return false;
		});
	}
}
