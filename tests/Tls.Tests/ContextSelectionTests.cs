using CryptoBase.X509;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Tls.Engine;
using Tls.Protocol;
using Tls.Tests.Conformance;

namespace Tls.Tests;

/// <summary>
/// Adapters selecting the server context by SNI through the ServerConfigurationSelector of the options, which DtlsTransport and TlsStream call, and through NeedsConfiguration of the engines.
/// </summary>
public class ContextSelectionTests : DtlsTestBase
{
	[Test]
	[Covers("6066-3-9")]
	[Covers("7925-14-1")]
	[Covers("9325-3.7-1")]
	[Covers("9846-9.2-7")]
	[Covers("9846-9.2-18")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	[Arguments(TestProtocol.TlsPipe12)]
	[Arguments(TestProtocol.TlsPipe13)]
	public async Task Selector_PicksTheContextForTheServerName(TestProtocol protocol, CancellationToken cancellationToken)
	{
		using TlsConfigurationBase certificateContext = ProtocolPeers.CreateServerConfiguration(protocol, ServerOptions());
		List<string?> asked = [];
		using TlsConfigurationBase routingContext = ProtocolTransports.CreateRoutingServer(protocol, new DtlsServerOptions(), (clientHello, _) =>
		{
			asked.Add(clientHello.ServerName);
			return ValueTask.FromResult<TlsConfigurationBase?>(clientHello.ServerName is "localhost" ? certificateContext : null);
		});
		using TlsConfigurationBase clientContext = ProtocolPeers.CreateClientConfiguration(protocol, ClientOptions(protocol));

		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, clientContext, routingContext, cancellationToken);

		await Assert.That(asked).IsSequenceEqualTo([(string?)"localhost"]);
		await Assert.That(transports.Client.RemoteCertificate?.Thumbprint).IsEqualTo(Cert.Thumbprint);
		await transports.AssertRoundTripAsync(cancellationToken);
	}

	[Test]
	[Covers("8701-3.2-3")]
	[Covers("9846-4.3.4-1")]
	[Covers("9846-4.5.1.2-5")]
	[MatrixDataSource]
	public async Task Selector_GetsTheListsOfTheClientHello(
		[Matrix(TestProtocol.Tls12, TestProtocol.Tls13, TestProtocol.Dtls12, TestProtocol.Dtls13, TestProtocol.TlsPipe12, TestProtocol.TlsPipe13)] TestProtocol protocol,
		[Matrix] bool all,
		CancellationToken cancellationToken)
	{
		X500DistinguishedName authority = new("CN=Example Root, O=Example");
		// GREASE (RFC 8701) ahead of a list, and a value that nothing defines within it.
		TlsSignatureScheme[] signatureAlgorithms = [(TlsSignatureScheme)0x0A0A, TlsSignatureScheme.RsaPssRsaeSha256, (TlsSignatureScheme)0xFE01, TlsSignatureScheme.EcdsaSecp256r1Sha256];
		TlsSignatureScheme[] certificateSignatureAlgorithms = [(TlsSignatureScheme)0x1A1A, TlsSignatureScheme.EcdsaSecp256r1Sha256, (TlsSignatureScheme)0xFE02, TlsSignatureScheme.RsaPkcs1Sha256];
		TlsKeyExchangeGroup[] groups = [(TlsKeyExchangeGroup)0x2A2A, TlsKeyExchangeGroup.Secp384r1, (TlsKeyExchangeGroup)0xFE03, TlsKeyExchangeGroup.Secp256r1];
		using TlsConfigurationBase certificateContext = ProtocolPeers.CreateServerConfiguration(protocol, ServerOptions());
		TlsClientHelloInfo selected = default;
		using TlsConfigurationBase routingContext = ProtocolTransports.CreateRoutingServer(protocol, new DtlsServerOptions(), (clientHello, _) =>
		{
			selected = clientHello;
			return ValueTask.FromResult<TlsConfigurationBase?>(certificateContext);
		});
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.Secp384r1, TlsKeyExchangeGroup.Secp256r1];
		using TlsConfigurationBase clientContext = ProtocolPeers.CreateClientConfiguration(protocol, clientOptions);
		await using ProtocolTransports transports = new(protocol, clientContext, routingContext);
		List<Extension> lists =
		[
			new(ExtensionType.SignatureAlgorithms, ExtensionCodec.WriteUInt16List(signatureAlgorithms.Select(static scheme => (ushort)scheme))),
			new(ExtensionType.SupportedGroups, ExtensionCodec.WriteUInt16List(groups.Select(static group => (ushort)group)))
		];
		if (all)
		{
			// The two that a client may leave out; this library's client never sends the CAs that it trusts.
			lists.Add(new Extension(ExtensionType.SignatureAlgorithmsCert, ExtensionCodec.WriteUInt16List(certificateSignatureAlgorithms.Select(static scheme => (ushort)scheme))));
			lists.Add(new Extension(ExtensionType.CertificateAuthorities, ExtensionCodec.WriteCertificateAuthorities([authority.RawData])));
		}

		transports.Client.WithCore(core => core.OutgoingMessageFilter = ConformanceHandshake.EditClientHelloExtensions(extensions => [.. extensions.Where(static extension => extension.Type is not ((ushort)ExtensionType.SignatureAlgorithms or (ushort)ExtensionType.SignatureAlgorithmsCert or (ushort)ExtensionType.SupportedGroups)), .. lists], protocol.IsStream));

		await transports.HandshakeAsync(cancellationToken);
		TlsClientHelloInfo afterwards = default;
		transports.Server.WithCore(core => afterwards = core.GetClientHelloInfo());

		// Each list as the client sent it, for a server that selects among configurations by what the client takes, such as one with a chain issued by a listed CA (RFC 9846, Section 4.5.1.2).
		await Assert.That(selected.SignatureAlgorithms ?? []).IsSequenceEqualTo(signatureAlgorithms);
		await Assert.That(selected.CertificateSignatureAlgorithms ?? []).IsSequenceEqualTo(all ? certificateSignatureAlgorithms : []);
		await Assert.That(selected.SupportedGroups ?? []).IsSequenceEqualTo(groups);
		await Assert.That(selected.AcceptableIssuers is [var issuer] ? Convert.ToHexString(issuer.Span) : null).IsEqualTo(all ? Convert.ToHexString(authority.RawData) : null);
		// An absent list is null rather than empty.
		await Assert.That((selected.CertificateSignatureAlgorithms is null, selected.AcceptableIssuers is null)).IsEqualTo((!all, !all));
		// The engine gives the same lists later on.
		await Assert.That(afterwards.SignatureAlgorithms).IsSameReferenceAs(selected.SignatureAlgorithms);
		await Assert.That(afterwards.CertificateSignatureAlgorithms).IsSameReferenceAs(selected.CertificateSignatureAlgorithms);
		await Assert.That(afterwards.SupportedGroups).IsSameReferenceAs(selected.SupportedGroups);
		await transports.AssertRoundTripAsync(cancellationToken);
	}

	[Test]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-12.1-C2")]
	[Arguments(TestProtocol.Tls12, "sent")]
	[Arguments(TestProtocol.Tls13, "none")]
	[Arguments(TestProtocol.Tls13, "sent")]
	[Arguments(TestProtocol.Tls13, "encrypted")]
	[Arguments(TestProtocol.TlsPipe13, "sent")]
	[Arguments(TestProtocol.Dtls12, "sent")]
	[Arguments(TestProtocol.Dtls13, "none")]
	[Arguments(TestProtocol.Dtls13, "sent")]
	[Arguments(TestProtocol.Dtls13, "encrypted")]
	public async Task Selector_GetsTheTrustAnchorIdsOfTheClientHello(TestProtocol protocol, string ids, CancellationToken cancellationToken)
	{
		TrustAnchorId[] requested = [TrustAnchorId.Parse("32473.1"), TrustAnchorId.Parse("32473.2")];
		TlsEncryptedClientHelloKey? key = ids is "encrypted" ? TlsEncryptedClientHelloKey.Generate("public.example", 7) : null;
		DtlsServerOptions routingOptions = new() { EnabledProtocols = protocol.Versions, EncryptedClientHelloKeys = key is null ? null : new TlsEncryptedClientHelloKeyRing([key]) };
		// The client offers 1.3 to a 1.2 server too, so that its ClientHello has trust_anchors, which is for 1.3 alone.
		DtlsClientOptions clientOptions = ClientOptions();
		clientOptions.RequestedTrustAnchorIds = ids is "none" ? null : [.. requested];
		clientOptions.EncryptedClientHelloConfigList = key is null ? null : TlsEncryptedClientHelloKey.CreateConfigList([key]);
		using TlsConfigurationBase selected = ProtocolPeers.CreateServerConfiguration(protocol, ServerOptions(protocol.Versions));
		TlsClientHelloInfo info = default;
		using TlsConfigurationBase routingContext = ProtocolTransports.CreateRoutingServer(protocol, routingOptions, (clientHello, _) =>
		{
			info = clientHello;
			return ValueTask.FromResult<TlsConfigurationBase?>(selected);
		});
		using TlsConfigurationBase clientContext = ProtocolPeers.CreateClientConfiguration(protocol, clientOptions);

		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, clientContext, routingContext, cancellationToken);

		bool expected = ids is not "none" && protocol.Versions is DtlsProtocols.Dtls13;
		await Assert.That(info.GetTrustAnchorIds() is null).IsEqualTo(!expected);
		await Assert.That(info.GetTrustAnchorIds() ?? []).IsSequenceEqualTo(expected ? requested : []);
		if (key is not null)
		{
			// The network sees the ClientHelloOuter, which has none.
			await Assert.That(ClientHello.Parse(info.ClientHelloOuterBytes.Span, protocol.IsStream).FindExtension(ExtensionType.TrustAnchors)).IsNull();
		}
	}

	[Test]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.6-2")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-10.2-C1")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task TrustAnchors_ChooseAmongTheChainsOfTheSelectedConfiguration(TestProtocol protocol)
	{
		// The client names no server, so the service that it gets is that of the first certificate of the selected configuration; the routing one has none.
		using X509Certificate2 first = TestCertificateFactory.CreateEcdsaSelfSigned("CN=a.example", static names => names.AddDnsName("a.example"));
		using X509Certificate2 matching = TestCertificateFactory.CreateEcdsaSelfSigned("CN=Other", static names => names.AddDnsName("a.example"));
		using X509Certificate2 other = TestCertificateFactory.CreateEcdsaSelfSigned("CN=b.example", static names => names.AddDnsName("b.example"));
		(TrustAnchorId id, TrustAnchorId otherId) = (TrustAnchorId.Parse("32473.1"), TrustAnchorId.Parse("32473.2"));
		using TlsConfigurationBase selected = ProtocolPeers.CreateServerConfiguration(protocol, new DtlsServerOptions { ServerCertificateContexts = [TestCredentials.Context(first), TestCredentials.Context(matching, trustAnchorId: id), TestCredentials.Context(other, trustAnchorId: otherId)] });
		DtlsClientOptions clientOptions = new() { EnabledProtocols = protocol.Versions, CertificateValidator = TestValidators.AcceptAny, RequestedTrustAnchorIds = [id, otherId] };
		using ProtocolPeers peers = new(protocol, clientOptions, new DtlsServerOptions()) { SelectedConfiguration = selected };
		List<Extension> answered = ConformanceHandshake.CaptureServerExtensions(peers.Server);

		peers.Handshake();

		await Assert.That(peers.Client.GetRemoteCertificate()?.Thumbprint).IsEqualTo(matching.Thumbprint);
		await Assert.That(Extension.Find(answered, ExtensionType.TrustAnchors) ?? []).IsSequenceEqualTo(ExtensionCodec.WriteTrustAnchorIds([id]));
	}

	[Test]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task GetClientHelloInfo_AfterARetry_DescribesTheLastClientHello(TestProtocol protocol)
	{
		// A HelloRetryRequest in 1.3, for a group that the client sends no key share of, and a HelloVerifyRequest in DTLS 1.2.
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.Secp521r1];
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), serverOptions);
		// Each ClientHello ends its signature_algorithms with a value of its own, 0xFE01 and then 0xFE02, which tells them apart.
		int hellos = 0;
		peers.Client.Core.OutgoingMessageFilter = ConformanceHandshake.EditClientHelloExtensions(extensions =>
		{
			++hellos;
			List<ushort> schemes = ExtensionCodec.ParseUInt16List(Extension.Find(extensions, ExtensionType.SignatureAlgorithms));
			return HandshakeEdits.Replace(extensions, new Extension(ExtensionType.SignatureAlgorithms, ExtensionCodec.WriteUInt16List([.. schemes, (ushort)(0xFE00 + hellos)])));
		}, protocol.IsStream);

		await Assert.That(peers.Server.GetClientHelloInfo).Throws<InvalidOperationException>();
		await Assert.That(peers.Server.PeerAdvertisedSignatureAlgorithms).IsNull();
		peers.Handshake();

		TlsClientHelloInfo info = peers.Server.GetClientHelloInfo();
		await Assert.That(hellos).IsEqualTo(2);
		await Assert.That(info.SignatureAlgorithms?[^1]).IsEqualTo((TlsSignatureScheme)0xFE02);
		await Assert.That(peers.Server.PeerAdvertisedSignatureAlgorithms).IsSameReferenceAs(info.SignatureAlgorithms);
		// A client receives no ClientHello.
		await Assert.That(peers.Client.GetClientHelloInfo).Throws<InvalidOperationException>();
		await AssertRoundTripAsync(peers);

		// The lists stay readable once the engine is disposed, whose methods throw.
		peers.Server.Dispose();
		await Assert.That(peers.Server.PeerAdvertisedSignatureAlgorithms).IsSameReferenceAs(info.SignatureAlgorithms);
		await Assert.That(peers.Server.GetClientHelloInfo).Throws<ObjectDisposedException>();
	}

	[Test]
	[MatrixDataSource]
	public async Task GetClientHelloInfo_AfterAFailedHandshake_TellsWhatTheClientOffered(
		[Matrix(TestProtocol.Tls12, TestProtocol.Tls13, TestProtocol.Dtls12, TestProtocol.Dtls13)] TestProtocol protocol,
		[Matrix("groups", "versions", "legacy_version")] string refused)
	{
		// The server takes none of the client's groups or versions, or the client's legacy_version is 1.0.
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.Secp256r1];
		DtlsServerOptions serverOptions = ServerOptions(refused is "versions" ? AllProtocols & ~protocol.Versions : AllProtocols);
		serverOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.Secp521r1];
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		if (refused is "legacy_version")
		{
			peers.Client.Core.OutgoingMessageFilter = ConformanceHandshake.EditClientHello(hello => HandshakeEdits.With(hello, version: protocol.IsStream ? ProtocolVersion.Tls10 : ProtocolVersion.Dtls10), protocol.IsStream);
		}

		await Assert.That(ConformanceHandshake.Refusal(peers, peers.Server)).IsEqualTo(refused is "groups" ? TlsAlertDescription.HandshakeFailure : TlsAlertDescription.ProtocolVersion);
		TlsClientHelloInfo info = peers.Server.GetClientHelloInfo();

		await Assert.That(info.ServerName).IsEqualTo("localhost");
		await Assert.That(info.SupportedGroups ?? []).IsSequenceEqualTo(clientOptions.KeyExchangeGroups);
		await Assert.That(info.ClientHelloBytes.Length).IsEqualTo(peers.Server.GetClientHelloLength());
	}

	[Test]
	[MatrixDataSource]
	public async Task GetClientHelloInfo_WhenTheLastClientHelloIsMalformed_DescribesNoEarlierOne([Matrix(TestProtocol.Tls13, TestProtocol.Dtls12, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix] bool inAList)
	{
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.Secp521r1];
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), serverOptions);
		List<byte[]> hellos = [];
		peers.Client.Core.OutgoingMessageFilter = (type, body) =>
		{
			if (type is HandshakeType.ClientHello)
			{
				// The first ClientHello names a CA; the second has a signature_algorithms of odd length, or a byte left over at its end.
				body = (hellos.Count, inAList) switch
				{
					(0, _) => Edit([new Extension(ExtensionType.CertificateAuthorities, ExtensionCodec.WriteCertificateAuthorities([Cert.SubjectName.RawData]))], body),
					(_, true) => Edit([new Extension(ExtensionType.SignatureAlgorithms, [0, 1, 4])], body),
					_ => [.. body, 0]
				};
				hellos.Add(body);
			}

			return body;
		};

		await Assert.That(ConformanceHandshake.Refusal(peers, peers.Server)).IsEqualTo(TlsAlertDescription.DecodeError);
		byte[] received = new byte[peers.Server.GetClientHelloLength()];
		peers.Server.TryGetClientHelloBytes(received, out _);

		// The bytes are those of the second, so nothing that the first one said goes with them.
		await Assert.That(received).IsSequenceEqualTo(hellos[1]);
		await Assert.That(peers.Server.GetClientHelloInfo).Throws<InvalidOperationException>();
		await Assert.That(peers.Server.PeerAdvertisedSignatureAlgorithms).IsNull();
		await Assert.That(peers.Server.GetAcceptableIssuers()).IsNull();

		byte[] Edit(List<Extension> replacements, byte[] body)
		{
			return ConformanceHandshake.EditClientHelloExtensions(extensions => [.. extensions.Where(extension => extension.Type != replacements[0].Type), .. replacements], protocol.IsStream)(HandshakeType.ClientHello, body);
		}
	}

	[Test]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.TlsPipe13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ConfigurationWithRawPublicKeysAlone_IsSelected(TestProtocol protocol, CancellationToken cancellationToken)
	{
		using ECDsa serverKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		using TlsConfigurationBase selected = ProtocolPeers.CreateServerConfiguration(protocol, new DtlsServerOptions { ServerRawPublicKeys = [TestCredentials.Key(serverKey)] });
		using TlsConfigurationBase routingContext = ProtocolTransports.CreateRoutingServer(protocol, new DtlsServerOptions(), (_, _) => ValueTask.FromResult<TlsConfigurationBase?>(selected));
		byte[] pinned = serverKey.ExportSubjectPublicKeyInfo();
		DtlsClientOptions clientOptions = new() { EnabledProtocols = protocol.Versions, AcceptedCertificateTypes = [TlsCertificateType.RawPublicKey], RawPublicKeyValidationCallback = (key, _) => key.Encoded.Span.SequenceEqual(pinned) };
		using TlsConfigurationBase clientContext = ProtocolPeers.CreateClientConfiguration(protocol, clientOptions);

		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, clientContext, routingContext, cancellationToken);

		await Assert.That(transports.Client.ConnectionInfo?.RemoteRawPublicKey?.Encoded.ToArray() ?? []).IsSequenceEqualTo(pinned);
		await transports.AssertRoundTripAsync(cancellationToken);
	}

	[Test]
	[MatrixDataSource]
	public async Task OptionsForCertificatesOnAServerWithoutCredentials_AreRefused(
		[Matrix(TestProtocol.Tls, TestProtocol.Dtls)] TestProtocol protocol,
		[Matrix(nameof(TlsOptionsBase.LocalSignatureAlgorithms), nameof(TlsOptionsBase.AcceptedSignatureAlgorithms), nameof(TlsOptionsBase.AcceptedCertificateSignatureAlgorithms), nameof(TlsOptionsBase.LocalCertificateTypes), nameof(TlsOptionsBase.AcceptedCertificateTypes), nameof(TlsServerOptionsBase.ClientCertificateRequired), nameof(TlsServerOptionsBase.ClientCertificateRequested), nameof(TlsServerOptionsBase.ClientCertificateIssuers), nameof(TlsOptionsBase.CertificateValidator), nameof(TlsOptionsBase.RequestedTrustAnchorIds), nameof(TlsOptionsBase.RequestValidatorTrustAnchorIds), nameof(TlsOptionsBase.RawPublicKeyValidationCallback), nameof(TlsOptionsBase.AllowLegacyRsaPkcs1ClientSignatures))] string option,
		[Matrix] bool routes)
	{
		// A server that routes by server name, or one with external PSKs alone, would never apply the option, so that a client that its author expects to be refused gets in.
		DtlsServerOptions withoutCredentials = routes ? new DtlsServerOptions() : PskServerOptions();
		// An empty list names no CA, as none does.
		withoutCredentials.ClientCertificateIssuers = [];
		DtlsServerOptions withCertificate = ServerOptions();
		Create(withoutCredentials, routes).Dispose();
		Set(withoutCredentials);
		Set(withCertificate);

		await Assert.That(() => Create(withoutCredentials, routes)).Throws<ArgumentException>().WithParameterName(option);
		Create(withCertificate, routes: false).Dispose();

		TlsConfigurationBase Create(DtlsServerOptions options, bool routes)
		{
			return routes ? ProtocolTransports.CreateRoutingServer(protocol, options, static (_, _) => ValueTask.FromResult<TlsConfigurationBase?>(null)) : ProtocolPeers.CreateServerConfiguration(protocol, options);
		}

		void Set(DtlsServerOptions options)
		{
			switch (option)
			{
				case nameof(TlsOptionsBase.LocalSignatureAlgorithms):
					options.LocalSignatureAlgorithms = [TlsSignatureScheme.EcdsaSecp256r1Sha256];
					break;
				case nameof(TlsOptionsBase.AcceptedSignatureAlgorithms):
					options.AcceptedSignatureAlgorithms = [TlsSignatureScheme.EcdsaSecp256r1Sha256];
					break;
				case nameof(TlsOptionsBase.AcceptedCertificateSignatureAlgorithms):
					// An empty list has a meaning of its own, so it counts as set.
					options.AcceptedCertificateSignatureAlgorithms = [];
					break;
				case nameof(TlsOptionsBase.LocalCertificateTypes):
					options.LocalCertificateTypes = [TlsCertificateType.X509];
					break;
				case nameof(TlsOptionsBase.AcceptedCertificateTypes):
					options.AcceptedCertificateTypes = [TlsCertificateType.X509];
					break;
				case nameof(TlsServerOptionsBase.ClientCertificateRequired):
					options.ClientCertificateRequired = true;
					break;
				case nameof(TlsServerOptionsBase.ClientCertificateRequested):
					options.ClientCertificateRequested = true;
					break;
				case nameof(TlsServerOptionsBase.ClientCertificateIssuers):
					options.ClientCertificateIssuers = [Cert.IssuerName.RawData];
					break;
				case nameof(TlsOptionsBase.CertificateValidator):
					options.CertificateValidator = FixtureTrust;
					break;
				case nameof(TlsOptionsBase.RequestedTrustAnchorIds):
					// An empty list has a meaning of its own, so it counts as set.
					options.RequestedTrustAnchorIds = [];
					break;
				case nameof(TlsOptionsBase.RequestValidatorTrustAnchorIds):
					options.RequestValidatorTrustAnchorIds = true;
					break;
				case nameof(TlsOptionsBase.RawPublicKeyValidationCallback):
					options.RawPublicKeyValidationCallback = static (_, _) => false;
					break;
				default:
					options.AllowLegacyRsaPkcs1ClientSignatures = true;
					break;
			}
		}
	}

	[Test]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	[Arguments(TestProtocol.TlsPipe12)]
	[Arguments(TestProtocol.TlsPipe13)]
	public async Task Selector_GetsTheWholeClientHello_WhichTheServersTransportGivesOnceTheHandshakeCompleted(TestProtocol protocol, CancellationToken cancellationToken)
	{
		using TlsConfigurationBase certificateContext = ProtocolPeers.CreateServerConfiguration(protocol, ServerOptions());
		ReadOnlyMemory<byte> selected = default;
		using TlsConfigurationBase routingContext = ProtocolTransports.CreateRoutingServer(protocol, new DtlsServerOptions(), (clientHello, _) =>
		{
			// The memory itself, as an application that fingerprints its clients may keep it past the call.
			selected = clientHello.ClientHelloBytes;
			return ValueTask.FromResult<TlsConfigurationBase?>(certificateContext);
		});
		using TlsConfigurationBase clientContext = ProtocolPeers.CreateClientConfiguration(protocol, ClientOptions(protocol));
		await using ProtocolTransports transports = new(protocol, clientContext, routingContext);
		byte[] sent = [];
		// The last ClientHello that the client sends is the one that the handshake goes on with, after a HelloVerifyRequest or a HelloRetryRequest included.
		transports.Client.WithCore(core => core.OutgoingMessageFilter = (type, body) => type is HandshakeType.ClientHello ? sent = body : body);

		await transports.HandshakeAsync(cancellationToken);
		ReadOnlyMemory<byte> received = transports.Server.ClientHello;
		int clientLength = transports.Client.ClientHello.Length;
		await transports.DisposeAsync();

		// The memory of the selector and of the connection info is the engine's, which outlives the call and the connection unchanged; a client receives no ClientHello.
		await Assert.That(selected).IsSequenceEqualTo(sent);
		await Assert.That(received).IsSequenceEqualTo(sent);
		await Assert.That(transports.Server.ClientHello).IsSequenceEqualTo(sent);
		await Assert.That(clientLength).IsEqualTo(0);
	}

	[Test]
	[Covers("6066-1.1-3")]
	[Covers("6066-3-12")]
	[Covers("7301-3.2-1")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task Resumption_FollowsTheContextForTheServerName(TestProtocol protocol)
	{
		DtlsServerOptions selectedOptions = ServerOptions();
		selectedOptions.ApplicationProtocols = [new SslApplicationProtocol("b")];
		using TlsConfigurationBase selected = ProtocolPeers.CreateServerConfiguration(protocol, selectedOptions);
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.ApplicationProtocols = [new SslApplicationProtocol("a"), new SslApplicationProtocol("b")];
		// A routing context without a certificate, which asks for the context of the name at NeedsConfiguration.
		using ProtocolEndpoints endpoints = new(protocol, clientOptions, new DtlsServerOptions());
		using (ProtocolPeers first = new(protocol, endpoints.ClientConfiguration, endpoints.ServerConfiguration) { SelectedConfiguration = selected })
		{
			first.Handshake();
		}

		using ProtocolPeers peers = new(protocol, endpoints.ClientConfiguration, endpoints.ServerConfiguration) { SelectedConfiguration = selected };
		peers.Handshake();

		// RFC 6066, Section 3, and RFC 7301, Section 3.1: the resumption negotiates ALPN anew, under the policy of the context for the name.
		await Assert.That(peers.Client.IsResumed).IsTrue();
		await Assert.That(peers.Client.NegotiatedApplicationProtocol.ToString()).IsEqualTo("b");
	}

	[Test]
	[Arguments(TestProtocol.Tls12, false)]
	[Arguments(TestProtocol.Tls12, true)]
	[Arguments(TestProtocol.Tls13, false)]
	[Arguments(TestProtocol.Dtls12, false)]
	[Arguments(TestProtocol.Dtls12, true)]
	[Arguments(TestProtocol.Dtls13, false)]
	public async Task SessionOfAnotherSelectedContext_IsNotResumed_SoItsClientCertificateIsValidatedAgain(TestProtocol protocol, bool bySessionId)
	{
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		using X509Certificate2 otherRoot = TestCertificateFactory.CreateEcdsaSelfSigned();
		// The selector may pick either by the ALPN of the ClientHello, say: one context takes any client certificate, the other one under its root.
		DtlsServerOptions permissiveOptions = ServerOptions();
		permissiveOptions.ClientCertificateRequested = true;
		permissiveOptions.CertificateValidator = TestValidators.AcceptAny;
		permissiveOptions.ResumptionScope = "any-certificate"u8.ToArray();
		using TlsConfigurationBase permissive = ProtocolPeers.CreateServerConfiguration(protocol, permissiveOptions);
		DtlsServerOptions strictOptions = ServerOptions();
		strictOptions.ClientCertificateRequired = true;
		strictOptions.CertificateValidator = Trusting(otherRoot);
		strictOptions.ResumptionScope = "other-root"u8.ToArray();
		using TlsConfigurationBase strict = ProtocolPeers.CreateServerConfiguration(protocol, strictOptions);
		// A routing context without a certificate; without tickets, a 1.2 session resumes by session ID from its cache.
		using ProtocolEndpoints endpoints = new(protocol, ClientOptionsWithCertificate(clientCertificate, protocol), new DtlsServerOptions { TicketsPerHandshake = bySessionId ? 0 : 2 });
		using (ProtocolPeers first = new(protocol, endpoints.ClientConfiguration, endpoints.ServerConfiguration) { SelectedConfiguration = permissive })
		{
			first.Handshake();
		}

		using ProtocolPeers second = new(protocol, endpoints.ClientConfiguration, endpoints.ServerConfiguration) { SelectedConfiguration = strict };
		TlsAlertDescription? alert = ConformanceHandshake.Refusal(second, second.Server);

		// The strict context never saw the certificate that the permissive one took, so the session must not resume under it, whatever the routing context sealed it with: its full handshake refuses the certificate.
		await Assert.That(second.Server.IsResumed).IsFalse();
		await Assert.That(alert).IsNotNull();
	}

	[Test]
	[Arguments(TestProtocol.Tls12, false)]
	[Arguments(TestProtocol.Tls12, true)]
	[Arguments(TestProtocol.Tls13, false)]
	[Arguments(TestProtocol.Dtls12, false)]
	[Arguments(TestProtocol.Dtls12, true)]
	[Arguments(TestProtocol.Dtls13, false)]
	public async Task SessionOfAnotherSelectedContext_ResumesUnderTheSameResumptionScope(TestProtocol protocol, bool bySessionId)
	{
		// Two contexts alike, as two servers of a cluster have, which name the same scope.
		DtlsServerOptions selectedOptions = ServerOptions();
		selectedOptions.ResumptionScope = "tests-v1"u8.ToArray();
		using TlsConfigurationBase issuing = ProtocolPeers.CreateServerConfiguration(protocol, selectedOptions);
		using TlsConfigurationBase resuming = ProtocolPeers.CreateServerConfiguration(protocol, selectedOptions);
		using ProtocolEndpoints endpoints = new(protocol, ClientOptions(protocol), new DtlsServerOptions { TicketsPerHandshake = bySessionId ? 0 : 2 });
		using (ProtocolPeers first = new(protocol, endpoints.ClientConfiguration, endpoints.ServerConfiguration) { SelectedConfiguration = issuing })
		{
			first.Handshake();
		}

		using ProtocolPeers second = new(protocol, endpoints.ClientConfiguration, endpoints.ServerConfiguration) { SelectedConfiguration = resuming };
		second.Handshake();

		await Assert.That(second.Server.IsResumed).IsTrue();
	}

	[Test]
	public async Task Dtls13TicketOfAnotherHash_TakesTheSuiteTheRoutingContextPrefers()
	{
		// The routing context prefers SHA-384, and the context for the server name orders the SHA-256 suites the other way round.
		// No cookie, and X25519 everywhere, so that no HelloRetryRequest fixes the suite before the ticket is looked at.
		using DtlsConfiguration routingContext = DtlsConfiguration.CreateServer(new DtlsServerOptions
		{
			CipherSuites = [TlsCipherSuite.TLS_AES_256_GCM_SHA384, TlsCipherSuite.TLS_AES_128_GCM_SHA256, TlsCipherSuite.TLS_CHACHA20_POLY1305_SHA256],
			KeyExchangeGroups = [TlsKeyExchangeGroup.X25519],
			CookieRequired = false
		});
		DtlsServerOptions selectedOptions = ServerOptions();
		selectedOptions.CipherSuites = [TlsCipherSuite.TLS_CHACHA20_POLY1305_SHA256, TlsCipherSuite.TLS_AES_128_GCM_SHA256, TlsCipherSuite.TLS_AES_256_GCM_SHA384];
		using DtlsConfiguration selected = DtlsConfiguration.CreateServer(selectedOptions);
		DtlsClientOptions firstOptions = ClientOptions(DtlsProtocols.Dtls13);
		firstOptions.CipherSuites = [TlsCipherSuite.TLS_AES_128_GCM_SHA256];
		firstOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.X25519];
		using DtlsConfiguration firstClientContext = DtlsConfiguration.CreateClient(firstOptions);
		DtlsClientOptions clientOptions = ClientOptions(DtlsProtocols.Dtls13);
		clientOptions.CipherSuites = [TlsCipherSuite.TLS_AES_256_GCM_SHA384, TlsCipherSuite.TLS_AES_128_GCM_SHA256, TlsCipherSuite.TLS_CHACHA20_POLY1305_SHA256];
		clientOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.X25519];
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(clientOptions);
		using (DtlsEngine firstClient = new(firstClientContext))
		using (DtlsEngine firstServer = new(routingContext))
		{
			new SessionPump(firstClient, firstServer) { SelectedConfiguration = selected }.Handshake();
		}

		// The ticket, issued under TLS_AES_128_GCM_SHA256, goes to a client that offers TLS_AES_256_GCM_SHA384 too, which the routing context picks.
		MoveTicket(firstClientContext, clientContext, "localhost");
		using DtlsEngine client = new(clientContext);
		using DtlsEngine server = new(routingContext);
		new SessionPump(client, server) { SelectedConfiguration = selected }.Handshake();

		// The SHA-256 suite that replaces it is the routing context's first, not the selected context's: the ServerHello goes in the clear, and behind an Encrypted Client Hello the selected context's order would tell which one the inner server name selected.
		await Assert.That(client.IsResumed).IsTrue();
		await Assert.That(client.NegotiatedCipherSuite).IsEqualTo(TlsCipherSuite.TLS_AES_128_GCM_SHA256);
	}

	/// <summary>Moves a ticket that <paramref name="from" /> holds for <paramref name="serverName" /> to the cache of <paramref name="to" />.</summary>
	private static void MoveTicket(DtlsConfiguration from, DtlsConfiguration to, string serverName)
	{
		ContextSettings source = from.AcquireSettings();
		ContextSettings target = to.AcquireSettings();
		try
		{
			ClientTicket ticket = source.ClientTickets?.Take(serverName, DateTimeOffset.UtcNow) ?? throw new InvalidOperationException("No ticket.");
			(target.ClientTickets ?? throw new InvalidOperationException("No ticket cache.")).Add(serverName, ticket, TimeProvider.System);
		}
		finally
		{
			target.Release();
			source.Release();
		}
	}

	[Test]
	[Arguments(TestProtocol.Tls12, "version", "(D)TLS 1.2,")]
	[Arguments(TestProtocol.Dtls12, "version", "(D)TLS 1.2,")]
	[Arguments(TestProtocol.Tls13, "version", "(D)TLS 1.3 with TLS_AES_128_GCM_SHA256 and X25519,")]
	[Arguments(TestProtocol.Dtls13, "version", "(D)TLS 1.3 with TLS_AES_128_GCM_SHA256 and X25519,")]
	[Arguments(TestProtocol.Tls13, "suite", "(D)TLS 1.3 with TLS_AES_128_GCM_SHA256 and X25519,")]
	[Arguments(TestProtocol.Dtls13, "suite", "(D)TLS 1.3 with TLS_AES_128_GCM_SHA256 and X25519,")]
	[Arguments(TestProtocol.Tls13, "group", "(D)TLS 1.3 with TLS_AES_128_GCM_SHA256 and X25519,")]
	[Arguments(TestProtocol.Dtls13, "group", "(D)TLS 1.3 with TLS_AES_128_GCM_SHA256 and X25519,")]
	[Arguments(TestProtocol.Tls13, "RFC 8998 suite", "(D)TLS 1.3 with TLS_SM4_GCM_SM3 and CurveSM2,")]
	public async Task WhatTheRoutingContextNegotiated_AndTheSelectedOneDoesNotEnable_IsRefused(TestProtocol protocol, string missing, string named)
	{
		bool shangMi = missing is "RFC 8998 suite";
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.CipherSuites = shangMi ? [TlsCipherSuites.TLS_SM4_GCM_SM3] : null;
		clientOptions.KeyExchangeGroups = shangMi ? null : [TlsKeyExchangeGroup.X25519];
		DtlsServerOptions selectedOptions = ServerOptions();
		switch (missing)
		{
			case "version":
				selectedOptions.EnabledProtocols = AllProtocols & ~protocol.Versions;
				break;
			case "suite":
				selectedOptions.CipherSuites = [TlsCipherSuite.TLS_AES_256_GCM_SHA384];
				break;
			case "group":
				selectedOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.Secp256r1];
				break;
		}

		using TlsConfigurationBase clientContext = ProtocolPeers.CreateClientConfiguration(protocol, clientOptions);
		using TlsConfigurationBase routingContext = ProtocolPeers.CreateServerConfiguration(protocol, new DtlsServerOptions { CipherSuites = clientOptions.CipherSuites });
		using TlsConfigurationBase selected = ProtocolPeers.CreateServerConfiguration(protocol, selectedOptions);
		using ProtocolPeers peers = new(protocol, clientContext, routingContext) { SelectedConfiguration = selected };

		await Assert.That(ConformanceHandshake.Refusal(peers, peers.Server)).IsEqualTo(TlsAlertDescription.HandshakeFailure);
		// The error names what the context for the server name lacks, as neither the client nor that context tells it.
		await Assert.That(peers.Server.Core.Failure?.Message ?? "").Contains($"The configuration for the server name does not enable {named}");
	}

	[Test]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task CertificateSuiteThatTheSelectedContextAloneEnables_IsNegotiated(TestProtocol protocol)
	{
		// The suite that RFC 7925, Section 4.4 has constrained devices implement, and that no default enables.
		const TlsCipherSuite suite = TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8;
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.CipherSuites = [suite];
		DtlsServerOptions selectedOptions = ServerOptions();
		selectedOptions.CipherSuites = [suite];
		using TlsConfigurationBase clientContext = ProtocolPeers.CreateClientConfiguration(protocol, clientOptions);
		using TlsConfigurationBase routingContext = ProtocolPeers.CreateServerConfiguration(protocol, new DtlsServerOptions());
		using TlsConfigurationBase selected = ProtocolPeers.CreateServerConfiguration(protocol, selectedOptions);
		using ProtocolPeers peers = new(protocol, clientContext, routingContext) { SelectedConfiguration = selected };

		peers.Handshake();

		await Assert.That(peers.Server.NegotiatedCipherSuite).IsEqualTo(suite);
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("6066-3-4")]
	[Covers("6066-3-5")]
	[Covers("9325-3.7-2")]
	[Covers("9325-3.7-3")]
	[Covers("9325-3.7-4")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	[Arguments(TestProtocol.TlsPipe12)]
	[Arguments(TestProtocol.TlsPipe13)]
	public async Task SelectorWithoutAContext_RefusesWithUnrecognizedName(TestProtocol protocol, CancellationToken cancellationToken)
	{
		using TlsConfigurationBase routingContext = ProtocolTransports.CreateRoutingServer(protocol, new DtlsServerOptions(), static (_, _) => ValueTask.FromResult<TlsConfigurationBase?>(null));
		using TlsConfigurationBase clientContext = ProtocolPeers.CreateClientConfiguration(protocol, ClientOptions(protocol));
		await using ProtocolTransports transports = new(protocol, clientContext, routingContext);

		(Exception? clientError, Exception? serverError) = await transports.TryHandshakeAsync(cancellationToken);

		await Assert.That(serverError).IsAssignableTo<TlsException>();
		await Assert.That(clientError).IsAssignableTo<TlsException>();
		await Assert.That((clientError as TlsException)?.Alert).IsEqualTo(TlsAlertDescription.UnrecognizedName);
	}

	[Test]
	[Covers("6066-9-1")]
	[Covers("9325-3.7-3")]
	[Covers("9846-4.5.1.2-7")]
	[Covers("9846-9.2-19")]
	[Covers("9846-9.2-20")]
	[Arguments(TestProtocol.Tls12, TlsAlertDescription.HandshakeFailure)]
	[Arguments(TestProtocol.Tls13, TlsAlertDescription.MissingExtension)]
	[Arguments(TestProtocol.Dtls12, TlsAlertDescription.HandshakeFailure)]
	[Arguments(TestProtocol.Dtls13, TlsAlertDescription.MissingExtension)]
	[Arguments(TestProtocol.TlsPipe12, TlsAlertDescription.HandshakeFailure)]
	[Arguments(TestProtocol.TlsPipe13, TlsAlertDescription.MissingExtension)]
	public async Task SelectorWithoutAContext_RefusesAClientWithoutServerName(TestProtocol protocol, TlsAlertDescription expected)
	{
		// An IP address goes without server_name (RFC 6066, Section 3).
		DtlsClientOptions options = ClientOptions(protocol);
		options.TargetHost = "127.0.0.1";
		using TlsConfigurationBase clientContext = ProtocolPeers.CreateClientConfiguration(protocol, options);
		using TlsConfigurationBase routingContext = ProtocolTransports.CreateRoutingServer(protocol, new DtlsServerOptions(), static (_, _) => ValueTask.FromResult<TlsConfigurationBase?>(null));
		using ProtocolPeers peers = new(protocol, clientContext, routingContext);

		// RFC 9846, Section 9.2: a server that needs server_name refuses a ClientHello without one with missing_extension, an alert that TLS 1.3 introduced; RFC 6066 names none for 1.2, which refuses with handshake_failure (RFC 5246, Section 7.2.2).
		TlsException? failure = await Assert.That(peers.Handshake).Throws<TlsException>();
		await Assert.That(failure?.Alert).IsEqualTo(expected);
	}

	[Test]
	[Covers("9846-6.2-2")]
	[Arguments(TestProtocol.Tls12, true)]
	[Arguments(TestProtocol.Tls13, true)]
	[Arguments(TestProtocol.Dtls12, true)]
	[Arguments(TestProtocol.Dtls13, true)]
	[Arguments(TestProtocol.TlsPipe12, true)]
	[Arguments(TestProtocol.TlsPipe13, true)]
	[Arguments(TestProtocol.Tls13, false)]
	[Arguments(TestProtocol.Dtls12, false)]
	[Arguments(TestProtocol.Dtls13, false)]
	[Arguments(TestProtocol.TlsPipe13, false)]
	public async Task SelectorThatReturnsAnUnusableConfiguration_FailsBothSidesWithInternalError(TestProtocol protocol, bool disposed, CancellationToken cancellationToken)
	{
		// A server configuration with a certificate that its owner disposed, as one that a rotation replaced; or a configuration of the client's.
		TlsConfigurationBase selected = disposed ? ProtocolPeers.CreateServerConfiguration(protocol, ServerOptions()) : ProtocolPeers.CreateClientConfiguration(protocol, ClientOptions(protocol));
		if (disposed)
		{
			selected.Dispose();
		}

		using (selected)
		{
			using TlsConfigurationBase routingContext = ProtocolTransports.CreateRoutingServer(protocol, new DtlsServerOptions(), (_, _) => ValueTask.FromResult<TlsConfigurationBase?>(selected));
			using TlsConfigurationBase clientContext = ProtocolPeers.CreateClientConfiguration(protocol, ClientOptions(protocol));
			await using ProtocolTransports transports = new(protocol, clientContext, routingContext, ProtocolTransports.StillClock(protocol));

			(Exception? clientError, Exception? serverError) = await transports.TryHandshakeAsync(cancellationToken);

			// An unusable application configuration triggers internal_error (RFC 9846, Section 6.2).
			// The server caller receives TlsException.
			// Exposing ObjectDisposedException here could cause an accept loop to mistake the failure for listener shutdown.
			await Assert.That((serverError as TlsException)?.Error).IsEqualTo(TlsError.InternalError);
			await Assert.That(serverError?.Message).Contains("ServerConfigurationSelector");
			await Assert.That(serverError?.InnerException?.GetType()).IsEqualTo(disposed ? typeof(ObjectDisposedException) : typeof(ArgumentException));
			await Assert.That((clientError as TlsException)?.Alert).IsEqualTo(TlsAlertDescription.InternalError);
		}
	}

	[Test]
	[Covers("9846-4.3.4-1")]
	[Arguments(TestProtocol.Tls12, true)]
	[Arguments(TestProtocol.Tls12, false)]
	[Arguments(TestProtocol.Tls13, true)]
	[Arguments(TestProtocol.Tls13, false)]
	[Arguments(TestProtocol.Dtls12, true)]
	[Arguments(TestProtocol.Dtls12, false)]
	[Arguments(TestProtocol.Dtls13, true)]
	[Arguments(TestProtocol.Dtls13, false)]
	public async Task AcceptableIssuersOfAServer_AreThoseOfTheClientHelloFromNeedsConfigurationOn_WithoutACopyForEachCall(TestProtocol protocol, bool listed)
	{
		X500DistinguishedName first = new("CN=Example Root, O=Example");
		X500DistinguishedName second = new("CN=Other Root, O=Example");
		byte[][] expected = listed ? [first.RawData, second.RawData] : [];
		using TlsConfigurationBase selected = ProtocolPeers.CreateServerConfiguration(protocol, ServerOptions());
		ReadOnlyMemory<byte>[]? atSelection = [];
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), new DtlsServerOptions())
		{
			SelectConfiguration = server =>
			{
				atSelection = server.GetAcceptableIssuers()?.ToArray();
				return selected;
			}
		};
		if (listed)
		{
			// The client lists the CAs it trusts in certificate_authorities, which this library's client does not send itself.
			Extension authorities = new(ExtensionType.CertificateAuthorities, ExtensionCodec.WriteCertificateAuthorities([first.RawData, second.RawData]));
			peers.Client.Core.OutgoingMessageFilter = ConformanceHandshake.EditClientHelloExtensions(extensions => [.. extensions, authorities], protocol.IsStream);
		}

		await Assert.That(peers.Server.GetAcceptableIssuers()).IsNull();
		peers.Handshake();

		await AssertIssuerNamesAsync(atSelection, expected);
		await AssertStableIssuersAsync(peers.Server, expected);
	}

	[Test]
	[Covers("9846-4.3.4-1")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.TlsPipe12)]
	[Arguments(TestProtocol.TlsPipe13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task AcceptableIssuersOfAServerTransport_AreThoseOfTheClientHello_AndStayOnceItIsDisposed(TestProtocol protocol, CancellationToken cancellationToken)
	{
		X500DistinguishedName first = new("CN=Example Root, O=Example");
		X500DistinguishedName second = new("CN=Other Root, O=Example");
		await using ProtocolTransports transports = new(protocol, ClientOptions(protocol), ServerOptions());
		// The client lists the CAs it trusts in certificate_authorities, which this library's client does not send itself.
		Extension authorities = new(ExtensionType.CertificateAuthorities, ExtensionCodec.WriteCertificateAuthorities([first.RawData, second.RawData]));
		transports.Client.WithCore(core => core.OutgoingMessageFilter = ConformanceHandshake.EditClientHelloExtensions(extensions => [.. extensions, authorities], protocol.IsStream));
		await Assert.That(transports.Server.AcceptableIssuers).IsNull();
		await transports.HandshakeAsync(cancellationToken);
		IReadOnlyList<ReadOnlyMemory<byte>>? issuers = transports.Server.AcceptableIssuers;
		bool same = ReferenceEquals(transports.Server.AcceptableIssuers, issuers);
		await Assert.That(transports.Client.AcceptableIssuers).IsNull();
		await transports.Server.DisposeAsync();

		// RFC 9846, Section 4.3.4: the transport gives the names of the ClientHello as the engine does, the same list on each call, which stays as it was, its names included, once the transport is disposed; the client, which the server asked for no certificate, has none.
		await AssertIssuerNamesAsync(issuers, first.RawData, second.RawData);
		await Assert.That(same).IsTrue();
		await Assert.That(transports.Server.AcceptableIssuers).IsSameReferenceAs(issuers);
	}

	[Test]
	[Covers("9846-4.3.11-6")]
	[Covers("9846-4.3.11-7")]
	[Arguments(TestProtocol.Tls13, "stranger", true)]
	[Arguments(TestProtocol.Tls13, "device-1", false)]
	[Arguments(TestProtocol.Dtls13, "stranger", true)]
	[Arguments(TestProtocol.Dtls13, "device-1", false)]
	[Arguments(TestProtocol.TlsPipe13, "stranger", true)]
	[Arguments(TestProtocol.TlsPipe13, "device-1", false)]
	public async Task SelectorBesideAPskKeyResolver_ServesAnUnknownIdentityWithACertificateHandshake(TestProtocol protocol, string identity, bool certificate, CancellationToken cancellationToken)
	{
		using TlsConfigurationBase certificateContext = ProtocolPeers.CreateServerConfiguration(protocol, ServerOptions());
		int asked = 0;
		using TlsConfigurationBase routingContext = ProtocolTransports.CreateRoutingServer(protocol, PskServerOptions(), (_, _) =>
		{
			Interlocked.Increment(ref asked);
			return ValueTask.FromResult<TlsConfigurationBase?>(certificateContext);
		});
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.PskIdentity = Encoding.ASCII.GetBytes(identity);
		clientOptions.PskKey = PskKey;
		using TlsConfigurationBase clientContext = ProtocolPeers.CreateClientConfiguration(protocol, clientOptions);

		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, clientContext, routingContext, cancellationToken);

		// RFC 9846, Section 4.3.11: an unknown PSK is ignored, and the server performs a certificate handshake, here through the context the selector returns, as for a client that offers no PSK.
		// A known one still authenticates the handshake without the selector.
		await Assert.That(asked).IsEqualTo(certificate ? 1 : 0);
		await Assert.That(transports.Client.RemoteCertificate?.Thumbprint).IsEqualTo(certificate ? Cert.Thumbprint : null);
		await transports.AssertRoundTripAsync(cancellationToken);
	}

	[Test]
	[Covers("9846-4.3.11-7")]
	[Arguments(TestProtocol.Tls13, false)]
	[Arguments(TestProtocol.Tls13, true)]
	[Arguments(TestProtocol.Dtls13, false)]
	[Arguments(TestProtocol.Dtls13, true)]
	[Arguments(TestProtocol.TlsPipe13, false)]
	[Arguments(TestProtocol.TlsPipe13, true)]
	public async Task RoutingSessionWithAPskKeyResolver_FallsBackForAnUnknownIdentityOnlyWithASelector(TestProtocol protocol, bool withSelector)
	{
		using TlsConfigurationBase certificateContext = ProtocolPeers.CreateServerConfiguration(protocol, ServerOptions());
		using TlsConfigurationBase routingContext = withSelector
			? ProtocolTransports.CreateRoutingServer(protocol, PskServerOptions(), static (_, _) => throw new InvalidOperationException("The engine returns NeedsConfiguration instead."))
			: ProtocolPeers.CreateServerConfiguration(protocol, PskServerOptions());
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.PskIdentity = "stranger"u8.ToArray();
		clientOptions.PskKey = PskKey;
		using TlsConfigurationBase clientContext = ProtocolPeers.CreateClientConfiguration(protocol, clientOptions);
		bool asked = false;
		// The peers would answer NeedsConfiguration with the certificate context, so only the engine decides whether a certificate handshake follows.
		using ProtocolPeers peers = new(protocol, clientContext, routingContext)
		{
			SelectConfiguration = _ =>
			{
				asked = true;
				return certificateContext;
			}
		};

		if (withSelector)
		{
			// A caller that drives the engine itself gets NeedsConfiguration, as for a ClientHello without a PSK, and may still answer RejectConfiguration.
			peers.Handshake();
			await Assert.That(asked).IsTrue();
			await Assert.That(peers.Client.GetRemoteCertificate()?.Thumbprint).IsEqualTo(Cert.Thumbprint);
		}
		else
		{
			// Without a selector the context has nothing to fall back to: the unknown identity gets decrypt_error, the alert a wrong key gets, so that the alert does not tell which identities exist (RFC 9846, Section 6.2).
			Exception? thrown = await Assert.That(peers.Handshake).Throws<Exception>();
			await Assert.That(asked).IsFalse();
			await Assert.That((thrown as TlsException ?? thrown?.InnerException as TlsException)?.Alert).IsEqualTo(TlsAlertDescription.DecryptError);
		}
	}

	[Test]
	[Covers("4279-2-C1")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task RoutingServer12_GivesAClientThatOffersItsPskSuiteThePsk_WithoutSelectingAContext(TestProtocol protocol)
	{
		using TlsConfigurationBase routingContext = ProtocolTransports.CreateRoutingServer(protocol, PskServerOptions(), static (_, _) => throw new InvalidOperationException("The engine returns NeedsConfiguration instead."));
		using TlsConfigurationBase clientContext = ProtocolPeers.CreateClientConfiguration(protocol, PskClientOptions(protocol));
		using ProtocolPeers peers = new(protocol, clientContext, routingContext)
		{
			SelectConfiguration = static _ => throw new InvalidOperationException("The PSK needs no other context.")
		};
		// OpenSSL offers certificate suites ahead of the PSK suites.
		peers.Client.Core.OutgoingMessageFilter = ConformanceHandshake.EditClientHello(static hello => HandshakeEdits.With(hello, cipherSuites: [(ushort)TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, .. hello.CipherSuites]), protocol.IsStream);

		peers.Handshake();

		await Assert.That(peers.Server.PskIdentity ?? default).IsSequenceEqualTo("device-1"u8.ToArray());
	}
}
