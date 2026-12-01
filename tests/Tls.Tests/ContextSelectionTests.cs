using System.Net.Security;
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

		await Assert.That(string.Join(",", asked)).IsEqualTo("localhost");
		await Assert.That(transports.Client.RemoteCertificate?.Thumbprint).IsEqualTo(Cert.Thumbprint);
		await transports.AssertRoundTripAsync(cancellationToken);
	}

	[Test]
	[Covers("9846-4.3.4-1")]
	[Covers("9846-4.5.1.2-5")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	[Arguments(TestProtocol.TlsPipe12)]
	[Arguments(TestProtocol.TlsPipe13)]
	public async Task Selector_GetsTheCertificateAuthoritiesTheClientAccepts(TestProtocol protocol, CancellationToken cancellationToken)
	{
		X500DistinguishedName authority = new("CN=Example Root, O=Example");
		using TlsConfigurationBase certificateContext = ProtocolPeers.CreateServerConfiguration(protocol, ServerOptions());
		IReadOnlyList<ReadOnlyMemory<byte>>? issuers = null;
		using TlsConfigurationBase routingContext = ProtocolTransports.CreateRoutingServer(protocol, new DtlsServerOptions(), (clientHello, _) =>
		{
			issuers = clientHello.AcceptableIssuers;
			return ValueTask.FromResult<TlsConfigurationBase?>(certificateContext);
		});
		using TlsConfigurationBase clientContext = ProtocolPeers.CreateClientConfiguration(protocol, ClientOptions(protocol));
		await using ProtocolTransports transports = new(protocol, clientContext, routingContext);
		// The client lists the CA it trusts in certificate_authorities, which this library's client does not send itself.
		Extension authorities = new(ExtensionType.CertificateAuthorities, ExtensionCodec.WriteCertificateAuthorities([authority.RawData]));
		transports.Client.WithCore(core => core.OutgoingMessageFilter = ConformanceHandshake.EditClientHelloExtensions(extensions => [.. extensions, authorities], protocol.IsStream));

		await transports.HandshakeAsync(cancellationToken);

		// RFC 9846, Section 4.5.1.2: "at least one of the certificates in the certificate chain SHOULD be issued by one of the listed CAs", which a server that selects among contexts by the selector can only do when the selector sees the list.
		await Assert.That(issuers is [var issuer] ? Convert.ToHexString(issuer.Span) : null).IsEqualTo(Convert.ToHexString(authority.RawData));
		await transports.AssertRoundTripAsync(cancellationToken);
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
		await Assert.That(Convert.ToHexString(selected.Span)).IsEqualTo(Convert.ToHexString(sent));
		await Assert.That(Convert.ToHexString(received.Span)).IsEqualTo(Convert.ToHexString(sent));
		await Assert.That(Convert.ToHexString(transports.Server.ClientHello.Span)).IsEqualTo(Convert.ToHexString(sent));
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
	public async Task Dtls13SuiteTheSelectedContextDoesNotAllow_IsRefused()
	{
		DtlsServerOptions selectedOptions = ServerOptions();
		selectedOptions.CipherSuites = [TlsCipherSuite.TLS_AES_256_GCM_SHA384];
		using DtlsConfiguration selected = DtlsConfiguration.CreateServer(selectedOptions);
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13);
		using DtlsEngine server = ServerEngine(new DtlsServerOptions());

		await Assert.That(() => new SessionPump(client, server) { SelectedConfiguration = selected }.Handshake()).Throws<Exception>();

		// The routing context negotiated TLS_AES_128_GCM_SHA256, its first choice, which the context for the server name does not allow.
		TlsException? failure = await Assert.That(() => server.Handshake([], out _)).Throws<TlsException>();
		await Assert.That(failure?.Alert).IsEqualTo(TlsAlertDescription.HandshakeFailure);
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
		string expected = listed ? $"{Convert.ToHexString(first.RawData)},{Convert.ToHexString(second.RawData)}" : "none";
		using TlsConfigurationBase selected = ProtocolPeers.CreateServerConfiguration(protocol, ServerOptions());
		string? atSelection = null;
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), new DtlsServerOptions())
		{
			SelectConfiguration = server =>
			{
				atSelection = Names(server.GetAcceptableIssuers());
				return selected;
			}
		};
		if (listed)
		{
			// The client lists the CAs it trusts in certificate_authorities, which this library's client does not send itself.
			Extension authorities = new(ExtensionType.CertificateAuthorities, ExtensionCodec.WriteCertificateAuthorities([first.RawData, second.RawData]));
			peers.Client.Core.OutgoingMessageFilter = ConformanceHandshake.EditClientHelloExtensions(extensions => [.. extensions, authorities], protocol.IsStream);
		}

		string before = Names(peers.Server.GetAcceptableIssuers());
		peers.Handshake();
		IReadOnlyList<ReadOnlyMemory<byte>>? after = peers.Server.GetAcceptableIssuers();
		string afterNames = Names(after);
		long allocated = AllocatedByCalls(peers.Server);
		// What a caller does through the list, which it may keep, leaves the names that the server goes by.
		if (after is IList<ReadOnlyMemory<byte>> { Count: not 0 } list)
		{
			try
			{
				list[0] = default;
			}
			catch (NotSupportedException)
			{
			}
		}

		await Assert.That(before).IsEqualTo("none");
		await Assert.That(atSelection).IsEqualTo(expected);
		await Assert.That(afterNames).IsEqualTo(expected);
		await Assert.That(allocated).IsLessThan(AllocationMeasurement.CollectionSlack);
		await Assert.That(Names(peers.Server.GetAcceptableIssuers())).IsEqualTo(expected);

		// A thousand calls amplify per-call allocations above the measurement tolerance.
		static long AllocatedByCalls(TlsEngineBase server)
		{
			long before = GC.GetAllocatedBytesForCurrentThread();
			for (int call = 0; call < 1000; ++call)
			{
				_ = server.GetAcceptableIssuers();
			}

			return GC.GetAllocatedBytesForCurrentThread() - before;
		}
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
		string before = Names(transports.Server.AcceptableIssuers);
		await transports.HandshakeAsync(cancellationToken);
		IReadOnlyList<ReadOnlyMemory<byte>>? issuers = transports.Server.AcceptableIssuers;
		bool same = ReferenceEquals(transports.Server.AcceptableIssuers, issuers);
		string atClient = Names(transports.Client.AcceptableIssuers);
		await transports.Server.DisposeAsync();

		// RFC 9846, Section 4.3.4: the transport gives the names of the ClientHello as the engine does, the same list on each call, which stays as it was, its names included, once the transport is disposed; the client, which the server asked for no certificate, has none.
		await Assert.That(before).IsEqualTo("none");
		await Assert.That(Names(issuers)).IsEqualTo($"{Convert.ToHexString(first.RawData)},{Convert.ToHexString(second.RawData)}");
		await Assert.That(same).IsTrue();
		await Assert.That(atClient).IsEqualTo("none");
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

	/// <summary>The names of a list of acceptable issuers in hex, or "none".</summary>
	private static string Names(IReadOnlyList<ReadOnlyMemory<byte>>? names)
	{
		return names is null ? "none" : string.Join(",", names.Select(static name => Convert.ToHexString(name.Span)));
	}
}
