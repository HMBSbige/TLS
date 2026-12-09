using CryptoBase.X509;
using System.Collections.Concurrent;
using System.IO.Pipelines;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Tls.Protocol;
using Tls.Records;
using Tls.Tests.Conformance;
using TUnit.Assertions.Enums;
using static Tls.Tests.TransportLifecycleTests;

namespace Tls.Tests;

/// <summary>The handshake of the transports, DtlsTransport, TlsStream and TlsPipe, whose shared rules run over both protocols through <see cref="ProtocolTransports" />.</summary>
public class TransportHandshakeTests : DtlsTestBase
{
	[Test]
	[Covers("5246-7.1-1")]
	[Covers("5246-7.4.2-1")]
	[Covers("5246-7.4.7-2")]
	[CoversIndirectly("5746-3.4-1")]
	[CoversIndirectly("5746-3.6-2")]
	[CoversIndirectly("5746-3.6-5")]
	[CoversIndirectly("5746-4.3-1")]
	[CoversIndirectly("7627-5.2-1")]
	[CoversIndirectly("7627-5.2-2")]
	[Covers("8422-2.1-2")]
	[Covers("8422-6-1")]
	[Covers("8422-6-2")]
	[Covers("9147-4.2.3-C2")]
	[Covers("9325-4.2-1")]
	[CoversIndirectly("9846-4.3-1")]
	[Covers("9846-4.4.1-1")]
	[Covers("9846-4.5.1-1")]
	[Covers("9846-4.5.1-16")]
	[Covers("9846-4.5.2-1")]
	[Covers("9846-9.1-1")]
	[Covers("9846-9.1-2")]
	[Covers("9846-9.1-3")]
	[Covers("9846-9.1-6")]
	[MatrixDataSource]
	public async Task CertificateSuite_NegotiatesAndExchangesData(
		[Matrix(TestProtocol.Tls, TestProtocol.TlsPipe, TestProtocol.Dtls)] TestProtocol protocol,
		[Matrix(
			TlsCipherSuite.TLS_AES_128_GCM_SHA256,
			TlsCipherSuite.TLS_AES_256_GCM_SHA384,
			TlsCipherSuite.TLS_CHACHA20_POLY1305_SHA256,
			TlsCipherSuite.TLS_AES_128_CCM_SHA256,
			TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256)] TlsCipherSuite suite,
		CancellationToken cancellationToken)
	{
		DtlsClientOptions options = ClientOptions(protocol);
		options.CipherSuites = [suite];

		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, options, ServerOptions(), cancellationToken);

		await Assert.That(transports.Client.NegotiatedCipherSuite).IsEqualTo(suite);
		await Assert.That(transports.Server.NegotiatedCipherSuite).IsEqualTo(suite);
		await transports.AssertRoundTripAsync(cancellationToken);
	}

	[Test]
	[Covers("7925-4.2-2")]
	[Covers("9257-6.1.1-1")]
	[Covers("9846-9.2-13")]
	[Covers("9846-F.1-1")]
	[MatrixDataSource]
	public async Task PskSuite_AuthenticatesWithoutCertificates(
		[Matrix(TestProtocol.Tls, TestProtocol.TlsPipe, TestProtocol.Dtls)] TestProtocol protocol,
		[Matrix(
			TlsCipherSuite.TLS_AES_128_GCM_SHA256,
			TlsCipherSuite.TLS_CHACHA20_POLY1305_SHA256,
			TlsCipherSuite.TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256,
			TlsCipherSuite.TLS_ECDHE_PSK_WITH_AES_256_GCM_SHA384,
			TlsCipherSuite.TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256,
			TlsCipherSuite.TLS_ECDHE_PSK_WITH_AES_128_CCM_SHA256)] TlsCipherSuite suite,
		CancellationToken cancellationToken)
	{
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, PskClientOptions(protocol, suite), PskServerOptions(), cancellationToken);

		await Assert.That(transports.Server.NegotiatedCipherSuite).IsEqualTo(suite);
		await Assert.That(transports.Client.RemoteCertificate).IsNull();
		await transports.AssertRoundTripAsync(cancellationToken);
	}

	[Test]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	[Arguments(TestProtocol.TlsPipe12)]
	[Arguments(TestProtocol.TlsPipe13)]
	public async Task PskIdentity_TellsAServerWhichDeviceOfItsConfigurationConnected(TestProtocol protocol, CancellationToken cancellationToken)
	{
		byte[] secondKey = [.. Enumerable.Range(0, 32).Select(static value => (byte)value)];
		DtlsServerOptions serverOptions = new()
		{
			PskKeyResolver = (identity, _) => ValueTask.FromResult(identity.Span.SequenceEqual("device-1"u8) ? new ReadOnlyMemory<byte>?(PskKey) : identity.Span.SequenceEqual("device-2"u8) ? new ReadOnlyMemory<byte>?(secondKey) : null)
		};
		DtlsClientOptions secondOptions = PskClientOptions(protocol);
		secondOptions.PskIdentity = "device-2"u8.ToArray();
		secondOptions.PskKey = secondKey;
		using TlsConfigurationBase server = ProtocolPeers.CreateServerConfiguration(protocol, serverOptions);
		using TlsConfigurationBase first = ProtocolPeers.CreateClientConfiguration(protocol, PskClientOptions(protocol));
		using TlsConfigurationBase second = ProtocolPeers.CreateClientConfiguration(protocol, secondOptions);
		await using ProtocolTransports firstDevice = await ProtocolTransports.ConnectAsync(protocol, first, server, cancellationToken);
		await using ProtocolTransports secondDevice = await ProtocolTransports.ConnectAsync(protocol, second, server, cancellationToken);

		// One configuration serves both devices, each with a key of its own, and its resolver sees no connection: the server's transport tells which identity authenticated each, and the client's gives the identity of its configuration.
		await Assert.That(Encoding.ASCII.GetString(firstDevice.Server.PskIdentity.Span)).IsEqualTo("device-1");
		await Assert.That(Encoding.ASCII.GetString(secondDevice.Server.PskIdentity.Span)).IsEqualTo("device-2");
		await Assert.That(Encoding.ASCII.GetString(firstDevice.Client.PskIdentity.Span)).IsEqualTo("device-1");
		await Assert.That(Encoding.ASCII.GetString(secondDevice.Client.PskIdentity.Span)).IsEqualTo("device-2");
	}

	[Test]
	[MatrixDataSource]
	public async Task PskIdentity_IsEmptyOnAServerThatNoPskAuthenticated([Matrix(TestProtocol.Tls13, TestProtocol.TlsPipe13, TestProtocol.Dtls13)] TestProtocol protocol, CancellationToken cancellationToken)
	{
		// A client of an identity that the resolver does not know falls back to the certificate (RFC 9846, Section 4.3.11).
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.PskIdentity = "stranger"u8.ToArray();
		clientOptions.PskKey = PskKey;
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.PskKeyResolver = static (_, _) => ValueTask.FromResult<ReadOnlyMemory<byte>?>(null);

		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, clientOptions, serverOptions, cancellationToken);

		await Assert.That(transports.Client.RemoteCertificate).IsNotNull();
		await Assert.That(transports.Server.PskIdentity.Length).IsEqualTo(0);
	}

	[Test]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	[Arguments(TestProtocol.TlsPipe12)]
	[Arguments(TestProtocol.TlsPipe13)]
	public async Task RemoteCertificates_GiveTheWholeChainThatThePeerSent(TestProtocol protocol, CancellationToken cancellationToken)
	{
		using X509Certificate2 root = TestCertificateFactory.CreateEcdsaRoot();
		using ECDsa rootKey = TestCertificateFactory.PrivateEcdsaKey(root) ?? throw new InvalidOperationException("No ECDSA key.");
		using ECDsa serverKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		using ECDsa clientKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		using X509Certificate2 serverIssued = TestCertificateFactory.Create("CN=localhost", new PublicKey(serverKey), root.SubjectName, X509SignatureGenerator.CreateForECDsa(rootKey));
		using X509Certificate2 clientIssued = TestCertificateFactory.Create("CN=localhost", new PublicKey(clientKey), root.SubjectName, X509SignatureGenerator.CreateForECDsa(rootKey));
		using X509Certificate2 serverLeaf = TestCertificateFactory.WithPrivateKey(serverIssued, serverKey);
		using X509Certificate2 clientLeaf = TestCertificateFactory.WithPrivateKey(clientIssued, clientKey);
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.CertificateValidator = Trusting(root);
		clientOptions.ClientCertificateContexts = [TestCredentials.Context(clientLeaf, [root])];
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.ServerCertificateContexts = [TestCredentials.Context(serverLeaf, [root])];
		serverOptions.ClientCertificateRequired = true;
		serverOptions.CertificateValidator = Trusting(root);

		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, clientOptions, serverOptions, cancellationToken);

		// The chain beyond the leaf, as an application that authorizes by the CA under the root reads it.
		await Assert.That(string.Join(",", transports.Client.RemoteCertificates?.Select(static certificate => certificate.Thumbprint) ?? [])).IsEqualTo($"{serverLeaf.Thumbprint},{root.Thumbprint}");
		await Assert.That(string.Join(",", transports.Server.RemoteCertificates?.Select(static certificate => certificate.Thumbprint) ?? [])).IsEqualTo($"{clientLeaf.Thumbprint},{root.Thumbprint}");
	}

	[Test]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	[Arguments(TestProtocol.TlsPipe12)]
	[Arguments(TestProtocol.TlsPipe13)]
	public async Task RecordLimitsThatTheHandshakeNegotiated_ReachTheTransportsOfBothSides(TestProtocol protocol, CancellationToken cancellationToken)
	{
		DtlsClientOptions fragmentClient = ClientOptions(protocol);
		fragmentClient.MaxFragmentLength = 1024;
		DtlsClientOptions limitClient = ClientOptions(protocol);
		limitClient.RecordSizeLimit = 4096;
		DtlsServerOptions limitServer = ServerOptions();
		limitServer.RecordSizeLimit = 2048;
		await using ProtocolTransports fragments = new(protocol, fragmentClient, ServerOptions());
		// As a server that does not know record_size_limit sees the ClientHello, which beside it would take record_size_limit alone (RFC 8449, Section 5).
		fragments.Client.WithCore(core => core.OutgoingMessageFilter = Conformance.ConformanceHandshake.EditClientHelloExtensions(static extensions => HandshakeEdits.Without(extensions, ExtensionType.RecordSizeLimit), protocol.IsStream));
		await fragments.HandshakeAsync(cancellationToken);
		await using ProtocolTransports limits = await ProtocolTransports.ConnectAsync(protocol, limitClient, limitServer, cancellationToken);

		// A client that asked for max_fragment_length learns that the server took it, which bounds the records both ways (RFC 6066, Section 4), and with record_size_limit each side learns the limit of its peer (RFC 8449, Section 4).
		await Assert.That(fragments.Client.NegotiatedMaxFragmentLength).IsEqualTo(1024);
		await Assert.That(fragments.Server.NegotiatedMaxFragmentLength).IsEqualTo(1024);
		await Assert.That(fragments.Client.RemoteRecordSizeLimit).IsNull();
		await Assert.That(limits.Client.RemoteRecordSizeLimit).IsEqualTo(2048);
		await Assert.That(limits.Server.RemoteRecordSizeLimit).IsEqualTo(4096);
		await Assert.That(limits.Client.NegotiatedMaxFragmentLength).IsNull();
		await fragments.AssertRoundTripAsync(cancellationToken);
	}

	[Test]
	[MatrixDataSource]
	public async Task TargetHostName_OfTheEngineOptions_IsTheNameThatTheServerGetsAndTheCertificateIsValidatedFor([Matrix(TestProtocol.Tls, TestProtocol.TlsPipe, TestProtocol.Dtls)] TestProtocol protocol, CancellationToken cancellationToken)
	{
		using X509Certificate2 named = TestCertificateFactory.CreateEcdsaSelfSigned("CN=named.example", static names => names.AddDnsName("named.example"));
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.CertificateValidator = Trusting(named);
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.ServerCertificateContexts = [TestCredentials.Context(named)];
		await using ProtocolTransports transports = new(protocol, clientOptions, serverOptions, new DtlsEngineOptions { TargetHostName = "Named.Example" });

		await transports.HandshakeAsync(cancellationToken);

		// The name replaces the configuration's TargetHost, localhost, which the certificate does not name: the server takes it from server_name, as a server that authenticates with a raw public key checks it (RFC 9846, Appendix F.9); the server, which the options reach too, ignores it.
		await Assert.That(transports.Client.TargetHostName).IsEqualTo("named.example");
		await Assert.That(transports.Server.TargetHostName).IsEqualTo("named.example");
	}

	[Test]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	[Arguments(TestProtocol.TlsPipe12)]
	[Arguments(TestProtocol.TlsPipe13)]
	public async Task UnknownPskIdentity_FailsTheHandshake(TestProtocol protocol, CancellationToken cancellationToken)
	{
		DtlsClientOptions clientOptions = new() { PskIdentity = "stranger"u8.ToArray(), PskKey = "unknown-key-0123456789"u8.ToArray(), EnabledProtocols = protocol.Versions };
		DtlsServerOptions serverOptions = new() { PskKeyResolver = (_, _) => ValueTask.FromResult<ReadOnlyMemory<byte>?>(null) };

		Exception? failure = await Assert.That(async () => await ProtocolTransports.ConnectAsync(protocol, clientOptions, serverOptions, cancellationToken)).Throws<Exception>();

		// An alert ends the handshake, rather than a deadline.
		// Not in DTLS 1.2, where the deadline ends it as it ends one with a wrong key, whose Finished the server drops (PskConformanceTests.UnknownIdentity_FailsWhereAWrongKeyFails).
		await Assert.That(ConformanceHandshake.AlertOf(failure)).IsNotNull();
	}

	[Test]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	[Arguments(TestProtocol.TlsPipe12)]
	[Arguments(TestProtocol.TlsPipe13)]
	public async Task ShortKeyFromTheResolver_FailsBothSidesWithInternalError(TestProtocol protocol, CancellationToken cancellationToken)
	{
		DtlsClientOptions clientOptions = new() { PskIdentity = "device-1"u8.ToArray(), PskKey = "0123456789abcdef"u8.ToArray(), EnabledProtocols = protocol.Versions };
		DtlsServerOptions serverOptions = new() { PskKeyResolver = static (_, _) => ValueTask.FromResult<ReadOnlyMemory<byte>?>(new byte[8]) };
		await using ProtocolTransports transports = new(protocol, clientOptions, serverOptions, ProtocolTransports.StillClock(protocol));

		(Exception? clientError, Exception? serverError) = await transports.TryHandshakeAsync(cancellationToken);

		// The server reports its misconfiguration, and the client learns of it from the alert instead of timing out.
		await Assert.That((serverError as TlsException)?.Error).IsEqualTo(TlsError.InternalError);
		await Assert.That(serverError?.Message).Contains("PskKeyResolver");
		await Assert.That((clientError as TlsException)?.Alert).IsEqualTo(TlsAlertDescription.InternalError);
	}

	[Test]
	[Arguments(DtlsProtocols.Dtls12, false)]
	[Arguments(DtlsProtocols.Dtls13, false)]
	[Arguments(DtlsProtocols.Dtls12, true)]
	[Arguments(DtlsProtocols.Dtls13, true)]
	public async Task CallbackThatNeverAnswers_IsCanceledAtTheHandshakeDeadline(DtlsProtocols protocol, bool selector, CancellationToken cancellationToken)
	{
		TaskCompletionSource entered = new(TaskCreationOptions.RunContinuationsAsynchronously);
		TaskCompletionSource canceled = new(TaskCreationOptions.RunContinuationsAsynchronously);
		async ValueTask<T?> NeverAsync<T>(CancellationToken token)
		{
			entered.TrySetResult();
			try
			{
				await Task.Delay(Timeout.Infinite, token);
			}
			catch (OperationCanceledException)
			{
				canceled.TrySetResult();
				throw;
			}

			return default;
		}

		DtlsClientOptions clientOptions = selector ? ClientOptions(protocol) : new DtlsClientOptions { PskIdentity = "device-1"u8.ToArray(), PskKey = "0123456789abcdef"u8.ToArray(), EnabledProtocols = protocol };
		DtlsServerOptions serverOptions = selector
			? new DtlsServerOptions { ServerConfigurationSelector = (_, token) => NeverAsync<DtlsConfiguration>(token) }
			: new DtlsServerOptions { PskKeyResolver = async (_, token) => await NeverAsync<ReadOnlyMemory<byte>?>(token) };
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(clientOptions);
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(serverOptions);
		(IDatagramTransport clientTransport, IDatagramTransport serverTransport) = ChannelDatagramTransport.CreatePair();
		// A manual clock, so the deadlines pass once the callback runs rather than before the ClientHello reaches it under load.
		ManualTimeProvider time = new();
		TimeSpan clientTimeout = TimeSpan.FromSeconds(5);
		await using DtlsTransport client = new(clientTransport, clientContext, new DtlsEngineOptions { HandshakeTimeout = clientTimeout, TimeProvider = time });
		await using DtlsTransport server = new(serverTransport, serverContext, new DtlsEngineOptions { HandshakeTimeout = TimeSpan.FromSeconds(1), TimeProvider = time });
		using CancellationTokenSource limit = Within(TimeSpan.FromSeconds(10), cancellationToken);

		Task<Exception?> clientHandshake = ProtocolTransports.CaptureAsync(client.HandshakeAsync(limit.Token));
		Task<Exception?> serverHandshake = ProtocolTransports.CaptureAsync(server.HandshakeAsync(limit.Token));
		await entered.Task.WaitAsync(limit.Token);
		time.Advance(clientTimeout);
		Exception? serverError = await serverHandshake;

		// HandshakeTimeout counts the time suspended, so its deadline ends a handshake whose callback never answers, and tells the callback to stop.
		await Assert.That((serverError as TlsException)?.Error).IsEqualTo(TlsError.HandshakeTimeout);
		await canceled.Task.WaitAsync(TimeSpan.FromSeconds(5), cancellationToken);
		await clientHandshake;
	}

	[Test]
	[Covers("9846-6.2-2")]
	[Arguments(DtlsProtocols.Dtls12, false)]
	[Arguments(DtlsProtocols.Dtls13, false)]
	[Arguments(DtlsProtocols.Dtls12, true)]
	[Arguments(DtlsProtocols.Dtls13, true)]
	public async Task CallbackThatThrows_EndsBothSidesWithInternalError(DtlsProtocols protocol, bool selector, CancellationToken cancellationToken)
	{
		InvalidOperationException misconfigured = new("The callback failed.");
		DtlsClientOptions clientOptions = selector ? ClientOptions(protocol) : new DtlsClientOptions { PskIdentity = "device-1"u8.ToArray(), PskKey = "0123456789abcdef"u8.ToArray(), EnabledProtocols = protocol };
		DtlsServerOptions serverOptions = selector
			? new DtlsServerOptions { ServerConfigurationSelector = (_, _) => throw misconfigured }
			: new DtlsServerOptions { PskKeyResolver = (_, _) => throw misconfigured };
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(clientOptions);
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(serverOptions);
		(IDatagramTransport clientTransport, IDatagramTransport serverTransport) = ChannelDatagramTransport.CreatePair();
		// A client that heard no alert would wait for its deadline.
		await using DtlsTransport client = new(clientTransport, clientContext, new DtlsEngineOptions { HandshakeTimeout = TimeSpan.FromSeconds(30) });
		await using DtlsTransport server = new(serverTransport, serverContext);
		ConcurrentQueue<TlsAlert> sent = new();
		server.OnAlertSent(alert => sent.Enqueue(alert));
		using CancellationTokenSource limit = Within(TimeSpan.FromSeconds(20), cancellationToken);
		Task<Exception?> serverHandshake = ProtocolTransports.CaptureAsync(server.HandshakeAsync(limit.Token));
		Exception? clientError = await ProtocolTransports.CaptureAsync(client.HandshakeAsync(limit.Token)).WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);
		Exception? serverError = await serverHandshake;

		// RFC 9846, Section 6.2: the handshake cannot go on, so the server fails it with internal_error and sends the alert, as for a validator that throws, and the client fails at once rather than at its deadline; the server's caller gets what the callback threw.
		await Assert.That(serverError).IsSameReferenceAs(misconfigured);
		await Assert.That(sent.Select(static alert => alert.Description)).Contains(TlsAlertDescription.InternalError);
		await Assert.That((clientError as TlsException)?.Alert).IsEqualTo(TlsAlertDescription.InternalError);
	}

	[Test]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task FailureAlertThatTheInnerTransportHoldsUp_HoldsUpNoHandshake(DtlsProtocols protocol, CancellationToken cancellationToken)
	{
		InvalidOperationException misconfigured = new("The resolver failed.");
		EndableTransport? serverSide = null;
		DtlsClientOptions clientOptions = new() { PskIdentity = "device-1"u8.ToArray(), PskKey = "0123456789abcdef"u8.ToArray(), EnabledProtocols = protocol };
		DtlsServerOptions serverOptions = new()
		{
			PskKeyResolver = (_, _) =>
			{
				// From now on the inner transport takes no datagram, the internal_error alert included, until canceled.
				serverSide?.HangSends();
				throw misconfigured;
			}
		};
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(clientOptions);
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(serverOptions);
		(IDatagramTransport clientTransport, IDatagramTransport serverTransport) = ChannelDatagramTransport.CreatePair();
		serverSide = new EndableTransport(serverTransport);
		// The clocks stand, so that the alert is the one datagram that the server sends once the resolver ran.
		await using DtlsTransport client = new(clientTransport, clientContext, new DtlsEngineOptions { TimeProvider = new ManualTimeProvider() });
		await using DtlsTransport server = new(serverSide, serverContext, new DtlsEngineOptions { TimeProvider = new ManualTimeProvider() });
		using CancellationTokenSource limit = Within(TimeSpan.FromSeconds(20), cancellationToken);
		Task<Exception?> clientHandshake = ProtocolTransports.CaptureAsync(client.HandshakeAsync(limit.Token));
		Exception? serverError = await ProtocolTransports.CaptureAsync(server.HandshakeAsync(limit.Token)).WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);
		await limit.CancelAsync();
		await clientHandshake;

		// The alert goes out as best effort within a bound of its own, after which the handshake throws what the callback threw.
		await Assert.That(serverError).IsSameReferenceAs(misconfigured);
	}

	[Test]
	public async Task CallbackThatFailsAfterTheHandshakeDeadline_LeavesNoExceptionUnobserved(CancellationToken cancellationToken)
	{
		string marker = $"The resolver failed after the deadline ({Guid.NewGuid()}).";

		(Exception? error, Exception[] unobserved) = await UnobservedAsync(() => TimeOutWhileTheResolverWaitsAsync(marker, cancellationToken), exception => exception.Message == marker);

		// The handshake stopped waiting for the resolver at its deadline; what the resolver threw afterwards was observed, rather than left to the finalizer thread.
		await Assert.That((error as TlsException)?.Error).IsEqualTo(TlsError.HandshakeTimeout);
		await Assert.That(unobserved).IsEmpty();
	}

	/// <summary>Has a server's handshake time out while its PskKeyResolver waits, then fails the resolver with <paramref name="marker" />; returns what the handshake threw.</summary>
	private async Task<Exception?> TimeOutWhileTheResolverWaitsAsync(string marker, CancellationToken cancellationToken)
	{
		ManualTimeProvider time = new();
		TimeSpan handshakeTimeout = TimeSpan.FromSeconds(10);
		TaskCompletionSource entered = new(TaskCreationOptions.RunContinuationsAsynchronously);
		// Completed on the test's thread, so that the call is over, observed or not, once the exception is set.
		TaskCompletionSource<ReadOnlyMemory<byte>?> answer = new();
		DtlsClientOptions clientOptions = new() { PskIdentity = "device-1"u8.ToArray(), PskKey = "0123456789abcdef"u8.ToArray(), EnabledProtocols = DtlsProtocols.Dtls13 };
		DtlsServerOptions serverOptions = new()
		{
			PskKeyResolver = (_, _) =>
			{
				entered.TrySetResult();
				return new ValueTask<ReadOnlyMemory<byte>?>(answer.Task);
			}
		};
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(clientOptions);
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(serverOptions);
		(IDatagramTransport clientTransport, IDatagramTransport serverTransport) = ChannelDatagramTransport.CreatePair();
		await using DtlsTransport client = new(clientTransport, clientContext, new DtlsEngineOptions { HandshakeTimeout = TimeSpan.FromSeconds(30) });
		await using DtlsTransport server = new(serverTransport, serverContext, new DtlsEngineOptions { HandshakeTimeout = handshakeTimeout, TimeProvider = time });
		using CancellationTokenSource limit = Within(TimeSpan.FromSeconds(20), cancellationToken);
		Task<Exception?> clientHandshake = ProtocolTransports.CaptureAsync(client.HandshakeAsync(limit.Token));
		Task<Exception?> serverHandshake = ProtocolTransports.CaptureAsync(server.HandshakeAsync(limit.Token));
		await entered.Task.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);
		time.Advance(handshakeTimeout);
		Exception? serverError = await serverHandshake.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);
		answer.SetException(new InvalidOperationException(marker));
		await limit.CancelAsync();
		await clientHandshake;
		return serverError;
	}

	[Test]
	public async Task HandshakeTimeoutBeyondTheLongestTimer_EndsAServerThatNoClientHelloReaches(CancellationToken cancellationToken)
	{
		ManualTimeProvider time = new();
		TimeSpan longest = ManualTimeProvider.LongestTimerDelay;
		TimeSpan timeout = TimeSpan.FromDays(50);
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(new DtlsServerOptions { PskKeyResolver = static (_, _) => ValueTask.FromResult<ReadOnlyMemory<byte>?>(null) });
		(IDatagramTransport clientTransport, IDatagramTransport serverTransport) = ChannelDatagramTransport.CreatePair();
		await using DtlsTransport server = new(serverTransport, serverContext, new DtlsEngineOptions { HandshakeTimeout = timeout, TimeProvider = time });
		using CancellationTokenSource limit = Within(TimeSpan.FromSeconds(20), cancellationToken);
		Task<Exception?> handshake = ProtocolTransports.CaptureAsync(server.HandshakeAsync(limit.Token));
		bool armed = await WaitForAsync(() => time.IsArmedFor(longest), cancellationToken);

		time.Advance(longest);
		bool rearmed = await WaitForAsync(() => time.IsArmedFor(timeout - longest), cancellationToken);
		bool ended = handshake.IsCompleted;
		time.Advance(timeout - longest);
		Exception? failure = await handshake.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);

		// The timer fires at its longest due time, before the deadline, and is armed again for the rest, so the deadline still ends the handshake.
		await Assert.That(armed).IsTrue();
		await Assert.That(rearmed).IsTrue();
		await Assert.That(ended).IsFalse();
		await Assert.That((failure as TlsException)?.Error).IsEqualTo(TlsError.HandshakeTimeout);
		GC.KeepAlive(clientTransport);
	}

	/// <summary>
	/// The configurations of a TLS client and server whose ServerConfigurationSelector, when <paramref name="selector" />, or PskKeyResolver otherwise calls <paramref name="callback" /> with its token, for a client that needs it: one that authenticates the server with a certificate, or by an external PSK.
	/// </summary>
	private (TlsConfigurationBase Client, TlsConfiguration Server) TlsCallbackConfigurations(TestProtocol protocol, bool selector, Action<CancellationToken> callback)
	{
		TlsServerOptions serverOptions = ProtocolPeers.ToTls(new DtlsServerOptions());
		if (selector)
		{
			serverOptions.ServerConfigurationSelector = (_, token) =>
			{
				callback(token);
				return ValueTask.FromResult<TlsConfiguration?>(null);
			};
		}
		else
		{
			serverOptions.PskKeyResolver = (_, token) =>
			{
				callback(token);
				return ValueTask.FromResult<ReadOnlyMemory<byte>?>(null);
			};
		}

		TlsConfigurationBase client = ProtocolPeers.CreateClientConfiguration(protocol, selector ? ClientOptions(protocol) : PskClientOptions(protocol));
		return (client, TlsConfiguration.CreateServer(serverOptions));
	}

	[Test]
	[Covers("9846-6.2-2")]
	[Arguments(TestProtocol.Tls12, false, false)]
	[Arguments(TestProtocol.Tls13, false, false)]
	[Arguments(TestProtocol.Tls12, true, false)]
	[Arguments(TestProtocol.Tls13, true, false)]
	[Arguments(TestProtocol.Tls13, false, true)]
	[Arguments(TestProtocol.Tls12, true, true)]
	[Arguments(TestProtocol.TlsPipe12, false, false)]
	[Arguments(TestProtocol.TlsPipe13, true, false)]
	public async Task TlsCallbackThatThrows_EndsBothSidesWithInternalError(TestProtocol protocol, bool selector, bool withoutToken, CancellationToken cancellationToken)
	{
		InvalidOperationException misconfigured = new("The callback failed.");
		(TlsConfigurationBase clientConfiguration, TlsConfiguration serverConfiguration) = TlsCallbackConfigurations(protocol, selector, _ => throw misconfigured);
		using (clientConfiguration)
		using (serverConfiguration)
		{
			await using ProtocolTransports transports = new(protocol, clientConfiguration, serverConfiguration);
			ConcurrentQueue<TlsAlert> sent = new();
			transports.Server.AlertSent += (_, alert) => sent.Enqueue(alert);
			using CancellationTokenSource limit = Within(TimeSpan.FromSeconds(10), cancellationToken);
			TlsStream? stream = transports.Server.Tls;
			Task<Exception?> serverHandshake = ProtocolTransports.CaptureAsync(withoutToken && stream is not null ? stream.HandshakeAsync().AsTask() : transports.Server.HandshakeAsync(limit.Token));
			Exception? clientError = await ProtocolTransports.CaptureAsync(transports.Client.HandshakeAsync(limit.Token));
			Exception? serverError = await serverHandshake.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);

			// RFC 9846, Section 6.2: the handshake cannot go on, so the server fails it with internal_error and sends the alert, as for a validator that throws, and the client, which TLS gives no handshake timeout, fails at once rather than wait for the server without end; the server's caller gets what the callback threw, also from a handshake without a token.
			await Assert.That(serverError).IsSameReferenceAs(misconfigured);
			await Assert.That(sent.Select(static alert => alert.Description)).Contains(TlsAlertDescription.InternalError);
			await Assert.That((clientError as TlsException)?.Alert).IsEqualTo(TlsAlertDescription.InternalError);
		}
	}

	[Test]
	[Covers("9846-6.2-2")]
	[Arguments(TestProtocol.Tls12, false)]
	[Arguments(TestProtocol.Tls13, false)]
	[Arguments(TestProtocol.TlsPipe12, false)]
	[Arguments(TestProtocol.TlsPipe13, false)]
	[Arguments(TestProtocol.Dtls12, false)]
	[Arguments(TestProtocol.Dtls13, false)]
	[Arguments(TestProtocol.Tls13, true)]
	[Arguments(TestProtocol.TlsPipe12, true)]
	[Arguments(TestProtocol.Dtls12, true)]
	public async Task PskKeyWhoseMemoryThrowsAsItIsRead_FailsTheHandshakeWithThatExceptionAsItIs_AndReachesTheClientAsInternalError(TestProtocol protocol, bool argumentException, CancellationToken cancellationToken)
	{
		// What the memory throws, an ArgumentException whose message cannot be read among them, as a key that SetPreSharedKey refuses throws one too.
		Exception failure = argumentException ? new UnreadableArgumentException() : new IOException("The storage of the key went away.");
		ThrowingMemory memory = new(failure);
		DtlsServerOptions serverOptions = PskServerOptions();
		serverOptions.PskKeyResolver = (_, _) => ValueTask.FromResult<ReadOnlyMemory<byte>?>(memory.Of(PskKey.Length));
		await using ProtocolTransports transports = new(protocol, PskClientOptions(protocol), serverOptions);

		(Exception? clientError, Exception? serverError) = await transports.TryHandshakeAsync(cancellationToken);

		// RFC 9846, Section 6.2: the key that the resolver returned is the application's memory, whose span is the application's code to read, so what it throws fails the session as what the resolver throws does, with internal_error, whose alert reaches the client, and the handshake throws the exception as it is.
		await Assert.That(memory.Reads).IsGreaterThan(0);
		await Assert.That(serverError).IsSameReferenceAs(failure);
		await Assert.That(clientError is TlsException { Error: TlsError.AlertReceived, Alert: TlsAlertDescription.InternalError }).IsTrue();
	}

	[Test]
	[Arguments(TestProtocol.Tls13, false, false)]
	[Arguments(TestProtocol.Tls12, true, false)]
	[Arguments(TestProtocol.Tls13, false, true)]
	[Arguments(TestProtocol.Tls13, true, true)]
	[Arguments(TestProtocol.TlsPipe13, false, false)]
	[Arguments(TestProtocol.TlsPipe12, true, false)]
	public async Task TlsCallbackThatBlocksBeforeItReturns_IsNoLongerWaitedFor_OnceTheHandshakeIsGivenUp(TestProtocol protocol, bool selector, bool withoutToken, CancellationToken cancellationToken)
	{
		using ManualResetEventSlim released = new();
		TaskCompletionSource entered = new(TaskCreationOptions.RunContinuationsAsynchronously);
		TaskCompletionSource<bool> toldToStop = new(TaskCreationOptions.RunContinuationsAsynchronously);
		// As a callback that waits for a connection, a lock or synchronous I/O before it returns its task, and looks at its token only afterwards.
		(TlsConfigurationBase clientConfiguration, TlsConfiguration serverConfiguration) = TlsCallbackConfigurations(protocol, selector, token =>
		{
			entered.TrySetResult();
			released.Wait(CancellationToken.None);
			toldToStop.TrySetResult(token.IsCancellationRequested);
		});
		using (clientConfiguration)
		using (serverConfiguration)
		{
			await using ProtocolTransports transports = new(protocol, clientConfiguration, serverConfiguration);
			using CancellationTokenSource limit = Within(TimeSpan.FromSeconds(20), cancellationToken);
			using CancellationTokenSource giveUp = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
			TlsStream? stream = transports.Server.Tls;
			// The server first, so that it waits for the ClientHello, as a server does.
			Task<Exception?> serverHandshake = ProtocolTransports.CaptureAsync(withoutToken && stream is not null ? stream.HandshakeAsync().AsTask() : transports.Server.HandshakeAsync(giveUp.Token));
			Task<Exception?> clientHandshake = ProtocolTransports.CaptureAsync(transports.Client.HandshakeAsync(limit.Token));
			Exception? serverError;
			try
			{
				await entered.Task.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);
				// The caller gives the handshake up, or disposes the stream of the one without a token.
				if (withoutToken)
				{
					await transports.Server.DisposeAsync();
				}
				else
				{
					await giveUp.CancelAsync();
				}

				serverError = await serverHandshake.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);
			}
			finally
			{
				released.Set();
			}

			bool stopped = await toldToStop.Task.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);
			Exception? clientError = await clientHandshake.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);

			// The callback starts on the thread pool, so that the wait for it ends with the handshake, the part of it that runs before it returns its task included, which keeps only its own thread; its token tells it that no one waits any longer, and the client hears at once that the handshake was given up (RFC 9846, Section 6.1).
			await Assert.That(serverError?.GetType()).IsEqualTo(withoutToken ? typeof(ObjectDisposedException) : typeof(OperationCanceledException));
			await Assert.That(stopped).IsTrue();
			await Assert.That((clientError as TlsException)?.Alert).IsEqualTo(TlsAlertDescription.CloseNotify);
		}
	}

	[Test]
	public async Task TlsCallbackThatFailsAfterTheHandshakeWasGivenUp_LeavesNoExceptionUnobserved(CancellationToken cancellationToken)
	{
		string marker = $"The resolver failed after the handshake was given up ({Guid.NewGuid()}).";

		(Exception? error, Exception[] unobserved) = await UnobservedAsync(() => GiveUpWhileTheTlsResolverWaitsAsync(marker, cancellationToken), exception => exception.Message == marker);

		await Assert.That(error is OperationCanceledException).IsTrue();
		await Assert.That(unobserved).IsEmpty();
	}

	/// <summary>Gives a TLS server's handshake up while its PskKeyResolver waits, then fails the resolver with <paramref name="marker" />; returns what the handshake threw.</summary>
	private static async Task<Exception?> GiveUpWhileTheTlsResolverWaitsAsync(string marker, CancellationToken cancellationToken)
	{
		TaskCompletionSource entered = new(TaskCreationOptions.RunContinuationsAsynchronously);
		// Completed on the test's thread, so that the call is over, observed or not, once the exception is set.
		TaskCompletionSource<ReadOnlyMemory<byte>?> answer = new();
		DtlsServerOptions serverOptions = new()
		{
			PskKeyResolver = (_, _) =>
			{
				entered.TrySetResult();
				return new ValueTask<ReadOnlyMemory<byte>?>(answer.Task);
			}
		};
		await using ProtocolTransports transports = new(TestProtocol.Tls13, PskClientOptions(TestProtocol.Tls13), serverOptions);
		using CancellationTokenSource limit = Within(TimeSpan.FromSeconds(20), cancellationToken);
		using CancellationTokenSource giveUp = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
		Task<Exception?> serverHandshake = ProtocolTransports.CaptureAsync(transports.Server.HandshakeAsync(giveUp.Token));
		Task<Exception?> clientHandshake = ProtocolTransports.CaptureAsync(transports.Client.HandshakeAsync(limit.Token));
		await entered.Task.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);
		await giveUp.CancelAsync();
		Exception? serverError = await serverHandshake.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);
		answer.SetException(new InvalidOperationException(marker));
		await clientHandshake.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);
		return serverError;
	}

	/// <summary>
	/// The configurations of a client of <paramref name="protocol" /> and of a server whose ServerConfigurationSelector, when <paramref name="selector" />, or PskKeyResolver otherwise, has <paramref name="enter" /> look at its token, then waits for the task that it returns and answers: with a configuration that has a certificate, which <paramref name="enter" /> may never let it reach, or with the key of <see cref="ProtocolTestBase.PskClientOptions" />.
	/// The caller disposes the three; the selected configuration is null for the resolver.
	/// </summary>
	private (TlsConfigurationBase Client, TlsConfigurationBase Server, TlsConfigurationBase? Selected) AnsweringCallbackConfigurations(TestProtocol protocol, bool selector, Func<CancellationToken, Task> enter)
	{
		if (selector)
		{
			TlsConfigurationBase selected = ProtocolPeers.CreateServerConfiguration(protocol, ServerOptions());
			TlsConfigurationBase routing = ProtocolTransports.CreateRoutingServer(protocol, new DtlsServerOptions(), async (_, token) =>
			{
				await enter(token);
				return selected;
			});
			return (ProtocolPeers.CreateClientConfiguration(protocol, ClientOptions(protocol)), routing, selected);
		}

		DtlsServerOptions serverOptions = new()
		{
			PskKeyResolver = async (_, token) =>
			{
				await enter(token);
				return PskKey;
			}
		};
		return (ProtocolPeers.CreateClientConfiguration(protocol, PskClientOptions(protocol)), ProtocolPeers.CreateServerConfiguration(protocol, serverOptions), null);
	}

	/// <summary>Runs the server's handshake of <paramref name="transports" />, of a TlsStream without a token when <paramref name="withoutToken" />.</summary>
	private static Task<Exception?> ServerHandshakeAsync(ProtocolTransports transports, bool withoutToken, CancellationToken cancellationToken)
	{
		TlsStream? stream = transports.Server.Tls;
		return ProtocolTransports.CaptureAsync(withoutToken && stream is not null ? stream.HandshakeAsync().AsTask() : transports.Server.HandshakeAsync(cancellationToken));
	}

	[Test]
	[Arguments(TestProtocol.Tls12, false)]
	[Arguments(TestProtocol.Tls13, false)]
	[Arguments(TestProtocol.Tls13, true)]
	[Arguments(TestProtocol.TlsPipe12, false)]
	[Arguments(TestProtocol.TlsPipe13, false)]
	[Arguments(TestProtocol.Dtls12, false)]
	[Arguments(TestProtocol.Dtls13, false)]
	public async Task PskKeyResolverThatErasesItsKeyOnceItsTokenIsCanceled_GivesTheHandshakeTheKeyWhole(TestProtocol protocol, bool withoutToken, CancellationToken cancellationToken)
	{
		ConcurrentQueue<CancellationToken> tokens = new();
		DtlsServerOptions serverOptions = new()
		{
			PskKeyResolver = (_, token) =>
			{
				// A copy of the key for this handshake alone, which the resolver erases once its token tells it that the handshake gave the key up.
				byte[] key = PskKey.ToArray();
				token.Register(() => CryptographicOperations.ZeroMemory(key));
				tokens.Enqueue(token);
				return ValueTask.FromResult<ReadOnlyMemory<byte>?>(key);
			}
		};
		await using ProtocolTransports transports = new(protocol, PskClientOptions(protocol), serverOptions, ProtocolTransports.HandshakeDeadline(protocol, TimeSpan.FromSeconds(10)));
		using CancellationTokenSource limit = Within(TimeSpan.FromSeconds(20), cancellationToken);
		Task<Exception?> serverHandshake = ServerHandshakeAsync(transports, withoutToken, limit.Token);
		Exception? clientError = await ProtocolTransports.CaptureAsync(transports.Client.HandshakeAsync(limit.Token));
		Exception? serverError = await serverHandshake.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);

		// The handshake copies the key that the resolver returned, and gives up nothing it took: the resolver's token is left uncanceled, so the key reaches the handshake whole, over either protocol and whether the handshake has a token or not, and both sides complete.
		await Assert.That(clientError).IsNull();
		await Assert.That(serverError).IsNull();
		await Assert.That(tokens).HasSingleItem();
		await Assert.That(tokens.Any(static token => token.IsCancellationRequested)).IsFalse();
		await transports.AssertRoundTripAsync(cancellationToken);
	}

	[Test]
	[Arguments(TestProtocol.Tls12, false, false)]
	[Arguments(TestProtocol.Tls13, true, false)]
	[Arguments(TestProtocol.Tls13, false, true)]
	[Arguments(TestProtocol.Tls12, true, true)]
	[Arguments(TestProtocol.TlsPipe12, true, false)]
	[Arguments(TestProtocol.TlsPipe13, false, false)]
	[Arguments(TestProtocol.Dtls12, false, false)]
	[Arguments(TestProtocol.Dtls12, true, false)]
	[Arguments(TestProtocol.Dtls13, false, false)]
	[Arguments(TestProtocol.Dtls13, true, false)]
	public async Task CallbackThatAnswers_KeepsItsTokenUncanceled_SoThatHandlersThatThrowOrBlockNeverRun(TestProtocol protocol, bool selector, bool withoutToken, CancellationToken cancellationToken)
	{
		using ManualResetEventSlim release = new();
		int ran = 0;
		ConcurrentQueue<CancellationToken> tokens = new();
		(TlsConfigurationBase clientConfiguration, TlsConfigurationBase serverConfiguration, TlsConfigurationBase? selected) = AnsweringCallbackConfigurations(protocol, selector, token =>
		{
			// What an application registers to clean up after a call that the handshake gives up, which would fail, or hold up, whoever cancels the token.
			token.Register(() =>
			{
				Interlocked.Increment(ref ran);
				throw new InvalidOperationException("The cleanup failed.");
			});
			token.Register(() =>
			{
				Interlocked.Increment(ref ran);
				release.Wait(TimeSpan.FromSeconds(30));
			});
			tokens.Enqueue(token);
			return Task.CompletedTask;
		});
		using (clientConfiguration)
		using (serverConfiguration)
		using (selected)
		{
			await using ProtocolTransports transports = new(protocol, clientConfiguration, serverConfiguration, ProtocolTransports.HandshakeDeadline(protocol, TimeSpan.FromSeconds(10)));
			using CancellationTokenSource limit = Within(TimeSpan.FromSeconds(20), cancellationToken);
			Exception? clientError;
			Exception? serverError;
			try
			{
				Task<Exception?> serverHandshake = ServerHandshakeAsync(transports, withoutToken, limit.Token);
				clientError = await ProtocolTransports.CaptureAsync(transports.Client.HandshakeAsync(limit.Token));
				serverError = await serverHandshake.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);
			}
			finally
			{
				release.Set();
			}

			// The callback answered, so the handshake gives nothing up: the callback's token is never canceled, and the handlers on it neither throw into the handshake, which would end it without an alert, nor hold it up, over either protocol and whether the handshake has a token or not.
			await Assert.That(clientError).IsNull();
			await Assert.That(serverError).IsNull();
			await Assert.That(ran).IsEqualTo(0);
			await Assert.That(tokens).HasSingleItem();
			await Assert.That(tokens.Any(static token => token.IsCancellationRequested)).IsFalse();
		}
	}

	[Test]
	[Arguments(TestProtocol.Tls12, false, GivingUp.Cancel)]
	[Arguments(TestProtocol.Tls13, true, GivingUp.Cancel)]
	[Arguments(TestProtocol.Tls13, false, GivingUp.DisposeAsync)]
	[Arguments(TestProtocol.Tls13, true, GivingUp.Dispose)]
	[Arguments(TestProtocol.TlsPipe12, true, GivingUp.Cancel)]
	[Arguments(TestProtocol.TlsPipe13, false, GivingUp.DisposeAsync)]
	[Arguments(TestProtocol.Dtls12, false, GivingUp.Cancel)]
	[Arguments(TestProtocol.Dtls13, true, GivingUp.Cancel)]
	[Arguments(TestProtocol.Dtls13, false, GivingUp.DisposeAsync)]
	public async Task CallbackGivenUp_HasItsTokenCanceledInTheBackground_WhereHandlersThatThrowOrBlockHoldUpNothing(TestProtocol protocol, bool selector, GivingUp givingUp, CancellationToken cancellationToken)
	{
		using ManualResetEventSlim release = new();
		TaskCompletionSource<CancellationToken> entered = new(TaskCreationOptions.RunContinuationsAsynchronously);
		TaskCompletionSource blocking = new(TaskCreationOptions.RunContinuationsAsynchronously);
		TaskCompletionSource threw = new(TaskCreationOptions.RunContinuationsAsynchronously);
		TaskCompletionSource never = new(TaskCreationOptions.RunContinuationsAsynchronously);
		(TlsConfigurationBase clientConfiguration, TlsConfigurationBase serverConfiguration, TlsConfigurationBase? selected) = AnsweringCallbackConfigurations(protocol, selector, token =>
		{
			// Cancellation invokes registrations in reverse order, so the blocking handler runs before the throwing handler.
			token.Register(() =>
			{
				threw.TrySetResult();
				throw new InvalidOperationException("The cleanup failed.");
			});
			token.Register(() =>
			{
				blocking.TrySetResult();
				release.Wait(TimeSpan.FromSeconds(30));
			});
			entered.TrySetResult(token);
			return never.Task;
		});
		using (clientConfiguration)
		using (serverConfiguration)
		using (selected)
		{
			await using ProtocolTransports transports = new(protocol, clientConfiguration, serverConfiguration, ProtocolTransports.HandshakeDeadline(protocol, TimeSpan.FromSeconds(30)));
			using CancellationTokenSource limit = Within(TimeSpan.FromSeconds(20), cancellationToken);
			using CancellationTokenSource giveUp = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
			Task<Exception?> serverHandshake = ServerHandshakeAsync(transports, givingUp is GivingUp.Dispose, giveUp.Token);
			Task<Exception?> clientHandshake = ProtocolTransports.CaptureAsync(transports.Client.HandshakeAsync(limit.Token));
			Task givenUp = Task.CompletedTask;
			Exception? serverError;
			bool canceledAtOnce;
			bool heldUp;
			try
			{
				CancellationToken callbackToken = await entered.Task.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);
				// Not awaited here, as what gives the handshake up must not wait for the handlers of the callback's token either.
				givenUp = givingUp switch
				{
					GivingUp.Cancel => giveUp.CancelAsync(),
					GivingUp.DisposeAsync => transports.Server.DisposeAsync().AsTask(),
					_ => Task.Run(() => (transports.Server.Tls ?? throw new InvalidOperationException("No TlsStream.")).Dispose(), CancellationToken.None)
				};
				serverError = await serverHandshake.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);
				canceledAtOnce = callbackToken.IsCancellationRequested;
				await blocking.Task.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);
				heldUp = threw.Task.IsCompleted;
			}
			finally
			{
				release.Set();
			}

			await threw.Task.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);
			await givenUp.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);
			Exception? clientError = await clientHandshake.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);

			// The handshake given up while its callback waits ends at once, as it would without the handlers: the callback's token reads as canceled by then, and the handlers run in the background, the one that blocks on a thread of its own, and the one that throws into nothing but its task, which is observed.
			// The peer hears the handshake given up (RFC 9846, Section 6.1).
			await Assert.That(serverError?.GetType()).IsEqualTo(givingUp is GivingUp.Cancel ? typeof(OperationCanceledException) : typeof(ObjectDisposedException));
			await Assert.That(canceledAtOnce).IsTrue();
			await Assert.That(heldUp).IsFalse();
			await Assert.That((clientError as TlsException)?.Alert).IsEqualTo(TlsAlertDescription.CloseNotify);
		}
	}

	[Test]
	[Arguments(DtlsProtocols.Dtls12, false)]
	[Arguments(DtlsProtocols.Dtls13, false)]
	[Arguments(DtlsProtocols.Dtls12, true)]
	[Arguments(DtlsProtocols.Dtls13, true)]
	public async Task CallbackGivenUpAtTheHandshakeDeadline_WhoseTokenHandlerBlocks_EndsTheHandshakeAtTheDeadline(DtlsProtocols protocol, bool selector, CancellationToken cancellationToken)
	{
		ManualTimeProvider time = new();
		TimeSpan handshakeTimeout = TimeSpan.FromSeconds(10);
		using ManualResetEventSlim release = new();
		TaskCompletionSource entered = new(TaskCreationOptions.RunContinuationsAsynchronously);
		TaskCompletionSource blocking = new(TaskCreationOptions.RunContinuationsAsynchronously);
		TaskCompletionSource never = new(TaskCreationOptions.RunContinuationsAsynchronously);
		(TlsConfigurationBase clientConfiguration, TlsConfigurationBase serverConfiguration, TlsConfigurationBase? selected) = AnsweringCallbackConfigurations(TestProtocol.Dtls.WithVersions(protocol), selector, token =>
		{
			token.Register(() =>
			{
				blocking.TrySetResult();
				release.Wait(TimeSpan.FromSeconds(30));
			});
			entered.TrySetResult();
			return never.Task;
		});
		using (clientConfiguration)
		using (serverConfiguration)
		using (selected)
		{
			(IDatagramTransport clientTransport, IDatagramTransport serverTransport) = ChannelDatagramTransport.CreatePair();
			await using DtlsTransport client = new(clientTransport, (DtlsConfiguration)clientConfiguration, new DtlsEngineOptions { HandshakeTimeout = TimeSpan.FromSeconds(30) });
			await using DtlsTransport server = new(serverTransport, (DtlsConfiguration)serverConfiguration, new DtlsEngineOptions { HandshakeTimeout = handshakeTimeout, TimeProvider = time });
			using CancellationTokenSource limit = Within(TimeSpan.FromSeconds(20), cancellationToken);
			Task<Exception?> serverHandshake = ProtocolTransports.CaptureAsync(server.HandshakeAsync(limit.Token));
			Task<Exception?> clientHandshake = ProtocolTransports.CaptureAsync(client.HandshakeAsync(limit.Token));
			Task advancing = Task.CompletedTask;
			Exception? serverError;
			try
			{
				await entered.Task.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);
				// Off the test's thread, where the timers of the clock fire: the deadline must not wait for the handler either.
				advancing = Task.Run(() => time.Advance(handshakeTimeout), CancellationToken.None);
				serverError = await serverHandshake.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);
				await blocking.Task.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);
			}
			finally
			{
				release.Set();
				await limit.CancelAsync();
			}

			await advancing.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);
			await clientHandshake.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);

			// HandshakeTimeout ends the handshake whose callback never answers at the deadline, while the handler that the callback registered on its token, which the deadline cancels, still blocks in the background.
			await Assert.That((serverError as TlsException)?.Error).IsEqualTo(TlsError.HandshakeTimeout);
		}
	}

	[Test]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task HandshakeSendThatTheInnerTransportHoldsUp_EndsAtTheHandshakeDeadline(DtlsProtocols protocol, CancellationToken cancellationToken)
	{
		ManualTimeProvider time = new();
		TimeSpan handshakeTimeout = TimeSpan.FromSeconds(10);
		using DtlsConfiguration clientContext = ClientContext(protocol);
		(IDatagramTransport clientTransport, _) = ChannelDatagramTransport.CreatePair();
		HoldingSendTransport held = new(clientTransport);
		held.HoldSends();
		await using DtlsTransport client = new(held, clientContext, new DtlsEngineOptions { HandshakeTimeout = handshakeTimeout, TimeProvider = time });
		using CancellationTokenSource limit = Within(TimeSpan.FromSeconds(20), cancellationToken);
		Task<Exception?> handshake = ProtocolTransports.CaptureAsync(client.HandshakeAsync(limit.Token));
		await held.Held.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);
		time.Advance(handshakeTimeout);
		Exception? error = await handshake.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);
		await client.DisposeAsync();

		// HandshakeTimeout counts the time that a send of the handshake waits for the inner transport, as it counts the time paused: at the deadline the handshake fails as it does for want of an answer, and disposing ends the send.
		await Assert.That((error as TlsException)?.Error).IsEqualTo(TlsError.HandshakeTimeout);
		await Assert.That(held.InProgress).IsEqualTo(0);
	}

	[Test]
	public async Task LastFlightThatTheInnerTransportHoldsUp_EndsTheHandshakeAtItsDeadline(CancellationToken cancellationToken)
	{
		ManualTimeProvider time = new();
		TimeSpan handshakeTimeout = TimeSpan.FromSeconds(10);
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls12);
		using DtlsConfiguration serverContext = ServerContext(DtlsProtocols.Dtls12);
		(IDatagramTransport clientTransport, IDatagramTransport serverTransport) = ChannelDatagramTransport.CreatePair();
		HoldingSendTransport held = new(serverTransport);
		// The last flight of a DTLS 1.2 server, its ChangeCipherSpec and Finished, which nothing acknowledges: the engine is done with the handshake as it queues it.
		held.HoldMatchingSends(HoldsChangeCipherSpec);
		await using DtlsTransport client = new(clientTransport, clientContext, new DtlsEngineOptions { TimeProvider = new ManualTimeProvider() });
		await using DtlsTransport server = new(held, serverContext, new DtlsEngineOptions { HandshakeTimeout = handshakeTimeout, TimeProvider = time });
		Task<Exception?> clientHandshake = ProtocolTransports.CaptureAsync(client.HandshakeAsync(cancellationToken));
		Task<Exception?> handshake = ProtocolTransports.CaptureAsync(server.HandshakeAsync(cancellationToken));
		await held.Held.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);
		bool completedInTheEngine = server.ConnectionInfo is not null;
		bool waited = !handshake.IsCompleted;
		time.Advance(handshakeTimeout);
		Exception? error = await handshake.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);
		await client.DisposeAsync();
		await clientHandshake;

		// HandshakeTimeout counts the time that the last flight waits for the inner transport too, though the engine no longer times the handshake: the call that waits for the flight to go out fails at the deadline, rather than wait without end.
		await Assert.That(completedInTheEngine).IsTrue();
		await Assert.That(waited).IsTrue();
		await Assert.That((error as TlsException)?.Error).IsEqualTo(TlsError.HandshakeTimeout);
	}

	private static bool HoldsChangeCipherSpec(ReadOnlyMemory<byte> datagram)
	{
		ReadOnlySpan<byte> rest = datagram.Span;
		while (RecordFramer.TryRead(rest, 0, out RawRecord record))
		{
			if (record.Type is ContentType.ChangeCipherSpec)
			{
				return true;
			}

			rest = rest.Slice(record.Length);
		}

		return false;
	}

	[Test]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task HandshakeSendThatTheInnerTransportHoldsUp_FailsAtTheDeadline_AndDisposingCompletesWhileACancellationHandlerOfTheInnerTransportBlocks(DtlsProtocols protocol, CancellationToken cancellationToken)
	{
		ManualTimeProvider time = new();
		TimeSpan handshakeTimeout = TimeSpan.FromSeconds(10);
		using DtlsConfiguration clientContext = ClientContext(protocol);
		(IDatagramTransport clientTransport, _) = ChannelDatagramTransport.CreatePair();
		using ManualResetEventSlim release = new();
		SlowCancellationTransport inner = new(clientTransport, release);
		inner.Sends.Arm();
		DtlsTransport client = new(inner, clientContext, new DtlsEngineOptions { HandshakeTimeout = handshakeTimeout, TimeProvider = time });
		Task<Exception?> handshake = ProtocolTransports.CaptureAsync(client.HandshakeAsync(cancellationToken));
		Exception? error;
		bool stillBlocking;
		try
		{
			// The first flight waits for the inner transport, which only disposing ends.
			await inner.Sends.Held.Task.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);
			time.Advance(handshakeTimeout);
			error = await handshake.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);
			await client.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);
			await inner.Sends.Blocking.Task.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);
			stillBlocking = !release.IsSet;
		}
		finally
		{
			release.Set();
			await client.DisposeAsync();
		}

		// The handshake fails at the deadline, and disposing, which ends the send, completes while a handler that the inner transport registered on the send's token still blocks, as it waits for no handler of the inner transport's that its cancellation runs in the background.
		await Assert.That((error as TlsException)?.Error).IsEqualTo(TlsError.HandshakeTimeout);
		await Assert.That(stillBlocking).IsTrue();
	}

	[Test]
	[Arguments(DtlsProtocols.Dtls12, false)]
	[Arguments(DtlsProtocols.Dtls13, false)]
	[Arguments(DtlsProtocols.Dtls12, true)]
	[Arguments(DtlsProtocols.Dtls13, true)]
	public async Task CallbackThatBlocksBeforeItAnswers_IsAbandonedAtTheHandshakeDeadline(DtlsProtocols protocol, bool selector, CancellationToken cancellationToken)
	{
		ManualTimeProvider time = new();
		TimeSpan handshakeTimeout = TimeSpan.FromSeconds(10);
		TaskCompletionSource<CancellationToken> entered = new(TaskCreationOptions.RunContinuationsAsynchronously);
		using ManualResetEventSlim release = new();
		byte[] key = "0123456789abcdef"u8.ToArray();
		using DtlsConfiguration selected = ServerContext();
		// Stands for a callback that waits for a connection, a lock or synchronous I/O before it returns its task.
		T Block<T>(T answer, CancellationToken token)
		{
			entered.TrySetResult(token);
			release.Wait(TimeSpan.FromSeconds(30));
			return answer;
		}

		DtlsClientOptions clientOptions = selector ? ClientOptions(protocol) : new DtlsClientOptions { PskIdentity = "device-1"u8.ToArray(), PskKey = key, EnabledProtocols = protocol };
		DtlsServerOptions serverOptions = selector
			? new DtlsServerOptions { ServerConfigurationSelector = (_, token) => ValueTask.FromResult<DtlsConfiguration?>(Block(selected, token)) }
			: new DtlsServerOptions { PskKeyResolver = (_, token) => ValueTask.FromResult<ReadOnlyMemory<byte>?>(Block(key, token)) };
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(clientOptions);
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(serverOptions);
		(IDatagramTransport clientTransport, IDatagramTransport serverTransport) = ChannelDatagramTransport.CreatePair();
		await using DtlsTransport client = new(clientTransport, clientContext, new DtlsEngineOptions { HandshakeTimeout = TimeSpan.FromSeconds(30) });
		await using DtlsTransport server = new(serverTransport, serverContext, new DtlsEngineOptions { HandshakeTimeout = handshakeTimeout, TimeProvider = time });
		using CancellationTokenSource limit = Within(TimeSpan.FromSeconds(20), cancellationToken);
		Task<Exception?> clientHandshake = ProtocolTransports.CaptureAsync(client.HandshakeAsync(limit.Token));
		// Off the test's thread, which a callback called on the thread of the handshake would hold up.
		Task<Exception?> serverHandshake = Task.Run(() => ProtocolTransports.CaptureAsync(server.HandshakeAsync(limit.Token)), CancellationToken.None);
		try
		{
			CancellationToken callbackToken = await entered.Task.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);
			time.Advance(handshakeTimeout);
			Exception? serverError = await serverHandshake.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);

			// HandshakeTimeout counts the time paused, the part of a callback that runs before it returns its task included, which runs on the thread pool rather than on the handshake's: the deadline fails the handshake while the callback still blocks, and cancels the callback's token.
			await Assert.That((serverError as TlsException)?.Error).IsEqualTo(TlsError.HandshakeTimeout);
			await Assert.That(callbackToken.IsCancellationRequested).IsTrue();
		}
		finally
		{
			release.Set();
			await limit.CancelAsync();
			await clientHandshake;
			await serverHandshake;
		}
	}

	[Test]
	[Covers("9846-4.2.1-4")]
	[Covers("9846-6.2-2")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	[Arguments(TestProtocol.TlsPipe12)]
	[Arguments(TestProtocol.TlsPipe13)]
	public async Task ServerWithExternalPsksAlone_RefusesAClientWithoutAPskWithHandshakeFailure(TestProtocol protocol, CancellationToken cancellationToken)
	{
		// The client needs certificate authentication, which a server context with neither a certificate nor a ServerConfigurationSelector cannot give.
		DtlsServerOptions serverOptions = new() { PskKeyResolver = static (_, _) => ValueTask.FromResult<ReadOnlyMemory<byte>?>(null) };
		await using ProtocolTransports transports = new(protocol, ClientOptions(protocol), serverOptions, ProtocolTransports.StillClock(protocol));

		(Exception? clientError, Exception? serverError) = await transports.TryHandshakeAsync(cancellationToken);

		// RFC 9846, Section 4.2.1: the server refuses what it cannot negotiate with handshake_failure, and the client learns of it from the alert instead of timing out.
		await Assert.That((serverError as TlsException)?.Alert).IsEqualTo(TlsAlertDescription.HandshakeFailure);
		await Assert.That((clientError as TlsException)?.Alert).IsEqualTo(TlsAlertDescription.HandshakeFailure);
	}

	[Test]
	[Covers("9325-7.5-1")]
	public async Task SlowCertificateValidation_LeavesTheTransportFreeAndItsTimersRunning(CancellationToken cancellationToken)
	{
		using SemaphoreSlim release = new(0);
		TaskCompletionSource validating = new(TaskCreationOptions.RunContinuationsAsynchronously);
		DtlsClientOptions clientOptions = ClientOptions(DtlsProtocols.Dtls13);
		// Stands for X509Chain waiting on a slow OCSP responder, as online revocation checking may.
		clientOptions.CertificateValidator = new TestValidators.Wrapping(Trusting(Cert), (_, result) =>
		{
			validating.TrySetResult();
			release.Wait(TimeSpan.FromSeconds(30));
			return result;
		});
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(clientOptions);
		using DtlsConfiguration serverContext = ServerContext();
		(IDatagramTransport clientTransport, IDatagramTransport serverTransport) = ChannelDatagramTransport.CreatePair();
		// The deadlines pass once the validation runs, rather than before the server's certificate reaches it under load.
		ManualTimeProvider time = new();
		DtlsEngineOptions options = new() { HandshakeTimeout = TimeSpan.FromSeconds(2), TimeProvider = time };
		await using DtlsTransport client = new(clientTransport, clientContext, options);
		await using DtlsTransport server = new(serverTransport, serverContext, options);
		Task<Exception?> serverHandshake = ProtocolTransports.CaptureAsync(server.HandshakeAsync(cancellationToken));
		Task<Exception?> clientHandshake = ProtocolTransports.CaptureAsync(client.HandshakeAsync(cancellationToken));
		try
		{
			await validating.Task.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);
			time.Advance(options.HandshakeTimeout);
			// The validation runs on the thread pool, outside the transport's lock, so the transport answers meanwhile, and its timers run: the handshake fails at its deadline while the validation goes on.
			int mtu = await Task.Run(() => client.DatagramMtu, cancellationToken).WaitAsync(TimeSpan.FromSeconds(5), cancellationToken);
			Exception? clientError = await clientHandshake.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);

			await Assert.That(mtu).IsEqualTo(options.DatagramMtu);
			await Assert.That((clientError as TlsException)?.Error).IsEqualTo(TlsError.HandshakeTimeout);
		}
		finally
		{
			release.Release();
			await serverHandshake;
		}
	}

	[Test]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	[Arguments(TestProtocol.TlsPipe13)]
	public async Task ValidatorException_ReachesHandshakeAsync(TestProtocol protocol, CancellationToken cancellationToken)
	{
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		// A TimeoutException, which the wait for the validation must not take for one of its own timers.
		clientOptions.CertificateValidator = new TestValidators.Delegating(static _ => throw new TimeoutException("The validator gave up."));
		await using ProtocolTransports transports = new(protocol, clientOptions, ServerOptions());
		using CancellationTokenSource serverStop = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
		Task<Exception?> serverHandshake = ProtocolTransports.CaptureAsync(transports.Server.HandshakeAsync(serverStop.Token));

		Exception? clientError = await ProtocolTransports.CaptureAsync(transports.Client.HandshakeAsync(cancellationToken)).WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);
		await serverStop.CancelAsync();
		await serverHandshake;

		await Assert.That(clientError?.Message).IsEqualTo("The validator gave up.");
	}

	[Test]
	[Covers("9846-6.2-2")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	[Arguments(TestProtocol.TlsPipe12)]
	[Arguments(TestProtocol.TlsPipe13)]
	public async Task SubjectAltNameThatDoesNotDecode_ReachesTheServerAsBadCertificate(TestProtocol protocol, CancellationToken cancellationToken)
	{
		using ECDsa key = TestCertificateFactory.PrivateEcdsaKey(Cert) ?? throw new InvalidOperationException("No ECDSA key.");
		using X509Certificate2 malformed = TestCertificateFactory.CreateWithMalformedSubjectAltName(key);
		DtlsClientOptions clientOptions = new() { TargetHost = "localhost", CertificateValidator = Trusting(malformed), EnabledProtocols = protocol.Versions };
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.EnabledProtocols = protocol.Versions;
		await using ProtocolTransports transports = new(protocol, clientOptions, serverOptions, ProtocolTransports.StillClock(protocol));
		// The server holds a sound certificate for the same key and sends the malformed one in its place, so that it signs as the malformed one certifies.
		byte[] certificate = protocol.Versions is DtlsProtocols.Dtls12 ? CertificateMessage.Encode12([malformed.RawData]) : CertificateMessage.Encode13([], [malformed.RawData]);
		transports.Server.WithCore(core => core.OutgoingMessageFilter = (type, body) => type is HandshakeType.Certificate ? certificate : body);

		(Exception? clientError, Exception? serverError) = await transports.TryHandshakeAsync(cancellationToken);

		// RFC 9846, Section 6.2: the validation that runs outside the lock of the transport or the stream refuses the corrupt certificate with bad_certificate, and the server hears it rather than time out.
		await Assert.That(clientError).IsTypeOf<AuthenticationException>();
		await Assert.That((serverError as TlsException ?? serverError?.InnerException as TlsException)?.Alert).IsEqualTo(TlsAlertDescription.BadCertificate);
	}

	[Test]
	[Covers("9846-6.2-2")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	[Arguments(TestProtocol.TlsPipe12)]
	[Arguments(TestProtocol.TlsPipe13)]
	public async Task CryptographicExceptionDuringValidation_ReachesTheServerAsInternalError(TestProtocol protocol, CancellationToken cancellationToken)
	{
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.CertificateValidator = new TestValidators.Delegating(static _ => throw new CryptographicException("The certificate does not decode."));
		await using ProtocolTransports transports = new(protocol, clientOptions, ServerOptions(), ProtocolTransports.StillClock(protocol));

		(Exception? clientError, Exception? serverError) = await transports.TryHandshakeAsync(cancellationToken);

		// The validation that runs outside the lock of the transport or the stream fails the session as AcceptWithDefaultValidation does, which tells the server.
		await Assert.That((clientError as TlsException)?.Error).IsEqualTo(TlsError.InternalError);
		await Assert.That((serverError as TlsException)?.Alert).IsEqualTo(TlsAlertDescription.InternalError);
	}

	[Test]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.TlsPipe13)]
	public async Task ClientCertificateNegotiation_KeepsTheDataThatArrivesBeforeTheAnswer_ForTheReadsToCome(TestProtocol protocol, CancellationToken cancellationToken)
	{
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, ClientOptionsWithCertificate(clientCertificate, protocol), ServerOptionsTrusting(clientCertificate, required: false), cancellationToken);
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(10), cancellationToken);
		byte[] large = new byte[40_000];
		Random.Shared.NextBytes(large);

		// The client writes before it reads the CertificateRequest, so that its data reaches the server ahead of its answer, in records of all sizes.
		await transports.Client.SendAsync("early"u8.ToArray(), timeout.Token);
		await transports.Client.SendAsync(large, timeout.Token);
		Task negotiation = transports.Server.NegotiateClientCertificateAsync(timeout.Token);
		Task<int> clientRead = transports.Client.ReceiveAsync(new byte[16], timeout.Token).AsTask();
		await negotiation.WaitAsync(timeout.Token);
		byte[] received = await ReceiveExactlyAsync(transports.Server, 5 + large.Length, timeout.Token);
		await transports.Server.SendAsync("pong"u8.ToArray(), timeout.Token);
		int answered = await clientRead.WaitAsync(timeout.Token);

		// The negotiation read the data on its way to the answer and kept it, in order, for the reads that follow.
		await Assert.That(transports.Server.RemoteCertificate?.Thumbprint).IsEqualTo(clientCertificate.Thumbprint);
		await Assert.That(received.AsMemory(0, 5)).IsEquivalentTo("early"u8.ToArray(), EqualityComparer<byte>.Default, CollectionOrdering.Matching);
		await Assert.That(received.AsSpan(5).SequenceEqual(large)).IsTrue();
		await Assert.That(answered).IsEqualTo(4);
	}

	[Test]
	[Arguments(TestProtocol.Tls13)]
	public async Task ClientCertificateNegotiation_KeepsTheDataInOrder_WhenTheDataAfterTheAnswerArrivesWithIt(TestProtocol protocol, CancellationToken cancellationToken)
	{
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, ClientOptionsWithCertificate(clientCertificate, protocol), ServerOptionsTrusting(clientCertificate, required: false), cancellationToken);
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(10), cancellationToken);
		MemoryDuplexStream serverInner = transports.Server.InnerStream ?? throw new InvalidOperationException("No inner stream.");
		serverInner.CoalescesReads = true;
		serverInner.PauseReads();

		// Data before the answer, the answer, and data after it, which one read of the server then takes together, as TCP may deliver them.
		await transports.Client.SendAsync("early"u8.ToArray(), timeout.Token);
		int sentBefore = transports.Client.Sent.Length;
		Task negotiation = transports.Server.NegotiateClientCertificateAsync(timeout.Token);
		Task<int> clientRead = transports.Client.ReceiveAsync(new byte[16], timeout.Token).AsTask();
		if (!SpinWait.SpinUntil(() => transports.Client.Sent.Length > sentBefore || clientRead.IsCompleted, TimeSpan.FromSeconds(10)))
		{
			throw new InvalidOperationException("The client did not answer the certificate request.");
		}

		await transports.Client.SendAsync("late"u8.ToArray(), timeout.Token);
		serverInner.ResumeReads();
		await negotiation.WaitAsync(timeout.Token);
		byte[] received = await ReceiveExactlyAsync(transports.Server, 9, timeout.Token);

		// The negotiation decrypted the data after the answer on its way out; it comes after what arrived before the answer.
		await Assert.That(transports.Server.RemoteCertificate?.Thumbprint).IsEqualTo(clientCertificate.Thumbprint);
		await Assert.That(Encoding.ASCII.GetString(received)).IsEqualTo("earlylate");
		await transports.Server.SendAsync("pong"u8.ToArray(), timeout.Token);
		await Assert.That(await clientRead.WaitAsync(timeout.Token)).IsEqualTo(4);
	}

	[Test]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.TlsPipe13)]
	public async Task ClientCertificateNegotiation_AfterAReadOfPartOfWhatTheLastOneKept_KeepsTheDataInOrder(TestProtocol protocol, CancellationToken cancellationToken)
	{
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, ClientOptionsWithCertificate(clientCertificate, protocol), ServerOptionsTrusting(clientCertificate, required: false), cancellationToken);
		CheckingPool pool = UsePool(transports.Server);
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(10), cancellationToken);
		const int recordLength = 10_000;
		byte[] data = RandomNumberGenerator.GetBytes(4 * recordLength);

		// Three records before the client reads the first CertificateRequest, each longer than the room that the buffer of the one before has left, so that the negotiation keeps them in more than one buffer.
		for (int index = 0; index < 3; ++index)
		{
			await SendRecordAsync(transports.Client, data.AsSpan(index * recordLength, recordLength), timeout.Token);
		}

		Task<int> clientRead = transports.Client.ReceiveAsync(new byte[16], timeout.Token).AsTask();
		await transports.Server.NegotiateClientCertificateAsync(timeout.Token).WaitAsync(timeout.Token);
		int buffersKept = pool.Rented - pool.Returned;

		// The server reads part of the first record's data, and asks again, after the client sent a fourth record, which the same read of the client answers.
		byte[] start = await ReceiveExactlyAsync(transports.Server, recordLength / 2, timeout.Token);
		await SendRecordAsync(transports.Client, data.AsSpan(3 * recordLength), timeout.Token);
		await transports.Server.NegotiateClientCertificateAsync(timeout.Token).WaitAsync(timeout.Token);
		byte[] rest = await ReceiveExactlyAsync(transports.Server, data.Length - start.Length, timeout.Token);
		await transports.Server.SendAsync("pong"u8.ToArray(), timeout.Token);
		int answered = await clientRead.WaitAsync(timeout.Token);

		// What the first negotiation kept and the read left goes before what came after it, which the second one kept.
		await Assert.That(buffersKept).IsGreaterThanOrEqualTo(2);
		await Assert.That(start.AsSpan().SequenceEqual(data.AsSpan(0, start.Length))).IsTrue();
		await Assert.That(rest.AsSpan().SequenceEqual(data.AsSpan(start.Length))).IsTrue();
		await Assert.That(answered).IsEqualTo(4);
	}

	[Test]
	[Covers("9846-4.7.2-7")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.TlsPipe13)]
	public async Task ClientCertificateNegotiation_KeepsSmallRecordsThatArriveBeforeTheAnswer_InFewBuffers(TestProtocol protocol, CancellationToken cancellationToken)
	{
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, ClientOptionsWithCertificate(clientCertificate, protocol), ServerOptionsTrusting(clientCertificate, required: false), cancellationToken);
		CheckingPool pool = UsePool(transports.Server);
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(10), cancellationToken);

		// The client writes a thousand records of 8 bytes before it reads the CertificateRequest.
		for (long i = 0; i < 1000; ++i)
		{
			await transports.Client.SendAsync(BitConverter.GetBytes(i), timeout.Token);
		}

		Task negotiation = transports.Server.NegotiateClientCertificateAsync(timeout.Token);
		Task<int> clientRead = transports.Client.ReceiveAsync(new byte[16], timeout.Token).AsTask();
		await negotiation.WaitAsync(timeout.Token);
		long held = pool.HeldBytes;
		byte[] received = await ReceiveExactlyAsync(transports.Server, 8000, timeout.Token);
		await transports.Server.SendAsync("pong"u8.ToArray(), timeout.Token);
		int answered = await clientRead.WaitAsync(timeout.Token);

		// RFC 9846, Section 4.7.2: the server takes the records that come before the answer, and keeps their data for the reads that follow, in order, in buffers that each take many records rather than one of 16 KiB for each, which go back cleared once read.
		await Assert.That(transports.Server.RemoteCertificate?.Thumbprint).IsEqualTo(clientCertificate.Thumbprint);
		await Assert.That(Enumerable.Range(0, 1000).Select(index => BitConverter.ToInt64(received, 8 * index))).IsEquivalentTo(Enumerable.Range(0, 1000).Select(static index => (long)index), EqualityComparer<long>.Default, CollectionOrdering.Matching);
		await Assert.That(held).IsLessThanOrEqualTo(2 * TlsEngineBase.MaxPlaintextRecordSize);
		await Assert.That(pool.HeldBytes).IsEqualTo(0L);
		await Assert.That(pool.ReturnedDirty).IsEqualTo(0);
		await Assert.That(answered).IsEqualTo(4);
	}

	[Test]
	[Covers("9846-4.7.2-7")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.TlsPipe13)]
	public async Task ClientCertificateNegotiation_ThatTheClientSendsMoreThan64KiBBeforeItAnswers_ReadsNoFurtherAhead_UntilTheApplicationReads(TestProtocol protocol, CancellationToken cancellationToken)
	{
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, ClientOptionsWithCertificate(clientCertificate, protocol), ServerOptionsTrusting(clientCertificate, required: false), cancellationToken);
		CheckingPool pool = UsePool(transports.Server);
		// A bound that holds while many tests run at once.
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(60), cancellationToken);
		// The client does not read the CertificateRequest and sends 2 MiB on a task of its own, as the transport of TlsPipe holds back a writer that is not read.
		byte[] data = new byte[TlsEngineBase.MaxPlaintextRecordSize];
		const int records = 128;
		Task<Exception?> sending = ProtocolTransports.CaptureAsync(Task.Run(async () =>
		{
			for (int i = 0; i < records; ++i)
			{
				await transports.Client.SendAsync(data, timeout.Token);
			}
		}, timeout.Token));
		Task<Exception?>? clientRead = null;
		try
		{
			Task<Exception?> negotiation = ProtocolTransports.CaptureAsync(transports.Server.NegotiateClientCertificateAsync(timeout.Token));
			bool readAhead = await WaitForAsync(() => pool.HeldBytes >= 64 * 1024, timeout.Token);
			// Time for a negotiation that read on to take much more of what the client sent.
			await Task.Delay(200, timeout.Token);
			long held = pool.HeldBytes;
			bool waited = !negotiation.IsCompleted;

			// The application reads all of it, after which the client reads the request, which it answers.
			int read = 0;
			byte[] buffer = new byte[TlsEngineBase.MaxPlaintextRecordSize];
			while (read < records * data.Length)
			{
				read += await transports.Server.ReceiveAsync(buffer, timeout.Token);
			}

			Exception? sent = await sending.WaitAsync(timeout.Token);
			byte[]? atClient = null;
			clientRead = ProtocolTransports.CaptureAsync(Task.Run(async () => atClient = await transports.Client.ReceiveAsync(timeout.Token), timeout.Token));
			Exception? error = await negotiation.WaitAsync(timeout.Token);
			await transports.Server.SendAsync("pong"u8.ToArray(), timeout.Token);
			Exception? readError = await clientRead.WaitAsync(timeout.Token);

			// The negotiation reads on toward the answer while it holds less than 64 KiB for the reads to come, and then only as the application reads, rather than keep all that the client sends; the reads take the data, and the answer behind it completes the negotiation.
			await Assert.That(readAhead).IsTrue();
			await Assert.That(held).IsLessThanOrEqualTo(192 * 1024L);
			await Assert.That(waited).IsTrue();
			await Assert.That(sent).IsNull();
			await Assert.That(error).IsNull();
			await Assert.That(transports.Server.RemoteCertificate?.Thumbprint).IsEqualTo(clientCertificate.Thumbprint);
			await Assert.That(readError).IsNull();
			await Assert.That(atClient).IsEquivalentTo("pong"u8.ToArray(), EqualityComparer<byte>.Default, CollectionOrdering.Matching);
		}
		finally
		{
			await timeout.CancelAsync();
			await sending;
			if (clientRead is not null)
			{
				await clientRead;
			}
		}
	}

	[Test]
	[RunsTls]
	[Covers("9846-4.7.2-7")]
	public async Task ClientCertificateNegotiation_OfAPipeThatIsOnlyTriedToRead_ReadsOnTowardTheAnswer_AsTheApplicationTakesWhatItReadAhead(CancellationToken cancellationToken)
	{
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(TestProtocol.TlsPipe13, ClientOptionsWithCertificate(clientCertificate, TestProtocol.TlsPipe13), ServerOptionsTrusting(clientCertificate, required: false), cancellationToken);
		TlsPipe server = transports.Server.Pipe ?? throw new InvalidOperationException("No pipe.");
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(60), cancellationToken);
		// The client sends 512 KiB, more than the read-ahead, before it reads the CertificateRequest, which it answers once the server took all of it.
		byte[] data = new byte[TlsEngineBase.MaxPlaintextRecordSize];
		const int records = 32;
		Task<Exception?> sending = ProtocolTransports.CaptureAsync(Task.Run(async () =>
		{
			for (int i = 0; i < records; ++i)
			{
				await transports.Client.SendAsync(data, timeout.Token);
			}
		}, timeout.Token));
		Task<Exception?>? clientRead = null;
		try
		{
			Task<Exception?> negotiation = ProtocolTransports.CaptureAsync(transports.Server.NegotiateClientCertificateAsync(timeout.Token));
			// The application only tries to read, so that no read of its waits: only taking what the negotiation read ahead has it read on.
			long read = 0;
			while (read < (long)records * data.Length)
			{
				if (server.Input.TryRead(out ReadResult result))
				{
					read += result.Buffer.Length;
					server.Input.AdvanceTo(result.Buffer.End);
				}
				else
				{
					await Task.Delay(1, timeout.Token);
				}
			}

			Exception? sent = await sending.WaitAsync(timeout.Token);
			clientRead = ProtocolTransports.CaptureAsync(transports.Client.ReceiveAsync(timeout.Token));
			Exception? error = await negotiation.WaitAsync(timeout.Token);

			await Assert.That(sent).IsNull();
			await Assert.That(error).IsNull();
			await Assert.That(transports.Server.RemoteCertificate?.Thumbprint).IsEqualTo(clientCertificate.Thumbprint);
		}
		finally
		{
			await timeout.CancelAsync();
			await sending;
			if (clientRead is not null)
			{
				await clientRead;
			}
		}
	}

	/// <summary>Has the stream or the pipe of <paramref name="transport" /> take the buffers of the plaintext it receives from a pool that tells what it holds.</summary>
	private static CheckingPool UsePool(ProtocolTransport transport)
	{
		CheckingPool pool = new();
		if (transport.Tls is { } stream)
		{
			stream.PlaintextPool = pool;
		}
		else
		{
			(transport.Pipe ?? throw new InvalidOperationException("No TLS transport.")).BlockPool = pool;
		}

		return pool;
	}

	/// <summary>Sends <paramref name="data" /> in one record of application data, whatever size the stream or the pipe would give the records of a write.</summary>
	private static Task SendRecordAsync(ProtocolTransport transport, ReadOnlySpan<byte> data, CancellationToken cancellationToken)
	{
		byte[] plaintext = data.ToArray();
		byte[] record = [];
		transport.WithCore(core => record = core.ProtectRecord(ContentType.ApplicationData, plaintext));
		return transport.SendRawAsync(record, cancellationToken);
	}

	private static async Task<byte[]> ReceiveExactlyAsync(ProtocolTransport transport, int length, CancellationToken cancellationToken)
	{
		byte[] buffer = new byte[length];
		int offset = 0;
		while (offset < length)
		{
			int received = await transport.ReceiveAsync(buffer.AsMemory(offset), cancellationToken);
			if (received < 0)
			{
				throw new EndOfStreamException("The data ended early.");
			}

			offset += received;
		}

		return buffer;
	}

	[Test]
	[Covers("9846-6.2-2")]
	[MatrixDataSource]
	public async Task ValidatorThatFails_ReachesTheServerAsInternalError(
		[Matrix(TestProtocol.Tls12, TestProtocol.Tls13, TestProtocol.Dtls12, TestProtocol.Dtls13)] TestProtocol protocol,
		[Matrix(ValidatorFailure.InvalidOperation, ValidatorFailure.Timeout, ValidatorFailure.OwnCancellation)] ValidatorFailure kind,
		CancellationToken cancellationToken)
	{
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.CertificateValidator = FailingWith(kind, out Exception thrown);
		await using ProtocolTransports transports = new(protocol, clientOptions, ServerOptions(), ProtocolTransports.HandshakeDeadline(protocol, TimeSpan.FromSeconds(10)));

		(Exception? clientError, Exception? serverError) = await transports.TryHandshakeAsync(cancellationToken);

		// RFC 9846, Section 6.2: a validator that fails, for whatever reason, is a fatal error that the client reports to the server with internal_error, rather than leave it waiting for its deadline in DTLS, or without end in TLS; the application gets the validator's exception as it is.
		await Assert.That(clientError).IsSameReferenceAs(thrown);
		await Assert.That((serverError as TlsException)?.Error).IsEqualTo(TlsError.AlertReceived);
		await Assert.That((serverError as TlsException)?.Alert).IsEqualTo(TlsAlertDescription.InternalError);
	}

	[Test]
	[Covers("9846-6.2-2")]
	[MatrixDataSource]
	public async Task ValidatorThatFailsAfterTheHandshake_ReachesTheClientAsInternalError([Matrix(TestProtocol.Tls13, TestProtocol.Dtls13, TestProtocol.TlsPipe13)] TestProtocol protocol, [Matrix(false, true)] bool cryptographic, CancellationToken cancellationToken)
	{
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		DtlsServerOptions serverOptions = ServerOptionsTrusting(clientCertificate, required: false);
		Exception thrown = cryptographic ? new CryptographicException("The certificate does not decode.") : new InvalidOperationException("The validator is misconfigured.");
		serverOptions.CertificateValidator = new TestValidators.Delegating(_ => throw thrown);
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, ClientOptionsWithCertificate(clientCertificate, protocol), serverOptions, cancellationToken);
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(10), cancellationToken);

		// A TLS client answers the CertificateRequest as it reads, which a DtlsTransport does in the background.
		Task<Exception?> clientReceive = ProtocolTransports.CaptureAsync(transports.Client.ReceiveAsync(new byte[16], timeout.Token).AsTask());
		Exception? serverError = await ProtocolTransports.CaptureAsync(transports.Server.NegotiateClientCertificateAsync(timeout.Token));
		Exception? clientError = await clientReceive;

		// The validation of the certificate that the client sent after the handshake fails as during the handshake: a CryptographicException as the session's own internal error, and any other exception as it is.
		// The client hears of it rather than wait.
		if (cryptographic)
		{
			await Assert.That((serverError as TlsException)?.Error).IsEqualTo(TlsError.InternalError);
		}
		else
		{
			await Assert.That(serverError).IsSameReferenceAs(thrown);
		}

		await Assert.That((clientError as TlsException)?.Alert).IsEqualTo(TlsAlertDescription.InternalError);
	}

	[Test]
	[Covers("9846-6.2-2")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.TlsPipe12)]
	[Arguments(TestProtocol.TlsPipe13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ClockThatThrowsAsTheTransportPreparesTheValidation_FailsTheHandshakeWithThatExceptionAsItIs_AndReachesTheServerAsInternalError(TestProtocol protocol, CancellationToken cancellationToken)
	{
		IOException failure = new("The clock failed.");
		PauseClockFailure time = new(failure) { Fails = true };
		await using ProtocolTransports transports = new(protocol, ClientOptions(protocol), ServerOptions(), new DtlsEngineOptions { TimeProvider = time });

		(Exception? clientError, Exception? serverError) = await transports.TryHandshakeAsync(cancellationToken);

		// RFC 9846, Section 6.2: the transport takes what the pause of the validation asks for before the validator runs, the deadline of the validation among it, which reads the UTC time of the clock; what the clock throws there fails the session with internal_error, whose alert reaches the server, and the handshake throws what the clock threw as it is.
		await Assert.That(clientError).IsSameReferenceAs(failure);
		await Assert.That(serverError is TlsException { Error: TlsError.AlertReceived, Alert: TlsAlertDescription.InternalError }).IsTrue();
	}

	[Test]
	[Covers("9846-6.2-2")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.TlsPipe13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ClockThatThrowsAsTheTransportPreparesTheValidationAfterTheHandshake_FailsTheNegotiationWithThatExceptionAsItIs_AndReachesTheClientAsInternalError(TestProtocol protocol, CancellationToken cancellationToken)
	{
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		IOException failure = new("The clock failed.");
		// The server's clock alone, so the client, which reads a clock of its own, as for the NewSessionTicket its read takes, meets no failure wherever its code runs.
		ArmedClockFailure time = new(failure);
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, ClientOptionsWithCertificate(clientCertificate, protocol), ServerOptionsTrusting(clientCertificate, required: false), cancellationToken, serverEngineOptions: new DtlsEngineOptions { TimeProvider = time });
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(10), cancellationToken);
		time.Arm();

		// A TLS client answers the CertificateRequest as it reads, which a DtlsTransport does in the background.
		Task<Exception?> clientReceive = ProtocolTransports.CaptureAsync(transports.Client.ReceiveAsync(new byte[16], timeout.Token).AsTask());
		Exception? serverError = await ProtocolTransports.CaptureAsync(transports.Server.NegotiateClientCertificateAsync(timeout.Token));
		Exception? clientError = await clientReceive;

		// RFC 9846, Section 6.2: what the clock throws as the server takes the deadline of the validation of the client's answer fails the session with internal_error, whose alert reaches the client, and the negotiation throws what the clock threw as it is, as during the handshake.
		await Assert.That(serverError).IsSameReferenceAs(failure);
		await Assert.That((clientError as TlsException)?.Alert).IsEqualTo(TlsAlertDescription.InternalError);
		await Assert.That(time.Failures).IsEqualTo(1);
	}

	/// <summary>An ArgumentException of the application's whose message cannot be read, as a type of its own may override it to throw.</summary>
	private sealed class UnreadableArgumentException() : ArgumentException("The key cannot be read.")
	{
		public override string Message => throw new InvalidOperationException("The message of the memory's exception cannot be read.");
	}

	/// <summary>
	/// A clock of the system's time whose UTC readings throw <paramref name="failure" /> while <see cref="Fails" /> is set, as a transport resolves a pause point (<see cref="Engine.PausePoints" />), where it takes the deadline of a validation before the validator runs, and go through for every other reader.
	/// </summary>
	/// <remarks>
	/// It tells the reader by the frames of the stack, which hold those of a pause point also for code that runs inline in a continuation of one: set from the start of the handshake, the reading that it fails is the first that comes under such frames, which is the deadline of the client's validation, before which no pause runs.
	/// After the handshake, code inline in the continuation of a pause point, as the rest of a test once the server's handshake completed first, takes the client's reading for a NewSessionTicket for it too (<see cref="ArmedClockFailure" />).
	/// </remarks>
	private sealed class PauseClockFailure(Exception failure) : TimeProvider
	{
		public bool Fails
		{
			get => Volatile.Read(ref field);
			set => Volatile.Write(ref field, value);
		}

		public override DateTimeOffset GetUtcNow()
		{
			return Fails && Environment.StackTrace.Contains("at Tls.Engine.PausePoints.", StringComparison.Ordinal) ? throw failure : base.GetUtcNow();
		}
	}

	/// <summary>
	/// A clock of the system's time whose first UTC reading once <see cref="Arm" /> was called throws <paramref name="failure" />, once, and whose other readings go through: given to a server alone and armed once its handshake completed, the reading that it fails is the deadline of the validation of the client's answer to a request after the handshake, the first that the server makes from then on, as its tickets went with the handshake, whatever thread or continuation runs what.
	/// </summary>
	private sealed class ArmedClockFailure(Exception failure) : TimeProvider
	{
		private int _armed;

		private int _failures;

		/// <summary>The readings that threw, one at most.</summary>
		public int Failures => Volatile.Read(ref _failures);

		public void Arm()
		{
			Volatile.Write(ref _armed, 1);
		}

		public override DateTimeOffset GetUtcNow()
		{
			if (Interlocked.Exchange(ref _armed, 0) is 1)
			{
				Interlocked.Increment(ref _failures);
				throw failure;
			}

			return base.GetUtcNow();
		}
	}

	[Test]
	[Covers("9846-6.1-7")]
	[Covers("9846-6.2-6")]
	[Arguments(TestProtocol.Tls13, false)]
	[Arguments(TestProtocol.Tls13, true)]
	[Arguments(TestProtocol.Dtls13, false)]
	[Arguments(TestProtocol.Dtls13, true)]
	[Arguments(TestProtocol.TlsPipe13, false)]
	[Arguments(TestProtocol.TlsPipe13, true)]
	public async Task ClientCertificateNegotiationCanceled_ClosesTheConnectionWithCloseNotify(TestProtocol protocol, bool duringValidation, CancellationToken cancellationToken)
	{
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		TestValidators.Stopping validator = new();
		DtlsServerOptions serverOptions = ServerOptionsTrusting(clientCertificate, required: false);
		if (duringValidation)
		{
			serverOptions.CertificateValidator = validator;
		}

		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, ClientOptionsWithCertificate(clientCertificate, protocol), serverOptions, cancellationToken);
		// The clock of the server's closing bounds stands still, so that the negotiation returns for its close_notify alone, however late a busy machine seals it.
		transports.Server.ClosingClock = new ManualTimeProvider();
		List<TlsAlert> sent = [];
		transports.Server.AlertSent += (_, alert) => sent.Add(alert);
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(10), cancellationToken);
		using CancellationTokenSource giveUp = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
		Task<int>? clientEnd = null;
		if (duringValidation)
		{
			// The client answers the CertificateRequest, a TLS client as it reads and a DTLS one in the background, and the server waits for its validator.
			clientEnd = transports.Client.ReceiveAsync(new byte[16], timeout.Token).AsTask();
		}
		else if (!protocol.IsStream)
		{
			// The server waits for an answer that is lost, as datagrams may be; a TLS client that does not read yet sends none.
			transports.Client.DropSends();
		}

		int sentBefore = transports.Server.Sent.Length;
		Task<Exception?> negotiation = ProtocolTransports.CaptureAsync(transports.Server.NegotiateClientCertificateAsync(giveUp.Token));
		if (duringValidation)
		{
			await validator.Validating.WaitAsync(timeout.Token);
		}
		else
		{
			// The CertificateRequest has gone out.
			while (transports.Server.Sent.Length == sentBefore)
			{
				await Task.Delay(10, timeout.Token);
			}
		}

		await giveUp.CancelAsync();
		Exception? error = await negotiation.WaitAsync(timeout.Token);
		List<TlsAlert> sentBeforeTheNegotiationReturned = [.. sent];
		// A TLS client that reads only now answers the request, and then reads the server's close_notify.
		int end = await (clientEnd ?? transports.Client.ReceiveAsync(new byte[16], timeout.Token).AsTask()).WaitAsync(timeout.Token);
		InvalidOperationException? read = await Assert.That(async () => await transports.Server.ReceiveAsync(new byte[16], timeout.Token)).Throws<InvalidOperationException>();
		InvalidOperationException? write = await Assert.That(async () => await transports.Server.SendAsync("pong"u8.ToArray(), timeout.Token)).Throws<InvalidOperationException>();
		InvalidOperationException? again = await Assert.That(async () => await transports.Server.NegotiateClientCertificateAsync(timeout.Token)).Throws<InvalidOperationException>();
		InvalidOperationException? shutdown = await Assert.That(async () => await transports.Server.ShutdownAsync(timeout.Token)).Throws<InvalidOperationException>();

		// RFC 9846, Section 6.1: "If a user cancels an operation after the handshake is complete, just closing the connection by sending a "close_notify" is more appropriate."
		// The session, which waits for the answer or for its validation, cannot go on without them, so the server closes the connection with close_notify alone before the negotiation returns, the validator stops, and the client reads the end of the data at once; what the server is asked from then on throws, rather than meet a suspension that no one resolves, and the same in both protocols.
		await Assert.That(error is OperationCanceledException).IsTrue();
		await Assert.That(string.Join(", ", sentBeforeTheNegotiationReturned)).IsEqualTo(CloseNotifySent.ToString());
		await Assert.That(string.Join(", ", sent)).IsEqualTo(CloseNotifySent.ToString());
		await Assert.That(end).IsEqualTo(-1);
		await Assert.That(read?.Message).IsEqualTo("The client certificate negotiation was given up, which closed the connection.");
		await Assert.That(write?.Message).IsEqualTo(read?.Message);
		await Assert.That(again?.Message).IsEqualTo(read?.Message);
		await Assert.That(shutdown?.Message).IsEqualTo(read?.Message);
		await Assert.That(transports.Server.RemoteCertificate).IsNull();
		// The validator's token is canceled, which the validator sees on its own thread, as it goes on by itself: the negotiation does not wait for it.
		if (duringValidation)
		{
			await validator.Stopped.WaitAsync(timeout.Token);
		}

		await Assert.That(validator.Stopped.IsCompleted).IsEqualTo(duringValidation);
	}

	[Test]
	[Covers("9846-6.1-7")]
	public async Task ClientCertificateNegotiationCanceledWhileTheTransportHoldsASend_ReturnsOnceItsCloseNotifyIsSealed(CancellationToken cancellationToken)
	{
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(ClientOptionsWithCertificate(clientCertificate, DtlsProtocols.Dtls13));
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(ServerOptionsTrusting(clientCertificate, required: false));
		(IDatagramTransport clientInner, IDatagramTransport serverInner) = ChannelDatagramTransport.CreatePair();
		EndableTransport clientSide = new(clientInner);
		RecordingTransport recorder = new(serverInner);
		HoldingSendTransport serverSide = new(recorder);
		ConcurrentQueue<TlsAlert> sent = new();
		await using DtlsTransport client = new(clientSide, clientContext, null);
		await using DtlsTransport server = new(serverSide, serverContext, null)
		{
			AlertObserved = alert =>
			{
				if (!alert.IsReceived)
				{
					sent.Enqueue(alert);
				}
			},
			// The clock of the closing bounds stands still, so that only the close_notify ends the negotiation, however long the transport holds the datagram before it.
			ClosingClock = new ManualTimeProvider()
		};
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(10), cancellationToken);
		await Task.WhenAll(client.HandshakeAsync(timeout.Token).AsTask(), server.HandshakeAsync(timeout.Token).AsTask());
		using CancellationTokenSource giveUp = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
		// The server waits for an answer that is lost, as datagrams may be.
		clientSide.DropSends();
		int sentBefore = recorder.Sent.Length;
		ValueTask negotiation = server.NegotiateClientCertificateAsync(giveUp.Token);
		while (recorder.Sent.Length == sentBefore)
		{
			await Task.Delay(10, timeout.Token);
		}

		// The request is out, and the transport holds the next datagram, a message, as one whose buffers are full, when the caller gives the negotiation up.
		serverSide.HoldNextSend();
		ValueTask send = server.SendAsync("held"u8.ToArray(), timeout.Token);
		await serverSide.Held.WaitAsync(timeout.Token);
		await giveUp.CancelAsync();
		bool returnedWhileHeld = negotiation.IsCompleted;
		serverSide.ReleaseSends();
		Exception? error = await ProtocolTransports.CaptureAsync(negotiation.AsTask()).WaitAsync(timeout.Token);
		TlsAlert[] sentBeforeTheNegotiationReturned = [.. sent];
		await send;
		byte[] buffer = new byte[16];
		int held = await client.ReceiveAsync(buffer, timeout.Token);
		int end = await client.ReceiveAsync(buffer, timeout.Token);

		// The close_notify that the cancellation asks for goes out after the datagram that the transport holds, so the negotiation returns only once the datagram went and the close_notify was sealed.
		await Assert.That(error is OperationCanceledException).IsTrue();
		await Assert.That(returnedWhileHeld).IsFalse();
		await Assert.That(string.Join(", ", sentBeforeTheNegotiationReturned)).IsEqualTo(CloseNotifySent.ToString());
		await Assert.That(held).IsEqualTo(4);
		await Assert.That(end).IsEqualTo(-1);
	}

	[Test]
	[Covers("9846-6.1-7")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.TlsPipe13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ClientCertificateNegotiationCanceledWhileTheTransportTakesNothingMore_ReturnsWithinTheClosingBoundAndKeepsWhatWaitsToGoOut(TestProtocol protocol, CancellationToken cancellationToken)
	{
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, ClientOptionsWithCertificate(clientCertificate, protocol), ServerOptionsTrusting(clientCertificate, required: false), cancellationToken);
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(20), cancellationToken);
		using CancellationTokenSource giveUp = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
		if (!protocol.IsStream)
		{
			// The TLS client, which does not read, sends no answer; the DTLS client's answer is lost.
			transports.Client.DropSends();
		}

		int sentBefore = transports.Server.Sent.Length;
		Task<Exception?> negotiation = ProtocolTransports.CaptureAsync(transports.Server.NegotiateClientCertificateAsync(giveUp.Token));
		while (transports.Server.Sent.Length == sentBefore)
		{
			await Task.Delay(10, timeout.Token);
		}

		// The client stops reading: the transport takes nothing more, and application data waits ahead of the close_notify that the cancellation asks for.
		transports.Server.HangSends();
		byte[] data = new byte[protocol.IsStream ? 256 * 1024 : 100];
		Task<Exception?> send = ProtocolTransports.CaptureAsync(transports.Server.SendAsync(data, CancellationToken.None).AsTask());
		await Task.Delay(200, timeout.Token);
		bool sendPending = !send.IsCompleted;

		await giveUp.CancelAsync();
		Task finished = await Task.WhenAny(negotiation, Task.Delay(TimeSpan.FromSeconds(5), timeout.Token));
		bool returned = finished == negotiation;
		Exception? error = returned ? await negotiation : null;
		bool stillSending = !send.IsCompleted;

		// The token bounds the call: the negotiation returns once the closing bound passed, rather than wait for a peer that reads no more, and the connection closes on without dropping the data that waits ahead of its close_notify.
		await Assert.That(sendPending).IsTrue();
		await Assert.That(returned).IsTrue();
		await Assert.That(error is OperationCanceledException).IsTrue();
		await Assert.That(stillSending).IsTrue();
	}

	[Test]
	[Covers("9846-6.1-7")]
	[Covers("9846-6.2-2")]
	public async Task ClientCertificateNegotiationCanceled_WhoseCloseMeetsADatagramTooBigWhileTheClockThrows_SendsTheAlertOfTheFailureInPlaceOfCloseNotify(CancellationToken cancellationToken)
	{
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(ClientOptionsWithCertificate(clientCertificate, DtlsProtocols.Dtls13));
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(ServerOptionsTrusting(clientCertificate, required: false));
		// The clocks stand, so that no timer sends the record queued below before the close does, and the server's alone fails.
		FailingClock serverTime = new();
		(IDatagramTransport clientInner, IDatagramTransport serverInner) = ChannelDatagramTransport.CreatePair();
		EndableTransport clientSide = new(clientInner);
		RecordingTransport recorder = new(serverInner);
		FailNextSendTransport serverSide = new(recorder);
		await using DtlsTransport client = new(clientSide, clientContext, new DtlsEngineOptions { TimeProvider = new ManualTimeProvider() });
		await using DtlsTransport server = new(serverSide, serverContext, new DtlsEngineOptions { TimeProvider = serverTime });
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(10), cancellationToken);
		await Task.WhenAll(client.HandshakeAsync(timeout.Token).AsTask(), server.HandshakeAsync(timeout.Token).AsTask());
		using CancellationTokenSource giveUp = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
		// The server waits for an answer that is lost, as datagrams may be.
		clientSide.DropSends();
		int sentBefore = recorder.Sent.Length;
		Task<Exception?> negotiation = ProtocolTransports.CaptureAsync(server.NegotiateClientCertificateAsync(giveUp.Token).AsTask());
		while (recorder.Sent.Length == sentBefore)
		{
			await Task.Delay(10, timeout.Token);
		}

		// The request is out; a record that the session queues, and the cancellation, in one step, so that the close sends the record ahead of its close_notify.
		// The path refuses the record as too big as the clock fails, so that the session, which has its flights go out again in smaller records, reads the clock first, and fails with what the clock threw and internal_error.
		serverTime.Failure = static () => new ClockFailure();
		serverSide.FailNextSend(new SocketException((int)SocketError.MessageSize), () => serverTime.Fails = true);
		server.WithSession(session =>
		{
			session.Core.SendPostHandshakeMessage(HandshakeType.NewSessionTicket, new NewSessionTicketMessage { LifetimeSeconds = 60, Nonce = [1], Ticket = [1, 2, 3] }.Encode13());
			giveUp.Cancel();
		});
		Exception? error = await negotiation.WaitAsync(timeout.Token);
		Exception? atClient = await ProtocolTransports.CaptureAsync(client.ReceiveAsync(new byte[16], timeout.Token).AsTask());

		// RFC 9846, Section 6.2: the failure of the session that the close met is no datagram lost: the close, best effort, sends the alert that the session queued in place of close_notify, which the failed session seals no more, and the negotiation throws its caller's cancellation, which ended it.
		await Assert.That(error is OperationCanceledException).IsTrue();
		await Assert.That((atClient as TlsException)?.Alert).IsEqualTo(TlsAlertDescription.InternalError);
	}

	[Test]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	[Arguments(TestProtocol.TlsPipe13)]
	public async Task ClientCertificateNegotiationCanceledBeforeItsRequest_LeavesTheConnectionAlone(TestProtocol protocol, CancellationToken cancellationToken)
	{
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, ClientOptionsWithCertificate(clientCertificate, protocol), ServerOptionsTrusting(clientCertificate, required: false), cancellationToken);
		List<TlsAlert> sent = [];
		transports.Server.AlertSent += (_, alert) => sent.Add(alert);
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(10), cancellationToken);
		CancellationToken giveUp = new(canceled: true);

		Exception? error = await ProtocolTransports.CaptureAsync(transports.Server.NegotiateClientCertificateAsync(giveUp)).WaitAsync(timeout.Token);
		bool requested = true;
		transports.Server.WithCore(core => requested = core.IsClientAuthenticationOutstanding);
		await transports.Client.SendAsync("ping"u8.ToArray(), timeout.Token);
		byte[] atServer = await transports.Server.ReceiveAsync(timeout.Token);
		await transports.Server.SendAsync("pong"u8.ToArray(), timeout.Token);
		byte[] atClient = await transports.Client.ReceiveAsync(timeout.Token);
		// A TLS client answers the next request as it reads, which a DtlsTransport does in the background.
		_ = ProtocolTransports.CaptureAsync(transports.Client.ReceiveAsync(timeout.Token));
		Exception? next = await ProtocolTransports.CaptureAsync(transports.Server.NegotiateClientCertificateAsync(timeout.Token));

		// A cancellation before the request leaves no request behind, and the connection as it was: it carries data, and a negotiation that follows gets the client's certificate.
		await Assert.That(error is OperationCanceledException).IsTrue();
		await Assert.That(requested).IsFalse();
		await Assert.That(sent).IsEmpty();
		await Assert.That(atServer).IsEquivalentTo("ping"u8.ToArray(), EqualityComparer<byte>.Default, CollectionOrdering.Matching);
		await Assert.That(atClient).IsEquivalentTo("pong"u8.ToArray(), EqualityComparer<byte>.Default, CollectionOrdering.Matching);
		await Assert.That(next).IsNull();
		await Assert.That(transports.Server.RemoteCertificate?.Thumbprint).IsEqualTo(clientCertificate.Thumbprint);
	}

	[Test]
	[Covers("9846-6.2-2")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.TlsPipe13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ClientCertificateRequestMadeWhileTheClockThrows_FailsTheConnectionWithWhatTheClockThrew_WhereTheRequestReadsIt(TestProtocol protocol, CancellationToken cancellationToken)
	{
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		FailingClock clock = new();
		ClockFailure thrown = new();
		clock.Failure = () => thrown;
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, ClientOptionsWithCertificate(clientCertificate, protocol), ServerOptionsTrusting(clientCertificate, required: false), cancellationToken, serverEngineOptions: new DtlsEngineOptions { TimeProvider = clock });
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(10), cancellationToken);
		// A message each way, after which nothing is on its way that a throwing clock would meet as it arrives; the clock stands still, so no timer fires.
		await transports.AssertRoundTripAsync(timeout.Token);
		// The server's clock throws as the server makes its request, and works again once the request is made.
		// The call may run the pumps inline, so a TLS client that read would answer, and the server validate the answer, within it.
		clock.Fails = true;
		Task<Exception?> negotiation = ProtocolTransports.CaptureAsync(transports.Server.NegotiateClientCertificateAsync(timeout.Token));
		clock.Fails = false;
		// A TLS client answers the request as it reads, which a DtlsTransport does in the background.
		Task<byte[]>? clientRead = protocol.IsStream ? transports.Client.ReceiveAsync(timeout.Token) : null;
		Exception? error = await negotiation.WaitAsync(timeout.Token);

		if (protocol.IsStream)
		{
			// TLS keeps no flight to time, so its request reads no clock, and the negotiation completes as with a clock that works.
			await transports.Client.SendAsync("ping"u8.ToArray(), timeout.Token);
			byte[] atServer = await transports.Server.ReceiveAsync(timeout.Token);
			await transports.Server.SendAsync("pong"u8.ToArray(), timeout.Token);
			byte[] atClient = await (clientRead ?? transports.Client.ReceiveAsync(timeout.Token)).WaitAsync(timeout.Token);
			await Assert.That(error).IsNull();
			await Assert.That(transports.Server.RemoteCertificate?.Thumbprint).IsEqualTo(clientCertificate.Thumbprint);
			await Assert.That(atServer).IsEquivalentTo("ping"u8.ToArray(), EqualityComparer<byte>.Default, CollectionOrdering.Matching);
			await Assert.That(atClient).IsEquivalentTo("pong"u8.ToArray(), EqualityComparer<byte>.Default, CollectionOrdering.Matching);
			return;
		}

		Exception? sending = await ProtocolTransports.CaptureAsync(transports.Server.SendAsync("pong"u8.ToArray(), timeout.Token).AsTask());
		Exception? receiving = await ProtocolTransports.CaptureAsync(transports.Server.ReceiveAsync(timeout.Token));
		Exception? atPeer = await ProtocolTransports.CaptureAsync(transports.Client.ReceiveAsync(timeout.Token));

		// DTLS times the flight of its request, which reads the clock as it goes out: what the clock throws there fails the session, as anything does that a request of the application's meets past its checks, and the negotiation throws it as it is, as the sends and the receives do from then on, while the alert of the failure reaches the client, as for any failure of the session.
		await Assert.That(error).IsSameReferenceAs(thrown);
		await Assert.That(sending).IsSameReferenceAs(thrown);
		await Assert.That(receiving).IsSameReferenceAs(thrown);
		await Assert.That((atPeer as TlsException)?.Alert).IsEqualTo(TlsAlertDescription.InternalError);
	}

	[Test]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.TlsPipe13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ClientCertificateRequestThatFailsTheSession_SendsItsAlert(TestProtocol protocol, CancellationToken cancellationToken)
	{
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		// The clocks of DTLS stand still, so that the server does not send its alert again for a record of the client's that comes late (RFC 9147, Section 5.10).
		DtlsEngineOptions? options = protocol.IsStream ? null : new DtlsEngineOptions { TimeProvider = new ManualTimeProvider() };
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, ClientOptionsWithCertificate(clientCertificate, protocol), ServerOptionsTrusting(clientCertificate, required: false), cancellationToken, options);
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(10), cancellationToken);
		await transports.AssertRoundTripAsync(timeout.Token);
		ConcurrentQueue<TlsAlert> sent = new();
		transports.Server.AlertSent += (_, alert) => sent.Enqueue(alert);
		// The server's write keys at the last record that they protect, which only an alert takes: the request cannot be sealed, which fails the session with close_notify for that record (RFC 9325, Section 4.4).
		// TLS numbers its records implicitly (RFC 5246, Section 6.1), so the client's read keys move on with them; a DTLS client cannot read a record that far ahead of those it read.
		ulong next = 0;
		transports.Server.WithCore(core =>
		{
			RecordProtection keys = ApplicationWriteKeys(core);
			next = keys.SequenceLimit - 1;
			keys.NextSequence = next;
		});
		if (protocol.IsStream)
		{
			transports.Client.WithCore(core => StreamReadKeys(core).NextSequence = next);
		}

		int sentBefore = transports.Server.Sent.Length;
		Exception? error = await ProtocolTransports.CaptureAsync(transports.Server.NegotiateClientCertificateAsync(timeout.Token));
		// The alert follows the exception where the outbound pump is still busy with the send before it.
		bool alertWentOut = await WaitForAsync(() => transports.Server.Sent.Length > sentBefore, timeout.Token);
		int end = protocol.IsStream ? await transports.Client.ReceiveAsync(new byte[16], timeout.Token) : -1;

		// The failure of the session sends its alert, as every other does, here the close_notify that the last record takes, which a TLS client reads as the end of the data, as DtlsTransport sends it under its gate.
		await Assert.That((error as TlsException)?.Error).IsEqualTo(TlsError.KeyUsageLimitReached);
		await Assert.That(alertWentOut).IsTrue();
		await Assert.That(string.Join(", ", sent)).IsEqualTo(CloseNotifySent.ToString());
		await Assert.That(end).IsEqualTo(-1);
	}

	[Test]
	[Covers("9846-6.1-7")]
	[Arguments(TestProtocol.Tls13, false)]
	[Arguments(TestProtocol.Tls13, true)]
	[Arguments(TestProtocol.TlsPipe13, false)]
	[Arguments(TestProtocol.TlsPipe13, true)]
	public async Task ClientCertificateNegotiationWhoseReadingEndsBeforeTheAnswer_ThrowsAnIOException_AndClosesTheConnectionWithCloseNotify(TestProtocol protocol, bool clientCloses, CancellationToken cancellationToken)
	{
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, ClientOptionsWithCertificate(clientCertificate, protocol), ServerOptionsTrusting(clientCertificate, required: false), cancellationToken);
		// The clock of the server's closing bounds stands still, so that the negotiation returns for its close_notify alone, however late a busy machine seals it.
		transports.Server.ClosingClock = new ManualTimeProvider();
		ConcurrentQueue<TlsAlert> sent = new();
		transports.Server.AlertSent += (_, alert) => sent.Enqueue(alert);
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(10), cancellationToken);
		if (clientCloses)
		{
			// The client sends close_notify rather than answer, after which it answers nothing.
			await transports.Client.ShutdownAsync(timeout.Token);
		}
		else
		{
			// The transport under the server ends before the client answers, as when the connection goes away under it.
			transports.Server.EndInnerTransport();
		}

		Exception? error = await ProtocolTransports.CaptureAsync(transports.Server.NegotiateClientCertificateAsync(timeout.Token));
		TlsAlert[] sentBeforeTheNegotiationReturned = [.. sent];
		bool outstanding = true;
		transports.Server.WithCore(core => outstanding = core.IsClientAuthenticationOutstanding);
		// The client reads the request, which it answers into a transport that the server no longer reads, or not at all once it closed, and then whatever the server sent after it.
		int end = await transports.Client.ReceiveAsync(new byte[16], timeout.Token);
		InvalidOperationException? write = await Assert.That(async () => await transports.Server.SendAsync("pong"u8.ToArray(), timeout.Token)).Throws<InvalidOperationException>();

		// No answer can come once the reading ended, so the negotiation throws what ended it, and closes the connection as any other way out once the request entered the session does: with close_notify, which the client reads as the end of the data, before the negotiation returns, and the session ends, so that what the server is asked from then on throws.
		await Assert.That(error).IsTypeOf<IOException>();
		await Assert.That(outstanding).IsFalse();
		await Assert.That(string.Join(", ", sentBeforeTheNegotiationReturned)).IsEqualTo(CloseNotifySent.ToString());
		await Assert.That(end).IsEqualTo(-1);
		await Assert.That(write?.Message).IsEqualTo("The client certificate negotiation was given up, which closed the connection.");
	}

	/// <summary>How the reading of a DtlsTransport server ends while a client certificate negotiation waits for the client's answer.</summary>
	public enum ReadingEnd
	{
		/// <summary>The inner transport ends, as when the network goes away under the server without a word: its receives return -1.</summary>
		InnerTransportEnds,

		/// <summary>The inner transport fails, as a socket that breaks: its receives throw.</summary>
		InnerTransportFails,

		/// <summary>
		/// The client sends close_notify rather than answer, after which the server reads on for an answer that the client numbered before it, until the inner transport ends.
		/// </summary>
		ClientClosesFirst
	}

	[Test]
	[Covers("9846-6.1-7")]
	[Arguments(ReadingEnd.InnerTransportEnds)]
	[Arguments(ReadingEnd.InnerTransportFails)]
	[Arguments(ReadingEnd.ClientClosesFirst)]
	public async Task ClientCertificateNegotiationWhoseReadingEndsBeforeTheAnswer_ThrowsWhatEndedIt(ReadingEnd end, CancellationToken cancellationToken)
	{
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		// The clocks stand, so that the request goes out once, and only the end of the inner transport ends the reading on after the client's close_notify.
		DtlsEngineOptions options = new() { TimeProvider = new ManualTimeProvider() };
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(TestProtocol.Dtls13, ClientOptionsWithCertificate(clientCertificate, TestProtocol.Dtls13), ServerOptionsTrusting(clientCertificate, required: false), cancellationToken, options);
		// The clock of the server's closing bounds stands too, so that a negotiation that closes the connection returns for its close_notify alone, however late a busy machine seals it.
		transports.Server.ClosingClock = new ManualTimeProvider();
		ConcurrentQueue<TlsAlert> sent = new();
		transports.Server.AlertSent += (_, alert) => sent.Enqueue(alert);
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(10), cancellationToken);
		if (end is ReadingEnd.ClientClosesFirst)
		{
			// The request is lost, so the client, which would answer it in the background, does not.
			transports.Server.DropSends();
		}
		else
		{
			// The client's answer is lost.
			transports.Client.DropSends();
		}

		int sentBefore = transports.Server.Sent.Length;
		Task<Exception?> negotiation = ProtocolTransports.CaptureAsync(transports.Server.NegotiateClientCertificateAsync(timeout.Token));
		// The request has gone out.
		while (transports.Server.Sent.Length == sentBefore)
		{
			await Task.Delay(10, timeout.Token);
		}

		IOException broke = new("The socket broke.");
		int? dataEnded = null;
		switch (end)
		{
			case ReadingEnd.InnerTransportEnds:
				transports.Server.EndInnerTransport();
				break;
			case ReadingEnd.InnerTransportFails:
				transports.Server.FailInnerTransport(broke);
				break;
			default:
				await transports.Client.ShutdownAsync(timeout.Token);
				// The server read the client's close_notify, which ended its data, and reads on for the answer.
				dataEnded = await transports.Server.ReceiveAsync(new byte[16], timeout.Token);
				transports.Server.EndInnerTransport();
				break;
		}

		Exception? error = await negotiation.WaitAsync(timeout.Token);
		TlsAlert[] sentBeforeTheNegotiationReturned = [.. sent];
		bool outstanding = true;
		transports.Server.WithCore(core => outstanding = core.IsClientAuthenticationOutstanding);
		Exception? write = await ProtocolTransports.CaptureAsync(transports.Server.SendAsync("pong"u8.ToArray(), timeout.Token).AsTask());
		Exception? shutdown = await ProtocolTransports.CaptureAsync(transports.Server.ShutdownAsync(timeout.Token));
		Exception? again = await ProtocolTransports.CaptureAsync(transports.Server.NegotiateClientCertificateAsync(timeout.Token));

		// The reading that takes the answer ended, so none can come: the negotiation throws what ended it.
		// An end or a failure of the inner transport ends the connection, which everything throws from then on, with nothing more sent; the end of the reading after the client's close_notify closes the connection as any other way out once the request entered the session does, with close_notify before the negotiation returns, and the session ends, so that what the server is asked from then on throws.
		switch (end)
		{
			case ReadingEnd.InnerTransportEnds or ReadingEnd.InnerTransportFails:
				await Assert.That(sentBeforeTheNegotiationReturned).IsEmpty();
				await Assert.That(write).IsSameReferenceAs(error);
				await Assert.That(shutdown).IsSameReferenceAs(error);
				await Assert.That(again).IsSameReferenceAs(error);
				if (end is ReadingEnd.InnerTransportEnds)
				{
					await Assert.That(error?.Message).IsEqualTo("The transport closed before the peer's close_notify.");
				}
				else
				{
					await Assert.That(error).IsTypeOf<IOException>();
					await Assert.That(error?.InnerException).IsSameReferenceAs(broke);
				}

				break;
			default:
				await Assert.That(string.Join(", ", sentBeforeTheNegotiationReturned)).IsEqualTo(CloseNotifySent.ToString());
				await Assert.That(outstanding).IsFalse();
				await Assert.That(dataEnded).IsEqualTo(-1);
				await Assert.That(error?.Message).IsEqualTo("The DTLS connection closed before the client certificate negotiation completed.");
				await Assert.That(write?.Message).IsEqualTo("The client certificate negotiation was given up, which closed the connection.");
				await Assert.That(shutdown?.Message).IsEqualTo(write?.Message);
				await Assert.That(again?.Message).IsEqualTo(write?.Message);
				break;
		}
	}

	[Test]
	public async Task ClientCertificateNegotiationWhoseReceiveLoopFailsAsDisposingBegins_ThrowsAsTheReceivesDo(CancellationToken cancellationToken)
	{
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		DtlsEngineOptions options = new() { TimeProvider = new ManualTimeProvider() };
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(TestProtocol.Dtls13, ClientOptionsWithCertificate(clientCertificate, TestProtocol.Dtls13), ServerOptionsTrusting(clientCertificate, required: false), cancellationToken, options);
		DtlsTransport server = transports.Server.Dtls ?? throw new InvalidOperationException("The server is not DTLS.");
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(10), cancellationToken);
		(Task<Exception?> negotiation, Task<Exception?> receive) = await StartNegotiationThatWaitsForTheReceiveLoopAsync(transports, timeout.Token);
		// Disposing holds at its close_notify, before it stops the inbound pump and the negotiation's wait, as when the inner transport takes its time; the inner transport fails meanwhile, which ends the inbound pump.
		transports.Server.HangNextSend(static () => { }, static token => new OperationCanceledException(token));
		Task disposing = server.DisposeAsync().AsTask();
		transports.Server.FailInnerTransport(new IOException("The socket broke as disposing began."));

		Exception? received = await receive.WaitAsync(timeout.Token);
		Exception? error = await negotiation.WaitAsync(timeout.Token);
		await disposing.WaitAsync(timeout.Token);

		// Disposing began before the failure ended the receives, so it ends them as disposing ends an operation, and the negotiation that waited for the pump the same.
		await Assert.That(received).IsTypeOf<ObjectDisposedException>();
		await Assert.That(error).IsTypeOf<ObjectDisposedException>();
	}

	/// <summary>
	/// Starts a client certificate negotiation of the server of <paramref name="transports" />, whose request goes out and whose answer the client's lost sends leave to wait for the inbound pump, and a receive of the server's, which waits for the pump too.
	/// </summary>
	private static async Task<(Task<Exception?> Negotiation, Task<Exception?> Receive)> StartNegotiationThatWaitsForTheReceiveLoopAsync(ProtocolTransports transports, CancellationToken cancellationToken)
	{
		DtlsTransport server = transports.Server.Dtls ?? throw new InvalidOperationException("The server is not DTLS.");
		transports.Client.DropSends();
		int sentBefore = transports.Server.Sent.Length;
		Task<Exception?> negotiation = ProtocolTransports.CaptureAsync(transports.Server.NegotiateClientCertificateAsync(cancellationToken));
		// The request has gone out.
		while (transports.Server.Sent.Length == sentBefore)
		{
			await Task.Delay(10, cancellationToken);
		}

		return (negotiation, ProtocolTransports.CaptureAsync(server.ReceiveAsync(new byte[16], cancellationToken).AsTask()));
	}

	private static TlsAlert CloseNotifySent => new(TlsAlertLevel.Warning, TlsAlertDescription.CloseNotify, false);

	[Test]
	[Covers("9846-6.1-3")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	[Arguments(TestProtocol.TlsPipe12)]
	[Arguments(TestProtocol.TlsPipe13)]
	public async Task ValidatorThatStopsAtTheCallersCancellation_GivesTheHandshakeUpWithUserCanceled(TestProtocol protocol, CancellationToken cancellationToken)
	{
		TestValidators.Stopping validator = new();
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.CertificateValidator = validator;
		await using ProtocolTransports transports = new(protocol, clientOptions, ServerOptions(), ProtocolTransports.HandshakeDeadline(protocol, TimeSpan.FromSeconds(30)));
		using CancellationTokenSource giveUp = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
		Task<Exception?> serverHandshake = ProtocolTransports.CaptureAsync(transports.Server.HandshakeAsync(cancellationToken));
		Task<Exception?> clientHandshake = ProtocolTransports.CaptureAsync(transports.Client.HandshakeAsync(giveUp.Token));

		await validator.Validating.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);
		await giveUp.CancelAsync();
		Exception? clientError = await clientHandshake.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);
		Exception? serverError = await serverHandshake.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);

		// The validator's OperationCanceledException comes from the caller's cancellation, which gives the handshake up with user_canceled and close_notify (RFC 9846, Section 6.1), and is no failure to report with internal_error.
		await Assert.That(clientError?.GetType()).IsEqualTo(typeof(OperationCanceledException));
		await Assert.That((serverError as TlsException)?.Alert).IsEqualTo(TlsAlertDescription.CloseNotify);
	}

	public enum ValidatorFailure
	{
		/// <summary>It throws an InvalidOperationException before it awaits, as a misconfigured validator may.</summary>
		InvalidOperation,

		/// <summary>It throws a TimeoutException after it awaits, as one that gives up on a revocation server may.</summary>
		Timeout,

		/// <summary>It throws an OperationCanceledException of its own after it awaits, as one whose HTTP client times out does.</summary>
		OwnCancellation
	}

	private static ICertificateValidator FailingWith(ValidatorFailure kind, out Exception thrown)
	{
		switch (kind)
		{
			case ValidatorFailure.InvalidOperation:
				InvalidOperationException misconfigured = new("The validator is misconfigured.");
				thrown = misconfigured;
				return new TestValidators.Delegating(_ => throw misconfigured);
			case ValidatorFailure.Timeout:
				thrown = new TimeoutException("The revocation server did not answer.");
				return new FailingValidator(thrown);
			default:
				thrown = new OperationCanceledException("The validator's own request timed out.");
				return new FailingValidator(thrown);
		}
	}

	/// <summary>Throws <paramref name="failure" /> once it has awaited, as an asynchronous validator does.</summary>
	private sealed class FailingValidator(Exception failure) : ICertificateValidator
	{
		public async ValueTask<CertificateValidationResult> ValidateAsync(CertificateValidationContext context, CancellationToken cancellationToken = default)
		{
			await Task.Yield();
			throw failure;
		}
	}

	[Test]
	[Covers("9325-3.7-5")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	[Arguments(TestProtocol.TlsPipe)]
	public async Task CommonNameAlone_DoesNotMatchTheTargetHost(TestProtocol protocol, CancellationToken cancellationToken)
	{
		// RFC 9525, Section 2: a certificate for 127.0.0.1 whose CN says localhost must not pass for localhost.
		using X509Certificate2 certificate = TestCertificateFactory.CreateEcdsaSelfSigned("CN=localhost", static names => names.AddIpAddress(IPAddress.Loopback));
		DtlsClientOptions clientOptions = new() { TargetHost = "localhost", CertificateValidator = Trusting(certificate), EnabledProtocols = protocol.Versions };
		// Bypass the server's name check so the client reaches certificate validation (RFC 9325, Section 3.7).
		DtlsServerOptions serverOptions = new() { ServerCertificateContexts = [TestCredentials.Context(certificate)], AllowUnrecognizedServerName = true };

		await Assert.That(async () => await ProtocolTransports.ConnectAsync(protocol, clientOptions, serverOptions, cancellationToken)).Throws<AuthenticationException>();
	}

	[Test]
	[Covers("5246-7.2.2-3")]
	[Covers("5246-7.2.2-5")]
	[Covers("7301-3.2-2")]
	[Covers("7925-6-6")]
	[Covers("9325-3.8-2")]
	[Covers("9846-6-2")]
	[Covers("9846-6.2-2")]
	[CoversIndirectly("9846-6-6")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	[Arguments(TestProtocol.TlsPipe12)]
	[Arguments(TestProtocol.TlsPipe13)]
	public async Task ServerFailure_ReachesTheClientAsAnAlert(TestProtocol protocol, CancellationToken cancellationToken)
	{
		// Without a common application protocol the server fails.
		// Its no_application_protocol alert (RFC 7301, Section 3.2) must go out in a form the client can read, rather than leave the client to time out.
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.ApplicationProtocols = [new SslApplicationProtocol("a")];
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.ApplicationProtocols = [new SslApplicationProtocol("b")];
		await using ProtocolTransports transports = new(protocol, clientOptions, serverOptions, ProtocolTransports.StillClock(protocol));

		(Exception? clientError, _) = await transports.TryHandshakeAsync(cancellationToken);

		await Assert.That((clientError as TlsException)?.Alert).IsEqualTo(TlsAlertDescription.NoApplicationProtocol);
	}

	[Test]
	[Covers("5246-7.2.1-2")]
	[Covers("9846-6-1")]
	[Covers("9846-6.1-6")]
	[Covers("9846-6.1-7")]
	[Covers("9846-6.1-9")]
	[MatrixDataSource]
	public async Task ShutdownOrDisposing_EndsThePeersDataWithCloseNotify([Matrix(TestProtocol.Tls12, TestProtocol.Tls13, TestProtocol.Dtls12, TestProtocol.Dtls13, TestProtocol.TlsPipe12, TestProtocol.TlsPipe13)] TestProtocol protocol, [Matrix(false, true)] bool dispose, CancellationToken cancellationToken)
	{
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, ClientOptions(protocol), ServerOptions(), cancellationToken);
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(5), cancellationToken);

		await (dispose ? transports.Client.DisposeAsync().AsTask() : transports.Client.ShutdownAsync(timeout.Token));

		// RFC 5246, Section 7.2.1, and RFC 9846, Section 6.1: the peer learns of the end at once instead of by timing out.
		await Assert.That(await transports.Server.ReceiveAsync(new byte[16], timeout.Token)).IsEqualTo(-1);
	}

	[Test]
	[Covers("9147-4.3-4")]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task Handshake_ContinuesWithTheRestOfTheDatagramAfterValidation(DtlsProtocols protocol, CancellationToken cancellationToken)
	{
		// In DTLS 1.3 the server's Finished shares a datagram with the CertificateVerify that suspends the client for validation; in DTLS 1.2 the ServerHelloDone that suspends it ends the server's flight.
		// Dropping the rest of the datagram would leave the client waiting for a retransmission, which comes far too late here.
		DtlsEngineOptions options = new() { InitialRetransmissionTimeout = TimeSpan.FromSeconds(30) };
		using DtlsConfiguration clientContext = ClientContext(protocol);
		using DtlsConfiguration serverContext = ServerContext();
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(5), cancellationToken);

		(DtlsTransport client, DtlsTransport server) = await ConnectAsync(clientContext, serverContext, timeout.Token, options);
		await using (client)
		await using (server)
		{
			await AssertRoundTripAsync(client, server, timeout.Token);
		}
	}

	[Test]
	[Covers("5246-7.4-1")]
	[Covers("5246-7.4.2-3")]
	[Covers("5246-7.4.4-1")]
	[Covers("5246-7.4.7-1")]
	[Covers("5246-7.4.8-1")]
	[CoversIndirectly("9846-4-1")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	[Arguments(TestProtocol.TlsPipe12)]
	[Arguments(TestProtocol.TlsPipe13)]
	public async Task ClientCertificate_IsVerifiedByTheServer(TestProtocol protocol, CancellationToken cancellationToken)
	{
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();

		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, ClientOptionsWithCertificate(clientCertificate, protocol), ServerOptionsTrusting(clientCertificate, required: true), cancellationToken);

		await Assert.That(transports.Server.RemoteCertificate?.Thumbprint).IsEqualTo(clientCertificate.Thumbprint);
		await transports.AssertRoundTripAsync(cancellationToken);
	}

	[Test]
	[Covers("9846-4.5.1-3")]
	[Covers("9846-4.5.1.3-2")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	[Arguments(TestProtocol.TlsPipe12)]
	[Arguments(TestProtocol.TlsPipe13)]
	public async Task MissingRequiredClientCertificate_FailsOnTheServer(TestProtocol protocol, CancellationToken cancellationToken)
	{
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.ClientCertificateRequired = true;
		await using ProtocolTransports transports = new(protocol, ClientOptions(protocol), serverOptions);
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(10), cancellationToken);

		Task clientHandshake = transports.Client.HandshakeAsync(timeout.Token);
		await Assert.That(async () => await transports.Server.HandshakeAsync(timeout.Token)).Throws<AuthenticationException>();
		// A client of 1.3 finishes before the server's verdict, so the alert surfaces on its next receive.
		Exception? clientFailure = await Assert.That(async () =>
		{
			await clientHandshake;
			await transports.Client.ReceiveAsync(new byte[16], timeout.Token);
		}).Throws<Exception>();
		await Assert.That(ConformanceHandshake.AlertOf(clientFailure)).IsNotNull();
	}

	[Test]
	[Covers("5246-7.4.5-1")]
	[Covers("5246-D.2-C2")]
	[Covers("5246-F.1.1-C1")]
	[Covers("7925-4.4.4-1")]
	[Covers("9846-C.5-1")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	[Arguments(TestProtocol.TlsPipe12)]
	[Arguments(TestProtocol.TlsPipe13)]
	public async Task UntrustedServerCertificate_FailsWithAuthenticationException(TestProtocol protocol, CancellationToken cancellationToken)
	{
		DtlsClientOptions clientOptions = new() { TargetHost = "localhost", EnabledProtocols = protocol.Versions };
		await using ProtocolTransports transports = new(protocol, clientOptions, ServerOptions());
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(10), cancellationToken);

		Task serverHandshake = transports.Server.HandshakeAsync(timeout.Token);
		await Assert.That(async () => await transports.Client.HandshakeAsync(timeout.Token)).Throws<AuthenticationException>();
		// The alert that refuses the certificate ends the server's handshake too.
		Exception? serverFailure = await Assert.That(async () => await serverHandshake).Throws<Exception>();
		await Assert.That(ConformanceHandshake.AlertOf(serverFailure)).IsNotNull();
	}

	[Test]
	[Covers("9846-C.5-1")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	[Arguments(TestProtocol.TlsPipe12)]
	[Arguments(TestProtocol.TlsPipe13)]
	public async Task FingerprintValidator_AcceptsAPinnedCertificateWithoutAHostName(TestProtocol protocol, CancellationToken cancellationToken)
	{
		// As a WebRTC peer validates the fingerprint that the SDP gives (RFC 8842, Section 5.1), with no host name for the certificate to identify.
		DtlsClientOptions clientOptions = new()
		{
			EnabledProtocols = protocol.Versions,
			CertificateValidator = new FingerprintCertificateValidator([new CertificateFingerprint(HashAlgorithmName.SHA256, SHA256.HashData(Cert.RawData))])
		};

		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, clientOptions, ServerOptions(), cancellationToken);

		await transports.AssertRoundTripAsync(cancellationToken);
	}

	[Test]
	[Covers("5246-E.1-2")]
	[Covers("5746-3.6-7")]
	[Covers("7925-18-1")]
	[Covers("8996-5-1")]
	[Covers("8996-5-7")]
	[Covers("9147-5.2-5")]
	[Covers("9147-5.3-C1")]
	[Covers("9325-3.1.2-2")]
	[Covers("9325-3.1.2-3")]
	[Covers("9325-3.1.2-4")]
	[CoversIndirectly("9325-3.5-2")]
	[CoversIndirectly("9846-4.2.2-6")]
	[CoversIndirectly("9846-4.2.2-15")]
	[CoversIndirectly("9846-4.2.3-8")]
	[CoversIndirectly("9846-4.2.3-11")]
	[Covers("9846-4.3.1-2")]
	[Covers("9846-4.3.1-3")]
	[Covers("9846-4.3.1-5")]
	[Covers("9846-4.3.1-6")]
	[Covers("9846-4.3.1-7")]
	[Covers("9846-4.3.1-9")]
	[Covers("9846-4.3.1-11")]
	[CoversIndirectly("9846-4.3.1-12")]
	[Covers("9846-4.3.1-13")]
	[CoversIndirectly("9846-4.3.1-15")]
	[Covers("9846-4.3.1-17")]
	[Covers("9846-9.2-1")]
	[Covers("9846-9.2-9")]
	[Covers("9846-9.3-2")]
	[Covers("9846-E.2-1")]
	[Covers("9846-E.2-2")]
	[Arguments(TestProtocol.Tls, TestProtocol.Tls12, TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls12, TestProtocol.Tls, TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls, TestProtocol.Tls, TestProtocol.Tls13)]
	[Arguments(TestProtocol.Tls13, TestProtocol.Tls, TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls, TestProtocol.Dtls12, TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls12, TestProtocol.Dtls, TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls, TestProtocol.Dtls, TestProtocol.Dtls13)]
	[Arguments(TestProtocol.Dtls13, TestProtocol.Dtls, TestProtocol.Dtls13)]
	[Arguments(TestProtocol.TlsPipe, TestProtocol.TlsPipe12, TestProtocol.TlsPipe12)]
	[Arguments(TestProtocol.TlsPipe12, TestProtocol.TlsPipe, TestProtocol.TlsPipe12)]
	[Arguments(TestProtocol.TlsPipe, TestProtocol.TlsPipe, TestProtocol.TlsPipe13)]
	[Arguments(TestProtocol.TlsPipe13, TestProtocol.TlsPipe, TestProtocol.TlsPipe13)]
	public async Task Versions_NegotiateTheHighestCommonVersion(TestProtocol clientProtocols, TestProtocol serverProtocols, TestProtocol expected, CancellationToken cancellationToken)
	{
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.EnabledProtocols = serverProtocols.Versions;

		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(clientProtocols, ClientOptions(clientProtocols), serverOptions, cancellationToken);

		await Assert.That(transports.Client.NegotiatedProtocol).IsEqualTo(expected);
		await Assert.That(transports.Server.NegotiatedProtocol).IsEqualTo(expected);
	}

	[Test]
	[Covers("7925-18-4")]
	[Covers("9846-E.2-3")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	[Arguments(TestProtocol.TlsPipe)]
	public async Task NoCommonVersion_FailsTheHandshake(TestProtocol protocol, CancellationToken cancellationToken)
	{
		TestProtocol clientProtocol = protocol.WithVersions(DtlsProtocols.Dtls12);
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.EnabledProtocols = DtlsProtocols.Dtls13;
		await using ProtocolTransports transports = new(protocol, ClientOptions(clientProtocol), serverOptions);

		(Exception? clientFailure, Exception? serverFailure) = await transports.TryHandshakeAsync(cancellationToken);

		// 7925-18-4: "Servers MUST fail the handshake by sending a protocol_version fatal alert if a TLS/DTLS version >= 1.2 cannot be negotiated", which the client receives.
		await Assert.That(ConformanceHandshake.AlertOf(serverFailure)).IsEqualTo(TlsAlertDescription.ProtocolVersion);
		await Assert.That((clientFailure as TlsException ?? clientFailure?.InnerException as TlsException)?.Error).IsEqualTo(TlsError.AlertReceived);
		await Assert.That(ConformanceHandshake.AlertOf(clientFailure)).IsEqualTo(TlsAlertDescription.ProtocolVersion);
	}

	[Test]
	[Covers("5246-7.4.1.2-9")]
	[CoversIndirectly("5246-7.4.1.4-1")]
	[CoversIndirectly("5746-3.6-8")]
	[Covers("5764-4.1.1-1")]
	[Covers("5764-4.1.1-2")]
	[Covers("5764-4.1.1-3")]
	[Covers("5764-4.1.1-4")]
	[Covers("7301-3.1-1")]
	[Covers("7301-3.1-2")]
	[Covers("7301-3.1-5")]
	[Covers("7301-3.1-6")]
	[Covers("7301-3.1-7")]
	[Covers("7301-3.2-1")]
	[Covers("7301-3.2-3")]
	[Covers("7301-3.2-4")]
	[Covers("9325-3.8-1")]
	[CoversIndirectly("9846-4.3-5")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	[Arguments(TestProtocol.TlsPipe12)]
	[Arguments(TestProtocol.TlsPipe13)]
	public async Task ApplicationProtocolAndSrtp_FollowServerPreference(TestProtocol protocol, CancellationToken cancellationToken)
	{
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.ApplicationProtocols = [new SslApplicationProtocol("a"), new SslApplicationProtocol("b")];
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.ApplicationProtocols = [new SslApplicationProtocol("b"), new SslApplicationProtocol("a")];
		if (!protocol.IsStream)
		{
			// DTLS-SRTP belongs to DTLS alone (RFC 5764).
			clientOptions.SrtpProfiles = [DtlsSrtpProfile.AeadAes128Gcm, DtlsSrtpProfile.Aes128CmHmacSha1_80];
			serverOptions.SrtpProfiles = [DtlsSrtpProfile.Aes128CmHmacSha1_80];
		}

		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, clientOptions, serverOptions, cancellationToken);

		await Assert.That(transports.Client.NegotiatedApplicationProtocol).IsEqualTo(new SslApplicationProtocol("b"));
		await Assert.That(transports.Server.NegotiatedApplicationProtocol).IsEqualTo(new SslApplicationProtocol("b"));
		if (transports.Client.Dtls is { } client && transports.Server.Dtls is { } server)
		{
			await Assert.That(client.ConnectionInfo?.SrtpProfile).IsEqualTo(DtlsSrtpProfile.Aes128CmHmacSha1_80);
			await Assert.That(server.ConnectionInfo?.SrtpProfile).IsEqualTo(DtlsSrtpProfile.Aes128CmHmacSha1_80);
		}
	}

	[Test]
	[Covers("5705-5-1")]
	[Covers("9846-7.5-1")]
	[Covers("9846-F.1.4-1")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	[Arguments(TestProtocol.TlsPipe12)]
	[Arguments(TestProtocol.TlsPipe13)]
	public async Task ExportedKeyingMaterial_MatchesOnBothSides_UntilTheExportIsCompleted(TestProtocol protocol, CancellationToken cancellationToken)
	{
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, ClientOptions(protocol), ServerOptions(), cancellationToken);
		byte[] clientKeys = new byte[60];
		byte[] serverKeys = new byte[60];
		byte[] otherContext = new byte[60];
		transports.Client.ExportKeyingMaterial("EXTRACTOR-dtls_srtp"u8, clientKeys);
		transports.Server.ExportKeyingMaterial("EXTRACTOR-dtls_srtp"u8, serverKeys);
		transports.Client.ExportKeyingMaterial("EXTRACTOR-dtls_srtp"u8, "context"u8, otherContext);

		transports.Client.CompleteKeyingMaterialExport();
		transports.Server.CompleteKeyingMaterialExport();
		bool erased = false;
		transports.Client.WithCore(core => erased = !core.HoldsExporterSecret);

		// RFC 9846, Appendix F.1.4: the transport erases the exporter's secrets once the application has its keys, and the connection goes on.
		await Assert.That(clientKeys).Any(static value => value is not 0);
		await Assert.That(Convert.ToHexString(clientKeys)).IsEqualTo(Convert.ToHexString(serverKeys));
		await Assert.That(Convert.ToHexString(otherContext)).IsNotEqualTo(Convert.ToHexString(clientKeys));
		await Assert.That(transports.Client.IsKeyingMaterialExportComplete).IsTrue();
		await Assert.That(erased).IsTrue();
		await Assert.That(() => transports.Client.ExportKeyingMaterial("EXTRACTOR-dtls_srtp"u8, new byte[60])).Throws<InvalidOperationException>();
		await Assert.That(() => transports.Server.ExportKeyingMaterial("EXTRACTOR-dtls_srtp"u8, "context"u8, new byte[60])).Throws<InvalidOperationException>();
		await transports.AssertRoundTripAsync(cancellationToken);
	}

	[Test]
	[Covers("9846-E-6")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	[Arguments(TestProtocol.TlsPipe12)]
	[Arguments(TestProtocol.TlsPipe13)]
	public async Task Transports_ReportTheExtendedMainSecret(TestProtocol protocol, CancellationToken cancellationToken)
	{
		await using ProtocolTransports transports = new(protocol, ClientOptions(protocol), ServerOptions());
		bool before = transports.Client.UsesExtendedMainSecret;

		await transports.HandshakeAsync(cancellationToken);

		// RFC 9846, Appendix E: the API tells that the keys cover the transcript, in 1.2 by the Extended Main Secret extension and always in 1.3.
		await Assert.That(before).IsFalse();
		await Assert.That(transports.Client.UsesExtendedMainSecret).IsTrue();
		await Assert.That(transports.Server.UsesExtendedMainSecret).IsTrue();
	}

	[Test]
	[Covers("9147-5.10-3")]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task LostDatagrams_AreRecoveredByRetransmission(DtlsProtocols protocol, CancellationToken cancellationToken)
	{
		using DtlsConfiguration clientContext = ClientContext(protocol);
		using DtlsConfiguration serverContext = ServerContext();
		DtlsEngineOptions options = new() { InitialRetransmissionTimeout = TimeSpan.FromMilliseconds(50) };

		(DtlsTransport client, DtlsTransport server) = await ConnectAsync(clientContext, serverContext, cancellationToken, options, static inner => new DropNthSendTransport(inner, 0), static inner => new DropNthSendTransport(inner, 0));
		await using (client)
		await using (server)
		{
			await AssertRoundTripAsync(client, server, cancellationToken);
		}
	}
}
