using Microsoft.Extensions.Logging;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using Tls.Protocol;
using TUnit.Assertions.Enums;

namespace Tls.Tests;

/// <summary>The options, connections and checks of tests that run DTLS alone; those of tests of both protocols are in <see cref="ProtocolTestBase" />.</summary>
public abstract class DtlsTestBase : ProtocolTestBase
{
	public const DtlsProtocols AllProtocols = DtlsProtocols.Dtls12 | DtlsProtocols.Dtls13;

	protected DtlsClientOptions ClientOptions(DtlsProtocols protocols = AllProtocols)
	{
		return new DtlsClientOptions { TargetHost = "localhost", CertificateValidator = FixtureTrust, EnabledProtocols = protocols };
	}

	protected DtlsServerOptions ServerOptions(DtlsProtocols protocols = AllProtocols)
	{
		return new DtlsServerOptions { ServerCertificateContexts = [TestCredentials.Context(Cert)], EnabledProtocols = protocols };
	}

	/// <summary>Client options that offer <paramref name="certificate" /> when the server asks for one.</summary>
	protected DtlsClientOptions ClientOptionsWithCertificate(X509Certificate2 certificate, DtlsProtocols protocols = AllProtocols)
	{
		DtlsClientOptions options = ClientOptions(protocols);
		options.ClientCertificateContexts = [TestCredentials.Context(certificate)];
		return options;
	}

	protected DtlsConfiguration ClientContext(DtlsProtocols protocols = AllProtocols)
	{
		return DtlsConfiguration.CreateClient(ClientOptions(protocols));
	}

	/// <summary>A server context of <paramref name="protocols" />; <paramref name="failures" /> collects the failed handshakes that the server logs, null for none.</summary>
	private protected DtlsConfiguration ServerContext(DtlsProtocols protocols = AllProtocols, HandshakeFailures? failures = null)
	{
		DtlsServerOptions options = ServerOptions(protocols);
		return DtlsConfiguration.CreateServer(failures?.Logging(options) ?? options);
	}

	/// <summary>A server context of both versions that logs to <paramref name="loggerFactory" />.</summary>
	private protected DtlsConfiguration ServerContext(ILoggerFactory loggerFactory)
	{
		DtlsServerOptions options = ServerOptions();
		options.LoggerFactory = loggerFactory;
		return DtlsConfiguration.CreateServer(options);
	}

	protected DtlsEngine ClientEngine(DtlsProtocols protocols = AllProtocols, DtlsEngineOptions? options = null)
	{
		return ClientEngine(ClientOptions(protocols), options);
	}

	protected DtlsEngine ServerEngine(DtlsProtocols protocols = AllProtocols, DtlsEngineOptions? options = null)
	{
		return ServerEngine(ServerOptions(protocols), options);
	}

	/// <summary>A client engine of its own configuration, which the engine keeps alive.</summary>
	protected static DtlsEngine ClientEngine(DtlsClientOptions clientOptions, DtlsEngineOptions? options = null)
	{
		using DtlsConfiguration configuration = DtlsConfiguration.CreateClient(clientOptions);
		return new DtlsEngine(configuration, options);
	}

	/// <summary>A server engine of its own configuration, which the engine keeps alive.</summary>
	protected static DtlsEngine ServerEngine(DtlsServerOptions serverOptions, DtlsEngineOptions? options = null)
	{
		using DtlsConfiguration configuration = DtlsConfiguration.CreateServer(serverOptions);
		return new DtlsEngine(configuration, options);
	}

	/// <summary>
	/// Contexts whose handshakes the server fails with no_application_protocol on the ClientHello (RFC 7301, Section 3.2).
	/// <paramref name="failures" /> collects the failed handshakes that the server logs; null for none.
	/// </summary>
	private protected (DtlsConfiguration Client, DtlsConfiguration Server) MismatchedApplicationProtocols(DtlsProtocols protocol, HandshakeFailures? failures = null)
	{
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.ApplicationProtocols = [new SslApplicationProtocol("a")];
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.ApplicationProtocols = [new SslApplicationProtocol("b")];
		return (DtlsConfiguration.CreateClient(clientOptions), DtlsConfiguration.CreateServer(failures?.Logging(serverOptions) ?? serverOptions));
	}

	/// <summary>The largest ClientHello body that DtlsListener and a server DtlsTransport reassemble before the cookie: what one 2^14-byte record holds whole.</summary>
	protected const int LargestReassembledClientHello = DtlsClientHelloAssembler.MaxMessageSize;

	/// <summary>A message filter that pads each ClientHello to <see cref="LargestReassembledClientHello" /> bytes with an extension that servers ignore.</summary>
	private protected static byte[] PadClientHello(HandshakeType type, byte[] body)
	{
		return type is HandshakeType.ClientHello ? PadClientHello(body, LargestReassembledClientHello) : body;
	}

	/// <summary>Pads the body of a DTLS ClientHello to <paramref name="length" /> bytes with an extension that servers ignore.</summary>
	protected static byte[] PadClientHello(byte[] body, int length)
	{
		ClientHello hello = ClientHello.Parse(body);
		// A private-use code point no server knows; first, as pre_shared_key must stay last.
		hello.Extensions.Insert(0, new Extension(0xFFAA, new byte[length - body.Length - 4]));
		return hello.Encode();
	}

	protected (DtlsEngine Client, DtlsEngine Server) Connect(DtlsProtocols protocol, DtlsEngineOptions? serverOptions = null)
	{
		DtlsEngine client = ClientEngine(protocol);
		DtlsEngine server = ServerEngine(options: serverOptions);
		new SessionPump(client, server).Handshake();
		return (client, server);
	}

	/// <summary>Connects two transports over an in-memory channel and runs both handshakes.</summary>
	protected static async Task<(DtlsTransport Client, DtlsTransport Server)> ConnectAsync(DtlsConfiguration clientContext, DtlsConfiguration serverContext, CancellationToken cancellationToken, DtlsEngineOptions? options = null, Func<IDatagramTransport, IDatagramTransport>? wrapClient = null, Func<IDatagramTransport, IDatagramTransport>? wrapServer = null)
	{
		(IDatagramTransport clientTransport, IDatagramTransport serverTransport) = ChannelDatagramTransport.CreatePair();
		DtlsTransport client = new(wrapClient?.Invoke(clientTransport) ?? clientTransport, clientContext, options);
		DtlsTransport server = new(wrapServer?.Invoke(serverTransport) ?? serverTransport, serverContext, options);
		try
		{
			await Task.WhenAll(client.HandshakeAsync(cancellationToken).AsTask(), server.HandshakeAsync(cancellationToken).AsTask());
			return (client, server);
		}
		catch
		{
			await client.DisposeAsync();
			await server.DisposeAsync();
			throw;
		}
	}

	/// <summary>Polls a condition every 20 ms, for three seconds unless <paramref name="attempts" /> says otherwise, and returns whether it holds in the end.</summary>
	protected static async Task<bool> WaitForAsync(Func<bool> condition, CancellationToken cancellationToken, int attempts = 150)
	{
		for (int attempt = 0; attempt < attempts && !condition(); ++attempt)
		{
			await Task.Delay(20, cancellationToken);
		}

		return condition();
	}

	/// <summary>Collects garbage until <paramref name="alive" /> is false, or five seconds pass: what ends after a transport, such as the timer that bounds its closing, may hold it for a while.</summary>
	protected static async Task CollectAsync(Func<bool> alive, CancellationToken cancellationToken)
	{
		for (int attempt = 0; attempt < 50 && alive(); ++attempt)
		{
			GC.Collect();
			GC.WaitForPendingFinalizers();
			GC.Collect();
			await Task.Delay(100, cancellationToken);
		}
	}

	/// <summary>How many connection IDs of its peer a transport holds in reserve.</summary>
	protected static int SpareCount(DtlsTransport transport)
	{
		int count = 0;
		transport.WithSession(session => count = session.Core.SparePeerConnectionIdCount);
		return count;
	}

	/// <summary>Sends a message each way between two sessions and checks that it arrives intact.</summary>
	protected static async Task AssertRoundTripAsync(DtlsEngine client, DtlsEngine server)
	{
		await Assert.That(SessionPump.Read(server, SessionPump.Write(client, "ping"u8))).IsEquivalentTo("ping"u8.ToArray(), EqualityComparer<byte>.Default, CollectionOrdering.Matching);
		await Assert.That(SessionPump.Read(client, SessionPump.Write(server, "pong"u8))).IsEquivalentTo("pong"u8.ToArray(), EqualityComparer<byte>.Default, CollectionOrdering.Matching);
	}

	/// <summary>Sends a message each way and checks that it arrives intact.</summary>
	protected static async Task AssertRoundTripAsync(DtlsTransport client, DtlsTransport server, CancellationToken cancellationToken)
	{
		byte[] buffer = new byte[DtlsEngine.MaxPlaintextRecordSize];
		await client.SendAsync("ping"u8.ToArray(), cancellationToken);
		int received = await server.ReceiveAsync(buffer, cancellationToken);
		await Assert.That(buffer.AsMemory(0, received)).IsEquivalentTo("ping"u8.ToArray(), EqualityComparer<byte>.Default, CollectionOrdering.Matching);
		await server.SendAsync("pong"u8.ToArray(), cancellationToken);
		received = await client.ReceiveAsync(buffer, cancellationToken);
		await Assert.That(buffer.AsMemory(0, received)).IsEquivalentTo("pong"u8.ToArray(), EqualityComparer<byte>.Default, CollectionOrdering.Matching);
	}
}
