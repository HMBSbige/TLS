using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Tls.Protocol;
using Tls.Tests.Conformance;
using static Tls.Tests.TlsPeers;

namespace Tls.Tests;

[RunsTls]
public class TlsEngineTests : IDisposable
{
	private readonly X509Certificate2 _cert = TestCertificateFactory.CreateEcdsaSelfSigned();

	public void Dispose()
	{
		_cert.Dispose();
		GC.SuppressFinalize(this);
	}

	private TlsClientOptions ClientOptions(TlsProtocols protocols = TlsProtocols.Tls12 | TlsProtocols.Tls13)
	{
		return new TlsClientOptions { EnabledProtocols = protocols, TargetHost = "localhost", CertificateValidator = TestValidators.Trusting(_cert) };
	}

	private TlsServerOptions ServerOptions()
	{
		return new TlsServerOptions { ServerCertificateContexts = [TestCredentials.Context(_cert)] };
	}

	[Test]
	public async Task Handshake_CompletesWithTls13_AndCarriesApplicationDataBothWays()
	{
		using EnginePair pair = new(ClientOptions(), ServerOptions());
		(TlsEngine client, TlsEngine server, TlsWire toServer, TlsWire toClient) = pair;

		pair.Connect();
		toServer.Add(client.WriteRecord("ping"u8));
		(TlsEngineStatus serverStatus, byte[] request) = Receive(server, toServer);
		toClient.Add(server.WriteRecord("pong"u8));
		(TlsEngineStatus clientStatus, byte[] response) = Receive(client, toClient);

		await Assert.That(client.NegotiatedProtocol).IsEqualTo(TlsProtocols.Tls13);
		await Assert.That(server.NegotiatedProtocol).IsEqualTo(TlsProtocols.Tls13);
		await Assert.That(client.NegotiatedCipherSuite).IsEqualTo(server.NegotiatedCipherSuite);
		await Assert.That(client.GetRemoteCertificate()?.Thumbprint).IsEqualTo(_cert.Thumbprint);
		await Assert.That(serverStatus).IsEqualTo(TlsEngineStatus.Complete);
		await Assert.That(Encoding.ASCII.GetString(request)).IsEqualTo("ping");
		await Assert.That(clientStatus).IsEqualTo(TlsEngineStatus.Complete);
		await Assert.That(Encoding.ASCII.GetString(response)).IsEqualTo("pong");
	}

	[Test]
	[Arguments(TlsProtocols.Tls13)]
	[Arguments(TlsProtocols.Tls12)]
	public async Task Handshake_CompletesWhenTheBytesArriveOneAtATime(TlsProtocols protocol)
	{
		using EnginePair pair = new(ClientOptions(protocol), ServerOptions());
		(TlsEngine client, TlsEngine server, TlsWire toServer, TlsWire toClient) = pair;
		TlsWire fromClient = new();
		TlsWire fromServer = new();

		for (int round = 0; round < 100_000 && !(client.IsHandshakeComplete && server.IsHandshakeComplete); ++round)
		{
			Step(client, toClient);
			fromClient.Take(client);
			Step(server, toServer);
			fromServer.Take(server);
			if (fromClient.Length is not 0)
			{
				toServer.Add(fromClient.Peek().Slice(0, 1));
				fromClient.Consume(1);
			}

			if (fromServer.Length is not 0)
			{
				toClient.Add(fromServer.Peek().Slice(0, 1));
				fromServer.Consume(1);
			}
		}

		await Assert.That(client.IsHandshakeComplete).IsTrue();
		await Assert.That(server.IsHandshakeComplete).IsTrue();
		await Assert.That(client.NegotiatedProtocol).IsEqualTo(protocol);
	}

	[Test]
	[Covers("9846-4.2.1-3")]
	[Arguments(TlsKeyExchangeGroup.X25519, false)]
	[Arguments(TlsKeyExchangeGroup.Secp256r1, true)]
	public async Task Handshake_ReportsAHelloRetryRequestForAMissingKeyShare(TlsKeyExchangeGroup group, bool retry)
	{
		TlsClientOptions clientOptions = ClientOptions();
		clientOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.X25519, TlsKeyExchangeGroup.Secp256r1];
		clientOptions.InitialKeyShareGroups = [TlsKeyExchangeGroup.X25519];
		TlsServerOptions serverOptions = ServerOptions();
		serverOptions.KeyExchangeGroups = [group];
		using EnginePair pair = new(clientOptions, serverOptions);

		pair.Connect();

		await Assert.That(pair.Client.Core.UsedHelloRetryRequest).IsEqualTo(retry);
		await Assert.That(pair.Server.Core.UsedHelloRetryRequest).IsEqualTo(retry);
	}

	[Test]
	public async Task ClientCertificate_ReachesTheServer_WhenItRequiresOne()
	{
		using X509Certificate2 clientCert = TestCertificateFactory.CreateEcdsaSelfSigned();
		TlsClientOptions clientOptions = ClientOptions();
		clientOptions.ClientCertificateContexts = [TestCredentials.Context(clientCert)];
		TlsServerOptions serverOptions = ServerOptions();
		serverOptions.ClientCertificateRequired = true;
		serverOptions.CertificateValidator = TestValidators.Trusting(clientCert);
		using EnginePair pair = new(clientOptions, serverOptions);

		pair.Connect();

		await Assert.That(pair.Server.GetRemoteCertificate()?.Thumbprint).IsEqualTo(clientCert.Thumbprint);
		await Assert.That(pair.Client.LocalCertificate?.Thumbprint).IsEqualTo(clientCert.Thumbprint);
	}

	[Test]
	[Arguments(TlsProtocols.Tls13)]
	[Arguments(TlsProtocols.Tls12)]
	public async Task ApplicationProtocol_IsNegotiated(TlsProtocols protocol)
	{
		TlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.ApplicationProtocols = [SslApplicationProtocol.Http2, SslApplicationProtocol.Http11];
		TlsServerOptions serverOptions = ServerOptions();
		serverOptions.ApplicationProtocols = [SslApplicationProtocol.Http11];
		using EnginePair pair = new(clientOptions, serverOptions);

		pair.Connect();

		await Assert.That(pair.Client.NegotiatedProtocol).IsEqualTo(protocol);
		await Assert.That(pair.Client.NegotiatedApplicationProtocol).IsEqualTo(SslApplicationProtocol.Http11);
		await Assert.That(pair.Server.NegotiatedApplicationProtocol).IsEqualTo(SslApplicationProtocol.Http11);
	}

	[Test]
	[Covers("9846-5.2-3")]
	[Covers("5246-6.2.3.3-4")]
	[Arguments(TlsProtocols.Tls13)]
	[Arguments(TlsProtocols.Tls12)]
	public async Task TamperedRecord_EndsTheConnectionWithBadRecordMac(TlsProtocols protocol)
	{
		using EnginePair pair = new(ClientOptions(protocol), ServerOptions());
		(TlsEngine client, TlsEngine server, TlsWire toServer, TlsWire toClient) = pair;
		pair.Connect();
		byte[] record = client.WriteRecord("ping"u8);
		record[^1] ^= 1;
		toServer.Add(record);

		TlsException? exception = Assert.Throws<TlsException>(() => Receive(server, toServer));
		toClient.Take(server);
		Exception? received = Assert.Throws<Exception>(() => Receive(client, toClient));

		await Assert.That(client.NegotiatedProtocol).IsEqualTo(protocol);
		await Assert.That(exception?.Alert).IsEqualTo(TlsAlertDescription.BadRecordMac);
		await Assert.That(received).IsTypeOf<TlsException>();
	}

	[Test]
	[Covers("9846-4.7.3-2")]
	[Covers("9846-4.7.3-3")]
	[Covers("9846-4.7.3-5")]
	public async Task KeyUpdate_ThatAsksForThePeers_LeavesBothDirectionsWorking()
	{
		using EnginePair pair = new(ClientOptions(), ServerOptions());
		(TlsEngine client, TlsEngine server, TlsWire toServer, TlsWire toClient) = pair;
		pair.Connect();

		client.Core.UpdateKeys(requestPeerUpdate: true);
		toServer.Take(client);
		toServer.Add(client.WriteRecord("after the update"u8));
		(TlsEngineStatus serverStatus, byte[] request) = Receive(server, toServer);
		toClient.Take(server);
		toClient.Add(server.WriteRecord("answered"u8));
		(TlsEngineStatus clientStatus, byte[] response) = Receive(client, toClient);

		await Assert.That(serverStatus).IsEqualTo(TlsEngineStatus.Complete);
		await Assert.That(Encoding.ASCII.GetString(request)).IsEqualTo("after the update");
		await Assert.That(clientStatus).IsEqualTo(TlsEngineStatus.Complete);
		await Assert.That(Encoding.ASCII.GetString(response)).IsEqualTo("answered");
	}

	[Test]
	[Covers("9846-6.1-6")]
	public async Task CloseNotify_EndsTheData()
	{
		using EnginePair pair = new(ClientOptions(), ServerOptions());
		pair.Connect();
		byte[] alert = new byte[64];

		TlsEngineStatus shutdown = pair.Client.Shutdown(alert, out int written);
		pair.ToServer.Add(alert.AsSpan(0, written));
		(TlsEngineStatus status, _) = Receive(pair.Server, pair.ToServer);

		await Assert.That(shutdown).IsEqualTo(TlsEngineStatus.Complete);
		await Assert.That(status).IsEqualTo(TlsEngineStatus.Closed);
	}

	[Test]
	[Covers("9846-5.1-5")]
	[Covers("9846-5.1-6")]
	[Covers("9846-5.1-7")]
	[Arguments("ServerHello")]
	[Arguments("KeyUpdate")]
	[Arguments("ChangeCipherSpec")]
	public async Task HandshakeMessageAcrossAKeyChange_EndsTheConnectionWithUnexpectedMessage(string change)
	{
		using EnginePair pair = new(ClientOptions(change is "ChangeCipherSpec" ? TlsProtocols.Tls12 : TlsProtocols.Tls13), ServerOptions());
		(TlsEngine client, TlsEngine server, TlsWire toServer, TlsWire toClient) = pair;
		Action deliver;
		bool alone = true;
		switch (change)
		{
			case "ServerHello":
				// The ServerHello, which brings the 1.3 handshake keys, then in its record the header of the EncryptedExtensions after it, and the protected records with no middlebox compatibility ChangeCipherSpec between them.
				client.Handshake([], out _);
				toServer.Take(client);
				Step(server, toServer);
				List<TlsRecord> serverRecords = ConformanceHandshake.TlsRecords([TlsWire.Drain(server)]);
				TlsRecord serverHello = serverRecords[0];
				alone = serverHello.Payload.Length == 4 + (serverHello.Payload[1] << 16 | serverHello.Payload[2] << 8 | serverHello.Payload[3]);
				toClient.Add(Record(ContentType.Handshake, [.. serverHello.Payload, (byte)HandshakeType.EncryptedExtensions, 0, 0, 2]));
				foreach (TlsRecord record in serverRecords.Skip(1).Where(static record => record.Type is not ContentType.ChangeCipherSpec))
				{
					toClient.Add(Record(record.Type, record.Payload));
				}

				deliver = () => Step(client, toClient);
				break;
			case "KeyUpdate":
				// A KeyUpdate under the current keys, then in its record the start of a message that the next keys would carry.
				pair.Connect();
				toServer.Add(client.Core.ProtectRecord(ContentType.Handshake, [(byte)HandshakeType.KeyUpdate, 0, 0, 1, 0, (byte)HandshakeType.KeyUpdate, 0]));
				deliver = () => Receive(server, toServer);
				break;
			default:
				// The 1.2 ClientKeyExchange, then in its record the start of a Finished, before the ChangeCipherSpec that switches the keys.
				client.Handshake([], out _);
				toServer.Take(client);
				Step(server, toServer);
				toClient.Take(server);
				Step(client, toClient);
				byte[] clientFlight = TlsWire.Drain(client);
				List<TlsRecord> records = ConformanceHandshake.TlsRecords([clientFlight]);
				alone = records[0].Type is ContentType.Handshake && records[1].Type is ContentType.ChangeCipherSpec;
				toServer.Add(Record(ContentType.Handshake, [.. records[0].Payload, (byte)HandshakeType.Finished, 0, 0]));
				toServer.Add(clientFlight.AsSpan(TlsRecord.HeaderLength + records[0].Payload.Length));
				deliver = () => Step(server, toServer);
				break;
		}

		TlsException? exception = Assert.Throws<TlsException>(deliver);

		// RFC 9846, Section 5.1 (9846-5.1-5 through 9846-5.1-7): handshake messages must not span key changes, as the peer's own end their record here, and one that does ends the connection with unexpected_message.
		await Assert.That(alone).IsTrue();
		await Assert.That(exception?.Alert).IsEqualTo(TlsAlertDescription.UnexpectedMessage);
	}

	/// <summary>A TLS record with the version of 1.2, of a type and a payload, protected or not.</summary>
	private static byte[] Record(ContentType type, ReadOnlySpan<byte> payload)
	{
		return [(byte)type, 3, 3, (byte)(payload.Length >> 8), (byte)payload.Length, .. payload];
	}

	[Test]
	[Covers("5246-6.2.1-6")]
	public async Task ShutdownDuringTheHandshake_AfterPartOfARecordWasDrained_WritesTheRestOfTheFlightFirst_ThenUserCanceledAndCloseNotify()
	{
		using EnginePair pair = new(ClientOptions(), ServerOptions());
		(TlsEngine client, TlsEngine server, TlsWire toServer, TlsWire toClient) = pair;
		Step(client, toClient);
		toServer.Take(client);
		Step(server, toServer);
		// The server's flight waits, its ServerHello in the clear and the rest under the handshake keys, and its caller hands out a few bytes of the first record, as one whose stream takes no more for now, before giving the handshake up.
		byte[] part = new byte[10];
		server.DrainPendingOutput(part, out int partLength);
		byte[] closure = new byte[64 * 1024];

		TlsEngineStatus status = server.Shutdown(closure, out int written);
		byte[] rest = TlsWire.Drain(server);
		toClient.Add(part.AsSpan(0, partLength));
		toClient.Add(closure.AsSpan(0, written));
		toClient.Add(rest);
		List<byte>? types = RecordTypes(toClient.Peek());
		Step(client, toClient);
		TlsEngineStatus? read = client.IsHandshakeComplete ? Receive(client, toClient).Status : null;

		// Records go out in the order they were protected (RFC 5246, Section 6.2.1): the rest of the record handed out in part, the rest of the flight, then user_canceled and close_notify, so the client reads the flight whole and then the alerts.
		await Assert.That(status).IsEqualTo(TlsEngineStatus.Complete);
		await Assert.That(rest).IsEmpty();
		await Assert.That(types?.FirstOrDefault()).IsEqualTo((byte)ContentType.Handshake);
		await Assert.That(client.IsHandshakeComplete).IsTrue();
		await Assert.That(read).IsEqualTo(TlsEngineStatus.Closed);
	}

	[Test]
	[Covers("5246-6.2.1-6")]
	public async Task Shutdown_AfterPartOfAKeyUpdateWasDrained_WritesTheRestOfItBeforeCloseNotify()
	{
		using EnginePair pair = new(ClientOptions(), ServerOptions());
		(TlsEngine client, TlsEngine server, TlsWire toServer, _) = pair;
		pair.Connect();
		// The KeyUpdate waits, of which the caller hands out a few bytes before it shuts down.
		client.Core.UpdateKeys(requestPeerUpdate: false);
		byte[] part = new byte[3];
		client.DrainPendingOutput(part, out int partLength);
		byte[] closure = new byte[64 * 1024];

		TlsEngineStatus status = client.Shutdown(closure, out int written);
		byte[] rest = TlsWire.Drain(client);
		toServer.Add(part.AsSpan(0, partLength));
		toServer.Add(closure.AsSpan(0, written));
		toServer.Add(rest);
		(TlsEngineStatus read, _) = Receive(server, toServer);

		// The rest of the KeyUpdate goes before close_notify, which the new keys protect.
		await Assert.That(status).IsEqualTo(TlsEngineStatus.Complete);
		await Assert.That(rest).IsEmpty();
		await Assert.That(read).IsEqualTo(TlsEngineStatus.Closed);
	}

	[Test]
	[Covers("5246-6.2.1-6")]
	public async Task HandshakeAbandonedWithoutAlerts_AfterPartOfARecordWasDrained_KeepsTheRestOfIt()
	{
		using TlsConfiguration clientConfiguration = TlsConfiguration.CreateClient(ClientOptions());
		using TlsEngine client = new(clientConfiguration);
		client.Handshake([], out _);
		byte[] part = new byte[10];
		client.DrainPendingOutput(part, out int partLength);

		// The transport gives the handshake up without the alerts, as one whose turn at its stream did not come in time: the session drops what it queued, but the rest of the ClientHello, part of which went out, so that the stream ends with the record whole.
		client.Core.AbandonHandshake();
		byte[] rest = TlsWire.Drain(client);
		List<byte>? types = RecordTypes([.. part.AsSpan(0, partLength), .. rest]);

		await Assert.That(types is [(byte)ContentType.Handshake]).IsTrue();
	}

	[Test]
	[Covers("5246-6.2.1-6")]
	public async Task FailureOfTheHandshake_AfterPartOfARecordWasDrained_QueuesItsAlertAfterTheRestOfIt()
	{
		using TlsConfiguration clientConfiguration = TlsConfiguration.CreateClient(ClientOptions());
		using TlsEngine client = new(clientConfiguration);
		client.Handshake([], out _);
		byte[] part = new byte[10];
		client.DrainPendingOutput(part, out int partLength);

		// A ServerHello that says nothing that parses fails the handshake, whose alert goes after the rest of the ClientHello, part of which went out.
		TlsException? failure = Assert.Throws<TlsException>(() => client.Handshake(Record(ContentType.Handshake, [2, 0, 0, 1, 0]), out _));
		byte[] rest = TlsWire.Drain(client);
		List<byte>? types = RecordTypes([.. part.AsSpan(0, partLength), .. rest]);

		await Assert.That(failure).IsNotNull();
		await Assert.That(types is [(byte)ContentType.Handshake, (byte)ContentType.Alert]).IsTrue();
	}

	/// <summary>The content types of the TLS records of <paramref name="wire" />, in order; null when the last one is not whole.</summary>
	private static List<byte>? RecordTypes(ReadOnlySpan<byte> wire)
	{
		List<byte> types = [];
		while (!wire.IsEmpty)
		{
			if (wire.Length < 5 || wire.Length < 5 + ((wire[3] << 8) | wire[4]))
			{
				return null;
			}

			types.Add(wire[0]);
			wire = wire.Slice(5 + ((wire[3] << 8) | wire[4]));
		}

		return types;
	}

	[Test]
	public async Task DtlsConfiguration_IsRefusedAtNeedsConfiguration()
	{
		using DtlsConfiguration dtls = DtlsConfiguration.CreateServer(new DtlsServerOptions { ServerCertificateContexts = [TestCredentials.Context(_cert)] });
		using EnginePair pair = new(ClientOptions(), new TlsServerOptions());
		(TlsEngine client, TlsEngine server, TlsWire toServer, _) = pair;
		client.Handshake([], out _);
		toServer.Take(client);

		TlsEngineStatus status = server.Handshake(toServer.Peek(), out _);

		await Assert.That(status).IsEqualTo(TlsEngineStatus.NeedsConfiguration);
		await Assert.That(() => server.Core.SetConfiguration(dtls)).Throws<ArgumentException>();
	}

	[Test]
	public async Task Configuration_AtTheNeedsConfigurationThatAnotherResolved_IsRefused_AndTheSessionWaitsThereOnce()
	{
		using TlsConfiguration selected = TlsConfiguration.CreateServer(ServerOptions());
		using TlsConfiguration other = TlsConfiguration.CreateServer(ServerOptions());
		using EnginePair pair = new(ClientOptions(), new TlsServerOptions());
		int waits = 0;
		Exception? refused = null;

		pair.Connect((engine, status) =>
		{
			if (status is not TlsEngineStatus.NeedsConfiguration)
			{
				return false;
			}

			++waits;
			engine.SetConfiguration(selected);
			try
			{
				engine.SetConfiguration(other);
			}
			catch (InvalidOperationException exception)
			{
				refused = exception;
			}

			return true;
		});

		// The session waits for a configuration once, under the routing context; the selected context has a certificate and routes no more, so the session never takes a second context's settings.
		await Assert.That(waits).IsEqualTo(1);
		await Assert.That(refused?.Message).IsEqualTo("The engine is not waiting for NeedsConfiguration.");
		await Assert.That(pair.Server.IsHandshakeComplete).IsTrue();
	}
}

/// <summary>A client and a server engine over configurations of their own, with a wire each way between them.</summary>
internal sealed class EnginePair : IDisposable
{
	private readonly TlsConfiguration _clientConfiguration;
	private readonly TlsConfiguration _serverConfiguration;

	public EnginePair(TlsClientOptions clientOptions, TlsServerOptions serverOptions)
	{
		_clientConfiguration = TlsConfiguration.CreateClient(clientOptions);
		_serverConfiguration = TlsConfiguration.CreateServer(serverOptions);
		Client = new TlsEngine(_clientConfiguration);
		Server = new TlsEngine(_serverConfiguration);
	}

	public TlsEngine Client { get; }

	public TlsEngine Server { get; }

	public TlsWire ToServer { get; } = new();

	public TlsWire ToClient { get; } = new();

	public void Deconstruct(out TlsEngine client, out TlsEngine server, out TlsWire toServer, out TlsWire toClient)
	{
		(client, server, toServer, toClient) = (Client, Server, ToServer, ToClient);
	}

	public void Connect(TlsPeers.Resolver? resolve = null)
	{
		TlsPeers.Connect(Client, Server, ToServer, ToClient, resolve);
	}

	public void Dispose()
	{
		Client.Dispose();
		Server.Dispose();
		_clientConfiguration.Dispose();
		_serverConfiguration.Dispose();
	}
}
