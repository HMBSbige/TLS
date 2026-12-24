using CryptoBase.Abstractions.Signatures;
using CryptoBase.Signatures.Ecdsa;
using CryptoBase.Signatures.MLDsa;
using CryptoBase.X509;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Tls.Protocol;
using Tls.Tests.Conformance;

namespace Tls.Tests;

/// <summary>What the answer to a request after the handshake does to the client's credential and its scheme, in the engines of both sides and in what their transports publish.</summary>
/// <remarks>
/// The client holds two credentials.
/// Its handshake takes the first, whose scheme alone the request there lists, and a later request the second, or none when it names a CA of neither.
/// </remarks>
public class AuthenticationSchemeAnswerTests : DtlsTestBase
{
	private const string First = "first EcdsaSecp256r1Sha256";
	private const string Second = "second MLDsa44";
	private const string None = "none";

	private readonly EcdsaP256 _firstKey = EcdsaP256.GenerateKey();
	private readonly MLDsa44 _secondKey = MLDsa44.GenerateKey();
	private readonly Certificate _first;
	private readonly Certificate _second;

	public AuthenticationSchemeAnswerTests()
	{
		_first = TestCertificateFactory.CreateRoot(_firstKey, SignatureAlgorithm.EcdsaSha256);
		_second = TestCertificateFactory.CreateRoot(_secondKey, SignatureAlgorithm.MLDsa44);
	}

	[After(Test)]
	public void DisposeKeys()
	{
		_firstKey.Dispose();
		_secondKey.Dispose();
	}

	[Test]
	[MatrixDataSource]
	public async Task Answer_ReplacesTheCredentialWithItsScheme_OnBothSides([Matrix(TestProtocol.Tls13, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix("certificate", "raw public key", "none")] string answer)
	{
		bool raw = answer is "raw public key";
		using ProtocolPeers peers = new(protocol, ClientOptionsWithBoth(protocol, raw), ServerOptionsTakingBoth(raw, anotherCa: answer is "none"), StillClock())
		{
			// The library's own validation refuses an answer without a credential, which an application may take.
			Validate = static engine =>
			{
				if (engine.RemoteSignatureScheme is null)
				{
					return CertificateValidationResult.Valid;
				}

				engine.AcceptWithDefaultValidation();
				return null;
			}
		};
		RequestTheFirstInTheHandshake(peers.Server.Core);
		peers.Handshake();
		(string Client, string Server) before = (AtTheClient(peers.Client.Core), AtTheServer(peers.Server.Core));
		Request(peers);
		(string Client, string Server) after = (AtTheClient(peers.Client.Core), AtTheServer(peers.Server.Core));

		await Assert.That(before).IsEqualTo((First, First));
		await Assert.That(after).IsEqualTo(answer is "none" ? (None, None) : (Second, Second));
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task TicketOfTheHandshake_KeepsItsCredential_WhateverAnswerCameAfterIt(TestProtocol protocol)
	{
		using ProtocolEndpoints endpoints = new(protocol, ClientOptionsWithBoth(protocol), ServerOptionsTakingBoth());
		using ProtocolPeers peers = endpoints.CreatePeers(StillClock());
		RequestTheFirstInTheHandshake(peers.Server.Core);
		peers.Handshake();
		Request(peers);
		string answered = AtTheServer(peers.Server.Core);
		using ProtocolPeers resumed = endpoints.Connect(StillClock());
		(bool isResumed, string client, string server) = (resumed.Server.IsResumed, AtTheClient(resumed.Client.Core), AtTheServer(resumed.Server.Core));
		Request(resumed);

		await Assert.That(answered).IsEqualTo(Second);
		await Assert.That(isResumed).IsTrue();
		await Assert.That(client).IsEqualTo(None);
		await Assert.That(server).IsEqualTo(First);
		// The client of a resumption authenticates on that connection only once it answers a request.
		await Assert.That(AtTheClient(resumed.Client.Core)).IsEqualTo(Second);
		await Assert.That(AtTheServer(resumed.Server.Core)).IsEqualTo(Second);
	}

	[Test]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task RequestWhileAnotherIsOutstanding_IsRefused_AndChangesNothing(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, ClientOptionsWithBoth(protocol), ServerOptionsTakingBoth(), StillClock());
		RequestTheFirstInTheHandshake(peers.Server.Core);
		peers.Handshake();
		int version = peers.Server.Core.ConnectionInfoVersion;
		peers.Server.RequestClientCertificate();

		await Assert.That(peers.Server.RequestClientCertificate).Throws<InvalidOperationException>();
		await Assert.That(AtTheServer(peers.Server.Core)).IsEqualTo(First);
		await Assert.That(peers.Server.Core.ConnectionInfoVersion).IsEqualTo(version);

		peers.DeliverPending();
		await Assert.That(AtTheServer(peers.Server.Core)).IsEqualTo(Second);
		await Assert.That(peers.Server.Core.ConnectionInfoVersion).IsEqualTo(version + 1);
	}

	[Test]
	[Covers("9846-4.5.2-3")]
	[MatrixDataSource]
	public async Task FaultyAnswer_IsRefused_AndLeavesTheCredentialBefore([Matrix(TestProtocol.Tls13, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix("context", "signature", "no signature", "Finished")] string fault)
	{
		// With no credential of the CA that the request names, the client sends an empty Certificate, which the test replaces, so that the client never signs.
		using ProtocolPeers peers = new(protocol, ClientOptionsWithBoth(protocol), ServerOptionsTakingBoth(anotherCa: fault is "no signature"), StillClock());
		RequestTheFirstInTheHandshake(peers.Server.Core);
		peers.Handshake();
		int version = peers.Server.Core.ConnectionInfoVersion;
		peers.Client.Core.OutgoingMessageFilter = (type, body) => (fault, type) switch
		{
			("context", HandshakeType.Certificate) => [body[0], (byte)~body[1], .. body.AsSpan(2)],
			("no signature", HandshakeType.Certificate) => CertificateMessage.Encode13(CertificateMessage.Parse13(body).Context, [_second.Encoded.ToArray()]),
			("signature", HandshakeType.CertificateVerify) or ("Finished", HandshakeType.Finished) => [.. body[..^1], (byte)~body[^1]],
			_ => body
		};
		TlsAlertDescription? alert = ConformanceHandshake.Refusal(() => Request(peers));

		// The certificate_request_context is that of the request (RFC 9846, Section 4.5.1), and the client signs over the wrong one that it sends, so that only the comparison refuses it.
		await Assert.That(alert).IsEqualTo(fault switch
		{
			"context" => TlsAlertDescription.IllegalParameter,
			"no signature" => TlsAlertDescription.UnexpectedMessage,
			_ => TlsAlertDescription.DecryptError
		});
		await Assert.That(AtTheServer(peers.Server.Core)).IsEqualTo(First);
		await Assert.That(peers.Server.Core.ConnectionInfoVersion).IsEqualTo(version);
	}

	[Test]
	[Covers("9846-4-2")]
	[Covers("9846-4.5.2-3")]
	[MatrixDataSource]
	public async Task AnswerWithoutACertificate_IsRefusedWithUnexpectedMessage([Matrix(TestProtocol.Tls13, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix((byte)HandshakeType.CertificateVerify, (byte)HandshakeType.Finished)] byte first)
	{
		using ProtocolPeers peers = new(protocol, ClientOptionsWithBoth(protocol), ServerOptionsTakingBoth(), StillClock());
		peers.Handshake();
		// The client does not see the request, and sends one message of an answer to it.
		peers.Server.RequestClientCertificate();
		peers.Client.Core.SendPostHandshakeMessage((HandshakeType)first, new byte[32]);
		TlsAlertDescription? alert = ConformanceHandshake.Refusal(() => peers.DeliverTo(peers.Server, peers.Drain(peers.Client)));

		await Assert.That(alert).IsEqualTo(TlsAlertDescription.UnexpectedMessage);
	}

	[Test]
	[MatrixDataSource]
	public async Task AbandonedRequest_GivesNoNewVersion_NorACredentialThatNobodyAccepted([Matrix(TestProtocol.Tls13, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix] bool whileValidating)
	{
		string? validating = null;
		using ProtocolPeers peers = new(protocol, ClientOptionsWithBoth(protocol), ServerOptionsTakingBoth(), StillClock())
		{
			Validate = engine =>
			{
				if (engine.IsHandshakeComplete)
				{
					validating = AtTheServer(engine.Core);
					_ = engine.Core.AbandonClientAuthentication();
				}
				else
				{
					engine.AcceptWithDefaultValidation();
				}

				return null;
			}
		};
		RequestTheFirstInTheHandshake(peers.Server.Core);
		peers.Handshake();
		int version = peers.Server.Core.ConnectionInfoVersion;
		peers.Server.RequestClientCertificate();
		if (whileValidating)
		{
			_ = ProtocolTransports.Capture(peers.DeliverPending);
		}
		else
		{
			_ = peers.Server.Core.AbandonClientAuthentication();
		}

		await Assert.That(peers.Server.Core.IsFaulted).IsTrue();
		await Assert.That(validating).IsEqualTo(whileValidating ? Second : null);
		await Assert.That(AtTheServer(peers.Server.Core)).IsEqualTo(whileValidating ? None : First);
		await Assert.That(peers.Server.Core.ConnectionInfoVersion).IsEqualTo(version);
	}

	[Test]
	public async Task AnswerThatWaitsForTheOneBefore_ChangesTheCredentialOnlyAsItGoesOut()
	{
		using DtlsEngine client = ClientEngine(ClientOptionsWithBoth(TestProtocol.Dtls13));
		using DtlsEngine server = ServerEngine(ServerOptionsTakingBoth());
		RequestTheFirstInTheHandshake(server.Core);
		new SessionPump(client, server).Handshake();
		int version = client.Core.ConnectionInfoVersion;
		server.RequestClientCertificate();
		SendRequestOfAnotherCa(server.Core);

		SessionPump.Receive(client, SessionPump.Drain(server));
		(int Waiting, string Credential, int Versions) first = (client.Core.WaitingFlightCount, AtTheClient(client.Core), client.Core.ConnectionInfoVersion - version);
		SessionPump.Receive(server, SessionPump.Drain(client));
		SessionPump.Receive(client, SessionPump.Drain(server));
		(int Waiting, string Credential, int Versions) second = (client.Core.WaitingFlightCount, AtTheClient(client.Core), client.Core.ConnectionInfoVersion - version);

		// Each request gives a version for its CA names, and each answer one as it goes out, which the second does once the server acknowledged the first (RFC 9147, Section 5.8.4).
		await Assert.That(first).IsEqualTo((1, Second, 3));
		await Assert.That(second).IsEqualTo((0, None, 4));
	}

	[Test]
	public async Task AnswerThatNeverGoesOut_LeavesTheCredentialBefore_WhichADisposedEngineStillGives()
	{
		using DtlsEngine client = ClientEngine(ClientOptionsWithBoth(TestProtocol.Dtls13));
		using DtlsEngine server = ServerEngine(ServerOptionsTakingBoth());
		RequestTheFirstInTheHandshake(server.Core);
		new SessionPump(client, server).Handshake();
		// The answer waits for the ACK of the KeyUpdate, which never comes.
		client.Core.UpdateKeys();
		SessionPump.Drain(client);
		server.RequestClientCertificate();
		SessionPump.Receive(client, SessionPump.Drain(server));
		int waiting = client.Core.WaitingFlightCount;
		client.Dispose();

		await Assert.That(waiting).IsEqualTo(1);
		await Assert.That(AtTheClient(client.Core)).IsEqualTo(First);
	}

	[Test]
	[MatrixDataSource]
	public async Task AnswerUnderValidation_IsPublishedOnlyOnceAccepted([Matrix(TestProtocol.Tls13, TestProtocol.TlsPipe13, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix("accepted", "refused", "canceled")] string outcome, CancellationToken cancellationToken)
	{
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(20), cancellationToken);
		using CancellationTokenSource request = CancellationTokenSource.CreateLinkedTokenSource(timeout.Token);
		string? engine = null;
		bool? switched = null;
		TlsConnectionInfoBase? published = null;
		DtlsServerOptions serverOptions = ServerOptionsTakingBoth();
		LaterValidator validator = new();
		serverOptions.CertificateValidator = validator;
		DtlsEngineOptions? engineOptions = protocol.IsStream ? null : new() { ConnectionId = new byte[4], ConnectionIdGenerator = static destination => { RandomNumberGenerator.Fill(destination); return true; } };
		await using ProtocolTransports transports = new(protocol, ClientOptionsWithBoth(protocol), serverOptions, engineOptions);
		validator.Validate = async (context, cancellation) =>
		{
			// A DTLS server that takes another connection ID has something new to publish while it validates.
			switched = transports.Server.Dtls?.UseNewPeerConnectionId();
			transports.Server.WithCore(core => engine = AtTheServer(core));
			published = transports.Server.ConnectionInfo;
			if (outcome is "canceled")
			{
				await request.CancelAsync();
				await Task.Delay(Timeout.Infinite, cancellation);
			}

			return outcome is "accepted" ? TestValidators.TrustItself(context.PresentedCertificates[0]) : CertificateValidationResult.Invalid(CertificateValidationError.Unspecified);
		};
		transports.Server.WithCore(RequestTheFirstInTheHandshake);
		await transports.HandshakeAsync(timeout.Token);
		if (transports.Server.Dtls is { } server)
		{
			_ = await WaitForAsync(() => SpareCount(server) is not 0, timeout.Token);
		}

		TlsConnectionInfoBase before = Published(transports.Server);
		_ = ProtocolTransports.CaptureAsync(transports.Client.ReceiveAsync(timeout.Token));
		Exception? failure = await ProtocolTransports.CaptureAsync(transports.Server.NegotiateClientCertificateAsync(request.Token));
		TlsConnectionInfoBase after = Published(transports.Server);

		await Assert.That(switched).IsEqualTo(protocol.IsStream ? null : true);
		await Assert.That(failure is null).IsEqualTo(outcome is "accepted");
		await Assert.That(engine).IsEqualTo(Second);
		await Assert.That(published).IsSameReferenceAs(before);
		await Assert.That(ReferenceEquals(after, before)).IsEqualTo(outcome is not "accepted");
		await Assert.That(AtTheServer(before)).IsEqualTo(First);
		await Assert.That(AtTheServer(after)).IsEqualTo(outcome is "accepted" ? Second : First);
	}

	[Test]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.TlsPipe13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task AnswerWithoutACredential_IsPublishedByTheClient_AndRefusedByTheServer(TestProtocol protocol, CancellationToken cancellationToken)
	{
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(20), cancellationToken);
		await using ProtocolTransports transports = new(protocol, ClientOptionsWithBoth(protocol), ServerOptionsTakingBoth(anotherCa: true));
		transports.Server.WithCore(RequestTheFirstInTheHandshake);
		await transports.HandshakeAsync(timeout.Token);
		(TlsConnectionInfoBase client, TlsConnectionInfoBase server) = (Published(transports.Client), Published(transports.Server));
		Task<Exception?> reading = ProtocolTransports.CaptureAsync(transports.Client.ReceiveAsync(timeout.Token));
		Exception? refusal = await ProtocolTransports.CaptureAsync(transports.Server.NegotiateClientCertificateAsync(timeout.Token));
		_ = await reading;

		await Assert.That(ConformanceHandshake.AlertOf(refusal)).IsEqualTo(TlsAlertDescription.CertificateRequired);
		await Assert.That(Published(transports.Server)).IsSameReferenceAs(server);
		await Assert.That(AtTheServer(server)).IsEqualTo(First);
		await Assert.That(AtTheClient(client)).IsEqualTo(First);
		await Assert.That(AtTheClient(Published(transports.Client))).IsEqualTo(None);
	}

	[Test]
	public async Task AnswerThatWaited_IsPublishedAsItGoesOut(CancellationToken cancellationToken)
	{
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(20), cancellationToken);
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(TestProtocol.Dtls13, ClientOptionsWithBoth(TestProtocol.Dtls13), ServerOptionsTakingBoth(), timeout.Token);
		transports.Server.WithCore(static core =>
		{
			core.RequestClientCertificate();
			SendRequestOfAnotherCa(core);
		});
		transports.Server.WakePump(outbound: true);

		// The second answer goes out on the ACK of the first alone; the server, which awaits no second one, ends the connection with an alert, and with it the client's read.
		Exception? ended = await ProtocolTransports.CaptureAsync(transports.Client.ReceiveAsync(timeout.Token));

		await Assert.That(ConformanceHandshake.AlertOf(ended)).IsEqualTo(TlsAlertDescription.UnexpectedMessage);
		await Assert.That(AtTheClient(Published(transports.Client))).IsEqualTo(None);
	}

	private DtlsClientOptions ClientOptionsWithBoth(TestProtocol protocol, bool raw = false)
	{
		DtlsClientOptions options = ClientOptions(protocol);
		if (raw)
		{
			options.ClientRawPublicKeys = [_secondKey, _firstKey];
		}
		else
		{
			options.ClientCertificateContexts = [TlsCertificateContext.Create([_second], _secondKey), TlsCertificateContext.Create([_first], _firstKey)];
		}

		return options;
	}

	private DtlsServerOptions ServerOptionsTakingBoth(bool raw = false, bool anotherCa = false)
	{
		DtlsServerOptions options = ServerOptions();
		options.ClientCertificateRequested = true;
		options.CertificateValidator = TestValidators.TrustAnchor(_first, _second);
		if (raw)
		{
			options.ClientCertificateTypes = [TlsCertificateType.RawPublicKey];
			options.RawPublicKeyValidationCallback = static (_, _) => true;
		}

		if (anotherCa)
		{
			options.ClientCertificateIssuers = [AnotherCa];
		}

		return options;
	}

	private static byte[] AnotherCa => new X500DistinguishedName("CN=Another CA").RawData;

	/// <summary>Has the CertificateRequest of the handshake list the scheme of the first credential alone, and no CA.</summary>
	/// <remarks>Later requests go out as they are, since the server checks an answer against the request that it made.</remarks>
	private static void RequestTheFirstInTheHandshake(EngineCore server)
	{
		server.OutgoingMessageFilter = (type, body) =>
		{
			if (type is not HandshakeType.CertificateRequest || server.IsHandshakeComplete)
			{
				return body;
			}

			CertificateRequestMessage request = CertificateRequestMessage.Parse13(body);
			return new CertificateRequestMessage { SignatureSchemes = [(ushort)TlsSignatureScheme.EcdsaSecp256r1Sha256], CertificateSignatureSchemes = request.CertificateSignatureSchemes ?? request.SignatureSchemes }.Encode13();
		};
	}

	private static void Request(ProtocolPeers peers)
	{
		peers.Server.RequestClientCertificate();
		peers.DeliverPending();
	}

	/// <summary>Sends a request that the client answers with no certificate, and that the server does not await, so that it may go out beside another.</summary>
	private static void SendRequestOfAnotherCa(EngineCore server)
	{
		server.SendPostHandshakeMessage(HandshakeType.CertificateRequest, new CertificateRequestMessage { Context = [1], SignatureSchemes = [(ushort)TlsSignatureScheme.EcdsaSecp256r1Sha256], CertificateAuthorities = [AnotherCa] }.Encode13());
	}

	/// <summary>A clock that only the pump advances, to the ACKs that the peers delay.</summary>
	private static DtlsEngineOptions StillClock()
	{
		return new DtlsEngineOptions { TimeProvider = new ManualTimeProvider() };
	}

	private static TlsConnectionInfoBase Published(ProtocolTransport end)
	{
		return end.ConnectionInfo ?? throw new InvalidOperationException("The end published nothing.");
	}

	private string AtTheClient(EngineCore client)
	{
		return Describe(client.LocalCertificate?.PublicKeyInfo ?? client.LocalRawPublicKey, client.LocalSignatureScheme);
	}

	private string AtTheClient(TlsConnectionInfoBase client)
	{
		return Describe(client.LocalCertificate?.PublicKeyInfo ?? client.LocalRawPublicKey, client.LocalSignatureScheme);
	}

	private string AtTheServer(EngineCore server)
	{
		return Describe(server.GetRemoteCertificate()?.PublicKeyInfo ?? server.GetRemoteRawPublicKey(), server.RemoteSignatureScheme);
	}

	private string AtTheServer(TlsConnectionInfoBase server)
	{
		return Describe(server.RemoteCertificate?.PublicKeyInfo ?? server.RemoteRawPublicKey, server.RemoteSignatureScheme);
	}

	private string Describe(SubjectPublicKeyInfo? key, TlsSignatureScheme? scheme)
	{
		return (key, scheme) switch
		{
			(null, null) => None,
			({ } known, _) when known.Encoded.Span.SequenceEqual(_first.PublicKeyInfo.Encoded.Span) => $"first {scheme}",
			({ } known, _) when known.Encoded.Span.SequenceEqual(_second.PublicKeyInfo.Encoded.Span) => $"second {scheme}",
			_ => $"other {scheme}"
		};
	}

	/// <summary>Takes the certificate of the handshake, and has <see cref="Validate" /> judge those of the answers after it.</summary>
	private sealed class LaterValidator : ICertificateValidator
	{
		private int _validations;

		public Func<CertificateValidationContext, CancellationToken, Task<CertificateValidationResult>>? Validate { get; set; }

		public async ValueTask<CertificateValidationResult> ValidateAsync(CertificateValidationContext context, CancellationToken cancellationToken = default)
		{
			return Interlocked.Increment(ref _validations) is not 1 && Validate is { } validate ? await validate(context, cancellationToken) : TestValidators.TrustItself(context.PresentedCertificates[0]);
		}
	}
}
