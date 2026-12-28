using CryptoBase.Signatures;
using CryptoBase.X509;
using Microsoft.Extensions.Logging;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Tls.Crypto;
using Tls.Protocol;
using Tls.Tests.Conformance;

namespace Tls.Tests;

/// <summary>Client authentication during and after the handshake, over TLS and DTLS.</summary>
public class ClientAuthenticationTests : DtlsTestBase
{
	private readonly X509Certificate2 _clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();

	[After(Test)]
	public void DisposeClientCertificate()
	{
		_clientCertificate.Dispose();
	}

	[Test]
	[Covers("9846-4.4.2-1")]
	[Covers("9846-4.4.2-2")]
	[Covers("9846-4.4.2-4")]
	[Covers("9846-4.5.1-2")]
	[Covers("9846-4.5.1-9")]
	[Covers("9846-4.5.1-13")]
	[Covers("9846-4.5.2-2")]
	[Covers("9846-4.5.2-3")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task CertificateSuppliedWhenRequested_IsTheLocalCertificate(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptionsTrusting(_clientCertificate, required: true)) { ClientCertificate = TestCredentials.Context(_clientCertificate) };

		peers.Handshake();

		await Assert.That(peers.Server.GetRemoteCertificate()?.Thumbprint).IsEqualTo(_clientCertificate.Thumbprint);
		await Assert.That(peers.Client.LocalCertificate?.Thumbprint).IsEqualTo(_clientCertificate.Thumbprint);
	}

	[Test]
	[Covers("5246-7.4.6-2")]
	[Covers("9846-4.4.2-1")]
	[Covers("9846-4.5.1.3-2")]
	[Covers("9846-4.5.1-4")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task RequestedCertificate_ThatTheClientLacks_LeavesTheClientUnauthenticated(TestProtocol protocol)
	{
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.ClientCertificateRequested = true;
		int validations = 0;
		serverOptions.CertificateValidator = new TestValidators.Delegating(_ =>
		{
			++validations;
			return CertificateValidationResult.Invalid(CertificateValidationError.Unspecified);
		});
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), serverOptions);
		bool requested = false;
		peers.Server.Core.OutgoingMessageFilter = (type, body) =>
		{
			requested |= type is HandshakeType.CertificateRequest;
			return body;
		};

		peers.Handshake();

		// RFC 9846, Section 4.5.1.3 and RFC 5246, Section 7.4.6: the server may continue without client authentication; with no certificate there is nothing to validate.
		await Assert.That(requested).IsTrue();
		await Assert.That(validations).IsEqualTo(0);
		await Assert.That(peers.Server.GetRemoteCertificate()).IsNull();
		await Assert.That(peers.Client.LocalCertificate).IsNull();
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task RequestedCertificate_ThatTheClientSends_IsTheRemoteCertificate(TestProtocol protocol)
	{
		DtlsServerOptions serverOptions = ServerOptionsTrusting(_clientCertificate, required: false);
		serverOptions.ClientCertificateRequested = true;
		using ProtocolPeers peers = new(protocol, ClientOptionsWithCertificate(_clientCertificate, protocol), serverOptions);

		peers.Handshake();

		await Assert.That(peers.Server.GetRemoteCertificate()?.Thumbprint).IsEqualTo(_clientCertificate.Thumbprint);
		await Assert.That(peers.Client.LocalCertificate?.Thumbprint).IsEqualTo(_clientCertificate.Thumbprint);
	}

	[Test]
	[Covers("5246-7.4.6-3")]
	[Covers("5246-F.1.1-C2")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task RequestedCertificate_ThatFailsValidation_FailsTheHandshake(TestProtocol protocol)
	{
		using X509Certificate2 trusted = TestCertificateFactory.CreateEcdsaSelfSigned();
		DtlsServerOptions serverOptions = ServerOptionsTrusting(trusted, required: false);
		serverOptions.ClientCertificateRequested = true;
		using ProtocolPeers peers = new(protocol, ClientOptionsWithCertificate(_clientCertificate, protocol), serverOptions);

		AuthenticationException? failure = await Assert.That(() => peers.Handshake()).Throws<AuthenticationException>();

		// RFC 9846, Section 4.5.1.3 lets the server go on with the client unauthenticated or abort; a client that sent a certificate no one trusts is refused as when the certificate is required, with unknown_ca, as no trust anchor issued it (Section 6.2).
		await Assert.That((failure?.InnerException as TlsException)?.Alert).IsEqualTo(TlsAlertDescription.UnknownCa);
	}

	[Test]
	[Covers("5246-7.4.6-3")]
	[Covers("9846-4.5.1.2-14")]
	[Covers("9846-4.5.1.3-3")]
	[Arguments(TestProtocol.Tls12, CertificateValidationError.Unspecified, TlsAlertDescription.CertificateUnknown)]
	[Arguments(TestProtocol.Tls13, CertificateValidationError.Unspecified, TlsAlertDescription.CertificateUnknown)]
	[Arguments(TestProtocol.Tls12, CertificateValidationError.UntrustedRoot, TlsAlertDescription.UnknownCa)]
	[Arguments(TestProtocol.Tls13, CertificateValidationError.Expired, TlsAlertDescription.CertificateExpired)]
	[Arguments(TestProtocol.Dtls12, CertificateValidationError.Unspecified, TlsAlertDescription.CertificateUnknown)]
	[Arguments(TestProtocol.Dtls13, CertificateValidationError.Unspecified, TlsAlertDescription.CertificateUnknown)]
	[Arguments(TestProtocol.Dtls12, CertificateValidationError.UntrustedRoot, TlsAlertDescription.UnknownCa)]
	[Arguments(TestProtocol.Dtls13, CertificateValidationError.Expired, TlsAlertDescription.CertificateExpired)]
	public async Task ServerRefusingTheClientCertificate_SendsTheAlertForItsReason(TestProtocol protocol, CertificateValidationError error, TlsAlertDescription expected)
	{
		// The application validates the client's certificate itself and reports only errors; the client validates the server's as usual.
		using ProtocolPeers peers = new(protocol, ClientOptionsWithCertificate(_clientCertificate, protocol), ServerOptionsTrusting(_clientCertificate, required: true))
		{
			Validate = peer =>
			{
				if (peer.IsServer)
				{
					return CertificateValidationResult.Invalid(error);
				}

				peer.AcceptWithDefaultValidation();
				return null;
			}
		};

		TlsAlertDescription? alert = Conformance.ConformanceHandshake.Refusal(peers, peers.Server);

		// RFC 9846, Section 6.2: errors that do not tell what is wrong with a certificate are "Some other (unspecified) issue", certificate_unknown.
		await Assert.That(alert).IsEqualTo(expected);
	}

	[Test]
	[Covers("5246-7.4.6-2")]
	[Covers("9846-4.5.1.3-2")]
	[Arguments(TestProtocol.Tls12, TlsAlertDescription.HandshakeFailure)]
	[Arguments(TestProtocol.Tls13, TlsAlertDescription.CertificateRequired)]
	[Arguments(TestProtocol.Dtls12, TlsAlertDescription.HandshakeFailure)]
	[Arguments(TestProtocol.Dtls13, TlsAlertDescription.CertificateRequired)]
	public async Task RequiredCertificate_TakesPrecedenceOverRequested(TestProtocol protocol, TlsAlertDescription expected)
	{
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.ClientCertificateRequested = true;
		serverOptions.ClientCertificateRequired = true;
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), serverOptions);

		AuthenticationException? failure = await Assert.That(() => peers.Handshake()).Throws<AuthenticationException>();

		// RFC 9846, Section 4.5.1.3; RFC 5246, Section 7.4.6.
		await Assert.That((failure?.InnerException as TlsException)?.Alert).IsEqualTo(expected);
	}

	[Test]
	public async Task Transport_RequestedCertificateThatTheClientLacks_Connects(CancellationToken cancellationToken)
	{
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.ClientCertificateRequested = true;
		using DtlsConfiguration clientContext = ClientContext();
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(serverOptions);

		(DtlsTransport client, DtlsTransport server) = await ConnectAsync(clientContext, serverContext, cancellationToken);
		await using (client)
		await using (server)
		{
			await Assert.That(server.ConnectionInfo?.RemoteCertificate).IsNull();
			await AssertRoundTripAsync(client, server, cancellationToken);
		}
	}

	[Test]
	[Covers("5246-7.4.6-9")]
	[Covers("9846-4.5.1.2-5")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task CertificateChosenAtCertificateRequested_GoesWhateverCasTheServerNames(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptionsTrusting(_clientCertificate, required: true)) { ClientCertificate = TestCredentials.Context(_clientCertificate) };
		ReadOnlyMemory<byte>[] authorities = [new X500DistinguishedName("CN=Another CA").RawData];
		peers.Server.Core.OutgoingMessageFilter = (type, body) => type is HandshakeType.CertificateRequest ? WithAuthorities(protocol.Versions, body, authorities) : body;

		// The application saw the CAs through GetAcceptableIssuers and chose the certificate anyway, which the SHOULD of RFC 9846, Section 4.5.1.2 leaves to it.
		peers.Handshake();

		await Assert.That(peers.Server.GetRemoteCertificate()?.Thumbprint).IsEqualTo(_clientCertificate.Thumbprint);
	}

	[Test]
	[Covers("5246-7.4.6-9")]
	[Covers("9846-4.3.4-1")]
	[Covers("9846-4.3.4-3")]
	[Covers("9846-4.5.1.2-5")]
	[MatrixDataSource]
	public async Task ClientCertificateIssuers_AreTheAuthoritiesThatGuideTheClient([Matrix(TestProtocol.Tls12, TestProtocol.Tls13, TestProtocol.Dtls12, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix] bool namesIt)
	{
		X500DistinguishedName another = new("CN=Another CA");
		DtlsServerOptions serverOptions = ServerOptionsTrusting(_clientCertificate, required: true);
		serverOptions.ClientCertificateIssuers = namesIt ? [another.RawData, _clientCertificate.IssuerName.RawData] : [another.RawData];
		using ProtocolPeers peers = new(protocol, ClientOptionsWithCertificate(_clientCertificate, protocol), serverOptions);
		List<byte[]> requests = RecordCertificateRequests(peers.Server);
		List<int> sentChains = RecordSentChains(peers.Client, protocol.Versions);
		TlsAlertDescription? alert = ConformanceHandshake.Refusal(peers.Handshake);

		// RFC 9846, Section 4.3.4: "The server MAY send it in the CertificateRequest message"; RFC 5246, Section 7.4.4: certificate_authorities.
		// The names go in the order given, as their DER encodings.
		await Assert.That(Authorities(protocol.Versions, requests.Single())).IsEqualTo(namesIt ? $"{Hex(another)} {Hex(_clientCertificate.IssuerName)}" : Hex(another));
		// The client goes by them (RFC 9846, Section 4.5.1.2; RFC 5246, Section 7.4.6): a certificate that no CA listed issued suits no request, and without a suitable one the client sends an empty Certificate (RFC 9846, Section 4.5.1), which this server refuses, as it requires one.
		await Assert.That(sentChains).IsSequenceEqualTo([namesIt ? 1 : 0]);
		await Assert.That(alert).IsEqualTo(namesIt ? null : protocol.Versions is DtlsProtocols.Dtls12 ? TlsAlertDescription.HandshakeFailure : TlsAlertDescription.CertificateRequired);
	}

	[Test]
	[Covers("5246-7.4.6-9")]
	[Covers("9846-4.5.1.2-5")]
	[MatrixDataSource]
	public async Task AcceptableIssuersOfAClient_AreThoseOfTheCertificateRequest_WithoutACopyForEachCall([Matrix(TestProtocol.Tls12, TestProtocol.Tls13, TestProtocol.Dtls12, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix] bool listed)
	{
		X500DistinguishedName first = new("CN=Example Root, O=Example");
		X500DistinguishedName second = new("CN=Other Root, O=Example");
		byte[][] expected = listed ? [first.RawData, second.RawData] : [];
		DtlsServerOptions serverOptions = ServerOptionsTrusting(_clientCertificate, required: false);
		serverOptions.ClientCertificateRequested = true;
		if (listed)
		{
			serverOptions.ClientCertificateIssuers = [first.RawData, second.RawData];
		}

		// The client has no certificate of its own, so it reports CertificateRequested and sends none.
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), serverOptions);
		await Assert.That(peers.Client.GetAcceptableIssuers()).IsNull();
		peers.Handshake();

		// RFC 9846, Section 4.5.1.2 and RFC 5246, Section 7.4.6: the names of the server's CertificateRequest, which the application chooses a certificate by at CertificateRequested; the session keeps them, and gives the same list on each call.
		await AssertStableIssuersAsync(peers.Client, expected);
	}

	[Test]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task AcceptableIssuersOfAClient_StayAfterAFailure_UntilItIsDisposed(TestProtocol protocol)
	{
		X500DistinguishedName named = new("CN=Example Root, O=Example");
		DtlsServerOptions serverOptions = ServerOptionsTrusting(_clientCertificate, required: true);
		serverOptions.ClientCertificateIssuers = [named.RawData];
		// The client refuses the server's certificate, which comes with the CertificateRequest.
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), serverOptions) { ValidationResult = CertificateValidationResult.Invalid(CertificateValidationError.UntrustedRoot, "refused") };

		await Assert.That(ConformanceHandshake.Refusal(peers, peers.Client)).IsNotNull();
		await AssertIssuerNamesAsync(peers.Client.GetAcceptableIssuers(), named.RawData);
		peers.Client.Dispose();
		await Assert.That(peers.Client.GetAcceptableIssuers).Throws<ObjectDisposedException>();
	}

	[Test]
	[Covers("9846-4.3.4-1")]
	[MatrixDataSource]
	public async Task AcceptableIssuersOfAClient_AreThoseOfTheLatestCertificateRequest_OneAfterTheHandshakeIncluded([Matrix(TestProtocol.Tls13, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix] bool requestedInTheHandshake)
	{
		X500DistinguishedName named = new("CN=Example Root, O=Example");
		DtlsServerOptions serverOptions = ServerOptionsTrusting(_clientCertificate, required: false);
		serverOptions.ClientCertificateRequested = requestedInTheHandshake;
		serverOptions.ClientCertificateIssuers = [named.RawData];
		// The client has a certificate, so it offers post_handshake_auth.
		using ProtocolPeers peers = new(protocol, ClientOptionsWithCertificate(_clientCertificate, protocol), serverOptions);
		// Without a request in the handshake, the request after it names the CA; after a request in the handshake that names it, the request after it names none.
		peers.Server.Core.OutgoingMessageFilter = (type, body) => type is HandshakeType.CertificateRequest && requestedInTheHandshake && peers.Server.IsHandshakeComplete ? WithoutAuthorities(body) : body;
		peers.Handshake();
		await AssertIssuerNamesAsync(peers.Client.GetAcceptableIssuers(), requestedInTheHandshake ? [named.RawData] : []);

		peers.Server.RequestClientCertificate();
		// The request goes to the client alone: the server would not take the answer to a request that it did not send so.
		peers.DeliverTo(peers.Client, peers.Drain(peers.Server));
		IReadOnlyList<ReadOnlyMemory<byte>>? issuers = peers.Client.GetAcceptableIssuers();

		// The names of the server's latest CertificateRequest (RFC 9846, Section 4.3.4), which one after the handshake replaces as it comes, whether it adds names or takes them away.
		await AssertIssuerNamesAsync(issuers, requestedInTheHandshake ? [] : [named.RawData]);
		await Assert.That(peers.Client.GetAcceptableIssuers()).IsSameReferenceAs(issuers);

		static byte[] WithoutAuthorities(byte[] body)
		{
			CertificateRequestMessage request = CertificateRequestMessage.Parse13(body);
			return new CertificateRequestMessage { Context = request.Context, SignatureSchemes = request.SignatureSchemes, CertificateSignatureSchemes = request.CertificateSignatureSchemes, CompressionAlgorithms = request.CompressionAlgorithms }.Encode13();
		}
	}

	[Test]
	[Covers("9846-4.3.4-1")]
	[Arguments(TestProtocol.Tls12, true)]
	[Arguments(TestProtocol.Tls13, true)]
	[Arguments(TestProtocol.Tls13, false)]
	[Arguments(TestProtocol.TlsPipe12, true)]
	[Arguments(TestProtocol.TlsPipe13, true)]
	[Arguments(TestProtocol.TlsPipe13, false)]
	[Arguments(TestProtocol.Dtls12, true)]
	[Arguments(TestProtocol.Dtls13, true)]
	[Arguments(TestProtocol.Dtls13, false)]
	public async Task AcceptableIssuersOfAClientTransport_AreThoseOfTheCertificateRequestOfTheHandshake_AndStayOnceItIsDisposed(TestProtocol protocol, bool listed, CancellationToken cancellationToken)
	{
		X500DistinguishedName first = new("CN=Example Root, O=Example");
		X500DistinguishedName second = new("CN=Other Root, O=Example");
		byte[][] expected = listed ? [first.RawData, second.RawData] : [];
		DtlsServerOptions serverOptions = ServerOptionsTrusting(_clientCertificate, required: false);
		serverOptions.ClientCertificateRequested = true;
		if (listed)
		{
			serverOptions.ClientCertificateIssuers = [first.RawData, second.RawData];
		}

		// A client without a certificate of its own, whose transport answers the request of the handshake with none.
		await using ProtocolTransports transports = new(protocol, ClientOptions(protocol), serverOptions);
		await Assert.That(transports.Client.AcceptableIssuers).IsNull();
		await transports.HandshakeAsync(cancellationToken);
		IReadOnlyList<ReadOnlyMemory<byte>>? issuers = transports.Client.AcceptableIssuers;
		bool same = ReferenceEquals(transports.Client.AcceptableIssuers, issuers);
		await transports.Client.DisposeAsync();

		// RFC 9846, Section 4.3.4: the transport gives the names of the server's CertificateRequest as the engine does, the same list on each read, which stays as it was, its names included, once the transport is disposed.
		await AssertIssuerNamesAsync(issuers, expected);
		await Assert.That(same).IsTrue();
		await Assert.That(transports.Client.AcceptableIssuers).IsSameReferenceAs(issuers);
	}

	[Test]
	[Covers("9846-4.3.4-1")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.TlsPipe13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task AcceptableIssuersOfAClientTransport_AreThoseOfARequestAfterTheHandshake_OnceTheClientTookIt(TestProtocol protocol, CancellationToken cancellationToken)
	{
		// The issuer of the client's certificate, which is its own, so that the client sends it.
		X500DistinguishedName named = _clientCertificate.IssuerName;
		DtlsServerOptions serverOptions = ServerOptionsTrusting(_clientCertificate, required: false);
		serverOptions.ClientCertificateIssuers = [named.RawData];
		// A client with a certificate, which offers post_handshake_auth, and a server that asks for one only after the handshake.
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, ClientOptionsWithCertificate(_clientCertificate, protocol), serverOptions, cancellationToken);
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(10), cancellationToken);
		await Assert.That(transports.Client.AcceptableIssuers).IsNull();
		// A TLS client takes the request as it reads, which a DtlsTransport does in the background.
		_ = ProtocolTransports.CaptureAsync(transports.Client.ReceiveAsync(timeout.Token));
		await transports.Server.NegotiateClientCertificateAsync(timeout.Token);

		// RFC 9846, Section 4.3.4: the names of the server's latest request, which the client took, and answered with its certificate, before the server's negotiation completed.
		await AssertIssuerNamesAsync(transports.Client.AcceptableIssuers, named.RawData);
		await Assert.That(transports.Server.RemoteCertificate?.Thumbprint).IsEqualTo(_clientCertificate.Thumbprint);
	}

	[Test]
	[Covers("5246-7.4.4-1")]
	[Covers("9846-4.3.4-3")]
	[MatrixDataSource]
	public async Task CertificateRequest_WithoutClientCertificateIssuers_ListsNoAuthorities([Matrix(TestProtocol.Tls12, TestProtocol.Tls13, TestProtocol.Dtls12, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix] bool emptyList)
	{
		DtlsServerOptions serverOptions = ServerOptionsTrusting(_clientCertificate, required: true);
		serverOptions.ClientCertificateIssuers = emptyList ? [] : null;
		using ProtocolPeers peers = new(protocol, ClientOptionsWithCertificate(_clientCertificate, protocol), serverOptions);
		List<byte[]> requests = RecordCertificateRequests(peers.Server);

		peers.Handshake();

		// 1.2 sends an empty certificate_authorities, which lets the client send any certificate (RFC 5246, Section 7.4.4); 1.3 leaves the extension out, as it may not be empty (RFC 9846, Section 4.3.4).
		byte[] request = requests.Single();
		await Assert.That(Authorities(protocol.Versions, request)).IsEqualTo("");
		if (protocol.Versions is DtlsProtocols.Dtls13)
		{
			await Assert.That(Extension.Find(ReadExtensions(request), ExtensionType.CertificateAuthorities)).IsNull();
		}
	}

	[Test]
	[Covers("9846-4.3.4-3")]
	[MatrixDataSource]
	public async Task PostHandshakeCertificateRequest_ListsTheClientCertificateIssuers([Matrix(TestProtocol.Tls13, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix] bool namesIt)
	{
		X500DistinguishedName another = new("CN=Another CA");
		DtlsServerOptions serverOptions = ServerOptionsTrusting(_clientCertificate, required: false);
		serverOptions.ClientCertificateIssuers = namesIt ? [_clientCertificate.IssuerName.RawData] : [another.RawData];
		using ProtocolPeers peers = new(protocol, ClientOptionsWithCertificate(_clientCertificate, protocol), serverOptions);
		peers.Handshake();
		List<byte[]> requests = RecordCertificateRequests(peers.Server);
		List<int> sentChains = RecordSentChains(peers.Client, DtlsProtocols.Dtls13);

		peers.Server.RequestClientCertificate();
		try
		{
			peers.DeliverPending();
		}
		catch (AuthenticationException)
		{
			// Default validation refuses the answer without a certificate.
		}

		// The request after the handshake lists them as the one in it does (RFC 9846, Section 4.3.4), and the client answers by them.
		await Assert.That(Authorities(DtlsProtocols.Dtls13, requests.Single())).IsEqualTo(Hex(namesIt ? _clientCertificate.IssuerName : another));
		await Assert.That(sentChains).IsSequenceEqualTo([namesIt ? 1 : 0]);
		await Assert.That(peers.Server.GetRemoteCertificate()?.Thumbprint).IsEqualTo(namesIt ? _clientCertificate.Thumbprint : null);
	}

	[Test]
	[Covers("9846-4.3.4-3")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task ClientCertificateIssuers_ThatDoNotFitTheCertificateRequest_AreRefused(TestProtocol protocol)
	{
		DtlsServerOptions serverOptions = ServerOptions(protocol.Versions);
		// certificate_authorities<0..2^16-1> (RFC 5246, Section 7.4.4), which a 1.2 CertificateRequest carries outside of any extension: each name takes 2 bytes of length and its encoding, and names that take one byte more than fit pass the limit.
		await Assert.That(() => ProtocolPeers.CreateServerConfiguration(protocol, WithIssuers(serverOptions, NamesOfLength(ushort.MaxValue + 1)))).Throws<ArgumentException>().WithParameterName(nameof(DtlsServerOptions.ClientCertificateIssuers));

		using TlsConfigurationBase fits = ProtocolPeers.CreateServerConfiguration(protocol, WithIssuers(serverOptions, NamesOfLength(ushort.MaxValue)));
	}

	[Test]
	[Covers("9846-4.3.4-3")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ClientCertificateIssuers_ThatFillA13CertificateRequest_GoInEachRequest_AndOneByteMoreIsRefused(TestProtocol protocol)
	{
		// The extensions of a 1.3 CertificateRequest take 2^16-1 bytes together (RFC 9846, Section 4.4.2), so the names leave room for the others beside certificate_authorities: what they take is read from a request with one short name.
		DtlsServerOptions serverOptions = ServerOptionsTrusting(_clientCertificate, required: false);
		serverOptions.ClientCertificateRequested = true;
		byte[] shortName = _clientCertificate.IssuerName.RawData;
		serverOptions.ClientCertificateIssuers = [shortName];
		int others;
		using (ProtocolPeers measured = new(protocol, ClientOptionsWithCertificate(_clientCertificate, protocol), serverOptions))
		{
			List<byte[]> measuredRequests = RecordCertificateRequests(measured.Server);
			measured.Handshake();
			// The context of the handshake's request is empty, and the extensions follow their 2 bytes of length.
			others = measuredRequests.Single().Length - 1 - 2 - (2 + shortName.Length);
		}

		int room = ushort.MaxValue - others;
		List<ReadOnlyMemory<byte>> filling = [shortName, .. NamesOfLength(room - (2 + shortName.Length))];
		DtlsEngineOptions engineOptions = new() { MaxHandshakeMessageSize = 2 * ushort.MaxValue };
		if (!protocol.IsStream)
		{
			// Datagrams of the largest size, so that a flight goes in records few enough to go at once rather than on the client's ACKs.
			engineOptions.DatagramMtu = EngineCore.MaxDatagramMtu;
		}

		using ProtocolPeers peers = new(protocol, ClientOptionsWithCertificate(_clientCertificate, protocol), WithIssuers(serverOptions, filling), engineOptions);
		List<byte[]> requests = RecordCertificateRequests(peers.Server);
		peers.Handshake();
		peers.Server.RequestClientCertificate();
		peers.DeliverPending();

		// The request of the handshake and the one after it each carry every name, and the client answers both with its certificate, which a CA that they name issued.
		await Assert.That(requests.Count).IsEqualTo(2);
		await Assert.That(requests).All(request => CertificateRequestMessage.Parse13(request).CertificateAuthorities?.Count == filling.Count);
		await Assert.That(peers.Server.GetRemoteCertificate()?.Thumbprint).IsEqualTo(_clientCertificate.Thumbprint);
		await Assert.That(peers.Server.Core.IsFaulted).IsFalse();

		// Beside the names that fill it a request has no room for an empty trust_anchors either, and the option to change is then the one that asks for trust anchors.
		serverOptions.RequestedTrustAnchorIds = [];
		await Assert.That(() => ProtocolPeers.CreateServerConfiguration(protocol, serverOptions)).Throws<ArgumentException>().WithParameterName(nameof(DtlsServerOptions.RequestedTrustAnchorIds));

		// With a byte more the names alone would leave a request that no encoding holds, so the configuration refuses them, whose 1.2 counterpart takes them (RFC 5246, Section 7.4.4).
		List<ReadOnlyMemory<byte>> overfilling = [shortName, .. NamesOfLength(room + 1 - (2 + shortName.Length))];
		await Assert.That(() => ProtocolPeers.CreateServerConfiguration(protocol, WithIssuers(serverOptions, overfilling))).Throws<ArgumentException>().WithParameterName(nameof(DtlsServerOptions.ClientCertificateIssuers));
		serverOptions.RequestedTrustAnchorIds = null;
		serverOptions.EnabledProtocols = DtlsProtocols.Dtls12;
		ProtocolPeers.CreateServerConfiguration(protocol, WithIssuers(serverOptions, overfilling)).Dispose();
	}

	[Test]
	[Covers("9846-4.3.4-3")]
	[MatrixDataSource]
	public async Task ClientCertificateIssuers_ThatAreNoDerName_AreRefused([Matrix(TestProtocol.Tls, TestProtocol.Dtls)] TestProtocol protocol, [Matrix("empty", "not a sequence", "long-form length", "empty relative name", "bytes after the name")] string edit)
	{
		DtlsServerOptions serverOptions = ServerOptions();
		byte[] name = new X500DistinguishedName("CN=Example CA").RawData;
		// A DistinguishedName is a DER Name (RFC 9846, Section 4.3.4; RFC 5246, Section 7.4.4), which goes in the CertificateRequest as given.
		byte[] invalid = edit switch
		{
			"empty" => [],
			"not a sequence" => [0x31, .. name.AsSpan(1)],
			"long-form length" => [0x30, 0x81, .. name.AsSpan(1)],
			"empty relative name" => [0x30, 0x02, 0x31, 0x00],
			_ => [.. name, 0x00]
		};
		serverOptions.ClientCertificateIssuers = [name, invalid];

		await Assert.That(() => ProtocolPeers.CreateServerConfiguration(protocol, serverOptions)).Throws<ArgumentException>();

		serverOptions.ClientCertificateIssuers = [name, new byte[] { 0x30, 0x00 }];
		ProtocolPeers.CreateServerConfiguration(protocol, serverOptions).Dispose();
	}

	[Test]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.1-1")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.1-C1")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.2-7")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.2-C1")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-10.1-5")]
	[Arguments(TestProtocol.Tls13, null, null)]
	[Arguments(TestProtocol.Tls13, "", "0000")]
	[Arguments(TestProtocol.Tls13, "32473.10 32473.2 32473.10", "000A0481FD59020481FD590A")]
	[Arguments(TestProtocol.Dtls13, null, null)]
	[Arguments(TestProtocol.Dtls13, "", "0000")]
	[Arguments(TestProtocol.Dtls13, "32473.10 32473.2 32473.10", "000A0481FD59020481FD590A")]
	public async Task RequestedTrustAnchorIds_GoInEachCertificateRequest_EachOnceInTheOrderOfTheirBytes(TestProtocol protocol, string? requested, string? expected)
	{
		DtlsServerOptions serverOptions = ServerOptionsTrusting(_clientCertificate, required: false);
		serverOptions.ClientCertificateRequested = true;
		serverOptions.RequestedTrustAnchorIds = requested is null ? null : TrustAnchorIds(requested);
		using ProtocolPeers peers = new(protocol, ClientOptionsWithCertificate(_clientCertificate, protocol), serverOptions);
		List<byte[]> requests = RecordCertificateRequests(peers.Server);

		peers.Handshake();
		peers.Server.RequestClientCertificate();
		peers.DeliverPending();

		// draft-ietf-tls-trust-anchor-ids-08, Section 5.1: opaque TrustAnchorID<1..32> and TrustAnchorID RequestedTrustAnchorList<0..2^16-1>, of IDs in which 32473 is 81 FD 59.
		// The server tells nothing of its trust anchors unasked.
		await Assert.That(requests.Select(TrustAnchorsOf)).IsSequenceEqualTo([expected, expected]);
	}

	[Test]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.2-4")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.2-6")]
	[Covers("draft-ietf-plants-merkle-tree-certs-09-7.4-9")]
	[Covers("draft-ietf-plants-merkle-tree-certs-09-8.2.1-4")]
	[Covers("draft-ietf-plants-merkle-tree-certs-09-8.2.1-5")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task EachCertificateRequest_AsksForWhatTheValidatorTrustsAtItsTime(TestProtocol protocol)
	{
		ManualTimeProvider time = new();
		Certificate certificate = TestCredentials.Decode(_clientCertificate);
		// It trusts the client's certificate too, which has no trust anchor ID to name it by, and one landmark of the Merkle Tree CA, which expires in 30 days.
		using TestMerkleTreeAuthority authority = new("32473.1");
		_ = authority.Issue(certificate);
		using TrustAnchorCertificateValidator validator = new([new TrustAnchor(certificate), new TrustAnchor(authority.Authority)], static subjectPublicKeyInfo => SignatureKey.ImportSubjectPublicKeyInfo(subjectPublicKeyInfo));
		await Assert.That(validator.TryUpdateLandmarks(authority.CreateUpdate(1), time.GetUtcNow(), out _)).IsTrue();
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.ClientCertificateRequested = true;
		serverOptions.CertificateValidator = validator;
		serverOptions.RequestValidatorTrustAnchorIds = true;
		using ProtocolPeers peers = new(protocol, ClientOptionsWithCertificate(_clientCertificate, protocol), serverOptions, new DtlsEngineOptions { TimeProvider = time });
		List<byte[]> requests = RecordCertificateRequests(peers.Server);

		peers.Handshake();
		time.Advance(TimeSpan.FromDays(31));
		peers.Server.RequestClientCertificate();

		// draft-ietf-plants-merkle-tree-certs-09, Section 8.2.1: the group {caID landmarkGroups(2) N L} while the validator has landmark L of log N, and then just the CA ID.
		await Assert.That(requests.Select(TrustAnchorsOf)).IsSequenceEqualTo((string?[])["00080781FD5901020101", "00050481FD5901"]);
	}

	[Test]
	[MatrixDataSource]
	public async Task ValidatorWhoseTrustAnchorsCannotBeAskedFor_EndsTheConnectionOfTheServer([Matrix(TestProtocol.Tls13, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix] bool throws, [Matrix] bool afterTheHandshake)
	{
		NotSupportedException thrown = new("No trust anchor IDs.");
		// More than the extensions of a CertificateRequest take together, 2^16-1 bytes (RFC 9846, Section 4.4.2), which only the request tells.
		List<TrustAnchorId> tooMany = [.. Enumerable.Range(0, 12000).Select(static number => TrustAnchorId.Parse($"32473.1.{number}"))];
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.ClientCertificateRequested = !afterTheHandshake;
		serverOptions.CertificateValidator = new TestValidators.Naming(TestValidators.AcceptAny, _ => throws ? throw thrown : tooMany);
		serverOptions.RequestValidatorTrustAnchorIds = true;
		using ProtocolPeers peers = new(protocol, ClientOptionsWithCertificate(_clientCertificate, protocol), serverOptions);

		Exception? failure = await Assert.That(() =>
		{
			peers.Handshake();
			peers.Server.RequestClientCertificate();
		}).Throws<Exception>();

		// RFC 9846, Section 6.2: internal_error, and the application gets what its validator threw.
		await Assert.That(peers.Server.IsHandshakeComplete).IsEqualTo(afterTheHandshake);
		await Assert.That(ReferenceEquals(failure, thrown)).IsEqualTo(throws);
		await Assert.That((failure as TlsException)?.Error).IsEqualTo(throws ? null : TlsError.InternalError);
		await Assert.That(peers.Server.Core.Failure).IsSameReferenceAs(failure);
		await Assert.That(SentAlerts(peers.Server)).IsSequenceEqualTo([TlsAlertDescription.InternalError]);
	}

	[Test]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.2-C1")]
	[MatrixDataSource]
	public async Task CertificateRequest_AsksForNoTrustAnchor_WhereTheClientAnswersWithARawPublicKey([Matrix(TestProtocol.Tls13, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix] bool acceptsCertificates)
	{
		using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		TestValidators.Naming validator = new(TestValidators.AcceptAny, static _ => TrustAnchorIds("32473.1"));
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.ClientCertificateRequested = true;
		serverOptions.CertificateValidator = validator;
		serverOptions.RequestValidatorTrustAnchorIds = true;
		serverOptions.AcceptedCertificateTypes = acceptsCertificates ? [TlsCertificateType.RawPublicKey, TlsCertificateType.X509] : [TlsCertificateType.RawPublicKey];
		serverOptions.RawPublicKeyValidationCallback = static (_, _) => true;
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.ClientRawPublicKeys = [TestCredentials.Key(key)];
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		List<byte[]> requests = RecordCertificateRequests(peers.Server);

		peers.Handshake();
		peers.Server.RequestClientCertificate();
		peers.DeliverPending();

		// A raw public key has no trust anchor, so the list would only tell the client what the server trusts, and a client that answers has nothing to choose by it.
		await Assert.That(requests.Select(TrustAnchorsOf)).IsSequenceEqualTo((string?[])[null, null]);
		await Assert.That(validator.Times).IsEmpty();
		await Assert.That(peers.Server.GetRemoteRawPublicKey()?.Encoded ?? default).IsSequenceEqualTo(key.ExportSubjectPublicKeyInfo());
	}

	[Test]
	[Covers("9846-4.3-6")]
	[Covers("9846-4.5.1-6")]
	[MatrixDataSource]
	public async Task ClientCertificateThatSaysItMatchesTrustAnchors_IsTakenOnlyWhereTheServerAskedForThem([Matrix(TestProtocol.Tls13, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix] bool asked, [Matrix] bool afterTheHandshake)
	{
		DtlsServerOptions serverOptions = ServerOptionsTrusting(_clientCertificate, required: false);
		serverOptions.ClientCertificateRequested = !afterTheHandshake;
		// An empty list asks for none, so that the library's client would not say it; what another client goes by, the server cannot tell.
		serverOptions.RequestedTrustAnchorIds = asked ? [] : null;
		using ProtocolPeers peers = new(protocol, ClientOptionsWithCertificate(_clientCertificate, protocol), serverOptions);
		peers.Client.Core.OutgoingMessageFilter = static (type, body) => type is HandshakeType.Certificate ? HandshakeEdits.EditEntries13(body, static (_, extensions) => [.. extensions, new Extension(ExtensionType.TrustAnchors, [])]) : body;

		TlsAlertDescription? alert = ConformanceHandshake.Refusal(() =>
		{
			peers.Handshake();
			if (afterTheHandshake)
			{
				peers.Server.RequestClientCertificate();
				peers.DeliverPending();
			}
		});

		// RFC 9846, Section 4.5.1: the extensions of an entry answer those of the CertificateRequest; Section 4.3: the alert for one that answers none.
		await Assert.That(alert).IsEqualTo(asked ? null : TlsAlertDescription.UnsupportedExtension);
		await Assert.That(peers.Server.GetRemoteCertificate()?.Thumbprint).IsEqualTo(asked ? _clientCertificate.Thumbprint : null);
	}

	[Test]
	[Covers("9846-4.4.2-11")]
	[Covers("9846-F.1-1")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task SessionAuthenticatedWithAnExternalPsk_CannotRequestAClientCertificate(TestProtocol protocol)
	{
		// The client has a certificate as well, so it offers post_handshake_auth.
		DtlsClientOptions clientOptions = ClientOptionsWithCertificate(_clientCertificate, protocol);
		clientOptions.PskIdentity = "device-1"u8.ToArray();
		clientOptions.PskKey = PskKey;
		using ProtocolPeers peers = new(protocol, clientOptions, PskServerOptions());
		peers.Handshake();

		// RFC 9846, Section 4.4.2: a server authenticating with an external PSK does not request post-handshake authentication.
		await Assert.That(peers.Server.RequestClientCertificate).Throws<InvalidOperationException>();
	}

	[Test]
	[Covers("9846-F.1-1")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task SessionAuthenticatedWithAnExternalPsk_RefusesACertificateRequestOfTheServer(TestProtocol protocol)
	{
		// The client has a certificate as well, so it offers post_handshake_auth, for the certificate handshake that it falls back to when the server does not take its PSK; this server takes it.
		DtlsClientOptions clientOptions = ClientOptionsWithCertificate(_clientCertificate, protocol);
		clientOptions.PskIdentity = "device-1"u8.ToArray();
		clientOptions.PskKey = PskKey;
		using ProtocolPeers peers = new(protocol, clientOptions, PskServerOptions());
		peers.Handshake();
		List<(HandshakeType Type, byte[] Body)> answered = HandshakeEdits.RecordMessages(peers.Client);
		// A server that asks all the same, as the library's own refuses to (RequestClientCertificate).
		peers.Server.Core.SendPostHandshakeMessage(HandshakeType.CertificateRequest, new CertificateRequestMessage { Context = [1, 2, 3, 4, 5, 6, 7, 8], SignatureSchemes = [TlsSignatureScheme.EcdsaSecp256r1Sha256] }.Encode13());

		TlsAlertDescription? alert = ConformanceHandshake.Refusal(() => peers.DeliverTo(peers.Client, peers.Drain(peers.Server)));

		// RFC 9846, Appendix F.1 forbids combining external PSKs with certificate authentication, so the client signs nothing for a server that took its external PSK, which any holder of the PSK may be.
		// It ends the connection with unexpected_message, as for a request that it did not invite (Section 4.7.2).
		await Assert.That(peers.Server.PskIdentity.GetValueOrDefault().Span.SequenceEqual(clientOptions.PskIdentity.Span)).IsTrue();
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.UnexpectedMessage);
		await Assert.That(peers.Client.Core.IsFaulted).IsTrue();
		await Assert.That(answered).IsEmpty();
		await Assert.That(peers.Client.LocalCertificate).IsNull();
	}

	[Test]
	[Covers("9846-9.2-4")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task CertificateRequestOf13_ListsTheCertificateSignaturesItAccepts(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, ClientOptionsWithCertificate(_clientCertificate, protocol), ServerOptionsTrusting(_clientCertificate, required: true));
		List<byte[]> requests = RecordCertificateRequests(peers.Server);

		peers.Handshake();

		// RFC 9846, Section 4.3.3: the client's certificate may be signed with more kinds of signature than its CertificateVerify.
		await Assert.That(Extension.Find(ReadExtensions(requests.Single()), ExtensionType.SignatureAlgorithmsCert)).IsNotNull();
	}

	[Test]
	[Covers("8701-4.2-3")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task PeerAdvertisedAlgorithms_OfAClient_AreThoseOfTheLatestRequest(TestProtocol protocol)
	{
		// GREASE (RFC 8701) ahead of a list, and a value that nothing defines within it.
		TlsSignatureScheme[] signatures = [(TlsSignatureScheme)0x0A0A, TlsSignatureScheme.EcdsaSecp384r1Sha384, (TlsSignatureScheme)0xFE01, TlsSignatureScheme.EcdsaSecp256r1Sha256];
		TlsSignatureScheme[] inCertificates = [(TlsSignatureScheme)0x1A1A, TlsSignatureScheme.EcdsaSecp256r1Sha256, (TlsSignatureScheme)0xFE02];
		bool is13 = protocol.Versions is DtlsProtocols.Dtls13;
		// The server's own lists, which its request after the handshake has: no signature_algorithms_cert for an empty one.
		DtlsServerOptions serverOptions = ServerOptionsTrusting(_clientCertificate, required: true);
		serverOptions.AcceptedSignatureAlgorithms = [TlsSignatureScheme.RsaPssRsaeSha256, TlsSignatureScheme.EcdsaSecp256r1Sha256];
		serverOptions.AcceptedCertificateSignatureAlgorithms = [];
		using ProtocolPeers peers = new(protocol, ClientOptionsWithCertificate(_clientCertificate, protocol), serverOptions);
		CertificateRequestMessage request = new() { SignatureSchemes = signatures, CertificateSignatureSchemes = is13 ? inCertificates : null };
		peers.Server.Core.OutgoingMessageFilter = (type, body) => type is not HandshakeType.CertificateRequest || peers.Server.IsHandshakeComplete ? body : is13 ? request.Encode13() : request.Encode12();
		TlsEngineBase client = peers.Client;
		await Assert.That(client.PeerAdvertisedSignatureAlgorithms ?? client.PeerAdvertisedCertificateSignatureAlgorithms).IsNull();

		peers.Handshake();
		IReadOnlyList<TlsSignatureScheme>? ofTheHandshake = client.PeerAdvertisedSignatureAlgorithms;

		await Assert.That(ofTheHandshake ?? []).IsSequenceEqualTo(signatures);
		await Assert.That(client.PeerAdvertisedSignatureAlgorithms).IsSameReferenceAs(ofTheHandshake);
		// A 1.2 CertificateRequest has no list for certificates, and the client makes none up from the other.
		await Assert.That(client.PeerAdvertisedCertificateSignatureAlgorithms is null).IsEqualTo(!is13);
		await Assert.That(client.PeerAdvertisedCertificateSignatureAlgorithms ?? []).IsSequenceEqualTo(is13 ? inCertificates : []);
		await Assert.That(peers.Server.GetRemoteCertificate()?.Thumbprint).IsEqualTo(_clientCertificate.Thumbprint);
		if (!is13)
		{
			return;
		}

		peers.Server.RequestClientCertificate();
		peers.DeliverPending();

		// The later request replaces both lists, the one that it lacks included, and leaves the list that a caller has kept as it was.
		await Assert.That(client.PeerAdvertisedSignatureAlgorithms ?? []).IsSequenceEqualTo(serverOptions.AcceptedSignatureAlgorithms);
		await Assert.That(client.PeerAdvertisedCertificateSignatureAlgorithms).IsNull();
		await Assert.That(ofTheHandshake ?? []).IsSequenceEqualTo(signatures);
	}

	/// <summary>The extensions of a 1.3 CertificateRequest, after its certificate_request_context.</summary>
	private static List<Extension> ReadExtensions(byte[] request)
	{
		BufferReader reader = new(request);
		reader.ReadVector8();
		return Extension.ParseList(reader.ReadVector16());
	}

	/// <summary>The trust_anchors of a 1.3 CertificateRequest in hex; null without it.</summary>
	private static string? TrustAnchorsOf(byte[] request)
	{
		return Extension.Find(ReadExtensions(request), ExtensionType.TrustAnchors) is { } data ? Convert.ToHexString(data) : null;
	}

	private DtlsConfiguration ClientContextWithCertificate(DtlsProtocols protocols = DtlsProtocols.Dtls13)
	{
		return DtlsConfiguration.CreateClient(ClientOptionsWithCertificate(_clientCertificate, protocols));
	}

	/// <summary>The CertificateRequest <paramref name="body" /> of a version with <paramref name="authorities" /> as the distinguished names of the CAs the server accepts.</summary>
	private static byte[] WithAuthorities(DtlsProtocols protocol, byte[] body, ReadOnlyMemory<byte>[] authorities)
	{
		if (protocol is DtlsProtocols.Dtls12)
		{
			return new CertificateRequestMessage { SignatureSchemes = CertificateRequestMessage.Parse12(body).SignatureSchemes, CertificateAuthorities = authorities }.Encode12();
		}

		CertificateRequestMessage request = CertificateRequestMessage.Parse13(body);
		return new CertificateRequestMessage { Context = request.Context, SignatureSchemes = request.SignatureSchemes, CertificateSignatureSchemes = [.. SignatureSchemes.Codes], CertificateAuthorities = authorities }.Encode13();
	}

	/// <summary>Records the body of each CertificateRequest that <paramref name="server" /> sends.</summary>
	private static List<byte[]> RecordCertificateRequests(TlsEngineBase server)
	{
		List<byte[]> requests = [];
		server.Core.OutgoingMessageFilter = (type, body) =>
		{
			if (type is HandshakeType.CertificateRequest)
			{
				requests.Add(body);
			}

			return body;
		};
		return requests;
	}

	/// <summary>
	/// DER names that take <paramref name="length" /> bytes of certificate_authorities together, each with its 2 bytes of length: names of about 1,000 bytes, and one of the rest.
	/// </summary>
	private static List<ReadOnlyMemory<byte>> NamesOfLength(int length)
	{
		// A CN of n characters, from 300 on, takes n and as many bytes besides it whatever n is, its lengths each taking 3 bytes.
		int overhead = Name(300).Length - 300;
		List<ReadOnlyMemory<byte>> names = [];
		while (length - (2 + 1000 + overhead) >= 2 + 300 + overhead)
		{
			names.Add(Name(1000));
			length -= 2 + 1000 + overhead;
		}

		byte[] last = Name(length - 2 - overhead);
		names.Add(last);
		return last.Length + 2 == length ? names : throw new InvalidOperationException($"The last name takes {last.Length + 2} bytes rather than {length}.");

		static byte[] Name(int characters)
		{
			return new X500DistinguishedName("CN=" + new string('a', characters)).RawData;
		}
	}

	private static DtlsServerOptions WithIssuers(DtlsServerOptions options, List<ReadOnlyMemory<byte>> names)
	{
		options.ClientCertificateIssuers = names;
		return options;
	}

	/// <summary>The certificate_authorities of a CertificateRequest, as space-separated hex DER names.</summary>
	private static string Authorities(DtlsProtocols protocol, byte[] request)
	{
		CertificateRequestMessage parsed = protocol is DtlsProtocols.Dtls12 ? CertificateRequestMessage.Parse12(request) : CertificateRequestMessage.Parse13(request);
		return string.Join(" ", (parsed.CertificateAuthorities ?? []).Select(static name => Convert.ToHexString(name.Span)));
	}

	private static string Hex(X500DistinguishedName name)
	{
		return Convert.ToHexString(name.RawData);
	}

	/// <summary>Records how many certificates each Certificate message of <paramref name="client" /> carries.</summary>
	private static List<int> RecordSentChains(TlsEngineBase client, DtlsProtocols protocol)
	{
		List<int> chains = [];
		client.Core.OutgoingMessageFilter = (type, body) =>
		{
			if (type is HandshakeType.Certificate)
			{
				chains.Add(protocol is DtlsProtocols.Dtls12 ? CertificateMessage.Parse12(body).Count : CertificateMessage.Parse13(body, []).Chain.Count);
			}

			return body;
		};
		return chains;
	}

	private DtlsConfiguration ServerContextTrustingTheClient()
	{
		return DtlsConfiguration.CreateServer(ServerOptionsTrusting(_clientCertificate, required: false));
	}

	[Test]
	[Covers("9846-4.7.2-1")]
	[Covers("9846-4.7.2-2")]
	[Covers("9846-4.7.2-3")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task Server_GetsTheClientCertificateAfterTheHandshake(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, ClientOptionsWithCertificate(_clientCertificate, protocol), ServerOptionsTrusting(_clientCertificate, required: false));
		peers.Handshake();
		Certificate? before = peers.Server.GetRemoteCertificate();

		peers.Server.RequestClientCertificate();
		peers.DeliverPending();
		string? first = peers.Server.GetRemoteCertificate()?.Thumbprint;
		// A second request extends the main handshake again, not the first request.
		peers.Server.RequestClientCertificate();
		peers.DeliverPending();

		await Assert.That(before).IsNull();
		await Assert.That(first).IsEqualTo(_clientCertificate.Thumbprint);
		await Assert.That(peers.Server.GetRemoteCertificate()?.Thumbprint).IsEqualTo(_clientCertificate.Thumbprint);
		await Assert.That(peers.Client.LocalCertificate?.Thumbprint).IsEqualTo(_clientCertificate.Thumbprint);
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[RunsTls]
	public async Task CertificateRequestsOverTls_FromAServerThatReadsNoAnswer_EndTheConnectionOnce256KiBOfAnswersWait()
	{
		using ProtocolPeers peers = new(TestProtocol.Tls13, ClientOptionsWithCertificate(_clientCertificate, TestProtocol.Tls13), ServerOptionsTrusting(_clientCertificate, required: false));
		peers.Handshake();
		List<(HandshakeType Type, byte[] Body)> sent = HandshakeEdits.RecordMessages(peers.Server);
		peers.Server.RequestClientCertificate();
		List<byte[]> requests = peers.Drain(peers.Server);
		byte[] request = HandshakeEdits.Single(sent, HandshakeType.CertificateRequest);
		for (int i = 0; i < 1000; ++i)
		{
			peers.Server.Core.SendPostHandshakeMessage(HandshakeType.CertificateRequest, request);
			requests.AddRange(peers.Drain(peers.Server));
		}

		// The client reads the thousand requests in one go, before anything it sends goes out, as for a server that reads none of the answers.
		TlsAlertDescription? alert = ConformanceHandshake.Refusal(() => peers.Receive(peers.Client, [.. requests.SelectMany(static bytes => bytes)]));
		int capacity = peers.Client.Core.StreamOutputBufferCapacity;

		// The client answers each until 256 KiB of answers wait to go out, then ends the connection, rather than queue an answer for each request.
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.UnexpectedMessage);
		await Assert.That(capacity).IsLessThanOrEqualTo(512 * 1024);
	}

	[Test]
	[CoversIndirectly("9846-4.7.2-2")]
	public async Task CertificateRequestsOverDtls_FromAServerThatAcknowledgesNoAnswer_EndTheConnectionOnceEightWait()
	{
		using DtlsEngine client = ClientEngine(ClientOptionsWithCertificate(_clientCertificate, DtlsProtocols.Dtls13));
		using DtlsEngine server = ServerEngine(ServerOptionsTrusting(_clientCertificate, required: false));
		new SessionPump(client, server).Handshake();
		List<(HandshakeType Type, byte[] Body)> requests = HandshakeEdits.RecordMessages(server);
		List<(HandshakeType Type, byte[] Body)> answers = HandshakeEdits.RecordMessages(client);
		List<byte[]> datagrams = TenCertificateRequests(server, requests);

		// The client reads the ten requests while none of its answers is acknowledged, as from a server that withholds its ACKs.
		int accepted = 0;
		TlsAlertDescription? alert = ConformanceHandshake.Refusal(() =>
		{
			foreach (byte[] datagram in datagrams)
			{
				SessionPump.Receive(client, [datagram]);
				++accepted;
			}
		});

		// RFC 9147, Section 5.8.4 lets a server send several requests at once, which the client answers one flight at a time: the first answer goes out, and the next eight wait for its ACK.
		// The client ends the connection at the request after them rather than keep each request, with a copy of the transcript, for a server that acknowledges nothing, and the answers that waited go with it.
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.UnexpectedMessage);
		await Assert.That(accepted).IsEqualTo(9);
		await Assert.That(answers.Count(static message => message.Type is HandshakeType.Finished)).IsEqualTo(1);
		await Assert.That(client.Core.WaitingFlightCount).IsEqualTo(0);
	}

	[Test]
	[Covers("9846-4.7.2-2")]
	[Covers("9846-4.7.2-3")]
	public async Task RequestThatTheServersCloseNotifyOvertook_IsAnsweredOverDtls_UntilTheDeadlineOfTheAnswer()
	{
		ManualTimeProvider time = new();
		DtlsEngineOptions options = new() { TimeProvider = time };
		using DtlsEngine client = ClientEngine(ClientOptionsWithCertificate(_clientCertificate, DtlsProtocols.Dtls13), options);
		using DtlsEngine server = ServerEngine(ServerOptionsTrusting(_clientCertificate, required: false), options);
		new SessionPump(client, server) { Time = time }.Handshake();
		List<(HandshakeType Type, byte[] Body)> answered = HandshakeEdits.RecordMessages(client);

		// The server requests a certificate, then sends close_notify, which overtakes the request on the way.
		server.RequestClientCertificate();
		List<byte[]> request = SessionPump.Drain(server);
		SessionPump.Receive(client, [CloseNotify(server)]);
		SessionPump.Receive(client, request);
		List<byte[]> answer = SessionPump.Drain(client);
		SessionPump.Receive(server, answer);
		List<TimeSpan> resent = TimesSentOnTheTimers(client, time);

		// The request comes before the close_notify by its record number, so the client reads it (RFC 9147, Section 5.10), and answers it (RFC 9846, Section 4.7.2), as the server still reads.
		// The client takes nothing that the server sends after its close_notify, ACKs included, so the answer goes out again on its timer until the deadline of a flight, and then ends without failing the connection, which the server closed anyway.
		await Assert.That(answered.Select(static message => message.Type).Where(static type => type is not HandshakeType.CompressedCertificate)).IsSequenceEqualTo([HandshakeType.Certificate, HandshakeType.CertificateVerify, HandshakeType.Finished]);
		await Assert.That(server.GetRemoteCertificate()?.Thumbprint).IsEqualTo(_clientCertificate.Thumbprint);
		await Assert.That(resent).Count().IsGreaterThanOrEqualTo(2);
		await Assert.That(resent).All(after => after < options.HandshakeTimeout);
		await Assert.That(client.GetNextTimeout()).IsNull();
		await Assert.That(client.Core.IsFaulted).IsFalse();
	}

	[Test]
	[Covers("9846-4.7.2-2")]
	[Covers("9846-4.7.2-5")]
	public async Task AnswerThatWaitsAtTheServersCloseNotify_GoesOverDtls_OnceTheAnswerBeforeItEnds()
	{
		ManualTimeProvider time = new();
		DtlsEngineOptions options = new() { TimeProvider = time };
		using DtlsEngine client = ClientEngine(ClientOptionsWithCertificate(_clientCertificate, DtlsProtocols.Dtls13), options);
		using DtlsEngine server = ServerEngine(ServerOptionsTrusting(_clientCertificate, required: false), options);
		new SessionPump(client, server) { Time = time }.Handshake();
		List<(HandshakeType Type, byte[] Body)> requests = HandshakeEdits.RecordMessages(server);
		List<(HandshakeType Type, byte[] Body)> answered = HandshakeEdits.RecordMessages(client);

		// Two requests, of which the client answers the first, while the answer to the second waits for the ACK of the first; then the server's close_notify, before any ACK.
		SessionPump.Receive(client, TenCertificateRequests(server, requests).Take(2));
		SessionPump.Drain(client);
		int waiting = client.Core.WaitingFlightCount;
		SessionPump.Receive(client, [CloseNotify(server)]);
		int answersAtTheCloseNotify = answered.Count(static message => message.Type is HandshakeType.Finished);
		List<TimeSpan> sent = TimesSentOnTheTimers(client, time);

		// The client answers each request (RFC 9846, Section 4.7.2), one flight at a time (RFC 9147, Section 5.8.4): the second answer goes once the first, which nothing can acknowledge after the server's close_notify, ends at its deadline, and ends at its own in turn.
		await Assert.That(waiting).IsEqualTo(1);
		await Assert.That(answersAtTheCloseNotify).IsEqualTo(1);
		await Assert.That(answered.Count(static message => message.Type is HandshakeType.Finished)).IsEqualTo(2);
		await Assert.That(sent.Max()).IsGreaterThanOrEqualTo(options.HandshakeTimeout);
		await Assert.That(client.Core.WaitingFlightCount).IsEqualTo(0);
		await Assert.That(client.GetNextTimeout()).IsNull();
		await Assert.That(client.Core.IsFaulted).IsFalse();
	}

	[Test]
	public async Task RequestThatTheServersCloseNotifyOvertook_GetsNoAnswerOverDtls_BehindAKeyUpdateOfTheClient()
	{
		ManualTimeProvider time = new();
		DtlsEngineOptions options = new() { TimeProvider = time };
		using DtlsEngine client = ClientEngine(ClientOptionsWithCertificate(_clientCertificate, DtlsProtocols.Dtls13), options);
		using DtlsEngine server = ServerEngine(ServerOptionsTrusting(_clientCertificate, required: false), options);
		new SessionPump(client, server) { Time = time }.Handshake();
		List<(HandshakeType Type, byte[] Body)> answered = HandshakeEdits.RecordMessages(client);

		// The client updates its keys, and the server requests a certificate and sends close_notify, which overtakes the request.
		client.Core.UpdateKeys();
		SessionPump.Drain(client);
		server.RequestClientCertificate();
		List<byte[]> request = SessionPump.Drain(server);
		SessionPump.Receive(client, [CloseNotify(server)]);
		SessionPump.Receive(client, request);

		// No post-handshake message follows a KeyUpdate in its epoch (draft-ietf-tls-rfc9147bis-02, Section 8), and the client's keys would change only once the server acknowledges the KeyUpdate (RFC 9147, Section 8), which it does no more: no answer goes out, now or later.
		await Assert.That(answered.Select(static message => message.Type)).IsSequenceEqualTo([HandshakeType.KeyUpdate]);
		TimesSentOnTheTimers(client, time);
		await Assert.That(answered).HasSingleItem();
		await Assert.That(client.Core.WaitingFlightCount).IsEqualTo(0);
		await Assert.That(client.Core.IsFaulted).IsFalse();
	}

	[Test]
	[Covers("9846-4.7.2-1")]
	public async Task RequestMadeOnceTheFrequencyOfTheClockThrows_IsMadeWhole_AsTheEnginesReadTheFrequencyAsTheyWereCreated()
	{
		FailingClock time = new();
		DtlsEngineOptions options = new() { TimeProvider = time };
		using DtlsEngine client = ClientEngine(ClientOptionsWithCertificate(_clientCertificate, DtlsProtocols.Dtls13), options);
		using DtlsEngine server = ServerEngine(ServerOptionsTrusting(_clientCertificate, required: false), options);
		SessionPump pump = new(client, server);
		pump.Handshake();
		time.FailsFrequency = true;

		Exception? failure = ProtocolTransports.Capture(server.RequestClientCertificate);
		bool outstanding = server.Core.IsClientAuthenticationOutstanding;
		Exception? answering = ProtocolTransports.Capture(() => SessionPump.Receive(server, pump.DeliverTo(client, SessionPump.Drain(server))));
		time.FailsFrequency = false;

		// The engines read the frequency once, as they were created, and take that for every deadline and duration after it: the request is made whole, and the answer authenticates the client.
		await Assert.That(failure).IsNull();
		await Assert.That(outstanding).IsTrue();
		await Assert.That(answering).IsNull();
		await Assert.That(server.Core.IsFaulted).IsFalse();
		await Assert.That(server.GetRemoteCertificate()?.Thumbprint).IsEqualTo(_clientCertificate.Thumbprint);
	}

	[Test]
	[CoversIndirectly("9147-5.2-C1")]
	[Covers("9846-6.2-2")]
	public async Task AnswerWhoseClockThrowsAsTheClientReadsTheRequest_FailsTheSessionWithThatExceptionAsItIs_AndQueuesInternalError()
	{
		FailingClock time = new();
		ClockFailure thrown = new();
		time.Failure = () => thrown;
		DtlsEngineOptions options = new() { TimeProvider = time };
		// No tickets, whose flight nothing here acknowledges, so that the time that passes below leaves the server no flight past its deadline.
		DtlsServerOptions serverOptions = ServerOptionsTrusting(_clientCertificate, required: false);
		serverOptions.TicketsPerHandshake = 0;
		using DtlsEngine client = ClientEngine(ClientOptionsWithCertificate(_clientCertificate, DtlsProtocols.Dtls13), options);
		using DtlsEngine server = ServerEngine(serverOptions, options);
		new SessionPump(client, server).Handshake();
		// Each side takes records under the application keys, the first of which has a DTLS 1.3 session retire the keys of the handshake, which it then removes, long after, as it reads the next: from then on the client reads the request without a reading of the clock before its answer's.
		await AssertRoundTripAsync(client, server);
		time.Advance(TimeSpan.FromMinutes(5));
		await AssertRoundTripAsync(client, server);
		server.RequestClientCertificate();
		List<byte[]> request = SessionPump.Drain(server);
		client.DequeueAlerts();
		time.Fails = true;

		Exception? failure = ProtocolTransports.Capture(() => SessionPump.Receive(client, request));
		Exception? reading = ProtocolTransports.Capture(() => client.Read([], new byte[64], out _, out _));
		List<byte[]> sent = SessionPump.Drain(client);
		time.Fails = false;

		// The client answers within the input that brings the request, and the clock of the answer's flight throws as the flight goes out: the session fails, as anything that the engine meets as it handles input fails it, with what the clock threw, as it is, which every call after it throws, and with internal_error, which goes out in place of an answer.
		await Assert.That(failure).IsSameReferenceAs(thrown);
		await Assert.That(reading).IsSameReferenceAs(thrown);
		await Assert.That(client.Core.Failure).IsSameReferenceAs(thrown);
		await Assert.That(sent).HasSingleItem();
		await Assert.That(client.DequeueAlerts() is [{ Description: TlsAlertDescription.InternalError, IsReceived: false }]).IsTrue();
	}

	[Test]
	public async Task AnswersThatWaitForTheirTurn_GoWithTheEngine()
	{
		using DtlsEngine client = ClientEngine(ClientOptionsWithCertificate(_clientCertificate, DtlsProtocols.Dtls13));
		using DtlsEngine server = ServerEngine(ServerOptionsTrusting(_clientCertificate, required: false));
		new SessionPump(client, server).Handshake();
		List<(HandshakeType Type, byte[] Body)> requests = HandshakeEdits.RecordMessages(server);
		SessionPump.Receive(client, TenCertificateRequests(server, requests).Take(3));
		int waiting = client.Core.WaitingFlightCount;

		client.Dispose();

		// The answers to the second and third request wait for the ACK of the first; a disposed engine sends nothing, so it keeps none of them.
		await Assert.That(waiting).IsEqualTo(2);
		await Assert.That(client.Core.WaitingFlightCount).IsEqualTo(0);
	}

	/// <summary>Has <paramref name="session" /> write close_notify, and returns it without handing it on.</summary>
	private static byte[] CloseNotify(DtlsEngine session)
	{
		byte[] datagram = new byte[256];
		session.Shutdown(datagram, out int written);
		return datagram[..written];
	}

	/// <summary>
	/// Runs the timers of a session, moving the clock on to each, until none is armed; returns how long after the first each timer that had the session send something fired.
	/// </summary>
	/// <exception cref="InvalidOperationException">The timers keep firing.</exception>
	private static List<TimeSpan> TimesSentOnTheTimers(DtlsEngine session, ManualTimeProvider time)
	{
		long start = time.GetTimestamp();
		List<TimeSpan> sent = [];
		for (int timer = 0; timer < 100; ++timer)
		{
			if (session.GetNextTimeout() is not { } next)
			{
				return sent;
			}

			time.Advance(next);
			session.HandleTimeout();
			if (SessionPump.Drain(session).Count is not 0)
			{
				sent.Add(time.GetElapsedTime(start));
			}
		}

		throw new InvalidOperationException("The timers keep firing.");
	}

	/// <summary>Has <paramref name="server" /> request the client's certificate ten times over, in ten datagrams, and returns them.</summary>
	private static List<byte[]> TenCertificateRequests(DtlsEngine server, List<(HandshakeType Type, byte[] Body)> sent)
	{
		server.RequestClientCertificate();
		List<byte[]> datagrams = SessionPump.Drain(server);
		byte[] request = HandshakeEdits.Single(sent, HandshakeType.CertificateRequest);
		for (int copy = 1; copy < 10; ++copy)
		{
			server.Core.SendPostHandshakeMessage(HandshakeType.CertificateRequest, request);
			datagrams.AddRange(SessionPump.Drain(server));
		}

		return datagrams;
	}

	[Test]
	[Covers("9846-4.3.6-1")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ClientWithoutCertificate_DoesNotOfferIt(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptions());
		peers.Handshake();

		await Assert.That(peers.Server.RequestClientCertificate).Throws<InvalidOperationException>();
	}

	[Test]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task Version12_DoesNotSupportIt(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, ClientOptionsWithCertificate(_clientCertificate, protocol), ServerOptionsTrusting(_clientCertificate, required: false));
		peers.Handshake();

		await Assert.That(peers.Server.RequestClientCertificate).Throws<InvalidOperationException>();
		await Assert.That(peers.Client.RequestClientCertificate).Throws<InvalidOperationException>();
	}

	[Test]
	public async Task Transport_NegotiatesTheClientCertificate(CancellationToken cancellationToken)
	{
		using DtlsConfiguration clientContext = ClientContextWithCertificate();
		using DtlsConfiguration serverContext = ServerContextTrustingTheClient();
		(DtlsTransport client, DtlsTransport server) = await ConnectAsync(clientContext, serverContext, cancellationToken);
		await using (client)
		await using (server)
		{
			await Assert.That(server.ConnectionInfo?.RemoteCertificate).IsNull();

			await server.NegotiateClientCertificateAsync(cancellationToken);

			await Assert.That(server.ConnectionInfo?.RemoteCertificate?.Thumbprint).IsEqualTo(_clientCertificate.Thumbprint);
			await AssertRoundTripAsync(client, server, cancellationToken);
		}
	}

	[Test]
	[Covers("9147-7.1-4")]
	public async Task Transport_NegotiationRightAfterAnother_TakesTheNextAnswer(CancellationToken cancellationToken)
	{
		using DtlsConfiguration clientContext = ClientContextWithCertificate();
		using DtlsConfiguration serverContext = ServerContextTrustingTheClient();
		// The clocks stand still, so that no timer has the client send anything between its answer and the next request.
		(DtlsTransport client, DtlsTransport server) = await ConnectAsync(clientContext, serverContext, cancellationToken, new DtlsEngineOptions { TimeProvider = new ManualTimeProvider() });
		await using (client)
		await using (server)
		{
			using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(10), cancellationToken);
			await server.NegotiateClientCertificateAsync(timeout.Token);
			DtlsConnectionInfo? first = server.ConnectionInfo;
			await server.NegotiateClientCertificateAsync(timeout.Token);

			// The client's next answer waits for the ACK of the one before (RFC 9147, Section 7.1), which goes out once that one is validated.
			await Assert.That(server.ConnectionInfo).IsNotSameReferenceAs(first);
			await Assert.That(server.ConnectionInfo?.RemoteCertificate?.Thumbprint).IsEqualTo(_clientCertificate.Thumbprint);
		}
	}

	[Test]
	[Covers("9147-5.10-4")]
	[Covers("9846-4.7.2-2")]
	public async Task Transport_RequestThatTheServersCloseNotifyOvertook_IsAnswered_AndTheAnswerGoesOnUntilItsDeadline(CancellationToken cancellationToken)
	{
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(20), cancellationToken);
		ManualTimeProvider time = new();
		CapturingLoggerProvider log = new();
		using ILoggerFactory loggerFactory = log.CreateFactory();
		DtlsClientOptions clientOptions = ClientOptionsWithCertificate(_clientCertificate, DtlsProtocols.Dtls13);
		clientOptions.LoggerFactory = loggerFactory;
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(clientOptions);
		using DtlsConfiguration serverContext = ServerContextTrustingTheClient();
		ReorderingTransport? clientSide = null;
		ReorderingTransport? serverSide = null;
		(DtlsTransport client, DtlsTransport server) = await ConnectAsync(clientContext, serverContext, timeout.Token, new DtlsEngineOptions { TimeProvider = time }, inner => clientSide = new ReorderingTransport(inner), inner => serverSide = new ReorderingTransport(inner));
		await using (client)
		await using (server)
		{
			ReorderingTransport toServer = clientSide ?? throw new InvalidOperationException("No client transport.");
			ReorderingTransport toClient = serverSide ?? throw new InvalidOperationException("No server transport.");
			// The server requests a certificate and sends close_notify, which overtakes the request on the way; the client's first answer is lost.
			toClient.HoldNextSend();
			Task negotiation = server.NegotiateClientCertificateAsync(timeout.Token).AsTask();
			bool held = await WaitForAsync(() => toClient.Held is 1, timeout.Token);
			await server.ShutdownAsync(timeout.Token);
			int end = await client.ReceiveAsync(new byte[16], timeout.Token);
			toServer.DropNextSend();
			await toClient.ReleaseAsync(timeout.Token);
			// The client's timers run, each once armed, until the answer goes out again on its own, which the client logs: an ACK may come due first.
			// The clock stops there, while the server validates the answer in its own time: moved on until the negotiation completed, it would take the answer to its deadline, and so end the client's reading, whenever a busy machine held the validation up longer than the client took to arm its next timer.
			bool resent = false;
			for (int attempt = 0; attempt < 10 && !resent; ++attempt)
			{
				TimeSpan due = TimeSpan.Zero;
				bool armed = await WaitForAsync(() => IsResent() || toServer.Dropped is 1 && NextTimeout(client) is { } next && time.IsArmedFor(due = next), timeout.Token);
				resent = IsResent();
				if (armed && !resent)
				{
					time.Advance(due);
				}
			}

			await negotiation.WaitAsync(timeout.Token);
			bool readingOn = !client.IsReadingStopped;
			// Nothing acknowledges the answer after the server's close_notify, so it goes on until the deadline of a flight, when the client's reading ends.
			time.Advance(TimeSpan.FromMinutes(1));
			bool ended = await WaitForAsync(() => client.IsReadingStopped, timeout.Token);
			int again = await client.ReceiveAsync(new byte[16], timeout.Token);

			// The client's transport reads on after the server's close_notify, which ended the data: the request comes before it by its record number and is read (RFC 9147, Section 5.10), and answered (RFC 9846, Section 4.7.2), and the answer that was lost goes out again on its timer, as the server still reads.
			// The reading ends once the answer reached its deadline, and the receives still tell the end of the data.
			await Assert.That(held).IsTrue();
			await Assert.That(end).IsEqualTo(-1);
			await Assert.That(resent).IsTrue();
			await Assert.That(server.ConnectionInfo?.RemoteCertificate?.Thumbprint).IsEqualTo(_clientCertificate.Thumbprint);
			await Assert.That(readingOn).IsTrue();
			await Assert.That(ended).IsTrue();
			await Assert.That(again).IsEqualTo(-1);
		}

		// The client's timer sent the unacknowledged flights again (TlsLog.FlightsRetransmitted), which after the server's close_notify are the answer alone.
		bool IsResent()
		{
			return log.WithId(10).Count is not 0;
		}
	}

	private static TimeSpan? NextTimeout(DtlsTransport transport)
	{
		TimeSpan? due = null;
		transport.WithSession(session => due = session.GetNextTimeout());
		return due;
	}

	[Test]
	[Arguments(false)]
	[Arguments(true)]
	public async Task Transport_NegotiationWhoseRequestTheInnerTransportFailsToSend_FailsTheConnectionWithTheTransportsFailure(bool namesTheTransport, CancellationToken cancellationToken)
	{
		using DtlsConfiguration clientContext = ClientContextWithCertificate();
		using DtlsConfiguration serverContext = ServerContextTrustingTheClient();
		// The clocks stand still, so neither side sends of its own accord and no NewSessionTicket sent again on the server's timer takes the injected failure in place of the CertificateRequest.
		DtlsEngineOptions options = new() { TimeProvider = new ManualTimeProvider() };
		FailNextSendTransport? serverInner = null;
		(DtlsTransport client, DtlsTransport server) = await ConnectAsync(clientContext, serverContext, cancellationToken, options, wrapServer: inner => serverInner = new FailNextSendTransport(inner));
		await using (client)
		await using (server)
		{
			using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(10), cancellationToken);
			List<TlsAlert> sent = [];
			server.OnAlertSent(alert => sent.Add(alert));
			// Also an ObjectDisposedException that names the type of the transport, as one of an inner transport disposed with it may, which is the inner transport's failure all the same, rather than disposing's.
			Exception refused = namesTheTransport ? new ObjectDisposedException(typeof(DtlsTransport).FullName) : new IOException("The inner transport refused the datagram.");
			(serverInner ?? throw new InvalidOperationException("No inner transport.")).FailNextSend(refused);
			Exception? error = await ProtocolTransports.CaptureAsync(server.NegotiateClientCertificateAsync(timeout.Token).AsTask());
			Exception? read = await ProtocolTransports.CaptureAsync(server.ReceiveAsync(new byte[16], timeout.Token).AsTask());
			Exception? again = await ProtocolTransports.CaptureAsync(server.NegotiateClientCertificateAsync(timeout.Token).AsTask());

			// A failure of the inner transport ends the connection, which may hold part of the datagram: the negotiation throws it, with what the inner transport threw inside, rather than leave the session waiting for an answer to a request that did not go out, and so does what the server is asked from then on; nothing goes out after it.
			await Assert.That(error).IsTypeOf<IOException>();
			await Assert.That(error?.InnerException).IsSameReferenceAs(refused);
			await Assert.That(read).IsSameReferenceAs(error);
			await Assert.That(again).IsSameReferenceAs(error);
			await Assert.That(sent).IsEmpty();
			await Assert.That(server.ConnectionInfo?.RemoteCertificate).IsNull();
		}
	}

	[Test]
	public async Task Transport_ValidatorThatThrowsATlsExceptionNamingAnAlertOnceTheServerClosed_FailsTheNegotiationWithThatExceptionAsItIs(CancellationToken cancellationToken)
	{
		TlsException failure = new(TlsError.InternalError, TlsAlertDescription.InternalError, "The validator failed.");
		TestValidators.Gated validator = new(failure);
		DtlsServerOptions serverOptions = ServerOptionsTrusting(_clientCertificate, required: false);
		serverOptions.CertificateValidator = validator;
		using DtlsConfiguration clientContext = ClientContextWithCertificate();
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(serverOptions);
		(DtlsTransport client, DtlsTransport server) = await ConnectAsync(clientContext, serverContext, cancellationToken);
		await using (client)
		await using (server)
		{
			using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(10), cancellationToken);
			Task<Exception?> negotiation = ProtocolTransports.CaptureAsync(server.NegotiateClientCertificateAsync(timeout.Token).AsTask());
			await validator.Validating.WaitAsync(timeout.Token);
			await server.ShutdownAsync(timeout.Token);
			validator.Release();
			Exception? error = await negotiation.WaitAsync(timeout.Token);

			// The validator's exception fails the session as it is, whatever alert it names: none of the server's goes out after its close_notify, which takes the alert out only of an exception of the engine's own.
			await Assert.That(error).IsSameReferenceAs(failure);
			await Assert.That(failure.Alert).IsEqualTo(TlsAlertDescription.InternalError);
		}
	}

	[Test]
	public async Task Transport_UnreadMessages_DoNotHoldUpTheProtocol(CancellationToken cancellationToken)
	{
		using DtlsConfiguration clientContext = ClientContextWithCertificate();
		using DtlsConfiguration serverContext = ServerContextTrustingTheClient();
		(DtlsTransport client, DtlsTransport server) = await ConnectAsync(clientContext, serverContext, cancellationToken);
		await using (client)
		await using (server)
		{
			// More messages than the client's queue holds, none of which it reads.
			for (int message = 0; message < 300; ++message)
			{
				await server.SendAsync("unread"u8.ToArray(), cancellationToken);
			}

			using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(5), cancellationToken);
			await server.NegotiateClientCertificateAsync(timeout.Token);

			// The client's background loop still answers the CertificateRequest behind them (RFC 9147, Section 7.1).
			await Assert.That(server.ConnectionInfo?.RemoteCertificate?.Thumbprint).IsEqualTo(_clientCertificate.Thumbprint);
		}
	}

	[Test]
	[Covers("5246-7.1-2")]
	[Covers("5246-7.4.6-3")]
	[Covers("5246-F.1.1-C2")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task ServerOf12RefusingTheClientCertificate_SendsItsAlertUnprotected(TestProtocol protocol)
	{
		using X509Certificate2 trusted = TestCertificateFactory.CreateEcdsaSelfSigned();
		using ProtocolPeers peers = new(protocol, ClientOptionsWithCertificate(_clientCertificate, protocol), ServerOptionsTrusting(trusted, required: true));
		List<byte[]> toServer = peers.Start();
		List<byte[]>? alert = null;
		for (int round = 0; round < 4 && alert is null; ++round)
		{
			try
			{
				toServer = peers.DeliverTo(peers.Client, peers.DeliverTo(peers.Server, toServer));
			}
			catch (Exception exception) when (exception is TlsException or AuthenticationException)
			{
				alert = peers.Drain(peers.Server);
				break;
			}
		}

		// The server refuses the certificate after the ClientKeyExchange, before its own ChangeCipherSpec, so the client still reads it unprotected (RFC 5246, Section 7.1): in DTLS a record of epoch 0 (RFC 6347, Section 4.1), and in TLS one of the two bytes of the alert alone, where a protected one would carry a nonce and a tag too.
		await Assert.That(protocol.IsStream ? alert?.Single() is [(byte)ContentType.Alert, 3, 3, 0, 2, 2, _] : alert?.Single() is [(byte)ContentType.Alert, _, _, 0, 0, ..]).IsTrue();
	}

	[Test]
	[Covers("9325-7.5-1")]
	public async Task Transport_SlowClientCertificateValidation_LetsTheServerSendMeanwhile(CancellationToken cancellationToken)
	{
		using SemaphoreSlim release = new(0);
		TaskCompletionSource validating = new(TaskCreationOptions.RunContinuationsAsynchronously);
		DtlsServerOptions serverOptions = ServerOptionsTrusting(_clientCertificate, required: false);
		// Stands for X509Chain waiting on a slow OCSP responder, as online revocation checking may.
		serverOptions.CertificateValidator = new TestValidators.Wrapping(Trusting(_clientCertificate), (_, result) =>
		{
			validating.TrySetResult();
			release.Wait(TimeSpan.FromSeconds(30));
			return result;
		});
		using DtlsConfiguration clientContext = ClientContextWithCertificate();
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(serverOptions);
		(DtlsTransport client, DtlsTransport server) = await ConnectAsync(clientContext, serverContext, cancellationToken);
		await using (client)
		await using (server)
		{
			Task negotiation = server.NegotiateClientCertificateAsync(cancellationToken).AsTask();
			try
			{
				await validating.Task.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);
				// The inbound pump waits for the validation outside the transport's lock, so the server goes on sending; on another thread, as a held lock would block the caller before SendAsync returns.
				await Task.Run(() => server.SendAsync("ping"u8.ToArray(), cancellationToken).AsTask(), cancellationToken).WaitAsync(TimeSpan.FromSeconds(5), cancellationToken);
				byte[] buffer = new byte[16];
				int received = await client.ReceiveAsync(buffer, cancellationToken).AsTask().WaitAsync(TimeSpan.FromSeconds(5), cancellationToken);

				await Assert.That(buffer.AsMemory(0, received)).IsSequenceEqualTo("ping"u8.ToArray());
			}
			finally
			{
				release.Release();
			}

			await negotiation.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);
			await Assert.That(server.ConnectionInfo?.RemoteCertificate?.Thumbprint).IsEqualTo(_clientCertificate.Thumbprint);
		}
	}

	[Test]
	[Covers("9846-4.5.1.2-14")]
	[Covers("9846-4.5.1.3-3")]
	public async Task Transport_UntrustedClientCertificate_FailsTheNegotiation(CancellationToken cancellationToken)
	{
		using DtlsConfiguration clientContext = ClientContextWithCertificate();
		using DtlsConfiguration serverContext = ServerContext();
		(DtlsTransport client, DtlsTransport server) = await ConnectAsync(clientContext, serverContext, cancellationToken);
		await using (client)
		await using (server)
		{
			await Assert.That(async () => await server.NegotiateClientCertificateAsync(cancellationToken)).Throws<AuthenticationException>();
			// The client learns of the rejection through the alert, which the default validation that the transport runs picks by the chain: no trust anchor issued the self-signed certificate, so unknown_ca (RFC 9846, Section 6.2).
			TlsException? received = await Assert.That(async () => await client.ReceiveAsync(new byte[16], cancellationToken)).Throws<TlsException>();
			await Assert.That(received?.Alert).IsEqualTo(TlsAlertDescription.UnknownCa);
		}
	}
}
