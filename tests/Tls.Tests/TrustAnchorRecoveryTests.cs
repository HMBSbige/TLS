using CryptoBase.Abstractions.Signatures;
using CryptoBase.Signatures;
using CryptoBase.Signatures.Ecdsa;
using CryptoBase.X509;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Tls.Engine;
using Tls.Protocol;
using Tls.Records;
using Tls.Tests.Conformance;

namespace Tls.Tests;

/// <summary>What a failed connection gives its caller to retry with (draft-ietf-tls-trust-anchor-ids-08, Section 5.6).</summary>
/// <remarks>
/// <para>
/// The client trusts x, an ordinary CA, and C, a Merkle Tree CA whose one log has a landmark after each certificate: C.1.1.2 is its landmark 2, and C.2.1.2 the group of C and the landmarks up to that one.
/// </para>
/// <para>
/// The server's messages are rewritten to list and send what a test says, so that the tests depend on nothing that the server chooses, except those that retry.
/// </para>
/// </remarks>
public class TrustAnchorRecoveryTests : ProtocolTestBase
{
	private readonly X509Certificate2 _x = TestCertificateFactory.CreateEcdsaRoot();
	private readonly TestMerkleTreeAuthority _c = new(Id("C").ToString());
	private readonly TrustAnchorCertificateValidator _validator;

	public TrustAnchorRecoveryTests()
	{
		_validator = new TrustAnchorCertificateValidator([new TrustAnchor(TestCredentials.Decode(_x), Id("x")), new TrustAnchor(_c.Authority)], static subjectPublicKeyInfo => SignatureKey.ImportSubjectPublicKeyInfo(subjectPublicKeyInfo));
	}

	[After(Test)]
	public void DisposeAuthorities()
	{
		_validator.Dispose();
		_c.Dispose();
		_x.Dispose();
	}

	/// <summary>Why the client refuses the server's certificate.</summary>
	public enum Fault
	{
		/// <summary>It is of a CA that the client does not know.</summary>
		UnknownAuthority,

		/// <summary>It is relative to a landmark that the client does not have yet.</summary>
		UnknownLandmark,

		/// <summary>Its signature or its proof does not hold, as when another CA of the same name issued it.</summary>
		Forged,
		Expired,
		NotYetValid,

		/// <summary>It names another server.</summary>
		OtherName,
		Revoked,

		/// <summary>The client does not take its key, whatever the validator would say.</summary>
		UnusableKey
	}

	/// <param name="Available">What the server lists in EncryptedExtensions; empty for no trust_anchors.</param>
	/// <param name="Requested">What the client asks for.</param>
	/// <param name="Sent">The trust anchor of the certificate that the server sends.</param>
	/// <param name="Fault">Why the client refuses it.</param>
	/// <param name="Trusted">What the caller trusts and lets the server know of.</param>
	/// <param name="Retry">What the failure gives; null for nothing.</param>
	/// <param name="IsRetry">Whether the client asks for the one ID as RetryTrustAnchorId.</param>
	public sealed record RefusedCertificate(string Available, string Requested, string Sent, Fault Fault, string Trusted, string? Retry, bool IsRetry = false);

	public static IEnumerable<RefusedCertificate> RefusedCertificates()
	{
		// A certificate that says nothing of the CAs that the client trusts leaves all that the server lists.
		yield return new("C.1.1.2, C", "", "none", Fault.UnknownAuthority, "C.2.1.1", "C");
		yield return new("C.1.1.2, C", "", "none", Fault.UnknownAuthority, "C.2.1.3", "C.1.1.2");
		yield return new("C", "", "none", Fault.UnknownAuthority, "y", null);
		yield return new("C", "", "none", Fault.UnknownAuthority, "", null);
		yield return new("", "", "none", Fault.UnknownAuthority, "C.2.1.3", null);
		yield return new("x, y", "", "none", Fault.UnusableKey, "x, y", "x");

		// The path of a trusted CA was refused for something else, which another certificate of that CA would not mend.
		yield return new("x, C", "x, C.2.1.1", "x", Fault.Expired, "x, C.2.1.1", "C");
		yield return new("x", "", "x", Fault.OtherName, "x", null);
		yield return new("x", "", "x", Fault.Revoked, "x", null);

		// Of a Merkle Tree CA, the standalone certificate is left after any landmark-relative one, and the other way round.
		yield return new("C.1.1.2, C", "C.2.1.3", "C.1.1.2", Fault.Forged, "C.2.1.3", "C");
		yield return new("C.1.1.2, C", "C.2.1.3", "C.1.1.2", Fault.Expired, "C.2.1.3", "C");
		yield return new("C.1.1.2, C", "C.2.1.3", "C", Fault.Forged, "C.2.1.3", "C.1.1.2");
		yield return new("C.1.1.2, C", "C.2.1.3", "C", Fault.OtherName, "C.2.1.3", "C.1.1.2");
		yield return new("C.1.1.4, C.1.1.2, C", "C.2.1.4", "C.1.1.4", Fault.UnknownLandmark, "C.2.1.3", "C");
		yield return new("C.1.1.4, C.1.1.2, C", "C.2.1.4", "C.1.1.4", Fault.NotYetValid, "C.2.1.4", "C");
		yield return new("C.1.1.4, C.1.1.2", "C.2.1.4", "C.1.1.4", Fault.Expired, "C.2.1.4", null);
		// The CA may have other logs, whose landmarks go with the rest.
		yield return new("C.1.1.2, C.1.2.7, C", "C.2.1.3, C.2.2.7", "C.1.1.2", Fault.Expired, "C.2.1.3, C.2.2.7", "C");

		// Signed with another key, the certificate is not of the x that the client trusts.
		yield return new("x, y", "", "x", Fault.Forged, "x, y", "x");
		yield return new("x, y", "x, y", "x", Fault.Forged, "x, y", "x");

		yield return new("x, y", "x", "none", Fault.UnknownAuthority, "x, y", null, IsRetry: true);
	}

	[Test]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.2-8")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.2-9")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.2-11")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.2-12")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.6-1")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.6-3")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.6-4")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.6-5")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.6-C2")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.6-C4")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-6-1")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-6-3")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-10.1-3")]
	[Covers("draft-ietf-plants-merkle-tree-certs-09-8.2.1-C1")]
	[MatrixDataSource]
	public async Task RefusedCertificate_GivesTheFirstTrustedAnchorOfTheServer_ThatWouldBringAnother([Matrix(TestProtocol.Tls13, TestProtocol.Dtls13)] TestProtocol protocol, [MatrixMethod<TrustAnchorRecoveryTests>(nameof(RefusedCertificates))] RefusedCertificate refused)
	{
		byte[] certificate = CertificateMessage.Encode13([], [Issue(refused.Sent, refused.Fault).Encoded.ToArray()]);
		ICertificateValidator validator = refused.Fault is Fault.Revoked
			? new TestValidators.Wrapping(_validator, static (_, result) => CertificateValidationResult.Create([CertificateValidationError.Revoked], result.Path, result.PathEnd, result.Message, result.TrustAnchor))
			: _validator;
		using ProtocolPeers peers = CreatePeers(protocol, refused.Requested, refused.IsRetry, validator);
		Func<HandshakeType, byte[], byte[]> list = Listing(refused.Available);
		peers.Server.Core.OutgoingMessageFilter = (type, body) => type is HandshakeType.Certificate ? certificate : list(type, body);

		TlsException? failure = ClientFailure(peers);

		await Assert.That(failure?.Alert).IsEqualTo(refused.Fault switch
		{
			Fault.UnknownAuthority => TlsAlertDescription.UnknownCa,
			Fault.UnknownLandmark or Fault.Forged or Fault.UnusableKey => TlsAlertDescription.BadCertificate,
			Fault.Expired or Fault.NotYetValid => TlsAlertDescription.CertificateExpired,
			Fault.Revoked => TlsAlertDescription.CertificateRevoked,
			_ => TlsAlertDescription.CertificateUnknown
		});
		await AssertRetryAsync(failure, refused.Trusted, refused.Retry);
		// The failure alone keeps what the server listed.
		await Assert.That(peers.Client.Core.HoldsClientHelloState).IsFalse();
	}

	[Test]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.6-4")]
	[MatrixDataSource]
	public async Task RefusedCertificateOfACaBelowC_LeavesOutWhatIsLikeTheCertificateOfThatCa([Matrix(TestProtocol.Tls13, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix] bool ofAMerkleTreeCa)
	{
		using X509Certificate2 authority = TestCertificateFactory.CreateEcdsaRoot();
		using TestMerkleTreeAuthority merkleTreeAuthority = new("32473.4");
		Certificate leaf = IssueLeaf(authority, fault: null);
		// C issued the certificate of the CA, a standalone one.
		Certificate[] path = [ofAMerkleTreeCa ? merkleTreeAuthority.Issue(leaf).LandmarkRelative : leaf, IssueOfC("C", TestCredentials.Decode(authority), fault: null)];
		CertificateValidationResult refusal = CertificateValidationResult.Create([CertificateValidationError.Expired], path, CertificatePathEnd.TrustAnchor, trustAnchor: new TrustAnchor(_c.Authority));
		byte[] chain = CertificateMessage.Encode13([], Array.ConvertAll(path, static certificate => certificate.Encoded.ToArray()));
		using ProtocolPeers peers = CreatePeers(protocol, "", isRetry: false, new TestValidators.Delegating(_ => refusal));
		Func<HandshakeType, byte[], byte[]> list = Listing("C, C.1.1.1");
		peers.Server.Core.OutgoingMessageFilter = (type, body) => type is HandshakeType.Certificate ? chain : list(type, body);

		TlsException? failure = ClientFailure(peers);

		await Assert.That(failure?.Alert).IsEqualTo(TlsAlertDescription.CertificateExpired);
		await AssertRetryAsync(failure, "C.2.1.1", "C.1.1.1");
	}

	[Test]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.6-4")]
	[MatrixDataSource]
	public async Task ForgedCertificateOfAPathToX_LeavesOutX_UnlessXWouldHaveIssuedIt([Matrix(TestProtocol.Tls13, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix] bool ofTheCa)
	{
		using ISignatureKey anchorKey = TestCredentials.PrivateKey(_x), leafKey = TestCredentials.PrivateKey(Cert);
		using EcdsaP256 key = EcdsaP256.GenerateKey();
		Certificate authority = TestCertificateFactory.CreateIntermediate(TestCredentials.Decode(_x), anchorKey, SignatureAlgorithm.EcdsaSha256, key);
		authority = ofTheCa ? Forge(authority, "Intermediate"u8) : authority;
		Certificate leaf = TestCertificateFactory.CreateLeaf(authority, key, SignatureAlgorithm.EcdsaSha256, leafKey);
		leaf = ofTheCa ? leaf : Forge(leaf, "localhost"u8);
		byte[] chain = CertificateMessage.Encode13([], [leaf.Encoded.ToArray(), authority.Encoded.ToArray()]);
		using ProtocolPeers peers = CreatePeers(protocol, "", isRetry: false);
		Func<HandshakeType, byte[], byte[]> list = Listing("x, y");
		peers.Server.Core.OutgoingMessageFilter = (type, body) => type is HandshakeType.Certificate ? chain : list(type, body);

		TlsException? failure = ClientFailure(peers);

		// The CA below x that signs with a key other than the one that x certified has no better path to x, but a CA that x did not certify may be below another CA of the name of x.
		await Assert.That(failure?.Alert).IsEqualTo(TlsAlertDescription.BadCertificate);
		await AssertRetryAsync(failure, "x, y", ofTheCa ? "x" : "y");
	}

	/// <param name="Available">What the server lists in EncryptedExtensions.</param>
	/// <param name="Requested">What the client asks for.</param>
	/// <param name="Trusted">What the caller trusts and lets the server know of.</param>
	/// <param name="Retry">What the failure gives; null for nothing.</param>
	/// <param name="IsRetry">Whether the client asks for the one ID as RetryTrustAnchorId.</param>
	/// <param name="AfterRequest">Whether the server's CertificateRequest comes before the failure.</param>
	public sealed record MissingCertificate(string Available, string Requested, string Trusted, string? Retry, bool IsRetry = false, bool AfterRequest = false);

	public static IEnumerable<MissingCertificate> MissingCertificates()
	{
		yield return new("x", "", "x", "x");
		yield return new("x", "", "x", "x", AfterRequest: true);
		// To ask for x again would only repeat the request.
		yield return new("x, y", "x", "x, y", "y");
		yield return new("x", "x", "x", null);
		yield return new("x, y", "x", "x, y", null, IsRetry: true);
	}

	[Test]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.6-3")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.6-5")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.6-C2")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.6-C4")]
	[MatrixDataSource]
	public async Task AlertInPlaceOfTheCertificate_GivesATrustedAnchorThatWasNotAskedForAlone([Matrix(TestProtocol.Tls13, TestProtocol.Dtls13)] TestProtocol protocol, [MatrixMethod<TrustAnchorRecoveryTests>(nameof(MissingCertificates))] MissingCertificate missing)
	{
		using ProtocolPeers peers = CreatePeers(protocol, missing.Requested, missing.IsRetry, requestsCertificate: missing.AfterRequest);
		List<byte[]> answer = AnswerWithoutCertificate(protocol, peers.Server, missing.Available);
		peers.DeliverTo(peers.Server, peers.Start());

		TlsException? failure = await Assert.That(() => peers.DeliverTo(peers.Client, answer)).Throws<TlsException>();

		await Assert.That(failure?.Error).IsEqualTo(TlsError.AlertReceived);
		await AssertRetryAsync(failure, missing.Trusted, missing.Retry);
	}

	[Test]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.6-3")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.6-5")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.6-C2")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.6-C4")]
	[MatrixDataSource]
	public async Task TimeoutBeforeTheCertificate_GivesATrustedAnchorThatWasNotAskedForAlone([Matrix(TestProtocol.Dtls13)] TestProtocol protocol, [MatrixMethod<TrustAnchorRecoveryTests>(nameof(MissingCertificates))] MissingCertificate missing)
	{
		ManualTimeProvider time = new();
		using ProtocolPeers peers = CreatePeers(protocol, missing.Requested, missing.IsRetry, time: time, requestsCertificate: missing.AfterRequest);
		List<byte[]> answer = AnswerWithoutCertificate(protocol, peers.Server, missing.Available);
		peers.DeliverTo(peers.Server, peers.Start());
		peers.DeliverTo(peers.Client, answer[..^1]);
		time.Advance(DefaultHandshakeTimeout);

		TlsException? failure = await Assert.That(peers.Client.Core.HandleTimeout).Throws<TlsException>();

		await Assert.That(failure?.Error).IsEqualTo(TlsError.HandshakeTimeout);
		await AssertRetryAsync(failure, missing.Trusted, missing.Retry);
	}

	/// <summary>A failure that says nothing against the certificate that the server chose, or for which it lists no other.</summary>
	public enum OtherFailure
	{
		/// <summary>The server refuses the ClientHello.</summary>
		InPlaceOfTheServerHello,

		/// <summary>The server rejects Encrypted Client Hello, and the client then refuses its certificate for the public name.</summary>
		AfterRejectedEncryptedClientHello,

		/// <summary>The server does not prove that it holds the key of its certificate.</summary>
		AtTheCertificateVerify,

		/// <summary>The handshake times out as the client validates the server's certificate.</summary>
		DuringTheValidation,

		/// <summary>The server's Finished does not verify once the client accepted its certificate.</summary>
		AfterTheCertificate,

		/// <summary>The server's Finished does not verify after a PSK, which takes the place of a certificate.</summary>
		AfterThePreSharedKey
	}

	[Test]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.6-C2")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.6-C4")]
	[Arguments(TestProtocol.Tls13, OtherFailure.InPlaceOfTheServerHello)]
	[Arguments(TestProtocol.Dtls13, OtherFailure.InPlaceOfTheServerHello)]
	[Arguments(TestProtocol.Tls13, OtherFailure.AfterRejectedEncryptedClientHello)]
	[Arguments(TestProtocol.Dtls13, OtherFailure.AfterRejectedEncryptedClientHello)]
	[Arguments(TestProtocol.Tls13, OtherFailure.AtTheCertificateVerify)]
	[Arguments(TestProtocol.Dtls13, OtherFailure.AtTheCertificateVerify)]
	[Arguments(TestProtocol.Dtls13, OtherFailure.DuringTheValidation)]
	[Arguments(TestProtocol.Tls13, OtherFailure.AfterTheCertificate)]
	[Arguments(TestProtocol.Dtls13, OtherFailure.AfterTheCertificate)]
	[Arguments(TestProtocol.Tls13, OtherFailure.AfterThePreSharedKey)]
	[Arguments(TestProtocol.Dtls13, OtherFailure.AfterThePreSharedKey)]
	public async Task FailureThatNoOtherCertificateWouldMend_GivesNothing(TestProtocol protocol, OtherFailure other)
	{
		ManualTimeProvider time = new();
		DtlsClientOptions clientOptions = other is OtherFailure.AfterThePreSharedKey ? ClientOptionsWithPsk(protocol, pskKeOnly: false) : ClientOptions(protocol);
		clientOptions.RequestedTrustAnchorIds = [];
		DtlsServerOptions serverOptions = other is OtherFailure.AfterThePreSharedKey ? PskServerOptions() : ServerOptions();
		switch (other)
		{
			case OtherFailure.InPlaceOfTheServerHello:
				clientOptions.CipherSuites = [TlsCipherSuite.TLS_AES_128_GCM_SHA256];
				serverOptions.CipherSuites = [TlsCipherSuite.TLS_AES_256_GCM_SHA384];
				break;
			case OtherFailure.AfterRejectedEncryptedClientHello:
				clientOptions.EncryptedClientHelloConfigList = TlsEncryptedClientHelloKey.CreateConfigList([TlsEncryptedClientHelloKey.Generate("public.example", 1)]);
				serverOptions.AllowUnrecognizedServerName = true;
				break;
		}

		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions, new DtlsEngineOptions { TimeProvider = time })
		{
			Validate = other is not OtherFailure.DuringTheValidation ? null : client =>
			{
				time.Advance(DefaultHandshakeTimeout);
				client.Core.HandleTimeout();
				return null;
			}
		};
		// A client that offered no trust_anchors in the clear takes none from a server that rejected Encrypted Client Hello.
		Func<HandshakeType, byte[], byte[]> list = Listing(other is OtherFailure.AfterRejectedEncryptedClientHello ? "" : "x");
		HandshakeType forged = other is OtherFailure.AtTheCertificateVerify ? HandshakeType.CertificateVerify : HandshakeType.Finished;
		peers.Server.Core.OutgoingMessageFilter = (type, body) => type == forged ? [.. body.AsSpan(0, body.Length - 1), (byte)~body[^1]] : list(type, body);

		TlsException? failure = ClientFailure(peers);

		await Assert.That((failure?.Error, failure?.Alert)).IsEqualTo(other switch
		{
			OtherFailure.InPlaceOfTheServerHello => (TlsError.AlertReceived, TlsAlertDescription.HandshakeFailure),
			OtherFailure.AfterRejectedEncryptedClientHello => (TlsError.ProtocolError, TlsAlertDescription.CertificateUnknown),
			OtherFailure.DuringTheValidation => (TlsError.HandshakeTimeout, null),
			_ => (TlsError.ProtocolError, TlsAlertDescription.DecryptError)
		});
		await AssertRetryAsync(failure, "x", null);
	}

	[Test]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task FailureOfAnotherConnection_ThatTheValidatorThrows_KeepsWhatThatOneGave(TestProtocol protocol)
	{
		// Such as of the connection over which the validator asked for the revocation status.
		TlsException thrown = new(TlsError.HandshakeTimeout) { RetryTrustAnchors = ExtensionCodec.WriteTrustAnchorIds(Ids("y")) };
		using ProtocolPeers peers = CreatePeers(protocol, "", isRetry: false, new TestValidators.Delegating(_ => throw thrown));
		peers.Server.Core.OutgoingMessageFilter = Listing("x");

		TlsException? failure = ClientFailure(peers);

		await Assert.That(failure).IsSameReferenceAs(thrown);
		await AssertRetryAsync(failure, "x, y", "y");
	}

	[Test]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.6-3")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task RefusalWhoseAlertDoesNotGoOut_StillGivesTheAnchor(TestProtocol protocol)
	{
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.RequestedTrustAnchorIds = [];
		using ProtocolPeers peers = new(protocol, clientOptions, ServerOptions())
		{
			Validate = static client =>
			{
				// The handshake keys have protected all the records that they may, the alert's included.
				RecordProtection keys = WriteEpochsOf(client.Core)[2];
				keys.NextSequence = keys.SequenceLimit;
				return CertificateValidationResult.Invalid(CertificateValidationError.UntrustedRoot);
			}
		};
		peers.Server.Core.OutgoingMessageFilter = Listing("x");

		TlsException? failure = ClientFailure(peers);

		await Assert.That(failure?.Error).IsEqualTo(TlsError.ProtocolError);
		await Assert.That(failure?.Alert).IsNull();
		await AssertRetryAsync(failure, "x", "x");
	}

	[Test]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.6-3")]
	public async Task TimeoutThatANetworkErrorMayExplain_StillGivesTheAnchor(CancellationToken cancellationToken)
	{
		using DtlsConfiguration clientConfiguration = DtlsConfiguration.CreateClient(AnsweredClientOptions(TestProtocol.Dtls13, ""));
		using DtlsConfiguration serverConfiguration = DtlsConfiguration.CreateServer(AnsweringServerOptions(TestProtocol.Dtls13));
		using DtlsEngine server = new(serverConfiguration);
		List<byte[]> answer = AnswerWithoutCertificate(TestProtocol.Dtls13, server, "x");
		(IDatagramTransport clientEnd, IDatagramTransport serverEnd) = ChannelDatagramTransport.CreatePair();
		TestPath path = new(clientEnd);
		path.FailNextReceives(SocketError.ConnectionRefused);
		ManualTimeProvider time = new();
		await using DtlsTransport client = new(path, clientConfiguration, new DtlsEngineOptions { TimeProvider = time });
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(10), cancellationToken);

		Task<Exception?> handshake = ProtocolTransports.CaptureAsync(client.HandshakeAsync(timeout.Token));
		byte[] hello = new byte[EngineCore.MaxDatagramMtu];
		server.Handshake(hello.AsSpan(0, await serverEnd.ReceiveAsync(hello, timeout.Token)), out _);
		await serverEnd.SendAsync((byte[])[.. answer[0], .. answer[1]], timeout.Token);
		// The client receives on once it has read the datagram.
		bool read = SpinWait.SpinUntil(() => path.Receives is 2, TimeSpan.FromSeconds(10));
		time.Advance(DefaultHandshakeTimeout);
		TlsException? failure = await handshake.WaitAsync(timeout.Token) as TlsException;

		await Assert.That(read).IsTrue();
		await Assert.That(failure?.Error).IsEqualTo(TlsError.HandshakeTimeout);
		await Assert.That(failure?.InnerException).IsTypeOf<SocketException>();
		await AssertRetryAsync(failure, "x", "x");
	}

	[Test]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.6-3")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.6-5")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.6-C2")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.6-C3")]
	[MatrixDataSource]
	public Task Transport_RetriedWithWhatItsFailureGives_ConnectsOrFailsForGood([Matrix(TestProtocol.Tls13, TestProtocol.TlsPipe13, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix] bool forged, CancellationToken cancellationToken)
	{
		return AssertOneRetryAsync(protocol, forged, async (client, server, options) =>
		{
			await using ProtocolTransports transports = new(protocol, client, server, options);
			return (await transports.TryHandshakeAsync(cancellationToken)).Client;
		});
	}

	[Test]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.6-3")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.6-5")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.6-C2")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.6-C3")]
	[MatrixDataSource]
	public Task Engine_RetriedWithWhatItsFailureGives_ConnectsOrFailsForGood([Matrix(TestProtocol.Tls13, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix] bool forged)
	{
		return AssertOneRetryAsync(protocol, forged, (client, server, options) =>
		{
			using ProtocolPeers peers = new(protocol, client, server, options);
			return Task.FromResult(ProtocolTransports.Capture(peers.Handshake));
		});
	}

	[Test]
	[RunsTls]
	[RunsDtls]
	public async Task SelectRetryTrustAnchorId_RefusesNull_WhateverTheFailure()
	{
		TlsException failure = new(TlsError.HandshakeTimeout);

		await Assert.That(() => failure.SelectRetryTrustAnchorId(null!)).Throws<ArgumentNullException>().WithParameterName("trusted");
		await Assert.That(() => failure.SelectRetryTrustAnchorId([Id("x"), null!])).ThrowsExactly<ArgumentException>().WithParameterName("trusted");
	}

	private static TimeSpan DefaultHandshakeTimeout => new DtlsEngineOptions().HandshakeTimeout;

	/// <summary>The ID that a name of the tables stands for.</summary>
	private static TrustAnchorId Id(string name)
	{
		return TrustAnchorId.Parse(name.Replace("C", "32473.1").Replace("x", "32473.2").Replace("y", "32473.3"));
	}

	private static List<TrustAnchorId> Ids(string names)
	{
		return [.. names.Split(", ", StringSplitOptions.RemoveEmptyEntries).Select(Id)];
	}

	/// <summary>A message filter that has a server list <paramref name="available" /> in its EncryptedExtensions; empty for no trust_anchors.</summary>
	private static Func<HandshakeType, byte[], byte[]> Listing(string available)
	{
		return ConformanceHandshake.EditAnswer(extensions => available is "" ? extensions : [.. extensions, new Extension(ExtensionType.TrustAnchors, ExtensionCodec.WriteTrustAnchorIds(Ids(available)))]);
	}

	private static async Task AssertRetryAsync(TlsException? failure, string trusted, string? retry)
	{
		await Assert.That(failure?.SelectRetryTrustAnchorId(Ids(trusted))).IsEqualTo(retry is null ? null : Id(retry));
	}

	/// <summary>
	/// Connects as an application does that names no trust anchor at first and retries with what a failure gives, through <paramref name="connect" />, which returns the client's failure.
	/// The server has two certificates of C, which the client accepts unless they are <paramref name="forged" />, and one of a CA that the client does not know.
	/// </summary>
	private async Task AssertOneRetryAsync(TestProtocol protocol, bool forged, Func<TlsConfigurationBase, TlsConfigurationBase, DtlsEngineOptions, Task<Exception?>> connect)
	{
		Fault? fault = forged ? Fault.Forged : null;
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.CertificateValidator = _validator;
		clientOptions.RequestedTrustAnchorIds = [];
		using TlsConfigurationBase client = ProtocolPeers.CreateClientConfiguration(protocol, clientOptions);
		using TlsConfigurationBase server = ProtocolPeers.CreateServerConfiguration(protocol, new DtlsServerOptions
		{
			ServerCertificateContexts =
			[
				TlsCertificateContext.Create([Issue("C.1.1.1", fault)], TestCredentials.PrivateKey(Cert), trustAnchorId: Id("C.1.1.1")),
				TlsCertificateContext.Create([Issue("C", fault)], TestCredentials.PrivateKey(Cert)),
				TestCredentials.Context(Cert)
			]
		});

		List<(bool Completed, TlsAlertDescription? Alert)> connections = [];
		DtlsEngineOptions? options = new();
		// A third connection fails the test already, and might not be the last.
		while (options is not null && connections.Count < 3)
		{
			Exception? failure = await connect(client, server, options);
			TlsException? refusal = failure as TlsException ?? failure?.InnerException as TlsException;
			connections.Add((failure is null, refusal?.Alert));
			options = refusal?.SelectRetryTrustAnchorId(_validator.GetTrustAnchorIds(DateTimeOffset.UtcNow)) is { } id ? new DtlsEngineOptions { RetryTrustAnchorId = id } : null;
		}

		TlsAlertDescription? last = forged ? TlsAlertDescription.BadCertificate : null;
		await Assert.That(connections).IsSequenceEqualTo([(false, TlsAlertDescription.UnknownCa), (!forged, last)]);
	}

	/// <summary>Runs a handshake that fails, and returns the client's failure, which the server's alert may bring.</summary>
	private static TlsException? ClientFailure(ProtocolPeers peers)
	{
		Exception? failure = ProtocolTransports.Capture(peers.Handshake);
		if (!peers.Client.Core.IsFaulted)
		{
			failure = ProtocolTransports.Capture(() => peers.DeliverTo(peers.Client, peers.Drain(peers.Server)));
		}

		return failure as TlsException ?? failure?.InnerException as TlsException;
	}

	/// <summary>
	/// Has <paramref name="server" /> answer a ClientHello with a ServerHello, an EncryptedExtensions that lists <paramref name="available" />, its CertificateRequest if it has one, and an alert in place of its Certificate.
	/// </summary>
	/// <returns>A record for each of them, once it answered.</returns>
	private static List<byte[]> AnswerWithoutCertificate(TestProtocol protocol, TlsEngineBase server, string available)
	{
		List<byte[]> records = [];
		Func<HandshakeType, byte[], byte[]> list = Listing(available);
		server.Core.OutgoingMessageFilter = (type, body) =>
		{
			body = list(type, body);
			switch (type)
			{
				case HandshakeType.ServerHello:
					records.Add(ConformanceHandshake.EncodePlaintextMessage(protocol, type, body));
					break;
				// The records of the flight, which the server protects once it is complete, follow these.
				case HandshakeType.EncryptedExtensions or HandshakeType.CertificateRequest:
					byte[] header = new byte[protocol.IsStream ? HandshakeMessage.TlsHeaderSize : HandshakeMessage.HeaderSize];
					if (protocol.IsStream)
					{
						HandshakeMessage.WriteHeader(header, type, body.Length);
					}
					else
					{
						HandshakeMessage.WriteHeader(header, type, body.Length, (ushort)records.Count, 0, body.Length);
					}

					records.Add(server.Core.ProtectRecord(ContentType.Handshake, [.. header, .. body], 2));
					break;
				case HandshakeType.Certificate:
					records.Add(server.Core.ProtectRecord(ContentType.Alert, [(byte)TlsAlertLevel.Fatal, (byte)TlsAlertDescription.HandshakeFailure], 2));
					break;
			}

			return body;
		};
		return records;
	}

	/// <summary>A client that asks for <paramref name="requested" />, as RetryTrustAnchorId for a retry, and a server that answers its first ClientHello.</summary>
	private ProtocolPeers CreatePeers(TestProtocol protocol, string requested, bool isRetry, ICertificateValidator? validator = null, TimeProvider? time = null, bool requestsCertificate = false)
	{
		DtlsClientOptions clientOptions = AnsweredClientOptions(protocol, isRetry ? "" : requested);
		clientOptions.CertificateValidator = validator ?? _validator;
		DtlsServerOptions serverOptions = AnsweringServerOptions(protocol);
		serverOptions.ClientCertificateRequested = requestsCertificate;
		return new ProtocolPeers(protocol, clientOptions, serverOptions, new DtlsEngineOptions { RetryTrustAnchorId = isRetry ? Id(requested) : null, TimeProvider = time ?? TimeProvider.System });
	}

	/// <summary>A client that asks for <paramref name="requested" /> and whose one key share no HelloRetryRequest would replace.</summary>
	private DtlsClientOptions AnsweredClientOptions(TestProtocol protocol, string requested)
	{
		DtlsClientOptions options = ClientOptions(protocol);
		options.CertificateValidator = _validator;
		options.RequestedTrustAnchorIds = Ids(requested);
		options.KeyExchangeGroups = [TlsKeyExchangeGroup.X25519];
		return options;
	}

	private DtlsServerOptions AnsweringServerOptions(TestProtocol protocol)
	{
		return WithCookie(protocol, ServerOptions(), cookieRequired: false);
	}

	/// <summary>
	/// The certificate of <paramref name="anchor" />, which is x, C or a landmark of C, that the server sends; null for <paramref name="fault" /> makes one that the client accepts, for the key that the server signs with.
	/// One of an unknown authority or with an unusable key is its own issuer, whatever the anchor.
	/// </summary>
	private Certificate Issue(string anchor, Fault? fault)
	{
		if (fault is Fault.UnknownAuthority)
		{
			return TestCredentials.Decode(Cert);
		}

		if (fault is Fault.UnusableKey)
		{
			using X509Certificate2 small = TestCertificateFactory.CreateRsaSelfSigned(1024);
			return TestCredentials.Decode(small);
		}

		Certificate certificate = IssueLeaf(_x, fault);
		if (anchor is not "x")
		{
			certificate = IssueOfC(anchor, certificate, fault);
		}

		return fault is Fault.Forged ? Forge(certificate, "localhost"u8) : certificate;
	}

	/// <summary>The certificate with the case of the first letter of <paramref name="name" /> changed, whose CA signed, or logged, one of another subject.</summary>
	private static Certificate Forge(Certificate certificate, ReadOnlySpan<byte> name)
	{
		byte[] forged = certificate.Encoded.ToArray();
		forged[forged.AsSpan().IndexOf(name)] ^= 0x20;
		return Certificate.Decode(forged);
	}

	/// <summary>A certificate of <paramref name="authority" /> for the key that the server signs with.</summary>
	private Certificate IssueLeaf(X509Certificate2 authority, Fault? fault)
	{
		using ECDsa key = TestCertificateFactory.PrivateEcdsaKey(Cert) ?? throw new InvalidOperationException("No ECDSA key.");
		using ECDsa issuerKey = TestCertificateFactory.PrivateEcdsaKey(authority) ?? throw new InvalidOperationException("No ECDSA key.");
		CertificateRequest request = new("CN=localhost", key, HashAlgorithmName.SHA256);
		SubjectAlternativeNameBuilder names = new();
		names.AddDnsName(fault is Fault.OtherName ? "other.example" : "localhost");
		request.CertificateExtensions.Add(names.Build());
		DateTimeOffset notBefore = DateTimeOffset.UtcNow.AddDays(fault switch { Fault.Expired => -3, Fault.NotYetValid => 1, _ => -1 });
		return Certificate.Decode(request.Create(authority.SubjectName, X509SignatureGenerator.CreateForECDsa(issuerKey), notBefore, notBefore.AddDays(2), [1]).RawData);
	}

	/// <summary>The certificate of <paramref name="anchor" />, C or a landmark of C, with the contents of <paramref name="template" />.</summary>
	/// <remarks>The validator then knows the landmarks up to that of the certificate, unless that one is what it lacks.</remarks>
	private Certificate IssueOfC(string anchor, Certificate template, Fault? fault)
	{
		int landmark = anchor is "C" ? 1 : anchor[^1] - '0';
		for (int earlier = 1; earlier < landmark; ++earlier)
		{
			_c.Issue(template);
		}

		(Certificate standalone, Certificate landmarkRelative, _) = _c.Issue(template);
		if (!_validator.TryUpdateLandmarks(_c.CreateUpdate((ulong)(fault is Fault.UnknownLandmark ? landmark - 1 : landmark)), DateTimeOffset.UtcNow, out string? problem))
		{
			throw new InvalidOperationException(problem);
		}

		return anchor is "C" ? standalone : landmarkRelative;
	}
}
