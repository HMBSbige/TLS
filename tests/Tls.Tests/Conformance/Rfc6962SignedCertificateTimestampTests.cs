using CryptoBase.Abstractions.Signatures;
using CryptoBase.Signatures.Ecdsa;
using CryptoBase.Signatures.EdDsa;
using CryptoBase.X509;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Tls.Engine;
using Tls.Protocol;
using TUnit.Assertions.Enums;
using static Tls.Tests.Conformance.ConformanceHandshake;

namespace Tls.Tests.Conformance;

/// <summary>
/// signed_certificate_timestamp (RFC 6962, Section 3.3.1): a server sends the SignedCertificateTimestampList of its <see cref="TlsCertificateContext" /> to a client that asks, in the 1.2 ServerHello or in the leaf's 1.3 CertificateEntry (RFC 9846, Section 4.5.1.1).
/// A client asks only with a <see cref="TlsClientOptionsBase.SignedCertificateTimestampValidationCallback" />, which gets the timestamps of the extension, of the certificate and of the stapled OCSP response.
/// </summary>
/// <remarks>The timestamps are those of <see cref="TestLog" />, which the callbacks verify where a test says so.</remarks>
[RunsTls]
[RunsDtls]
public class Rfc6962SignedCertificateTimestampTests : ProtocolTestBase
{
	private const string Sha256Oid = "2.16.840.1.101.3.4.2.1";

	private const string Sha384Oid = "2.16.840.1.101.3.4.2.2";

	/// <summary>A list of one timestamp of a version after v1, which a client skips, as BoGo's tests have it.</summary>
	private static readonly byte[] UnknownVersionList = [0, 6, 0, 4, 5, 6, 7, 8];

	[Test]
	[Covers("6962-3.3-2")]
	[Covers("6962-3.3.1-2")]
	[Covers("9846-4.5.1-6")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task Server_SendsTheList_InTheServerHelloOf12AndTheLeafEntryOf13(TestProtocol protocol)
	{
		using TestStaplingChain chain = new();
		using TestLog log = new();
		using TestLog other = new();
		// A context whose chain has the root after the leaf, so that the 1.3 Certificate has an entry that carries nothing.
		TlsCertificateContext context = TestCredentials.Context(chain.Leaf, [chain.Root]);
		byte[] list = TestLog.List(log.Sign(chain.Leaf.RawData), other.Sign(chain.Leaf.RawData));
		context.UpdateSignedCertificateTimestampList(list);
		List<TlsSignedCertificateTimestampContext> received = [];
		DtlsClientOptions clientOptions = TimestampClientOptions(protocol, TestValidators.TrustAnchor(TestCredentials.Decode(chain.Root)), timestamps =>
		{
			received.Add(timestamps);
			return true;
		});
		using ProtocolPeers peers = new(protocol, clientOptions, WithCookie(protocol, new DtlsServerOptions { ServerCertificateContexts = [context] }, cookieRequired: false));
		List<(HandshakeType Type, byte[] Body)> sent = HandshakeEdits.RecordMessages(peers.Server);

		peers.Handshake();

		// 6962-3.3.1-2: the list as extension_data, in the 1.2 ServerHello; in 1.3 in the leaf's entry alone, whose certificate the timestamps are for, which answers the ClientHello (9846-4.5.1-6), and nowhere else.
		byte[]? inServerHello = Extension.Find(ServerHello.Parse(HandshakeEdits.Single(sent, HandshakeType.ServerHello)).Extensions, ExtensionType.SignedCertificateTimestamp);
		if (protocol.Versions is DtlsProtocols.Dtls12)
		{
			await Assert.That(Hex(inServerHello)).IsEqualTo(Hex(list));
		}
		else
		{
			List<(byte[] Certificate, List<Extension> Extensions)> entries = HandshakeEdits.ReadEntries13(HandshakeEdits.Single(sent, HandshakeType.Certificate));
			await Assert.That(inServerHello).IsNull();
			await Assert.That(Extension.Find(HandshakeEdits.ParseEncryptedExtensions(HandshakeEdits.Single(sent, HandshakeType.EncryptedExtensions)), ExtensionType.SignedCertificateTimestamp)).IsNull();
			await Assert.That(Hex(Extension.Find(entries[0].Extensions, ExtensionType.SignedCertificateTimestamp))).IsEqualTo(Hex(list));
			await Assert.That(entries[1].Extensions).IsEmpty();
		}

		// 6962-3.3-2: the timestamps of two logs, which the client hands to its callback in their order, and which it verifies with the keys of the logs.
		IReadOnlyList<SignedCertificateTimestamp> timestamps = received.Single().ExtensionTimestamps;
		await Assert.That(timestamps.Select(static timestamp => Hex(timestamp.LogId.ToArray()))).IsEquivalentTo([Hex(log.LogId), Hex(other.LogId)], StringComparer.Ordinal, CollectionOrdering.Matching);
		await Assert.That(timestamps[0].VerifySignature(log.PublicKey, received[0].Certificate)).IsTrue();
		await Assert.That(timestamps[1].VerifySignature(other.PublicKey, received[0].Certificate)).IsTrue();
		await AssertRoundTripAsync(peers);
	}

	/// <remarks>A resumption and an external PSK handshake are those of 1.2 alone: in 1.3 neither sends a Certificate.</remarks>
	[Test]
	[Covers("6962-3.3.1-2")]
	[Covers("6962-3.3.1-3")]
	[Covers("9846-4.5.1-6")]
	[MatrixDataSource]
	[MatrixExclusion(TestProtocol.Tls13, "resumption")]
	[MatrixExclusion(TestProtocol.Dtls13, "resumption")]
	[MatrixExclusion(TestProtocol.Tls13, "external PSK")]
	[MatrixExclusion(TestProtocol.Dtls13, "external PSK")]
	public async Task Server_SendsNoList(
		[Matrix(TestProtocol.Tls12, TestProtocol.Tls13, TestProtocol.Dtls12, TestProtocol.Dtls13)] TestProtocol protocol,
		[Matrix("client that does not ask", "no list", "resumption", "external PSK")] string reason)
	{
		TlsCertificateContext context = TestCredentials.Context(Cert);
		if (reason is not "no list")
		{
			context.UpdateSignedCertificateTimestampList(UnknownVersionList);
		}

		DtlsClientOptions clientOptions = reason is "external PSK" ? PskClientOptions(protocol, TlsCipherSuite.TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256) : ClientOptions(protocol);
		if (reason is not "client that does not ask")
		{
			clientOptions.SignedCertificateTimestampValidationCallback = static _ => true;
		}

		DtlsServerOptions serverOptions = new() { ServerCertificateContexts = [context] };
		if (reason is "external PSK")
		{
			serverOptions.PskKeyResolver = PskServerOptions().PskKeyResolver;
		}

		using ProtocolEndpoints? resumed = reason is "resumption" ? new(protocol, clientOptions, serverOptions) : null;
		resumed?.Connect().Dispose();
		using ProtocolPeers peers = resumed?.CreatePeers() ?? new ProtocolPeers(protocol, clientOptions, serverOptions);
		if (reason is "external PSK")
		{
			// A 1.2 client with a PSK asks for no timestamps, which no certificate would come with, so its ClientHello asks as one of a client that offers more would.
			peers.Client.Core.OutgoingMessageFilter = EditClientHelloExtensions(static extensions => HandshakeEdits.Insert(extensions, new Extension(ExtensionType.SignedCertificateTimestamp, [])), protocol.IsStream);
		}

		List<(HandshakeType Type, byte[] Body)> sent = HandshakeEdits.RecordMessages(peers.Server);

		peers.Handshake();

		// 6962-3.3.1-2: only to a client that asks, and with a list to send; 6962-3.3.1-3: a resumption uses the original session information, and the server sends nothing; a PSK suite sends no certificate to go with.
		foreach ((HandshakeType type, byte[] body) in sent)
		{
			if (type is HandshakeType.ServerHello)
			{
				await Assert.That(Extension.Find(ServerHello.Parse(body).Extensions, ExtensionType.SignedCertificateTimestamp)).IsNull();
			}
			else if (type is HandshakeType.Certificate && protocol.Versions is DtlsProtocols.Dtls13)
			{
				await Assert.That(HandshakeEdits.ReadEntries13(body)).All(static entry => entry.Extensions.Count is 0);
			}
		}

		await Assert.That(peers.Client.IsResumed).IsEqualTo(reason is "resumption");
		if (reason is "external PSK")
		{
			await Assert.That(peers.Client.NegotiatedCipherSuite).IsEqualTo(TlsCipherSuite.TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256);
		}

		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("6962-3.3-1")]
	[Covers("6962-3.3-2")]
	public async Task UpdateSignedCertificateTimestampList_TakesAListThatDecodes_AndKeepsACopy()
	{
		using TestLog first = new();
		using TestLog second = new();
		TlsCertificateContext context = TestCredentials.Context(Cert);
		byte[] list = TestLog.List(first.Sign(Cert.RawData), second.Sign(Cert.RawData), [5, 1, 2, 3]);

		await Assert.That(context.SignedCertificateTimestampList.IsEmpty).IsTrue();

		context.UpdateSignedCertificateTimestampList(list);
		byte[] taken = [.. list];
		list[^1] ^= 1;

		// 6962-3.3-2: timestamps of several logs, and one of a later version, which a client skips; the context keeps a copy, which the caller's array does not change.
		await Assert.That(Hex(context.SignedCertificateTimestampList.ToArray())).IsEqualTo(Hex(taken));

		// 6962-3.3-1: at least one timestamp, so an empty list is refused, as is one with an empty SerializedSCT, a timestamp of version 1 cut short, bytes after the list, and one longer than an entry carries; each leaves the list as it was.
		foreach (byte[] refused in (byte[][])[[0, 0], [0, 6, 0, 2, 1, 2, 0, 0], [0, 4, 0, 2, 0, 1], [.. UnknownVersionList, 9], TestLog.List(TestLog.Padded(TlsCertificateContext.MaxSignedCertificateTimestampListLength - 3))])
		{
			await Assert.That(() => context.UpdateSignedCertificateTimestampList(refused)).Throws<ArgumentException>().WithParameterName("signedCertificateTimestampList");
			await Assert.That(Hex(context.SignedCertificateTimestampList.ToArray())).IsEqualTo(Hex(taken));
		}

		context.UpdateSignedCertificateTimestampList([]);

		await Assert.That(context.SignedCertificateTimestampList.IsEmpty).IsTrue();
	}

	[Test]
	[Covers("9846-4.5.1.1-1")]
	public async Task OcspResponseAndList_FillTheLeafEntryTogether_AndNoMore()
	{
		TlsCertificateContext context = TestCredentials.Context(Cert);
		// The status_request of the entry takes 8 bytes and the response, signed_certificate_timestamp 4 bytes and the list, of 2^16-1 together.
		int room = ushort.MaxValue - 8 - Extension.HeaderSize - UnknownVersionList.Length;
		context.UpdateOcspResponseUnchecked(new byte[room + 1]);

		// Each update checks what it sets against what the context holds, and a refused one leaves it as it was.
		await Assert.That(() => context.UpdateSignedCertificateTimestampList(UnknownVersionList)).Throws<ArgumentException>().WithParameterName("signedCertificateTimestampList");
		await Assert.That(context.SignedCertificateTimestampList.IsEmpty).IsTrue();
		context.UpdateOcspResponseUnchecked(new byte[room]);
		context.UpdateSignedCertificateTimestampList(UnknownVersionList);
		await Assert.That(() => context.UpdateOcspResponseUnchecked(new byte[room + 1])).Throws<ArgumentException>().WithParameterName("ocspResponse");
		await Assert.That(context.OcspResponse.Length).IsEqualTo(room);

		// Both fill the extensions of the leaf's 1.3 entry to the byte.
		byte[] certificate = CertificateMessage.Encode13([], [Cert.RawData], context.OcspResponse.Span, context.SignedCertificateTimestampList.Span);
		(_, _, byte[] response, byte[]? timestampList) = CertificateMessage.Parse13(certificate, [new Extension(ExtensionType.StatusRequest, [1, 0, 0, 0, 0]), new Extension(ExtensionType.SignedCertificateTimestamp, [])]);
		await Assert.That(Extension.GetListSize(HandshakeEdits.ReadEntries13(certificate)[0].Extensions)).IsEqualTo(ushort.MaxValue);
		await Assert.That(response.Length).IsEqualTo(room);
		await Assert.That(Hex(timestampList)).IsEqualTo(Hex(UnknownVersionList));
	}

	[Test]
	[Covers("6962-3.3.1-1")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ClientWithACallback_AsksInEveryClientHello(TestProtocol protocol)
	{
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.SignedCertificateTimestampValidationCallback = static _ => true;
		DtlsServerOptions serverOptions = WithCookie(protocol, ServerOptions(), cookieRequired: true);
		if (protocol is TestProtocol.Tls13)
		{
			// A server that takes P-384 alone asks for its key share with a HelloRetryRequest, as a DTLS server asks for its cookie.
			clientOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.Secp256r1, TlsKeyExchangeGroup.Secp384r1];
			serverOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.Secp384r1];
		}

		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		List<(HandshakeType Type, byte[] Body)> sent = HandshakeEdits.RecordMessages(peers.Client);

		peers.Handshake();

		// 6962-3.3.1-1: signed_certificate_timestamp with empty extension_data, also in the ClientHello that answers a HelloVerifyRequest or HelloRetryRequest.
		List<ClientHello> hellos = HandshakeEdits.ClientHellos(protocol, sent);
		await Assert.That(hellos).Count().IsEqualTo(protocol is TestProtocol.Tls12 ? 1 : 2);
		await Assert.That(hellos).All(static hello => hello.FindExtension(ExtensionType.SignedCertificateTimestamp) is { Length: 0 });
		await Assert.That(peers.Client.IsHandshakeComplete).IsTrue();
	}

	[Test]
	[Covers("6962-3.3.1-1")]
	[Arguments(TestProtocol.Tls12, "no callback")]
	[Arguments(TestProtocol.Tls13, "no callback")]
	[Arguments(TestProtocol.Dtls12, "no callback")]
	[Arguments(TestProtocol.Dtls13, "no callback")]
	[Arguments(TestProtocol.Tls13, "raw public key")]
	[Arguments(TestProtocol.Dtls13, "raw public key")]
	[Arguments(TestProtocol.Tls12, "PSK")]
	[Arguments(TestProtocol.Dtls12, "PSK")]
	public async Task ClientThatChecksNoTimestamps_AsksForNone(TestProtocol protocol, string reason)
	{
		DtlsClientOptions options = reason is "PSK" ? PskClientOptions(protocol) : ClientOptions(protocol);
		if (reason is not "no callback")
		{
			options.SignedCertificateTimestampValidationCallback = static _ => true;
		}

		if (reason is "raw public key")
		{
			options.ServerCertificateTypes = [TlsCertificateType.RawPublicKey];
			options.RawPublicKeyValidationCallback = static (_, _) => true;
		}

		// A client asks only for what it checks; no log signs a raw public key, and a 1.2 client with a PSK offers PSK suites alone, under which no certificate comes.
		await Assert.That(FirstClientHello(protocol, options).FindExtension(ExtensionType.SignedCertificateTimestamp)).IsNull();
	}

	[Test]
	[Covers("6962-3.3.1-3")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ClientThatResumes_AsksAsInAFullHandshake_AndChecksNothingAgain(TestProtocol protocol)
	{
		int checks = 0;
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.SignedCertificateTimestampValidationCallback = _ =>
		{
			++checks;
			return true;
		};
		using ProtocolEndpoints endpoints = new(protocol, clientOptions, ServerOptions());
		endpoints.Connect().Dispose();
		using ProtocolPeers peers = endpoints.CreatePeers();
		List<(HandshakeType Type, byte[] Body)> sent = HandshakeEdits.RecordMessages(peers.Client);

		peers.Handshake();

		// 6962-3.3.1-3: the ClientHello that offers the session asks too, and the resumption uses the original session information, which the first handshake checked.
		await Assert.That(peers.Client.IsResumed).IsTrue();
		await Assert.That(HandshakeEdits.ClientHellos(protocol, sent)).All(static hello => hello.FindExtension(ExtensionType.SignedCertificateTimestamp) is { Length: 0 });
		await Assert.That(checks).IsEqualTo(1);
	}

	[Test]
	[Covers("6962-3-3")]
	[Covers("6962-3-4")]
	[Covers("6962-3.3-4")]
	[Covers("6962-3.3-5")]
	[Covers("6962-5.2-C1")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task TimestampsOfAllThreeSources_GoToTheCallback_WhichVerifiesThem(TestProtocol protocol)
	{
		using TestStaplingChain chain = new();
		using TestLog embeddedLog = new();
		using TestLog extensionLog = new();
		using TestLog ocspLog = new();
		using X509Certificate2 leaf = chain.IssueWithEmbeddedTimestamps((tbsCertificate, issuerKey) => TestLog.ExtensionValue(TestLog.List(embeddedLog.SignPrecertificate(tbsCertificate, issuerKey))));
		TlsCertificateContext context = TestCredentials.Context(leaf);
		context.UpdateSignedCertificateTimestampList(TestLog.List(extensionLog.Sign(leaf.RawData)));
		// The server takes the response through its checks, which a list that decodes passes.
		context.UpdateOcspResponse(chain.Response(new TestOcspResponse { SingleExtensions = [new X509Extension(TestLog.OcspExtensionOid, TestLog.ExtensionValue(TestLog.List(ocspLog.Sign(leaf.RawData))), critical: false)] }, leaf), TestCredentials.Decode(chain.Root));
		TlsSignedCertificateTimestampContext? received = null;
		DtlsClientOptions clientOptions = TimestampClientOptions(protocol, chain.Validator(), timestamps =>
		{
			received = timestamps;
			return true;
		});
		using ProtocolPeers peers = new(protocol, clientOptions, WithCookie(protocol, new DtlsServerOptions { ServerCertificateContexts = [context] }, cookieRequired: false));

		peers.Handshake();

		// 6962-3-3, 6962-3.3-5: the server presents the timestamps of all three mechanisms; 6962-3.3-4: the client takes the timestamps that the certificate embeds, those of the extension, and those of the stapled response, which its validator checked.
		// 6962-5.2-C1, 6962-3-4: the callback verifies each with the key of its log, the embedded one over the precertificate and the key of the issuer, which the validated path gives.
		await Assert.That(received).IsNotNull();
		await Assert.That(received!.HostName).IsEqualTo("localhost");
		await Assert.That(Hex(received.Certificate.Encoded.ToArray())).IsEqualTo(Hex(leaf.RawData));
		await Assert.That(received.ValidationResult.IsValid).IsTrue();
		await Assert.That(Hex(received.IssuerKey?.Encoded.ToArray())).IsEqualTo(Hex(TestCredentials.Decode(chain.Root).PublicKeyInfo.Encoded.ToArray()));
		await Assert.That(received.VerifyTimestamp(received.EmbeddedTimestamps.Single(), embeddedLog.PublicKey)).IsTrue();
		await Assert.That(received.VerifyTimestamp(received.ExtensionTimestamps.Single(), extensionLog.PublicKey)).IsTrue();
		await Assert.That(received.VerifyTimestamp(received.OcspResponseTimestamps.Single(), ocspLog.PublicKey)).IsTrue();
		await Assert.That(received.VerifyTimestamp(received.ExtensionTimestamps.Single(), ocspLog.PublicKey)).IsFalse();
		await Assert.That(peers.Client.Core.HoldsClientHelloState).IsFalse();
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("6962-3-4")]
	[MatrixDataSource]
	public async Task CallbackThatRefuses_FailsTheHandshakeWithCertificateUnknown(
		[Matrix(TestProtocol.Tls12, TestProtocol.Tls13, TestProtocol.Dtls12, TestProtocol.Dtls13)] TestProtocol protocol,
		[Matrix("AcceptWithDefaultValidation", "SetRemoteCertificateValidationResult")] string validation)
	{
		int checks = 0;
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.SignedCertificateTimestampValidationCallback = _ =>
		{
			++checks;
			return false;
		};
		// An application that validates the certificates itself still has its timestamps checked.
		using ProtocolPeers peers = new(protocol, clientOptions, ServerOptions()) { ValidationResult = validation is "AcceptWithDefaultValidation" ? null : TestValidators.TrustItself(TestCredentials.Decode(Cert)) };

		(Exception? client, Exception? server) = EncryptedClientHelloTestBase.RunToFailure(peers);

		// 6962-3-4: the client rejects a certificate without the timestamps that its policy requires, as an authentication failure, and the server hears certificate_unknown.
		await Assert.That(checks).IsEqualTo(1);
		await Assert.That(client).IsTypeOf<AuthenticationException>();
		await Assert.That(AlertOf(client)).IsEqualTo(TlsAlertDescription.CertificateUnknown);
		await Assert.That(AlertOf(server)).IsEqualTo(TlsAlertDescription.CertificateUnknown);
	}

	[Test]
	[Covers("9846-6.2-2")]
	[MatrixDataSource]
	public async Task CallbackThatThrows_FailsTheHandshakeWithInternalError(
		[Matrix(TestProtocol.Tls12, TestProtocol.Tls13, TestProtocol.Dtls12, TestProtocol.Dtls13)] TestProtocol protocol,
		[Matrix("AcceptWithDefaultValidation", "SetRemoteCertificateValidationResult")] string validation)
	{
		InvalidOperationException thrown = new("The policy cannot be read.");
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.SignedCertificateTimestampValidationCallback = _ => throw thrown;
		using ProtocolPeers peers = new(protocol, clientOptions, ServerOptions()) { ValidationResult = validation is "AcceptWithDefaultValidation" ? null : TestValidators.TrustItself(TestCredentials.Decode(Cert)) };

		InvalidOperationException? error = await Assert.That(peers.Handshake).Throws<InvalidOperationException>();
		TlsException? serverError = await Assert.That(() => peers.DeliverTo(peers.Server, peers.Drain(peers.Client))).Throws<TlsException>();

		// RFC 9846, Section 6.2: the handshake cannot go on, so the client fails it with internal_error, whose alert goes out, and its caller gets what the callback threw.
		await Assert.That(error).IsSameReferenceAs(thrown);
		await Assert.That(peers.Client.Core.IsFaulted).IsTrue();
		await Assert.That(serverError?.Alert).IsEqualTo(TlsAlertDescription.InternalError);
	}

	[Test]
	[Covers("6962-3-4")]
	[MatrixDataSource]
	public async Task Transports_CheckTheTimestampsWithTheValidator([Matrix(TestProtocol.Tls, TestProtocol.Dtls)] TestProtocol protocol, [Matrix(false, true)] bool accepts, CancellationToken cancellationToken)
	{
		using TestLog log = new();
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.ServerCertificateContexts![0].UpdateSignedCertificateTimestampList(TestLog.List(log.Sign(Cert.RawData)));
		int checks = 0;
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.SignedCertificateTimestampValidationCallback = timestamps =>
		{
			Interlocked.Increment(ref checks);
			return accepts && timestamps.ExtensionTimestamps.Single().VerifySignature(log.PublicKey, timestamps.Certificate);
		};
		await using ProtocolTransports transports = new(protocol, clientOptions, serverOptions);

		(Exception? client, Exception? server) = await transports.TryHandshakeAsync(cancellationToken);

		// The transports run the callback once, after the validator.
		await Assert.That(checks).IsEqualTo(1);
		if (accepts)
		{
			await Assert.That(client).IsNull();
			await Assert.That(server).IsNull();
		}
		else
		{
			await Assert.That(AlertOf(client)).IsEqualTo(TlsAlertDescription.CertificateUnknown);
		}
	}

	[Test]
	[Covers("6962-5.2-1")]
	[MatrixDataSource]
	public async Task TimestampsInTheFuture_AreLeftOut([Matrix(TestProtocol.Tls12, TestProtocol.Tls13, TestProtocol.Dtls12, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix(false, true)] bool resultOfTheApplication)
	{
		using TestLog log = new();
		ManualTimeProvider time = new();
		// The last whole millisecond, as a timestamp has it.
		DateTimeOffset now = DateTimeOffset.FromUnixTimeMilliseconds(time.GetUtcNow().ToUnixTimeMilliseconds());
		DtlsServerOptions serverOptions = ServerOptions();
		// Timestamps of a minute ago, of this millisecond, and of a millisecond and an hour ahead of the client's clock.
		serverOptions.ServerCertificateContexts![0].UpdateSignedCertificateTimestampList(TestLog.List(log.Sign(Cert.RawData, now.AddMinutes(-1)), log.Sign(Cert.RawData, now), log.Sign(Cert.RawData, now.AddMilliseconds(1)), log.Sign(Cert.RawData, now.AddHours(1))));
		IReadOnlyList<SignedCertificateTimestamp>? received = null;
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.SignedCertificateTimestampValidationCallback = timestamps =>
		{
			received = timestamps.ExtensionTimestamps;
			return true;
		};
		// A validation that takes a second, after which the timestamp of a millisecond ahead is past, by the validator or by the application.
		Certificate leaf = TestCredentials.Decode(Cert);
		CertificateValidationResult Validate()
		{
			time.Advance(TimeSpan.FromSeconds(1));
			return TestValidators.TrustItself(leaf);
		}

		if (!resultOfTheApplication)
		{
			clientOptions.CertificateValidator = new TestValidators.Delegating(_ => Validate());
		}

		using TlsConfigurationBase client = ProtocolPeers.CreateClientConfiguration(protocol, clientOptions);
		using TlsConfigurationBase server = ProtocolPeers.CreateServerConfiguration(protocol, serverOptions);
		using ProtocolPeers peers = new(protocol, client, server, new DtlsEngineOptions { TimeProvider = time }, null) { Validate = resultOfTheApplication ? _ => Validate() : null };

		peers.Handshake();

		// 6962-5.2-1: the client rejects the timestamps whose time is ahead of its clock when the certificate arrived, however the validation resolves, and the callback gets the others.
		await Assert.That(received?.Select(static timestamp => timestamp.Timestamp)).IsEquivalentTo([now.AddMinutes(-1), now], EqualityComparer<DateTimeOffset>.Default, CollectionOrdering.Matching);
	}

	[Test]
	[Covers("6962-5.2-1")]
	public async Task TimestampsInTheFuture_AreLeftOutOfEverySource()
	{
		using TestStaplingChain chain = new();
		using TestLog log = new();
		DateTimeOffset now = DateTimeOffset.FromUnixTimeMilliseconds(DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());
		DateTimeOffset[] times = [now.AddMinutes(-1), now, now.AddMilliseconds(1)];
		using X509Certificate2 issued = chain.IssueWithEmbeddedTimestamps((tbsCertificate, issuerKey) => TestLog.ExtensionValue(TestLog.List([.. times.Select(time => log.SignPrecertificate(tbsCertificate, issuerKey, time))])));
		byte[] list = TestLog.List([.. times.Select(time => log.Sign(issued.RawData, time))]);
		byte[] response = chain.Response(new TestOcspResponse { SingleExtensions = [new X509Extension(TestLog.OcspExtensionOid, TestLog.ExtensionValue(list), critical: false)] }, issued);
		Certificate leaf = TestCredentials.Decode(issued);
		Certificate root = TestCredentials.Decode(chain.Root);
		TlsSignedCertificateTimestampContext? received = null;
		SignedCertificateTimestampCheck timestamps = new(context =>
		{
			received = context;
			return true;
		}, [leaf, root], "localhost", SignedCertificateTimestamp.DecodeList(list), response, now);

		_ = timestamps.Run(new CertificateValidation.Verdict(CertificateValidationResult.Create([], [leaf, root], CertificatePathEnd.TrustAnchor), null, ""));

		// 6962-5.2-1: the timestamp a millisecond ahead of the client's clock is left out of the certificate's, the extension's and the response's alike.
		DateTimeOffset[] past = [now.AddMinutes(-1), now];
		await Assert.That(received?.EmbeddedTimestamps.Select(static timestamp => timestamp.Timestamp)).IsEquivalentTo(past, EqualityComparer<DateTimeOffset>.Default, CollectionOrdering.Matching);
		await Assert.That(received?.ExtensionTimestamps.Select(static timestamp => timestamp.Timestamp)).IsEquivalentTo(past, EqualityComparer<DateTimeOffset>.Default, CollectionOrdering.Matching);
		await Assert.That(received?.OcspResponseTimestamps.Select(static timestamp => timestamp.Timestamp)).IsEquivalentTo(past, EqualityComparer<DateTimeOffset>.Default, CollectionOrdering.Matching);
	}

	[Test]
	[Covers("6962-3.3-1")]
	[Covers("6962-3.3-C1")]
	[MatrixDataSource]
	public async Task ListThatDoesNotDecode_IsRefusedWithDecodeError(
		[Matrix(TestProtocol.Tls12, TestProtocol.Tls13, TestProtocol.Dtls12, TestProtocol.Dtls13)] TestProtocol protocol,
		[Matrix("", "0000", "000600020102" + "0000", "00040002" + "0001", "0006000405060708" + "09")] string list)
	{
		// No list; a list without a timestamp; an empty SerializedSCT; a timestamp of version 1 cut short; a byte after the list.
		DtlsServerOptions serverOptions = WithCookie(protocol, ServerOptions(), cookieRequired: false);
		serverOptions.ServerCertificateContexts![0].UpdateSignedCertificateTimestampList(UnknownVersionList);
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.SignedCertificateTimestampValidationCallback = static _ => true;
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		Extension malformed = new(ExtensionType.SignedCertificateTimestamp, Convert.FromHexString(list));
		peers.Server.Core.OutgoingMessageFilter = protocol.Versions is DtlsProtocols.Dtls12
			? EditServerHelloExtensions(extensions => HandshakeEdits.Replace(extensions, malformed))
			: (type, body) => type is HandshakeType.Certificate ? HandshakeEdits.EditEntries13(body, (index, extensions) => index is 0 ? HandshakeEdits.Replace(extensions, malformed) : extensions) : body;

		// 6962-3.3-C1: the extension_data is a SignedCertificateTimestampList, of a timestamp at least (6962-3.3-1).
		await Assert.That(Refusal(peers, peers.Client)).IsEqualTo(TlsAlertDescription.DecodeError);
	}

	[Test]
	[Covers("5246-7.4.1.4-2")]
	[Covers("9846-4.3-6")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ListThatTheClientDidNotAskFor_IsRefusedWithUnsupportedExtension(TestProtocol protocol)
	{
		DtlsServerOptions serverOptions = WithCookie(protocol, ServerOptions(), cookieRequired: false);
		serverOptions.ServerCertificateContexts![0].UpdateSignedCertificateTimestampList(UnknownVersionList);
		// A client without the callback, under ClientHellos that ask all the same: the client knows that it asked for nothing.
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), serverOptions);
		peers.Client.Core.OutgoingMessageFilter = EditClientHelloExtensions(static extensions => HandshakeEdits.Insert(extensions, new Extension(ExtensionType.SignedCertificateTimestamp, [])), protocol.IsStream);
		List<(HandshakeType Type, byte[] Body)> sent = HandshakeEdits.RecordMessages(peers.Server);

		TlsAlertDescription? alert = Refusal(peers, peers.Client);

		// The server sends the list, in the 1.2 ServerHello or the leaf's 1.3 entry, and the client refuses that answer to a request that it did not make (RFC 5246, Section 7.4.1.4; RFC 9846, Section 4.3).
		byte[]? answered = protocol.Versions is DtlsProtocols.Dtls12
			? Extension.Find(ServerHello.Parse(HandshakeEdits.Single(sent, HandshakeType.ServerHello)).Extensions, ExtensionType.SignedCertificateTimestamp)
			: Extension.Find(HandshakeEdits.ReadEntries13(HandshakeEdits.Single(sent, HandshakeType.Certificate))[0].Extensions, ExtensionType.SignedCertificateTimestamp);
		await Assert.That(Hex(answered)).IsEqualTo(Hex(UnknownVersionList));
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.UnsupportedExtension);
	}

	[Test]
	[Covers("9846-4.3-2")]
	[MatrixDataSource]
	public async Task RequestWithData_IsRefusedWithDecodeError(
		[Matrix(TestProtocol.Tls12, TestProtocol.Tls13, TestProtocol.Dtls12, TestProtocol.Dtls13)] TestProtocol protocol,
		[Matrix("certificate", "certificate with a list", "raw public key")] string credential)
	{
		using ECDsa serverKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		DtlsServerOptions serverOptions = WithCookie(protocol, credential is "raw public key" ? new DtlsServerOptions { ServerRawPublicKeys = [TestCredentials.Key(serverKey)] } : ServerOptions(), cookieRequired: false);
		if (credential is "certificate with a list")
		{
			serverOptions.ServerCertificateContexts![0].UpdateSignedCertificateTimestampList(UnknownVersionList);
		}

		DtlsClientOptions clientOptions = ClientOptions(protocol);
		if (credential is "raw public key")
		{
			clientOptions.ServerCertificateTypes = [TlsCertificateType.RawPublicKey];
			clientOptions.RawPublicKeyValidationCallback = static (_, _) => true;
		}

		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		peers.Client.Core.OutgoingMessageFilter = EditClientHelloExtensions(static extensions => HandshakeEdits.Insert(extensions, new Extension(ExtensionType.SignedCertificateTimestamp, [0])), protocol.IsStream);

		// The request is empty (RFC 6962, Section 3.3.1), so its byte is left over after the structure (RFC 9846, Section 4.3), with or without a list to send, and beside a raw public key, which sends none.
		await Assert.That(Refusal(peers, peers.Server)).IsEqualTo(TlsAlertDescription.DecodeError);
	}

	[Test]
	public async Task ValidationThatTheTransportGaveUp_RunsNoCallback()
	{
		Certificate leaf = TestCredentials.Decode(Cert);
		int calls = 0;
		SignedCertificateTimestampCheck timestamps = new(_ => ++calls > 0, [leaf], "localhost", [], [], DateTimeOffset.UtcNow);
		Pending validator = new();
		CertificateValidation.Rules rules = new([leaf], isServer: false, "localhost", stapled: false, TlsAlertDescription.CertificateUnknown, timestamps);
		CertificateValidation.Request request = CertificateValidation.Request.ForCertificates(validator, new CertificateValidationContext([leaf], CertificateUsage.ServerAuthentication), rules);
		using CancellationTokenSource abandoned = new();

		ValueTask<CertificateValidation.Verdict> validation = request.RunAsync(abandoned.Token);
		await abandoned.CancelAsync();
		validator.Complete(TestValidators.TrustItself(leaf));

		// The validator accepts the certificate after the transport gave the validation up, so no handshake waits for the callback's answer.
		await Assert.That(async () => await validation).Throws<OperationCanceledException>();
		await Assert.That(calls).IsEqualTo(0);
	}

	[Test]
	public async Task ValidationThatEndsLater_RunsTheCallbackOffTheThreadThatEndsIt()
	{
		Certificate leaf = TestCredentials.Decode(Cert);
		Thread? ending = null;
		int calls = 0;
		bool inline = false;
		SignedCertificateTimestampCheck timestamps = new(_ =>
		{
			++calls;
			inline = Volatile.Read(ref ending) == Thread.CurrentThread;
			return true;
		}, [leaf], "localhost", [], [], DateTimeOffset.UtcNow);
		Pending validator = new(inlineContinuations: true);
		CertificateValidation.Rules rules = new([leaf], isServer: false, "localhost", stapled: false, TlsAlertDescription.CertificateUnknown, timestamps);
		CertificateValidation.Request request = CertificateValidation.Request.ForCertificates(validator, new CertificateValidationContext([leaf], CertificateUsage.ServerAuthentication), rules);

		ValueTask<CertificateValidation.Verdict> validation = request.RunAsync(CancellationToken.None);
		Volatile.Write(ref ending, Thread.CurrentThread);
		validator.Complete(TestValidators.TrustItself(leaf));
		Volatile.Write(ref ending, null);
		CertificateValidation.Verdict verdict = await validation;

		// The validator's task runs what awaits it on the thread that ends it, which may hold a lock that the callback takes, so the callback runs on the thread pool instead.
		await Assert.That(verdict.Alert).IsNull();
		await Assert.That(calls).IsEqualTo(1);
		await Assert.That(inline).IsFalse();
	}

	[Test]
	public async Task SynchronousValidation_RunsTheCallbackOnTheThreadThatWaitsForIt()
	{
		Certificate leaf = TestCredentials.Decode(Cert);
		Thread? callbackThread = null;
		SignedCertificateTimestampCheck timestamps = new(_ =>
		{
			callbackThread = Thread.CurrentThread;
			return true;
		}, [leaf], "localhost", [], [], DateTimeOffset.UtcNow);
		Pending validator = new();
		CertificateValidation.Rules rules = new([leaf], isServer: false, "localhost", stapled: false, TlsAlertDescription.CertificateUnknown, timestamps);
		CertificateValidation.Request request = CertificateValidation.Request.ForCertificates(validator, new CertificateValidationContext([leaf], CertificateUsage.ServerAuthentication), rules);
		Task completing = Task.Run(async () =>
		{
			await validator.Called;
			validator.Complete(TestValidators.TrustItself(leaf));
		});

		Thread waiting = Thread.CurrentThread;
		CertificateValidation.Verdict verdict = request.Run();
		await completing;

		// AcceptWithDefaultValidation blocks its caller, which may hold a lock that the callback takes, so the callback runs on that thread, whichever thread ends the validation.
		await Assert.That(verdict.Alert).IsNull();
		await Assert.That(callbackThread).IsSameReferenceAs(waiting);
	}

	[Test]
	[Arguments(32, null, 0)]
	[Arguments(24, null, 0)]
	[Arguments(48, Sha256Oid, 48)]
	[Arguments(32, Sha384Oid, 48)]
	public async Task TrustAnchorOfANameAndAKey_GivesItsKey_BeforeOtherEncodingsThatTheServerSent(int saltLength, string? keyHashOid, int keySaltLength)
	{
		using X509Certificate2 root = TestCertificateFactory.CreateRsaRoot();
		using RSA rootKey = TestCertificateFactory.PrivateRsaKey(root) ?? throw new InvalidOperationException("No RSA key.");
		// The root's key as an id-RSASSA-PSS key under the root's name, the key of the root's rsaEncryption one, for any RSASSA-PSS signature, or for those of a hash and salt alone (RFC 4055, Section 3.1): of the leaf's, which the library does not import, or of others, which do not verify the leaf's signature.
		PublicKey pssKey = PublicKey.CreateFromSubjectPublicKeyInfo(TestCertificateFactory.PssSubjectPublicKeyInfo(rootKey, keyHashOid is null ? null : TestCertificateFactory.PssParameters(keyHashOid, keyHashOid, keySaltLength)), out _);
		using X509Certificate2 pss = TestCertificateFactory.Create(root.SubjectName.Name, pssKey, root.SubjectName, X509SignatureGenerator.CreateForRSA(rootKey, RSASignaturePadding.Pkcs1));
		// An RSASSA-PSS signature with SHA-256, which the library verifies with a salt as long as the hash alone, and a validator, such as the platform's, also with one of 24 or 48 bytes.
		using X509Certificate2 issued = TestCertificateFactory.Create("CN=localhost", Cert.PublicKey, root.SubjectName, TestCertificateFactory.PssSha256Generator(rootKey, saltLength));
		Certificate leaf = TestCredentials.Decode(issued);
		Certificate presented = TestCredentials.Decode(pss);
		Certificate anchorCertificate = TestCredentials.Decode(root);
		CertificateValidationResult result = CertificateValidationResult.Create([], [leaf], CertificatePathEnd.TrustAnchor, trustAnchor: new TrustAnchor(anchorCertificate.Subject.Span, anchorCertificate.PublicKeyInfo));
		// A log took the precertificate with the issuer's key as the server encoded it.
		using TestLog log = new();
		IReadOnlyList<SignedCertificateTimestamp> extensionTimestamps = SignedCertificateTimestamp.DecodeList(TestLog.List(log.SignPrecertificate(leaf.TbsCertificate.ToArray(), presented.PublicKeyInfo.Encoded.ToArray())));
		TlsSignedCertificateTimestampContext? received = null;
		SignedCertificateTimestampCheck timestamps = new(context =>
		{
			received = context;
			return true;
		}, [leaf, presented], "localhost", extensionTimestamps, [], DateTimeOffset.UtcNow);
		CertificateValidation.Rules rules = new([leaf, presented], isServer: false, "localhost", stapled: false, TlsAlertDescription.CertificateRequired, timestamps);

		CertificateValidation.Verdict verdict = rules.Apply(result);

		// A timestamp of a precertificate signs the hash of one encoding of its issuer's key (RFC 6962, Section 3.2), that of the CA's certificate that the log took, so the key goes as the validation found it and as the server encoded it, whatever the parameters of that encoding.
		await Assert.That(verdict.Alert).IsNull();
		await Assert.That(Hex(received?.IssuerKey?.Encoded.ToArray())).IsEqualTo(Hex(anchorCertificate.PublicKeyInfo.Encoded.ToArray()));
		await Assert.That(received?.IssuerKeys.Select(static key => Hex(key.Encoded.ToArray()))).IsEquivalentTo([Hex(anchorCertificate.PublicKeyInfo.Encoded.ToArray()), Hex(presented.PublicKeyInfo.Encoded.ToArray())], StringComparer.Ordinal, CollectionOrdering.Matching);
		await Assert.That(received?.VerifyTimestamp(received.ExtensionTimestamps.Single(), log.PublicKey)).IsTrue();
	}

	[Test]
	[Arguments(false)]
	[Arguments(true)]
	public async Task PathThroughAnotherEncodingOfTheIssuersKey_GivesBoth_ThoughTheServerSentOne(bool anchorOfANameAndAKey)
	{
		using X509Certificate2 root = TestCertificateFactory.CreateRsaRoot();
		using RSA rootKey = TestCertificateFactory.PrivateRsaKey(root) ?? throw new InvalidOperationException("No RSA key.");
		// The root's key as an id-RSASSA-PSS key in a CA certificate of the root's name that the root issued, which issued the leaf; the server sends it and leaves out the root, which the client holds, as a certificate or as a name and a key.
		PublicKey pssKey = PublicKey.CreateFromSubjectPublicKeyInfo(TestCertificateFactory.PssSubjectPublicKeyInfo(rootKey, null), out _);
		using X509Certificate2 pss = TestCertificateFactory.Create(root.SubjectName.Name, pssKey, root.SubjectName, X509SignatureGenerator.CreateForRSA(rootKey, RSASignaturePadding.Pkcs1));
		using X509Certificate2 issued = TestCertificateFactory.Create("CN=localhost", Cert.PublicKey, root.SubjectName, X509SignatureGenerator.CreateForRSA(rootKey, RSASignaturePadding.Pss));
		Certificate leaf = TestCredentials.Decode(issued);
		Certificate intermediate = TestCredentials.Decode(pss);
		Certificate anchor = TestCredentials.Decode(root);
		TlsSignedCertificateTimestampContext? received = null;
		SignedCertificateTimestampCheck timestamps = new(context =>
		{
			received = context;
			return true;
		}, [leaf, intermediate], "localhost", [], [], DateTimeOffset.UtcNow);

		CertificateValidationResult result = anchorOfANameAndAKey
			? CertificateValidationResult.Create([], [leaf, intermediate], CertificatePathEnd.TrustAnchor, trustAnchor: new TrustAnchor(anchor.Subject.Span, anchor.PublicKeyInfo))
			: CertificateValidationResult.Create([], [leaf, intermediate, anchor], CertificatePathEnd.TrustAnchor);

		_ = timestamps.Run(new CertificateValidation.Verdict(result, null, ""));

		// The path gives the issuer's key as the server sent it, then as the root, of the issuer's name, has it, which the log may have taken (RFC 6962, Section 3.2).
		await Assert.That(received?.IssuerKeys.Select(static key => Hex(key.Encoded.ToArray()))).IsEquivalentTo([Hex(intermediate.PublicKeyInfo.Encoded.ToArray()), Hex(anchor.PublicKeyInfo.Encoded.ToArray())], StringComparer.Ordinal, CollectionOrdering.Matching);
	}

	[Test]
	[Arguments(false)]
	[Arguments(true)]
	public async Task IssuerKeys_AreTheValidatedKeyInEachEncoding_OrWithoutItEveryKeyOfTheIssuersName(bool pinned)
	{
		using X509Certificate2 root = TestCertificateFactory.CreateRsaRoot();
		using RSA rootKey = TestCertificateFactory.PrivateRsaKey(root) ?? throw new InvalidOperationException("No RSA key.");
		// An RSASSA-PSS signature with a salt of 24 bytes, which the library does not verify, as it needs not.
		using X509Certificate2 issued = TestCertificateFactory.Create("CN=localhost", Cert.PublicKey, root.SubjectName, TestCertificateFactory.PssSha256Generator(rootKey, 24));
		// Certificates of the root's name with an ECDSA key, and with the root's key as an id-RSASSA-PSS key.
		using ECDsa otherKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		using X509Certificate2 namesake = TestCertificateFactory.Create(root.SubjectName.Name, new PublicKey(otherKey), root.SubjectName, X509SignatureGenerator.CreateForECDsa(otherKey));
		PublicKey pssKey = PublicKey.CreateFromSubjectPublicKeyInfo(TestCertificateFactory.PssSubjectPublicKeyInfo(rootKey, null), out _);
		using X509Certificate2 pss = TestCertificateFactory.Create(root.SubjectName.Name, pssKey, root.SubjectName, X509SignatureGenerator.CreateForRSA(rootKey, RSASignaturePadding.Pkcs1));
		Certificate leaf = TestCredentials.Decode(issued);
		Certificate issuer = TestCredentials.Decode(root);
		Certificate other = TestCredentials.Decode(namesake);
		Certificate encoding = TestCredentials.Decode(pss);
		TlsSignedCertificateTimestampContext? received = null;
		SignedCertificateTimestampCheck timestamps = new(context =>
		{
			received = context;
			return true;
		}, [leaf, other, encoding, issuer], "localhost", [], [], DateTimeOffset.UtcNow);
		CertificateValidationResult result = pinned ? TestValidators.TrustItself(leaf) : CertificateValidationResult.Create([], [leaf, issuer], CertificatePathEnd.TrustAnchor);

		_ = timestamps.Run(new CertificateValidation.Verdict(result, null, ""));

		// A path gives the issuer's key, which the server may encode otherwise, as for an RSA key, but not another key of the name; a pin of the leaf alone gives no issuer, so each key of the issuer's name that the server sent may be its issuer's, in the server's order.
		string?[] expected = pinned
			? [Hex(other.PublicKeyInfo.Encoded.ToArray()), Hex(encoding.PublicKeyInfo.Encoded.ToArray()), Hex(issuer.PublicKeyInfo.Encoded.ToArray())]
			: [Hex(issuer.PublicKeyInfo.Encoded.ToArray()), Hex(encoding.PublicKeyInfo.Encoded.ToArray())];
		await Assert.That(received?.IssuerKey is null).IsEqualTo(pinned);
		await Assert.That(received?.IssuerKeys.Select(static key => Hex(key.Encoded.ToArray()))).IsEquivalentTo(expected, StringComparer.Ordinal, CollectionOrdering.Matching);
	}

	[Test]
	public async Task KeyOfTheIssuersBitsUnderAnotherAlgorithm_IsNoEncodingOfTheIssuersKey()
	{
		using Ed25519 rootKey = Ed25519.GenerateKey();
		using EcdsaP256 leafKey = EcdsaP256.GenerateKey();
		Certificate root = TestCertificateFactory.CreateRoot(rootKey, SignatureAlgorithm.Ed25519);
		Certificate leaf = TestCertificateFactory.CreateLeaf(root, rootKey, SignatureAlgorithm.Ed25519, leafKey);
		// A certificate of the root's name with an X25519 key of the root's Ed25519 key bits, another key (RFC 8410, Section 3).
		SubjectPublicKeyInfo x25519 = SubjectPublicKeyInfo.Decode([0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x6E, 0x03, 0x21, 0x00, .. root.PublicKeyInfo.PublicKey.Span]);
		Certificate namesake = new CertificateBuilder(root.Subject.ToArray()).CreateSigned(root, rootKey, SignatureAlgorithm.Ed25519, x25519, root.NotBefore, root.NotAfter);
		TlsSignedCertificateTimestampContext? received = null;
		SignedCertificateTimestampCheck timestamps = new(context =>
		{
			received = context;
			return true;
		}, [leaf, root, namesake], "localhost", [], [], DateTimeOffset.UtcNow);

		_ = timestamps.Run(new CertificateValidation.Verdict(CertificateValidationResult.Create([], [leaf, root], CertificatePathEnd.TrustAnchor), null, ""));

		await Assert.That(Hex(x25519.PublicKey.ToArray())).IsEqualTo(Hex(root.PublicKeyInfo.PublicKey.ToArray()));
		await Assert.That(received?.IssuerKeys.Select(static key => Hex(key.Encoded.ToArray()))).IsEquivalentTo([Hex(root.PublicKeyInfo.Encoded.ToArray())], StringComparer.Ordinal, CollectionOrdering.Matching);
	}

	[Test]
	public async Task TrustAnchorOfANameAndAKey_NamesTheOcspEntryOfTheLeaf()
	{
		using TestStaplingChain chain = new();
		Certificate leaf = TestCredentials.Decode(chain.Leaf);
		Certificate root = TestCredentials.Decode(chain.Root);
		byte[] response = chain.Response(new TestOcspResponse { SingleExtensions = [new X509Extension(TestLog.OcspExtensionOid, TestLog.ExtensionValue([0, 0]), critical: false)] });
		CertificateValidationResult result = CertificateValidationResult.Create([], [leaf], CertificatePathEnd.TrustAnchor, trustAnchor: new TrustAnchor(root.Subject.Span, root.PublicKeyInfo));
		int calls = 0;
		SignedCertificateTimestampCheck timestamps = new(_ => ++calls > 0, [leaf], "localhost", [], response, DateTimeOffset.UtcNow);

		CertificateValidation.Verdict verdict = timestamps.Run(new CertificateValidation.Verdict(result, null, ""));

		// The anchor gives the issuer's key without a certificate, which with the leaf's issuer name and serial number names the leaf's SingleResponse whole (RFC 6960, Section 4.1.1), so its list that does not decode refuses the response (RFC 6066, Section 8).
		await Assert.That(verdict.Alert).IsEqualTo(TlsAlertDescription.BadCertificateStatusResponse);
		await Assert.That(calls).IsEqualTo(0);
	}

	[Test]
	public async Task OcspEntriesOfAnotherCertificate_GiveNoTimestamps()
	{
		using TestLog log = new();
		using X509Certificate2 root = TestCertificateFactory.CreateEcdsaRoot();
		using ECDsa rootKey = TestCertificateFactory.PrivateEcdsaKey(root) ?? throw new InvalidOperationException("No ECDSA key.");
		using ECDsa otherKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		// Another CA of the root's name, with its own key, which issued a certificate of the leaf's serial number.
		using X509Certificate2 namesake = TestCertificateFactory.Create(root.SubjectName.Name, new PublicKey(otherKey), root.SubjectName, X509SignatureGenerator.CreateForECDsa(otherKey));
		using X509Certificate2 issued = TestCertificateFactory.Create("CN=localhost", Cert.PublicKey, root.SubjectName, X509SignatureGenerator.CreateForECDsa(rootKey));
		DateTimeOffset now = DateTimeOffset.UtcNow;
		using X509Certificate2 other = new CertificateRequest("CN=localhost", otherKey, HashAlgorithmName.SHA256).Create(namesake.SubjectName, X509SignatureGenerator.CreateForECDsa(otherKey), now.AddMinutes(-1), now.AddDays(1), issued.SerialNumberBytes.ToArray());
		// Another certificate of the root, of another serial number.
		using X509Certificate2 sibling = TestCertificateFactory.Create("CN=localhost", Cert.PublicKey, root.SubjectName, X509SignatureGenerator.CreateForECDsa(rootKey));
		byte[] response = new TestOcspResponse
		{
			SingleExtensions = [new X509Extension(TestLog.OcspExtensionOid, TestLog.ExtensionValue(TestLog.List(log.Sign(issued.RawData))), critical: false)],
			EarlierResponses =
			[
				(other, namesake, [new X509Extension(TestLog.OcspExtensionOid, TestLog.ExtensionValue(TestLog.List(log.Sign(other.RawData))), critical: false)]),
				(sibling, root, [new X509Extension(TestLog.OcspExtensionOid, TestLog.ExtensionValue(TestLog.List(log.Sign(sibling.RawData))), critical: false)])
			]
		}.Encode(issued, root, root, rootKey);
		Certificate leaf = TestCredentials.Decode(issued);
		Certificate issuer = TestCredentials.Decode(root);
		TlsSignedCertificateTimestampContext? received = null;
		SignedCertificateTimestampCheck timestamps = new(context =>
		{
			received = context;
			return true;
		}, [leaf, issuer], "localhost", [], response, DateTimeOffset.UtcNow);

		_ = timestamps.Run(new CertificateValidation.Verdict(CertificateValidationResult.Create([], [leaf, issuer], CertificatePathEnd.TrustAnchor), null, ""));

		// The SingleResponses before the leaf's are of the other CA, with the leaf's serial number and issuer name but the hash of another key, and of the root, with its name and key but another serial number (RFC 6960, Section 4.1.1).
		await Assert.That(received?.OcspResponseTimestamps.Single().VerifySignature(log.PublicKey, leaf)).IsTrue();
	}

	[Test]
	public async Task OcspEntryThatMayBeAnotherCertificates_WithAListThatDoesNotDecode_LeavesTheNextOneToBeRead()
	{
		using TestLog log = new();
		using X509Certificate2 root = TestCertificateFactory.CreateEcdsaRoot();
		using ECDsa rootKey = TestCertificateFactory.PrivateEcdsaKey(root) ?? throw new InvalidOperationException("No ECDSA key.");
		using ECDsa otherKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		// Another CA of the root's name, with its own key, which issued a certificate of the leaf's serial number.
		using X509Certificate2 namesake = TestCertificateFactory.Create(root.SubjectName.Name, new PublicKey(otherKey), root.SubjectName, X509SignatureGenerator.CreateForECDsa(otherKey));
		using X509Certificate2 issued = TestCertificateFactory.Create("CN=localhost", Cert.PublicKey, root.SubjectName, X509SignatureGenerator.CreateForECDsa(rootKey));
		DateTimeOffset now = DateTimeOffset.UtcNow;
		using X509Certificate2 other = new CertificateRequest("CN=localhost", otherKey, HashAlgorithmName.SHA256).Create(namesake.SubjectName, X509SignatureGenerator.CreateForECDsa(otherKey), now.AddMinutes(-1), now.AddDays(1), issued.SerialNumberBytes.ToArray());
		byte[] response = new TestOcspResponse
		{
			SingleExtensions = [new X509Extension(TestLog.OcspExtensionOid, TestLog.ExtensionValue(TestLog.List(log.Sign(issued.RawData))), critical: false)],
			EarlierResponses = [(other, namesake, [new X509Extension(TestLog.OcspExtensionOid, TestLog.ExtensionValue([0, 0]), critical: false)])]
		}.Encode(issued, root, root, rootKey);
		Certificate leaf = TestCredentials.Decode(issued);
		TlsSignedCertificateTimestampContext? received = null;
		SignedCertificateTimestampCheck timestamps = new(context =>
		{
			received = context;
			return true;
		}, [leaf], "localhost", [], response, now);

		CertificateValidation.Verdict verdict = timestamps.Run(new CertificateValidation.Verdict(TestValidators.TrustItself(leaf), null, ""));

		// A pin of the leaf alone and no certificate of its issuer give no key, so the other CA's SingleResponse, which comes first with the leaf's serial number and issuer name, may be another certificate's (RFC 6960, Section 4.2.2.3): its list that does not decode refuses nothing, and the leaf's after it still counts.
		await Assert.That(verdict.Alert).IsNull();
		await Assert.That(received?.OcspResponseTimestamps.Single().VerifySignature(log.PublicKey, leaf)).IsTrue();
	}

	[Test]
	[Arguments("SHA-1", "1.3.14.3.2.26", false, true)]
	[Arguments("SHA-1", "1.3.14.3.2.26", true, true)]
	[Arguments("SHA-256", "2.16.840.1.101.3.4.2.1", false, true)]
	[Arguments("SHA-384", "2.16.840.1.101.3.4.2.2", true, true)]
	[Arguments("SHA-512", "2.16.840.1.101.3.4.2.3", false, true)]
	[Arguments("MD5", "1.2.840.113549.2.5", true, false)]
	public async Task OcspEntry_IsFoundByTheHashThatItsCertIdNames(string hash, string oid, bool nullParameters, bool found)
	{
		using TestStaplingChain chain = new();
		using TestLog log = new();
		byte[] response = chain.Response(new TestOcspResponse
		{
			CertificateIdHash = (TestCertificateFactory.AlgorithmIdentifier(oid, nullParameters), new HashAlgorithmName(hash.Replace("-", "", StringComparison.Ordinal))),
			SingleExtensions = [new X509Extension(TestLog.OcspExtensionOid, TestLog.ExtensionValue(TestLog.List(log.Sign(chain.Leaf.RawData))), critical: false)]
		});
		Certificate leaf = TestCredentials.Decode(chain.Leaf);
		Certificate root = TestCredentials.Decode(chain.Root);
		TlsSignedCertificateTimestampContext? received = null;
		SignedCertificateTimestampCheck timestamps = new(context =>
		{
			received = context;
			return true;
		}, [leaf, root], "localhost", [], response, DateTimeOffset.UtcNow);

		_ = timestamps.Run(new CertificateValidation.Verdict(CertificateValidationResult.Create([], [leaf, root], CertificatePathEnd.TrustAnchor), null, ""));

		// The client computes the hashes of a CertID of SHA-1 or SHA-2, with NULL or absent parameters, and finds by them the leaf's SingleResponse (RFC 6960, Section 4.1.1); one of another hash names no certificate that it can tell.
		await Assert.That(received?.OcspResponseTimestamps.Count).IsEqualTo(found ? 1 : 0);
	}

	[Test]
	public async Task OcspEntryOfAHashWithParameters_NamesNoCertificate()
	{
		using TestStaplingChain chain = new();
		using TestLog log = new();
		// SHA-256 with an empty OCTET STRING as its parameters, which RFC 5754, Section 2 does not allow.
		byte[] response = chain.Response(new TestOcspResponse
		{
			CertificateIdHash = ([0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x04, 0x00], HashAlgorithmName.SHA256),
			SingleExtensions = [new X509Extension(TestLog.OcspExtensionOid, TestLog.ExtensionValue(TestLog.List(log.Sign(chain.Leaf.RawData))), critical: false)]
		});
		Certificate leaf = TestCredentials.Decode(chain.Leaf);
		Certificate root = TestCredentials.Decode(chain.Root);
		TlsSignedCertificateTimestampContext? received = null;
		SignedCertificateTimestampCheck timestamps = new(context =>
		{
			received = context;
			return true;
		}, [leaf, root], "localhost", [], response, DateTimeOffset.UtcNow);

		_ = timestamps.Run(new CertificateValidation.Verdict(CertificateValidationResult.Create([], [leaf, root], CertificatePathEnd.TrustAnchor), null, ""));

		await Assert.That(received?.OcspResponseTimestamps).IsEmpty();
	}

	[Test]
	public async Task PinOfASelfSignedLeaf_GivesItsKeyAsTheIssuers_ButNamesItsOcspEntryByTheNameAlone()
	{
		using X509Certificate2 selfSigned = TestCertificateFactory.CreateEcdsaSelfSigned();
		Certificate leaf = TestCredentials.Decode(selfSigned);
		byte[] response = new TestOcspResponse { SingleExtensions = [new X509Extension(TestLog.OcspExtensionOid, TestLog.ExtensionValue([0, 0]), critical: false)] }.EncodeSelfIssued(selfSigned);
		TlsSignedCertificateTimestampContext? received = null;
		SignedCertificateTimestampCheck timestamps = new(context =>
		{
			received = context;
			return true;
		}, [leaf], "localhost", [], response, DateTimeOffset.UtcNow);

		CertificateValidation.Verdict verdict = timestamps.Run(new CertificateValidation.Verdict(TestValidators.TrustItself(leaf), null, ""));

		// The pin trusts the leaf, not its issuer, so no key names its SingleResponse, whose list that does not decode may be another certificate's and refuses nothing; the leaf, of its issuer's name, may be its own issuer.
		await Assert.That(verdict.Alert).IsNull();
		await Assert.That(received?.IssuerKey).IsNull();
		await Assert.That(received?.IssuerKeys.Select(static key => Hex(key.Encoded.ToArray()))).IsEquivalentTo([Hex(leaf.PublicKeyInfo.Encoded.ToArray())], StringComparer.Ordinal, CollectionOrdering.Matching);
	}

	[Test]
	[Covers("6962-3.3.1-3")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task ResumedServerHelloWithAList_IsTakenAndTheListIgnored(TestProtocol protocol)
	{
		int checks = 0;
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.SignedCertificateTimestampValidationCallback = _ =>
		{
			++checks;
			return true;
		};
		using ProtocolEndpoints endpoints = new(protocol, clientOptions, ServerOptions());
		endpoints.Connect().Dispose();
		using ProtocolPeers peers = endpoints.CreatePeers();
		// A server that sends its list again when it resumes, which RFC 6962 does not expect but does not forbid either.
		peers.Server.Core.OutgoingMessageFilter = EditServerHelloExtensions(static extensions => HandshakeEdits.Insert(extensions, new Extension(ExtensionType.SignedCertificateTimestamp, UnknownVersionList)));

		peers.Handshake();

		// 6962-3.3.1-3: a resumption uses the original session information, so the client goes on without checking the list.
		await Assert.That(peers.Client.IsResumed).IsTrue();
		await Assert.That(checks).IsEqualTo(1);
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ListBesideARawPublicKey_IsRefusedWithIllegalParameter(TestProtocol protocol)
	{
		using ECDsa serverKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		// A client that takes a raw public key or a certificate, and so asks for timestamps, from a server with a raw public key, which sends none itself.
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.ServerCertificateTypes = [TlsCertificateType.RawPublicKey, TlsCertificateType.X509];
		clientOptions.RawPublicKeyValidationCallback = static (_, _) => true;
		clientOptions.SignedCertificateTimestampValidationCallback = static _ => true;
		using ProtocolPeers peers = new(protocol, clientOptions, WithCookie(protocol, new DtlsServerOptions { ServerRawPublicKeys = [TestCredentials.Key(serverKey)] }, cookieRequired: false));
		Extension timestamps = new(ExtensionType.SignedCertificateTimestamp, UnknownVersionList);
		peers.Server.Core.OutgoingMessageFilter = protocol.Versions is DtlsProtocols.Dtls12
			? EditServerHelloExtensions(extensions => HandshakeEdits.Insert(extensions, timestamps))
			: (type, body) => type is HandshakeType.Certificate ? HandshakeEdits.EditEntries13(body, (_, extensions) => [.. extensions, timestamps]) : body;

		// A log signs a certificate or a precertificate (RFC 6962, Section 3.2), and no raw public key, which timestamps then contradict.
		await Assert.That(Refusal(peers, peers.Client)).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Covers("6962-3.3-4")]
	[MatrixDataSource]
	public async Task TimestampsThatDoNotDecode_RefuseTheirSource(
		[Matrix(TestProtocol.Tls12, TestProtocol.Tls13, TestProtocol.Dtls12, TestProtocol.Dtls13)] TestProtocol protocol,
		[Matrix("embedded", "OCSP response")] string source)
	{
		using TestStaplingChain chain = new();
		// An OCTET STRING that holds a list without a timestamp.
		byte[] empty = TestLog.ExtensionValue([0, 0]);
		using X509Certificate2 leaf = source is "embedded" ? chain.IssueWithEmbeddedTimestamps((_, _) => empty) : chain.Issue();
		TlsCertificateContext context = TestCredentials.Context(leaf);
		context.UpdateOcspResponseUnchecked(chain.Response(new TestOcspResponse { SingleExtensions = source is "embedded" ? [] : [new X509Extension(TestLog.OcspExtensionOid, empty, critical: false)] }, leaf));
		bool checkedTimestamps = false;
		DtlsClientOptions clientOptions = TimestampClientOptions(protocol, chain.Validator(), _ => checkedTimestamps = true);
		using ProtocolPeers peers = new(protocol, clientOptions, WithCookie(protocol, new DtlsServerOptions { ServerCertificateContexts = [context] }, cookieRequired: false));

		TlsAlertDescription? alert = Refusal(peers, peers.Client);

		// The validator takes the certificate and the response, which it reads otherwise; the timestamps that the client reads for its callback (6962-3.3-4) make a certificate corrupt (RFC 9846, Section 6.2), or a response that the client must refuse (RFC 6066, Section 8).
		await Assert.That(checkedTimestamps).IsFalse();
		await Assert.That(alert).IsEqualTo(source is "embedded" ? TlsAlertDescription.BadCertificate : TlsAlertDescription.BadCertificateStatusResponse);
	}

	[Test]
	[Covers("6962-3.3-4")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task OcspResponseThatDoesNotDecode_CarriesNoTimestamps(TestProtocol protocol)
	{
		using TestStaplingChain chain = new();
		using TestLog log = new();
		TlsCertificateContext context = chain.Context([1, 2, 3, 4]);
		context.UpdateSignedCertificateTimestampList(TestLog.List(log.Sign(chain.Leaf.RawData)));
		TlsSignedCertificateTimestampContext? received = null;
		DtlsClientOptions clientOptions = TimestampClientOptions(protocol, new Stapling(TestValidators.TrustAnchor(TestCredentials.Decode(chain.Root))), timestamps =>
		{
			received = timestamps;
			return true;
		});
		using ProtocolPeers peers = new(protocol, clientOptions, WithCookie(protocol, new DtlsServerOptions { ServerCertificateContexts = [context] }, cookieRequired: false));

		TlsAlertDescription? alert = Refusal(peers, peers.Client);

		// The validator, which asked for the response, takes it; the library leaves it to the validator and finds no timestamps in it.
		await Assert.That(alert).IsNull();
		await Assert.That(received?.OcspResponseTimestamps).IsEmpty();
		await Assert.That(received?.ExtensionTimestamps.Count).IsEqualTo(1);
	}

	[Test]
	[Covers("6962-3.3-4")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task OcspEntryOfAnotherCaWithTheSerialNumber_GivesNoTimestamps(TestProtocol protocol)
	{
		using TestStaplingChain chain = new();
		using TestLog log = new();
		using ECDsa otherKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		DateTimeOffset now = DateTimeOffset.UtcNow;
		// A certificate of another CA with the leaf's serial number, whose SingleResponse a response may carry too (RFC 6960, Section 4.2.2.3), with a list of its own.
		using X509Certificate2 other = new CertificateRequest("CN=localhost", otherKey, HashAlgorithmName.SHA256).Create(new X500DistinguishedName("CN=Other CA"), X509SignatureGenerator.CreateForECDsa(otherKey), now.AddMinutes(-1), now.AddDays(1), chain.Leaf.SerialNumberBytes.ToArray());
		TlsCertificateContext context = TestCredentials.Context(chain.Leaf);
		context.UpdateOcspResponseUnchecked(chain.Response(new TestOcspResponse
		{
			SingleExtensions = [new X509Extension(TestLog.OcspExtensionOid, TestLog.ExtensionValue(TestLog.List(log.Sign(chain.Leaf.RawData))), critical: false)],
			OtherResponses = [(other, [new X509Extension(TestLog.OcspExtensionOid, TestLog.ExtensionValue(TestLog.List(log.Sign(other.RawData))), critical: false)])]
		}));
		Certificate leaf = TestCredentials.Decode(chain.Leaf);
		TlsSignedCertificateTimestampContext? received = null;
		DtlsClientOptions clientOptions = TimestampClientOptions(protocol, new Stapling(new TestValidators.Delegating(_ => TestValidators.TrustItself(leaf))), timestamps =>
		{
			received = timestamps;
			return true;
		});
		using ProtocolPeers peers = new(protocol, clientOptions, WithCookie(protocol, new DtlsServerOptions { ServerCertificateContexts = [context] }, cookieRequired: false));

		TlsAlertDescription? alert = Refusal(peers, peers.Client);

		// A path of the leaf alone holds no issuer and the server sent none, so the client names the leaf's SingleResponse by its serial number and the hash of its issuer's name, which the other CA's does not have.
		await Assert.That(alert).IsNull();
		await Assert.That(received?.OcspResponseTimestamps.Single().VerifySignature(log.PublicKey, leaf)).IsTrue();
	}

	[Test]
	[Covers("6962-5.2-C1")]
	[MatrixDataSource]
	public async Task PinOfTheLeafAlone_VerifiesTheEmbeddedTimestampWithTheKeyOfTheIssuersCertificateThatTheServerSent([Matrix(TestProtocol.Tls12, TestProtocol.Tls13)] TestProtocol protocol, [Matrix(false, true)] bool namesake)
	{
		using TestStaplingChain chain = new();
		using TestLog log = new();
		using X509Certificate2 issued = chain.IssueWithEmbeddedTimestamps((tbsCertificate, issuerKey) => TestLog.ExtensionValue(TestLog.List(log.SignPrecertificate(tbsCertificate, issuerKey))));
		// A certificate of the root's name with another key, which did not sign the leaf.
		using ECDsa otherKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		using X509Certificate2 impostor = TestCertificateFactory.Create(chain.Root.SubjectName.Name, new PublicKey(otherKey), chain.Root.SubjectName, X509SignatureGenerator.CreateForECDsa(otherKey));
		TlsCertificateContext context = TestCredentials.Context(issued, [namesake ? impostor : chain.Root]);
		Certificate leaf = TestCredentials.Decode(issued);
		TlsSignedCertificateTimestampContext? received = null;
		DtlsClientOptions clientOptions = TimestampClientOptions(protocol, new TestValidators.Delegating(_ => TestValidators.TrustItself(leaf)), timestamps =>
		{
			received = timestamps;
			return true;
		});
		using ProtocolPeers peers = new(protocol, clientOptions, WithCookie(protocol, new DtlsServerOptions { ServerCertificateContexts = [context] }, cookieRequired: false));

		peers.Handshake();

		// A pin of the leaf alone gives no path to its issuer, so the key of the certificate of the issuer's name that the server sent with it may be the issuer's: the log's signature tells whether it is, which that of the root verifies and that of the other key does not.
		await Assert.That(received?.IssuerKey).IsNull();
		await Assert.That(Hex(received?.IssuerKeys.Single().Encoded.ToArray())).IsEqualTo(Hex(TestCredentials.Decode(namesake ? impostor : chain.Root).PublicKeyInfo.Encoded.ToArray()));
		await Assert.That(received?.VerifyTimestamp(received.EmbeddedTimestamps.Single(), log.PublicKey)).IsEqualTo(!namesake);
	}

	[Test]
	[Covers("6962-3.3-2")]
	[Covers("6962-3.3.1-2")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ListOfTheLongestLength_GoesWhereItFits(TestProtocol protocol)
	{
		DtlsServerOptions serverOptions = WithCookie(protocol, ServerOptions(), cookieRequired: false);
		serverOptions.ServerCertificateContexts![0].UpdateSignedCertificateTimestampList(TestLog.List(TestLog.Padded(TlsCertificateContext.MaxSignedCertificateTimestampListLength - 4)));
		TlsSignedCertificateTimestampContext? received = null;
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.SignedCertificateTimestampValidationCallback = timestamps =>
		{
			received = timestamps;
			return true;
		};
		// The 1.3 Certificate is longer than the 64 KiB of a handshake message that the client takes by default.
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions, new DtlsEngineOptions { MaxHandshakeMessageSize = 128 * 1024 });

		peers.Handshake();

		// The context takes a list of the most that a 1.3 CertificateEntry carries; a 1.2 ServerHello, whose other extensions take room too, leaves it out rather than fail.
		await Assert.That(received?.ExtensionTimestamps.Count).IsEqualTo(protocol.Versions is DtlsProtocols.Dtls12 ? 0 : 1);
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("9846-4.5.1-6")]
	[MatrixDataSource]
	public async Task ListOfAnotherEntry_IsReadAndDropped([Matrix(TestProtocol.Tls13, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix(false, true)] bool decodes)
	{
		using TestStaplingChain chain = new();
		using TestLog log = new();
		TlsCertificateContext context = TestCredentials.Context(chain.Leaf, [chain.Root]);
		context.UpdateSignedCertificateTimestampList(TestLog.List(log.Sign(chain.Leaf.RawData)));
		IReadOnlyList<SignedCertificateTimestamp>? received = null;
		DtlsClientOptions clientOptions = TimestampClientOptions(protocol, TestValidators.TrustAnchor(TestCredentials.Decode(chain.Root)), timestamps =>
		{
			received = timestamps.ExtensionTimestamps;
			return true;
		});
		using ProtocolPeers peers = new(protocol, clientOptions, WithCookie(protocol, new DtlsServerOptions { ServerCertificateContexts = [context] }, cookieRequired: false));
		// The server sends a list for the root too.
		byte[] other = decodes ? TestLog.List(log.Sign(chain.Root.RawData)) : [0, 0];
		peers.Server.Core.OutgoingMessageFilter = (type, body) => type is HandshakeType.Certificate
			? HandshakeEdits.EditEntries13(body, (index, extensions) => index is 1 ? [new Extension(ExtensionType.SignedCertificateTimestamp, other)] : extensions)
			: body;

		TlsAlertDescription? alert = Refusal(peers, peers.Client);

		// The client reads the list of every entry, but the timestamps that count are those of the end-entity certificate (RFC 6962, Section 3.3), the leaf's.
		await Assert.That(alert).IsEqualTo(decodes ? null : TlsAlertDescription.DecodeError);
		if (decodes)
		{
			await Assert.That(received?.Single().VerifySignature(log.PublicKey, TestCredentials.Decode(chain.Leaf))).IsTrue();
		}
	}

	/// <summary>Options of a client of <paramref name="protocol" /> for localhost that validates with <paramref name="validator" /> and checks timestamps with <paramref name="callback" />.</summary>
	private static DtlsClientOptions TimestampClientOptions(TestProtocol protocol, ICertificateValidator validator, TlsSignedCertificateTimestampValidationCallback callback)
	{
		return new DtlsClientOptions { TargetHost = "localhost", CertificateValidator = validator, EnabledProtocols = protocol.Versions, SignedCertificateTimestampValidationCallback = callback };
	}

	/// <summary>Asks for a stapled OCSP response and validates with <paramref name="inner" />, which does not read it, as a validator that takes any response would.</summary>
	private sealed class Stapling(ICertificateValidator inner) : ICertificateValidator
	{
		public bool UsesStapledOcspResponse => true;

		public ValueTask<CertificateValidationResult> ValidateAsync(CertificateValidationContext context, CancellationToken cancellationToken = default)
		{
			return inner.ValidateAsync(context, cancellationToken);
		}
	}

	/// <summary>Returns the result of <see cref="Complete" />, whatever its token, as a validator that cannot stop would.</summary>
	/// <param name="inlineContinuations">Whether <see cref="Complete" /> runs what awaits the result on its own thread, as a task that is not created to run its continuations asynchronously does.</param>
	private sealed class Pending(bool inlineContinuations = false) : ICertificateValidator
	{
		private readonly TaskCompletionSource<CertificateValidationResult> _result = new(inlineContinuations ? TaskCreationOptions.None : TaskCreationOptions.RunContinuationsAsynchronously);
		private readonly TaskCompletionSource _called = new(TaskCreationOptions.RunContinuationsAsynchronously);

		/// <summary>Completes once the validation started.</summary>
		public Task Called => _called.Task;

		public void Complete(CertificateValidationResult result)
		{
			_result.SetResult(result);
		}

		public ValueTask<CertificateValidationResult> ValidateAsync(CertificateValidationContext context, CancellationToken cancellationToken = default)
		{
			_called.TrySetResult();
			return new ValueTask<CertificateValidationResult>(_result.Task);
		}
	}
}
