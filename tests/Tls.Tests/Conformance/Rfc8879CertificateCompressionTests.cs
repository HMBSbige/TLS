using CryptoBase.X509;
using System.Buffers.Binary;
using System.IO.Compression;
using System.Security.Cryptography.X509Certificates;
using Tls.Engine;
using Tls.Protocol;
using static Tls.Tests.Conformance.ConformanceHandshake;
using static Tls.Tests.Conformance.HandshakeEdits;

namespace Tls.Tests.Conformance;

/// <summary>
/// Certificate compression (RFC 8879) of TLS 1.3 and DTLS 1.3: the compress_certificate extension, the CompressedCertificate message and its checks, and its absence from 1.2.
/// </summary>
// The tests without a TestProtocol check CertificateCompression, the same for both protocols, which frame neither the algorithms nor the bytes that they give.
[RunsTls]
[RunsDtls]
public partial class Rfc8879CertificateCompressionTests : DtlsTestBase
{
	private readonly X509Certificate2 _clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();

	[After(Test)]
	public void DisposeClientCertificate()
	{
		_clientCertificate.Dispose();
	}

	[Test]
	[Covers("8879-3-1")]
	[Covers("8879-3-2")]
	[Arguments(TestProtocol.Tls, null, "0400020001")]
	[Arguments(TestProtocol.Tls, new[] { TlsCertificateCompressionAlgorithm.Zlib, TlsCertificateCompressionAlgorithm.Zlib, TlsCertificateCompressionAlgorithm.Brotli }, "0400010002")]
	[Arguments(TestProtocol.Tls12, null, null)]
	[Arguments(TestProtocol.Tls13, new TlsCertificateCompressionAlgorithm[0], null)]
	[Arguments(TestProtocol.Dtls, null, "0400020001")]
	[Arguments(TestProtocol.Dtls, new[] { TlsCertificateCompressionAlgorithm.Zlib, TlsCertificateCompressionAlgorithm.Zlib, TlsCertificateCompressionAlgorithm.Brotli }, "0400010002")]
	[Arguments(TestProtocol.Dtls12, null, null)]
	[Arguments(TestProtocol.Dtls13, new TlsCertificateCompressionAlgorithm[0], null)]
	public async Task ClientHello_OffersEachDecompressionAlgorithmOnce(TestProtocol protocol, TlsCertificateCompressionAlgorithm[]? algorithms, string? expected)
	{
		DtlsClientOptions options = ClientOptions(protocol);
		options.CertificateDecompressionAlgorithms = algorithms?.ToList();

		// 8879-3-2: CertificateCompressionAlgorithms, algorithms<2..2^8-2>, by default brotli(2), then zlib(1).
		// 8879-3-1: only TLS 1.3 and later, so a ClientHello for 1.2 alone leaves it out, as does an empty list.
		await Assert.That(Hex(FirstClientHello(protocol, options).FindExtension(ExtensionType.CompressCertificate))).IsEqualTo(expected);
	}

	[Test]
	[RunsDtls]
	[MatrixDataSource]
	public async Task UnknownAlgorithm_CannotBeConfigured([Matrix] bool decompression)
	{
		DtlsClientOptions clientOptions = ClientOptions();
		DtlsServerOptions serverOptions = ServerOptions();
		// 0 is reserved, and 4 the first value that IANA has not assigned.
		if (decompression)
		{
			clientOptions.CertificateDecompressionAlgorithms = [(TlsCertificateCompressionAlgorithm)4];
			serverOptions.CertificateDecompressionAlgorithms = [0];
		}
		else
		{
			clientOptions.CertificateCompressionAlgorithms = [(TlsCertificateCompressionAlgorithm)4];
			serverOptions.CertificateCompressionAlgorithms = [0];
		}

		await Assert.That(() => DtlsConfiguration.CreateClient(clientOptions)).Throws<ArgumentOutOfRangeException>();
		await Assert.That(() => DtlsConfiguration.CreateServer(serverOptions)).Throws<ArgumentOutOfRangeException>();
	}

	[Test]
	[Covers("8879-4-1")]
	[Covers("8879-4-2")]
	[Covers("8879-4-4")]
	[Covers("8879-5-1")]
	[Arguments(TestProtocol.Tls13, null, null, TlsCertificateCompressionAlgorithm.Brotli)]
	[Arguments(TestProtocol.Tls13, new[] { TlsCertificateCompressionAlgorithm.Zlib }, null, TlsCertificateCompressionAlgorithm.Zlib)]
	[Arguments(TestProtocol.Tls13, null, new[] { TlsCertificateCompressionAlgorithm.Zlib, TlsCertificateCompressionAlgorithm.Brotli }, TlsCertificateCompressionAlgorithm.Zlib)]
	[Arguments(TestProtocol.Tls13, new[] { TlsCertificateCompressionAlgorithm.Brotli }, new[] { TlsCertificateCompressionAlgorithm.Zlib }, null)]
	[Arguments(TestProtocol.Tls13, new TlsCertificateCompressionAlgorithm[0], null, null)]
	[Arguments(TestProtocol.Tls13, null, new TlsCertificateCompressionAlgorithm[0], null)]
	[Arguments(TestProtocol.Dtls13, null, null, TlsCertificateCompressionAlgorithm.Brotli)]
	[Arguments(TestProtocol.Dtls13, new[] { TlsCertificateCompressionAlgorithm.Zlib }, null, TlsCertificateCompressionAlgorithm.Zlib)]
	[Arguments(TestProtocol.Dtls13, null, new[] { TlsCertificateCompressionAlgorithm.Zlib, TlsCertificateCompressionAlgorithm.Brotli }, TlsCertificateCompressionAlgorithm.Zlib)]
	[Arguments(TestProtocol.Dtls13, new[] { TlsCertificateCompressionAlgorithm.Brotli }, new[] { TlsCertificateCompressionAlgorithm.Zlib }, null)]
	[Arguments(TestProtocol.Dtls13, new TlsCertificateCompressionAlgorithm[0], null, null)]
	[Arguments(TestProtocol.Dtls13, null, new TlsCertificateCompressionAlgorithm[0], null)]
#if NET11_0_OR_GREATER
	[Covers("8879-4-6")]
	[Arguments(TestProtocol.Tls13, new[] { TlsCertificateCompressionAlgorithm.Brotli, TlsCertificateCompressionAlgorithm.Zstd }, new[] { TlsCertificateCompressionAlgorithm.Zstd, TlsCertificateCompressionAlgorithm.Brotli }, TlsCertificateCompressionAlgorithm.Zstd)]
	[Arguments(TestProtocol.Dtls13, new[] { TlsCertificateCompressionAlgorithm.Brotli, TlsCertificateCompressionAlgorithm.Zstd }, new[] { TlsCertificateCompressionAlgorithm.Zstd, TlsCertificateCompressionAlgorithm.Brotli }, TlsCertificateCompressionAlgorithm.Zstd)]
	// zstd is not among the server's algorithms unless they name it.
	[Arguments(TestProtocol.Tls13, new[] { TlsCertificateCompressionAlgorithm.Zstd }, null, null)]
	[Arguments(TestProtocol.Dtls13, new[] { TlsCertificateCompressionAlgorithm.Zstd }, null, null)]
#endif
	public async Task Server_CompressesItsCertificateWithTheFirstOfItsAlgorithmsTheClientOffers(TestProtocol protocol, TlsCertificateCompressionAlgorithm[]? clientAlgorithms, TlsCertificateCompressionAlgorithm[]? serverAlgorithms, TlsCertificateCompressionAlgorithm? expected)
	{
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.CertificateDecompressionAlgorithms = clientAlgorithms?.ToList();
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.CertificateCompressionAlgorithms = serverAlgorithms?.ToList();
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		List<(HandshakeType Type, byte[] Body)> sent = RecordMessages(peers.Server);

		peers.Handshake();

		// 8879-4-1, 8879-4-2: the CompressedCertificate replaces the Certificate, with an algorithm of the client's list, and only for a client that offers one that the server has; the transcript takes it as sent, as both Finished messages verified.
		// The message filter sees the Certificate before the server compresses it, so a compressed handshake records both.
		byte[]? compressed = sent.SingleOrDefault(static message => message.Type is HandshakeType.CompressedCertificate).Body;
		await Assert.That(compressed is null ? null : (TlsCertificateCompressionAlgorithm?)BinaryPrimitives.ReadUInt16BigEndian(compressed)).IsEqualTo(expected);
		await Assert.That(sent).Any(static message => message.Type is HandshakeType.Certificate);
		await Assert.That(peers.Client.GetRemoteCertificate()?.Thumbprint).IsEqualTo(Cert.Thumbprint);
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("8879-3-1")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task ServerOf12_IgnoresCompressCertificateEvenMalformed(TestProtocol protocol)
	{
		using ProtocolPeers peers = Peers12(protocol);
		// An empty algorithm list, which 1.3 refuses with decode_error.
		List<Extension>? offered = null;
		peers.Client.Core.OutgoingMessageFilter = EditClientHelloExtensions(extensions => offered = Replace(extensions, new Extension(ExtensionType.CompressCertificate, [0])), protocol.IsStream);
		List<(HandshakeType Type, byte[] Body)> sent = RecordMessages(peers.Server);

		peers.Handshake();

		// 8879-3-1: "if TLS 1.2 [RFC5246] or earlier is negotiated, the peers MUST ignore this extension."
		await Assert.That(offered is not null && offered.Exists(static extension => extension.Type == (ushort)ExtensionType.CompressCertificate)).IsTrue();
		await Assert.That(peers.Client.NegotiatedProtocol).IsEqualTo(protocol);
		await Assert.That(sent).DoesNotContain(static message => message.Type is HandshakeType.CompressedCertificate);
	}

	[Test]
	[Covers("8879-3-1")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task ServerHelloOf12EchoingCompressCertificate_IsIgnored(TestProtocol protocol)
	{
		using ProtocolPeers peers = Peers12(protocol);
		peers.Server.Core.OutgoingMessageFilter = EditServerHelloExtensions(static extensions => [.. extensions, new Extension(ExtensionType.CompressCertificate, [2, 0, 2])]);

		peers.Handshake();

		// 8879-3-1: the client of 1.2 ignores the extension rather than refusing the ServerHello.
		await Assert.That(peers.Client.NegotiatedProtocol).IsEqualTo(protocol);
	}

	[Test]
	[Covers("8879-3-1")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task CompressedCertificateOf12_IsUnexpected(TestProtocol protocol)
	{
		using ProtocolPeers peers = Peers12(protocol);
		int retyped = 0;

		// The server's Certificate arrives as a CompressedCertificate, which 1.2 does not have.
		TlsAlertDescription? alert = Refusal(() => Pump(peers, sent => RetypePlaintext(protocol, sent, HandshakeType.Certificate, HandshakeType.CompressedCertificate, ref retyped)));

		// 8879-3-1: no certificate compression before TLS 1.3 (Section 6 says why), so the message is unexpected (RFC 5246, Section 7.4).
		await Assert.That(retyped).IsEqualTo(1);
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.UnexpectedMessage);
		await Assert.That(peers.Client.Core.IsFaulted).IsTrue();
	}

	[Test]
	[Covers("8879-3-2")]
	[Arguments(TestProtocol.Tls13, new byte[] { 0 })]
	[Arguments(TestProtocol.Tls13, new byte[] { 3, 0, 2, 0 })]
	[Arguments(TestProtocol.Tls13, new byte[] { 2, 0 })]
	[Arguments(TestProtocol.Tls13, new byte[] { 2, 0, 2, 0 })]
	[Arguments(TestProtocol.Dtls13, new byte[] { 0 })]
	[Arguments(TestProtocol.Dtls13, new byte[] { 3, 0, 2, 0 })]
	[Arguments(TestProtocol.Dtls13, new byte[] { 2, 0 })]
	[Arguments(TestProtocol.Dtls13, new byte[] { 2, 0, 2, 0 })]
	public async Task MalformedAlgorithmList_IsRefusedWithDecodeError(TestProtocol protocol, byte[] data)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptions());
		peers.Client.Core.OutgoingMessageFilter = EditClientHelloExtensions(extensions => Replace(extensions, new Extension(ExtensionType.CompressCertificate, data)), protocol.IsStream);

		TlsAlertDescription? alert = Refusal(peers, peers.Server);

		// 8879-3-2: algorithms<2..2^8-2> of uint16 values; an empty list, an odd length or a length that disagrees with the data is malformed.
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.DecodeError);
	}

	[Test]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task CompressCertificateInEncryptedExtensions_IsRefusedWithIllegalParameter(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptions());
		peers.Server.Core.OutgoingMessageFilter = (type, body) => type is HandshakeType.EncryptedExtensions ? EncodeExtensions([.. Extension.ParseList(body.AsSpan(2)), new Extension(ExtensionType.CompressCertificate, [2, 0, 2])]) : body;

		TlsAlertDescription? alert = Refusal(peers, peers.Client);

		// Section 3: "no corresponding response extension is needed", and Section 7.1 registers it for CH and CR only; RFC 9846, Section 4.3 refuses it elsewhere.
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Covers("8879-4-3")]
	[Covers("8879-5-4")]
	[Covers("8879-5-5")]
	[MatrixDataSource]
	public async Task UncompressedLengthThatDisagreesWithTheOutput_IsRefusedWithBadCertificate([Matrix(TestProtocol.Tls13, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix(1, -1)] int change)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptions());
		peers.Server.Core.OutgoingMessageFilter = EditCompressedCertificate(message => message with { UncompressedLength = message.UncompressedLength + change });

		TlsAlertDescription? alert = Refusal(peers, peers.Client);

		// 8879-4-3: "If, after decompression, the specified length does not match the actual length, the party receiving the invalid message MUST abort the connection with the "bad_certificate" alert."
		// 8879-5-4, 8879-5-5: output beyond a shorter length stops at it and aborts the connection.
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.BadCertificate);
	}

	[Test]
	[Covers("8879-4-7")]
	[Covers("8879-5-3")]
	[Arguments(TestProtocol.Tls13, TlsCertificateCompressionAlgorithm.Brotli, "corrupt")]
	[Arguments(TestProtocol.Tls13, TlsCertificateCompressionAlgorithm.Brotli, "truncated")]
	[Arguments(TestProtocol.Tls13, TlsCertificateCompressionAlgorithm.Brotli, "trailing")]
	[Arguments(TestProtocol.Tls13, TlsCertificateCompressionAlgorithm.Zlib, "corrupt")]
	[Arguments(TestProtocol.Tls13, TlsCertificateCompressionAlgorithm.Zlib, "truncated")]
	[Arguments(TestProtocol.Tls13, TlsCertificateCompressionAlgorithm.Zlib, "trailing")]
	[Arguments(TestProtocol.Tls13, TlsCertificateCompressionAlgorithm.Zlib, "trailing, ending in the checksum")]
	[Arguments(TestProtocol.Dtls13, TlsCertificateCompressionAlgorithm.Brotli, "corrupt")]
	[Arguments(TestProtocol.Dtls13, TlsCertificateCompressionAlgorithm.Brotli, "truncated")]
	[Arguments(TestProtocol.Dtls13, TlsCertificateCompressionAlgorithm.Brotli, "trailing")]
	[Arguments(TestProtocol.Dtls13, TlsCertificateCompressionAlgorithm.Zlib, "corrupt")]
	[Arguments(TestProtocol.Dtls13, TlsCertificateCompressionAlgorithm.Zlib, "truncated")]
	[Arguments(TestProtocol.Dtls13, TlsCertificateCompressionAlgorithm.Zlib, "trailing")]
	[Arguments(TestProtocol.Dtls13, TlsCertificateCompressionAlgorithm.Zlib, "trailing, ending in the checksum")]
#if NET11_0_OR_GREATER
	[Arguments(TestProtocol.Tls13, TlsCertificateCompressionAlgorithm.Zstd, "corrupt")]
	[Arguments(TestProtocol.Tls13, TlsCertificateCompressionAlgorithm.Zstd, "truncated")]
	[Arguments(TestProtocol.Tls13, TlsCertificateCompressionAlgorithm.Zstd, "trailing")]
	[Arguments(TestProtocol.Dtls13, TlsCertificateCompressionAlgorithm.Zstd, "corrupt")]
	[Arguments(TestProtocol.Dtls13, TlsCertificateCompressionAlgorithm.Zstd, "truncated")]
	[Arguments(TestProtocol.Dtls13, TlsCertificateCompressionAlgorithm.Zstd, "trailing")]
#endif
	public async Task CompressedCertificateThatDoesNotDecompress_IsRefusedWithBadCertificate(TestProtocol protocol, TlsCertificateCompressionAlgorithm algorithm, string damage)
	{
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.CertificateDecompressionAlgorithms = [algorithm];
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.CertificateCompressionAlgorithms = [algorithm];
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		peers.Server.Core.OutgoingMessageFilter = EditCompressedCertificate(message =>
		{
			byte[] data = message.CompressedCertificate.ToArray();
			byte[] damaged = damage switch
			{
				// Brotli has no checksum, so its stream gets the WBITS that RFC 7932, Section 9.1 leaves invalid, the large-window header; for zlib, the Adler-32 checksum at the end no longer matches, and cut short by it the stream still gives the whole output.
				"corrupt" when algorithm is TlsCertificateCompressionAlgorithm.Brotli => [0x11, .. data[1..]],
#if NET11_0_OR_GREATER
				// A zstd frame has a checksum only when it says so, which those of the library do not, so the frame loses its magic number instead (RFC 8878, Section 3.1.1).
				"corrupt" when algorithm is TlsCertificateCompressionAlgorithm.Zstd => [(byte)(data[0] ^ 0xff), .. data[1..]],
#endif
				"corrupt" => [.. data[..^1], (byte)(data[^1] ^ 0x55)],
				"truncated" => data[..^4],
				// The zlib stream whole, then other bytes, then its Adler-32 checksum once more, so that the data ends as the stream does.
				"trailing, ending in the checksum" => [.. data, 1, 2, 3, .. data[^4..]],
				_ => [.. data, 0]
			};
			return message with { CompressedCertificate = damaged };
		});

		TlsAlertDescription? alert = Refusal(peers, peers.Client);

		// 8879-4-7: "If the received CompressedCertificate message cannot be decompressed, the connection MUST be terminated with the "bad_certificate" alert."
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.BadCertificate);
	}

	[Test]
	[Covers("8879-4-2")]
	[MatrixDataSource]
	public async Task CompressedCertificateWithAnAlgorithmNotOffered_IsRefusedWithIllegalParameter(
		[Matrix(TestProtocol.Tls13, TestProtocol.Dtls13)] TestProtocol protocol,
		[Matrix((ushort)1, (ushort)3, (ushort)0xff01)] ushort algorithm)
	{
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.CertificateDecompressionAlgorithms = [TlsCertificateCompressionAlgorithm.Brotli];
		using ProtocolPeers peers = new(protocol, clientOptions, ServerOptions());
		peers.Server.Core.OutgoingMessageFilter = EditCompressedCertificate(message => message with { Algorithm = algorithm });

		TlsAlertDescription? alert = Refusal(peers, peers.Client);

		// 8879-4-2: "The algorithm MUST be one of the algorithms listed in the peer's compress_certificate extension."
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Covers("8879-4-1")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task CompressedCertificateWithoutAnOffer_IsUnexpected(TestProtocol protocol)
	{
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.CertificateDecompressionAlgorithms = [];
		using ProtocolPeers peers = new(protocol, clientOptions, ServerOptions());
		// The server sees an offer that the client's own settings do not make.
		peers.Client.Core.OutgoingMessageFilter = EditClientHelloExtensions(static extensions => [.. extensions, new Extension(ExtensionType.CompressCertificate, [2, 0, 2])], protocol.IsStream);

		TlsAlertDescription? alert = Refusal(peers, peers.Client);

		// 8879-4-1 permits a compressed certificate only when its recipient advertised support for the algorithm, so a client that did not expects a Certificate.
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.UnexpectedMessage);
	}

	[Test]
	[Covers("8879-5-3")]
	[Covers("8879-5-6")]
	[Covers("8879-5-7")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task UncompressedLengthAboveTheHandshakeMessageLimit_IsRefusedAsWithoutCompression(TestProtocol protocol)
	{
		// A certificate of some 3.6 KB whose many similar names compress to well under a limit of 2048 bytes, which both peers have, and which leaves room for a ClientHello and a ServerHello with an X25519MLKEM768 key share.
		using X509Certificate2 large = TestCertificateFactory.CreateEcdsaSelfSigned("CN=localhost", static names =>
		{
			names.AddDnsName("localhost");
			for (int i = 0; i < 150; ++i)
			{
				names.AddDnsName($"host-{i:D3}.example.com");
			}
		});
		DtlsEngineOptions limited = new() { MaxHandshakeMessageSize = 2048 };

		TlsAlertDescription? compressed = RefusalOfServerWith(protocol, large, null, limited, out List<(HandshakeType Type, byte[] Body)> sent);
		TlsAlertDescription? uncompressed = RefusalOfServerWith(protocol, large, [], limited, out _);
		TlsAlertDescription? unlimited = RefusalOfServerWith(protocol, large, null, null, out _);

		// 8879-5-6, 8879-5-7: the limit is the one without compression, which an uncompressed_length above it fails before decompression.
		// Without compression, the Certificate is refused by its length with illegal_parameter, in DTLS reassembly as in the TLS record layer.
		byte[] message = sent.Single(static message => message.Type is HandshakeType.CompressedCertificate).Body;
		await Assert.That(CompressedCertificateMessage.Parse(message).UncompressedLength).IsGreaterThan(2048);
		await Assert.That(message.Length).IsLessThan(1024);
		await Assert.That(compressed).IsEqualTo(TlsAlertDescription.BadCertificate);
		await Assert.That(uncompressed).IsEqualTo(TlsAlertDescription.IllegalParameter);
		await Assert.That(unlimited).IsNull();
	}

	[Test]
	[Covers("8879-3-2")]
	[Covers("8879-4-1")]
	[Covers("8879-5-1")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ClientCertificate_IsCompressedWhenTheCertificateRequestOffersCompression(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, ClientOptionsWithCertificate(_clientCertificate, protocol), ServerOptionsTrusting(_clientCertificate, required: true));
		List<(HandshakeType Type, byte[] Body)> request = RecordMessages(peers.Server);
		List<(HandshakeType Type, byte[] Body)> answer = RecordMessages(peers.Client);

		peers.Handshake();

		// 8879-4-1: the CertificateRequest offers the server's algorithms, and the client compresses its certificate with the first of its own among them.
		CertificateRequestMessage sentRequest = CertificateRequestMessage.Parse13(request.Single(static message => message.Type is HandshakeType.CertificateRequest).Body);
		await Assert.That(sentRequest.CompressionAlgorithms).IsSequenceEqualTo((ushort[])[2, 1]);
		await Assert.That(BinaryPrimitives.ReadUInt16BigEndian(answer.Single(static message => message.Type is HandshakeType.CompressedCertificate).Body)).IsEqualTo((ushort)TlsCertificateCompressionAlgorithm.Brotli);
		await Assert.That(peers.Server.GetRemoteCertificate()?.Thumbprint).IsEqualTo(_clientCertificate.Thumbprint);
	}

	[Test]
	[Covers("8879-4-1")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task Server_CompressesItsCertificate_AndTakesClientCertificatesUncompressedOnly(TestProtocol protocol)
	{
		DtlsServerOptions serverOptions = ServerOptionsTrusting(_clientCertificate, required: true);
		serverOptions.CertificateDecompressionAlgorithms = [];
		using ProtocolPeers peers = new(protocol, ClientOptionsWithCertificate(_clientCertificate, protocol), serverOptions);
		List<(HandshakeType Type, byte[] Body)> sentByServer = RecordMessages(peers.Server);
		List<(HandshakeType Type, byte[] Body)> sentByClient = RecordMessages(peers.Client);

		peers.Handshake();

		// The server compresses its own certificate for a smaller first flight, yet decompresses nothing that a client, not authenticated yet, sends: its CertificateRequest offers no algorithm, so the client's certificate comes uncompressed (8879-4-1).
		CertificateRequestMessage request = CertificateRequestMessage.Parse13(sentByServer.Single(static message => message.Type is HandshakeType.CertificateRequest).Body);
		await Assert.That(sentByServer).Any(static message => message.Type is HandshakeType.CompressedCertificate);
		await Assert.That(request.CompressionAlgorithms).IsNull();
		await Assert.That(sentByClient).DoesNotContain(static message => message.Type is HandshakeType.CompressedCertificate);
		await Assert.That(peers.Server.GetRemoteCertificate()?.Thumbprint).IsEqualTo(_clientCertificate.Thumbprint);
	}

	[Test]
	[Covers("8879-4-1")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task CompressedClientCertificate_ToAServerThatTakesNone_IsUnexpected(TestProtocol protocol)
	{
		DtlsServerOptions serverOptions = ServerOptionsTrusting(_clientCertificate, required: true);
		serverOptions.CertificateDecompressionAlgorithms = [];
		using ProtocolPeers peers = new(protocol, ClientOptionsWithCertificate(_clientCertificate, protocol), serverOptions);
		// The client sees an offer that the server's own settings do not make, and compresses its certificate.
		peers.Server.Core.OutgoingMessageFilter = static (type, body) =>
		{
			if (type is not HandshakeType.CertificateRequest)
			{
				return body;
			}

			CertificateRequestMessage request = CertificateRequestMessage.Parse13(body);
			return new CertificateRequestMessage
			{
				Context = request.Context,
				SignatureSchemes = request.SignatureSchemes,
				CertificateSignatureSchemes = request.CertificateSignatureSchemes,
				CertificateAuthorities = request.CertificateAuthorities,
				TrustAnchors = request.TrustAnchors,
				CompressionAlgorithms = [(ushort)TlsCertificateCompressionAlgorithm.Brotli]
			}.Encode13();
		};

		TlsAlertDescription? alert = Refusal(peers, peers.Server);

		// 8879-4-1: only an endpoint that offered compression may receive a CompressedCertificate, so a server that takes none expects a Certificate.
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.UnexpectedMessage);
	}

	[Test]
	[Covers("8879-4-1")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task Client_TakesTheServersCertificateCompressed_AndSendsItsOwnUncompressed(TestProtocol protocol)
	{
		DtlsClientOptions clientOptions = ClientOptionsWithCertificate(_clientCertificate, protocol);
		clientOptions.CertificateCompressionAlgorithms = [];
		using ProtocolPeers peers = new(protocol, clientOptions, ServerOptionsTrusting(_clientCertificate, required: true));
		List<(HandshakeType Type, byte[] Body)> sentByServer = RecordMessages(peers.Server);
		List<(HandshakeType Type, byte[] Body)> sentByClient = RecordMessages(peers.Client);

		peers.Handshake();

		// The two directions are separate: the client offers decompression and gets the server's certificate compressed, while it sends its own uncompressed although the CertificateRequest offers algorithms.
		CertificateRequestMessage request = CertificateRequestMessage.Parse13(sentByServer.Single(static message => message.Type is HandshakeType.CertificateRequest).Body);
		await Assert.That(sentByServer).Any(static message => message.Type is HandshakeType.CompressedCertificate);
		await Assert.That(request.CompressionAlgorithms).IsNotNull();
		await Assert.That(sentByClient).DoesNotContain(static message => message.Type is HandshakeType.CompressedCertificate);
		await Assert.That(peers.Server.GetRemoteCertificate()?.Thumbprint).IsEqualTo(_clientCertificate.Thumbprint);
	}

	[Test]
	[Covers("8879-4-1")]
	[Covers("8879-4-2")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task Client_CompressesItsCertificateWithItsOwnFirstChoiceThatTheRequestLists(TestProtocol protocol)
	{
		// Many similar names, so that zlib, which lacks Brotli's dictionary, shortens the certificate too.
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned("CN=client", static names =>
		{
			for (int i = 0; i < 40; ++i)
			{
				names.AddDnsName($"client-{i:D2}.example.com");
			}
		});
		DtlsClientOptions clientOptions = ClientOptionsWithCertificate(clientCertificate, protocol);
		clientOptions.CertificateCompressionAlgorithms = [TlsCertificateCompressionAlgorithm.Zlib, TlsCertificateCompressionAlgorithm.Brotli];
		clientOptions.CertificateDecompressionAlgorithms = [TlsCertificateCompressionAlgorithm.Brotli];
		using ProtocolPeers peers = new(protocol, clientOptions, ServerOptionsTrusting(clientCertificate, required: true));
		List<(HandshakeType Type, byte[] Body)> sentByServer = RecordMessages(peers.Server);
		List<(HandshakeType Type, byte[] Body)> sentByClient = RecordMessages(peers.Client);

		peers.Handshake();

		// The lists may differ: the ClientHello offers Brotli alone, which the server compresses with, and the client compresses its own certificate with zlib, the first of its compression algorithms that the request lists (Brotli, then zlib).
		ClientHello hello = ClientHello.Parse(sentByClient.First(static message => message.Type is HandshakeType.ClientHello).Body, protocol.IsStream);
		await Assert.That(Hex(hello.FindExtension(ExtensionType.CompressCertificate))).IsEqualTo("020002");
		await Assert.That(BinaryPrimitives.ReadUInt16BigEndian(sentByServer.Single(static message => message.Type is HandshakeType.CompressedCertificate).Body)).IsEqualTo((ushort)TlsCertificateCompressionAlgorithm.Brotli);
		await Assert.That(BinaryPrimitives.ReadUInt16BigEndian(sentByClient.Single(static message => message.Type is HandshakeType.CompressedCertificate).Body)).IsEqualTo((ushort)TlsCertificateCompressionAlgorithm.Zlib);
		await Assert.That(peers.Server.GetRemoteCertificate()?.Thumbprint).IsEqualTo(clientCertificate.Thumbprint);
	}

	[Test]
	[Covers("8879-4-1")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task EmptyClientCertificate_GoesUncompressedAsCompressionWouldLengthenIt(TestProtocol protocol)
	{
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.ClientCertificateRequested = true;
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), serverOptions);
		List<(HandshakeType Type, byte[] Body)> answer = RecordMessages(peers.Client);

		peers.Handshake();

		// 8879-4-1: compression is optional, and an empty Certificate only grows by it.
		await Assert.That(answer).DoesNotContain(static message => message.Type is HandshakeType.CompressedCertificate);
		await Assert.That(answer).Any(static message => message.Type is HandshakeType.Certificate);
		await Assert.That(peers.Server.GetRemoteCertificate()).IsNull();
	}

	[Test]
	[Covers("8879-4-1")]
	[Covers("8879-5-1")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task PostHandshakeAuthentication_TakesACompressedCertificateAsTheAnswer(TestProtocol protocol)
	{
		ManualTimeProvider time = new();
		DtlsServerOptions serverOptions = ServerOptionsTrusting(_clientCertificate, required: false);
		// No NewSessionTicket, which in DTLS would wait for an ACK of its own.
		serverOptions.AllowResumption = false;
		using ProtocolPeers peers = new(protocol, ClientOptionsWithCertificate(_clientCertificate, protocol), serverOptions, new DtlsEngineOptions { TimeProvider = time });
		peers.Handshake();
		List<(HandshakeType Type, byte[] Body)> answer = RecordMessages(peers.Client);

		peers.Server.RequestClientCertificate();
		peers.DeliverPending();
		bool resent = false;
		if (peers.Server is DtlsEngine server)
		{
			// The client's ACK waits for its timer, which never fires here, so only the answer can acknowledge the request.
			time.Advance(TimeSpan.FromSeconds(10));
			server.HandleTimeout();
			resent = server.HasPendingOutput;
		}

		// 8879-4-1: the compressed answer replaces the Certificate, extends the request's own transcript, and answers the request as the Certificate would, so in DTLS it is not sent again (RFC 9147, Section 7.1).
		await Assert.That(answer).Any(static message => message.Type is HandshakeType.CompressedCertificate);
		await Assert.That(peers.Server.GetRemoteCertificate()?.Thumbprint).IsEqualTo(_clientCertificate.Thumbprint);
		await Assert.That(resent).IsFalse();
	}

	[Test]
	[Covers("8879-4-1")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task PostHandshakeAuthentication_OfAServerThatTakesNoCompression_OffersNone(TestProtocol protocol)
	{
		DtlsServerOptions serverOptions = ServerOptionsTrusting(_clientCertificate, required: false);
		serverOptions.CertificateDecompressionAlgorithms = [];
		using ProtocolPeers peers = new(protocol, ClientOptionsWithCertificate(_clientCertificate, protocol), serverOptions);
		peers.Handshake();
		List<(HandshakeType Type, byte[] Body)> request = RecordMessages(peers.Server);
		List<(HandshakeType Type, byte[] Body)> answer = RecordMessages(peers.Client);

		peers.Server.RequestClientCertificate();
		peers.DeliverPending();

		// The CertificateRequest after the handshake offers what the server decompresses, here nothing, so the answer comes uncompressed (8879-4-1).
		CertificateRequestMessage sentRequest = CertificateRequestMessage.Parse13(request.Single(static message => message.Type is HandshakeType.CertificateRequest).Body);
		await Assert.That(sentRequest.CompressionAlgorithms).IsNull();
		await Assert.That(answer).DoesNotContain(static message => message.Type is HandshakeType.CompressedCertificate);
		await Assert.That(peers.Server.GetRemoteCertificate()?.Thumbprint).IsEqualTo(_clientCertificate.Thumbprint);
	}

	[Test]
	[Covers("8879-4-4")]
	[Covers("8879-4-5")]
	[Covers("8879-5-2")]
	[Arguments(TlsCertificateCompressionAlgorithm.Brotli)]
	[Arguments(TlsCertificateCompressionAlgorithm.Zlib)]
#if NET11_0_OR_GREATER
	[Covers("8879-4-6")]
	[Arguments(TlsCertificateCompressionAlgorithm.Zstd)]
#endif
	public async Task Compression_RoundTripsAndShrinksRepetitiveData(TlsCertificateCompressionAlgorithm algorithm)
	{
		byte[] certificate = [.. Enumerable.Range(0, 70_000).Select(static i => (byte)(i % 251 / 7))];

		byte[] compressed = CertificateCompression.Compress(algorithm, certificate);
		byte[] message = new CompressedCertificateMessage((ushort)algorithm, certificate.Length, compressed).Encode();
		byte[] restored = CertificateCompression.Decompress(message, [algorithm], 0xffffff);

		// 8879-4-4, 8879-4-5, 8879-4-6, 8879-5-2: zlib (RFC 1950), Brotli (RFC 7932) and Zstandard (RFC 8878) give back exactly what was compressed.
		await Assert.That(compressed.Length).IsLessThan(certificate.Length / 10);
		await Assert.That(restored).IsSequenceEqualTo(certificate);
	}

	[Test]
	[Covers("8879-4-4")]
	public async Task ZlibStreamOfStoredBlocks_IsTaken()
	{
		byte[] certificate = RepetitiveCertificate(97);
		// RFC 1950, Section 2.2: a header without a preset dictionary, the deflate data and the Adler-32 checksum; the deflate data is two stored blocks, the second the last (RFC 1951, Section 3.2.4), as another encoder may write it.
		byte[] stream = [0x78, 0x01, .. StoredBlock(certificate.AsSpan(0, 1000), last: false), .. StoredBlock(certificate.AsSpan(1000), last: true), .. Adler32(certificate)];

		byte[] restored = CertificateCompression.Decompress(ZlibMessage(certificate.Length, stream), [TlsCertificateCompressionAlgorithm.Zlib], 0xffffff);

		await Assert.That(restored).IsSequenceEqualTo(certificate);
	}

	[Test]
	[Covers("8879-4-4")]
	[Covers("8879-4-7")]
	[Arguments("the checksum twice")]
	[Arguments("cut short of the end of the deflate data, ending in the checksum")]
	[Arguments("cut short within the checksum")]
	[Arguments("the checksum of other data")]
	public async Task ZlibDataThatIsNotOneStreamEndingInItsChecksum_IsRefusedWithBadCertificate(string damage)
	{
		byte[] certificate = RepetitiveCertificate(97);
		byte[] stream = CertificateCompression.Compress(TlsCertificateCompressionAlgorithm.Zlib, certificate);
		byte[] data = damage switch
		{
			"the checksum twice" => [.. stream, .. stream[^4..]],
			"cut short of the end of the deflate data, ending in the checksum" => CutShortOfTheLastBlock(certificate),
			"cut short within the checksum" => stream[..^2],
			_ => [.. stream[..^4], .. Adler32([.. certificate[..^1], (byte)(certificate[^1] ^ 1)])]
		};

		AlertException? refusal = await Assert.That(() => CertificateCompression.Decompress(ZlibMessage(certificate.Length, data), [TlsCertificateCompressionAlgorithm.Zlib], 0xffffff)).Throws<AlertException>();

		// 8879-4-4, 8879-4-7: zlib data is one stream of RFC 1950, whose deflate data ends in a last block and whose Adler-32 checksum, of the output, follows it and ends the data (RFC 1950, Section 2.2).
		// Data that goes on after the stream, stops before its end, or whose checksum does not match, cannot be decompressed, whatever its last 4 bytes are, and is bad_certificate.
		await Assert.That(refusal?.Alert).IsEqualTo(TlsAlertDescription.BadCertificate);
	}

	[Test]
	[Covers("8879-4-4")]
	[Covers("8879-4-7")]
	[MatrixDataSource]
	public async Task ZlibStreamAroundTheInputBufferOfTheInflater_IsTakenWhole_AndRefusedDamaged(
		[Matrix(8191, 8192, 8193, 8194, 16385, 16386, 70_000, 200_000)] int streamLength,
		[Matrix("whole", "cut short by a byte", "cut short of the checksum", "one trailing byte", "trailing, ending in the checksum", "a checksum that does not match")] string damage)
	{
		// Stored blocks give the stream the exact length, from just under the 8 KiB that the inflater of .NET 10 reads at a time to past a block of 64 KiB.
		(byte[] content, byte[] stream) = StoredStream(streamLength);

		await AssertZlibDataIsTakenOnlyWhole(content, stream, damage);
	}

	[Test]
	[Covers("8879-4-4")]
	[Covers("8879-4-7")]
	[Arguments("whole")]
	[Arguments("cut short by a byte")]
	[Arguments("cut short halfway")]
	[Arguments("one trailing byte")]
	[Arguments("trailing, ending in the checksum")]
	[Arguments("a checksum that does not match")]
	public async Task ZlibStreamOfTheEncoderLargerThanTheInputBufferOfTheInflater_IsTakenWhole_AndRefusedDamaged(string damage)
	{
		// Bytes that do not compress, so that the stream, of the library's encoder, takes as many reads of the inflater as they do.
		byte[] content = new byte[100_000];
		new Random(8879).NextBytes(content);
		byte[] stream = CertificateCompression.Compress(TlsCertificateCompressionAlgorithm.Zlib, content);

		await Assert.That(stream.Length).IsGreaterThan(content.Length);
		await AssertZlibDataIsTakenOnlyWhole(content, stream, damage);
	}

	/// <summary>
	/// Decompresses <paramref name="stream" />, the zlib stream of <paramref name="content" />, after <paramref name="damage" />, and asserts that it gives <paramref name="content" /> back whole and is refused with bad_certificate otherwise.
	/// </summary>
	private static async Task AssertZlibDataIsTakenOnlyWhole(byte[] content, byte[] stream, string damage)
	{
		byte[] data = damage switch
		{
			"whole" => stream,
			"cut short by a byte" => stream[..^1],
			"cut short of the checksum" => stream[..^4],
			"cut short halfway" => stream[..(stream.Length / 2)],
			"one trailing byte" => [.. stream, 0],
			"trailing, ending in the checksum" => [.. stream, 1, 2, 3, .. stream[^4..]],
			_ => [.. stream[..^1], (byte)(stream[^1] ^ 1)]
		};
		byte[] message = ZlibMessage(content.Length, data);

		if (damage is "whole")
		{
			byte[] restored = CertificateCompression.Decompress(message, [TlsCertificateCompressionAlgorithm.Zlib], 0xffffff);

			// 8879-4-4: one stream of RFC 1950 that ends where the data does decodes to what was compressed, however many reads of its input it takes.
			await Assert.That(restored).IsSequenceEqualTo(content);
		}
		else
		{
			AlertException? refusal = await Assert.That(() => CertificateCompression.Decompress(message, [TlsCertificateCompressionAlgorithm.Zlib], 0xffffff)).Throws<AlertException>();

			// 8879-4-7: data that stops before the end of the stream, goes on after it, or whose checksum does not match cannot be decompressed, wherever its end falls among the reads of the inflater, and is bad_certificate.
			await Assert.That(refusal?.Alert).IsEqualTo(TlsAlertDescription.BadCertificate);
		}
	}

	/// <summary>
	/// Content of pseudo-random bytes and a zlib stream of it exactly <paramref name="length" /> bytes long: the header without a preset dictionary, stored blocks of at most 65,535 bytes, the last of them marked so, and the Adler-32 checksum (RFC 1950, Section 2.2; RFC 1951, Section 3.2.4).
	/// </summary>
	private static (byte[] Content, byte[] Stream) StoredStream(int length)
	{
		// The header and the checksum take 6 bytes, and each block 5 of its own.
		int blocks = 1;
		while (length - 6 - (5 * blocks) > 65_535 * blocks)
		{
			++blocks;
		}

		byte[] content = new byte[length - 6 - (5 * blocks)];
		new Random(length).NextBytes(content);
		List<byte> stream = [0x78, 0x01];
		for (int block = 0; block < blocks; ++block)
		{
			int start = content.Length * block / blocks;
			int end = content.Length * (block + 1) / blocks;
			stream.AddRange(StoredBlock(content.AsSpan(start, end - start), last: block == blocks - 1));
		}

		stream.AddRange(Adler32(content));
		return (content, [.. stream]);
	}

	[Test]
	[Covers("8879-4-5")]
	[Covers("8879-5-3")]
	[Arguments(400, 0x21)]
	[Arguments(65_520, 0x00)]
	[Arguments(70_000, 0x01)]
	public async Task BrotliStream_DeclaresTheSmallestWindowThatHoldsTheCertificate(int length, int windowBits)
	{
		byte[] compressed = CertificateCompression.Compress(TlsCertificateCompressionAlgorithm.Brotli, new byte[length]);

		// RFC 7932, Section 9.1: the window is 2^WBITS - 16 bytes, and the first bits of the stream give WBITS: 0x21 for 10, a single 0 bit for 16 and 0x01 for 17.
		// 8879-5-3: a small window keeps the peer's decoder small.
		await Assert.That(compressed[0] & (windowBits is 0 ? 0x01 : 0x7f)).IsEqualTo(windowBits);
	}

	[Test]
	[Covers("8879-4-5")]
	[Covers("8879-5-3")]
	[Arguments(400, 18)]
	[Arguments(400, 22)]
	[Arguments(400, 24)]
	[Arguments(70_000, 24)]
	public async Task BrotliStreamWithALargerWindowThanItNeeds_DecodesTheSameInASmallerOne(int length, int windowBits)
	{
		byte[] certificate = [.. Enumerable.Range(0, length).Select(static i => (byte)(i * 31 % 253))];
		byte[] compressed = new byte[BrotliEncoder.GetMaxCompressedLength(length)];
		await Assert.That(BrotliEncoder.TryCompress(certificate, compressed, out int written, 11, windowBits)).IsTrue();
		byte[] stream = compressed[..written];
		byte[]? lowered = CertificateCompression.LowerBrotliWindow(stream, length + 1);
		byte[] message = new CompressedCertificateMessage((ushort)TlsCertificateCompressionAlgorithm.Brotli, length, stream).Encode();

		// 8879-5-3: a stream of 18 to 24 bits is decoded in the smallest such window that holds the certificate, 18 bits for these lengths, and gives back the same certificate.
		await Assert.That(lowered is null ? windowBits : 17 + ((lowered[0] >> 1) & 7)).IsEqualTo(18);
		await Assert.That(CertificateCompression.Decompress(message, [TlsCertificateCompressionAlgorithm.Brotli], 0xffffff)).IsSequenceEqualTo(certificate);
	}

	[Test]
	[Covers("8879-5-3")]
	public async Task BrotliStreamDeclaringAHugeMetablock_IsDecodedInAWindowThatHoldsOnlyTheCertificate()
	{
		// RFC 7932, Section 9, bits from the least significant: a 24-bit window (1, then 7 in 3 bits), then a metablock that is not the last (0), declares 2^24 bytes in six nibbles (2 in 2 bits, 24 one bits) and comes uncompressed (1), which has libbrotli allocate its ring buffer for that length before any of it arrives.
		byte[] stream = [0b1100_1111, 0b1111_1111, 0b1111_1111, 0b1111_1111, 1, 2, 3];

		byte[]? lowered = CertificateCompression.LowerBrotliWindow(stream, 401);
		byte[] message = new CompressedCertificateMessage((ushort)TlsCertificateCompressionAlgorithm.Brotli, 400, stream).Encode();

		// 8879-5-3: the window drops to 18 bits, which bounds the ring buffer at 256 KiB instead of 16 MiB, and the stream, which cannot give 400 bytes, is refused with bad_certificate (8879-4-7).
		await Assert.That(lowered).IsNotNull();
		await Assert.That(17 + ((lowered.AsSpan()[0] >> 1) & 7)).IsEqualTo(18);
		await Assert.That(lowered.AsSpan(1).SequenceEqual(stream.AsSpan(1))).IsTrue();
		AlertException? refusal = await Assert.That(() => CertificateCompression.Decompress(message, [TlsCertificateCompressionAlgorithm.Brotli], 0xffffff)).Throws<AlertException>();
		await Assert.That(refusal?.Alert).IsEqualTo(TlsAlertDescription.BadCertificate);
	}

	[Test]
	[Covers("8879-5-3")]
	[Arguments(new byte[] { 0x00 })]
	[Arguments(new byte[] { 0x21 })]
	[Arguments(new byte[] { 0x01 })]
	public async Task BrotliStreamWithAWindowOfAtMost17Bits_IsLeftAsItIs(byte[] stream)
	{
		// RFC 7932, Section 9.1: a single 0 bit declares 16 bits, and the 7-bit codes (1, then 000) 10 to 15 or 17; none needs lowering.
		await Assert.That(CertificateCompression.LowerBrotliWindow(stream, 401)).IsNull();
	}

	[Test]
	[Covers("8879-4-1")]
	public async Task Cache_CompressesACertificateOnce_AndAnotherAnew()
	{
		CertificateCompression.Cache cache = new();
		byte[] first = RepetitiveCertificate(97);
		byte[] second = RepetitiveCertificate(89);

		byte[] one = cache.GetOrCompress(TlsCertificateCompressionAlgorithm.Brotli, first);
		one[^1] ^= 0xff;
		byte[] again = cache.GetOrCompress(TlsCertificateCompressionAlgorithm.Brotli, [.. first]);
		byte[] other = cache.GetOrCompress(TlsCertificateCompressionAlgorithm.Brotli, second);

		// A context's sessions get the same CompressedCertificate for the same Certificate, each a copy of its own, and another Certificate is compressed anew rather than answered with the last one.
		await Assert.That(CertificateCompression.Decompress(again, [TlsCertificateCompressionAlgorithm.Brotli], 0xffffff)).IsSequenceEqualTo(first);
		await Assert.That(CertificateCompression.Decompress(other, [TlsCertificateCompressionAlgorithm.Brotli], 0xffffff)).IsSequenceEqualTo(second);
		await Assert.That(cache.Compressions).IsEqualTo(2);
	}

	[Test]
	[Covers("8879-4-1")]
	public async Task Cache_KeepsEightCertificatesOfEachAlgorithm_ForClientsThatAlternate()
	{
		CertificateCompression.Cache cache = new();
		// A server's Certificate with and without each of its OCSP response, its SignedCertificateTimestampList and the match of trust anchors.
		byte[][] certificates = DistinctCertificates(8);
		List<(TlsCertificateCompressionAlgorithm Algorithm, byte[] Certificate, byte[] Message)> sent = [];

		for (int round = 0; round < 3; ++round)
		{
			foreach (TlsCertificateCompressionAlgorithm algorithm in CertificateCompression.DefaultAlgorithms)
			{
				foreach (byte[] certificate in certificates)
				{
					sent.Add((algorithm, certificate, cache.GetOrCompress(algorithm, certificate)));
				}
			}
		}

		// Clients that ask for each of these or not, by turns: each Certificate is compressed once with each of the two algorithms, and each session gets the message of its own Certificate and algorithm.
		await Assert.That(cache.Compressions).IsEqualTo(16);
		foreach ((TlsCertificateCompressionAlgorithm algorithm, byte[] certificate, byte[] message) in sent)
		{
			await Assert.That(CompressedCertificateMessage.Parse(message).Algorithm).IsEqualTo((ushort)algorithm);
			await Assert.That(CertificateCompression.Decompress(message, [algorithm], 0xffffff)).IsSequenceEqualTo(certificate);
		}
	}

	[Test]
	[Covers("8879-4-1")]
	public async Task Cache_ReplacesTheCertificateUsedLongestAgo()
	{
		CertificateCompression.Cache cache = new();
		int room = CertificateCompression.Cache.EntriesPerAlgorithm;
		byte[][] certificates = DistinctCertificates(room + 1);
		byte[] first = certificates[0];
		byte[] second = certificates[1];
		byte[] last = certificates[room];
		_ = CompressionsAfterEach(cache, certificates[..room]);

		string compressions = CompressionsAfterEach(cache, first, last, first, second);

		// The last Certificate finds the cache full and replaces the second, which was used longest ago, so the first is still there and the second is compressed anew.
		await Assert.That(compressions).IsEqualTo($"{room},{room + 1},{room + 1},{room + 2}");
	}

	[Test]
	[Covers("8879-4-1")]
	public async Task Cache_CompressesTheAnswerToAPostHandshakeRequest_WithoutTakingAnEntry()
	{
		CertificateCompression.Cache cache = new();
		int room = CertificateCompression.Cache.EntriesPerAlgorithm;
		byte[][] certificates = DistinctCertificates(room);
		// The certificate_request_context of a post-handshake CertificateRequest, which the answer echoes, has a byte here.
		byte[] answer = [1, 0x2A, .. certificates[0].AsSpan(1)];
		_ = CompressionsAfterEach(cache, certificates);

		string answers = CompressionsAfterEach(cache, answer, answer);
		_ = CompressionsAfterEach(cache, certificates);

		// Each answer is compressed, and neither takes the place of the Certificates of the handshakes, which fill the cache.
		await Assert.That(answers).IsEqualTo($"{room + 1},{room + 2}");
		await Assert.That(cache.Compressions).IsEqualTo(room + 2);
		byte[] message = cache.GetOrCompress(TlsCertificateCompressionAlgorithm.Brotli, answer);
		await Assert.That(CertificateCompression.Decompress(message, [TlsCertificateCompressionAlgorithm.Brotli], 0xffffff)).IsSequenceEqualTo(answer);
	}

	[Test]
	[Covers("8879-4-1")]
	[Covers("8879-5-1")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ServerCertificateWithEachMixOfWhatItsLeafCarries_RoundTrips_AndIsCompressedOnce(TestProtocol protocol)
	{
		// Many similar names, so that the server compresses the certificate alone too, which would else be about as long compressed.
		using TestStaplingChain chain = new(["localhost", .. Enumerable.Range(0, 20).Select(static index => $"host-{index:D2}.example.com")]);
		using TestLog log = new();
		TrustAnchorId trustAnchorId = TrustAnchorId.Parse("32473.1");
		TlsCertificateContext context = TestCredentials.Context(chain.Leaf, trustAnchorId: trustAnchorId);
		context.UpdateOcspResponseUnchecked(chain.Response());
		context.UpdateSignedCertificateTimestampList(TestLog.List(log.Sign(chain.Leaf.RawData)));
		using TlsConfigurationBase serverConfiguration = ProtocolPeers.CreateServerConfiguration(protocol, new DtlsServerOptions { ServerCertificateContexts = [context] });
		ExtensionType[] all = [ExtensionType.StatusRequest, ExtensionType.SignedCertificateTimestamp, ExtensionType.TrustAnchors];
		ExtensionType[][] mixes = [.. Enumerable.Range(0, 1 << all.Length).Select(bits => (ExtensionType[])[.. all.Where((_, index) => (bits >> index & 1) is 1)])];

		// Clients that each ask for some of these, by turns, twice.
		foreach (ExtensionType[] mix in (ExtensionType[][])[.. mixes, .. mixes])
		{
			DtlsClientOptions clientOptions = ClientOptions(protocol);
			clientOptions.CertificateValidator = chain.Validator(ignoreRevocationUnknown: true, ignoreStapledOcspResponse: !mix.Contains(ExtensionType.StatusRequest));
			clientOptions.SignedCertificateTimestampValidationCallback = mix.Contains(ExtensionType.SignedCertificateTimestamp) ? static _ => true : null;
			clientOptions.RequestedTrustAnchorIds = mix.Contains(ExtensionType.TrustAnchors) ? [trustAnchorId] : null;
			using TlsConfigurationBase clientConfiguration = ProtocolPeers.CreateClientConfiguration(protocol, clientOptions);
			using ProtocolPeers peers = new(protocol, clientConfiguration, serverConfiguration);
			List<(HandshakeType Type, byte[] Body)> sent = RecordMessages(peers.Server);

			peers.Handshake();

			// 8879-5-1: the client reads from the message what it would read from the Certificate, the match of its trust anchor included.
			byte[] certificate = CertificateCompression.Decompress(Single(sent, HandshakeType.CompressedCertificate), CertificateCompression.DefaultAlgorithms, 0xffffff);
			await Assert.That(certificate).IsSequenceEqualTo(Single(sent, HandshakeType.Certificate));
			await Assert.That(ReadEntries13(certificate).Single().Extensions.Select(static extension => (ExtensionType)extension.Type).Order()).IsSequenceEqualTo(mix);
			await Assert.That(peers.Client.Core.MatchesTrustAnchors).IsEqualTo(mix.Contains(ExtensionType.TrustAnchors));
		}

		// Eight messages of one certificate, all of which the cache keeps.
		ContextSettings settings = serverConfiguration.AcquireSettings();
		try
		{
			await Assert.That(settings.CompressedCertificates.Compressions).IsEqualTo(mixes.Length);
		}
		finally
		{
			settings.Release();
		}
	}

	private static byte[][] DistinctCertificates(int count)
	{
		return [.. Enumerable.Range(80, count).Select(RepetitiveCertificate)];
	}

	/// <summary>3000 bytes that repeat every <paramref name="period" /> bytes and start with 0, the empty certificate_request_context of a Certificate in the handshake.</summary>
	private static byte[] RepetitiveCertificate(int period)
	{
		return [.. Enumerable.Range(0, 3000).Select(i => (byte)(i % period))];
	}

	/// <summary>A CompressedCertificate of the zlib data <paramref name="data" />, whose uncompressed_length is <paramref name="length" />.</summary>
	private static byte[] ZlibMessage(int length, byte[] data)
	{
		return new CompressedCertificateMessage((ushort)TlsCertificateCompressionAlgorithm.Zlib, length, data).Encode();
	}

	/// <summary>A stored block of deflate data (RFC 1951, Section 3.2.4), which starts at a byte boundary: BFINAL and BTYPE 00 in its first byte, then LEN and NLEN.</summary>
	private static byte[] StoredBlock(ReadOnlySpan<byte> data, bool last)
	{
		byte[] block = new byte[5 + data.Length];
		block[0] = (byte)(last ? 1 : 0);
		BinaryPrimitives.WriteUInt16LittleEndian(block.AsSpan(1), (ushort)data.Length);
		BinaryPrimitives.WriteUInt16LittleEndian(block.AsSpan(3), (ushort)~data.Length);
		data.CopyTo(block.AsSpan(5));
		return block;
	}

	/// <summary>The Adler-32 checksum of <paramref name="data" /> as a zlib stream ends in it, most significant byte first (RFC 1950, Sections 2.2 and 8.2).</summary>
	private static byte[] Adler32(ReadOnlySpan<byte> data)
	{
		uint a = 1;
		uint b = 0;
		foreach (byte value in data)
		{
			a = (a + value) % 65521;
			b = (b + a) % 65521;
		}

		byte[] checksum = new byte[4];
		BinaryPrimitives.WriteUInt32BigEndian(checksum, b << 16 | a);
		return checksum;
	}

	/// <summary>
	/// Builds a zlib stream of <paramref name="certificate" />, its second byte possibly changed, cut short of its last block: one stored block that is not the last, then the Adler-32 checksum of its output.
	/// The first checksum byte looks like a stored-block header, but the remaining three bytes cannot hold LEN and NLEN (RFC 1951, Section 3.2.4).
	/// The second byte picks a checksum whose first byte has BTYPE 00.
	/// </summary>
	private static byte[] CutShortOfTheLastBlock(byte[] certificate)
	{
		byte[] content = [.. certificate];
		for (int value = 0; value < 256; ++value)
		{
			content[1] = (byte)value;
			byte[] checksum = Adler32(content);
			if ((checksum[0] & 0b110) is 0)
			{
				return [0x78, 0x01, .. StoredBlock(content, last: false), .. checksum];
			}
		}

		throw new InvalidOperationException("No second byte gives a checksum whose first byte has BTYPE 00.");
	}

	/// <summary>Has <paramref name="cache" /> compress each of <paramref name="certificates" /> with Brotli in turn, and gives how many it had compressed after each.</summary>
	private static string CompressionsAfterEach(CertificateCompression.Cache cache, params byte[][] certificates)
	{
		List<int> compressions = [];
		foreach (byte[] certificate in certificates)
		{
			cache.GetOrCompress(TlsCertificateCompressionAlgorithm.Brotli, certificate);
			compressions.Add(cache.Compressions);
		}

		return string.Join(",", compressions);
	}

	/// <summary>Completes or fails a handshake of <paramref name="protocol" /> whose server sends <paramref name="certificate" />; returns the client's alert, or null.</summary>
	private TlsAlertDescription? RefusalOfServerWith(TestProtocol protocol, X509Certificate2 certificate, List<TlsCertificateCompressionAlgorithm>? clientAlgorithms, DtlsEngineOptions? engineOptions, out List<(HandshakeType Type, byte[] Body)> sent)
	{
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.CertificateDecompressionAlgorithms = clientAlgorithms;
		clientOptions.CertificateValidator = Trusting(certificate);
		using ProtocolPeers peers = new(protocol, clientOptions, new DtlsServerOptions { ServerCertificateContexts = [TestCredentials.Context(certificate)] }, engineOptions);
		sent = RecordMessages(peers.Server);
		return Refusal(peers, peers.Client);
	}

	[Test]
	[Covers("8879-4-3")]
	[Covers("8879-4-4")]
	[Covers("8879-4-5")]
	[Arguments(TestProtocol.Tls13, TlsCertificateCompressionAlgorithm.Brotli)]
	[Arguments(TestProtocol.Tls13, TlsCertificateCompressionAlgorithm.Zlib)]
	[Arguments(TestProtocol.Dtls13, TlsCertificateCompressionAlgorithm.Brotli)]
	[Arguments(TestProtocol.Dtls13, TlsCertificateCompressionAlgorithm.Zlib)]
#if NET11_0_OR_GREATER
	[Covers("8879-4-6")]
	[Arguments(TestProtocol.Tls13, TlsCertificateCompressionAlgorithm.Zstd)]
	[Arguments(TestProtocol.Dtls13, TlsCertificateCompressionAlgorithm.Zstd)]
#endif
	public async Task UncompressedLength_IsThatOfTheCertificateWithoutItsHandshakeHeader(TestProtocol protocol, TlsCertificateCompressionAlgorithm algorithm)
	{
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.CertificateDecompressionAlgorithms = [algorithm];
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.CertificateCompressionAlgorithms = [algorithm];
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		List<(HandshakeType Type, byte[] Body)> sent = RecordMessages(peers.Server);

		peers.Handshake();
		byte[] certificate = sent.Single(static message => message.Type is HandshakeType.Certificate).Body;
		CompressedCertificateMessage compressed = CompressedCertificateMessage.Parse(sent.Single(static message => message.Type is HandshakeType.CompressedCertificate).Body);
		// The platform's decoders decompress here, not the library's.
		byte[] output = new byte[certificate.Length + 4];
		int written;
		if (algorithm is TlsCertificateCompressionAlgorithm.Brotli)
		{
			await Assert.That(BrotliDecoder.TryDecompress(compressed.CompressedCertificate.Span, output, out written)).IsTrue();
		}
#if NET11_0_OR_GREATER
		else if (algorithm is TlsCertificateCompressionAlgorithm.Zstd)
		{
			await Assert.That(ZstandardDecoder.TryDecompress(compressed.CompressedCertificate.Span, output, out written)).IsTrue();
		}
#endif
		else
		{
			using ZLibStream zlib = new(new MemoryStream(compressed.CompressedCertificate.ToArray()), CompressionMode.Decompress);
			written = zlib.ReadAtLeast(output, output.Length, throwOnEndOfStream: false);
		}

		// Erratum 8753 (Verified) to 8879-4-3 to 8879-4-5: uncompressed_length is "the length of the encoded Certificate structure, without a four-byte handshake header", which is also what is compressed.
		await Assert.That(compressed.UncompressedLength).IsEqualTo(certificate.Length);
		await Assert.That(output.AsMemory(0, written)).IsSequenceEqualTo(certificate);
	}

	[Test]
	[Covers("8879-5-1")]
	[MatrixDataSource]
	public async Task ServerCertificate_IsProcessedTheSameCompressedOrNot(
		[Matrix(TestProtocol.Tls13, TestProtocol.Dtls13)] TestProtocol protocol,
		[Matrix("none", "entry extension", "request context", "trailing byte", "malformed certificate", "untrusted certificate")] string change)
	{
		using X509Certificate2 untrusted = TestCertificateFactory.CreateEcdsaSelfSigned();
		Func<byte[], byte[]> edit = change switch
		{
			"none" => static body => body,
			"entry extension" => static body => [.. body[..^2], 0, 4, 0x6A, 0x6A, 0, 0],
			"request context" => static body => [1, 7, .. body[1..]],
			"trailing byte" => static body => [.. body, 0],
			// A SEQUENCE of 512 zero bytes, long enough that the server compresses it, which a shorter Certificate would only lengthen.
			"malformed certificate" => static _ => CertificateMessage.Encode13([], [[0x30, 0x82, 0x02, 0x00, .. new byte[512]]]),
			_ => _ => CertificateMessage.Encode13([], [untrusted.RawData])
		};

		(TlsAlertDescription? Alert, bool Compressed, string? Thumbprint) compressed = RunWithServerCertificate(protocol, compress: true, edit);
		(TlsAlertDescription? Alert, bool Compressed, string? Thumbprint) uncompressed = RunWithServerCertificate(protocol, compress: false, edit);

		// 8879-5-1: "After decompression, the Certificate message MUST be processed as if it were encoded without being compressed": the same Certificate gives the same alert, or the same validated certificate, either way.
		await Assert.That(compressed.Compressed).IsTrue();
		await Assert.That(uncompressed.Compressed).IsFalse();
		await Assert.That(compressed.Alert).IsEqualTo(uncompressed.Alert);
		await Assert.That(compressed.Thumbprint).IsEqualTo(uncompressed.Thumbprint);
		await Assert.That(compressed.Alert is null).IsEqualTo(change is "none");
		// Of the changes, only a certificate with another key gets as far as the server's signature, which does not prove it.
		await Assert.That(compressed.Alert is TlsAlertDescription.DecryptError).IsEqualTo(change is "untrusted certificate");
		await Assert.That(compressed.Thumbprint).IsEqualTo(change is "none" ? Cert.Thumbprint : null);
	}

	/// <summary>
	/// Runs a handshake of <paramref name="protocol" /> whose server Certificate <paramref name="edit" /> rewrites, before the server compresses it when <paramref name="compress" />.
	/// </summary>
	/// <returns>The alert the client refuses it with, whether the server sent a CompressedCertificate, and the certificate the server authenticated with.</returns>
	private (TlsAlertDescription? Alert, bool Compressed, string? Thumbprint) RunWithServerCertificate(TestProtocol protocol, bool compress, Func<byte[], byte[]> edit)
	{
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.CertificateDecompressionAlgorithms = compress ? null : [];
		using ProtocolPeers peers = new(protocol, clientOptions, ServerOptions());
		bool compressed = false;
		peers.Server.Core.OutgoingMessageFilter = (type, body) =>
		{
			compressed |= type is HandshakeType.CompressedCertificate;
			return type is HandshakeType.Certificate ? edit(body) : body;
		};

		TlsAlertDescription? alert = Refusal(peers, peers.Client);
		return (alert, compressed, peers.Client.GetRemoteCertificate()?.Thumbprint);
	}

	/// <summary>A client of <paramref name="protocol" /> that enables 1.3 as well, and so offers compress_certificate, and a server of 1.2 alone.</summary>
	private ProtocolPeers Peers12(TestProtocol protocol)
	{
		return new ProtocolPeers(protocol, ClientOptions(protocol.WithVersions(DtlsProtocols.Dtls12 | DtlsProtocols.Dtls13)), ServerOptions(protocol.Versions));
	}

	private static Func<HandshakeType, byte[], byte[]> EditCompressedCertificate(Func<CompressedCertificateMessage, CompressedCertificateMessage> edit)
	{
		return (type, body) => type is HandshakeType.CompressedCertificate ? edit(CompressedCertificateMessage.Parse(body)).Encode() : body;
	}

	/// <summary>Runs a handshake in memory, rewriting what the server sends, each datagram in DTLS or the bytes of each flight in TLS, with <paramref name="edit" />.</summary>
	private static void Pump(ProtocolPeers peers, Func<byte[], byte[]> edit)
	{
		List<byte[]> flight = peers.Start();
		for (int round = 0; round < 16 && !(peers.Client.IsHandshakeComplete && peers.Server.IsHandshakeComplete); ++round)
		{
			flight = peers.DeliverTo(peers.Client, [.. peers.DeliverTo(peers.Server, flight).Select(edit)]);
		}
	}

	/// <summary>
	/// Changes the type of the unprotected handshake messages of type <paramref name="from" /> in what a peer of <paramref name="protocol" /> sent, in their handshake headers, and counts them in <paramref name="retyped" />.
	/// </summary>
	/// <remarks>
	/// The unprotected messages are those in DTLS records of epoch 0 (RFC 6347, Section 4.1), with headers of 13 and 12 bytes, or those in TLS records before the first ChangeCipherSpec (RFC 5246, Section 6.2), with headers of 5 and 4 bytes; each message must come whole in its record.
	/// </remarks>
	private static byte[] RetypePlaintext(TestProtocol protocol, byte[] sent, HandshakeType from, HandshakeType to, ref int retyped)
	{
		(int recordHeader, int messageHeader) = protocol.IsStream ? (5, 4) : (13, 12);
		byte[] edited = (byte[])sent.Clone();
		for (int offset = 0; edited.Length - offset >= recordHeader;)
		{
			int fragment = offset + recordHeader;
			int end = fragment + BinaryPrimitives.ReadUInt16BigEndian(edited.AsSpan(fragment - 2));
			// change_cipher_spec(20), handshake(22).
			if (protocol.IsStream && edited[offset] is 20)
			{
				break;
			}

			if (edited[offset] is 22 && (protocol.IsStream || BinaryPrimitives.ReadUInt16BigEndian(edited.AsSpan(offset + 3)) is 0))
			{
				while (fragment < end)
				{
					if (edited[fragment] == (byte)from)
					{
						edited[fragment] = (byte)to;
						++retyped;
					}

					// The length of the message, in DTLS the fragment_length that ends its header.
					int length = edited[fragment + messageHeader - 3] << 16 | edited[fragment + messageHeader - 2] << 8 | edited[fragment + messageHeader - 1];
					fragment += messageHeader + length;
				}
			}

			offset = end;
		}

		return edited;
	}
}
