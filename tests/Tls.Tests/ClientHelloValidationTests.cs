using System.Buffers.Binary;
using System.Net;
using System.Net.Security;
using Tls.Protocol;
using Tls.Records;
using Tls.Tests.Conformance;

namespace Tls.Tests;

/// <summary>ClientHellos whose fields or extensions do not belong together (RFC 9846, Sections 4.3 and 9.2), over TLS and DTLS.</summary>
public class ClientHelloValidationTests : DtlsTestBase
{
	[Test]
	[Covers("9846-4.3.3-3")]
	[Covers("9846-4.3.9-3")]
	[Covers("9846-6.2-4")]
	[Covers("9846-9.2-10")]
	[Covers("9846-9.2-14")]
	[Covers("9846-9.2-17")]
	[MatrixDataSource]
	public async Task ClientHelloMissingAnExtension_IsRefusedWithMissingExtension(
		[Matrix(TestProtocol.Tls13, TestProtocol.Dtls13)] TestProtocol protocol,
		[Matrix("key_share", "supported_groups", "supported_groups and key_share", "signature_algorithms", "psk_key_exchange_modes")] string missing)
	{
		bool psk = missing is "psk_key_exchange_modes";
		byte[] sent = EditClientHello(protocol, psk, missing switch
		{
			"key_share" => static extensions => HandshakeEdits.Without(extensions, ExtensionType.KeyShare),
			"supported_groups" => static extensions => HandshakeEdits.Without(extensions, ExtensionType.SupportedGroups),
			"supported_groups and key_share" => static extensions => HandshakeEdits.Without(HandshakeEdits.Without(extensions, ExtensionType.SupportedGroups), ExtensionType.KeyShare),
			"signature_algorithms" => static extensions => HandshakeEdits.Without(extensions, ExtensionType.SignatureAlgorithms),
			"psk_key_exchange_modes" => static extensions => HandshakeEdits.Without(extensions, ExtensionType.PskKeyExchangeModes),
			_ => throw new ArgumentOutOfRangeException(nameof(missing))
		});

		await Assert.That(Refusal(protocol, sent, psk)).IsEqualTo(TlsAlertDescription.MissingExtension);
	}

	[Test]
	[Covers("9846-4.3-9")]
	[Covers("9846-4.3.11-20")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task PreSharedKeyBeforeAnotherExtension_IsRefusedWithIllegalParameter(TestProtocol protocol)
	{
		// RFC 9846, Section 4.3.11: whichever key exchange modes the client offers.
		byte[] sent = EditClientHello(protocol, psk: true, static extensions => [extensions[^1], .. extensions.Take(extensions.Count - 1)]);

		await Assert.That(Refusal(protocol, sent, psk: true)).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Covers("6066-11.1-2")]
	[MatrixDataSource]
	public async Task ServerNameThatNoHostHas_IsRefusedWithIllegalParameter([Matrix(TestProtocol.Tls13, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix] bool tooLong)
	{
		// No DNS name exceeds 255 bytes (RFC 1035, Section 2.3.4), and a host_name is printable ASCII, with A-labels for U-labels (RFC 6066, Section 3); the syntax of the extension takes either all the same, so the name is wrong rather than the encoding.
		string name = tooLong ? new string('a', 256) : "local host";
		byte[] sent = EditClientHello(protocol, psk: false, extensions => HandshakeEdits.Replace(extensions, new Extension(ExtensionType.ServerName, ExtensionCodec.WriteServerName(name))));

		await Assert.That(Refusal(protocol, sent, psk: false)).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Covers("7925-18-4")]
	[Covers("8996-5-5")]
	[Covers("8996-6-3")]
	[Covers("9147-5.3-1")]
	[Covers("9325-3.1.2-1")]
	[Covers("9846-4.2.2-7")]
	[Covers("9846-6.2-5")]
	[Covers("9846-E.5-4")]
	[Covers("9846-E.5-9")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ClientHelloOf13WithAnotherLegacyVersion_IsRefusedWithProtocolVersion(TestProtocol protocol)
	{
		// RFC 9846, Section 4.2.2: legacy_version is TLS 1.2, or DTLS 1.2 (RFC 9147, Section 5.3), whatever supported_versions offers; here the version before it, TLS 1.1 or DTLS 1.0, in a ClientHello that offers 1.3.
		byte[] sent = EditClientHello(protocol, psk: false, hello => hello.LegacyVersion = protocol.IsStream ? (ushort)0x0302 : ProtocolVersion.Dtls10);

		await Assert.That(Refusal(protocol, sent, psk: false)).IsEqualTo(TlsAlertDescription.ProtocolVersion);
	}

	[Test]
	[Covers("6066-3-2")]
	[Covers("6066-11.1-2")]
	[Covers("9846-4.3-2")]
	[Covers("9846-6-9")]
	[MatrixDataSource]
	public async Task ClientHelloExtensionOfTheWrongLength_IsRefusedWithDecodeError(
		[Matrix(TestProtocol.Tls13, TestProtocol.Dtls13)] TestProtocol protocol,
		[Matrix("post_handshake_auth with data", "empty psk_key_exchange_modes", "empty server_name list", "empty host_name", "empty certificate_authorities", "empty DistinguishedName")] string change)
	{
		// RFC 9846, Section 4.3: post_handshake_auth is empty (Section 4.3.6), ke_modes<1..255> (Section 4.3.9), server_name_list<1..2^16-1> and HostName<1..2^16-1> (RFC 6066, Section 3), authorities<3..2^16-1> and DistinguishedName<1..2^16-1> (Section 4.3.4).
		Func<List<Extension>, List<Extension>> edit = change switch
		{
			"post_handshake_auth with data" => static extensions => [.. extensions, new Extension(ExtensionType.PostHandshakeAuth, [0])],
			"empty psk_key_exchange_modes" => static extensions => HandshakeEdits.Replace(extensions, new Extension(ExtensionType.PskKeyExchangeModes, [0])),
			"empty certificate_authorities" => static extensions => [.. extensions, new Extension(ExtensionType.CertificateAuthorities, [0, 0])],
			"empty DistinguishedName" => static extensions => [.. extensions, new Extension(ExtensionType.CertificateAuthorities, [0, 2, 0, 0])],
			"empty host_name" => static extensions => HandshakeEdits.Replace(extensions, new Extension(ExtensionType.ServerName, [0, 3, 0, 0, 0])),
			_ => static extensions => HandshakeEdits.Replace(extensions, new Extension(ExtensionType.ServerName, [0, 0]))
		};
		bool psk = change is "empty psk_key_exchange_modes";
		byte[] sent = EditClientHello(protocol, psk, edit);

		await Assert.That(Refusal(protocol, sent, psk)).IsEqualTo(TlsAlertDescription.DecodeError);
	}

	[Test]
	[Covers("9846-4.3-2")]
	[Covers("9846-6-9")]
	[MatrixDataSource]
	public async Task MalformedAlgorithmList_IsRefusedWithDecodeError_BeforeAnythingElse(
		[Matrix(TestProtocol.Tls12, TestProtocol.Tls13, TestProtocol.Dtls12, TestProtocol.Dtls13)] TestProtocol protocol,
		[Matrix("resumption", "external PSK")] string authentication,
		[Matrix("empty signature_algorithms", "odd signature_algorithms_cert", "trailing data in supported_groups")] string list)
	{
		// The server signs in neither handshake, and agrees on a group in neither of 1.2, so one that read a list only where it chooses by it would miss the malformed ones here.
		bool psk = authentication is "external PSK";
		TlsCipherSuite? suite = psk && protocol.Versions is DtlsProtocols.Dtls12 ? TlsCipherSuite.TLS_PSK_WITH_AES_128_GCM_SHA256 : null;
		DtlsServerOptions serverOptions = psk ? PskServerOptions(suite) : ServerOptions();
		int asked = 0;
		if (psk)
		{
			serverOptions.PskKeyResolver = (_, _) =>
			{
				++asked;
				return ValueTask.FromResult<ReadOnlyMemory<byte>?>(PskKey);
			};
		}

		using ProtocolEndpoints endpoints = new(protocol, psk ? PskClientOptions(protocol, suite) : ClientOptions(protocol), serverOptions);
		endpoints.Connect().Dispose();
		using (ProtocolPeers intact = endpoints.Connect())
		{
			// With intact lists the server does resume, or ask for the key.
			await Assert.That((intact.Server.IsResumed, asked is not 0)).IsEqualTo((!psk, psk));
		}

		asked = 0;
		(ExtensionType type, byte[] data) = list switch
		{
			"empty signature_algorithms" => (ExtensionType.SignatureAlgorithms, (byte[])[0, 0]),
			"odd signature_algorithms_cert" => (ExtensionType.SignatureAlgorithmsCert, [0, 3, 4, 3, 8]),
			_ => (ExtensionType.SupportedGroups, [0, 2, 0, 23, 0])
		};
		using ProtocolPeers peers = endpoints.CreatePeers();
		peers.Client.Core.OutgoingMessageFilter = ConformanceHandshake.EditClientHelloExtensions(extensions => HandshakeEdits.Insert(HandshakeEdits.Without(extensions, type), new Extension(type, data)), protocol.IsStream);

		TlsAlertDescription? alert = ConformanceHandshake.Refusal(peers, peers.Server);

		await Assert.That(alert).IsEqualTo(TlsAlertDescription.DecodeError);
		await Assert.That(asked).IsEqualTo(0);
	}

	[Test]
	[Covers("9846-6-9")]
	[MatrixDataSource]
	public async Task PreSharedKeyWithAnEmptyList_IsRefusedWithDecodeError([Matrix(TestProtocol.Tls13, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix("identities", "binders")] string list)
	{
		// RFC 9846, Section 4.3.11: identities<7..2^16-1> and binders<33..2^16-1>, so an empty list is out of range, not a count of binders that does not match the identities.
		// The server takes the P-256 share without a HelloRetryRequest, so it reads pre_shared_key at once.
		byte[] sent = EditClientHello(protocol, psk: true, extensions =>
		{
			ReadOnlySpan<byte> data = extensions[^1].Data;
			int binders = 2 + BinaryPrimitives.ReadUInt16BigEndian(data);
			byte[] edited = list is "identities" ? [0, 0, .. data.Slice(binders)] : [.. data.Slice(0, binders), 0, 0];
			return HandshakeEdits.Replace(extensions, new Extension(ExtensionType.PreSharedKey, edited));
		});
		DtlsServerOptions options = WithoutCookie(protocol, PskServerOptions());
		options.KeyExchangeGroups = [TlsKeyExchangeGroup.Secp256r1];
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), options);

		TlsAlertDescription? alert = ConformanceHandshake.Refusal(() => peers.DeliverTo(peers.Server, [sent]));

		await Assert.That(alert).IsEqualTo(TlsAlertDescription.DecodeError);
	}

	[Test]
	[Covers("9846-4.3.8-11")]
	[Covers("9846-6-10")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task KeyShareForAGroupNotInSupportedGroups_IsRefusedWithIllegalParameter(TestProtocol protocol)
	{
		// RFC 9846, Section 4.3.8: the client's P-256 share, with only P-384 left in supported_groups.
		byte[] sent = EditClientHello(protocol, psk: false, static extensions => [.. HandshakeEdits.Without(extensions, ExtensionType.SupportedGroups), new Extension(ExtensionType.SupportedGroups, [0x00, 0x02, 0x00, 0x18])]);

		await Assert.That(Refusal(protocol, sent, psk: false)).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[CoversIndirectly("5246-7.4.1.2-7")]
	[Covers("5246-7.4.1.2-8")]
	[Covers("7925-8-1")]
	[Covers("8422-4-2")]
	[Covers("8422-5.1.2-4")]
	[Covers("9325-3.3-1")]
	[Covers("9846-4.2.2-17")]
	[MatrixDataSource]
	public async Task ClientHelloOf12WithoutNullCompressionOrUncompressedPoints_IsRefusedWithIllegalParameter(
		[Matrix(TestProtocol.Tls12, TestProtocol.Dtls12)] TestProtocol protocol,
		[Matrix("DEFLATE alone", "compressed points alone", "x25519 alone with compressed points")] string offer)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptions());

		// The ClientHello, with the cookie in DTLS, offers only DEFLATE (RFC 5246, Section 7.4.1.2), or only compressed points, which RFC 8422, Section 5.1.2 refuses also of a client that lists x25519 alone, one of the curves defined there.
		Extension compressedPoints = new(ExtensionType.EcPointFormats, [1, 1]);
		byte[] sent = ClientHelloOf12(peers, offer switch
		{
			"DEFLATE alone" => static hello => hello.CompressionMethods = [1],
			"compressed points alone" => hello => hello.Extensions = HandshakeEdits.Replace(hello.Extensions, compressedPoints),
			_ => hello => hello.Extensions = HandshakeEdits.Replace(HandshakeEdits.Replace(hello.Extensions, new Extension(ExtensionType.SupportedGroups, [0x00, 0x02, 0x00, 0x1D])), compressedPoints)
		});
		TlsAlertDescription? alert = ConformanceHandshake.Refusal(() => peers.DeliverTo(peers.Server, [sent]));

		await Assert.That(alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Covers("8422-5.1-6")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task ClientHelloOf12WithoutUncompressedPointsOrSupportedGroups_GetsNoEcdheSuite(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptions());

		// Compressed points alone and no supported_groups, from which the server would otherwise take secp256r1.
		byte[] sent = ClientHelloOf12(peers, static hello => hello.Extensions = WithCompressedPointsOnly(hello.Extensions));
		TlsAlertDescription? alert = ConformanceHandshake.Refusal(() => peers.DeliverTo(peers.Server, [sent]));

		// RFC 8422, Section 5.1: the client cannot parse the uncompressed point an ECDHE exchange needs, and it offers no other suite.
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.HandshakeFailure);
	}

	[Test]
	[Covers("8422-5.1-4")]
	[Covers("8422-5.1-6")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task PskClientHelloOf12WithoutUncompressedPointsOrSupportedGroups_GetsThePskSuiteWithoutEcdhe(TestProtocol protocol)
	{
		List<TlsCipherSuite> suites = [TlsCipherSuite.TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256, TlsCipherSuite.TLS_PSK_WITH_AES_128_GCM_SHA256];
		DtlsClientOptions clientOptions = PskClientOptions(protocol);
		clientOptions.CipherSuites = suites;
		DtlsServerOptions serverOptions = PskServerOptions();
		serverOptions.CipherSuites = suites;
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);

		byte[] sent = ClientHelloOf12(peers, static hello => hello.Extensions = WithCompressedPointsOnly(hello.Extensions));
		List<byte[]> answer = peers.DeliverTo(peers.Server, [sent]);

		// RFC 8422, Section 5.1: no ECC suite for a client that cannot parse the points, so the suite without ECDHE, ranked last otherwise, wins.
		await Assert.That((TlsCipherSuite?)ConformanceHandshake.ReadServerHello(protocol, answer[0])?.CipherSuite).IsEqualTo(TlsCipherSuite.TLS_PSK_WITH_AES_128_GCM_SHA256);
		await Assert.That(peers.Server.Core.KeyExchangeGroup).IsNull();
	}

	[Test]
	[Covers("5246-7.4.1.2-3")]
	[Covers("7507-3-1")]
	[Covers("9846-4.2.2-13")]
	[Arguments(TestProtocol.Tls12, DtlsProtocols.Dtls12 | DtlsProtocols.Dtls13, false, TlsAlertDescription.InappropriateFallback)]
	[Arguments(TestProtocol.Tls12, DtlsProtocols.Dtls12 | DtlsProtocols.Dtls13, true, TlsAlertDescription.InappropriateFallback)]
	[Arguments(TestProtocol.Tls12, DtlsProtocols.Dtls12, false, null)]
	[Arguments(TestProtocol.Dtls12, DtlsProtocols.Dtls12 | DtlsProtocols.Dtls13, false, TlsAlertDescription.InappropriateFallback)]
	[Arguments(TestProtocol.Dtls12, DtlsProtocols.Dtls12 | DtlsProtocols.Dtls13, true, TlsAlertDescription.InappropriateFallback)]
	[Arguments(TestProtocol.Dtls12, DtlsProtocols.Dtls12, false, null)]
	public async Task FallbackScsv_IsRefusedByAServerWithAHigherVersion(TestProtocol protocol, DtlsProtocols serverProtocols, bool withoutExtendedMasterSecret, TlsAlertDescription? expected)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptions(serverProtocols));

		// A 1.2 ClientHello with TLS_FALLBACK_SCSV, as a client sends when it retries after a failed 1.3 attempt; without extended_master_secret, which the server refuses with handshake_failure when it is no fallback.
		byte[] sent = ClientHelloOf12(peers, hello =>
		{
			hello.CipherSuites = [.. hello.CipherSuites, 0x5600];
			if (withoutExtendedMasterSecret)
			{
				hello.Extensions = HandshakeEdits.Without(hello.Extensions, ExtensionType.ExtendedMasterSecret);
			}
		});
		TlsAlertDescription? alert = ConformanceHandshake.Refusal(() => peers.DeliverTo(peers.Server, [sent]));

		// RFC 7507, Section 3: only protocol_version comes before inappropriate_fallback.
		await Assert.That(alert).IsEqualTo(expected);
	}

	[Test]
	[Covers("9846-4.3.11-7")]
	[Covers("9846-9.1-7")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task PskKeOnlyOfferWithAKeyShare_FallsBackToTheCertificateForAnUnknownIdentity(TestProtocol protocol)
	{
		// The client offers its PSK only with psk_ke, and a P-256 key share for a certificate handshake.
		byte[] sent = EditClientHello(protocol, psk: true, static extensions => HandshakeEdits.Replace(extensions, new Extension(ExtensionType.PskKeyExchangeModes, [1, 0])));
		DtlsServerOptions options = WithoutCookie(protocol, ServerOptions());
		options.AllowPskWithoutForwardSecrecy = true;
		// The server knows no identity, so it rejects the PSK when it asks for it.
		options.PskKeyResolver = static (_, _) => ValueTask.FromResult<ReadOnlyMemory<byte>?>(null);
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), options);
		List<byte[]> answer = [];

		TlsAlertDescription? alert = ConformanceHandshake.Refusal(() => answer = peers.DeliverTo(peers.Server, [sent]));

		// RFC 9846, Section 4.3.11: without an acceptable PSK the server performs a certificate handshake when it can.
		await Assert.That(alert).IsNull();
		await Assert.That(peers.Server.Core.IsFaulted).IsFalse();
		await Assert.That(peers.Server.Core.KeyExchangeGroup).IsEqualTo(TlsKeyExchangeGroup.Secp256r1);
		await Assert.That(answer).IsNotEmpty();
	}

	[Test]
	[Covers("6347-4.2.1-7")]
	[Arguments(true)]
	[Arguments(false)]
	public async Task Dtls12SecondClientHelloWithOtherSuites_GetsAFreshCookie(bool stateless)
	{
		using CookieServer server = new(ServerContext(), stateless);
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls12);
		client.Handshake([], out _);
		SessionPump.Receive(client, [server.Answer(SessionPump.Drain(client).Single())]);

		// RFC 6347, Section 4.2.1: the cookie binds the fields that the second ClientHello repeats, so a cookie on another suite list is stale.
		byte[] answer = server.Answer(Edit(TestProtocol.Dtls12, SessionPump.Drain(client).Single(), static hello => hello.CipherSuites = [.. hello.CipherSuites.Skip(1)]));

		await Assert.That((HandshakeType)answer[RecordProtection.Dtls12HeaderSize]).IsEqualTo(HandshakeType.HelloVerifyRequest);
	}

	[Test]
	[Arguments(true)]
	[Arguments(false)]
	public async Task Dtls12HelloVerifyRequest_HasACookieWithoutANonce(bool stateless)
	{
		using CookieServer server = new(ServerContext(), stateless);
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls12);
		client.Handshake([], out _);
		byte[] answer = server.Answer(SessionPump.Drain(client).Single());

		// The cookie follows the record header, the 12-byte handshake header and the 2-byte server_version.
		// It keeps nothing for the server, so it is its 5-byte header and 16-byte MAC alone.
		await Assert.That((HandshakeType)answer[RecordProtection.Dtls12HeaderSize]).IsEqualTo(HandshakeType.HelloVerifyRequest);
		await Assert.That((int)answer[RecordProtection.Dtls12HeaderSize + 12 + 2]).IsEqualTo(21);

		// The cookie opens: the ClientHello that returns it is accepted where no session keeps state, or answered with the ServerHello.
		SessionPump.Receive(client, [answer]);
		byte[] second = SessionPump.Drain(client).Single();
		if (stateless)
		{
			await Assert.That(server.Verify(second)).IsEqualTo(DtlsClientHelloStatus.Accepted);
		}
		else
		{
			await Assert.That((HandshakeType)server.Answer(second)[RecordProtection.Dtls12HeaderSize]).IsEqualTo(HandshakeType.ServerHello);
		}
	}

	/// <summary>A DTLS server that answers a ClientHello with a session, or without one through VerifyClientHello when <paramref name="stateless" />.</summary>
	private sealed class CookieServer(DtlsConfiguration context, bool stateless) : IDisposable
	{
		private readonly DtlsEngine? _session = stateless ? null : new(context);
		private readonly SocketAddress _address = new IPEndPoint(IPAddress.Loopback, 5684).Serialize();
		private readonly byte[] _response = stateless ? new byte[4096] : [];

		/// <summary>The first datagram of the answer to <paramref name="clientHello" />; without a session, a cookie request that VerifyClientHello must report.</summary>
		public byte[] Answer(byte[] clientHello)
		{
			if (_session is not null)
			{
				_session.Handshake(clientHello, out _);
				return SessionPump.Drain(_session)[0];
			}

			DtlsClientHelloStatus status = context.VerifyClientHello(clientHello, _address, _response, out int written);
			return status is DtlsClientHelloStatus.CookieRequested ? _response.AsSpan(0, written).ToArray() : throw new InvalidOperationException($"VerifyClientHello returned {status}, not CookieRequested.");
		}

		public DtlsClientHelloStatus Verify(byte[] clientHello)
		{
			return context.VerifyClientHello(clientHello, _address, _response, out _);
		}

		public void Dispose()
		{
			_session?.Dispose();
			context.Dispose();
		}
	}

	/// <summary>
	/// The ClientHello of a 1.2 client of <paramref name="peers" /> that the server answers with a ServerHello, with <paramref name="edit" /> applied.
	/// In DTLS that is the second one, after a cookie exchange in which the edit applies to the first too, as the cookie binds them.
	/// </summary>
	private static byte[] ClientHelloOf12(ProtocolPeers peers, Action<EditableHello> edit)
	{
		byte[] first = Edit(peers.Protocol, peers.Start().Single(), edit);
		return peers.Protocol.IsStream ? first : Edit(peers.Protocol, peers.DeliverTo(peers.Client, peers.DeliverTo(peers.Server, [first])).Single(), edit);
	}

	/// <summary>Takes the first ClientHello of a 1.3 client of <paramref name="protocol" />, with a P-256 share that fits in one record, and edits its extensions.</summary>
	private byte[] EditClientHello(TestProtocol protocol, bool psk, Func<List<Extension>, List<Extension>> edit)
	{
		return EditClientHello(protocol, psk, hello => hello.Extensions = edit(hello.Extensions));
	}

	/// <summary>Takes the first ClientHello of a 1.3 client of <paramref name="protocol" />, with a P-256 share that fits in one record, and edits a copy of it.</summary>
	private byte[] EditClientHello(TestProtocol protocol, bool psk, Action<EditableHello> edit)
	{
		DtlsClientOptions options = ClientOptions(protocol);
		options.KeyExchangeGroups = [TlsKeyExchangeGroup.Secp256r1, TlsKeyExchangeGroup.Secp384r1];
		if (psk)
		{
			options.PskIdentity = "device-1"u8.ToArray();
			options.PskKey = PskKey;
		}

		return Edit(protocol, ProtocolPeers.FirstFlight(protocol, options).Single(), edit);
	}

	/// <summary>Re-encodes the ClientHello that starts what a client of <paramref name="protocol" /> sent after <paramref name="edit" /> changes a copy of it.</summary>
	private static byte[] Edit(TestProtocol protocol, byte[] sent, Action<EditableHello> edit)
	{
		return ConformanceHandshake.EditClientHello(protocol, sent, hello =>
		{
			EditableHello editable = new() { LegacyVersion = hello.LegacyVersion, CipherSuites = hello.CipherSuites, CompressionMethods = hello.CompressionMethods, Extensions = hello.Extensions };
			edit(editable);
			return new ClientHello
			{
				LegacyVersion = editable.LegacyVersion,
				Random = hello.Random,
				SessionId = hello.SessionId,
				Cookie = hello.Cookie,
				IsStream = hello.IsStream,
				CipherSuites = editable.CipherSuites,
				CompressionMethods = editable.CompressionMethods,
				Extensions = editable.Extensions
			};
		});
	}

	private sealed class EditableHello
	{
		public required ushort LegacyVersion { get; set; }

		public required List<ushort> CipherSuites { get; set; }

		public required byte[] CompressionMethods { get; set; }

		public required List<Extension> Extensions { get; set; }
	}

	/// <summary>Drops supported_groups and leaves ec_point_formats with the compressed formats alone.</summary>
	private static List<Extension> WithCompressedPointsOnly(List<Extension> extensions)
	{
		return HandshakeEdits.Replace(HandshakeEdits.Without(extensions, ExtensionType.SupportedGroups), new Extension(ExtensionType.EcPointFormats, [2, 1, 2]));
	}

	/// <summary>The alert a server of <paramref name="protocol" /> refuses the ClientHello with, at once rather than after a HelloRetryRequest.</summary>
	private TlsAlertDescription? Refusal(TestProtocol protocol, byte[] sent, bool psk)
	{
		DtlsServerOptions options = ServerOptions();
		if (psk)
		{
			options.PskKeyResolver = PskServerOptions().PskKeyResolver;
		}

		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), options);
		return ConformanceHandshake.Refusal(() => peers.DeliverTo(peers.Server, [sent]));
	}

	/// <summary>Disables the DTLS cookie requirement for tests that expect an immediate ServerHello.</summary>
	private static DtlsServerOptions WithoutCookie(TestProtocol protocol, DtlsServerOptions options)
	{
		if (!protocol.IsStream)
		{
			options.CookieRequired = false;
		}

		return options;
	}
}
