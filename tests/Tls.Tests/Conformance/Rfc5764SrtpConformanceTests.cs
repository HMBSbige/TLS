using Tls.Protocol;
using static Tls.Tests.Conformance.ConformanceHandshake;
using static Tls.Tests.Conformance.HandshakeEdits;

namespace Tls.Tests.Conformance;

/// <summary>use_srtp negotiation (RFC 5764, Section 4.1), the AES-GCM profiles (RFC 7714, Section 12) and what DTLS-SRTP sends (RFC 5764, Sections 4.1 and 5.1).</summary>
public class Rfc5764SrtpConformanceTests : DtlsTestBase
{
	[Test]
	[Covers("7714-12-1")]
	[Arguments(DtlsProtocols.Dtls12, DtlsSrtpProfile.AeadAes128Gcm)]
	[Arguments(DtlsProtocols.Dtls12, DtlsSrtpProfile.AeadAes256Gcm)]
	[Arguments(DtlsProtocols.Dtls13, DtlsSrtpProfile.AeadAes128Gcm)]
	[Arguments(DtlsProtocols.Dtls13, DtlsSrtpProfile.AeadAes256Gcm)]
	public async Task EachAesGcmProfile_Negotiates(DtlsProtocols protocol, DtlsSrtpProfile profile)
	{
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.SrtpProfiles = [profile];
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.SrtpProfiles = [DtlsSrtpProfile.AeadAes128Gcm, DtlsSrtpProfile.AeadAes256Gcm];
		using DtlsEngine client = ClientEngine(clientOptions);
		using DtlsEngine server = ServerEngine(serverOptions);

		new SessionPump(client, server).Handshake();

		// 7714-12-1: "Any implementation of AES-GCM SRTP MUST support both AEAD_AES_128_GCM and AEAD_AES_256_GCM", profiles 0x0007 and 0x0008.
		await Assert.That((ushort)profile).IsEqualTo(profile is DtlsSrtpProfile.AeadAes128Gcm ? (ushort)0x0007 : (ushort)0x0008);
		await Assert.That(client.NegotiatedSrtpProfile).IsEqualTo(profile);
		await Assert.That(server.NegotiatedSrtpProfile).IsEqualTo(profile);
	}

	[Test]
	[Covers("5764-4.1.1-1")]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task ClientHello_OffersTheProfilesAsUseSrtpData(DtlsProtocols protocol)
	{
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.SrtpProfiles = [DtlsSrtpProfile.AeadAes256Gcm, DtlsSrtpProfile.Aes128CmHmacSha1_80];
		using DtlsEngine client = ClientEngine(clientOptions);

		// 5764-4.1.1-1: "The client MUST fill the extension_data field of the "use_srtp" extension with an UseSRTPData value": SRTPProtectionProfiles <2..2^16-1> in the configured order, then srtp_mki<0..255>, empty here (RFC 5764, Section 4.1.1).
		await Assert.That(Hex(FirstClientHello(client).FindExtension(ExtensionType.UseSrtp))).IsEqualTo("000400080001" + "00");
	}

	[Test]
	[Covers("5764-4.1.1-3")]
	[Covers("5764-4.1.1-4")]
	[Arguments(DtlsProtocols.Dtls12, "000400070008")]
	[Arguments(DtlsProtocols.Dtls13, "000400070008")]
	[Arguments(DtlsProtocols.Dtls12, "00020001")]
	[Arguments(DtlsProtocols.Dtls13, "00020001")]
	public async Task UseSrtpAnswerWithoutExactlyOneOfferedProfile_IsRefusedWithIllegalParameter(DtlsProtocols protocol, string profiles)
	{
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.SrtpProfiles = [DtlsSrtpProfile.AeadAes128Gcm, DtlsSrtpProfile.AeadAes256Gcm];
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.SrtpProfiles = clientOptions.SrtpProfiles;
		using DtlsEngine client = ClientEngine(clientOptions);
		using DtlsEngine server = ServerEngine(serverOptions);
		// The server answers with both offered profiles, or with AES128_CM_HMAC_SHA1_80, which the client did not offer; srtp_mki is empty.
		// DTLS 1.2 answers in the ServerHello and DTLS 1.3 in EncryptedExtensions.
		Extension answer = new(ExtensionType.UseSrtp, Convert.FromHexString(profiles + "00"));
		server.Core.OutgoingMessageFilter = EditAnswer(extensions => Replace(extensions, answer));

		TlsAlertDescription? alert = Refusal(new SessionPump(client, server), client);

		// 5764-4.1.1-3: the server's extension_data "MUST contain a UseSRTPData value with a single SRTPProtectionProfile value"; 5764-4.1.1-4: "The server MUST NOT select a value that the client has not offered".
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Covers("5764-4.1.1-5")]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task NoSharedProfile_LeavesUseSrtpUnanswered(DtlsProtocols protocol)
	{
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.SrtpProfiles = [DtlsSrtpProfile.Aes128CmHmacSha1_80];
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.SrtpProfiles = [DtlsSrtpProfile.AeadAes256Gcm];
		using DtlsEngine client = ClientEngine(clientOptions);
		using DtlsEngine server = ServerEngine(serverOptions);
		List<Extension> answered = CaptureServerExtensions(server);

		new SessionPump(client, server).Handshake();

		// 5764-4.1.1-5: "If there is no shared profile, the server SHOULD NOT return the use_srtp extension at which point the connection falls back to the negotiated DTLS cipher suite."
		await Assert.That(Extension.Find(answered, ExtensionType.UseSrtp)).IsNull();
		await Assert.That(client.NegotiatedSrtpProfile).IsNull();
		await Assert.That(server.NegotiatedSrtpProfile).IsNull();
		await AssertRoundTripAsync(client, server);
	}

	[Test]
	[Covers("5764-4.1.3-5")]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task ClientMki_GetsAnEmptyMkiBack(DtlsProtocols protocol)
	{
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.SrtpProfiles = [DtlsSrtpProfile.AeadAes128Gcm];
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.SrtpProfiles = [DtlsSrtpProfile.AeadAes128Gcm];
		using DtlsEngine client = ClientEngine(clientOptions);
		using DtlsEngine server = ServerEngine(serverOptions);
		// SRTPProtectionProfiles with 0x0007, then srtp_mki<0..255> of three bytes (RFC 5764, Section 4.1.1).
		client.Core.OutgoingMessageFilter = EditClientHelloExtensions(static extensions => Replace(extensions, new Extension(ExtensionType.UseSrtp, [0, 2, 0, 7, 3, 0xaa, 0xbb, 0xcc])));
		List<Extension> answered = CaptureServerExtensions(server);

		new SessionPump(client, server).Handshake();

		// 5764-4.1.3-5 permits the server to echo the client's MKI or decline it with an empty MKI, as here.
		await Assert.That(Hex(Extension.Find(answered, ExtensionType.UseSrtp))).IsEqualTo("0002000700");
		await Assert.That(server.NegotiatedSrtpProfile).IsEqualTo(DtlsSrtpProfile.AeadAes128Gcm);
	}

	[Test]
	[Covers("5764-5.1-1")]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task SrtpKeys_AreUnavailableBeforeTheHandshakeCompletes(DtlsProtocols protocol)
	{
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.SrtpProfiles = [DtlsSrtpProfile.AeadAes128Gcm];
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.SrtpProfiles = [DtlsSrtpProfile.AeadAes128Gcm];
		serverOptions.CookieRequired = false;
		// A shared group avoids a HelloRetryRequest before the key exchange.
		clientOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.Secp256r1];
		serverOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.Secp256r1];
		using DtlsEngine client = ClientEngine(clientOptions);
		using DtlsEngine server = ServerEngine(serverOptions);
		client.Handshake([], out _);
		SessionPump.Receive(server, SessionPump.Drain(client));
		SessionPump.Receive(client, SessionPump.Drain(server));
		// Both sides hold the keys now.
		// The DTLS 1.2 client waits for the server's Finished, and the DTLS 1.3 server for the client's.
		DtlsEngine waiting = protocol is DtlsProtocols.Dtls12 ? client : server;
		byte[] keys = new byte[2 * (16 + 12)];

		// 5764-5.1-1: "SRTP processing MUST NOT take place before the DTLS handshake completes": neither the profile nor the keys are given out.
		await Assert.That(waiting.IsHandshakeComplete).IsFalse();
		await Assert.That(waiting.NegotiatedSrtpProfile).IsNull();
		await Assert.That(() => waiting.ExportKeyingMaterial("EXTRACTOR-dtls_srtp"u8, keys)).Throws<InvalidOperationException>();
	}

	[Test]
	[Covers("5764-4.1-2")]
	[Covers("5764-4.1-3")]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task EveryDatagram_HoldsDtlsRecordsAlone(DtlsProtocols protocol)
	{
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.SrtpProfiles = [DtlsSrtpProfile.AeadAes128Gcm];
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.SrtpProfiles = [DtlsSrtpProfile.AeadAes128Gcm];
		using DtlsEngine client = ClientEngine(clientOptions);
		using DtlsEngine server = ServerEngine(serverOptions);
		SessionPump pump = new(client, server);
		pump.Handshake();
		List<byte[]> datagrams = [.. pump.ClientDatagrams, .. pump.ServerDatagrams, SessionPump.Write(client, "data"u8), SessionPump.Write(server, "data"u8)];
		byte[] close = new byte[64];
		client.Shutdown(close, out int written);
		datagrams.Add(close.AsSpan(0, written).ToArray());

		// 5764-4.1-2: "Data other than RTP/RTCP (i.e., TLS control messages) MUST use ordinary DTLS framing"; 5764-4.1-3: it "MUST be placed in separate datagrams from SRTP data".
		// Each datagram is a run of whole DTLS records, each starting with a byte of 20 to 63, which RFC 7983, Section 7 gives DTLS, and none with a byte of 128 to 191, which it gives RTP and RTCP.
		foreach (byte[] datagram in datagrams)
		{
			await Assert.That(RecordStarts(datagram)).All(static first => first is >= 20 and <= 63);
		}
	}

	/// <summary>The first byte of each record in a datagram, which must end at the last record.</summary>
	/// <remarks>DTLS 1.2 headers carry a length after 11 bytes; DTLS 1.3 unified headers (001CSLEE) a length only with L, and no connection ID here (RFC 9147, Section 4).</remarks>
	private static List<byte> RecordStarts(byte[] datagram)
	{
		List<byte> starts = [];
		int offset = 0;
		while (offset < datagram.Length)
		{
			byte first = datagram[offset];
			starts.Add(first);
			if ((first & 0xE0) is 0x20)
			{
				int sequenceLength = (first & 0x08) is 0 ? 1 : 2;
				int header = 1 + sequenceLength + ((first & 0x04) is 0 ? 0 : 2);
				offset += (first & 0x04) is 0 ? datagram.Length - offset : header + (datagram[offset + 1 + sequenceLength] << 8 | datagram[offset + 2 + sequenceLength]);
			}
			else
			{
				offset += 13 + (datagram[offset + 11] << 8 | datagram[offset + 12]);
			}
		}

		return offset == datagram.Length ? starts : throw new InvalidOperationException("A record runs past the datagram.");
	}

	[Test]
	[Covers("7714-1-3")]
	public async Task SrtpKeyingMaterial_StaysTheSameAcrossKeyUpdates()
	{
		DtlsClientOptions clientOptions = ClientOptions(DtlsProtocols.Dtls13);
		clientOptions.SrtpProfiles = [DtlsSrtpProfile.AeadAes256Gcm];
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.SrtpProfiles = clientOptions.SrtpProfiles;
		ManualTimeProvider time = new();
		using DtlsEngine client = ClientEngine(clientOptions, new DtlsEngineOptions { TimeProvider = time });
		using DtlsEngine server = ServerEngine(serverOptions, new DtlsEngineOptions { TimeProvider = time });
		SessionPump pump = new(client, server) { Time = time };
		pump.Handshake();
		// The SRTP master keys and salts of both sides of AEAD_AES_256_GCM: 2 x (32 + 12) bytes (RFC 5764, Section 4.2; RFC 7714, Section 12).
		string before = Export(client) + Export(server);

		client.Core.UpdateKeys(requestPeerUpdate: true);
		pump.Exchange();

		// 7714-1-3: "The key size is set when the session is initiated and SHOULD NOT be altered": neither the profile nor the keying material changes when the DTLS keys do.
		await Assert.That(SessionPump.Write(client, "c"u8)[0] & 3).IsEqualTo(0);
		await Assert.That(client.NegotiatedSrtpProfile).IsEqualTo(DtlsSrtpProfile.AeadAes256Gcm);
		await Assert.That(Export(client) + Export(server)).IsEqualTo(before);

		static string Export(DtlsEngine session)
		{
			byte[] material = new byte[88];
			session.ExportKeyingMaterial("EXTRACTOR-dtls_srtp"u8, material);
			return Convert.ToHexString(material);
		}
	}
}
