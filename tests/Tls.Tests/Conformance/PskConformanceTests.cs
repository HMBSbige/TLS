using System.Net.Security;
using System.Text;
using static Tls.Tests.Conformance.ConformanceHandshake;
using static Tls.Tests.Conformance.HandshakeEdits;

namespace Tls.Tests.Conformance;

/// <summary>
/// PSK identities and keys (RFC 4279, Section 5.3), the ECDHE_PSK suites and their version (RFC 8442, Section 3), and PSK alerts (RFC 7925, Section 6), over TLS and DTLS.
/// </summary>
public class PskConformanceTests : DtlsTestBase
{
	[Test]
	[Covers("4279-5.3-1")]
	[Covers("4279-5.3-3")]
	[Arguments(TestProtocol.Tls12, 128, 32)]
	[Arguments(TestProtocol.Tls13, 128, 32)]
	[Arguments(TestProtocol.Tls12, 1000, 256)]
	[Arguments(TestProtocol.Tls13, 1000, 256)]
	[Arguments(TestProtocol.Dtls12, 128, 32)]
	[Arguments(TestProtocol.Dtls13, 128, 32)]
	[Arguments(TestProtocol.Dtls12, 1000, 256)]
	[Arguments(TestProtocol.Dtls13, 1000, 256)]
	public async Task LongPskIdentityAndKey_AreUsedWhole(TestProtocol protocol, int identityLength, int keyLength)
	{
		// Arbitrary octets rather than text: every byte value, 0x00 included.
		byte[] identity = [.. Enumerable.Range(0, identityLength).Select(static i => (byte)i)];
		byte[] key = [.. Enumerable.Range(0, keyLength).Select(static i => (byte)(255 - i))];
		using ProtocolPeers peers = new(protocol, new DtlsClientOptions { PskIdentity = identity, PskKey = key, EnabledProtocols = protocol.Versions }, new DtlsServerOptions
		{
			PskKeyResolver = (offered, _) => ValueTask.FromResult(offered.Span.SequenceEqual(identity) ? new ReadOnlyMemory<byte>?(key) : null)
		});

		peers.Handshake();

		// 4279-5.3-1: "TLS implementations supporting these ciphersuites MUST support arbitrary PSK identities up to 128 octets in length, and arbitrary PSKs up to 64 octets in length"; 4279-5.3-3: "Supporting longer identities and keys is RECOMMENDED."
		await Assert.That(peers.Client.NegotiatedProtocol).IsEqualTo(protocol);
		await Assert.That(Convert.ToHexString(peers.Server.Core.PskIdentity.Span)).IsEqualTo(Convert.ToHexString(identity));
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("8442-3-3")]
	[Arguments(TestProtocol.Tls, true)]
	[Arguments(TestProtocol.Tls, false)]
	[Arguments(TestProtocol.Dtls, true)]
	[Arguments(TestProtocol.Dtls, false)]
	public async Task PskSuiteOfAnotherVersion_IsRefusedWithIllegalParameter(TestProtocol protocol, bool version13)
	{
		// The client offers TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256 for 1.2 beside TLS_AES_128_GCM_SHA256 for 1.3.
		DtlsServerOptions serverOptions = PskServerOptions();
		serverOptions.EnabledProtocols = version13 ? DtlsProtocols.Dtls13 : DtlsProtocols.Dtls12;
		serverOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.Secp256r1];
		using ProtocolPeers peers = new(protocol, new DtlsClientOptions
		{
			PskIdentity = "device-1"u8.ToArray(),
			PskKey = PskKey,
			CipherSuites = [TlsCipherSuite.TLS_AES_128_GCM_SHA256, TlsCipherSuite.TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256],
			KeyExchangeGroups = [TlsKeyExchangeGroup.Secp256r1]
		}, WithCookie(protocol, serverOptions, cookieRequired: false));
		// Each ServerHello selects the suite offered for the other version.
		ushort other = version13 ? (ushort)TlsCipherSuite.TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256 : (ushort)TlsCipherSuite.TLS_AES_128_GCM_SHA256;
		peers.Server.Core.OutgoingMessageFilter = EditServerHello(hello => With(hello, cipherSuite: other));

		TlsAlertDescription? alert = Refusal(peers, peers.Client);

		// 8442-3-3: "A client MUST treat the selection of these cipher suites in combination with a different version of (D)TLS as an error and generate a fatal 'illegal_parameter' TLS alert."
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Covers("7925-6-2")]
	[Covers("7925-6-3")]
	[Arguments(TestProtocol.Tls12, false)]
	[Arguments(TestProtocol.Tls12, true)]
	[Arguments(TestProtocol.Tls13, false)]
	[Arguments(TestProtocol.Tls13, true)]
	[Arguments(TestProtocol.Dtls13, false)]
	[Arguments(TestProtocol.Dtls13, true)]
	public async Task FailedPskHandshake_SendsNoCertificateAlert(TestProtocol protocol, bool unknownIdentity)
	{
		// In 1.2 an unknown identity fails as a wrong key does: a TLS server answers the client's Finished, which it cannot decrypt, with bad_record_mac (RFC 5246, Section 6.2.3.3).
		// A DTLS server drops the record (RFC 6347, Section 4.1.2.7), so the 1.2 cases are of TLS alone.
		using ProtocolPeers peers = new(protocol, new DtlsClientOptions
		{
			PskIdentity = unknownIdentity ? "device-2"u8.ToArray() : "device-1"u8.ToArray(),
			PskKey = unknownIdentity ? PskKey : "another key of thirty-two bytes!"u8.ToArray(),
			EnabledProtocols = protocol.Versions
		}, PskServerOptions());

		TlsAlertDescription? alert = Refusal(peers, peers.Server);

		// 7925-6-2: some alerts "MUST only be used for certificate-based ciphersuites"; 7925-6-3: bad_certificate, unsupported_certificate, certificate_revoked, certificate_expired, certificate_unknown, unknown_ca and access_denied "MUST NOT be used with PSK".
		TlsAlertDescription[] certificateAlerts =
		[
			TlsAlertDescription.BadCertificate, TlsAlertDescription.UnsupportedCertificate, TlsAlertDescription.CertificateRevoked,
			TlsAlertDescription.CertificateExpired, TlsAlertDescription.CertificateUnknown, TlsAlertDescription.UnknownCa, TlsAlertDescription.AccessDenied
		];
		await Assert.That(alert).IsNotNull();
		await Assert.That(certificateAlerts).DoesNotContain(alert ?? default);
	}

	[Test]
	[Covers("4279-2-2")]
	[Covers("7925-6-5")]
	[Arguments(TestProtocol.Tls12, TlsCipherSuite.TLS_PSK_WITH_AES_128_GCM_SHA256)]
	[Arguments(TestProtocol.Tls12, TlsCipherSuite.TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256)]
	[Arguments(TestProtocol.Dtls12, TlsCipherSuite.TLS_PSK_WITH_AES_128_GCM_SHA256)]
	[Arguments(TestProtocol.Dtls12, TlsCipherSuite.TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256)]
	public async Task UnknownIdentity_FailsWhereAWrongKeyFails(TestProtocol protocol, TlsCipherSuite suite)
	{
		List<string> resolved = [];
		DtlsServerOptions serverOptions = PskServerOptions(suite);
		serverOptions.PskKeyResolver = (identity, _) =>
		{
			resolved.Add(Encoding.ASCII.GetString(identity.Span));
			return ValueTask.FromResult(identity.Span.SequenceEqual("device-1"u8) ? new ReadOnlyMemory<byte>?(PskKey) : null);
		};
		DtlsClientOptions unknown = PskClientOptions(protocol, suite);
		unknown.PskIdentity = "device-2"u8.ToArray();
		DtlsClientOptions wrongKey = PskClientOptions(protocol, suite);
		wrongKey.PskKey = "another key of thirty-two bytes!"u8.ToArray();

		using ProtocolPeers unknownPeers = new(protocol, unknown, serverOptions);
		TlsAlertDescription? unknownFailure = ServerRefusalOrDrop(unknownPeers);
		using ProtocolPeers wrongKeyPeers = new(protocol, wrongKey, serverOptions);
		TlsAlertDescription? wrongKeyFailure = ServerRefusalOrDrop(wrongKeyPeers);

		// 4279-2-2: the server "MAY continue the protocol as if the PSK identity existed but the key was incorrect".
		// The client's Finished does not decrypt, which TLS answers with bad_record_mac (RFC 5246, Section 6.2.3.3) and DTLS drops (RFC 6347, Section 4.1.2.7).
		await Assert.That(string.Join(", ", resolved)).IsEqualTo("device-2, device-1");
		await Assert.That(wrongKeyFailure).IsEqualTo(protocol.IsStream ? TlsAlertDescription.BadRecordMac : null);
		await Assert.That(unknownFailure).IsEqualTo(wrongKeyFailure);
		// The random key that stood in for the unknown one went once the keys were derived, as a known key does.
		await Assert.That(unknownPeers.Server.Core.HoldsPreSharedKey).IsFalse();
	}
}
