using System.Net.Security;
using TUnit.Assertions.Enums;

namespace Tls.Tests.Conformance;

/// <summary>Records without the tls12_cid content type on a DTLS 1.2 connection that expects a connection ID (RFC 9146, Section 3).</summary>
public class Rfc9146ConnectionIdConformanceTests : DtlsTestBase
{
	[Test]
	[Covers("9146-3-5")]
	[Covers("9146-3-6")]
	public async Task ProtectedRecordWithoutTheExpectedConnectionId_IsDiscardedUnopened()
	{
		// With CCM_8, 2^7 authentication failures would close the connection if the receiver attempted to decrypt these records.
		DtlsClientOptions clientOptions = ClientOptions(DtlsProtocols.Dtls12);
		clientOptions.CipherSuites = [TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8];
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.CipherSuites = clientOptions.CipherSuites;
		using DtlsEngine client = ClientEngine(clientOptions);
		using DtlsEngine server = ServerEngine(serverOptions, new DtlsEngineOptions { ConnectionId = new byte[] { 1, 2, 3, 4 } });
		new SessionPump(client, server).Handshake();
		byte[] genuine = SessionPump.Write(client, "with the connection ID"u8);
		// The same record as an application_data record: content type 23, the 10 bytes of version, epoch and sequence number, then the length that follows the 4-byte connection ID, and the fragment.
		byte[] withoutId = [23, .. genuine.AsSpan(1, 10), .. genuine.AsSpan(15)];

		for (int copy = 0; copy < 200; ++copy)
		{
			server.Read(withoutId, new byte[64], out _, out _);
		}

		// 9146-3-5 and 9146-3-6 require discarding a datagram without tls12_cid when a nonempty CID is expected.
		// Discarded before authentication, none of the copies counts as a forgery, and the genuine record is still read.
		await Assert.That(genuine[0]).IsEqualTo((byte)25);
		await Assert.That(server.HasPendingOutput).IsFalse();
		await Assert.That(SessionPump.Read(server, genuine)).IsEquivalentTo("with the connection ID"u8.ToArray(), EqualityComparer<byte>.Default, CollectionOrdering.Matching);
	}
}
