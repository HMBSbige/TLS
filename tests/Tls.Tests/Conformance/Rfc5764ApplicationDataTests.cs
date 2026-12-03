using System.Buffers.Binary;
using System.Net.Security;
using Tls.Protocol;

namespace Tls.Tests.Conformance;

/// <summary>The records of application data of DTLS-SRTP, which go one to a datagram (RFC 5764, Section 4.1).</summary>
public class Rfc5764ApplicationDataTests : DtlsTestBase
{
	[Test]
	[Covers("5764-4.1-C1")]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task WithUseSrtp_EachDatagramCarriesOneRecordOfApplicationDataAtMost(DtlsProtocols protocol, CancellationToken cancellationToken)
	{
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.CipherSuites = [protocol is DtlsProtocols.Dtls12 ? TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 : TlsCipherSuite.TLS_AES_128_GCM_SHA256];
		clientOptions.SrtpProfiles = [DtlsSrtpProfile.AeadAes128Gcm];
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.SrtpProfiles = [DtlsSrtpProfile.AeadAes128Gcm];
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(clientOptions);
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(serverOptions);
		RecordingTransport? recorder = null;
		(DtlsTransport client, DtlsTransport server) = await ConnectAsync(clientContext, serverContext, cancellationToken, wrapClient: inner => recorder = new RecordingTransport(inner));
		await using (client)
		await using (server)
		{
			int handshake = recorder?.Sent.Length ?? throw new InvalidOperationException("No recorder.");
			// A burst of distinct message lengths makes datagram coalescing visible.
			// None has the ciphertext length of an ACK, which holds 16 bytes for each record number (RFC 9147, Section 7), or of the Finished, either of which the client may send late.
			int[] lengths = [.. Enumerable.Range(0, 16).Select(static i => 40 + 16 * i)];
			Task sends = Task.WhenAll(lengths.Select(length => client.SendAsync(new byte[length], cancellationToken).AsTask()));
			byte[] buffer = new byte[DtlsEngine.MaxPlaintextRecordSize];
			List<int> received = [];
			foreach (int _ in lengths)
			{
				received.Add(await server.ReceiveAsync(buffer, cancellationToken));
			}

			await sends;
			// DTLS 1.2 exposes application_data in the header.
			// For DTLS 1.3, the ciphertext length includes the message, inner type and 16-byte AES-GCM tag (RFC 9147, Section 4).
			HashSet<int> payloads = [.. lengths.Select(length => protocol is DtlsProtocols.Dtls12 ? 8 + length + 16 : length + 1 + 16)];
			int[] perDatagram = [.. recorder.Sent.Skip(handshake).Select(datagram => ApplicationDataRecords(protocol, datagram, payloads))];

			// 5764-4.1-C1: "When the "use_srtp" extension is in effect, implementations must not place more than one application data "record" per datagram": each message went in a datagram of its own.
			await Assert.That(client.ConnectionInfo?.SrtpProfile).IsEqualTo(DtlsSrtpProfile.AeadAes128Gcm);
			await Assert.That(string.Join(",", received.Order())).IsEqualTo(string.Join(",", lengths));
			await Assert.That(perDatagram.Sum()).IsEqualTo(lengths.Length);
			await Assert.That(perDatagram.Max()).IsEqualTo(1);
		}
	}

	/// <summary>How many records of a datagram carry application data: DTLS 1.2 records of that type, or DTLS 1.3 records with a unified header of one of the payload lengths.</summary>
	private static int ApplicationDataRecords(DtlsProtocols protocol, byte[] datagram, HashSet<int> payloads)
	{
		int count = 0;
		for (int offset = 0; offset < datagram.Length;)
		{
			int headerLength;
			int length;
			bool applicationData;
			if (protocol is DtlsProtocols.Dtls12 || (datagram[offset] & 0xE0) is not 0x20)
			{
				headerLength = 13;
				length = BinaryPrimitives.ReadUInt16BigEndian(datagram.AsSpan(offset + 11));
				applicationData = datagram[offset] is (byte)ContentType.ApplicationData;
			}
			else
			{
				// 001CSLEE: no connection ID here, a sequence number of one byte or two, and a length or the rest of the datagram.
				int sequenceLength = (datagram[offset] & 0x08) is not 0 ? 2 : 1;
				bool hasLength = (datagram[offset] & 0x04) is not 0;
				headerLength = 1 + sequenceLength + (hasLength ? 2 : 0);
				length = hasLength ? BinaryPrimitives.ReadUInt16BigEndian(datagram.AsSpan(offset + 1 + sequenceLength)) : datagram.Length - offset - headerLength;
				applicationData = payloads.Contains(length);
			}

			count += applicationData ? 1 : 0;
			offset += headerLength + length;
		}

		return count;
	}
}
