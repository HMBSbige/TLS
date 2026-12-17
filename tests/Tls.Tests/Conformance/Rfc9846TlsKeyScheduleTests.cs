using System.Security.Cryptography;
using System.Text;
using Tls.Protocol;
using static Tls.Tests.Conformance.ConformanceHandshake;

namespace Tls.Tests.Conformance;

/// <summary>
/// The labels of the TLS 1.3 key schedule, which HKDF-Expand-Label writes as "tls13 " and the label in <c>opaque label&lt;7..255&gt;</c> (RFC 9846, Section 7.1), checked against an oracle written here from the RFC: a handshake with an external PSK alone (psk_ke), whose every secret follows from the PSK and the messages on the wire.
/// DTLS 1.3 takes "dtls13" instead (RFC 9147, Section 5.9), which <see cref="PskOnlyConnection" /> checks.
/// </summary>
public class Rfc9846TlsKeyScheduleTests : DtlsTestBase
{
	[Test]
	[Covers("9846-7.1-C1")]
	[Arguments(TestProtocol.Tls13, "EXPORTER-Test-Label")]
	[Arguments(TestProtocol.Tls13, "EXPORTER-Test-Label\0")]
	public async Task TrafficSecretsAndExporter_AreExpandedWithLabelsThatStartWithTls13(TestProtocol protocol, string label)
	{
		using TlsPskOnlyConnection connection = new();
		ProtocolPeers peers = connection.Peers;
		peers.Handshake();
		byte[] applicationData = peers.Server.WriteRecord("data"u8);
		byte[] exported = new byte[32];
		peers.Client.ExportKeyingMaterial(Encoding.ASCII.GetBytes(label), "context"u8, exported);
		WireMessage clientHello = PlaintextMessages(protocol, peers.ClientSent).First(static message => message.Type is HandshakeType.ClientHello);
		WireMessage serverHello = PlaintextMessages(protocol, peers.ServerSent).Single(static message => message.Type is HandshakeType.ServerHello);
		List<TlsRecord> serverRecords = [.. TlsRecords(peers.ServerSent).Where(static record => record.Type is ContentType.ApplicationData)];

		byte[] DeriveSecret(byte[] secret, string label, byte[] transcriptHash)
		{
			return connection.ExpandLabel(secret, label, transcriptHash.Length is 0 ? SHA256.HashData([]) : transcriptHash, 32);
		}

		// RFC 9846, Section 7.1, with no (EC)DHE: the zero IKM takes the place of the shared secret.
		byte[] zeros = new byte[32];
		byte[] early = HKDF.Extract(HashAlgorithmName.SHA256, PskOnlySecrets.Psk, zeros);
		byte[] handshake = HKDF.Extract(HashAlgorithmName.SHA256, zeros, DeriveSecret(early, "derived", []));
		byte[] main = HKDF.Extract(HashAlgorithmName.SHA256, zeros, DeriveSecret(handshake, "derived", []));
		List<(HandshakeType Type, byte[] Body)> transcript = [(clientHello.Type, clientHello.Body), (serverHello.Type, serverHello.Body)];
		byte[] serverHandshake = DeriveSecret(handshake, "s hs traffic", PskOnlySecrets.TranscriptHash([.. transcript]));
		TlsTrafficKeys serverHandshakeKeys = new(serverHandshake);
		// The server's EncryptedExtensions and Finished, under its handshake keys from the first protected record on.
		List<(HandshakeType Type, byte[] Body)> encrypted = [];
		int opened = 0;
		while (!encrypted.Exists(static message => message.Type is HandshakeType.Finished))
		{
			(ContentType type, byte[] content) = serverHandshakeKeys.TryOpen(serverRecords[opened], (ulong)opened) ?? throw new InvalidOperationException("The record does not open.");
			++opened;
			await Assert.That(type).IsEqualTo(ContentType.Handshake);
			encrypted.AddRange(Messages(content));
		}

		byte[] finishedKey = connection.ExpandLabel(serverHandshake, "finished", [], 32);
		byte[] expectedFinished = HMACSHA256.HashData(finishedKey, PskOnlySecrets.TranscriptHash([.. transcript, .. encrypted.SkipLast(1)]));
		transcript.AddRange(encrypted);
		byte[] finishedTranscript = PskOnlySecrets.TranscriptHash([.. transcript]);
		byte[] serverApplication = DeriveSecret(main, "s ap traffic", finishedTranscript);
		// The server's NewSessionTickets consume application sequence numbers before the first data record.
		(ContentType Type, byte[] Content)? data = new TlsTrafficKeys(serverApplication).TryOpen(TlsRecords([applicationData]).Single(), (ulong)(serverRecords.Count - opened));
		byte[] exporter = DeriveSecret(main, "exp master", finishedTranscript);
		byte[] expectedExport = connection.ExpandLabel(DeriveSecret(exporter, label, []), "exporter", SHA256.HashData("context"u8), 32);

		// 9846-7.1-C1: HkdfLabel carries "tls13 " + Label: the server's records open, and its Finished verifies, under the keys and the finished_key that the labels with that prefix give, and the exporter of RFC 9846, Section 7.5 gives the same bytes as the library.
		await Assert.That(encrypted.Select(static message => message.Type)).IsSequenceEqualTo([HandshakeType.EncryptedExtensions, HandshakeType.Finished]);
		await Assert.That(encrypted[^1].Body).IsSequenceEqualTo(expectedFinished);
		await Assert.That(data?.Type).IsEqualTo(ContentType.ApplicationData);
		await Assert.That(data?.Content).IsSequenceEqualTo("data"u8.ToArray());
		await Assert.That(exported).IsSequenceEqualTo(expectedExport);
	}

	[Test]
	[Covers("9846-7.1-C1")]
	[Arguments(TestProtocol.Tls13)]
	public async Task EmptyExporterLabel_IsRefused(TestProtocol protocol)
	{
		using ProtocolPeers peers = Connect(protocol);
		byte[] exported = new byte[32];

		// 9846-7.1-C1: the label of HkdfLabel is opaque label<7..255>, which "tls13 " alone, the prefix of an empty label, is too short for.
		await Assert.That(() => peers.Client.ExportKeyingMaterial([], exported)).Throws<ArgumentException>();
		await Assert.That(() => peers.Server.ExportKeyingMaterial([], "context"u8, exported)).Throws<ArgumentException>();
	}

	/// <summary>Parses complete handshake messages from a single payload.</summary>
	private static List<(HandshakeType Type, byte[] Body)> Messages(byte[] content)
	{
		List<(HandshakeType Type, byte[] Body)> messages = [];
		for (int offset = 0; offset < content.Length;)
		{
			int length = ReadUInt24(content.AsSpan(offset + 1));
			messages.Add(((HandshakeType)content[offset], content.AsSpan(offset + 4, length).ToArray()));
			offset += 4 + length;
		}

		return messages;
	}
}
