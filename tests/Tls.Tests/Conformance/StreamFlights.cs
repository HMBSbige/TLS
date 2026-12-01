using System.Buffers.Binary;
using Tls.Protocol;
using static Tls.Tests.Conformance.ConformanceHandshake;

namespace Tls.Tests.Conformance;

/// <summary>Drives a TLS handshake one flight at a time and inspects or rewrites its records.</summary>
internal static class StreamFlights
{
	/// <summary>Encodes records as they go over the wire, each with its header (RFC 5246, Section 6.2.1).</summary>
	public static byte[] Encode(IEnumerable<TlsRecord> records)
	{
		List<byte> bytes = [];
		Span<byte> header = stackalloc byte[TlsRecord.HeaderLength];
		foreach (TlsRecord record in records)
		{
			header[0] = (byte)record.Type;
			BinaryPrimitives.WriteUInt16BigEndian(header.Slice(1), record.Version);
			BinaryPrimitives.WriteUInt16BigEndian(header.Slice(3), (ushort)record.Payload.Length);
			bytes.AddRange(header);
			bytes.AddRange(record.Payload);
		}

		return [.. bytes];
	}

	/// <summary>
	/// The TLS bytes of <paramref name="sent" /> with <paramref name="version" /> in the header of each record.
	/// <paramref name="plaintextOnly" /> tells whether to leave the records from the first application_data one on, whose header TLS 1.3 authenticates (RFC 9846, Section 5.2).
	/// </summary>
	public static byte[] WithRecordVersion(byte[] sent, ushort version, bool plaintextOnly = false)
	{
		List<TlsRecord> records = TlsRecords([sent]);
		int rewritten = plaintextOnly ? records.TakeWhile(static record => record.Type is not ContentType.ApplicationData).Count() : records.Count;
		return Encode([.. records.Take(rewritten).Select(record => record with { Version = version }), .. records.Skip(rewritten)]);
	}

	/// <summary>Each record of TLS bytes as its content type and payload, such as "21:0246".</summary>
	public static string RecordContents(List<byte[]> sent)
	{
		return string.Join(",", TlsRecords(sent).Select(static record => $"{(byte)record.Type}:{Convert.ToHexString(record.Payload)}"));
	}

	/// <summary>Hands <paramref name="clientFlight" /> to the server, and the answers back and forth, until both handshakes complete.</summary>
	/// <exception cref="InvalidOperationException">The handshake did not complete.</exception>
	public static void Complete(ProtocolPeers peers, List<byte[]> clientFlight)
	{
		List<byte[]> toServer = clientFlight;
		for (int round = 0; round < 8 && !(peers.Client.IsHandshakeComplete && peers.Server.IsHandshakeComplete); ++round)
		{
			List<byte[]> toClient = peers.DeliverTo(peers.Server, toServer);
			toServer = peers.DeliverTo(peers.Client, toClient);
		}

		if (!peers.Client.IsHandshakeComplete || !peers.Server.IsHandshakeComplete)
		{
			throw new InvalidOperationException("The handshake did not complete.");
		}
	}
}
