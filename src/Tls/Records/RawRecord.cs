using Tls.Protocol;

namespace Tls.Records;

/// <summary>A record framed from a datagram, before deprotection.</summary>
internal readonly ref struct RawRecord
{
	/// <summary>True for a DTLS 1.3 unified header.</summary>
	public bool IsUnified { get; init; }

	/// <summary>The outer content type of a DTLSPlaintext or DTLS 1.2 record; <see cref="ContentType.Tls12Cid" /> when it carries a connection ID.</summary>
	public ContentType Type { get; init; }

	public ushort Version { get; init; }

	/// <summary>The full 16-bit epoch of a DTLS 1.2 header, or the two low epoch bits of a unified header.</summary>
	public ulong Epoch { get; init; }

	/// <summary>The 48-bit sequence number of a DTLS 1.2 header.</summary>
	public ulong Sequence { get; init; }

	/// <summary>The width in bytes of a unified header's masked sequence number.</summary>
	public int SequenceLength { get; init; }

	public ReadOnlySpan<byte> ConnectionId { get; init; }

	public ReadOnlySpan<byte> Header { get; init; }

	public ReadOnlySpan<byte> Payload { get; init; }

	public int Length => Header.Length + Payload.Length;

	public ulong RecordNumber => Epoch << 48 | Sequence;

	//= 8996-5-6
	public bool IsPlaintextHandshake => !IsUnified && Type is ContentType.Handshake && Epoch is 0;
}
