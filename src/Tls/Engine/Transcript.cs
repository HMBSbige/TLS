using Tls.Crypto;
using Tls.Protocol;

namespace Tls.Engine;

/// <summary>The handshake messages hashed into Finished and CertificateVerify.</summary>
/// <remarks>
/// DTLS 1.2 includes the DTLS header fields as if each message were one fragment (RFC 6347, Section 4.2.6); DTLS 1.3 uses the TLS 1.3 header (RFC 9147, Section 5.2), and TLS 1.2 the TLS header (RFC 5246, Section 7.4.9).
/// </remarks>
internal sealed class Transcript
{
	private readonly List<Entry> _entries = [];

	// Each encoding grows with the messages, so repeated hashes do not encode the handshake again.
	// They are separate because a DTLS client can hash in both versions before the server picks one.
	private Encoded? _dtls12;
	private Encoded? _dtls13;

	/// <summary>Whether this is a TLS transcript, whose 1.2 encoding has no DTLS header fields.</summary>
	public bool IsStream { get; set; }

	public bool IsEmpty => _entries.Count is 0;

	public void Add(HandshakeType type, ushort sequence, byte[] body)
	{
		_entries.Add(new Entry(type, sequence, body));
	}

	public void Add(HandshakeMessage message)
	{
		Add(message.Type, message.Sequence, message.Body);
	}

	public void Clear()
	{
		_entries.Clear();
		ReleaseEncodings();
	}

	/// <summary>Drops the cached encodings but keeps the messages for copies.</summary>
	public void ReleaseEncodings()
	{
		_dtls12 = null;
		_dtls13 = null;
	}

	/// <summary>Replaces the messages with those of <paramref name="source" />, as when the server accepts ClientHelloInner (RFC 9849, Section 6.1.5).</summary>
	public void CopyFrom(Transcript source)
	{
		Clear();
		_entries.AddRange(source._entries);
	}

	/// <summary>A copy to extend independently, as each post-handshake authentication does.</summary>
	public Transcript Clone()
	{
		Transcript copy = new() { IsStream = IsStream };
		copy._entries.AddRange(_entries);
		return copy;
	}

	/// <summary>Replaces the messages so far with a synthetic message_hash (RFC 9846, Section 4.1).</summary>
	//= 9147-5.1-C1
	public void ReplaceWithMessageHash(HashKind hash)
	{
		byte[] digest = Hash(hash, Versions.V13);
		Clear();
		_entries.Add(new Entry(HandshakeType.MessageHash, 0, digest));
	}

	public ReadOnlySpan<byte> GetBytes(Versions protocol)
	{
		if (IsEmpty)
		{
			return [];
		}

		bool dtls12 = protocol is Versions.V12 && !IsStream;
		Encoded encoded = dtls12 ? (_dtls12 ??= new Encoded()) : (_dtls13 ??= new Encoded());
		for (; encoded.Count < _entries.Count; ++encoded.Count)
		{
			Write(encoded.Writer, _entries[encoded.Count], dtls12);
		}

		return encoded.Writer.WrittenSpan;
	}

	public byte[] Hash(HashKind hash, Versions protocol)
	{
		return HashFunctions.Hash(hash, GetBytes(protocol));
	}

	public void Hash(HashKind hash, Versions protocol, Span<byte> destination)
	{
		HashFunctions.Hash(hash, GetBytes(protocol), destination);
	}

	/// <summary>The 1.3 transcript hash of a single message, as of a first ClientHello.</summary>
	public static byte[] HashMessage(HashKind hash, HandshakeType type, ReadOnlySpan<byte> body)
	{
		byte[] digest = new byte[HashFunctions.GetLength(hash)];
		WriteMessageHash(hash, [], type, body, 0, digest);
		return digest;
	}

	/// <summary>Hashes one more 1.3 message without changing the transcript. PSK binders omit the tail but count it in the header (RFC 9846, Section 4.3.11.2).</summary>
	public void HashWith(HashKind hash, HandshakeType type, ReadOnlySpan<byte> body, Span<byte> destination, int omitTail = 0)
	{
		WriteMessageHash(hash, GetBytes(Versions.V13), type, body, omitTail, destination);
	}

	private static void WriteMessageHash(HashKind hash, ReadOnlySpan<byte> prefix, HandshakeType type, ReadOnlySpan<byte> body, int omitTail, Span<byte> destination)
	{
		Span<byte> header = stackalloc byte[HandshakeMessage.TlsHeaderSize];
		HandshakeMessage.WriteHeader(header, type, body.Length);
		HashFunctions.Hash(hash, prefix, header, body.Slice(0, body.Length - omitTail), destination);
	}

	//= 6347-4.2.6-1 9147-5.2-C2
	private static void Write(BufferWriter writer, Entry entry, bool dtls12)
	{
		if (dtls12)
		{
			HandshakeMessage.WriteHeader(writer.Reserve(HandshakeMessage.HeaderSize), entry.Type, entry.Body.Length, entry.Sequence, 0, entry.Body.Length);
		}
		else
		{
			HandshakeMessage.WriteHeader(writer.Reserve(HandshakeMessage.TlsHeaderSize), entry.Type, entry.Body.Length);
		}

		writer.WriteBytes(entry.Body);
	}

	private readonly record struct Entry(HandshakeType Type, ushort Sequence, byte[] Body);

	private sealed class Encoded
	{
		public BufferWriter Writer { get; } = new(4096);

		public int Count { get; set; }
	}
}
