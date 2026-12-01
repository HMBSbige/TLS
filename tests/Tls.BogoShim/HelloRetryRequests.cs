using System.Buffers.Binary;
using System.Runtime.InteropServices;

namespace Tls.BogoShim;

/// <summary>Detects HelloRetryRequest on the wire for -expect-hrr and -expect-no-hrr because the session does not expose it.</summary>
/// <remarks>
/// A HelloRetryRequest uses a fixed ServerHello random (RFC 9846, Section 4.2.3) and travels in plaintext, in epoch 0 for DTLS.
/// The runner can fragment it, so the detector gathers the legacy_version and random at the start of each ServerHello across fragments.
/// </remarks>
internal sealed class HelloRetryRequests
{
	private const byte HandshakeContentType = 22;
	private const byte ServerHelloType = 2;
	private const int RecordHeaderLength = 13;
	private const int HandshakeHeaderLength = 12;

	/// <summary>legacy_version and random, the start of a ServerHello body.</summary>
	private const int PrefixLength = 2 + 32;

	private readonly Dictionary<ushort, ServerHelloPrefix> _prefixes = [];

	private static ReadOnlySpan<byte> Random =>
	[
		0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
		0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C
	];

	public bool Seen { get; private set; }

	/// <summary>The server's TLS bytes so far, from the first record on, as a HelloRetryRequest can span several records.</summary>
	private readonly List<byte> _stream = [];

	/// <summary>Inspects the server's next TLS bytes: a HelloRetryRequest is the first handshake message, in plaintext records.</summary>
	public void InspectStream(ReadOnlySpan<byte> bytes)
	{
		if (Seen || _stream.Count > ushort.MaxValue)
		{
			return;
		}

		_stream.AddRange(bytes);
		ReadOnlySpan<byte> records = CollectionsMarshal.AsSpan(_stream);
		List<byte> handshake = [];
		while (records.Length >= 5 && records[0] is HandshakeContentType or 20)
		{
			int length = BinaryPrimitives.ReadUInt16BigEndian(records.Slice(3));
			if (records.Length < 5 + length)
			{
				return;
			}

			if (records[0] is HandshakeContentType)
			{
				handshake.AddRange(records.Slice(5, length));
				if (handshake.Count >= 4 + PrefixLength)
				{
					Seen = handshake[0] is ServerHelloType && CollectionsMarshal.AsSpan(handshake).Slice(4 + 2, 32).SequenceEqual(Random);
					_stream.Clear();
					_stream.Capacity = 0;
					_stream.Add(0xFF);
					return;
				}
			}

			records = records.Slice(5 + length);
		}
	}

	public void Inspect(ReadOnlySpan<byte> datagram)
	{
		while (!Seen && datagram.Length >= RecordHeaderLength)
		{
			// A DTLS 1.3 ciphertext header starts with 0b001 and can omit its length; nothing after it is plaintext.
			if ((datagram[0] & 0xE0) is 0x20)
			{
				return;
			}

			int length = BinaryPrimitives.ReadUInt16BigEndian(datagram.Slice(11));
			if (datagram.Length < RecordHeaderLength + length)
			{
				return;
			}

			if (datagram[0] is HandshakeContentType && BinaryPrimitives.ReadUInt16BigEndian(datagram.Slice(3)) is 0)
			{
				InspectRecord(datagram.Slice(RecordHeaderLength, length));
			}

			datagram = datagram.Slice(RecordHeaderLength + length);
		}
	}

	private void InspectRecord(ReadOnlySpan<byte> record)
	{
		while (record.Length >= HandshakeHeaderLength)
		{
			ushort sequence = BinaryPrimitives.ReadUInt16BigEndian(record.Slice(4));
			int offset = ReadUInt24(record.Slice(6));
			int length = ReadUInt24(record.Slice(9));
			if (record.Length < HandshakeHeaderLength + length)
			{
				return;
			}

			if (record[0] is ServerHelloType && offset < PrefixLength)
			{
				if (!_prefixes.TryGetValue(sequence, out ServerHelloPrefix? prefix))
				{
					prefix = new ServerHelloPrefix();
					_prefixes.Add(sequence, prefix);
				}

				Seen |= prefix.Add(offset, record.Slice(HandshakeHeaderLength, length)) && prefix.Bytes.AsSpan(2).SequenceEqual(Random);
			}

			record = record.Slice(HandshakeHeaderLength + length);
		}
	}

	private static int ReadUInt24(ReadOnlySpan<byte> value)
	{
		return (value[0] << 16) | (value[1] << 8) | value[2];
	}

	private sealed class ServerHelloPrefix
	{
		private readonly bool[] _received = new bool[PrefixLength];

		public byte[] Bytes { get; } = new byte[PrefixLength];

		/// <returns>Whether the whole prefix has arrived.</returns>
		public bool Add(int offset, ReadOnlySpan<byte> fragment)
		{
			for (int i = 0; i < fragment.Length && offset + i < PrefixLength; ++i)
			{
				Bytes[offset + i] = fragment[i];
				_received[offset + i] = true;
			}

			return Array.TrueForAll(_received, static received => received);
		}
	}
}
