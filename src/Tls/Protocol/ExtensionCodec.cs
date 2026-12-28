//= 9846-4.3-1
using CryptoBase.X509;
using System.Net.Security;
using System.Runtime.CompilerServices;
using System.Text;

namespace Tls.Protocol;

internal static class ExtensionCodec
{
	public const byte PskKeyExchange = 0;

	public const byte PskDheKeyExchange = 1;

	public const int MaxServerNameLength = 255;

	public static byte[] WriteUInt16List(IEnumerable<ushort> values, int lengthSize = 2)
	{
		BufferWriter writer = new(32);
		WriteUInt16List(writer, values, lengthSize);
		return writer.ToArray();
	}

	public static void WriteUInt16List(BufferWriter writer, IEnumerable<ushort> values, int lengthSize = 2)
	{
		int start = writer.BeginVector(lengthSize);
		foreach (ushort value in values)
		{
			writer.WriteUInt16(value);
		}

		writer.EndVector(start, lengthSize);
	}

	//= 9846-4.3-2
	public static List<ushort> ParseUInt16List(ReadOnlySpan<byte> data, int lengthSize = 2)
	{
		return ReadUInt16Items<ushort>(BufferReader.ParseVector(data, lengthSize), "Invalid list.");
	}

	/// <summary><see cref="ParseUInt16List" /> as code points of <typeparamref name="T" />, values that it does not define included.</summary>
	/// <remarks>The public API hands the list out, so nothing can change it.</remarks>
	public static IReadOnlyList<T> ParseCodePoints<T>(ReadOnlySpan<byte> data) where T : unmanaged, Enum
	{
		return ReadUInt16Items<T>(BufferReader.ParseVector(data, sizeof(ushort)), "Invalid list.").AsReadOnly();
	}

	/// <summary>Reads a non-empty list, whose length prefix was already read, of uint16 values or of an enum of them.</summary>
	//= 9846-6-9
	public static List<T> ReadUInt16Items<T>(ReadOnlySpan<byte> list, string error) where T : unmanaged
	{
		if (list.Length is 0 || list.Length % 2 is not 0)
		{
			throw AlertException.Decode(error);
		}

		List<T> values = [with(capacity: list.Length / 2)];
		BufferReader reader = new(list);
		while (!reader.IsEmpty)
		{
			values.Add(Unsafe.BitCast<ushort, T>(reader.ReadUInt16()));
		}

		return values;
	}

	/// <summary>Slices the opaque&lt;1..2^16-1&gt; items out of a list whose length prefix was already read; an empty item is a decode_error.</summary>
	//= 5246-7.4.4-1 9846-4.3.4-1
	public static List<ReadOnlyMemory<byte>> SliceVector16Items(ReadOnlyMemory<byte> list)
	{
		List<ReadOnlyMemory<byte>> items = [];
		BufferReader reader = new(list.Span);
		while (!reader.IsEmpty)
		{
			int length = reader.ReadVector16().Length;
			if (length is 0)
			{
				throw AlertException.Decode("Empty item in a list of opaque<1..2^16-1>.");
			}

			items.Add(list.Slice(reader.Position - length, length));
		}

		// The list may live as long as the connection, so it keeps no spare capacity.
		items.TrimExcess();
		return items;
	}

	public static ushort ParseUInt16(ReadOnlySpan<byte> data)
	{
		BufferReader reader = new(data);
		ushort value = reader.ReadUInt16();
		reader.EnsureEmpty();
		return value;
	}

	public static byte[] WriteUInt16(ushort value)
	{
		return [(byte)(value >> 8), (byte)value];
	}

	public static byte[] WriteClientKeyShares(IEnumerable<KeyShareEntry> entries)
	{
		BufferWriter writer = new(128);
		int start = writer.BeginVector(2);
		foreach (KeyShareEntry entry in entries)
		{
			writer.WriteUInt16(entry.Group);
			writer.WriteVector16(entry.KeyExchange.Span);
		}

		writer.EndVector(start, 2);
		return writer.ToArray();
	}

	/// <summary>Reads the client_shares of a ClientHello's key_share; the key_exchange values are slices of <paramref name="data" />.</summary>
	/// <remarks>
	/// A repeated group is an illegal_parameter (RFC 9846, Section 4.3.8).
	/// A ClientHello not yet checked by a cookie can hold thousands of shares (<see cref="UInt16Set" />).
	/// </remarks>
	//= 8701-3.2-3 9846-4.3-2 9846-4.3.8-11
	[SkipLocalsInit]
	public static List<KeyShareEntry> ParseClientKeyShares(ReadOnlyMemory<byte> data)
	{
		BufferReader list = new(BufferReader.ParseVector(data.Span));
		List<KeyShareEntry> entries = [];
		UInt16Set groups = new(stackalloc ulong[UInt16Set.Words]);
		while (!list.IsEmpty)
		{
			KeyShareEntry entry = ReadKeyShare(data, ref list);
			if (!groups.Add(entry.Group))
			{
				throw RepeatedKeyShare();
			}

			entries.Add(entry);
		}

		return entries;
	}

	private static KeyShareEntry ReadKeyShare(ReadOnlyMemory<byte> data, ref BufferReader list)
	{
		ushort group = list.ReadUInt16();
		int length = list.ReadVector16().Length;
		if (length is 0)
		{
			throw AlertException.Decode("Empty key share.");
		}

		// The list starts after its 2-byte length, and the key ends at the reader's position.
		return new KeyShareEntry(group, data.Slice(2 + list.Position - length, length));
	}

	private static AlertException RepeatedKeyShare()
	{
		return AlertException.IllegalParameter("Duplicate key share group.");
	}

	public static byte[] WriteServerKeyShare(KeyShareEntry entry)
	{
		BufferWriter writer = new(4 + entry.KeyExchange.Length);
		writer.WriteUInt16(entry.Group);
		writer.WriteVector16(entry.KeyExchange.Span);
		return writer.ToArray();
	}

	public static KeyShareEntry ParseServerKeyShare(ReadOnlySpan<byte> data)
	{
		BufferReader reader = new(data);
		ushort group = reader.ReadUInt16();
		byte[] key = reader.ReadVector16().ToArray();
		reader.EnsureEmpty();
		if (key.Length is 0)
		{
			throw AlertException.Decode("Empty key share.");
		}

		return new KeyShareEntry(group, key);
	}

	public static byte[] WriteCookie(ReadOnlySpan<byte> cookie)
	{
		return BufferWriter.EncodeVector(cookie);
	}

	//= 9846-4.3-2
	public static byte[] ParseCookie(ReadOnlySpan<byte> data)
	{
		byte[] cookie = BufferReader.ParseVector(data).ToArray();
		if (cookie.Length is 0)
		{
			throw AlertException.Decode("Empty cookie.");
		}

		return cookie;
	}

	/// <summary>Reads a byte list with a one-byte length, such as psk_key_exchange_modes; empty is a decode_error unless <paramref name="allowEmpty" />.</summary>
	public static byte[] ParseByteList(ReadOnlySpan<byte> data, bool allowEmpty = false)
	{
		byte[] list = BufferReader.ParseVector(data, 1).ToArray();
		if (list.Length is 0 && !allowEmpty)
		{
			throw AlertException.Decode("Empty list.");
		}

		return list;
	}

	public static byte[] WriteByteList(ReadOnlySpan<byte> list)
	{
		return BufferWriter.EncodeVector(list, 1);
	}

	/// <summary>The pre_shared_key extension with zeroed binders, or null if it alone would exceed the extensions vector.</summary>
	public static Extension? CreateClientPreSharedKey(IReadOnlyList<PskIdentity> identities, ReadOnlySpan<int> binderLengths)
	{
		int size = GetClientPreSharedKeySize(identities, binderLengths);
		if (size > ushort.MaxValue - Extension.HeaderSize)
		{
			return null;
		}

		BufferWriter writer = new(size);
		int identityList = writer.BeginVector(2);
		foreach (PskIdentity identity in identities)
		{
			writer.WriteVector16(identity.Identity);
			writer.WriteUInt32(identity.ObfuscatedTicketAge);
		}

		writer.EndVector(identityList, 2);
		int binderList = writer.BeginVector(2);
		foreach (int length in binderLengths)
		{
			int binder = writer.BeginVector(1);
			writer.Reserve(length).Clear();
			writer.EndVector(binder, 1);
		}

		writer.EndVector(binderList, 2);
		return new Extension(ExtensionType.PreSharedKey, writer.TakeBuffer());
	}

	/// <summary>The size of the pre_shared_key extension data that <see cref="CreateClientPreSharedKey" /> writes.</summary>
	public static int GetClientPreSharedKeySize(IReadOnlyList<PskIdentity> identities, ReadOnlySpan<int> binderLengths)
	{
		int size = 2;
		for (int i = 0; i < identities.Count; i++)
		{
			size += 2 + identities[i].Identity.Length + 4;
		}

		return size + GetBindersSize(binderLengths);
	}

	/// <summary>The size of the binders vector, including its length prefix.</summary>
	public static int GetBindersSize(ReadOnlySpan<int> binderLengths)
	{
		int size = 2;
		foreach (int length in binderLengths)
		{
			size += 1 + length;
		}

		return size;
	}

	//= 9846-4.3-2 9846-4.3.11-10 9846-6-9
	public static (List<PskIdentity> Identities, List<byte[]> Binders, int BindersSize) ParseClientPreSharedKey(ReadOnlySpan<byte> data)
	{
		BufferReader reader = new(data);
		BufferReader identityReader = new(reader.ReadVector16());
		int bindersStart = reader.Position;
		BufferReader binderReader = new(reader.ReadVector16());
		int bindersSize = reader.Position - bindersStart;
		reader.EnsureEmpty();
		List<PskIdentity> identities = [];
		while (!identityReader.IsEmpty)
		{
			byte[] identity = identityReader.ReadVector16().ToArray();
			if (identity.Length is 0)
			{
				throw AlertException.Decode("Empty PSK identity.");
			}

			identities.Add(new PskIdentity(identity, identityReader.ReadUInt32()));
		}

		List<byte[]> binders = [];
		while (!binderReader.IsEmpty)
		{
			byte[] binder = binderReader.ReadVector8().ToArray();
			if (binder.Length < 32)
			{
				throw AlertException.Decode("PSK binder too short.");
			}

			binders.Add(binder);
		}

		// RFC 9846, Section 4.3.11: identities<7..2^16-1> and binders<33..2^16-1>.
		// An empty list is a decode_error; a count mismatch is well formed but inconsistent, so it is an illegal_parameter.
		if (identities.Count is 0 || binders.Count is 0)
		{
			throw AlertException.Decode("Empty list of PSK identities or binders.");
		}

		if (identities.Count != binders.Count)
		{
			throw AlertException.IllegalParameter("PSK identities and binders do not match.");
		}

		return (identities, binders, bindersSize);
	}

	//= 6066-3-2 6066-3-3
	public static byte[] WriteServerName(string hostName)
	{
		byte[] name = Encoding.ASCII.GetBytes(hostName);
		BufferWriter writer = new(5 + name.Length);
		int list = writer.BeginVector(2);
		writer.WriteUInt8(0);
		writer.WriteVector16(name);
		writer.EndVector(list, 2);
		return writer.ToArray();
	}

	/// <summary>Returns the host_name entry in lowercase, or null when there is none.</summary>
	//= 6066-3-2 6066-3-3 6066-3-6 6066-3-7 6066-11.1-2 9846-6-9
	public static string? ParseServerName(ReadOnlySpan<byte> data)
	{
		BufferReader list = new(BufferReader.ParseVector(data));
		// RFC 6066, Section 3: server_name_list<1..2^16-1>.
		if (list.IsEmpty)
		{
			throw AlertException.Decode("Empty server_name list.");
		}

		string? hostName = null;
		// RFC 6066, Section 3: at most one name per name_type, including types this side ignores.
		Span<bool> seen = stackalloc bool[byte.MaxValue + 1];
		while (!list.IsEmpty)
		{
			byte type = list.ReadUInt8();
			ReadOnlySpan<byte> name = list.ReadVector16();
			if (seen[type])
			{
				throw AlertException.IllegalParameter($"Two names of name_type {type} in server_name.");
			}

			seen[type] = true;
			if (type is not 0)
			{
				continue;
			}

			// RFC 6066, Section 3: HostName<1..2^16-1>, so empty is a decode_error.
			// A name that parses but exceeds 255 bytes, longer than any DNS name (RFC 1035, Section 2.3.4), is an illegal_parameter.
			if (name.IsEmpty)
			{
				throw AlertException.Decode("Empty host_name.");
			}

			if (name.Length > MaxServerNameLength)
			{
				throw AlertException.IllegalParameter("Invalid server_name.");
			}

			if (name.ContainsAnyExceptInRange((byte)0x21, (byte)0x7e))
			{
				throw AlertException.IllegalParameter("Invalid host name.");
			}

			// Host names are case-insensitive (RFC 4343).
			// Lowercasing gives the configuration selector and ticket binding one string per name.
			hostName = Encoding.ASCII.GetString(name).ToLowerInvariant();
		}

		return hostName;
	}

	//= 7301-3.1-2
	public static byte[] WriteApplicationProtocols(IEnumerable<SslApplicationProtocol> protocols)
	{
		BufferWriter writer = new(32);
		int list = writer.BeginVector(2);
		foreach (SslApplicationProtocol protocol in protocols)
		{
			writer.WriteVector8(protocol.Protocol.Span);
		}

		writer.EndVector(list, 2);
		return writer.ToArray();
	}

	//= 7301-3.1-2 7301-3.1-3
	public static List<SslApplicationProtocol> ParseApplicationProtocols(ReadOnlySpan<byte> data)
	{
		BufferReader list = new(BufferReader.ParseVector(data));
		List<SslApplicationProtocol> protocols = [];
		while (!list.IsEmpty)
		{
			ReadOnlySpan<byte> name = list.ReadVector8();
			if (name.Length is 0)
			{
				throw AlertException.Decode("Empty protocol name.");
			}

			protocols.Add(new SslApplicationProtocol(name.ToArray()));
		}

		if (protocols.Count is 0)
		{
			throw AlertException.Decode("Empty protocol list.");
		}

		return protocols;
	}

	//= 5764-4.1.1-1 5764-4.1.3-1
	public static byte[] WriteUseSrtp(IEnumerable<ushort> profiles)
	{
		BufferWriter writer = new(16);
		WriteUInt16List(writer, profiles);
		writer.WriteVector8([]);
		return writer.ToArray();
	}

	public static (List<ushort> Profiles, byte[] Mki) ParseUseSrtp(ReadOnlySpan<byte> data)
	{
		BufferReader reader = new(data);
		ReadOnlySpan<byte> list = reader.ReadVector16();
		byte[] mki = reader.ReadVector8().ToArray();
		reader.EnsureEmpty();
		return (ReadUInt16Items<ushort>(list, "Invalid SRTP profile list."), mki);
	}

	public static byte[] WriteCertificateAuthorities(IEnumerable<ReadOnlyMemory<byte>> names)
	{
		BufferWriter writer = new();
		WriteCertificateAuthorities(writer, names);
		return writer.ToArray();
	}

	public static void WriteCertificateAuthorities(BufferWriter writer, IEnumerable<ReadOnlyMemory<byte>> names)
	{
		int list = writer.BeginVector(2);
		foreach (ReadOnlyMemory<byte> name in names)
		{
			writer.WriteVector16(name.Span);
		}

		writer.EndVector(list, 2);
	}

	/// <summary>Reads certificate_authorities: authorities&lt;3..2^16-1&gt; of DistinguishedName&lt;1..2^16-1&gt; (RFC 9846, Section 4.3.4), as slices of <paramref name="data" />.</summary>
	/// <remarks>The public API hands the list out, so nothing can change it.</remarks>
	//= 9846-4.3.4-1
	public static IReadOnlyList<ReadOnlyMemory<byte>> ParseCertificateAuthorities(ReadOnlyMemory<byte> data)
	{
		int length = BufferReader.ParseVector(data.Span).Length;
		List<ReadOnlyMemory<byte>> names = SliceVector16Items(data.Slice(data.Length - length));
		return names.Count is not 0 ? names.AsReadOnly() : throw AlertException.Decode("Empty certificate_authorities list.");
	}

	/// <summary>Writes trust_anchors of a ClientHello, a CertificateRequest or EncryptedExtensions: opaque TrustAnchorID&lt;1..32&gt; items in the order given (draft-ietf-tls-trust-anchor-ids-08, Section 5.1).</summary>
	//= draft-ietf-tls-trust-anchor-ids-08-4-C1 draft-ietf-tls-trust-anchor-ids-08-5.1-C1 draft-ietf-tls-trust-anchor-ids-08-5.1-C2
	public static byte[] WriteTrustAnchorIds(IEnumerable<TrustAnchorId> ids)
	{
		BufferWriter writer = new();
		int list = writer.BeginVector(2);
		foreach (TrustAnchorId id in ids)
		{
			writer.WriteVector8(id.Encoded.Span);
		}

		writer.EndVector(list, 2);
		return writer.ToArray();
	}

	/// <summary>Reads what <see cref="WriteTrustAnchorIds" /> writes; <paramref name="allowEmpty" /> for a request, whose list may be empty, but not for EncryptedExtensions (Section 5.1).</summary>
	/// <remarks>The IDs take many times the bytes, so a caller that keeps what a peer sent keeps the bytes and decodes them where it needs the IDs.</remarks>
	/// <exception cref="AlertException">decode_error: the list or an ID does not decode, or the list is empty where it must not be.</exception>
	//= draft-ietf-tls-trust-anchor-ids-08-4-C1 draft-ietf-tls-trust-anchor-ids-08-5.1-1 draft-ietf-tls-trust-anchor-ids-08-5.1-4
	//= draft-ietf-tls-trust-anchor-ids-08-5.1-C1 draft-ietf-tls-trust-anchor-ids-08-5.1-C2 draft-ietf-tls-trust-anchor-ids-08-8-6
	public static IReadOnlyList<TrustAnchorId> ParseTrustAnchorIds(ReadOnlySpan<byte> data, bool allowEmpty)
	{
		BufferReader list = new(BufferReader.ParseVector(data));
		if (list.IsEmpty && !allowEmpty)
		{
			throw AlertException.Decode("trust_anchors of EncryptedExtensions is empty.");
		}

		List<TrustAnchorId> ids = [];
		while (!list.IsEmpty)
		{
			ids.Add(DecodeTrustAnchorId(list.ReadVector8()));
		}

		return ids.AsReadOnly();
	}

	/// <summary>The ID of its binary representation (Section 4); decode_error for other bytes.</summary>
	//= draft-ietf-tls-trust-anchor-ids-08-4-1 draft-ietf-tls-trust-anchor-ids-08-4-2 draft-ietf-tls-trust-anchor-ids-08-8-1
	//= draft-ietf-tls-trust-anchor-ids-08-8-2 draft-ietf-tls-trust-anchor-ids-08-8-4
	public static TrustAnchorId DecodeTrustAnchorId(ReadOnlySpan<byte> encoded)
	{
		try
		{
			return TrustAnchorId.Decode(encoded);
		}
		catch (ArgumentException)
		{
			throw AlertException.Decode("A trust anchor ID does not decode.");
		}
	}
}
