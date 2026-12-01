namespace Tls.Protocol;

/// <summary>NewSessionTicket in 1.2 (RFC 5077, Section 3.3) and 1.3 (RFC 9846, Section 4.7.1).</summary>
internal sealed class NewSessionTicketMessage
{
	/// <summary>The longest ticket lifetime in seconds: seven days (RFC 9846, Section 4.7.1).</summary>
	public const uint MaxLifetimeSeconds = 604800;

	public uint LifetimeSeconds { get; init; }

	/// <summary>1.3 only.</summary>
	public uint AgeAdd { get; init; }

	/// <summary>1.3 only.</summary>
	public byte[] Nonce { get; init; } = [];

	public required byte[] Ticket { get; init; }

	/// <summary>(D)TLS 1.3: GREASE for the reserved one-byte extension the server adds (RFC 8701, Section 4.1), or null.</summary>
	public Grease? Grease { get; init; }

	public byte[] Encode12()
	{
		BufferWriter writer = new(6 + Ticket.Length);
		writer.WriteUInt32(LifetimeSeconds);
		writer.WriteVector16(Ticket);
		return writer.ToArray();
	}

	//= 8701-4.1-4
	public byte[] Encode13()
	{
		BufferWriter writer = new(13 + Nonce.Length + Ticket.Length);
		writer.WriteUInt32(LifetimeSeconds);
		writer.WriteUInt32(AgeAdd);
		writer.WriteVector8(Nonce);
		writer.WriteVector16(Ticket);
		Extension.WriteList(writer, Grease is { } grease ? [new Extension(grease.SecondExtension, [0])] : []);
		return writer.ToArray();
	}

	public static NewSessionTicketMessage Parse12(ReadOnlySpan<byte> body)
	{
		BufferReader reader = new(body);
		uint lifetime = reader.ReadUInt32();
		byte[] ticket = reader.ReadVector16().ToArray();
		reader.EnsureEmpty();
		return new NewSessionTicketMessage { LifetimeSeconds = lifetime, Ticket = ticket };
	}

	/// <summary>Parses a 1.3 ticket; early_data is ignored, as 0-RTT is not supported.</summary>
	/// <remarks>A lifetime over seven days is capped at seven (RFC 9846, Section 4.7.1).</remarks>
	//= 8701-4.2-1 8701-4.2-3 9846-4.3.11.1-1 9846-4.7.1-13 9846-4.7.1-18 9846-9.3-6
	public static NewSessionTicketMessage Parse13(ReadOnlySpan<byte> body)
	{
		BufferReader reader = new(body);
		uint lifetime = reader.ReadUInt32();
		uint ageAdd = reader.ReadUInt32();
		byte[] nonce = reader.ReadVector8().ToArray();
		byte[] ticket = reader.ReadVector16().ToArray();
		foreach (Extension extension in Extension.ParseList(reader.ReadVector16()))
		{
			// Unknown extensions are ignored (RFC 9846, Section 4.7.1).
			ExtensionRules.CheckContext(extension, ExtensionContext.NewSessionTicket);
		}

		reader.EnsureEmpty();
		if (ticket.Length is 0)
		{
			throw AlertException.Decode("Empty session ticket.");
		}

		return new NewSessionTicketMessage { LifetimeSeconds = Math.Min(lifetime, MaxLifetimeSeconds), AgeAdd = ageAdd, Nonce = nonce, Ticket = ticket };
	}
}
