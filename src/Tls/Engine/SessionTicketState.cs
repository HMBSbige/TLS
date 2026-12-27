using CryptoBase.X509;
using System.Buffers;
using System.Security.Cryptography;
using System.Text;
using Tls.Crypto;
using Tls.Protocol;

namespace Tls.Engine;

/// <summary>The session state a server seals into a ticket, or keeps in its session cache.</summary>
internal sealed record SessionTicketState
{
	/// <summary>Changes with the serialized layout.
	/// State of another format does not open, so its client gets a full handshake.</summary>
	private const byte Format = 8;

	private const int ServerNameHashLength = SHA256.HashSizeInBytes;

	public const int ResumptionIdentityLength = SHA256.HashSizeInBytes;

	public required Versions Protocol { get; init; }

	public required CipherSuiteInfo Suite { get; init; }

	/// <summary>Unix milliseconds of the full handshake that resumptions descend from.</summary>
	public required long AuthenticatedAt { get; init; }

	/// <summary>Unix milliseconds: issue time plus the announced lifetime.</summary>
	public required long ExpiresAt { get; init; }

	/// <summary>
	/// Unix milliseconds after which no resumption of this session is allowed.
	/// Resuming never extends it, whatever the server's settings (RFC 9846, Section 4.7.1; RFC 9325, Section 3.4).
	/// </summary>
	public required long ResumableUntil { get; init; }

	/// <summary>1.2: the master secret.
	/// 1.3: the resumption PSK.</summary>
	public required byte[] Secret { get; init; }

	/// <summary>
	/// SHA-256 of the lower-case server name.
	/// Hashing keeps the ticket length independent of the name, since Encrypted Client Hello sends a GREASE PSK identity of the same length in the clear (RFC 9849, Section 6.1.2).
	/// </summary>
	//= 9849-6.1.2-1
	public byte[]? ServerNameHash { get; init; }

	/// <summary>What the client authenticated with, of a chain the leaf alone; null for no credential.</summary>
	public PeerAuthentication? Peer { get; init; }

	/// <summary>The external PSK identity of a 1.2 session, reported again by its resumptions; empty for none.</summary>
	public byte[] PskIdentity { get; init; } = [];

	/// <summary>The <see cref="ContextSettings.ResumptionIdentity" /> of the configuration that authenticated the session.</summary>
	public required byte[] ResumptionIdentity { get; init; }

	public int EncodedLength => 1 + 2 + 2 + 8 + 8 + 8 + 1 + Secret.Length + 1 + ServerNameHashLength + 3 + (Peer?.Encoded.Length ?? 0) + 1 + 2 + 2 + PskIdentity.Length + ResumptionIdentityLength;

	public static byte[]? HashServerName(string? name)
	{
		if (name is null)
		{
			return null;
		}

		byte[] digest = new byte[ServerNameHashLength];
		WriteServerNameHash(name, digest);
		return digest;
	}

	public bool IsForServerName(string? name)
	{
		if (ServerNameHash is null || name is null)
		{
			return ServerNameHash is null && name is null;
		}

		Span<byte> digest = stackalloc byte[ServerNameHashLength];
		WriteServerNameHash(name, digest);
		return CryptographicOperations.FixedTimeEquals(ServerNameHash, digest);
	}

	/// <remarks>Names from <see cref="ExtensionCodec.ParseServerName" /> are ASCII and compare without case (RFC 6066, Section 3).</remarks>
	private static void WriteServerNameHash(string name, Span<byte> digest)
	{
		Span<byte> lower = stackalloc byte[ExtensionCodec.MaxServerNameLength];
		if (Ascii.ToLower(name, lower, out int length) is not OperationStatus.Done)
		{
			throw new ArgumentException("Expected an ASCII server name within the length limit.", nameof(name));
		}

		HashFunctions.Hash(HashKind.Sha256, lower.Slice(0, length), digest);
	}

	/// <summary>A copy with its own secret, so each holder can clear its secret independently.</summary>
	public SessionTicketState Copy()
	{
		return this with { Secret = [.. Secret] };
	}

	/// <summary>Returns the only encoded copy of the secret; the caller erases it.</summary>
	/// <remarks>
	/// The writer is sized exactly and hands over its buffer, so no outgrown buffer or extra copy is left holding the secret (RFC 5246, Section 7.2.2).
	/// </remarks>
	public byte[] Encode()
	{
		BufferWriter writer = new(EncodedLength);
		writer.WriteUInt8(Format);
		writer.WriteUInt16(ProtocolVersion.ToWire(Protocol));
		writer.WriteUInt16((ushort)Suite.Id);
		writer.WriteUInt64((ulong)AuthenticatedAt);
		writer.WriteUInt64((ulong)ExpiresAt);
		writer.WriteUInt64((ulong)ResumableUntil);
		writer.WriteVector8(Secret);
		if (ServerNameHash is null)
		{
			writer.Reserve(1 + ServerNameHashLength).Clear();
		}
		else
		{
			writer.WriteUInt8(1);
			writer.WriteBytes(ServerNameHash);
		}

		writer.WriteVector24((Peer?.Encoded ?? default).Span);
		writer.WriteUInt8((byte)(Peer?.Type ?? default));
		writer.WriteUInt16((ushort)(Peer?.Scheme ?? default));
		writer.WriteVector16(PskIdentity);
		writer.WriteBytes(ResumptionIdentity);
		return writer.TakeBuffer();
	}

	/// <summary>Decodes state that a ticket key authenticated; null if malformed or of another format.</summary>
	public static SessionTicketState? Decode(ReadOnlySpan<byte> data)
	{
		try
		{
			BufferReader reader = new(data);
			if (reader.ReadUInt8() is not Format)
			{
				return null;
			}

			Versions protocol = ProtocolVersion.FromWire(reader.ReadUInt16());
			CipherSuiteInfo? suite = CipherSuiteInfo.Find(reader.ReadUInt16());
			long authenticatedAt = (long)reader.ReadUInt64();
			long expiresAt = (long)reader.ReadUInt64();
			long resumableUntil = (long)reader.ReadUInt64();
			// The secret is copied only once the whole state is valid, so invalid state leaves no copy behind.
			ReadOnlySpan<byte> secret = reader.ReadVector8();
			byte hasServerName = reader.ReadUInt8();
			ReadOnlySpan<byte> serverNameHash = reader.ReadBytes(ServerNameHashLength);
			ReadOnlySpan<byte> peerCredential = reader.ReadVector24();
			TlsCertificateType peerCredentialType = (TlsCertificateType)reader.ReadUInt8();
			TlsSignatureScheme peerScheme = (TlsSignatureScheme)reader.ReadUInt16();
			ReadOnlySpan<byte> pskIdentity = reader.ReadVector16();
			ReadOnlySpan<byte> resumptionIdentity = reader.ReadBytes(ResumptionIdentityLength);
			reader.EnsureEmpty();
			if (suite is null || suite.Protocol != protocol || hasServerName > 1 || !TryReadPeer(peerCredential, peerCredentialType, peerScheme, protocol, out PeerAuthentication? peer))
			{
				return null;
			}

			return new SessionTicketState
			{
				Protocol = protocol,
				Suite = suite,
				AuthenticatedAt = authenticatedAt,
				ExpiresAt = expiresAt,
				ResumableUntil = resumableUntil,
				Secret = secret.ToArray(),
				ServerNameHash = hasServerName is 1 ? serverNameHash.ToArray() : null,
				Peer = peer,
				PskIdentity = pskIdentity.ToArray(),
				ResumptionIdentity = resumptionIdentity.ToArray()
			};
		}
		catch (AlertException)
		{
			return null;
		}
	}

	/// <summary>Reads what the client authenticated with: a credential and the scheme that proved it, or neither.</summary>
	/// <remarks>The signature verified before the state was sealed, so it is not verified again, nor is the scheme matched to the key.</remarks>
	/// <returns>False if one comes without the other, the scheme signs no handshake of <paramref name="protocol" />, or the credential does not decode.</returns>
	private static bool TryReadPeer(ReadOnlySpan<byte> encoded, TlsCertificateType type, TlsSignatureScheme scheme, Versions protocol, out PeerAuthentication? peer)
	{
		peer = null;
		if (encoded.IsEmpty)
		{
			return type is TlsCertificateType.X509 && scheme is 0;
		}

		if (!SignatureSchemes.SignsHandshakes(scheme, protocol))
		{
			return false;
		}

		try
		{
			switch (type)
			{
				case TlsCertificateType.X509:
					peer = new PeerAuthentication(new PeerIdentity([Certificate.Decode(encoded)]), scheme);
					return true;
				case TlsCertificateType.RawPublicKey:
					peer = new PeerAuthentication(SubjectPublicKeyInfo.Decode(encoded), scheme);
					return true;
				default:
					return false;
			}
		}
		catch (ArgumentException)
		{
			return false;
		}
	}
}
