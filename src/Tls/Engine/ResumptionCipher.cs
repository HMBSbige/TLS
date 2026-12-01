using System.Security.Cryptography;
using Tls.Crypto;

namespace Tls.Engine;

/// <summary>Separate keys per use keep a ticket from opening as a stored session record and vice versa.</summary>
internal enum ResumptionUse
{
	/// <summary>A ticket that the client holds (RFC 5077, Section 4; RFC 9846, Section 4.7.1).</summary>
	Ticket,

	/// <summary>A 1.2 session that a session store holds under its session ID.</summary>
	StoredSession
}

/// <summary>
/// A resumption key: its name, its validity window, and one AES-256-GCM cipher per <see cref="ResumptionUse" />, derived with HKDF-SHA256 (RFC 5869).
/// </summary>
/// <remarks>The ciphers are not thread-safe, so the holder locks around every use.</remarks>
//= 5077-5.5-1 9325-3.4-2
internal sealed class ResumptionCipher : IDisposable
{
	public const int NameSize = 16;

	public const int MaterialSize = 32;

	public const AeadKind Aead = AeadKind.Aes256Gcm;

	private readonly RecordCipher _tickets;
	private readonly RecordCipher _storedSessions;

	private ResumptionCipher(byte[] name, RecordCipher tickets, RecordCipher storedSessions)
	{
		Name = name;
		_tickets = tickets;
		_storedSessions = storedSessions;
	}

	internal static ReadOnlySpan<byte> TicketLabel => "dtls resumption ticket"u8;

	internal static ReadOnlySpan<byte> StoredSessionLabel => "dtls resumption stored session"u8;

	/// <summary>The cleartext key identifier in a ticket or stored session.</summary>
	public byte[] Name { get; }

	/// <remarks>The validity times stay unbounded for a context's own keys, which rotation retires instead.</remarks>
	public DateTimeOffset EncryptFrom { get; set; } = DateTimeOffset.MinValue;

	public DateTimeOffset EncryptUntil { get; set; } = DateTimeOffset.MaxValue;

	/// <summary>Exclusive deadline for opening state under this key and the latest permitted expiry for state it seals.</summary>
	public DateTimeOffset DecryptUntil { get; set; } = DateTimeOffset.MaxValue;

	/// <summary>Derives the ciphers from <paramref name="material" />, which stays the caller's.</summary>
	//= 9325-3.4-1 9325-3.4-2
	public static ResumptionCipher Create(ReadOnlySpan<byte> name, ReadOnlySpan<byte> material)
	{
		Span<byte> pseudorandomKey = stackalloc byte[HashFunctions.GetLength(HashKind.Sha256)];
		Span<byte> key = stackalloc byte[RecordCipher.GetKeySize(Aead)];
		RecordCipher? tickets = null;
		try
		{
			HashFunctions.HkdfExtract(HashKind.Sha256, material, [], pseudorandomKey);
			HashFunctions.HkdfExpand(HashKind.Sha256, pseudorandomKey, key, TicketLabel);
			tickets = RecordCipher.Create(Aead, key);
			HashFunctions.HkdfExpand(HashKind.Sha256, pseudorandomKey, key, StoredSessionLabel);
			return new ResumptionCipher(name.ToArray(), tickets, RecordCipher.Create(Aead, key));
		}
		catch
		{
			tickets?.Dispose();
			throw;
		}
		finally
		{
			CryptographicOperations.ZeroMemory(pseudorandomKey);
			CryptographicOperations.ZeroMemory(key);
		}
	}

	/// <summary>A key with a random name and material, for a context's own use.</summary>
	//= 5077-4-C1 5077-5.5-1 9325-3.4-2
	public static ResumptionCipher Generate()
	{
		Span<byte> name = stackalloc byte[NameSize];
		Span<byte> material = stackalloc byte[MaterialSize];
		RandomNumberGenerator.Fill(name);
		RandomNumberGenerator.Fill(material);
		try
		{
			return Create(name, material);
		}
		finally
		{
			CryptographicOperations.ZeroMemory(material);
		}
	}

	public bool SealsAt(DateTimeOffset now)
	{
		return EncryptFrom <= now && now < EncryptUntil && now < DecryptUntil;
	}

	public RecordCipher For(ResumptionUse use)
	{
		return use is ResumptionUse.Ticket ? _tickets : _storedSessions;
	}

	public void Dispose()
	{
		_tickets.Dispose();
		_storedSessions.Dispose();
	}
}
