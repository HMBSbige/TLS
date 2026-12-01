using System.Security.Cryptography;

namespace Tls;

/// <summary>
/// A key that seals the tickets and stored sessions of the servers that share it, so that each resumes the others' sessions, and its own after a restart: a public name that sealed data carries, 32 bytes of secret material, and the times it seals and opens between.
/// </summary>
/// <remarks>
/// <para>
/// A key seals from <see cref="EncryptFrom" /> until <see cref="EncryptUntil" />, at most seven days later, as RFC 9325, Section 3.4 has ticket keys rotated "e.g., once every week".
/// It opens what it sealed until <see cref="DecryptUntil" />, at most seven days after that, the longest a ticket lives (RFC 9846, Section 4.7.1).
/// Give a <see cref="TlsResumptionKeyRing" /> the next key before its EncryptFrom, so that every server starts sealing with it at the same moment and already opens what the others seal.
/// A ticket lives no longer than the key that sealed it.
/// </para>
/// <para>
/// The key holds and exposes copies of its inputs, so that the application can store and distribute it.
/// The ring copies what it needs and clears that when the key expires; clearing every other copy is the application's job.
/// </para>
/// </remarks>
//= 9325-3.4-3
public sealed class TlsResumptionKey
{
	/// <summary>The length of the name, in bytes.</summary>
	public const int NameLength = 16;

	/// <summary>The length of the secret material, in bytes.</summary>
	public const int KeyLength = 32;

	/// <summary>The longest a key seals, and the longest it opens after it stops sealing.</summary>
	private static readonly TimeSpan MaxPeriod = TimeSpan.FromDays(7);

	/// <param name="name">
	/// The 16-byte name, which sealed data carries in the clear.
	/// Random, so that other servers' keys do not collide with it (RFC 5077, Section 4), and the same on every server that shares the key.
	/// </param>
	/// <param name="key">The 32 bytes of random secret material.</param>
	/// <param name="encryptFrom">When the key starts to seal.</param>
	/// <param name="encryptUntil">When the key stops sealing: after <paramref name="encryptFrom" /> and at most seven days later.</param>
	/// <param name="decryptUntil">When the ring stops opening sealed data and destroys its copy of the key: not before <paramref name="encryptUntil" />, and at most seven days later.</param>
	/// <exception cref="ArgumentException"><paramref name="name" /> or <paramref name="key" /> has the wrong length.</exception>
	/// <exception cref="ArgumentOutOfRangeException">The times are out of order or too far apart.</exception>
	//= 9325-3.4-3 9325-3.4-4
	public TlsResumptionKey(ReadOnlySpan<byte> name, ReadOnlySpan<byte> key, DateTimeOffset encryptFrom, DateTimeOffset encryptUntil, DateTimeOffset decryptUntil)
	{
		if (name.Length is not NameLength)
		{
			throw new ArgumentException($"The name must be {NameLength} bytes long.", nameof(name));
		}

		if (key.Length is not KeyLength)
		{
			throw new ArgumentException($"The key must be {KeyLength} bytes long.", nameof(key));
		}

		if (encryptUntil <= encryptFrom || encryptUntil - encryptFrom > MaxPeriod)
		{
			throw new ArgumentOutOfRangeException(nameof(encryptUntil), "A key seals for some time and at most seven days (RFC 9325, Section 3.4).");
		}

		if (decryptUntil < encryptUntil || decryptUntil - encryptUntil > MaxPeriod)
		{
			throw new ArgumentOutOfRangeException(nameof(decryptUntil), "A key opens from when it stops sealing until at most seven days later, the longest a ticket lives.");
		}

		Name = name.ToArray();
		Key = key.ToArray();
		EncryptFrom = encryptFrom;
		EncryptUntil = encryptUntil;
		DecryptUntil = decryptUntil;
	}

	/// <summary>The 16-byte name, which sealed data carries in the clear.</summary>
	public ReadOnlyMemory<byte> Name { get; }

	/// <summary>The 32 bytes of secret material.</summary>
	public ReadOnlyMemory<byte> Key { get; }

	/// <summary>When the key starts to seal.</summary>
	public DateTimeOffset EncryptFrom { get; }

	/// <summary>When the key stops sealing.</summary>
	public DateTimeOffset EncryptUntil { get; }

	/// <summary>When the ring stops opening sealed data and destroys its copy of the key.</summary>
	public DateTimeOffset DecryptUntil { get; }

	/// <summary>A key with a random name and random material, for the given times, which must be as the constructor requires.</summary>
	/// <exception cref="ArgumentOutOfRangeException">The times are out of order or too far apart.</exception>
	//= 5077-4-C1 5077-5.5-1 9325-3.4-2
	public static TlsResumptionKey Generate(DateTimeOffset encryptFrom, DateTimeOffset encryptUntil, DateTimeOffset decryptUntil)
	{
		Span<byte> name = stackalloc byte[NameLength];
		Span<byte> key = stackalloc byte[KeyLength];
		RandomNumberGenerator.Fill(name);
		RandomNumberGenerator.Fill(key);
		try
		{
			return new TlsResumptionKey(name, key, encryptFrom, encryptUntil, decryptUntil);
		}
		finally
		{
			CryptographicOperations.ZeroMemory(key);
		}
	}
}
