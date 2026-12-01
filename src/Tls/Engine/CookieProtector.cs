using System.Buffers;
using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using Tls.Crypto;
using Tls.Protocol;

namespace Tls.Engine;

/// <summary>Issues and verifies stateless cookies (RFC 6347, Section 4.2.1; RFC 9147, Section 5.1).</summary>
/// <remarks>
/// <para>
/// Cookies bind to the client address when known, or to the single-address session that issued them (RFC 9147, Section 11).
/// Keys rotate every <see cref="RotationSeconds" /> seconds and the previous key remains valid for one period, so a cookie lives up to twice that.
/// Encryption conceals the ClientHelloInner hash and ECH outcome in the payload (RFC 9849, Sections 10.8 and 10.10.4).
/// </para>
/// <para>
/// The nonce is derived from the header, payload, ClientHello fields and peer, like an SIV (RFC 5297), not drawn at random.
/// The same ClientHello within a period gets the same cookie, so a retransmission gets the same HelloRetryRequest (RFC 9147, Sections 3.1 and 5.5), while different inputs get different nonces and share no keystream.
/// Each use has its own key, all derived from one secret.
/// </para>
/// </remarks>
internal sealed class CookieProtector : IDisposable
{
	//= 9147-5.1-5 9147-5.1-C4
	private const int RotationSeconds = 30;
	private const int MacLength = 16;
	private const int HeaderLength = 1 + 4;
	private const int NonceLength = 16;

	/// <summary>Room for the MAC and nonce inputs of every cookie this protector issues.</summary>
	private const int MaxStackInputLength = 512;

	private readonly Lock _sync = new();
	private readonly RotatingKeys<CookieKeys> _keys;

	//= 9147-5.1-5 9147-11-4
	public CookieProtector(TimeProvider? time = null)
	{
		_keys = new RotatingKeys<CookieKeys>(RotationSeconds * 1000L, CookieKeys.Create, static keys => keys.Erase(), _sync, time);
	}

	/// <summary>Test hook after key copying releases the lock, when rotation may proceed.</summary>
	internal Action? KeysTaken { get; set; }

	/// <summary>The current key period; a context keeps one set of ECH keys per period so the stateless answers of the period agree.</summary>
	public uint CurrentPeriod
	{
		get
		{
			lock (_sync)
			{
				_keys.GetCurrent(out uint period);
				return period;
			}
		}
	}

	/// <summary>
	/// Creates a cookie: scope, key period, nonce and encrypted payload unless the payload is empty, and a MAC that also covers the bound ClientHello fields and peer.
	/// </summary>
	/// <param name="payload">What the cookie keeps for the server; empty for none.</param>
	/// <param name="hello">The bound ClientHello fields: the random, plus in DTLS 1.2 the fields the second ClientHello repeats.</param>
	/// <param name="scope">What <paramref name="peer" /> identifies.</param>
	/// <param name="peer">The client address for <see cref="CookieScope.Address" />, or the session's identity for <see cref="CookieScope.Session" />.</param>
	/// <param name="period">
	/// The key period of the ECH keys the answer used (<see cref="ContextSettings.EchKeysForFirstHello(out uint?)" />).
	/// Falls back to the current period when null or when that period no longer verifies.
	/// </param>
	//= 6347-4.2.1-11 9147-5.1-C2 9147-5.1-C4 9147-5.5-5 9147-11-3 9147-11-5 9849-10.8-1
	public byte[] Create(ReadOnlySpan<byte> payload, ReadOnlySpan<byte> hello, CookieScope scope, ReadOnlySpan<byte> peer, uint? period = null)
	{
		byte[] cookie = new byte[GetLength(payload.Length)];
		cookie[0] = (byte)scope;
		uint taken;
		Span<byte> keys = stackalloc byte[CookieKeys.Length];
		try
		{
			lock (_sync)
			{
				KeysOf(period, out taken).CopyTo(keys);
			}

			KeysTaken?.Invoke();
			BinaryPrimitives.WriteUInt32BigEndian(cookie.AsSpan(1), taken);
			if (!payload.IsEmpty)
			{
				Span<byte> nonce = cookie.AsSpan(HeaderLength, NonceLength);
				DeriveNonce(CookieKeys.NonceOf(keys), cookie.AsSpan(0, HeaderLength), payload, hello, peer, nonce);
				Crypt(CookieKeys.EncryptionOf(keys), nonce, payload, cookie.AsSpan(HeaderLength + NonceLength, payload.Length));
			}

			ComputeMac(CookieKeys.MacOf(keys), cookie.AsSpan(0, cookie.Length - MacLength), hello, peer, cookie.AsSpan(cookie.Length - MacLength));
			return cookie;
		}
		finally
		{
			CryptographicOperations.ZeroMemory(keys);
		}
	}

	/// <summary>
	/// The bytes a HelloRetryRequest that rejects ECH carries in place of a confirmation (RFC 9849, Section 7.1).
	/// They look random without the key, yet repeat for the same ClientHello within a period, like a real confirmation, so a retransmission gets the same HelloRetryRequest.
	/// </summary>
	/// <param name="clientHello">The body of the ClientHello.</param>
	/// <param name="period">The cookie's key period (<see cref="Create" />); the current one when null.</param>
	//= 9147-5.5-5 9849-7.1-7
	public byte[] DeriveRejectedEchConfirmation(ReadOnlySpan<byte> clientHello, uint? period = null)
	{
		Span<byte> keys = stackalloc byte[CookieKeys.Length];
		try
		{
			lock (_sync)
			{
				KeysOf(period, out _).CopyTo(keys);
			}

			KeysTaken?.Invoke();
			Span<byte> full = stackalloc byte[32];
			HashFunctions.Hmac(HashKind.Sha256, CookieKeys.ConfirmationOf(keys), clientHello, full);
			return full.Slice(0, EchClientHello.ConfirmationLength).ToArray();
		}
		finally
		{
			CryptographicOperations.ZeroMemory(keys);
		}
	}

	/// <summary>The keys of <paramref name="period" /> if still valid, otherwise the current ones.
	/// The caller holds the lock.</summary>
	private CookieKeys KeysOf(uint? period, out uint taken)
	{
		if (period is { } wanted && _keys.TryGet(wanted, out CookieKeys? keys))
		{
			taken = wanted;
			return keys;
		}

		return _keys.GetCurrent(out taken);
	}

	/// <summary>Verifies a cookie and returns its payload, or null when it is forged, stale, or bound to another peer.</summary>
	//= 6347-4.2.1-11 9147-5.1-C4 9147-11-4
	public byte[]? Verify(ReadOnlySpan<byte> cookie, ReadOnlySpan<byte> hello, CookieScope scope, ReadOnlySpan<byte> peer)
	{
		if (cookie.Length is not HeaderLength + MacLength and < HeaderLength + NonceLength + 1 + MacLength || cookie[0] != (byte)scope)
		{
			return null;
		}

		uint period = BinaryPrimitives.ReadUInt32BigEndian(cookie.Slice(1));
		Span<byte> keys = stackalloc byte[CookieKeys.Length];
		try
		{
			lock (_sync)
			{
				if (!_keys.TryGet(period, out CookieKeys? periodKeys))
				{
					return null;
				}

				periodKeys.CopyTo(keys);
			}

			KeysTaken?.Invoke();
			ReadOnlySpan<byte> signed = cookie.Slice(0, cookie.Length - MacLength);
			Span<byte> expected = stackalloc byte[MacLength];
			ComputeMac(CookieKeys.MacOf(keys), signed, hello, peer, expected);
			if (!CryptographicOperations.FixedTimeEquals(expected, cookie.Slice(cookie.Length - MacLength)))
			{
				return null;
			}

			if (cookie.Length is HeaderLength + MacLength)
			{
				return [];
			}

			byte[] payload = new byte[cookie.Length - HeaderLength - NonceLength - MacLength];
			Crypt(CookieKeys.EncryptionOf(keys), cookie.Slice(HeaderLength, NonceLength), cookie.Slice(HeaderLength + NonceLength, payload.Length), payload);
			return payload;
		}
		finally
		{
			CryptographicOperations.ZeroMemory(keys);
		}
	}

	/// <summary>The length of a cookie with a payload of <paramref name="payloadLength" /> bytes.</summary>
	/// <remarks>
	/// An empty payload, as of every DTLS 1.2 cookie, has nothing to encrypt, so the cookie carries no nonce.
	/// </remarks>
	public static int GetLength(int payloadLength)
	{
		return HeaderLength + (payloadLength is 0 ? 0 : NonceLength) + payloadLength + MacLength;
	}

	/// <summary>Whether a cookie claims an address binding, which only a verifier that knows the address can check.</summary>
	public static bool IsAddressBound(ReadOnlySpan<byte> cookie)
	{
		return cookie is [(byte)CookieScope.Address, ..];
	}

	/// <summary>XORs the payload with a keystream of HMAC-SHA256(key, nonce || counter) blocks.</summary>
	//= 9849-10.8-1
	private static void Crypt(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> source, Span<byte> destination)
	{
		Span<byte> input = stackalloc byte[NonceLength + sizeof(uint)];
		nonce.CopyTo(input);
		Span<byte> block = stackalloc byte[32];
		for (int offset = 0; offset < source.Length; offset += block.Length)
		{
			BinaryPrimitives.WriteUInt32BigEndian(input.Slice(NonceLength), (uint)(offset / block.Length));
			HashFunctions.Hmac(HashKind.Sha256, key, input, block);
			for (int i = 0; i < block.Length && offset + i < source.Length; ++i)
			{
				destination[offset + i] = (byte)(source[offset + i] ^ block[i]);
			}
		}

		CryptographicOperations.ZeroMemory(block);
	}

	//= 9849-10.8-1
	private static void DeriveNonce(ReadOnlySpan<byte> key, ReadOnlySpan<byte> header, ReadOnlySpan<byte> payload, ReadOnlySpan<byte> hello, ReadOnlySpan<byte> peer, Span<byte> nonce)
	{
		Hmac(key, header, payload, hello, peer, nonce);
	}

	//= 6347-4.2.1-7 9147-5.1-C2 9147-11-3 9147-11-4
	private static void ComputeMac(ReadOnlySpan<byte> key, ReadOnlySpan<byte> signed, ReadOnlySpan<byte> hello, ReadOnlySpan<byte> peer, Span<byte> mac)
	{
		Hmac(key, [], signed, hello, peer, mac);
	}

	/// <summary>HMAC-SHA256 over <paramref name="prefix" /> and the fields, each after its 4-byte length, truncated to <paramref name="destination" />.</summary>
	/// <remarks>
	/// Each length bounds its field, so no other fields make the same input.
	/// Without them, bytes moved from a cookie into the ClientHello fields and an address of another length would keep its MAC, and the cookie would verify for another client.
	/// The input of a nonce holds the plain payload, so every input is erased.
	/// </remarks>
	[SkipLocalsInit]
	private static void Hmac(ReadOnlySpan<byte> key, ReadOnlySpan<byte> prefix, ReadOnlySpan<byte> first, ReadOnlySpan<byte> second, ReadOnlySpan<byte> third, Span<byte> destination)
	{
		int length = prefix.Length + 3 * sizeof(int) + first.Length + second.Length + third.Length;
		byte[]? rented = length > MaxStackInputLength ? ArrayPool<byte>.Shared.Rent(length) : null;
		Span<byte> input = rented is null ? stackalloc byte[MaxStackInputLength] : rented;
		input = input.Slice(0, length);
		try
		{
			prefix.CopyTo(input);
			Span<byte> rest = Append(input.Slice(prefix.Length), first);
			rest = Append(rest, second);
			_ = Append(rest, third);
			Span<byte> full = stackalloc byte[32];
			HashFunctions.Hmac(HashKind.Sha256, key, input, full);
			full.Slice(0, destination.Length).CopyTo(destination);
		}
		finally
		{
			CryptographicOperations.ZeroMemory(input);
			if (rented is not null)
			{
				ArrayPool<byte>.Shared.Return(rented);
			}
		}

		static Span<byte> Append(Span<byte> destination, ReadOnlySpan<byte> field)
		{
			BinaryPrimitives.WriteInt32BigEndian(destination, field.Length);
			field.CopyTo(destination.Slice(sizeof(int)));
			return destination.Slice(sizeof(int) + field.Length);
		}
	}

	public void Dispose()
	{
		lock (_sync)
		{
			_keys.Dispose();
		}
	}

	/// <summary>The four keys of one period.</summary>
	/// <remarks>
	/// A rotation zeroes keys in place under the lock, so callers copy them under the lock (<see cref="CopyTo" />) and compute with the copy: keys zeroed mid-computation would accept cookies anyone can forge.
	/// Computing under the lock instead would serialize a listener's receive loop with its connections' handshakes.
	/// </remarks>
	private sealed class CookieKeys
	{
		public const int Length = 4 * KeyLength;

		private const int KeyLength = 32;

		private CookieKeys()
		{
		}

		public byte[] Encryption { get; } = new byte[KeyLength];

		public byte[] Nonce { get; } = new byte[KeyLength];

		public byte[] Mac { get; } = new byte[KeyLength];

		public byte[] Confirmation { get; } = new byte[KeyLength];

		public static ReadOnlySpan<byte> EncryptionOf(ReadOnlySpan<byte> copy)
		{
			return copy.Slice(0, KeyLength);
		}

		public static ReadOnlySpan<byte> NonceOf(ReadOnlySpan<byte> copy)
		{
			return copy.Slice(KeyLength, KeyLength);
		}

		public static ReadOnlySpan<byte> MacOf(ReadOnlySpan<byte> copy)
		{
			return copy.Slice(2 * KeyLength, KeyLength);
		}

		public static ReadOnlySpan<byte> ConfirmationOf(ReadOnlySpan<byte> copy)
		{
			return copy.Slice(3 * KeyLength, KeyLength);
		}

		/// <remarks>The secret is uniformly random, so it serves as the HKDF-Expand PRK without HKDF-Extract (RFC 5869, Section 3.3).</remarks>
		public static CookieKeys Create()
		{
			Span<byte> secret = stackalloc byte[32];
			RandomNumberGenerator.Fill(secret);
			CookieKeys keys = new();
			HashFunctions.HkdfExpand(HashKind.Sha256, secret, keys.Encryption, "dtls cookie encryption"u8);
			HashFunctions.HkdfExpand(HashKind.Sha256, secret, keys.Nonce, "dtls cookie nonce"u8);
			HashFunctions.HkdfExpand(HashKind.Sha256, secret, keys.Mac, "dtls cookie mac"u8);
			HashFunctions.HkdfExpand(HashKind.Sha256, secret, keys.Confirmation, "dtls cookie ech confirmation"u8);
			CryptographicOperations.ZeroMemory(secret);
			return keys;
		}

		/// <summary>The caller holds the lock that guards <see cref="Erase" />.</summary>
		public void CopyTo(Span<byte> copy)
		{
			Encryption.CopyTo(copy.Slice(0, KeyLength));
			Nonce.CopyTo(copy.Slice(KeyLength, KeyLength));
			Mac.CopyTo(copy.Slice(2 * KeyLength, KeyLength));
			Confirmation.CopyTo(copy.Slice(3 * KeyLength, KeyLength));
		}

		public void Erase()
		{
			CryptographicOperations.ZeroMemory(Encryption);
			CryptographicOperations.ZeroMemory(Nonce);
			CryptographicOperations.ZeroMemory(Mac);
			CryptographicOperations.ZeroMemory(Confirmation);
		}
	}
}

/// <summary>What a cookie is bound to.</summary>
internal enum CookieScope : byte
{
	Address = 1,

	/// <summary>The issuing session, which serves a single address.</summary>
	Session = 2
}
