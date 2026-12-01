using System.Buffers.Binary;
using System.Security.Cryptography;
using Tls.Engine;
using Tls.Protocol;

namespace Tls.Tests;

public class CookieProtectorTests
{
	/// <summary>Where the encrypted payload starts: after the scope, the key period and the nonce.</summary>
	private const int PayloadOffset = 1 + 4 + 16;

	private const int MacLength = 16;

	private static readonly byte[] Address = [2, 0, 0x11, 0x51, 127, 0, 0, 1];
	private static readonly byte[] OtherAddress = [2, 0, 0x11, 0x51, 127, 0, 0, 2];

	[Test]
	[Covers("5077-5.5-1")]
	[Covers("9147-5.1-5")]
	[Covers("9325-3.4-3")]
	[Covers("9325-3.4-4")]
	// RotatingKeys holds the ticket keys of servers of both protocols, and the cookie keys, with no protocol of its own.
	[RunsTls]
	[RunsDtls]
	public async Task RotatingKeys_AreRetiredAtTheEndOfTheirPeriodWithoutUse()
	{
		int[] retired = [0];
		using RotatingKeys<object> keys = new(200, static () => new object(), _ => Interlocked.Increment(ref retired[0]), new Lock());

		// Nothing issues or opens anything with the keys meanwhile.
		for (int attempt = 0; attempt < 150 && Volatile.Read(ref retired[0]) is 0; ++attempt)
		{
			await Task.Delay(20);
		}

		// RFC 9325, Section 3.4: old ticket-encryption keys are destroyed at the end of their validity, not at their next use.
		await Assert.That(Volatile.Read(ref retired[0])).IsGreaterThan(0);
	}

	[Test]
	[Covers("6347-4.2.1-11")]
	[Covers("9147-5.1-C2")]
	[Covers("9147-11-3")]
	[Covers("9147-11-4")]
	public async Task Cookie_OpensOnlyForThePeerItWasIssuedTo()
	{
		using CookieProtector cookies = new();
		byte[] random = RandomNumberGenerator.GetBytes(32);
		byte[] cookie = cookies.Create([7], random, CookieScope.Address, Address);

		// RFC 9147, Section 11: the cookie depends on the client's address.
		await Assert.That(cookies.Verify(cookie, random, CookieScope.Address, Address) is [7]).IsTrue();
		await Assert.That(cookies.Verify(cookie, random, CookieScope.Address, OtherAddress)).IsNull();
		await Assert.That(cookies.Verify(cookie, RandomNumberGenerator.GetBytes(32), CookieScope.Address, Address)).IsNull();
	}

	[Test]
	[Covers("9147-11-3")]
	[Covers("9147-11-4")]
	public async Task CookieWithBytesMovedFromItsBoundFields_DoesNotVerifyForAnotherAddress()
	{
		using CookieProtector cookies = new();
		// A 28-byte address, as of IPv6, whose byte 11 is 16 and whose last 16 bytes stand for the 16-byte address, as of IPv4, of another client; a random whose bytes 10 and 11 read 32, its own length.
		byte[] address = RandomNumberGenerator.GetBytes(28);
		address[11] = 16;
		byte[] random = RandomNumberGenerator.GetBytes(32);
		random[10] = 0;
		random[11] = 32;
		byte[] cookie = cookies.Create([7], random, CookieScope.Address, address);

		// Joined without the length of the cookie's signed part, the MAC input stays the same when the cookie takes 12 more bytes of it and the random and the address shift by as many.
		byte[] forged = [.. cookie.AsSpan(0, cookie.Length - MacLength), 0, 32, .. random.AsSpan(0, 10), .. cookie.AsSpan(cookie.Length - MacLength)];
		byte[] forgedRandom = [.. random.AsSpan(12), (byte)address.Length, .. address.AsSpan(0, 11)];
		byte[] otherAddress = address.AsSpan(12).ToArray();

		await Assert.That(cookies.Verify(forged, forgedRandom, CookieScope.Address, otherAddress)).IsNull();
	}

	[Test]
	[Covers("9147-5.1-5")]
	public async Task Cookie_StillOpensUnderThePreviousKeyAfterARotation()
	{
		ManualTimeProvider time = new();
		using CookieProtector cookies = new(time);
		byte[] random = RandomNumberGenerator.GetBytes(32);
		byte[] cookie = cookies.Create([7], random, CookieScope.Address, Address);

		time.Advance(TimeSpan.FromSeconds(30));

		// The key rotated: a cookie issued now carries the next key period (RFC 9147, Section 5.1, keys with overlapping lifetimes).
		byte[] fresh = cookies.Create([7], random, CookieScope.Address, Address);
		await Assert.That(BinaryPrimitives.ReadUInt32BigEndian(fresh.AsSpan(1))).IsEqualTo(BinaryPrimitives.ReadUInt32BigEndian(cookie.AsSpan(1)) + 1);
		await Assert.That(cookies.Verify(cookie, random, CookieScope.Address, Address) is [7]).IsTrue();
		await Assert.That(cookies.Verify(fresh, random, CookieScope.Address, Address) is [7]).IsTrue();
	}

	[Test]
	[Covers("9147-5.1-C4")]
	public async Task Cookie_ExpiresWhenItsKeyIsTwoPeriodsOld()
	{
		ManualTimeProvider time = new();
		using CookieProtector cookies = new(time);
		byte[] random = RandomNumberGenerator.GetBytes(32);
		// Issued at the start of one key period and at the end of it.
		byte[] early = cookies.Create([], random, CookieScope.Address, Address);
		time.Advance(TimeSpan.FromSeconds(29));
		byte[] late = cookies.Create([], random, CookieScope.Address, Address);

		// RFC 9147, Section 5.1: cookies generated outside a certain interval are refused; here, within 60 seconds of the first.
		time.Advance(TimeSpan.FromSeconds(30.9));
		await Assert.That(cookies.Verify(early, random, CookieScope.Address, Address)).IsNotNull();
		await Assert.That(cookies.Verify(late, random, CookieScope.Address, Address)).IsNotNull();
		time.Advance(TimeSpan.FromSeconds(0.1));
		await Assert.That(cookies.Verify(early, random, CookieScope.Address, Address)).IsNull();
		await Assert.That(cookies.Verify(late, random, CookieScope.Address, Address)).IsNull();
	}

	[Test]
	public async Task SessionCookie_DoesNotPassForAnAddressCookie()
	{
		using CookieProtector cookies = new();
		byte[] random = RandomNumberGenerator.GetBytes(32);
		byte[] cookie = cookies.Create([], random, CookieScope.Session, Address);

		await Assert.That(cookies.Verify(cookie, random, CookieScope.Address, Address)).IsNull();
		await Assert.That(CookieProtector.IsAddressBound(cookie)).IsFalse();
	}

	[Test]
	[Covers("9849-10.8-1")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task Cookie_EncryptsItsPayload(TestProtocol protocol)
	{
		// The payload is what the server settled, such as the hash of a ClientHelloInner, so a cookie shows it to no observer (RFC 9849, Section 10.10.4), not even that the cookie of another ClientHello holds the same payload: the nonce depends on the ClientHello too.
		// A TLS session knows no client address, so its HelloRetryRequest carries a cookie bound to the session, the identity it draws; a DTLS one binds it to the address.
		(CookieScope scope, byte[] peer) = protocol.IsStream ? (CookieScope.Session, RandomNumberGenerator.GetBytes(16)) : (CookieScope.Address, Address);
		using CookieProtector cookies = new(new ManualTimeProvider());
		byte[] random = RandomNumberGenerator.GetBytes(32);
		byte[] payload = [.. Enumerable.Repeat((byte)0x55, 80)];
		byte[] first = cookies.Create(payload, random, scope, peer);
		byte[] other = cookies.Create(payload, RandomNumberGenerator.GetBytes(32), scope, peer);
		byte[] tampered = [.. first];
		tampered[^20] ^= 1;

		await Assert.That(first.AsSpan().IndexOf(payload.AsSpan(0, 8)) < 0).IsTrue();
		await Assert.That(Convert.ToHexString(other, PayloadOffset, payload.Length)).IsNotEqualTo(Convert.ToHexString(first, PayloadOffset, payload.Length));
		await Assert.That(Convert.ToHexString(cookies.Verify(first, random, scope, peer) ?? [])).IsEqualTo(Convert.ToHexString(payload));
		await Assert.That(cookies.Verify(tampered, random, scope, peer)).IsNull();
	}

	[Test]
	[Covers("9147-5.5-5")]
	public async Task Cookie_IsTheSameForTheSameClientHelloWithinAKeyPeriod()
	{
		using CookieProtector cookies = new(new ManualTimeProvider());
		byte[] random = RandomNumberGenerator.GetBytes(32);
		byte[] cookie = cookies.Create([7, 8], random, CookieScope.Address, Address);

		// A retransmitted ClientHello brings the same payload, fields and peer, so it gets the same cookie, and the same HelloRetryRequest (RFC 9147, Section 5.5).
		// These cases vary the payload, ClientHello random, peer address and scope independently to check that each affects nonce derivation, so no two payloads share a keystream.
		await Assert.That(Convert.ToHexString(cookies.Create([7, 8], random, CookieScope.Address, Address))).IsEqualTo(Convert.ToHexString(cookie));
		string[] nonces =
		[
			Nonce(cookie),
			Nonce(cookies.Create([7, 9], random, CookieScope.Address, Address)),
			Nonce(cookies.Create([7, 8], RandomNumberGenerator.GetBytes(32), CookieScope.Address, Address)),
			Nonce(cookies.Create([7, 8], random, CookieScope.Address, OtherAddress)),
			Nonce(cookies.Create([7, 8], random, CookieScope.Session, Address))
		];
		await Assert.That(nonces.Distinct()).Count().IsEqualTo(nonces.Length);
	}

	[Test]
	[Covers("9849-7.1-7")]
	// Servers of both protocols derive it from the body of the ClientHello alone, which it takes as bytes, whatever their framing.
	[RunsTls]
	[RunsDtls]
	public async Task RejectedEchConfirmation_IsTheSameForTheSameClientHelloWithinAKeyPeriod()
	{
		ManualTimeProvider time = new();
		using CookieProtector cookies = new(time);
		byte[] hello = RandomNumberGenerator.GetBytes(200);
		string bytes = Convert.ToHexString(cookies.DeriveRejectedEchConfirmation(hello));

		// RFC 9849, Section 7.1: eight bytes, random to observers, that stand where an accepting server puts its confirmation, which a retransmission of the ClientHello gets again; another ClientHello, or the next key period, gets others.
		await Assert.That(bytes.Length).IsEqualTo(2 * EchClientHello.ConfirmationLength);
		await Assert.That(Convert.ToHexString(cookies.DeriveRejectedEchConfirmation(hello))).IsEqualTo(bytes);
		await Assert.That(Convert.ToHexString(cookies.DeriveRejectedEchConfirmation(RandomNumberGenerator.GetBytes(200)))).IsNotEqualTo(bytes);
		time.Advance(TimeSpan.FromSeconds(30));
		await Assert.That(Convert.ToHexString(cookies.DeriveRejectedEchConfirmation(hello))).IsNotEqualTo(bytes);
	}

	[Test]
	[Covers("9147-11-4")]
	[Arguments(true)]
	[Arguments(false)]
	public async Task CookieVerifiedWhileARotationErasesItsKeys_OpensUnderThoseKeysAlone(bool genuine)
	{
		ManualTimeProvider time = new();
		using CookieProtector cookies = new(time);
		byte[] random = RandomNumberGenerator.GetBytes(32);
		uint period = cookies.CurrentPeriod;
		byte[] cookie = genuine ? cookies.Create([7], random, CookieScope.Address, Address) : ForgeUnderZeroKey(period, random);
		// At the next rotation the cookie's key period falls outside the retained window and its keys are erased.
		time.Advance(TimeSpan.FromSeconds(30));
		RotateWhenKeysAreTaken(cookies, time, TimeSpan.FromSeconds(30));

		byte[]? opened = cookies.Verify(cookie, random, CookieScope.Address, Address);

		// A verification that took the keys before the rotation erased them verifies under them, so the genuine cookie opens and one that anyone can compute under 32 zero bytes does not (RFC 9147, Section 11).
		await Assert.That(genuine ? opened is [7] : opened is null).IsTrue();
	}

	[Test]
	[Covers("9849-10.8-1")]
	[RunsTls]
	[RunsDtls]
	public async Task CookieCreatedWhileARotationErasesItsKeys_IsSealedUnderThoseKeys()
	{
		ManualTimeProvider time = new();
		using CookieProtector cookies = new(time);
		byte[] random = RandomNumberGenerator.GetBytes(32);
		// Two periods at once retire the current keys too.
		RotateWhenKeysAreTaken(cookies, time, TimeSpan.FromSeconds(60));

		byte[] cookie = cookies.Create([.. Enumerable.Repeat((byte)0x55, 32)], random, CookieScope.Address, Address);

		// Keys that the rotation zeroed would seal the payload in a keystream and under a MAC that anyone can compute.
		byte[] zeroKeyPayload = [.. ZeroKeyKeystream(cookie.AsSpan(PayloadOffset - 16, 16)).Select(static value => (byte)(value ^ 0x55))];
		await Assert.That(Convert.ToHexString(cookie, cookie.Length - MacLength, MacLength)).IsNotEqualTo(Convert.ToHexString(ZeroKeyMac(cookie.AsSpan(0, cookie.Length - MacLength), random)));
		await Assert.That(Convert.ToHexString(cookie, PayloadOffset, 32)).IsNotEqualTo(Convert.ToHexString(zeroKeyPayload));
	}

	[Test]
	[Covers("9849-7.1-7")]
	[RunsTls]
	[RunsDtls]
	public async Task RejectedEchConfirmationDerivedWhileARotationErasesItsKey_IsDerivedUnderThatKey()
	{
		ManualTimeProvider time = new();
		using CookieProtector cookies = new(time);
		byte[] hello = RandomNumberGenerator.GetBytes(200);
		RotateWhenKeysAreTaken(cookies, time, TimeSpan.FromSeconds(60));

		byte[] bytes = cookies.DeriveRejectedEchConfirmation(hello);

		// RFC 9849, Section 7.1: the eight bytes are random to observers, which bytes computed under a zeroed key are not.
		await Assert.That(Convert.ToHexString(bytes)).IsNotEqualTo(Convert.ToHexString(HMACSHA256.HashData(new byte[32], hello), 0, EchClientHello.ConfirmationLength));
	}

	/// <summary>Has the next operation that takes keys rotate them by <paramref name="advance" />, once it holds them and has left the lock.</summary>
	private static void RotateWhenKeysAreTaken(CookieProtector cookies, ManualTimeProvider time, TimeSpan advance)
	{
		cookies.KeysTaken = () =>
		{
			cookies.KeysTaken = null;
			time.Advance(advance);
			_ = cookies.CurrentPeriod;
		};
	}

	/// <summary>A cookie of the Address scope for <paramref name="period" /> with a one-byte payload, under a MAC with 32 zero bytes as its key.</summary>
	private static byte[] ForgeUnderZeroKey(uint period, byte[] random)
	{
		byte[] cookie = new byte[PayloadOffset + 1 + MacLength];
		cookie[0] = (byte)CookieScope.Address;
		BinaryPrimitives.WriteUInt32BigEndian(cookie.AsSpan(1), period);
		RandomNumberGenerator.Fill(cookie.AsSpan(5, 16));
		cookie[PayloadOffset] = 7;
		ZeroKeyMac(cookie.AsSpan(0, PayloadOffset + 1), random).CopyTo(cookie, PayloadOffset + 1);
		return cookie;
	}

	/// <summary>
	/// The MAC of a cookie as <see cref="CookieProtector" /> computes it over the signed part, the ClientHello fields and the peer, each after its 4-byte length, under 32 zero bytes.
	/// </summary>
	private static byte[] ZeroKeyMac(ReadOnlySpan<byte> signed, byte[] random)
	{
		byte[] input = [.. Field(signed), .. Field(random), .. Field(Address)];
		return HMACSHA256.HashData(new byte[32], input).AsSpan(0, MacLength).ToArray();

		static byte[] Field(ReadOnlySpan<byte> field)
		{
			byte[] bytes = new byte[sizeof(int) + field.Length];
			BinaryPrimitives.WriteInt32BigEndian(bytes, field.Length);
			field.CopyTo(bytes.AsSpan(sizeof(int)));
			return bytes;
		}
	}

	/// <summary>The first block of the keystream of a cookie's payload as <see cref="CookieProtector" /> computes it from the nonce, under 32 zero bytes.</summary>
	private static byte[] ZeroKeyKeystream(ReadOnlySpan<byte> nonce)
	{
		byte[] input = [.. nonce, 0, 0, 0, 0];
		return HMACSHA256.HashData(new byte[32], input);
	}

	/// <summary>The nonce of a cookie, after its scope and key period.</summary>
	private static string Nonce(byte[] cookie)
	{
		return Convert.ToHexString(cookie, 5, 16);
	}
}
