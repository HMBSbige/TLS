using Tls.Crypto;
using Tls.Protocol;

namespace Tls.Engine;

/// <summary>
/// The ECH keys of a <see cref="TlsEncryptedClientHelloKeyRing" /> at one moment.
/// A context decrypts first ClientHellos with one snapshot per cookie period, and a session uses one for its handshake (RFC 9849, Section 7.1).
/// </summary>
/// <remarks>
/// Immutable.
/// The ring owns the keys and destroys a removed one some time after the update, once cookies and handshakes no longer need it.
/// </remarks>
internal sealed class EchKeySnapshot
{
	/// <summary>No keys: the server offers no ECH.</summary>
	public static readonly EchKeySnapshot Empty = new([], []);

	/// <summary>A disposed ring: handshakes fail rather than go on without ECH.</summary>
	public static readonly EchKeySnapshot Disposed = new([], [], disposed: true);

	/// <summary>
	/// The most that EncryptedExtensions carries besides encrypted_client_hello and trust_anchors, each extension at its longest with its header: ALPN with one 255-byte name (RFC 7301, Section 3.1), supported_groups with every <see cref="TlsKeyExchangeGroup" />, both certificate type answers, record_size_limit, an empty server_name, and use_srtp with one profile and no MKI (RFC 5764, Section 4.1.3).
	/// </summary>
	/// <remarks>
	/// The server sends nothing else there, not even GREASE (RFC 8701, Section 3).
	/// trust_anchors, which answers that of a ClientHelloOuter, is as long as the IDs of the server's certificates make it.
	/// </remarks>
	public static readonly int OtherEncryptedExtensionsLength = Extension.HeaderSize + 2 + 1 + 255
		+ Extension.HeaderSize + 2 + (2 * Enum.GetValues<TlsKeyExchangeGroup>().Length)
		+ (2 * (Extension.HeaderSize + 1))
		+ Extension.HeaderSize + 2
		+ Extension.HeaderSize
		+ Extension.HeaderSize + 2 + 2 + 1;

	/// <summary>
	/// The longest retry config a ring accepts: what the 65535 bytes of EncryptedExtensions (RFC 9846, Section 4.4.1) leave after the encrypted_client_hello header, the ECHConfigList length (RFC 9849, Section 5) and <see cref="OtherEncryptedExtensionsLength" />.
	/// </summary>
	/// <remarks>So the first retry config fits (<see cref="RetryConfigsWithin" />), unless a long trust_anchors takes its room; all of them together may not.</remarks>
	public static readonly int MaxRetryConfigLength = ushort.MaxValue - Extension.HeaderSize - 2 - OtherEncryptedExtensionsLength;

	/// <summary><paramref name="isRetryConfig" /> tells, per key of <paramref name="keys" />, whether it goes in retry_configs; an update may change this for a key it keeps.</summary>
	public EchKeySnapshot(EchServerKey[] keys, bool[] isRetryConfig, bool disposed = false)
	{
		Keys = keys;
		IsDisposed = disposed;
		_retryKeys = [.. keys.Where((_, index) => isRetryConfig[index])];
		_allRetryConfigs = 2 + _retryKeys.Sum(static key => (long)key.Config.Raw.Length) <= ushort.MaxValue - Extension.HeaderSize ? EchConfig.EncodeList(_retryKeys.Select(static key => key.Config.Raw)) : null;
		EncLength = keys.Aggregate(HpkeKem.X25519.PublicKeyLength, static (longest, key) => Math.Max(longest, key.Kem.PublicKeyLength));
	}

	private readonly EchServerKey[] _retryKeys;

	/// <summary>All retry configs, encoded once for the common case; null when they exceed what any EncryptedExtensions can carry.</summary>
	private readonly byte[]? _allRetryConfigs;

	/// <summary>In the order handshakes try them and retry_configs lists them.</summary>
	public EchServerKey[] Keys { get; }

	/// <summary>
	/// The ECHConfigList to send when the server rejects ECH (RFC 9849, Section 7.1), within <paramref name="room" /> bytes including its length.
	/// It holds the retry configs that <paramref name="decrypting" /> also decrypts, or all of them when it decrypts none; all when they fit, otherwise each that still fits, in set order.
	/// <paramref name="decrypting" /> is the snapshot pinned for first ClientHellos during the cookie period, and may be this set.
	/// </summary>
	/// <remarks>
	/// <para>
	/// Null without keys (an empty or disposed ring): an ECHConfigList holds at least one config (Section 4), and a nonempty ring holds a retry config.
	/// </para>
	/// <para>
	/// The client retries at once, and only once (Section 6.1.6), but first ClientHellos decrypt with the cookie period's set (<see cref="ContextSettings.EchKeysForFirstHello()" />), which picks up an update only at the next period.
	/// The server withholds retry configs unavailable in the pinned snapshot so the retry can decrypt.
	/// When the period's set holds none of the retry configs, as after an update that replaced every key, all go.
	/// </para>
	/// <para>
	/// Without trust_anchors the first always fits, as the ring caps each retry config at <see cref="MaxRetryConfigLength" /> and the server's room is at least 2 bytes more.
	/// </para>
	/// </remarks>
	/// <exception cref="EncodingLimitException">No retry config fits beside trust_anchors; without one, the client would take ECH for disabled (Section 6.1.6).</exception>
	//= 9849-5-3 9849-7.1-8
	public byte[]? RetryConfigsWithin(int room, EchKeySnapshot decrypting)
	{
		if (Keys.Length is 0)
		{
			return null;
		}

		EchServerKey[] retryKeys = ReferenceEquals(decrypting, this) ? _retryKeys : [.. _retryKeys.Where(decrypting.Decrypts)];
		if (retryKeys.Length is 0 || retryKeys.Length == _retryKeys.Length)
		{
			retryKeys = _retryKeys;
			if (_allRetryConfigs is { } all && all.Length <= room)
			{
				return all;
			}
		}

		List<byte[]> fitting = [];
		int left = room - 2;
		foreach (EchServerKey key in retryKeys)
		{
			if (key.Config.Raw.Length <= left)
			{
				fitting.Add(key.Config.Raw);
				left -= key.Config.Raw.Length;
			}
		}

		return fitting.Count is not 0 ? EchConfig.EncodeList(fitting) : throw new EncodingLimitException(2 + retryKeys.Min(static key => key.Config.Raw.Length), room);
	}

	/// <summary>Whether this set holds <paramref name="key" /> or a key with the same config.</summary>
	private bool Decrypts(EchServerKey key)
	{
		foreach (EchServerKey held in Keys)
		{
			if (ReferenceEquals(held, key) || held.Config.Raw.AsSpan().SequenceEqual(key.Config.Raw))
			{
				return true;
			}
		}

		return false;
	}

	/// <summary>Whether the ring was disposed while contexts still used it.</summary>
	public bool IsDisposed { get; }

	/// <summary>
	/// The longest enc among the keys' KEMs, at least X25519's 32 bytes.
	/// Every ECH state in the period's cookies reserves this much, so the cookie length does not reveal which key, if any, decrypted the ClientHello (RFC 9849, Section 10.10.4).
	/// </summary>
	public int EncLength { get; }
}
