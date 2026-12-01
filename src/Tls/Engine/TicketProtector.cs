//= 7925-7-3
using System.Security.Cryptography;
using Tls.Crypto;

namespace Tls.Engine;

/// <summary>
/// Seals session state into tickets (RFC 5077, Section 4; RFC 9846, Section 4.7.1) and into 1.2 session store records, with AES-256-GCM under either a shared <see cref="TlsResumptionKeyRing" /> or the context's own keys.
/// </summary>
/// <remarks>
/// <para>
/// Layout: use marker, key name, random nonce, ciphertext, tag.
/// The associated data binds the marker, key name, scope and, for a stored session, its session ID, so state opens only for its use, its scope and its own ID.
/// </para>
/// <para>
/// The context's own key rotates every ticket lifetime and the previous key stays valid, so every unexpired ticket still opens.
/// </para>
/// </remarks>
internal sealed class TicketProtector : IDisposable
{
	/// <summary>The scope's length goes in one byte of the associated data.</summary>
	public const int MaxScopeLength = byte.MaxValue;

	/// <summary>RFC 5246, Section 7.4.1.2.</summary>
	private const int MaxSessionIdLength = 32;

	private const int MarkerSize = 2;
	private const int HeaderSize = MarkerSize + ResumptionCipher.NameSize + RecordCipher.NonceSize;
	private const int MaxAssociatedDataSize = MarkerSize + ResumptionCipher.NameSize + 1 + MaxScopeLength + 1 + MaxSessionIdLength;

	private static readonly int TagSize = RecordCipher.GetTagSize(ResumptionCipher.Aead);

	private readonly IResumptionKeys _keys;

	/// <summary>Null when the keys come from a shared ring, which the application owns and disposes.</summary>
	private readonly ContextResumptionKeys? _ownKeys;

	private readonly byte[] _scope;

	/// <param name="lifetime">The maximum ticket lifetime, and the rotation interval of the context's own key.</param>
	/// <param name="sharedKeys">Null for the context's own keys.</param>
	/// <param name="scope">Up to <see cref="MaxScopeLength" /> bytes binding sealed state to protectors with the same scope (<see cref="TlsServerOptionsBase.ResumptionScope" />).</param>
	public TicketProtector(TimeSpan lifetime, TlsResumptionKeyRing? sharedKeys = null, ReadOnlySpan<byte> scope = default)
	{
		ArgumentOutOfRangeException.ThrowIfGreaterThan(scope.Length, MaxScopeLength, nameof(scope));
		Lifetime = lifetime;
		_scope = scope.ToArray();
		if (sharedKeys is null)
		{
			_ownKeys = new ContextResumptionKeys(lifetime);
			_keys = _ownKeys;
		}
		else
		{
			_keys = sharedKeys;
		}
	}

	public TimeSpan Lifetime { get; }

	/// <summary>Test hook: runs for each opening that passes the marker and length checks, to count what a ClientHello costs.</summary>
	internal Action? Decrypting { get; set; }

	/// <summary>Skips decryption of identities that cannot be tickets; a marked one is a ticket only if it opens (RFC 9257, Section 6.1.2).</summary>
	private static ReadOnlySpan<byte> TicketMarker => [0xd7, 0x16];

	private static ReadOnlySpan<byte> StoredSessionMarker => [0xd7, 0x17];

	public static int GetTicketLength(int stateLength)
	{
		return HeaderSize + stateLength + TagSize;
	}

	/// <summary>
	/// Seals the state that <paramref name="createState" /> makes into a ticket; null when it makes none or no key seals now.
	/// </summary>
	/// <param name="createState">Gets the time the sealing key stops opening, which the state must expire by.
	/// Its secret stays the caller's.</param>
	/// <param name="reportMissingKey">True the first time no key sealed since one last did; the caller reports it.</param>
	//= 5077-4-C1 5077-5-C1 5077-5.2-1 5077-5.7-2 9325-3.4-1 9846-4.7.1-17
	public byte[]? Seal(Func<DateTimeOffset, SessionTicketState?> createState, out bool reportMissingKey)
	{
		return Seal(ResumptionUse.Ticket, TicketMarker, [], createState, out reportMissingKey);
	}

	/// <summary>Returns the sealed state, or null when the ticket is forged, damaged, for another scope or under a key that no longer opens.</summary>
	//= 5077-5-C1 5077-5.2-1 5077-5.4-C1 9257-6.1.2-1 9325-3.4-1
	public SessionTicketState? Open(ReadOnlySpan<byte> ticket)
	{
		return Open(ResumptionUse.Ticket, TicketMarker, [], ticket);
	}

	/// <summary>Like <see cref="Seal(Func{DateTimeOffset, SessionTicketState?}, out bool)" />, for a session store record bound to <paramref name="sessionId" />.</summary>
	//= 9325-3.4-1
	public byte[]? SealStoredSession(ReadOnlySpan<byte> sessionId, Func<DateTimeOffset, SessionTicketState?> createState, out bool reportMissingKey)
	{
		ArgumentOutOfRangeException.ThrowIfGreaterThan(sessionId.Length, MaxSessionIdLength, nameof(sessionId));
		return Seal(ResumptionUse.StoredSession, StoredSessionMarker, sessionId, createState, out reportMissingKey);
	}

	//= 9325-3.4-1
	public SessionTicketState? OpenStoredSession(ReadOnlySpan<byte> sessionId, ReadOnlySpan<byte> record)
	{
		return sessionId.Length > MaxSessionIdLength ? null : Open(ResumptionUse.StoredSession, StoredSessionMarker, sessionId, record);
	}

	public void Dispose()
	{
		_ownKeys?.Dispose();
	}

	/// <remarks>
	/// Every handshake of every server sharing the keys takes their lock, so it covers only what needs the key: making the state (whose expiry the key bounds), encoding and encryption.
	/// The nonce and the clock (the application's, for a ring; <see cref="IResumptionKeys.ReadClock" />) are read before it.
	/// </remarks>
	private byte[]? Seal(ResumptionUse use, ReadOnlySpan<byte> marker, ReadOnlySpan<byte> sessionId, Func<DateTimeOffset, SessionTicketState?> createState, out bool reportMissingKey)
	{
		Span<byte> associatedData = stackalloc byte[MaxAssociatedDataSize];
		Span<byte> nonce = stackalloc byte[RecordCipher.NonceSize];
		RandomNumberGenerator.Fill(nonce);
		DateTimeOffset now = _keys.ReadClock();
		lock (_keys.Sync)
		{
			if (_keys.GetSealingKey(now, out reportMissingKey) is not { } key || createState(key.DecryptUntil) is not { } state)
			{
				return null;
			}

			byte[] plaintext = state.Encode();
			try
			{
				byte[] sealedState = new byte[HeaderSize + plaintext.Length + TagSize];
				marker.CopyTo(sealedState);
				key.Name.CopyTo(sealedState.AsSpan(MarkerSize));
				nonce.CopyTo(sealedState.AsSpan(MarkerSize + ResumptionCipher.NameSize));
				int length = WriteAssociatedData(associatedData, sealedState.AsSpan(0, MarkerSize + ResumptionCipher.NameSize), sessionId);
				key.For(use).Encrypt(nonce, plaintext, sealedState.AsSpan(HeaderSize, plaintext.Length), sealedState.AsSpan(HeaderSize + plaintext.Length), associatedData.Slice(0, length));
				return sealedState;
			}
			finally
			{
				CryptographicOperations.ZeroMemory(plaintext);
			}
		}
	}

	private SessionTicketState? Open(ResumptionUse use, ReadOnlySpan<byte> marker, ReadOnlySpan<byte> sessionId, ReadOnlySpan<byte> sealedState)
	{
		if (sealedState.Length <= HeaderSize + TagSize || !sealedState.StartsWith(marker))
		{
			return null;
		}

		Decrypting?.Invoke();
		Span<byte> associatedData = stackalloc byte[MaxAssociatedDataSize];
		int associatedLength = WriteAssociatedData(associatedData, sealedState.Slice(0, MarkerSize + ResumptionCipher.NameSize), sessionId);
		int length = sealedState.Length - HeaderSize - TagSize;
		DateTimeOffset now = _keys.ReadClock();
		byte[] plaintext = new byte[length];
		try
		{
			lock (_keys.Sync)
			{
				if (_keys.FindKey(sealedState.Slice(MarkerSize, ResumptionCipher.NameSize), now) is not { } key
					|| !key.For(use).TryDecrypt(sealedState.Slice(MarkerSize + ResumptionCipher.NameSize, RecordCipher.NonceSize), sealedState.Slice(HeaderSize, length), sealedState.Slice(HeaderSize + length), plaintext, associatedData.Slice(0, associatedLength)))
				{
					return null;
				}
			}

			return SessionTicketState.Decode(plaintext);
		}
		finally
		{
			CryptographicOperations.ZeroMemory(plaintext);
		}
	}

	/// <summary>Marker and key name, then the length-prefixed scope and session ID.</summary>
	private int WriteAssociatedData(Span<byte> destination, ReadOnlySpan<byte> header, ReadOnlySpan<byte> sessionId)
	{
		header.CopyTo(destination);
		int offset = header.Length;
		destination[offset++] = (byte)_scope.Length;
		_scope.CopyTo(destination.Slice(offset));
		offset += _scope.Length;
		destination[offset++] = (byte)sessionId.Length;
		sessionId.CopyTo(destination.Slice(offset));
		return offset + sessionId.Length;
	}
}
