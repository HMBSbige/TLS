using CryptoBase.Hpke;
using Tls.Crypto;
using Tls.Protocol;
using CryptographicOperations = System.Security.Cryptography.CryptographicOperations;

namespace Tls.Engine;

/// <summary>The server's ECH decision for a ClientHello (RFC 9849, Section 7).</summary>
internal enum EchOutcome
{
	/// <summary>No extension, or an outer one at a server without ECH keys, which ignores it.</summary>
	None,

	/// <summary>The server decrypted the ClientHelloInner and goes on with it (Section 7.1).</summary>
	Accepted,

	/// <summary>The server has keys but goes on with the ClientHelloOuter and sends retry configs (Section 7.1).</summary>
	Rejected,

	/// <summary>A ClientHelloInner forwarded by a client-facing server, which this keyless backend confirms (Section 7.2).</summary>
	Backend
}

internal static class EchOutcomes
{
	extension(EchOutcome outcome)
	{
		/// <summary>Whether the ServerHello and a HelloRetryRequest confirm ECH (RFC 9849, Section 7.2).</summary>
		public bool Confirms => outcome is EchOutcome.Accepted or EchOutcome.Backend;
	}
}

/// <summary>What a stateless HelloRetryRequest cookie keeps of ECH, so the second ClientHello is handled like the first (RFC 9849, Section 7.1.1).</summary>
/// <remarks>
/// An accepted offer stores the key identifier, suite and enc to reconstruct the HPKE context at the second message's sequence number.
/// <paramref name="KeyId" />, the <see cref="EchServerKey.Id" />, finds the key even after a ring update reorders the keys.
/// Rejected keeps the bytes sent in place of a confirmation.
/// Every outcome is padded to <see cref="EncodedLength" /> (room for the longest enc of the period's keys, <see cref="EchKeySnapshot.EncLength" />), and the cookie is encrypted, so neither its length nor contents reveal whether or with which key the server accepted ECH (Section 10.10.4).
/// </remarks>
internal sealed record EchCookieState(EchOutcome Outcome, byte[] KeyId, EchCipherSuite Suite, byte[] Enc)
{
	/// <summary>Outcome, key ID, cipher suite and enc length.</summary>
	private const int HeaderLength = 1 + EchServerKey.IdLength + 4 + 1;

	/// <summary>The room for the enc, the same for every outcome in a period: <see cref="EchKeySnapshot.EncLength" />.</summary>
	public int EncCapacity { get; init; } = HpkeKem.X25519.PublicKeyLength;

	public int EncodedLength => HeaderLength + EncCapacity;

	/// <summary>The state of an outcome that keeps no key: Rejected or Backend.</summary>
	public EchCookieState(EchOutcome outcome) : this(outcome, [], default, [])
	{
	}

	/// <summary>
	/// Rejected only: the eight encrypted_client_hello bytes of the HelloRetryRequest, so it looks like an acceptance (RFC 9849, Section 7.1).
	/// </summary>
	//= 9849-7.1-7
	public byte[] RetryExtension { get; init; } = [];

	/// <remarks>
	/// Section 7.1 asks for random bytes.
	/// Deriving them under the period's cookie key (<see cref="CookieProtector.DeriveRejectedEchConfirmation" />) keeps them random to observers while a retransmitted ClientHello gets the same HelloRetryRequest (RFC 9147, Section 5.5), as with an acceptance (RFC 9849, Section 10.10.4).
	/// </remarks>
	/// <param name="settings">The settings whose cookie keys derive the bytes.</param>
	/// <param name="clientHello">The body of the ClientHello.</param>
	/// <param name="encCapacity">The room for the enc, as for <see cref="EncCapacity" />.</param>
	/// <param name="period">The cookie key period, as <see cref="CookieProtector.Create" /> takes it.</param>
	//= 9147-5.5-5 9849-7.1-7
	public static EchCookieState Rejected(ContextSettings settings, ReadOnlySpan<byte> clientHello, int encCapacity, uint? period = null)
	{
		return new EchCookieState(EchOutcome.Rejected) { RetryExtension = (settings.Cookies ?? throw new InvalidOperationException()).DeriveRejectedEchConfirmation(clientHello, period), EncCapacity = encCapacity };
	}

	/// <summary>Compares the outcome, key ID, suite and enc by value; the record's own equality compares the arrays by reference.</summary>
	public bool Matches(EchCookieState? other)
	{
		return other is not null && other.Outcome == Outcome && other.KeyId.AsSpan().SequenceEqual(KeyId) && other.Suite == Suite && other.Enc.AsSpan().SequenceEqual(Enc);
	}

	/// <summary>Writes the state zero-padded to <see cref="EncodedLength" /> bytes.</summary>
	//= 9849-10.8-1
	public void Write(BufferWriter writer)
	{
		int start = writer.Length;
		writer.WriteUInt8((byte)Outcome);
		if (Outcome is EchOutcome.Accepted)
		{
			writer.WriteBytes(KeyId);
			writer.WriteUInt16(Suite.Kdf);
			writer.WriteUInt16(Suite.Aead);
			writer.WriteVector8(Enc);
		}
		else if (Outcome is EchOutcome.Rejected)
		{
			writer.WriteBytes(RetryExtension);
		}

		writer.WriteBytes(stackalloc byte[EncodedLength - (writer.Length - start)]);
	}

	/// <remarks>The cookie's authentication vouches for the contents.</remarks>
	/// <exception cref="AlertException">illegal_parameter: the state does not decode.</exception>
	//= 9849-7.1.1-3
	public static EchCookieState Read(ReadOnlySpan<byte> data)
	{
		try
		{
			int capacity = data.Length - HeaderLength;
			if (capacity < HpkeKem.X25519.PublicKeyLength || capacity > HpkeKem.MaxPublicKeyLength)
			{
				throw AlertException.IllegalParameter("Invalid cookie.");
			}

			BufferReader reader = new(data);
			EchOutcome outcome = (EchOutcome)reader.ReadUInt8();
			EchCookieState state = outcome switch
			{
				EchOutcome.Accepted => new EchCookieState(outcome, reader.ReadBytes(EchServerKey.IdLength).ToArray(), new EchCipherSuite(reader.ReadUInt16(), reader.ReadUInt16()), reader.ReadVector8().ToArray()),
				EchOutcome.Rejected => new EchCookieState(outcome) { RetryExtension = reader.ReadBytes(EchClientHello.ConfirmationLength).ToArray() },
				EchOutcome.Backend => new EchCookieState(outcome),
				_ => throw AlertException.IllegalParameter("Invalid cookie.")
			};
			return state with { EncCapacity = capacity };
		}
		catch (AlertException)
		{
			throw AlertException.IllegalParameter("Invalid cookie.");
		}
	}
}

/// <summary>
/// The ClientHello a server goes on with and what it made of encrypted_client_hello.
/// <paramref name="CookieState" /> is what a HelloRetryRequest cookie keeps, or null.
/// </summary>
internal sealed record EchOpening(ClientHello Hello, byte[] Body, EchOutcome Outcome, EchCookieState? CookieState)
{
	public bool Confirms => Outcome.Confirms;
}

/// <summary>The server side of Encrypted Client Hello (RFC 9849, Section 7): which ClientHello the handshake goes on with.</summary>
internal static class EncryptedClientHelloServer
{
	/// <summary>Whether <see cref="OpenFirst" /> would try to decrypt: an outer extension names the config_id and suite of one of the keys.</summary>
	public static bool WouldDecrypt(EchKeySnapshot keys, ClientHello hello)
	{
		if (keys.Keys.Length is 0 || hello.FindExtension(ExtensionType.EncryptedClientHello) is not { } data)
		{
			return false;
		}

		EchClientHello extension;
		try
		{
			extension = EchClientHello.Parse(data);
		}
		catch (AlertException)
		{
			return false;
		}

		if (extension.Type is EchClientHelloType.Outer)
		{
			foreach (EchServerKey key in keys.Keys)
			{
				if (Names(extension, key))
				{
					return true;
				}
			}
		}

		return false;
	}

	/// <summary>Whether an outer extension names the config_id and one of the cipher suites of <paramref name="key" />.</summary>
	private static bool Names(EchClientHello extension, EchServerKey key)
	{
		return key.Config.ConfigId == extension.ConfigId && key.Config.CipherSuites.Contains(extension.CipherSuite);
	}

	/// <summary>Takes the first ClientHello of a handshake, decrypting a ClientHelloOuter with <paramref name="keys" /> (RFC 9849, Section 7.1).</summary>
	/// <remarks>
	/// Candidates are the keys whose config_id and cipher suite match.
	/// The server tries the next candidate if decryption fails or the KEM rejects enc, and rejects ECH if no candidate succeeds.
	/// A decrypted ClientHelloInner that fails the Section 7.1 checks aborts the handshake.
	/// <paramref name="decrypt" /> false rejects a ClientHelloOuter without trying the keys.
	/// <paramref name="period" /> is the cookie key period of <paramref name="keys" />, from which a rejection derives its bytes.
	/// </remarks>
	/// <exception cref="AlertException">
	/// The extension or the ClientHelloInner is invalid, or comes in the wrong form for the server's ECH role; internal_error once the ring is disposed.
	/// </exception>
	//= 9180-5.2-3 9180-5.2-4 9180-9.7.1-2 9849-4.1-1 9849-4.1-2 9849-5-2 9849-7-2 9849-7-3 9849-7-4 9849-7.1-2 9849-7.1-4 9849-7.1-6
	//= 9849-7.2-1
	public static EchOpening OpenFirst(ContextSettings settings, EchKeySnapshot keys, ClientHello hello, byte[] body, bool decrypt = true, uint? period = null)
	{
		if (hello.FindExtension(ExtensionType.EncryptedClientHello) is not { } data)
		{
			return new EchOpening(hello, body, EchOutcome.None, null);
		}

		EchClientHello extension = EchClientHello.Parse(data);
		if (extension.Type is EchClientHelloType.Inner)
		{
			// RFC 9849, Section 7: a ClientHelloInner never comes from the network to a server that decrypts ECH itself, even while its ring is empty.
			return !settings.IsEchClientFacing ? new EchOpening(hello, body, EchOutcome.Backend, new EchCookieState(EchOutcome.Backend))
				: throw AlertException.IllegalParameter("A server with ECH keys got an inner encrypted_client_hello.");
		}

		// RFC 9849, Section 7: a backend of split mode gets ClientHelloInners alone, from the client-facing server.
		if (settings.EchBackend)
		{
			throw AlertException.IllegalParameter("A backend of split mode got an outer encrypted_client_hello.");
		}

		// Going on without ECH would reveal the server name.
		if (keys.IsDisposed)
		{
			throw RingDisposed();
		}

		// An empty ring offers no ECH: ignore the extension and send no retry configs.
		if (keys.Keys.Length is 0)
		{
			return new EchOpening(hello, body, EchOutcome.None, null);
		}

		if (!decrypt)
		{
			return new EchOpening(hello, body, EchOutcome.Rejected, EchCookieState.Rejected(settings, body, keys.EncLength, period));
		}

		byte[]? additionalData = null;
		foreach (EchServerKey key in keys.Keys)
		{
			if (!Names(extension, key))
			{
				continue;
			}

			// The ring may destroy a key after the snapshot: an old key counts as one that does not decrypt, but a disposed ring fails the handshake.
			using HpkeRecipientContext? context = SetUpRecipient(key, extension.Enc, extension.CipherSuite, out bool destroyed);
			if (destroyed && IsRingDisposed(settings))
			{
				throw RingDisposed();
			}

			additionalData ??= EncryptedClientHello.OuterAdditionalData(body, hello.IsStream);
			if (context is null || !Hpke.TryOpen(context, additionalData, extension.Payload, out byte[]? encoded))
			{
				continue;
			}

			(ClientHello inner, byte[] innerBody) = EncryptedClientHello.DecodeInner(encoded, hello);
			return new EchOpening(inner, innerBody, EchOutcome.Accepted, new EchCookieState(EchOutcome.Accepted, key.Id, extension.CipherSuite, extension.Enc) { EncCapacity = keys.EncLength });
		}

		// RFC 9849, Section 7.1: GREASE or a stale config; go on with the ClientHelloOuter and send retry configs.
		return new EchOpening(hello, body, EchOutcome.Rejected, EchCookieState.Rejected(settings, body, keys.EncLength, period));
	}

	/// <summary>
	/// Processes the second ClientHello according to the ECH outcome recorded in the HelloRetryRequest cookie (RFC 9849, Section 7.1.1).
	/// <paramref name="state" /> is what the cookie keeps, or null when the first ClientHello had no encrypted_client_hello that counted.
	/// </summary>
	/// <remarks>
	/// <para>
	/// After an acceptance, the second ClientHelloOuter must carry encrypted_client_hello (missing_extension) with the same config_id and suite and an empty enc (illegal_parameter), and its payload must open with the first HPKE context (decrypt_error).
	/// After a rejection, or none, nothing is decrypted.
	/// A ClientHelloInner must be followed by another.
	/// </para>
	/// <para>
	/// The key is found by ID among current keys and those an update left out; the ring keeps the latter longer than a cookie lives.
	/// A ring disposed since the first ClientHello fails any second ClientHelloOuter with internal_error.
	/// </para>
	/// </remarks>
	/// <exception cref="AlertException">The extension or the ClientHelloInner is invalid or inconsistent with the first; internal_error once the ring is disposed.</exception>
	//= 9180-5.2-3 9180-5.2-4 9180-9.7.1-1 9180-9.7.1-2 9180-9.7.1-4 9849-7-3 9849-7.1.1-1 9849-7.1.1-2 9849-7.1.1-3 9849-7.1.1-4
	public static EchOpening OpenSecond(ContextSettings settings, ClientHello hello, byte[] body, EchCookieState? state)
	{
		EchClientHello? extension = hello.FindExtension(ExtensionType.EncryptedClientHello) is { } data ? EchClientHello.Parse(data) : null;
		if (extension is { Type: EchClientHelloType.Outer } && IsRingDisposed(settings))
		{
			throw RingDisposed();
		}

		switch (state)
		{
			case { Outcome: EchOutcome.Accepted }:
				if (extension is null)
				{
					throw AlertException.MissingExtension("The second ClientHelloOuter lacks encrypted_client_hello.");
				}

				EchServerKey key = settings.FindEchKey(state.KeyId) ?? throw KeyGone(settings);
				if (extension.Type is not EchClientHelloType.Outer || extension.ConfigId != key.Config.ConfigId || extension.CipherSuite != state.Suite || extension.Enc.Length is not 0)
				{
					throw AlertException.IllegalParameter("The second ClientHelloOuter changes the config_id or cipher suite of encrypted_client_hello, or has an enc.");
				}

				// Rebuild the first context from its enc; the second payload is its second message.
				using (HpkeRecipientContext context = SetUpRecipient(key, state.Enc, state.Suite, out bool destroyed) ?? throw (destroyed ? KeyGone(settings) : AlertException.IllegalParameter("Invalid cookie.")))
				{
					context.SequenceNumber = 1;
					if (!Hpke.TryOpen(context, EncryptedClientHello.OuterAdditionalData(body, hello.IsStream), extension.Payload, out byte[]? encoded))
					{
						throw AlertException.DecryptError("The second ClientHelloInner does not decrypt.");
					}

					(ClientHello inner, byte[] innerBody) = EncryptedClientHello.DecodeInner(encoded, hello);
					return new EchOpening(inner, innerBody, EchOutcome.Accepted, state);
				}
			case { Outcome: EchOutcome.Backend }:
				return extension is { Type: EchClientHelloType.Inner } ? new EchOpening(hello, body, EchOutcome.Backend, state)
					: throw AlertException.IllegalParameter("The second ClientHello lacks the inner encrypted_client_hello of the first.");
			default:
				if (extension is { Type: EchClientHelloType.Inner })
				{
					throw AlertException.IllegalParameter(!settings.IsEchClientFacing ? "The second ClientHello has an inner encrypted_client_hello that the first lacked." : "A server with ECH keys got an inner encrypted_client_hello.");
				}

				if (extension is not null && settings.EchBackend)
				{
					throw AlertException.IllegalParameter("A backend of split mode got an outer encrypted_client_hello.");
				}

				// A rejection stays one.
				// After none, a ClientHelloOuter is rejected when the keys pinned for the cookie key period are non-empty: that set, not the ring's current one, decides whether ECH is offered.
				// The retry configs come from the ring's current set (EchKeySnapshot.RetryConfigsWithin), since they serve future handshakes.
				bool rejected = extension is not null && (state is { Outcome: EchOutcome.Rejected } || settings.EchKeysForFirstHello().Keys.Length is not 0);
				return new EchOpening(hello, body, rejected ? EchOutcome.Rejected : EchOutcome.None, state);
		}
	}

	/// <summary>
	/// Sets up the HPKE recipient context (RFC 9180, Section 5.1.1) from a copy of the private key, so the ring may destroy the key meanwhile (<see cref="EchServerKey.TryCopyPrivateKey" />).
	/// </summary>
	/// <returns>The context; null when the KEM refuses the enc or the key, or the key was destroyed.</returns>
	private static HpkeRecipientContext? SetUpRecipient(EchServerKey key, ReadOnlySpan<byte> enc, EchCipherSuite suite, out bool destroyed)
	{
		Span<byte> privateKey = stackalloc byte[HpkeKem.MaxPrivateKeyLength].Slice(0, key.Kem.PrivateKeyLength);
		try
		{
			destroyed = !key.TryCopyPrivateKey(privateKey);
			return destroyed ? null : key.Kem.SetupBaseRecipient(enc, privateKey, suite.Kdf, suite.Aead, key.Config.HpkeInfo);
		}
		finally
		{
			CryptographicOperations.ZeroMemory(privateKey);
		}
	}

	public static bool IsRingDisposed(ContextSettings settings)
	{
		return settings.CurrentEchKeys.IsDisposed;
	}

	private static AlertException RingDisposed()
	{
		return AlertException.InternalError("The ring of the server's ECH keys was disposed.");
	}

	/// <summary>internal_error for a disposed ring; otherwise decrypt_error, as the key was left out longer ago than a cookie lives.</summary>
	private static AlertException KeyGone(ContextSettings settings)
	{
		return IsRingDisposed(settings) ? RingDisposed() : AlertException.DecryptError("The ECH key that decrypted the first ClientHello is gone.");
	}
}
