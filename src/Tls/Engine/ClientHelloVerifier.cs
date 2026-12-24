using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Threading.RateLimiting;
using Tls.Crypto;
using Tls.Protocol;
using Tls.Records;

namespace Tls.Engine;

/// <summary>Server-side ClientHello negotiation shared by <see cref="DtlsConfiguration.VerifyClientHello(ReadOnlySpan{byte}, System.Net.SocketAddress, Span{byte}, out int)" /> and sessions.</summary>
internal static class ClientHelloVerifier
{
	/// <summary>A ClientHello that fits in one record, as framed from a datagram.</summary>
	public readonly record struct InitialHello(ClientHello Hello, byte[] Body, ushort MessageSequence, ulong RecordSequence);

	public sealed record CookiePayload13(CipherSuiteInfo Suite, TlsKeyExchangeGroup? RetryGroup, byte[] FirstHelloHash, EchCookieState? Ech);

	/// <summary>The key exchange that a 1.3 ClientHello offers, as <see cref="CheckExtensions13" /> checked it.</summary>
	/// <remarks>
	/// Key shares reference key_share directly, avoiding copies of large hybrid keys.
	/// Groups and shares are empty for a PSK-only ClientHello.
	/// <paramref name="PskKe" /> and <paramref name="PskDheKe" /> tell whether psk_key_exchange_modes lists psk_ke (RFC 9846, Section 4.3.9) and psk_dhe_ke, the only mode in which tickets resume.
	/// It describes one ClientHello as ECH left it: never the ClientHelloOuter of an accepted ECH, and after a HelloRetryRequest only the second ClientHello.
	/// </remarks>
	public readonly record struct KeyExchangeOffer13(List<ushort> Groups, List<KeyShareEntry> Shares, bool PreSharedKey, bool PskKe, bool PskDheKe);

	/// <summary>
	/// Checks a ClientHello and writes any answer, as <see cref="DtlsConfiguration.VerifyClientHello(ReadOnlySpan{byte}, System.Net.SocketAddress, Span{byte}, out int)" /> describes.
	/// </summary>
	/// <remarks>
	/// <paramref name="echDecryptionLimiter" /> bounds the ECH decryptions done before a cookie proves the address; null grants every one.
	/// <paramref name="throttled" /> receives whether the limiter refused; the ClientHello then gets no answer, as Invalid.
	/// </remarks>
	//= 5246-7.4.1.2-13 5246-E.1-3 6347-4.2.1-19 7925-18-4 8996-5-5 9147-5.1-12 9147-5.2-4 9147-5.11-2 9147-11-1 9846-4.2.2-20 9846-4.3-2
	//= 9846-E.2-3
	public static DtlsClientHelloStatus Verify(ContextSettings settings, ReadOnlySpan<byte> datagram, ReadOnlySpan<byte> address, Span<byte> destination, out int bytesWritten, RateLimiter? echDecryptionLimiter, out bool throttled)
	{
		bytesWritten = 0;
		throttled = false;
		// An unprotected datagram that is no ClientHello proves nothing and gets no answer (RFC 9147, Section 4.5.2).
		if (!TryFrame(datagram, out byte[] body, out ushort messageSequence, out ulong recordSequence))
		{
			return StartsClientHelloBeyondOneRecord(datagram, out ulong fragmentSequence)
				? Write(EncodePlaintextAlert(TlsAlertDescription.IllegalParameter, fragmentSequence), DtlsClientHelloStatus.Rejected, destination, out bytesWritten)
				: DtlsClientHelloStatus.Invalid;
		}

		byte[] response;
		DtlsClientHelloStatus status;
		try
		{
			InitialHello initial = new(ClientHello.Parse(body), body, messageSequence, recordSequence);
			ClientHello received = initial.Hello;
			Versions offered = SelectProtocol(settings, received);
			// A DTLS 1.3 ClientHello keeps the cookie of a retry in the extension, a DTLS 1.2 one in legacy_cookie.
			byte[]? extension = CountsCookieExtension(settings, received, offered) ? received.FindExtension(ExtensionType.Cookie) : null;
			byte[]? cookie = extension is not null ? ExtensionCodec.ParseCookie(extension) : offered is Versions.V12 && received.Cookie is { Length: > 0 } legacy ? legacy : null;
			if (cookie is not null && settings.Cookies?.Verify(cookie, extension is not null ? received.Random : CookieBinding12(received), CookieScope.Address, address) is not null)
			{
				return DtlsClientHelloStatus.Accepted;
			}

			// An invalid DTLS 1.3 cookie ends the handshake (RFC 9147, Section 5.1); DTLS 1.2 asks for a new one (RFC 6347, Section 4.2.1).
			bool rejected = extension is not null;
			// One snapshot, so the permit check, the decryption and the cookie use the same keys and period even if the ring or clock moves.
			EchKeySnapshot echKeys = settings.EchKeysForFirstHello(out uint? period);
			// The lease is held until the answer is built, so a ConcurrencyLimiter bounds the decryptions running at once.
			using RateLimitLease? lease = !rejected && echDecryptionLimiter is not null && EncryptedClientHelloServer.WouldDecrypt(echKeys, received) ? echDecryptionLimiter.AttemptAcquire() : null;
			if (lease is { IsAcquired: false })
			{
				throttled = true;
				return DtlsClientHelloStatus.Invalid;
			}

			response = rejected ? EncodePlaintextAlert(TlsAlertDescription.IllegalParameter, initial.RecordSequence) : BuildRetry(settings, echKeys, period, initial, address);
			status = rejected ? DtlsClientHelloStatus.Rejected : DtlsClientHelloStatus.CookieRequested;
		}
		catch (AlertException exception)
		{
			// Sends the fatal alert a session would send (RFC 9846, Sections 4.2.1, 4.2.2 and 4.3), so the client stops instead of retransmitting until it times out.
			// The alert is smaller than any ClientHello, so it amplifies nothing.
			response = EncodePlaintextAlert(exception.Alert, recordSequence);
			status = DtlsClientHelloStatus.Rejected;
		}

		return Write(response, status, destination, out bytesWritten);
	}

	private static DtlsClientHelloStatus Write(byte[] response, DtlsClientHelloStatus status, Span<byte> destination, out int bytesWritten)
	{
		if (response.Length > destination.Length)
		{
			throw new ArgumentException("The destination is too small for the cookie response.", nameof(destination));
		}

		response.CopyTo(destination);
		bytesWritten = response.Length;
		return status;
	}

	/// <summary>
	/// Whether the datagram starts a ClientHello that announces more than <see cref="DtlsClientHelloAssembler.MaxMessageSize" /> bytes.
	/// No engine would take it, so it gets the illegal_parameter an engine sends for an oversized handshake message, rather than retransmissions until timeout.
	/// </summary>
	/// <remarks>
	/// The 15-byte alert is shorter than the fragment (25 bytes or more), so it amplifies nothing toward a spoofed source.
	/// Only the first fragment draws it.
	/// RFC 9846, Section 6 names no alert for this case.
	/// </remarks>
	private static bool StartsClientHelloBeyondOneRecord(ReadOnlySpan<byte> datagram, out ulong recordSequence)
	{
		recordSequence = 0;
		if (!TryFrameFragment(datagram, out RawRecord record, out HandshakeFragmentHeader header) || header.FragmentOffset is not 0 || header.Length <= DtlsClientHelloAssembler.MaxMessageSize
			|| header.FragmentLength > header.Length || record.Payload.Length - HandshakeMessage.HeaderSize < header.FragmentLength)
		{
			return false;
		}

		recordSequence = record.Sequence;
		return true;
	}

	/// <summary>Frames an unfragmented ClientHello from the first record of a datagram.</summary>
	/// <exception cref="AlertException">The ClientHello does not decode.</exception>
	public static InitialHello? TryParse(ReadOnlySpan<byte> datagram)
	{
		return TryFrame(datagram, out byte[] body, out ushort messageSequence, out ulong recordSequence) ? new InitialHello(ClientHello.Parse(body), body, messageSequence, recordSequence) : null;
	}

	private static bool TryFrame(ReadOnlySpan<byte> datagram, out byte[] body, out ushort messageSequence, out ulong recordSequence)
	{
		body = [];
		messageSequence = 0;
		recordSequence = 0;
		if (!TryFrameFragment(datagram, out RawRecord record, out HandshakeFragmentHeader header) || header.FragmentOffset is not 0 || header.FragmentLength != header.Length
			|| record.Payload.Length - HandshakeMessage.HeaderSize < header.Length)
		{
			return false;
		}

		body = record.Payload.Slice(HandshakeMessage.HeaderSize, header.Length).ToArray();
		messageSequence = header.Sequence;
		recordSequence = record.Sequence;
		return true;
	}

	/// <summary>
	/// Reads the first record of <paramref name="datagram" /> as a fragment of an unprotected ClientHello.
	/// <paramref name="random" /> receives the client random only when the first fragment contains the entire field.
	/// <paramref name="partial" /> receives whether the fragment holds part of the ClientHello rather than all of it.
	/// </summary>
	public static bool TryReadFragment(ReadOnlySpan<byte> datagram, out ReadOnlySpan<byte> random, out bool partial)
	{
		random = default;
		partial = false;
		if (!TryFrameFragment(datagram, out RawRecord record, out HandshakeFragmentHeader header))
		{
			return false;
		}

		partial = header.FragmentOffset is not 0 || header.FragmentLength != header.Length;
		// The random follows the two-byte legacy_version.
		ReadOnlySpan<byte> fragment = record.Payload.Slice(HandshakeMessage.HeaderSize);
		if (header is { FragmentOffset: 0, FragmentLength: >= 2 + ClientHello.RandomLength } && fragment.Length >= 2 + ClientHello.RandomLength)
		{
			random = fragment.Slice(2, ClientHello.RandomLength);
		}

		return true;
	}

	/// <summary>The first record of a datagram and its handshake header; false unless the record is a fragment of an unprotected ClientHello.</summary>
	//= 9846-E.2-4
	private static bool TryFrameFragment(ReadOnlySpan<byte> datagram, out RawRecord record, out HandshakeFragmentHeader header)
	{
		header = default;
		if (!RecordFramer.TryRead(datagram, 0, out record) || !IsPlaintextHandshake(record) || record.Payload.Length < HandshakeMessage.HeaderSize)
		{
			return false;
		}

		BufferReader reader = new(record.Payload);
		header = HandshakeMessage.ReadHeader(ref reader);
		return header.Type is HandshakeType.ClientHello;
	}

	/// <exception cref="AlertException">protocol_version: legacy_version is not 1.2.</exception>
	//= 5246-E.1-2 5746-3.6-7 7507-3-2 7627-6.4-1 7925-18-1 8701-3.2-2 8701-3.2-3 8996-4-1 8996-4-2 8996-4-5 8996-4-6 8996-5-1 8996-5-2 8996-5-7 8996-6-1 8996-6-2
	//= 8996-6-3 9147-1-C1 9325-3.1.1-2 9325-3.1.1-3 9325-3.1.1-4 9325-3.1.1-7 9325-3.1.2-1 9325-3.1.2-4 9846-4.3.1-3 9846-4.3.1-5 9846-4.3.1-6 9846-4.3.1-7
	//= 9846-4.3.1-8 9846-4.3.1-9 9846-4.3.1-10 9846-9.2-1 9846-9.3-2 9846-9.3-5 9846-E.2-1 9846-E.2-2 9846-E.2-3 9846-E.5-4
	public static Versions SelectProtocol(ContextSettings settings, ClientHello hello)
	{
		// RFC 9846, Section 4.2.2 and Appendix E.5: abort on a legacy_version other than 0x0303 ({254, 253} in DTLS, RFC 9147, Section 5.3), with or without supported_versions.
		// Erratum 9040 to Appendix E.2 removes version tolerance when supported_versions is absent.
		//= 8996-5-5 9846-4.2.2-7 9846-4.3.1-4 9846-E.5-9
		if (hello.LegacyVersion != ProtocolVersion.Version12(settings.IsStream))
		{
			throw AlertException.ProtocolVersion("legacy_version is not 1.2.");
		}

		if (hello.FindExtension(ExtensionType.SupportedVersions) is { } versions)
		{
			List<ushort> offered = ExtensionCodec.ParseUInt16List(versions, 1);
			if (offered.Contains(ProtocolVersion.Version13(settings.IsStream)) && settings.EnabledProtocols.HasFlag(Versions.V13))
			{
				return Versions.V13;
			}

			return offered.Contains(ProtocolVersion.Version12(settings.IsStream)) && settings.EnabledProtocols.HasFlag(Versions.V12) ? Versions.V12 : Versions.None;
		}

		return settings.EnabledProtocols.HasFlag(Versions.V12) ? Versions.V12 : Versions.None;
	}

	/// <summary>Selects the version of the ClientHello that ECH left; a ClientHelloInner must offer 1.3 (RFC 9849, Section 6.1).</summary>
	/// <exception cref="AlertException">protocol_version: no common version.</exception>
	public static Versions SelectProtocol(ContextSettings settings, EchOpening ech)
	{
		Versions protocol = SelectProtocol(settings, ech.Hello);
		if (ech.Outcome is EchOutcome.Accepted && protocol is not Versions.V13)
		{
			throw AlertException.ProtocolVersion("The ClientHelloInner does not offer 1.3, which ECH needs.");
		}

		return protocol is Versions.None ? throw AlertException.ProtocolVersion("No common version.") : protocol;
	}

	/// <summary>Selects a 1.3 suite in server order, preferring PSK-compatible hashes when the server has a resolver and the client offers pre_shared_key.</summary>
	/// <remarks>
	/// <para>
	/// Direct external PSKs use SHA-256, while imported PSKs can use any suite hash with a registered target KDF (RFC 9258, Section 5.1), which excludes SM3.
	/// </para>
	/// <para>
	/// An RFC 8998 suite is taken only when the ClientHello offers its full profile (<see cref="OffersShangMiProfile" />).
	/// Otherwise the suite is skipped, so no common suite fails with handshake_failure (RFC 9846, Section 4.2.1) instead of the illegal_parameter of RFC 8998, Section 3.3.1.2.
	/// </para>
	/// </remarks>
	//= 8442-3-2 8701-3.2-2 8998-3.3.1.2-1 8998-3.3.1.2-2 8998-3.3.1.2-3 9846-4.2.2-13 9846-4.2.3-C1 9846-4.3.11-4 9846-4.3.11-8 9846-9.3-5 9847-D4
	public static CipherSuiteInfo? SelectSuite13(ContextSettings settings, ClientHello hello)
	{
		bool psk = settings.HasPsk && hello.FindExtension(ExtensionType.PreSharedKey) is not null;
		bool? shangMiProfile = null;
		CipherSuiteInfo? fallback = null;
		foreach (CipherSuiteInfo suite in settings.CipherSuites)
		{
			if (suite.Protocol is not Versions.V13 || !hello.CipherSuites.Contains((ushort)suite.Id))
			{
				continue;
			}

			if (suite.IsShangMi && !(shangMiProfile ??= OffersShangMiProfile(hello)))
			{
				continue;
			}

			if (!psk || (settings.UsesPskImporter ? PskImporter.HasTargetKdf(suite.Hash) : suite.Hash is HashKind.Sha256))
			{
				return suite;
			}

			fallback ??= suite;
		}

		return fallback;
	}

	/// <summary>
	/// Whether a ClientHello carries the RFC 8998, Section 3.3.1.1 profile: curveSM2 in supported_groups, and sm2sig_sm3 in signature_algorithms and in signature_algorithms_cert if present.
	/// </summary>
	/// <remarks>A missing curveSM2 key share is not checked here: a HelloRetryRequest asks for it, as for any group.</remarks>
	//= 8998-3.3.1.1-1 8998-3.3.1.1-2 8998-3.3.1.1-3
	public static bool OffersShangMiProfile(ClientHello hello)
	{
		return hello.FindExtension(ExtensionType.SupportedGroups) is { } groups && ExtensionCodec.ParseUInt16List(groups).Contains((ushort)TlsKeyExchangeGroup.CurveSM2)
			&& hello.FindExtension(ExtensionType.SignatureAlgorithms) is { } schemes && ExtensionCodec.ParseUInt16List(schemes).Contains((ushort)TlsSignatureScheme.Sm2SigSm3)
			&& (hello.FindExtension(ExtensionType.SignatureAlgorithmsCert) is not { } certificateSchemes || ExtensionCodec.ParseUInt16List(certificateSchemes).Contains((ushort)TlsSignatureScheme.Sm2SigSm3));
	}

	/// <summary>Whether <paramref name="suite" /> allows <paramref name="group" />: RFC 8998 suites take curveSM2 only (RFC 8998, Section 3.3.1.2).</summary>
	//= 8998-3.3.1.2-5
	public static bool TakesGroup(CipherSuiteInfo suite, TlsKeyExchangeGroup group)
	{
		return !suite.IsShangMi || group is TlsKeyExchangeGroup.CurveSM2;
	}

	/// <summary>
	/// What a DTLS 1.2 cookie binds: the random, then a hash of the fields that the second ClientHello repeats (RFC 6347, Section 4.2.1).
	/// </summary>
	//= 6347-4.2.1-7
	public static byte[] CookieBinding12(ClientHello hello)
	{
		BufferWriter writer = new(64 + 2 * hello.CipherSuites.Count);
		writer.WriteUInt16(hello.LegacyVersion);
		writer.WriteVector8(hello.SessionId);
		ExtensionCodec.WriteUInt16List(writer, hello.CipherSuites);
		writer.WriteVector8(hello.CompressionMethods);
		byte[] binding = new byte[ClientHello.RandomLength + HashFunctions.GetLength(HashKind.Sha256)];
		hello.Random.CopyTo(binding, 0);
		HashFunctions.Hash(HashKind.Sha256, writer.WrittenSpan, binding.AsSpan(ClientHello.RandomLength));
		return binding;
	}

	/// <summary>
	/// Checks the legacy fields of a 1.3 ClientHello (RFC 9147, Section 5.3; RFC 9846, Section 4.2.2).
	/// legacy_version is checked by <see cref="SelectProtocol(ContextSettings, ClientHello)" />.
	/// </summary>
	//= 9147-5.1-C3 9147-5.3-5 9846-4.2.2-16 9846-6-10
	public static void CheckFixedFields13(ClientHello hello)
	{
		if (hello.Cookie.Length is not 0 || hello.CompressionMethods is not [0])
		{
			throw AlertException.IllegalParameter("Invalid 1.3 ClientHello.");
		}
	}

	/// <summary>Checks the extensions a 1.3 ClientHello must send together (RFC 9846, Sections 4.3.8, 4.3.9, 4.3.11 and 9.2).</summary>
	//= 8701-3.2-3 9846-4.2.2-18 9846-4.2.4-3 9846-4.3-9 9846-4.3.3-3 9846-4.3.8-11 9846-4.3.8-19 9846-4.3.9-3 9846-4.3.11-20 9846-6-10
	//= 9846-9.2-14 9846-9.2-17
	public static KeyExchangeOffer13 CheckExtensions13(ClientHello hello)
	{
		byte[]? keyShare = hello.FindExtension(ExtensionType.KeyShare);
		byte[]? supportedGroups = hello.FindExtension(ExtensionType.SupportedGroups);
		bool psk = hello.FindExtension(ExtensionType.PreSharedKey) is not null;
		if ((keyShare is null) != (supportedGroups is null) || (!psk && (supportedGroups is null || hello.FindExtension(ExtensionType.SignatureAlgorithms) is null)))
		{
			throw AlertException.MissingExtension("The ClientHello lacks key_share, supported_groups or signature_algorithms.");
		}

		if (psk && hello.Extensions[^1].Type is not (ushort)ExtensionType.PreSharedKey)
		{
			throw AlertException.IllegalParameter("pre_shared_key must be the last extension.");
		}

		byte[]? modes = hello.FindExtension(ExtensionType.PskKeyExchangeModes);
		if (psk && modes is null)
		{
			throw AlertException.MissingExtension("pre_shared_key without psk_key_exchange_modes.");
		}

		// Refuses an empty list before a HelloRetryRequest rather than after it (RFC 9846, Section 4.3.9).
		// Other modes, such as GREASE, are ignored.
		byte[] pskModes = modes is null ? [] : ExtensionCodec.ParseByteList(modes);
		bool pskKe = pskModes.Contains(ExtensionCodec.PskKeyExchange);
		bool pskDheKe = pskModes.Contains(ExtensionCodec.PskDheKeyExchange);
		if (keyShare is null || supportedGroups is null)
		{
			return new KeyExchangeOffer13([], [], psk, pskKe, pskDheKe);
		}

		List<ushort> groups = ExtensionCodec.ParseUInt16List(supportedGroups);
		List<KeyShareEntry> shares = ExtensionCodec.ParseClientKeyShares(keyShare);
		if (!ListsEach(groups, shares))
		{
			throw AlertException.IllegalParameter("A key share is for a group that supported_groups does not list.");
		}

		return new KeyExchangeOffer13(groups, shares, psk, pskKe, pskDheKe);
	}

	/// <remarks>Both lists can hold thousands of entries before any cookie is checked (<see cref="UInt16Set" />).</remarks>
	[SkipLocalsInit]
	private static bool ListsEach(List<ushort> groups, List<KeyShareEntry> shares)
	{
		UInt16Set listed = new(stackalloc ulong[UInt16Set.Words]);
		foreach (ushort group in CollectionsMarshal.AsSpan(groups))
		{
			_ = listed.Add(group);
		}

		foreach (KeyShareEntry share in CollectionsMarshal.AsSpan(shares))
		{
			if (!listed.Contains(share.Group))
			{
				return false;
			}
		}

		return true;
	}

	/// <summary>Returns the client key share to use, or the group to request in a HelloRetryRequest.</summary>
	/// <remarks>
	/// Server group preference takes precedence over the client's predicted key shares (RFC 9846, Section 4.3.8), preserving a preferred post-quantum group even when it requires a retry.
	/// </remarks>
	//= 8701-3.2-2 8701-3.2-3 8998-3.3.1.1-4 8998-3.3.1.2-5 9846-2.1-1 9846-4.2.1-1 9846-4.2.1-3 9846-4.3.8-2 9846-4.3.8-7 9846-9.2-5 9846-9.3-5
	public static (KeyShareEntry? Share, TlsKeyExchangeGroup? RetryGroup) SelectGroup13(ContextSettings settings, KeyExchangeOffer13 offer, CipherSuiteInfo suite)
	{
		foreach (TlsKeyExchangeGroup group in settings.KeyExchangeGroups)
		{
			if (!TakesGroup(suite, group))
			{
				continue;
			}

			foreach (KeyShareEntry share in offer.Shares)
			{
				if (share.Group == (ushort)group)
				{
					return (share, null);
				}
			}

			if (offer.Groups.Contains((ushort)group))
			{
				return (null, group);
			}
		}

		throw AlertException.HandshakeFailure("No common key exchange group.");
	}

	/// <summary>The first client key share in server preference order that the suite allows, or null; unlike <see cref="SelectGroup13" />, it never asks for a retry.</summary>
	//= 8701-3.2-2 8701-3.2-3 9846-9.3-5
	public static KeyShareEntry? FindShare13(ContextSettings settings, KeyExchangeOffer13 offer, CipherSuiteInfo suite)
	{
		foreach (TlsKeyExchangeGroup group in settings.KeyExchangeGroups)
		{
			if (!TakesGroup(suite, group))
			{
				continue;
			}

			foreach (KeyShareEntry share in offer.Shares)
			{
				if (share.Group == (ushort)group)
				{
					return share;
				}
			}
		}

		return null;
	}

	/// <summary>Whether the client offers its PSK only with psk_ke and the server accepts that, so the handshake needs no key share.</summary>
	//= 8701-3.2-2 8701-3.2-3 9257-6-3 9325-4.1-8 9846-4.2.1-2 9846-4.3.9-4
	public static bool OffersPskOnly(ContextSettings settings, KeyExchangeOffer13 offer)
	{
		return settings.PskWithoutForwardSecrecy && settings.HasPsk && offer is { PreSharedKey: true, PskKe: true, PskDheKe: false };
	}

	/// <summary>
	/// A HelloRetryRequest, with the ECH confirmation when the ClientHello is a ClientHelloInner.
	/// <paramref name="sessionId" /> is, in TLS only, the legacy_session_id to echo; null in DTLS, which never echoes it.
	/// </summary>
	/// <remarks>
	/// RFC 9849, Section 7.2.1: hrr_accept_confirmation is computed with eight zeros in its place, over the ClientHelloInner transcript through this message.
	/// It goes last, after the cookie, whose MAC does not cover it.
	/// A server that rejects ECH sends eight pseudorandom bytes there instead (Section 7.1, <see cref="CookieProtector.DeriveRejectedEchConfirmation" />), kept in the cookie, so both cases look alike (Section 10.10.4).
	/// Rebuilt from the cookie for the second ClientHello, the message comes out the same.
	/// </remarks>
	//= 9147-5-1 9147-5.5-5 9846-4.2.4-1 9846-4.2.4-2 9846-4.2.4-3 9846-4.2.4-12 9846-4.3.2-1 9846-9.2-2 9846-9.2-9 9849-5-5 9849-7.1-7
	public static byte[] BuildHelloRetryRequest(CipherSuiteInfo suite, TlsKeyExchangeGroup? retryGroup, byte[] cookie, EchOpening ech, byte[] firstHelloHash, byte[]? sessionId = null)
	{
		bool stream = sessionId is not null;
		byte[]? echRandom = ech.Confirms ? ech.Hello.Random : null;
		byte[]? echExtension = echRandom is not null ? new byte[EchClientHello.ConfirmationLength] : ech.CookieState?.RetryExtension is { Length: > 0 } random ? random : null;
		List<Extension> extensions = [new(ExtensionType.SupportedVersions, ExtensionCodec.WriteUInt16(ProtocolVersion.Version13(stream)))];
		if (retryGroup is { } group)
		{
			extensions.Add(new Extension(ExtensionType.KeyShare, ExtensionCodec.WriteUInt16((ushort)group)));
		}

		extensions.Add(new Extension(ExtensionType.Cookie, ExtensionCodec.WriteCookie(cookie)));
		if (echExtension is not null)
		{
			extensions.Add(new Extension(ExtensionType.EncryptedClientHello, echExtension));
		}

		byte[] body = new ServerHello
		{
			LegacyVersion = ProtocolVersion.Version12(stream),
			Random = ServerHello.HelloRetryRequestRandom.ToArray(),
			SessionId = sessionId ?? [],
			CipherSuite = (ushort)suite.Id,
			Extensions = extensions
		}.Encode();
		if (echRandom is not null)
		{
			Transcript transcript = new() { IsStream = stream };
			transcript.Add(HandshakeType.MessageHash, 0, firstHelloHash);
			EncryptedClientHello.HelloRetryRequestConfirmation(suite.Hash, echRandom, transcript, body).CopyTo(body, body.Length - EchClientHello.ConfirmationLength);
		}

		return body;
	}

	//= 9147-11-5 9846-4.2.4-9
	public static byte[] CreateCookiePayload13(CipherSuiteInfo suite, TlsKeyExchangeGroup? retryGroup, ReadOnlySpan<byte> firstHelloHash, EchCookieState? ech)
	{
		BufferWriter writer = new(64 + firstHelloHash.Length);
		writer.WriteUInt16((ushort)suite.Id);
		writer.WriteUInt16((ushort)(retryGroup ?? 0));
		writer.WriteBytes(firstHelloHash);
		ech?.Write(writer);
		return writer.ToArray();
	}

	//= 9846-4.2.4-9
	public static CookiePayload13 ParseCookiePayload13(ReadOnlySpan<byte> payload)
	{
		if (payload.Length < 4 || CipherSuiteInfo.Find(BinaryPrimitives.ReadUInt16BigEndian(payload)) is not { Protocol: Versions.V13 } suite || payload.Length < 4 + HashFunctions.GetLength(suite.Hash))
		{
			throw AlertException.IllegalParameter("Invalid cookie.");
		}

		int hashLength = HashFunctions.GetLength(suite.Hash);
		ushort group = BinaryPrimitives.ReadUInt16BigEndian(payload.Slice(2));
		ReadOnlySpan<byte> ech = payload.Slice(4 + hashLength);
		return new CookiePayload13(suite, group is 0 ? null : (TlsKeyExchangeGroup)group, payload.Slice(4, hashLength).ToArray(), ech.IsEmpty ? null : EchCookieState.Read(ech));
	}

	/// <summary>
	/// Whether a record is an unprotected handshake record within the 2^14-byte plaintext limit (RFC 6347, Section 4.1), as an engine would accept it.
	/// </summary>
	//= 6347-4.1-C1
	public static bool IsPlaintextHandshake(RawRecord record)
	{
		return record.IsPlaintextHandshake && record.Payload.Length <= DtlsEngine.MaxPlaintextRecordSize;
	}

	//= 9147-4-2 9846-5.1-15 9846-5.1-21 9846-E.5-10
	public static byte[] EncodePlaintextRecord(HandshakeType type, ushort messageSequence, ReadOnlySpan<byte> body, ulong recordSequence)
	{
		int fragment = HandshakeMessage.HeaderSize + body.Length;
		byte[] record = new byte[RecordProtection.Dtls12HeaderSize + fragment];
		RecordProtection.WriteDtls12Header(record, ContentType.Handshake, ProtocolVersion.Dtls12, recordSequence, fragment);
		HandshakeMessage.WriteHeader(record.AsSpan(RecordProtection.Dtls12HeaderSize), type, body.Length, messageSequence, 0, body.Length);
		body.CopyTo(record.AsSpan(RecordProtection.Dtls12HeaderSize + HandshakeMessage.HeaderSize));
		return record;
	}

	//= 9147-4-2 9846-5.1-10 9846-5.1-15 9846-6-6 9846-E.5-10
	private static byte[] EncodePlaintextAlert(TlsAlertDescription description, ulong recordSequence)
	{
		byte[] record = new byte[RecordProtection.Dtls12HeaderSize + 2];
		RecordProtection.WriteDtls12Header(record, ContentType.Alert, ProtocolVersion.Dtls12, recordSequence, 2);
		record[RecordProtection.Dtls12HeaderSize] = 2;
		record[RecordProtection.Dtls12HeaderSize + 1] = (byte)description;
		return record;
	}

	//= 6347-4.2.1-1 6347-4.2.1-10 9147-11-5
	private static byte[] BuildRetry12(ContextSettings settings, InitialHello initial, ReadOnlySpan<byte> address, uint? period)
	{
		byte[] cookie = Cookies(settings).Create([], CookieBinding12(initial.Hello), CookieScope.Address, address, period);
		return EncodePlaintextRecord(HandshakeType.HelloVerifyRequest, initial.MessageSequence, HelloVerifyRequest.Encode(cookie), initial.RecordSequence);
	}

	/// <summary>
	/// Whether the cookie extension counts: in a 1.3 ClientHello, or in a ClientHelloOuter at a server with ECH keys, since the ClientHelloInner offers only 1.3 (RFC 9849, Section 6.1) and decides the version (Section 7.1).
	/// </summary>
	public static bool CountsCookieExtension(ContextSettings settings, ClientHello hello, Versions protocol)
	{
		return protocol is Versions.V13 || (settings.IsEchClientFacing && hello.FindExtension(ExtensionType.EncryptedClientHello) is [(byte)EchClientHelloType.Outer, ..]);
	}

	/// <summary>
	/// Answers a ClientHello without a valid cookie.
	/// ECH is decided first, before the version (RFC 9849, Section 7.1), so the ClientHello that ECH leaves picks HelloRetryRequest or HelloVerifyRequest.
	/// </summary>
	/// <remarks>
	/// <paramref name="period" /> is the cookie key period of <paramref name="echKeys" />, or null for the current one.
	/// Using one period keeps retransmitted answers identical (RFC 9147, Section 5.5) even when the period ends meanwhile.
	/// </remarks>
	//= 9147-5.5-5
	private static byte[] BuildRetry(ContextSettings settings, EchKeySnapshot echKeys, uint? period, InitialHello initial, ReadOnlySpan<byte> address)
	{
		EchOpening ech = EncryptedClientHelloServer.OpenFirst(settings, echKeys, initial.Hello, initial.Body, period: period);
		return SelectProtocol(settings, ech) is Versions.V13 ? BuildRetry13(settings, initial, ech, address, period) : BuildRetry12(settings, initial, address, period);
	}

	/// <remarks>
	/// The HelloRetryRequest answers the ClientHello as ECH left it.
	/// The cookie keeps what the session needs to decrypt the second ClientHelloOuter, and binds the random of the ClientHello as received.
	/// </remarks>
	//= 9147-5.1-1 9147-5.3-5 9846-4.2.1-4
	private static byte[] BuildRetry13(ContextSettings settings, InitialHello initial, EchOpening ech, ReadOnlySpan<byte> address, uint? period)
	{
		ClientHello hello = ech.Hello;
		CheckFixedFields13(hello);
		KeyExchangeOffer13 offer = CheckExtensions13(hello);
		CipherSuiteInfo suite = SelectSuite13(settings, hello) ?? throw AlertException.HandshakeFailure("No common cipher suite.");
		TlsKeyExchangeGroup? retryGroup = OffersPskOnly(settings, offer) ? null : SelectGroup13(settings, offer, suite).RetryGroup;
		byte[] firstHelloHash = Transcript.HashMessage(suite.Hash, HandshakeType.ClientHello, ech.Body);
		byte[] payload = CreateCookiePayload13(suite, retryGroup, firstHelloHash, ech.CookieState);
		byte[] cookie = Cookies(settings).Create(payload, initial.Hello.Random, CookieScope.Address, address, period);
		return EncodePlaintextRecord(HandshakeType.ServerHello, initial.MessageSequence, BuildHelloRetryRequest(suite, retryGroup, cookie, ech, firstHelloHash), initial.RecordSequence);
	}

	/// <summary>The longest answer that <see cref="Verify" /> writes for a context.</summary>
	/// <remarks>
	/// The worst case is a HelloRetryRequest that asks for a group, with the longest 1.3 hash and, with ECH keys, room for the enc of any KEM, since the ring may later take a key of any KEM.
	/// Every ECH outcome has the same size (<see cref="EchCookieState" />), so a rejection stands for all.
	/// </remarks>
	public static int GetLongestResponse(ContextSettings settings)
	{
		const int framing = RecordProtection.Dtls12HeaderSize + HandshakeMessage.HeaderSize;
		int longest = framing + HelloVerifyRequest.Encode(new byte[CookieProtector.GetLength(0)]).Length;
		CipherSuiteInfo? suite = null;
		foreach (CipherSuiteInfo candidate in settings.CipherSuites)
		{
			if (candidate.Protocol is Versions.V13 && (suite is null || HashFunctions.GetLength(candidate.Hash) > HashFunctions.GetLength(suite.Hash)))
			{
				suite = candidate;
			}
		}

		if (suite is null)
		{
			return longest;
		}

		int encCapacity = settings.IsEchClientFacing ? HpkeKem.MaxPublicKeyLength : HpkeKem.X25519.PublicKeyLength;
		EchCookieState ech = new(EchOutcome.Rejected) { RetryExtension = new byte[EchClientHello.ConfirmationLength], EncCapacity = encCapacity };
		byte[] firstHelloHash = new byte[HashFunctions.GetLength(suite.Hash)];
		byte[] cookie = new byte[CookieProtector.GetLength(CreateCookiePayload13(suite, TlsKeyExchangeGroup.X25519, firstHelloHash, ech).Length)];
		ClientHello hello = new() { Random = new byte[ClientHello.RandomLength], CipherSuites = [], Extensions = [] };
		byte[] retry = BuildHelloRetryRequest(suite, TlsKeyExchangeGroup.X25519, cookie, new EchOpening(hello, [], EchOutcome.Rejected, ech), firstHelloHash);
		return Math.Max(longest, framing + retry.Length);
	}

	private static CookieProtector Cookies(ContextSettings settings)
	{
		return settings.Cookies ?? throw new InvalidOperationException("Only server configurations issue cookies.");
	}
}
