using System.Security.Cryptography;
using Tls.Crypto;
using Tls.Protocol;

namespace Tls.Engine;

/// <summary>
/// The parts of Encrypted Client Hello (RFC 9849) that clients and servers share: EncodedClientHelloInner, ClientHelloOuterAAD, and the confirmations.
/// </summary>
internal static class EncryptedClientHello
{
	/// <summary>legacy_version plus the first 24 bytes of the random.</summary>
	private const int ServerHelloConfirmationOffset = 2 + ClientHello.RandomLength - EchClientHello.ConfirmationLength;

	/// <summary>
	/// The ClientHello inside an EncodedClientHelloInner (RFC 9849, Section 5.1): an empty legacy_session_id, and the contiguous run of extensions repeated from the ClientHelloOuter replaced with ech_outer_extensions.
	/// The run is the <paramref name="compressedCount" /> extensions of <paramref name="inner" /> from <paramref name="compressedStart" />; zero omits ech_outer_extensions.
	/// </summary>
	//= 9849-5.1-2 9849-5.1-3 9849-5.1-5
	public static ClientHello CompressInner(ClientHello inner, int compressedStart, int compressedCount)
	{
		List<Extension> extensions = [.. inner.Extensions.Take(compressedStart)];
		if (compressedCount is not 0)
		{
			extensions.Add(new Extension(ExtensionType.EchOuterExtensions, EchClientHello.EncodeOuterExtensions([.. inner.Extensions.Skip(compressedStart).Take(compressedCount).Select(static extension => extension.Type)])));
		}

		extensions.AddRange(inner.Extensions.Skip(compressedStart + compressedCount));
		return new ClientHello { LegacyVersion = inner.LegacyVersion, Random = inner.Random, CipherSuites = inner.CipherSuites, CompressionMethods = inner.CompressionMethods, Extensions = extensions, IsStream = inner.IsStream };
	}

	/// <summary>
	/// The padding of RFC 9849, Section 6.1.3: up to <paramref name="maximumNameLength" /> for the server name, then up to a multiple of 32 bytes.
	/// <paramref name="serverNameLength" /> is the server_name length in the ClientHelloInner, or null without one.
	/// </summary>
	//= 9849-5.1-1 9849-6.1.3-1 9849-6.1.3-2 9849-6.1.3-3 9849-10.11-1
	public static int GetPaddingLength(int encodedLength, int? serverNameLength, int maximumNameLength)
	{
		// Without server_name, M + 9 bytes is the size of the extension with an M-byte name.
		int padding = serverNameLength is { } length ? Math.Max(0, maximumNameLength - length) : maximumNameLength + 9;
		int total = encodedLength + padding;
		return padding + 31 - (total - 1) % 32;
	}

	/// <summary>
	/// Rebuilds the ClientHelloInner from an EncodedClientHelloInner and its ClientHelloOuter (RFC 9849, Section 5.1), with the checks of Section 7.1.
	/// </summary>
	/// <remarks>Referenced extensions are found in one forward pass over the ClientHelloOuter, as in Appendix A, so the work is linear.</remarks>
	/// <exception cref="AlertException">illegal_parameter for an invalid ClientHelloInner; decode_error for one that does not decode.</exception>
	//= 9849-5.1-4 9849-5.1-6 9849-5.1-7 9849-5.1-8 9849-7.1-5
	public static (ClientHello Hello, byte[] Body) DecodeInner(ReadOnlySpan<byte> encoded, ClientHello outer)
	{
		ClientHello encodedHello = ClientHello.Parse(encoded, out int length, outer.IsStream);
		if (encoded.Slice(length).ContainsAnyExcept((byte)0))
		{
			throw AlertException.IllegalParameter("The padding of the EncodedClientHelloInner is not zero.");
		}

		List<Extension> extensions = [];
		foreach (Extension extension in encodedHello.Extensions)
		{
			if (extension.Type is not (ushort)ExtensionType.EchOuterExtensions)
			{
				extensions.Add(extension);
				continue;
			}

			int next = 0;
			foreach (ushort type in EchClientHello.ParseOuterExtensions(extension.Data))
			{
				if (type is (ushort)ExtensionType.EncryptedClientHello)
				{
					throw AlertException.IllegalParameter("ech_outer_extensions references encrypted_client_hello.");
				}

				while (next < outer.Extensions.Count && outer.Extensions[next].Type != type)
				{
					++next;
				}

				if (next == outer.Extensions.Count)
				{
					throw AlertException.IllegalParameter($"ech_outer_extensions references extension {type}, which the ClientHelloOuter lacks or lists earlier.");
				}

				extensions.Add(outer.Extensions[next++]);
			}
		}

		// legacy_session_id comes from the ClientHelloOuter, since the EncodedClientHelloInner leaves it empty.
		// Parsing the rebuilt message checks it like any ClientHello, including duplicate extensions that expansion introduced.
		byte[] body = new ClientHello { LegacyVersion = encodedHello.LegacyVersion, Random = encodedHello.Random, SessionId = outer.SessionId, Cookie = encodedHello.Cookie, CipherSuites = encodedHello.CipherSuites, CompressionMethods = encodedHello.CompressionMethods, Extensions = extensions, IsStream = outer.IsStream }.Encode();
		ClientHello inner = ClientHello.Parse(body, outer.IsStream);
		if (inner.FindExtension(ExtensionType.EncryptedClientHello) is not [(byte)EchClientHelloType.Inner])
		{
			throw AlertException.IllegalParameter("The ClientHelloInner lacks the inner encrypted_client_hello.");
		}

		// RFC 9849, Section 7.1: refuse a ClientHelloInner that offers (D)TLS 1.2 or below, including by omitting supported_versions.
		if (inner.FindExtension(ExtensionType.SupportedVersions) is not { } versions || ExtensionCodec.ParseUInt16List(versions, lengthSize: 1).Exists(version => outer.IsStream
			? version is >= ProtocolVersion.Ssl30 and <= ProtocolVersion.Tls12
			: version is ProtocolVersion.Dtls12 or ProtocolVersion.Dtls10))
		{
			throw AlertException.IllegalParameter("The ClientHelloInner offers (D)TLS 1.2 or below.");
		}

		return (inner, body);
	}

	/// <summary>
	/// ClientHelloOuterAAD (RFC 9849, Section 5.2): the ClientHelloOuter <paramref name="outerBody" /> with its encrypted_client_hello payload zeroed.
	/// <paramref name="stream" /> marks a TLS ClientHello, without the DTLS cookie field.
	/// </summary>
	/// <exception cref="AlertException">decode_error: no outer encrypted_client_hello that decodes.</exception>
	public static byte[] OuterAdditionalData(ReadOnlySpan<byte> outerBody, bool stream = false)
	{
		byte[] additionalData = outerBody.ToArray();
		(int offset, int length) = FindPayload(additionalData, stream);
		additionalData.AsSpan(offset, length).Clear();
		return additionalData;
	}

	/// <summary>Tests: replaces the zero-filled ClientHelloOuter placeholder with the sealed payload of equal length (RFC 9849, Section 6.1.1).</summary>
	public static void WritePayload(byte[] outerBody, ReadOnlySpan<byte> payload, bool stream = false)
	{
		(int offset, int length) = FindPayload(outerBody, stream);
		if (length != payload.Length)
		{
			throw new InvalidOperationException("The sealed payload does not fill the placeholder.");
		}

		payload.CopyTo(outerBody.AsSpan(offset));
	}

	/// <summary>
	/// accept_confirmation (RFC 9849, Section 7.2), with the "dtls13" label prefix in DTLS (RFC 9147, Section 5.9).
	/// </summary>
	/// <param name="hash">The hash of the cipher suite.</param>
	/// <param name="innerRandom">The ClientHelloInner random, which keys the confirmation.</param>
	/// <param name="transcript">The ClientHelloInner transcript through the ClientHello.</param>
	/// <param name="serverHelloBody">The ServerHello, whose random ends in eight zeros.</param>
	//= 9849-7.2-1
	public static byte[] ServerHelloConfirmation(HashKind hash, ReadOnlySpan<byte> innerRandom, Transcript transcript, ReadOnlySpan<byte> serverHelloBody)
	{
		return Confirmation(hash, innerRandom, transcript, serverHelloBody, "ech accept confirmation");
	}

	/// <summary>
	/// hrr_accept_confirmation (RFC 9849, Section 7.2.1), over <paramref name="helloRetryRequestBody" />, a HelloRetryRequest whose encrypted_client_hello holds eight zeros.
	/// <paramref name="innerRandom" /> is the ClientHelloInner random, which keys the confirmation, and <paramref name="transcript" /> holds only the message_hash of the first ClientHelloInner.
	/// </summary>
	//= 9849-5-5
	public static byte[] HelloRetryRequestConfirmation(HashKind hash, ReadOnlySpan<byte> innerRandom, Transcript transcript, ReadOnlySpan<byte> helloRetryRequestBody)
	{
		return Confirmation(hash, innerRandom, transcript, helloRetryRequestBody, "hrr ech accept confirmation");
	}

	/// <summary>A copy of a ServerHello with the last eight bytes of its random set to zero.</summary>
	public static byte[] ZeroServerHelloConfirmation(ReadOnlySpan<byte> serverHelloBody)
	{
		byte[] body = serverHelloBody.ToArray();
		body.AsSpan(ServerHelloConfirmationOffset, EchClientHello.ConfirmationLength).Clear();
		return body;
	}

	public static bool HasServerHelloConfirmation(ReadOnlySpan<byte> serverHelloBody, ReadOnlySpan<byte> confirmation)
	{
		return CryptographicOperations.FixedTimeEquals(serverHelloBody.Slice(ServerHelloConfirmationOffset, EchClientHello.ConfirmationLength), confirmation);
	}

	public static void WriteServerHelloConfirmation(Span<byte> serverHelloBody, ReadOnlySpan<byte> confirmation)
	{
		confirmation.CopyTo(serverHelloBody.Slice(ServerHelloConfirmationOffset));
	}

	/// <summary>The offset and length of an extension's data in a HelloRetryRequest, or (-1, 0) without one.</summary>
	public static (int Offset, int Length) FindServerHelloExtension(ReadOnlySpan<byte> serverHelloBody, ExtensionType type)
	{
		BufferReader reader = new(serverHelloBody);
		reader.ReadBytes(2 + ClientHello.RandomLength);
		reader.ReadVector8();
		// cipher_suite and legacy_compression_method.
		reader.ReadBytes(3);
		return Extension.Locate(ref reader, type);
	}

	private static byte[] Confirmation(HashKind hash, ReadOnlySpan<byte> innerRandom, Transcript transcript, ReadOnlySpan<byte> body, string label)
	{
		KeySchedule schedule = new(hash, transcript.IsStream);
		// Hash with the TLS 1.3 header, as the DTLS 1.3 transcript does (RFC 9147, Section 5.2).
		byte type = (byte)HandshakeType.ServerHello;
		byte[] message = [type, (byte)(body.Length >> 16), (byte)(body.Length >> 8), (byte)body.Length, .. body];
		byte[] transcriptHash = transcript.HashWith(hash, message);
		byte[] secret = schedule.Extract(innerRandom, default);
		try
		{
			return schedule.ExpandLabel(secret, label, transcriptHash, EchClientHello.ConfirmationLength);
		}
		finally
		{
			CryptographicOperations.ZeroMemory(secret);
		}
	}

	private static (int Offset, int Length) FindPayload(ReadOnlySpan<byte> clientHelloBody, bool stream)
	{
		(int offset, int length) = ClientHello.LocateExtension(clientHelloBody, ExtensionType.EncryptedClientHello, stream);
		if (offset < 0)
		{
			throw AlertException.Decode("The ClientHello has no encrypted_client_hello.");
		}

		EchClientHello extension = EchClientHello.Parse(clientHelloBody.Slice(offset, length));
		if (extension.Type is not EchClientHelloType.Outer)
		{
			throw AlertException.Decode("The ClientHello has no outer encrypted_client_hello.");
		}

		return (offset + EchClientHello.GetOuterHeaderSize(extension.Enc.Length), extension.Payload.Length);
	}
}
