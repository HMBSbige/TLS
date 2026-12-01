using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace Tls.Crypto;

/// <summary>
/// Implements the TLS 1.3 key schedule (RFC 9846, Section 7.1) with the TLS label prefix when <paramref name="stream" /> is true and the DTLS prefix otherwise (RFC 9147, Section 5.9).
/// </summary>
/// <remarks>
/// It holds no secrets; every derivation takes them as arguments, so callers create one wherever they need it.
/// Secrets it derives only to derive others stay on the stack, which no garbage collection copies, and are erased there.
/// </remarks>
//= 9147-5.9-1
internal readonly struct KeySchedule(HashKind hash, bool stream = false)
{
	public HashKind Hash { get; } = hash;

	public bool IsStream { get; } = stream;

	public int HashLength => HashFunctions.GetLength(Hash);

	/// <summary>"tls13 " with its trailing space (RFC 9846, Section 7.1), or "dtls13" (RFC 9147, Section 5.9).</summary>
	private ReadOnlySpan<byte> LabelPrefix => IsStream ? "tls13 "u8 : "dtls13"u8;

	/// <summary>HKDF-Expand-Label(secret, label, context, length).</summary>
	//= 9147-5.9-1
	public byte[] ExpandLabel(ReadOnlySpan<byte> secret, string label, ReadOnlySpan<byte> context, int length)
	{
		Span<byte> labelBytes = stackalloc byte[label.Length];
		Encoding.ASCII.GetBytes(label, labelBytes);
		byte[] output = new byte[length];
		ExpandLabel(secret, labelBytes, context, output);
		return output;
	}

	/// <summary>HKDF-Expand-Label into <paramref name="output" />, which sets the length.</summary>
	public void ExpandLabel(ReadOnlySpan<byte> secret, ReadOnlySpan<byte> label, ReadOnlySpan<byte> context, Span<byte> output)
	{
		ReadOnlySpan<byte> prefix = LabelPrefix;
		int labelLength = prefix.Length + label.Length;
		Span<byte> info = stackalloc byte[2 + 1 + labelLength + 1 + context.Length];
		BinaryPrimitives.WriteUInt16BigEndian(info, (ushort)output.Length);
		info[2] = (byte)labelLength;
		prefix.CopyTo(info.Slice(3));
		label.CopyTo(info.Slice(3 + prefix.Length));
		info[3 + labelLength] = (byte)context.Length;
		context.CopyTo(info.Slice(4 + labelLength));
		HashFunctions.HkdfExpand(Hash, secret, output, info);
	}

	/// <summary>Derive-Secret with a precomputed transcript hash.</summary>
	public byte[] DeriveSecret(ReadOnlySpan<byte> secret, string label, ReadOnlySpan<byte> transcriptHash)
	{
		return ExpandLabel(secret, label, transcriptHash, HashLength);
	}

	/// <summary>Derive-Secret(secret, label, ""): the transcript hash is that of no messages.</summary>
	private void DeriveSecretOfEmpty(ReadOnlySpan<byte> secret, ReadOnlySpan<byte> label, Span<byte> output)
	{
		Span<byte> emptyHash = stackalloc byte[HashLength];
		HashFunctions.Hash(Hash, [], emptyHash);
		ExpandLabel(secret, label, emptyHash, output);
	}

	/// <summary>HKDF-Extract, where an empty input keying material or salt stands for Hash.length zeros (RFC 9846, Section 7.1).</summary>
	public byte[] Extract(ReadOnlySpan<byte> inputKeyMaterial, ReadOnlySpan<byte> salt)
	{
		ReadOnlySpan<byte> zeros = stackalloc byte[HashLength];
		byte[] secret = new byte[HashLength];
		HashFunctions.HkdfExtract(Hash, inputKeyMaterial.IsEmpty ? zeros : inputKeyMaterial, salt.IsEmpty ? zeros : salt, secret);
		return secret;
	}

	public byte[] HashOf(ReadOnlySpan<byte> data)
	{
		byte[] hash = new byte[HashLength];
		HashFunctions.Hash(Hash, data, hash);
		return hash;
	}

	/// <summary>The early secret from a PSK, external or resumption, or from zeros without one.</summary>
	public byte[] EarlySecret(ReadOnlySpan<byte> psk)
	{
		return Extract(psk, default);
	}

	//= 9846-7.1-1 9846-F.1.1-1
	public byte[] HandshakeSecret(ReadOnlySpan<byte> earlySecret, ReadOnlySpan<byte> sharedSecret)
	{
		return ExtractNext(earlySecret, sharedSecret);
	}

	//= 9846-7.1-1 9846-F.1.1-1
	public byte[] MasterSecret(ReadOnlySpan<byte> handshakeSecret)
	{
		return ExtractNext(handshakeSecret, default);
	}

	/// <summary>HKDF-Extract of the input keying material, salted with Derive-Secret(secret, "derived", "") (RFC 9846, Section 7.1).</summary>
	private byte[] ExtractNext(ReadOnlySpan<byte> secret, ReadOnlySpan<byte> inputKeyMaterial)
	{
		Span<byte> derived = stackalloc byte[HashLength];
		DeriveSecretOfEmpty(secret, "derived"u8, derived);
		try
		{
			return Extract(inputKeyMaterial, derived);
		}
		finally
		{
			CryptographicOperations.ZeroMemory(derived);
		}
	}

	/// <summary>
	/// Derives the key and IV from a traffic secret (RFC 9846, Section 7.3).
	/// The record number key is present only in DTLS (RFC 9147, Section 4.2.3).
	/// </summary>
	//= 9147-4.2.3-C3
	public (byte[] Key, byte[] Iv, byte[]? RecordNumberKey) TrafficKeys(ReadOnlySpan<byte> trafficSecret, int keyLength)
	{
		return (ExpandLabel(trafficSecret, "key", [], keyLength), ExpandLabel(trafficSecret, "iv", [], RecordCipher.NonceSize), IsStream ? null : ExpandLabel(trafficSecret, "sn", [], keyLength));
	}

	/// <summary>The Finished verify_data for a base key and transcript hash (RFC 9846, Section 4.5.3).</summary>
	public byte[] FinishedMac(ReadOnlySpan<byte> baseKey, ReadOnlySpan<byte> transcriptHash)
	{
		Span<byte> finishedKey = stackalloc byte[HashLength];
		ExpandLabel(baseKey, "finished"u8, [], finishedKey);
		try
		{
			byte[] mac = new byte[HashLength];
			HashFunctions.Hmac(Hash, finishedKey, transcriptHash, mac);
			return mac;
		}
		finally
		{
			CryptographicOperations.ZeroMemory(finishedKey);
		}
	}

	/// <summary>The PSK binder key; imported PSKs use "imp binder" (RFC 9258, Section 5.2).</summary>
	//= 9257-6-8
	public byte[] BinderKey(ReadOnlySpan<byte> earlySecret, PskKind kind)
	{
		byte[] binderKey = new byte[HashLength];
		DeriveSecretOfEmpty(earlySecret, kind switch
		{
			PskKind.Resumption => "res binder"u8,
			PskKind.Imported => "imp binder"u8,
			_ => "ext binder"u8
		}, binderKey);
		return binderKey;
	}

	/// <summary>The PSK of one NewSessionTicket (RFC 9846, Section 4.7.1).</summary>
	public byte[] ResumptionPsk(ReadOnlySpan<byte> resumptionMasterSecret, ReadOnlySpan<byte> ticketNonce)
	{
		return ExpandLabel(resumptionMasterSecret, "resumption", ticketNonce, HashLength);
	}

	public byte[] NextTrafficSecret(ReadOnlySpan<byte> trafficSecret)
	{
		return ExpandLabel(trafficSecret, "traffic upd", [], HashLength);
	}

	/// <summary>TLS-Exporter (RFC 9846, Section 7.5) with the ASCII <paramref name="label" /> into <paramref name="destination" />, which sets the length.</summary>
	//= 9846-7.5-1
	public void Export(ReadOnlySpan<byte> exporterMasterSecret, ReadOnlySpan<byte> label, ReadOnlySpan<byte> context, Span<byte> destination)
	{
		Span<byte> secret = stackalloc byte[HashLength];
		DeriveSecretOfEmpty(exporterMasterSecret, label, secret);
		try
		{
			Span<byte> contextHash = stackalloc byte[HashLength];
			HashFunctions.Hash(Hash, context, contextHash);
			ExpandLabel(secret, "exporter"u8, contextHash, destination);
		}
		finally
		{
			CryptographicOperations.ZeroMemory(secret);
		}
	}
}
