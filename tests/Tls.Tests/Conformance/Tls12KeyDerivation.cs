using System.Buffers.Binary;
using System.Security.Cryptography;
using Tls.Protocol;

namespace Tls.Tests.Conformance;

/// <summary>Derives TLS 1.2 test keys directly from RFC 5246, independently of the library.</summary>
internal static class Tls12KeyDerivation
{
	/// <summary>RFC 5246, Section 5: PRF(secret, label, seed) = P_hash(secret, label + seed), where A(0) = seed and A(i) = HMAC_hash(secret, A(i-1)).</summary>
	public static byte[] Prf(HashAlgorithmName hash, byte[] secret, ReadOnlySpan<byte> label, byte[] seed, int length)
	{
		byte[] labelAndSeed = [.. label, .. seed];
		byte[] output = new byte[length];
		byte[] a = labelAndSeed;
		for (int written = 0; written < length;)
		{
			a = Hmac(hash, secret, a);
			byte[] block = Hmac(hash, secret, [.. a, .. labelAndSeed]);
			int count = Math.Min(block.Length, length - written);
			block.AsSpan(0, count).CopyTo(output.AsSpan(written));
			written += count;
		}

		return output;
	}

	/// <summary>
	/// The header a handshake message is hashed into the transcript with: four bytes in TLS (RFC 5246, Section 7.4), twelve in DTLS as one unfragmented fragment (RFC 6347, Section 4.2.6).
	/// </summary>
	public static byte[] TranscriptHeader(bool stream, HandshakeType type, ushort sequence, int length)
	{
		byte[] header = new byte[stream ? 4 : 12];
		header[0] = (byte)type;
		WriteUInt24(header.AsSpan(1), length);
		if (!stream)
		{
			BinaryPrimitives.WriteUInt16BigEndian(header.AsSpan(4), sequence);
			WriteUInt24(header.AsSpan(9), length);
		}

		return header;
	}

	private static byte[] Hmac(HashAlgorithmName hash, byte[] key, byte[] data)
	{
		return hash == HashAlgorithmName.SHA384 ? HMACSHA384.HashData(key, data) : HMACSHA256.HashData(key, data);
	}

	private static void WriteUInt24(Span<byte> destination, int value)
	{
		destination[0] = (byte)(value >> 16);
		destination[1] = (byte)(value >> 8);
		destination[2] = (byte)value;
	}
}
