using System.Buffers.Binary;
using System.Security.Cryptography;
using Tls.Protocol;

namespace Tls.Tests.Conformance;

/// <summary>Derives TLS 1.2 test keys directly from RFC 5246, independently of the library.</summary>
internal static class Tls12KeyDerivation
{
	/// <summary>RFC 4279, Section 2: other_secret is as many zero bytes as the PSK has.</summary>
	public static byte[] PskPremaster(ReadOnlySpan<byte> psk)
	{
		byte[] premaster = new byte[4 + 2 * psk.Length];
		BinaryPrimitives.WriteUInt16BigEndian(premaster, (ushort)psk.Length);
		BinaryPrimitives.WriteUInt16BigEndian(premaster.AsSpan(psk.Length + 2), (ushort)psk.Length);
		psk.CopyTo(premaster.AsSpan(psk.Length + 4));
		return premaster;
	}

	/// <summary>RFC 5246, Section 5: PRF(secret, label, seed) = P_hash(secret, label + seed), where A(0) = seed and A(i) = HMAC_hash(secret, A(i-1)).</summary>
	public static byte[] Prf(HashAlgorithmName hash, ReadOnlySpan<byte> secret, ReadOnlySpan<byte> label, ReadOnlySpan<byte> seed, int length)
	{
		using IncrementalHash hmac = IncrementalHash.CreateHMAC(hash, secret);
		byte[] output = new byte[length];
		Span<byte> a = stackalloc byte[hmac.HashLengthInBytes];
		Span<byte> block = stackalloc byte[hmac.HashLengthInBytes];
		hmac.AppendData(label);
		hmac.AppendData(seed);
		for (int written = 0; written < length;)
		{
			hmac.GetHashAndReset(a);
			hmac.AppendData(a);
			hmac.AppendData(label);
			hmac.AppendData(seed);
			hmac.GetHashAndReset(block);
			int count = Math.Min(block.Length, length - written);
			block.Slice(0, count).CopyTo(output.AsSpan(written));
			written += count;
			hmac.AppendData(a);
		}

		return output;
	}

	/// <summary>
	/// The header a handshake message is hashed into the transcript with: four bytes in TLS (RFC 5246, Section 7.4), twelve in DTLS as one unfragmented fragment (RFC 6347, Section 4.2.6).
	/// </summary>
	public static void AppendMessage(IncrementalHash hash, TestProtocol protocol, HandshakeType type, ushort sequence, ReadOnlySpan<byte> body)
	{
		Span<byte> header = stackalloc byte[protocol.IsStream ? 4 : 12];
		header[0] = (byte)type;
		WriteUInt24(header.Slice(1), body.Length);
		if (!protocol.IsStream)
		{
			BinaryPrimitives.WriteUInt16BigEndian(header.Slice(4), sequence);
			WriteUInt24(header.Slice(6), 0);
			WriteUInt24(header.Slice(9), body.Length);
		}

		hash.AppendData(header);
		hash.AppendData(body);
	}

	private static void WriteUInt24(Span<byte> destination, int value)
	{
		destination[0] = (byte)(value >> 16);
		destination[1] = (byte)(value >> 8);
		destination[2] = (byte)value;
	}
}
