using CryptoBase.Abstractions.Hashes;
using CryptoBase.Hashes;
using CryptoBase.Hashes.Sha2;
using CryptoBase.Hashes.SM3;
using CryptoBase.Kdf;
using CryptoBase.Macs.Hmac;

namespace Tls.Crypto;

/// <summary>Hash, HMAC, HKDF and TLS 1.2 PRF dispatched by <see cref="HashKind" />.</summary>
/// <remarks>SM3 has no TLS 1.2 PRF: its cipher suites are those of TLS 1.3 alone (RFC 8998, Section 3.1).</remarks>
internal static class HashFunctions
{
	public static int GetLength(HashKind kind)
	{
		return kind switch
		{
			HashKind.Sha256 => Sha256Core.HashLength,
			HashKind.Sha384 => Sha384Core.HashLength,
			HashKind.Sm3 => SM3Core.HashLength,
			_ => throw new ArgumentOutOfRangeException(nameof(kind))
		};
	}

	public static byte[] Hash(HashKind kind, ReadOnlySpan<byte> source)
	{
		byte[] digest = new byte[GetLength(kind)];
		Hash(kind, source, digest);
		return digest;
	}

	public static void Hash(HashKind kind, ReadOnlySpan<byte> source, Span<byte> destination)
	{
		switch (kind)
		{
			case HashKind.Sha256:
				PreferredHash.HashData<Sha256Core>(source, destination);
				break;
			case HashKind.Sha384:
				PreferredHash.HashData<Sha384Core>(source, destination);
				break;
			//= 8998-3.5-C1
			case HashKind.Sm3:
				PreferredHash.HashData<SM3Core>(source, destination);
				break;
			default:
				throw new ArgumentOutOfRangeException(nameof(kind));
		}
	}

	/// <summary>The hash of <c>first || second || third</c>, without joining them.</summary>
	public static void Hash(HashKind kind, ReadOnlySpan<byte> first, ReadOnlySpan<byte> second, ReadOnlySpan<byte> third, Span<byte> destination)
	{
		switch (kind)
		{
			case HashKind.Sha256:
				Hash<Sha256Core>(first, second, third, destination);
				break;
			case HashKind.Sha384:
				Hash<Sha384Core>(first, second, third, destination);
				break;
			case HashKind.Sm3:
				Hash<SM3Core>(first, second, third, destination);
				break;
			default:
				throw new ArgumentOutOfRangeException(nameof(kind));
		}
	}

	private static void Hash<TCore>(ReadOnlySpan<byte> first, ReadOnlySpan<byte> second, ReadOnlySpan<byte> third, Span<byte> destination) where TCore : unmanaged, IHashCore<TCore>
	{
		TCore.Initialize(out TCore core);
		core.Append(first);
		core.Append(second);
		core.Append(third);
		core.Finalize(destination);
	}

	public static void Hmac(HashKind kind, ReadOnlySpan<byte> key, ReadOnlySpan<byte> source, Span<byte> destination)
	{
		switch (kind)
		{
			case HashKind.Sha256:
				HmacAlgorithm<Sha256Core>.Mac(key, source, destination);
				break;
			case HashKind.Sha384:
				HmacAlgorithm<Sha384Core>.Mac(key, source, destination);
				break;
			//= 8998-3.4-2
			case HashKind.Sm3:
				HmacAlgorithm<SM3Core>.Mac(key, source, destination);
				break;
			default:
				throw new ArgumentOutOfRangeException(nameof(kind));
		}
	}

	public static void HkdfExtract(HashKind kind, ReadOnlySpan<byte> inputKeyMaterial, ReadOnlySpan<byte> salt, Span<byte> pseudorandomKey)
	{
		switch (kind)
		{
			case HashKind.Sha256:
				Hkdf.Extract<Sha256Core>(inputKeyMaterial, salt, pseudorandomKey);
				break;
			case HashKind.Sha384:
				Hkdf.Extract<Sha384Core>(inputKeyMaterial, salt, pseudorandomKey);
				break;
			//= 8998-3.4-2
			case HashKind.Sm3:
				Hkdf.Extract<SM3Core>(inputKeyMaterial, salt, pseudorandomKey);
				break;
			default:
				throw new ArgumentOutOfRangeException(nameof(kind));
		}
	}

	public static void HkdfExpand(HashKind kind, ReadOnlySpan<byte> pseudorandomKey, Span<byte> output, ReadOnlySpan<byte> info)
	{
		switch (kind)
		{
			case HashKind.Sha256:
				Hkdf.Expand<Sha256Core>(pseudorandomKey, output, info);
				break;
			case HashKind.Sha384:
				Hkdf.Expand<Sha384Core>(pseudorandomKey, output, info);
				break;
			//= 8998-3.4-2
			case HashKind.Sm3:
				Hkdf.Expand<SM3Core>(pseudorandomKey, output, info);
				break;
			default:
				throw new ArgumentOutOfRangeException(nameof(kind));
		}
	}

	/// <summary>TLS 1.2 PRF over <c>seed1 || seed2</c>.</summary>
	//= 5246-5-3 5246-5-C1 5487-2-1
	public static void Prf(HashKind kind, ReadOnlySpan<byte> secret, ReadOnlySpan<byte> label, ReadOnlySpan<byte> seed1, ReadOnlySpan<byte> seed2, Span<byte> output)
	{
		switch (kind)
		{
			case HashKind.Sha256:
				Tls12Prf.DeriveKey<Sha256Core>(secret, label, seed1, seed2, output);
				break;
			case HashKind.Sha384:
				Tls12Prf.DeriveKey<Sha384Core>(secret, label, seed1, seed2, output);
				break;
			default:
				throw new ArgumentOutOfRangeException(nameof(kind));
		}
	}
}
