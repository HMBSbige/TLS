using System.Buffers;
using System.IO.Compression;
using Tls.Protocol;

namespace Tls.Engine;

/// <summary>(D)TLS 1.3 certificate compression (RFC 8879) with the BCL's zlib, Brotli and, on .NET 11, Zstandard.</summary>
internal static class CertificateCompression
{
	/// <summary>
	/// What a null CertificateCompressionAlgorithms or CertificateDecompressionAlgorithms selects, in preference order.
	/// zstd is left out so the default offer does not depend on the runtime.
	/// </summary>
	public static readonly TlsCertificateCompressionAlgorithm[] DefaultAlgorithms = [TlsCertificateCompressionAlgorithm.Brotli, TlsCertificateCompressionAlgorithm.Zlib];

	/// <summary>
	/// Quality 11 would be affordable, as a context compresses once (<see cref="Cache" />), but it saves only 2 to 3 percent on real chains and is often larger than 5 on a single small certificate.
	/// </summary>
	private const int BrotliQuality = 5;

	/// <summary>The largest Brotli window, 16 MiB less 16 bytes (RFC 7932, Section 9.1).</summary>
	private const int MaxBrotliWindowBits = 24;

#if NET11_0_OR_GREATER
	/// <summary>
	/// 19 is the highest non-ultra level: on real chains about 2.7 percent shorter than the default 3 and 1.4 percent shorter than Brotli at <see cref="BrotliQuality" />.
	/// Levels 20 to 22 give the same bytes on inputs this small.
	/// It costs about 0.5 ms per 6 KB chain, once per context.
	/// </summary>
	private const int ZstdQuality = 19;
#endif

	/// <summary>
	/// <paramref name="algorithms" /> without repeats, in preference order, or the defaults when null; empty turns the direction off.
	/// </summary>
	/// <exception cref="ArgumentOutOfRangeException">An algorithm is not a TlsCertificateCompressionAlgorithm.</exception>
	public static TlsCertificateCompressionAlgorithm[] Validate(List<TlsCertificateCompressionAlgorithm>? algorithms, string name)
	{
		if (algorithms is null)
		{
			return DefaultAlgorithms;
		}

		foreach (TlsCertificateCompressionAlgorithm algorithm in algorithms)
		{
			if (!Enum.IsDefined(algorithm))
			{
				throw new ArgumentOutOfRangeException(name, algorithm, "Unsupported certificate compression algorithm.");
			}
		}

		return [.. algorithms.Distinct()];
	}

	/// <summary>The code points of <paramref name="algorithms" /> for a compress_certificate extension, or null to send none.</summary>
	public static List<ushort>? Offer(TlsCertificateCompressionAlgorithm[] algorithms)
	{
		return algorithms.Length is 0 ? null : [.. algorithms.Select(static algorithm => (ushort)algorithm)];
	}

	/// <summary>The first locally preferred algorithm in the peer's compress_certificate extension, or null if none matches.</summary>
	//= 8701-4.2-2 8879-4-1 8879-4-2
	public static TlsCertificateCompressionAlgorithm? Select(TlsCertificateCompressionAlgorithm[] local, List<ushort>? offered)
	{
		if (offered is not null)
		{
			foreach (TlsCertificateCompressionAlgorithm algorithm in local)
			{
				if (offered.Contains((ushort)algorithm))
				{
					return algorithm;
				}
			}
		}

		return null;
	}

	/// <summary>A CompressedCertificate with <paramref name="algorithm" /> when that is shorter, otherwise the Certificate itself.</summary>
	//= 8879-4-1
	public static (HandshakeType Type, byte[] Body) Encode(byte[] certificate, TlsCertificateCompressionAlgorithm? algorithm, Cache cache)
	{
		if (algorithm is { } chosen)
		{
			byte[] compressed = cache.GetOrCompress(chosen, certificate);
			if (compressed.Length < certificate.Length)
			{
				return (HandshakeType.CompressedCertificate, compressed);
			}
		}

		return (HandshakeType.Certificate, certificate);
	}

	/// <summary>Caches recent compression results per algorithm for sessions sharing a context.</summary>
	/// <remarks>
	/// <para>
	/// Each algorithm keeps the <see cref="EntriesPerAlgorithm" /> most recently used Certificates: a server's Certificate differs with and without its stapled OCSP response, its SignedCertificateTimestampList and the match of trust anchors, and its clients may alternate.
	/// A Certificate with a certificate_request_context (the answer to a post-handshake CertificateRequest) is unique, so it bypasses the cache.
	/// </para>
	/// <para>
	/// Sessions share the cache without a lock.
	/// Entries are replaced whole, so a race can only lose an update and cost a later compression, never a wrong message.
	/// Each caller gets a copy of the message.
	/// </para>
	/// </remarks>
	//= 8879-4-1
	internal sealed class Cache
	{
		/// <summary>Room for a server's Certificate with and without each of its OCSP response, its SignedCertificateTimestampList and the match of trust anchors, or for eight certificates.</summary>
		public const int EntriesPerAlgorithm = 8;

		/// <summary>Indexed by code point, most recently used first.</summary>
		private readonly Entry[]?[] _entries = new Entry[]?[(int)Enum.GetValues<TlsCertificateCompressionAlgorithm>().Max() + 1];

		private int _compressions;

		/// <summary>Tests: the compressions so far, including those that bypass the cache.</summary>
		public int Compressions => Volatile.Read(ref _compressions);

		//= 8879-4-3
		public byte[] GetOrCompress(TlsCertificateCompressionAlgorithm algorithm, byte[] certificate)
		{
			// The first byte is the length of the certificate_request_context.
			if (certificate is not [0, ..])
			{
				return CompressMessage(algorithm, certificate);
			}

			ref Entry[]? slot = ref _entries[(int)algorithm];
			Entry[] entries = Volatile.Read(ref slot) ?? [];
			for (int i = 0; i < entries.Length; ++i)
			{
				Entry entry = entries[i];
				if (entry.Certificate.AsSpan().SequenceEqual(certificate))
				{
					if (i is not 0)
					{
						Volatile.Write(ref slot, [entry, .. entries.AsSpan(0, i), .. entries.AsSpan(i + 1)]);
					}

					return entry.Message.ToArray();
				}
			}

			Entry created = new(certificate, CompressMessage(algorithm, certificate));
			Volatile.Write(ref slot, [created, .. entries.AsSpan(0, Math.Min(entries.Length, EntriesPerAlgorithm - 1))]);
			return created.Message.ToArray();
		}

		private byte[] CompressMessage(TlsCertificateCompressionAlgorithm algorithm, byte[] certificate)
		{
			Interlocked.Increment(ref _compressions);
			return new CompressedCertificateMessage((ushort)algorithm, certificate.Length, Compress(algorithm, certificate)).Encode();
		}

		private sealed record Entry(byte[] Certificate, byte[] Message);
	}

	//= 8879-4-4 8879-4-5 8879-5-2
	public static byte[] Compress(TlsCertificateCompressionAlgorithm algorithm, ReadOnlySpan<byte> certificate)
	{
		switch (algorithm)
		{
			case TlsCertificateCompressionAlgorithm.Brotli:
				byte[] destination = new byte[BrotliEncoder.GetMaxCompressedLength(certificate.Length)];
				if (!BrotliEncoder.TryCompress(certificate, destination, out int written, BrotliQuality, GetBrotliWindowBits(certificate.Length)))
				{
					throw new InvalidOperationException("Brotli compression failed.");
				}

				return destination.AsSpan(0, written).ToArray();
			case TlsCertificateCompressionAlgorithm.Zlib:
				using (MemoryStream output = new())
				{
					using (ZLibStream zlib = new(output, CompressionLevel.SmallestSize, leaveOpen: true))
					{
						zlib.Write(certificate);
					}

					return output.ToArray();
				}

#if NET11_0_OR_GREATER
			case TlsCertificateCompressionAlgorithm.Zstd:
				return CompressZstd(certificate);
#endif
			default:
				throw new ArgumentOutOfRangeException(nameof(algorithm), algorithm, null);
		}
	}

#if NET11_0_OR_GREATER
	//= 8879-4-6 8879-5-3
	private static byte[] CompressZstd(ReadOnlySpan<byte> certificate)
	{
		byte[] destination = new byte[ZstandardEncoder.GetMaxCompressedLength(certificate.Length)];
		// A window of 0 has zstd fit the window to the certificate: the frame is a single segment, whose window is the certificate itself (RFC 8878, Section 3.1.1.1.2), so that the peer's decoder needs no larger one.
		if (!ZstandardEncoder.TryCompress(certificate, destination, out int written, ZstdQuality, 0))
		{
			throw new InvalidOperationException("Zstandard compression failed.");
		}

		return destination.AsSpan(0, written).ToArray();
	}
#endif

	/// <summary>Expands a CompressedCertificate into the body of the Certificate it replaces (RFC 8879, Sections 4 and 5).</summary>
	/// <param name="body">The body of the CompressedCertificate, without its handshake header.</param>
	/// <param name="offered">The algorithms of the compress_certificate this endpoint sent.</param>
	/// <param name="maxLength">The handshake message limit, applied as if the Certificate came uncompressed (Section 5).</param>
	/// <remarks>
	/// The pooled output buffer holds uncompressed_length bytes, checked against <paramref name="maxLength" /> first, plus one to detect overrun; decoding stops when it fills.
	/// Beyond it, zlib keeps a 32 KiB window, Brotli a ring buffer of about twice the output at most, or 256 KiB (<see cref="LowerBrotliWindow" />), and zstd decodes in place, so no length a peer declares sizes an allocation far beyond the limit.
	/// </remarks>
	//= 8879-4-2 8879-4-3 8879-4-7 8879-5-2 8879-5-3 8879-5-4 8879-5-5 8879-5-7
	public static byte[] Decompress(byte[] body, TlsCertificateCompressionAlgorithm[] offered, int maxLength)
	{
		CompressedCertificateMessage message = CompressedCertificateMessage.Parse(body);
		TlsCertificateCompressionAlgorithm algorithm = (TlsCertificateCompressionAlgorithm)message.Algorithm;
		// Section 4: "The algorithm MUST be one of the algorithms listed in the peer's compress_certificate extension."
		if (Array.IndexOf(offered, algorithm) < 0)
		{
			throw AlertException.IllegalParameter($"The CompressedCertificate uses algorithm {message.Algorithm}, which was not offered.");
		}

		// Sections 4 and 5: check uncompressed_length against the limit before decompressing.
		if (message.UncompressedLength > maxLength)
		{
			throw AlertException.BadCertificate("The compressed certificate exceeds the handshake message limit.");
		}

		byte[] rented = ArrayPool<byte>.Shared.Rent(message.UncompressedLength + 1);
		try
		{
			Span<byte> output = rented.AsSpan(0, message.UncompressedLength + 1);
			int length = algorithm switch
			{
				TlsCertificateCompressionAlgorithm.Brotli => DecompressBrotli(message.CompressedCertificate.Span, output),
#if NET11_0_OR_GREATER
				TlsCertificateCompressionAlgorithm.Zstd => DecompressZstd(message.CompressedCertificate.Span, output),
#endif
				_ => DecompressZlib(message.CompressedCertificate, output)
			};
			// Section 4: a length other than uncompressed_length, or data that does not decompress, is bad_certificate.
			if (length != message.UncompressedLength)
			{
				throw AlertException.BadCertificate("The compressed certificate does not decompress to its uncompressed_length.");
			}

			return output.Slice(0, length).ToArray();
		}
		finally
		{
			ArrayPool<byte>.Shared.Return(rented);
		}
	}

	/// <summary>The smallest window from 10 to 24 bits that holds <paramref name="length" /> bytes (24 when none does), so that decoders need no larger ring buffer (RFC 7932, Section 9.1).</summary>
	//= 8879-4-5
	private static int GetBrotliWindowBits(int length)
	{
		int bits = 10;
		while (bits < MaxBrotliWindowBits && (1 << bits) - 16 < length)
		{
			++bits;
		}

		return bits;
	}

	/// <summary>Returns the length of the output, or -1 when the stream is malformed, truncated or followed by other data.</summary>
	//= 8879-4-5 8879-4-7
	private static int DecompressBrotli(ReadOnlySpan<byte> source, Span<byte> destination)
	{
		return DecodeBrotli(LowerBrotliWindow(source, destination.Length) is { } lowered ? lowered : source, destination);
	}

	/// <summary>
	/// A copy of a Brotli stream with its window lowered to the smallest of 18 to 24 bits that holds <paramref name="length" /> bytes; null when it declares no larger window.
	/// </summary>
	/// <remarks>
	/// libbrotli sizes its ring buffer by each metablock's declared length, up to the stream's window, so a few bytes that declare a 16 MiB metablock make it allocate 16 MiB whatever uncompressed_length says.
	/// A stream decodes the same in any window that holds its output: no distance reaches back past the output so far, and the static dictionary starts there in either window (RFC 7932, Sections 4 and 8).
	/// Senders may declare more than they need, so the window is lowered rather than the stream refused.
	/// Only the 4-bit codes for 18 to 24 bits are rewritten (Section 9.1); the other codes declare at most 128 KiB.
	/// </remarks>
	//= 8879-4-5 8879-4-7 8879-5-3
	internal static byte[]? LowerBrotliWindow(ReadOnlySpan<byte> source, int length)
	{
		// Section 9.1: a first bit of 1 and a 3-bit n other than 0 declare WBITS 17 + n.
		if (source.IsEmpty || (source[0] & 1) is 0)
		{
			return null;
		}

		int declared = (source[0] >> 1) & 7;
		int needed = Math.Max(18, GetBrotliWindowBits(length)) - 17;
		if (declared <= needed)
		{
			return null;
		}

		byte[] lowered = source.ToArray();
		lowered[0] = (byte)((lowered[0] & ~0b1110) | (needed << 1));
		return lowered;
	}

	//= 8879-4-5 8879-4-7 8879-5-3 8879-5-4
	private static int DecodeBrotli(ReadOnlySpan<byte> source, Span<byte> destination)
	{
		using BrotliDecoder decoder = new();
		OperationStatus status = decoder.Decompress(source, destination, out int consumed, out int written);
		return status is OperationStatus.Done && consumed == source.Length ? written : -1;
	}

#if NET11_0_OR_GREATER
	/// <summary>Returns the length of the output, or -1 when the data is malformed, truncated, followed by other data, or fails a checksum.</summary>
	/// <remarks>
	/// The one-shot decoder uses <paramref name="destination" /> as its window, so a frame that declares a 2 GiB window allocates nothing more, unlike with the streaming decoder.
	/// It accepts one or more frames, skippable ones included, and checks a checksum when a frame has one (RFC 8878, Section 3).
	/// </remarks>
	//= 8879-4-6 8879-4-7 8879-5-3 8879-5-4
	private static int DecompressZstd(ReadOnlySpan<byte> source, Span<byte> destination)
	{
		return ZstandardDecoder.TryDecompress(source, destination, out int written) ? written : -1;
	}
#endif

#if NET11_0_OR_GREATER
	/// <summary>Returns the length of the output, or -1 unless the data is exactly one valid zlib stream.</summary>
	/// <remarks>
	/// The decoder checks the Adler-32 checksum (RFC 1950, Section 2.2) and reports Done with the bytes it consumed, so truncated data is NeedMoreData and trailing data shows as bytes left over.
	/// </remarks>
	//= 8879-4-4 8879-4-7 8879-5-4
	private static int DecompressZlib(ReadOnlyMemory<byte> source, Span<byte> destination)
	{
		using ZLibDecoder decoder = new();
		OperationStatus status = decoder.Decompress(source.Span, destination, out int consumed, out int written);
		return status is OperationStatus.Done && consumed == source.Length ? written : -1;
	}
#else
	/// <summary>Returns the length of the output, or -1 unless the data is exactly one valid zlib stream.</summary>
	/// <remarks>
	/// ZLibStream checks the Adler-32 checksum (RFC 1950, Section 2.2), but silently accepts truncated or trailing data and does not report how far it read.
	/// Its inflater asks for input only when it has used all it has and has not finished, so <see cref="WithheldTail" /> hands out all but the last byte, then that byte alone, then one more: only an inflater that finishes on the last byte read exactly to the end.
	/// </remarks>
	//= 8879-4-4 8879-4-7 8879-5-4
	private static int DecompressZlib(ReadOnlyMemory<byte> source, Span<byte> destination)
	{
		using WithheldTail input = new(source);
		using ZLibStream zlib = new(input, CompressionMode.Decompress);
		int length;
		try
		{
			length = zlib.ReadAtLeast(destination, destination.Length, throwOnEndOfStream: false);
		}
		catch (InvalidDataException)
		{
			return -1;
		}

		return input.HandedOut == source.Length ? length : -1;
	}

	/// <summary>Hands out all but the last byte as asked, then the last byte alone, then one zero byte, then nothing.</summary>
	/// <remarks>A reader that stops before the last data byte leaves trailing input, while one that takes the extra zero byte needs more input than the stream contains.</remarks>
	private sealed class WithheldTail(ReadOnlyMemory<byte> data) : Stream
	{
		/// <summary>Includes the zero byte past the data.</summary>
		public int HandedOut { get; private set; }

		public override bool CanRead => true;

		public override bool CanSeek => false;

		public override bool CanWrite => false;

		public override long Length => throw new NotSupportedException();

		public override long Position
		{
			get => throw new NotSupportedException();
			set => throw new NotSupportedException();
		}

		public override int Read(byte[] buffer, int offset, int count)
		{
			return Read(buffer.AsSpan(offset, count));
		}

		public override int Read(Span<byte> buffer)
		{
			int length = HandedOut < data.Length - 1 ? Math.Min(buffer.Length, data.Length - 1 - HandedOut) : HandedOut <= data.Length ? Math.Min(buffer.Length, 1) : 0;
			if (length is 0)
			{
				return 0;
			}

			if (HandedOut < data.Length)
			{
				data.Span.Slice(HandedOut, length).CopyTo(buffer);
			}
			else
			{
				buffer[0] = 0;
			}

			HandedOut += length;
			return length;
		}

		public override void Flush()
		{
		}

		public override long Seek(long offset, SeekOrigin origin)
		{
			throw new NotSupportedException();
		}

		public override void SetLength(long value)
		{
			throw new NotSupportedException();
		}

		public override void Write(byte[] buffer, int offset, int count)
		{
			throw new NotSupportedException();
		}
	}
#endif
}
