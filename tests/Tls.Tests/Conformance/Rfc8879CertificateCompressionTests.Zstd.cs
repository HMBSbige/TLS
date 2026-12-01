#if NET11_0_OR_GREATER
using System.IO.Compression;
using Tls.Engine;
using Tls.Protocol;
using TUnit.Assertions.Enums;

namespace Tls.Tests.Conformance;

/// <summary>The zstd tests: only the .NET 11 build compresses with zstd, as only its BCL has Zstandard (RFC 8878).</summary>
public partial class Rfc8879CertificateCompressionTests
{
	[Test]
	[Covers("8879-4-6")]
	[Covers("8879-5-3")]
	[Arguments(400)]
	[Arguments(70_000)]
	public async Task ZstdFrame_IsASingleSegmentAsLongAsTheCertificate(int length)
	{
		byte[] frame = CertificateCompression.Compress(TlsCertificateCompressionAlgorithm.Zstd, new byte[length]);

		// RFC 8878, Section 3.1.1.1.1: Single_Segment_flag, 0x20 of the byte after the magic number, makes the window the Frame_Content_Size, which is the length of the certificate.
		// 8879-5-3: the peer's decoder needs no larger one.
		await Assert.That(frame[4] & 0x20).IsEqualTo(0x20);
		await Assert.That(ZstandardDecoder.TryGetMaxDecompressedLength(frame, out long declared)).IsTrue();
		await Assert.That(declared).IsEqualTo(length);
	}

	[Test]
	[Covers("8879-5-3")]
	public async Task ZstdFrameDeclaringAWindowOf2GiB_IsDecodedInTheCertificateBufferAlone()
	{
		byte[] certificate = [.. Enumerable.Range(0, 400).Select(static i => (byte)i)];
		// RFC 8878, Section 3.1.1: the magic number, a Frame_Header_Descriptor of 0, without Single_Segment_flag or Frame_Content_Size, a Window_Descriptor whose exponent of 21 declares 2^31 bytes, and the Block_Header of the last block, a raw one of 400 bytes.
		int header = 1 | certificate.Length << 3;
		byte[] frame = [0x28, 0xB5, 0x2F, 0xFD, 0, 21 << 3, (byte)header, (byte)(header >> 8), (byte)(header >> 16), .. certificate];

		byte[] restored = CertificateCompression.Decompress(ZstdMessage(certificate.Length, frame), [TlsCertificateCompressionAlgorithm.Zstd], 0xffffff);

		// 8879-5-3 limits decoder memory.
		// The one-shot decoder uses the output buffer as its window, so the 2 GiB window that the frame declares is never allocated, where a streaming decoder would allocate it or refuse the frame.
		await Assert.That(restored).IsEquivalentTo(certificate, EqualityComparer<byte>.Default, CollectionOrdering.Matching);
	}

	[Test]
	[Covers("8879-4-6")]
	public async Task ZstdDataOfSeveralFrames_IsDecodedAsTheFormatHasIt()
	{
		byte[] certificate = RepetitiveCertificate(97);
		// A skippable frame (RFC 8878, Section 3.1.2): a magic number from 0x184D2A50 to 0x184D2A5F, then the length of its 4 bytes of user data.
		byte[] skippable = [0x50, 0x2A, 0x4D, 0x18, 4, 0, 0, 0, 1, 2, 3, 4];
		byte[] data = [.. CertificateCompression.Compress(TlsCertificateCompressionAlgorithm.Zstd, certificate.AsSpan(0, 1000)), .. skippable, .. CertificateCompression.Compress(TlsCertificateCompressionAlgorithm.Zstd, certificate.AsSpan(1000))];

		byte[] restored = CertificateCompression.Decompress(ZstdMessage(certificate.Length, data), [TlsCertificateCompressionAlgorithm.Zstd], 0xffffff);

		// 8879-4-6: Zstandard data is one or more frames, skippable ones among them (RFC 8878, Section 3), whose outputs follow each other.
		await Assert.That(restored).IsEquivalentTo(certificate, EqualityComparer<byte>.Default, CollectionOrdering.Matching);
	}

	[Test]
	[Covers("8879-4-6")]
	[Covers("8879-4-7")]
	public async Task ZstdFrameWithAChecksum_IsTakenOnlyWhenTheChecksumMatches()
	{
		byte[] certificate = RepetitiveCertificate(97);
		using MemoryStream output = new();
		using (ZstandardStream zstd = new(output, new ZstandardCompressionOptions { AppendChecksum = true }, leaveOpen: true))
		{
			zstd.Write(certificate);
		}

		byte[] frame = output.ToArray();
		// The last 4 bytes of the frame are its Content_Checksum, of the output (RFC 8878, Section 3.1.1).
		byte[] damaged = [.. frame[..^1], (byte)(frame[^1] ^ 0x55)];

		byte[] restored = CertificateCompression.Decompress(ZstdMessage(certificate.Length, frame), [TlsCertificateCompressionAlgorithm.Zstd], 0xffffff);
		AlertException? refusal = await Assert.That(() => CertificateCompression.Decompress(ZstdMessage(certificate.Length, damaged), [TlsCertificateCompressionAlgorithm.Zstd], 0xffffff)).Throws<AlertException>();

		// 8879-4-6: other encoders may add the checksum, as the zstd command line does by default, and Content_Checksum_flag (0x04) says so; 8879-4-7: a checksum that does not match the output is bad_certificate.
		await Assert.That(frame[4] & 0x04).IsEqualTo(0x04);
		await Assert.That(restored).IsEquivalentTo(certificate, EqualityComparer<byte>.Default, CollectionOrdering.Matching);
		await Assert.That(refusal?.Alert).IsEqualTo(TlsAlertDescription.BadCertificate);
	}

	/// <summary>A CompressedCertificate of the zstd data <paramref name="data" />, whose uncompressed_length is <paramref name="length" />.</summary>
	private static byte[] ZstdMessage(int length, byte[] data)
	{
		return new CompressedCertificateMessage((ushort)TlsCertificateCompressionAlgorithm.Zstd, length, data).Encode();
	}
}
#endif
