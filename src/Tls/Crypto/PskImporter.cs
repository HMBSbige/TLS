using System.Buffers.Binary;
using System.Security.Cryptography;
using Tls.Protocol;

namespace Tls.Crypto;

/// <summary>An imported PSK (RFC 9258, Section 5.1): its ImportedIdentity and ipskx.</summary>
internal sealed record ImportedPsk(byte[] Identity, byte[] Key, HashKind Hash);

/// <summary>The external PSK importer of RFC 9258, for (D)TLS 1.3 only (Section 5.1).</summary>
/// <remarks>
/// The import always hashes with SHA-256, the default hash of an external PSK (RFC 9846, Section 4.3.11).
/// The target KDF only names the imported PSK in ImportedIdentity and sets its length (RFC 9258, Section 5.1).
/// </remarks>
internal static class PskImporter
{
	/// <summary>HKDF_SHA256 in the TLS KDF Identifiers registry (RFC 9258, Section 10).</summary>
	public const ushort HkdfSha256 = 0x0001;

	/// <summary>HKDF_SHA384 in the TLS KDF Identifiers registry (RFC 9258, Section 10).</summary>
	public const ushort HkdfSha384 = 0x0002;

	/// <summary>The length fields of external_identity and context, plus target_protocol and target_kdf.</summary>
	private const int FixedLength = 2 + 2 + 2 + 2;

	/// <summary>The length of an ImportedIdentity; a PskIdentity holds at most 2^16-1 bytes.</summary>
	public static int GetIdentityLength(int externalIdentityLength, int contextLength)
	{
		return FixedLength + externalIdentityLength + contextLength;
	}

	/// <summary>
	/// The ImportedIdentity for (D)TLS 1.3 and the KDF of <paramref name="targetHash" />.
	/// <paramref name="stream" /> makes the target protocol TLS 1.3 rather than DTLS 1.3.
	/// </summary>
	//= 9257-6-8
	public static byte[] EncodeIdentity(ReadOnlySpan<byte> externalIdentity, ReadOnlySpan<byte> context, HashKind targetHash, bool stream = false)
	{
		BufferWriter writer = new(GetIdentityLength(externalIdentity.Length, context.Length));
		writer.WriteVector16(externalIdentity);
		writer.WriteVector16(context);
		writer.WriteUInt16(ProtocolVersion.Version13(stream));
		writer.WriteUInt16(TargetKdf(targetHash));
		return writer.TakeBuffer();
	}

	/// <summary>
	/// The external_identity of an ImportedIdentity for this protocol, <paramref name="targetHash" /> and <paramref name="context" />; null for any other identity, including one with trailing bytes.
	/// </summary>
	/// <remarks>
	/// The context must match exactly, so that a ClientHello meant for another node, or reflected to its sender, finds no PSK (RFC 9258, Appendix A).
	/// </remarks>
	//= 7925-4.2-2 9257-6-8 9257-8-3
	public static ReadOnlyMemory<byte>? FindExternalIdentity(ReadOnlyMemory<byte> identity, ReadOnlySpan<byte> context, HashKind targetHash, bool stream = false)
	{
		ReadOnlySpan<byte> span = identity.Span;
		if (span.Length < FixedLength || !HasTargetKdf(targetHash))
		{
			return null;
		}

		int externalLength = BinaryPrimitives.ReadUInt16BigEndian(span);
		if (externalLength is 0 || span.Length != GetIdentityLength(externalLength, context.Length)
			|| BinaryPrimitives.ReadUInt16BigEndian(span.Slice(2 + externalLength)) != context.Length
			|| !span.Slice(4 + externalLength, context.Length).SequenceEqual(context)
			|| BinaryPrimitives.ReadUInt16BigEndian(span.Slice(span.Length - 4)) != ProtocolVersion.Version13(stream)
			|| BinaryPrimitives.ReadUInt16BigEndian(span.Slice(span.Length - 2)) != TargetKdf(targetHash))
		{
			return null;
		}

		return identity.Slice(2, externalLength);
	}

	/// <summary>Derives ipskx for <paramref name="importedIdentity" /> from <paramref name="externalPsk" /> (RFC 9258, Section 5.1).</summary>
	/// <returns>A pinned key of the target KDF's output length, which the caller must clear.</returns>
	//= 9257-6-8 9846-4.3.11-3
	public static byte[] Import(ReadOnlySpan<byte> externalPsk, ReadOnlySpan<byte> importedIdentity, HashKind targetHash, bool stream = false)
	{
		// epskx = HKDF-Extract(0, epsk); ipskx = HKDF-Expand-Label(epskx, "derived psk", Hash(ImportedIdentity), L), with the target protocol's label prefix (RFC 9147, Section 5.9).
		KeySchedule schedule = new(HashKind.Sha256, stream);
		byte[] epskx = schedule.Extract(externalPsk, default);
		try
		{
			Span<byte> identityHash = stackalloc byte[schedule.HashLength];
			HashFunctions.Hash(schedule.Hash, importedIdentity, identityHash);
			byte[] key = GC.AllocateArray<byte>(HashFunctions.GetLength(targetHash), pinned: true);
			schedule.ExpandLabel(epskx, "derived psk"u8, identityHash, key);
			return key;
		}
		finally
		{
			CryptographicOperations.ZeroMemory(epskx);
		}
	}

	/// <summary>Whether RFC 9258, Section 10 registers a target_kdf for the hash; SM3 has none, so RFC 8998 suites take no imported PSK.</summary>
	public static bool HasTargetKdf(HashKind hash)
	{
		return hash is HashKind.Sha256 or HashKind.Sha384;
	}

	/// <summary>The target_kdf of a hash (RFC 9258, Section 10).</summary>
	//= 9257-6-8
	private static ushort TargetKdf(HashKind hash)
	{
		return hash switch
		{
			HashKind.Sha256 => HkdfSha256,
			HashKind.Sha384 => HkdfSha384,
			_ => throw new ArgumentOutOfRangeException(nameof(hash), hash, null)
		};
	}
}
