using CryptoBase.Abstractions.Signatures;
using CryptoBase.Signatures.Ecdsa;
using CryptoBase.X509;
using System.Buffers.Binary;
using System.Formats.Asn1;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;

namespace Tls.Tests;

/// <summary>A Merkle Tree CA (draft-ietf-plants-merkle-tree-certs-09) with one issuance log, which has a landmark after each entry.</summary>
/// <remarks>
/// The subtree of a certificate then holds its entry alone: the hash of the subtree is that of the entry, and the inclusion proof is empty.
/// CryptoBase tests proofs in larger subtrees, which only lengthen the certificates that TLS carries.
/// </remarks>
internal sealed class TestMerkleTreeAuthority : IDisposable
{
	/// <summary>The AlgorithmIdentifier of id-alg-mtcProof, which has no parameters (Section 6.2 of the draft).</summary>
	private static readonly byte[] ProofAlgorithm = [0x30, 0x0A, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x43];

	private readonly int _logNumber;
	private readonly EcdsaP256 _key = EcdsaP256.GenerateKey();
	private readonly List<byte[]> _entryHashes = [];

	/// <summary>The expiration of every landmark, which no certificate may outlive (Section 6.4.1 of the draft).</summary>
	private readonly DateTimeOffset _expiration = DateTimeOffset.UtcNow.AddDays(30);

	public TestMerkleTreeAuthority(string id = "32473.1", int logNumber = 1)
	{
		_logNumber = logNumber;
		byte[] publicKey = new byte[_key.SubjectPublicKeyInfoLength];
		Authority = new MerkleTreeAuthority(TrustAnchorId.Parse(id), SubjectPublicKeyInfo.Decode(publicKey.AsSpan(0, _key.ExportSubjectPublicKeyInfo(publicKey))), SignatureAlgorithm.EcdsaSha256, MerkleTreeCosignerPolicy.AuthorityOnly);
	}

	/// <summary>The CA as a relying party trusts it, by its own signature alone.</summary>
	public MerkleTreeAuthority Authority { get; }

	/// <summary>
	/// Adds an entry with the subject, the key, the validity period and the extensions of <paramref name="template" /> to the log, and issues its certificates: a standalone one, with the signature of the CA, and one relative to the landmark after the entry.
	/// </summary>
	/// <returns>The certificates, which differ in their signature values alone, and the number of the landmark.</returns>
	public (Certificate Standalone, Certificate LandmarkRelative, ulong Landmark) Issue(Certificate template)
	{
		AsnReader fields = new AsnReader(template.TbsCertificate, AsnEncodingRules.DER).ReadSequence();
		ReadOnlyMemory<byte> version = fields.ReadEncodedValue();
		// The serial number, the signature algorithm and the issuer are those of the CA.
		fields.ReadEncodedValue();
		fields.ReadEncodedValue();
		fields.ReadEncodedValue();
		byte[] issuer = Authority.Id.EncodeName();
		ReadOnlyMemory<byte> validity = fields.ReadEncodedValue();
		ReadOnlyMemory<byte> subject = fields.ReadEncodedValue();
		ReadOnlyMemory<byte> publicKeyInfo = fields.ReadEncodedValue();
		ReadOnlyMemory<byte> extensions = fields.ReadEncodedValue();

		// The hash of a leaf, 0x00 and the MTCLogEntry (Section 5.2.1): no extensions, the type tbs_cert_entry, and the contents of the TBSCertificateLogEntry, which has the hash of the key in place of the key.
		byte[] entryHash = SHA256.HashData(
		[
			0x00,
			0x00, 0x00, 0x00, 0x01,
			.. version.Span, .. issuer, .. validity.Span, .. subject.Span,
			.. template.PublicKeyInfo.Algorithm.Encoded.Span, 0x04, SHA256.HashSizeInBytes, .. SHA256.HashData(publicKeyInfo.Span),
			.. extensions.Span
		]);
		int index = _entryHashes.Count;
		_entryHashes.Add(entryHash);

		AsnWriter tbsCertificate = new(AsnEncodingRules.DER);
		using (tbsCertificate.PushSequence())
		{
			tbsCertificate.WriteEncodedValue(version.Span);
			tbsCertificate.WriteInteger(((long)_logNumber << 48) | (uint)index);
			tbsCertificate.WriteEncodedValue(ProofAlgorithm);
			tbsCertificate.WriteEncodedValue(issuer);
			tbsCertificate.WriteEncodedValue(validity.Span);
			tbsCertificate.WriteEncodedValue(subject.Span);
			tbsCertificate.WriteEncodedValue(publicKeyInfo.Span);
			tbsCertificate.WriteEncodedValue(extensions.Span);
		}

		byte[] tbs = tbsCertificate.Encode();
		return (Assemble(tbs, EncodeProof(index, (Authority.Id.Encoded, Sign(index, index + 1, entryHash)))), Assemble(tbs, EncodeProof(index)), (ulong)index + 1);
	}

	/// <summary>The extension that makes a certificate that of a Merkle Tree CA (Section 5.5 of the draft): the algorithm that it signs subtrees with, and its least and greatest serial number, here for every log.</summary>
	public static CertificateExtension EncodeExtension(SignatureAlgorithm algorithm)
	{
		AsnWriter parameters = new(AsnEncodingRules.DER);
		using (parameters.PushSequence())
		{
			parameters.WriteEncodedValue(AlgorithmIdentifier.FromSignatureAlgorithm(algorithm).Encoded.Span);
			parameters.WriteInteger(1UL << 48);
			parameters.WriteInteger(ulong.MaxValue);
		}

		return new CertificateExtension(CertificateExtension.MerkleTreeAuthority, true, parameters.Encode());
	}

	/// <summary>The signature of a cosigner over the CosignedSubtree of a subtree of the log, without a timestamp (Section 5.3.1 of the draft).</summary>
	public static byte[] SignSubtree(MerkleTreeSubtree subtree, TrustAnchorId logId, TrustAnchorId cosignerId, ISignatureKey key, SignatureAlgorithm algorithm)
	{
		byte[] signature = new byte[key.GetMaxSignatureLength(algorithm)];
		int length = key.Sign(algorithm, [.. "subtree/v1\n\0"u8, .. Name(cosignerId), .. Integer(8, 0), .. Name(logId), .. Integer(8, (long)subtree.Start), .. Integer(8, (long)subtree.End), .. subtree.Hash.Span], signature);
		return signature[..length];

		static byte[] Name(TrustAnchorId id)
		{
			return Vector(1, Encoding.ASCII.GetBytes($"oid/1.3.6.1.4.1.{id}"));
		}
	}

	/// <summary>The MTCProof (Section 6.2 of the draft) of the entry at <paramref name="index" />, with the cosignatures as given, whether or not a parser takes them.</summary>
	public static byte[] EncodeProof(int index, params IEnumerable<(ReadOnlyMemory<byte> CosignerId, byte[] Signature)> cosignatures)
	{
		byte[] signatures = [.. cosignatures.SelectMany(static cosignature => (byte[])[.. Vector(1, cosignature.CosignerId.Span), .. Vector(2, cosignature.Signature)])];
		// The extensions of the entry, the start and the end of the subtree, the inclusion proof, and the cosignatures.
		return [0x00, 0x00, .. Integer(6, index), .. Integer(6, index + 1), 0x00, 0x00, .. Vector(3, signatures)];
	}

	/// <summary>The certificate of a TBSCertificate that a Merkle Tree CA issued, with <paramref name="proof" /> as its signature value.</summary>
	public static Certificate Assemble(ReadOnlySpan<byte> tbsCertificate, ReadOnlySpan<byte> proof)
	{
		AsnWriter certificate = new(AsnEncodingRules.DER);
		using (certificate.PushSequence())
		{
			certificate.WriteEncodedValue(tbsCertificate);
			certificate.WriteEncodedValue(ProofAlgorithm);
			certificate.WriteBitString(proof);
		}

		return Certificate.Decode(certificate.Encode());
	}

	/// <summary>The landmarks up to <paramref name="last" /> with the evidence that <see cref="TrustAnchorCertificateValidator.TryUpdateLandmarks" /> asks for (Section 7.4 of the draft).</summary>
	public MerkleTreeLandmarkUpdate CreateUpdate(ulong last)
	{
		int size = (int)last;
		byte[] root = Hash(0, size);
		MerkleTreeLandmark[] landmarks = [new(0, 0, DateTimeOffset.UnixEpoch), .. Enumerable.Range(1, size).Select(number => new MerkleTreeLandmark((ulong)number, (ulong)number, _expiration))];
		// The consistency proof of a subtree of one entry is the inclusion proof of the entry in the whole tree.
		IEnumerable<MerkleTreeSubtree> subtrees = Enumerable.Range(0, size).Select(index => new MerkleTreeSubtree((ulong)index, (ulong)index + 1, _entryHashes[index], InclusionProof(index, 0, size)));
		return new MerkleTreeLandmarkUpdate(Authority.Id, _logNumber, landmarks, new MerkleTreeCheckpoint(last, root), [new MerkleTreeCheckpointSignature(Authority.Id, 0, Sign(0, size, root))], subtrees);
	}

	public void Dispose()
	{
		_key.Dispose();
	}

	/// <summary>The signature of the CA over the entries from <paramref name="start" /> to before <paramref name="end" />.</summary>
	private byte[] Sign(int start, int end, byte[] hash)
	{
		return SignSubtree(new MerkleTreeSubtree((ulong)start, (ulong)end, hash, []), Authority.GetLogId(_logNumber), Authority.Id, _key, SignatureAlgorithm.EcdsaSha256);
	}

	/// <summary>The Merkle Tree Hash of the entries from <paramref name="start" /> to before <paramref name="end" /> (RFC 9162, Section 2.1.1).</summary>
	private byte[] Hash(int start, int end)
	{
		if (end - start is 1)
		{
			return _entryHashes[start];
		}

		int middle = Split(start, end);
		return SHA256.HashData([0x01, .. Hash(start, middle), .. Hash(middle, end)]);
	}

	/// <summary>The inclusion proof of an entry in the tree of those entries (RFC 9162, Section 2.1.3.1).</summary>
	private byte[] InclusionProof(int index, int start, int end)
	{
		if (end - start is 1)
		{
			return [];
		}

		int middle = Split(start, end);
		return index < middle ? [.. InclusionProof(index, start, middle), .. Hash(middle, end)] : [.. InclusionProof(index, middle, end), .. Hash(start, middle)];
	}

	/// <summary>Where the right child starts: after the largest power of two of entries that is less than all of them.</summary>
	private static int Split(int start, int end)
	{
		return start + (int)(BitOperations.RoundUpToPowerOf2((uint)(end - start)) / 2);
	}

	/// <summary>A vector of the TLS presentation language, whose length takes <paramref name="lengthSize" /> bytes.</summary>
	private static byte[] Vector(int lengthSize, ReadOnlySpan<byte> contents)
	{
		return [.. Integer(lengthSize, contents.Length), .. contents];
	}

	private static byte[] Integer(int size, long value)
	{
		byte[] integer = new byte[sizeof(long)];
		BinaryPrimitives.WriteInt64BigEndian(integer, value);
		return integer[^size..];
	}
}
