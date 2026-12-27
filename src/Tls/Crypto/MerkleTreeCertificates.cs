using CryptoBase.X509;
using Tls.Protocol;

namespace Tls.Crypto;

/// <summary>What the library reads of Merkle Tree certificates and of the IDs of their trust anchors, to choose and judge chains (draft-ietf-plants-merkle-tree-certs-09); a proof is the validator's to verify.</summary>
internal static class MerkleTreeCertificates
{
	/// <summary>id-alg-mtcProof (Section 6.2).</summary>
	private const string ProofAlgorithm = "1.3.6.1.5.5.7.6.67";

	/// <summary>Whether the certificate holds a proof in place of a signature: its algorithm is id-alg-mtcProof (Section 6.2).</summary>
	public static bool HasProof(Certificate certificate)
	{
		return certificate.SignatureAlgorithm.Oid is ProofAlgorithm;
	}

	/// <summary>Whether the proof holds a signature of <paramref name="cosigner" />, not whether it verifies; null when the proof does not decode, or has cosigners twice or out of order (Section 6.2).</summary>
	public static bool? IsCosignedBy(ReadOnlySpan<byte> encodedProof, TrustAnchorId cosigner)
	{
		try
		{
			// struct { MTCLogEntryExtension extensions<0..2^16-1>; uint48 start; uint48 end; opaque inclusion_proof<0..2^16-1>; Cosignature signatures<0..2^24-1>; } MTCProof.
			BufferReader proof = new(encodedProof);
			proof.ReadVector16();
			proof.ReadBytes(12);
			proof.ReadVector16();
			BufferReader signatures = new(proof.ReadVector24());
			proof.EnsureEmpty();
			bool cosigned = false;
			ReadOnlySpan<byte> previous = [];
			while (!signatures.IsEmpty)
			{
				// opaque TrustAnchorID<1..2^8-1>; struct { TrustAnchorID cosigner_id; opaque signature<0..2^16-1>; } Cosignature.
				ReadOnlySpan<byte> id = signatures.ReadVector8();
				signatures.ReadVector16();
				int order = id.Length != previous.Length ? id.Length.CompareTo(previous.Length) : id.SequenceCompareTo(previous);
				if (order <= 0)
				{
					return null;
				}

				cosigned |= id.SequenceEqual(cosigner.Encoded.Span);
				previous = id;
			}

			return cosigned;
		}
		catch (AlertException)
		{
			return null;
		}
	}
}
