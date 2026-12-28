using CryptoBase.X509;
using Tls.Protocol;

namespace Tls.Crypto;

/// <summary>What the library reads of Merkle Tree certificates and of the IDs of their trust anchors, to choose and judge chains (draft-ietf-plants-merkle-tree-certs-09); a proof is the validator's to verify.</summary>
//= draft-ietf-plants-merkle-tree-certs-09-8-1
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
	//= draft-ietf-plants-merkle-tree-certs-09-6.2-13 draft-ietf-plants-merkle-tree-certs-09-6.4.4-1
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

	/// <summary>
	/// The patterns of the single trust anchors that <paramref name="id" /> names: of itself, and of a landmark group, {caID landmarkGroups(2) N L}, of the CA and the landmarks {caID landmarks(1) N M} of the log up to L (Section 8.2.1).
	/// </summary>
	/// <remarks>Nothing marks the ID of a landmark group as one, so an ID of its form that is another's names trust anchors that it does not hold; and what another group holds, only its definition tells.</remarks>
	//= draft-ietf-plants-merkle-tree-certs-09-8.2.1-C1 draft-ietf-tls-trust-anchor-ids-08-8-1
	public static IEnumerable<TrustAnchorIdPattern> TrustAnchorsNamedBy(TrustAnchorId id)
	{
		string text = id.ToString();
		yield return TrustAnchorIdPattern.Parse(text);
		if (text.Split('.') is [.. { Length: > 0 } arcs, "2", string log, string landmark])
		{
			string authority = string.Join('.', arcs);
			yield return TrustAnchorIdPattern.Parse(authority);
			// The text of a range has two different bounds (draft-ietf-tls-trust-anchor-ids-08, Section 5.3.1).
			yield return TrustAnchorIdPattern.Parse($"{authority}.1.{log}.{(landmark is "0" ? "0" : $"{{0-{landmark}}}")}");
		}
	}
}
