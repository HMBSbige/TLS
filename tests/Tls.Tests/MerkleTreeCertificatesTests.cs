using CryptoBase.X509;
using Tls.Crypto;

namespace Tls.Tests;

/// <summary>What the library reads of Merkle Tree certificates and of the IDs of their trust anchors (draft-ietf-plants-merkle-tree-certs-09), which TLS and DTLS carry alike.</summary>
[RunsTls]
[RunsDtls]
public sealed class MerkleTreeCertificatesTests
{
	private static readonly TrustAnchorId Authority = TrustAnchorId.Parse("32473.100");

	[Test]
	[Covers("draft-ietf-plants-merkle-tree-certs-09-6.2-13")]
	[Covers("draft-ietf-plants-merkle-tree-certs-09-6.4.4-1")]
	// A landmark-relative certificate has no cosignature, or only those of others, such as GREASE.
	[Arguments("", false)]
	[Arguments("81FD5963 81FD5965", false)]
	[Arguments("81FD5964", true)]
	[Arguments("81FD5963 81FD5964 81FD5965", true)]
	// Shorter IDs go first, whatever their bytes.
	[Arguments("FF7F 81FD5964", true)]
	[Arguments("0101010101 81FD5964", null)]
	[Arguments("81FD5965 81FD5964", null)]
	[Arguments("81FD5964 81FD5964", null)]
	public async Task IsCosignedBy_FindsTheCa_AmongCosignersInOrder(string cosignerIds, bool? expected)
	{
		// The ID of the CA, 32473.100, is 81FD5964.
		IEnumerable<(ReadOnlyMemory<byte>, byte[])> cosignatures = cosignerIds.Split(' ', StringSplitOptions.RemoveEmptyEntries).Select(static id => ((ReadOnlyMemory<byte>)Convert.FromHexString(id), (byte[])[1]));

		await Assert.That(MerkleTreeCertificates.IsCosignedBy(TestMerkleTreeAuthority.EncodeProof(0, cosignatures), Authority)).IsEqualTo(expected);
	}

	[Test]
	[Covers("draft-ietf-plants-merkle-tree-certs-09-6.2-13")]
	public async Task IsCosignedBy_RefusesAnEmptyCosignerId()
	{
		// opaque TrustAnchorID<1..2^8-1> (Section 6.2)
		byte[] proof = TestMerkleTreeAuthority.EncodeProof(0, (ReadOnlyMemory<byte>.Empty, []), (Authority.Encoded, []));
		await Assert.That(MerkleTreeCertificates.IsCosignedBy(proof, Authority)).IsNull();
	}

	[Test]
	public async Task IsCosignedBy_RefusesAProofThatIsCutShort_OrGoesOn()
	{
		byte[] proof = TestMerkleTreeAuthority.EncodeProof(0, (Authority.Encoded, [1]));

		await Assert.That(Enumerable.Range(0, proof.Length).Where(length => MerkleTreeCertificates.IsCosignedBy(proof.AsSpan(0, length), Authority) is not null)).IsEmpty();
		await Assert.That(MerkleTreeCertificates.IsCosignedBy([.. proof, 0], Authority)).IsNull();
	}

	[Test]
	[Covers("draft-ietf-plants-merkle-tree-certs-09-8.2.1-C1")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-8-1")]
	// A single trust anchor names itself alone, and so does a group that is not of landmarks.
	[Arguments("32473.100", "32473.100", "32473 32473.100.1.8.42 32473.100.2.8.42")]
	[Arguments("32473.100.1.8.42", "32473.100.1.8.42", "32473.100 32473.100.1.8.41")]
	[Arguments("32473.100.2.8.42.0", "32473.100.2.8.42.0", "32473.100 32473.100.1.8.42")]
	[Arguments("2.8.42", "2.8.42", "1.8.42")]
	// A group of landmarks names the CA and the landmarks of its log from 0 up to its own.
	[Arguments("32473.100.2.8.42", "32473.100 32473.100.1.8.0 32473.100.1.8.41 32473.100.1.8.42", "32473.100.1.8.43 32473.100.1.7.42 32473.100.1.9.42 32473.100.0.8 32473.101 32473.101.1.8.42")]
	[Arguments("32473.100.2.8.0", "32473.100 32473.100.1.8.0", "32473.100.1.8.1")]
	// An ID whose CA has an ID of the form of a landmark.
	[Arguments("32473.1.8.5.2.8.42", "32473.1.8.5 32473.1.8.5.1.8.42", "32473 32473.1.8.4 32473.1.8.5.1.8.43")]
	// Components past 2^64: the log and the landmark are 2^65.
	[Arguments("32473.100.2.36893488147419103232.36893488147419103232", "32473.100 32473.100.1.36893488147419103232.18446744073709551616 32473.100.1.36893488147419103232.36893488147419103232", "32473.100.1.36893488147419103232.36893488147419103233 32473.100.1.36893488147419103233.0 32473.100.1.0.0")]
	public async Task TrustAnchorsNamedBy_AnId_AreItself_AndThoseOfALandmarkGroup(string id, string named, string others)
	{
		TrustAnchorIdPattern[] patterns = [.. MerkleTreeCertificates.TrustAnchorsNamedBy(TrustAnchorId.Parse(id))];

		IEnumerable<string> found = $"{named} {others}".Split(' ').Where(anchor => Array.Exists(patterns, pattern => pattern.Contains(TrustAnchorId.Parse(anchor))));

		await Assert.That(found).IsSequenceEqualTo(named.Split(' '));
	}
}
