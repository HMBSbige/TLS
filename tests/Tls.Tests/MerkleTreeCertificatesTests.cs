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
}
