using CryptoBase.X509;
using System.Numerics;
using Tls.Crypto;

namespace Tls.Engine;

/// <summary>The trust anchor of a local certification path as trust_anchors names it: its ID, and the patterns of the groups that hold it (draft-ietf-tls-trust-anchor-ids-08, Section 5.3).</summary>
internal sealed class PathTrustAnchor(TrustAnchorId id, TrustAnchorIdPattern[] groups, bool isLandmarkRelative)
{
	/// <summary>id-alg-unsigned (RFC 9925): nothing certifies such a certificate, so it can only represent a trust anchor.</summary>
	private const string Unsigned = "1.3.6.1.5.5.7.6.36";

	public TrustAnchorId Id { get; } = id;

	/// <summary>Whether the ID is that of a landmark, whose certificates only a peer that asks for the landmark may get (draft-ietf-plants-merkle-tree-certs-09, Section 8.2).</summary>
	public bool IsLandmarkRelative { get; } = isLandmarkRelative;

	/// <summary>Whether one of the IDs that the peer asks for is that of the trust anchor or of a group that holds it; false for null.</summary>
	//= draft-ietf-tls-trust-anchor-ids-08-5.3-C1
	public bool Matches(IReadOnlyList<TrustAnchorId>? requested)
	{
		return requested is not null && (requested.Contains(Id) || Array.Exists(groups, group => requested.Any(group.Contains)));
	}

	/// <summary>The trust anchor of a local chain, checked against it; null for a chain that takes no part.</summary>
	/// <remarks>
	/// <para>
	/// A server names the ID to clients that do not get the chain, so an ordinary chain takes part only with the ID that the caller gives, even if the name of its issuer holds one.
	/// The ID of a standalone Merkle Tree certificate is in the certificate, and the caller has to spell it out only when the chain does not go to everyone.
	/// </para>
	/// <para>
	/// A certificate is standalone if its CA signed the subtree, as each CA is a cosigner under its own ID (draft-ietf-plants-merkle-tree-certs-09, Section 5.4).
	/// The ID of a landmark makes it landmark-relative whatever signatures it holds (Section 6.4.4).
	/// </para>
	/// </remarks>
	/// <exception cref="ArgumentException">The ID or the groups do not fit the chain, or the chain is no complete path (Section 5.5).</exception>
	//= draft-ietf-tls-trust-anchor-ids-08-5.3-1 draft-ietf-tls-trust-anchor-ids-08-5.3-2 draft-ietf-tls-trust-anchor-ids-08-10.2-1
	//= draft-ietf-plants-merkle-tree-certs-09-8.1-2 draft-ietf-plants-merkle-tree-certs-09-8.1-C1 draft-ietf-plants-merkle-tree-certs-09-8.2-C1
	//= draft-ietf-plants-merkle-tree-certs-09-8.2.1-2 draft-ietf-plants-merkle-tree-certs-09-8.2.1-3
	public static PathTrustAnchor? Create(Certificate[] chain, bool requireAcceptableIssuer, TrustAnchorId? trustAnchorId, IReadOnlyList<TrustAnchorIdPattern>? trustAnchorGroups)
	{
		if (trustAnchorId is null && !Array.Exists(chain, MerkleTreeCertificates.HasProof))
		{
			return trustAnchorGroups is null or [] ? null : throw new ArgumentException("The trust anchor groups need the ID of the trust anchor that they hold (draft-ietf-tls-trust-anchor-ids-08, Section 5.3).", nameof(trustAnchorGroups));
		}

		CheckPath(chain);
		IEnumerable<TrustAnchorIdPattern> groups = trustAnchorGroups?.Select(static group => group ?? throw new ArgumentException("The trust anchor groups hold null.", nameof(trustAnchorGroups))) ?? [];
		Certificate last = chain[^1];
		if (trustAnchorId is not null && !MerkleTreeCertificates.HasProof(last))
		{
			return new PathTrustAnchor(trustAnchorId, [.. groups], isLandmarkRelative: false);
		}

		if (!TrustAnchorId.TryDecodeName(last.Issuer.Span, out TrustAnchorId? authority) || MerkleTreeCertificates.IsCosignedBy(last.Signature.Span, authority) is not { } cosigned)
		{
			throw new ArgumentException("The Merkle Tree proof of the last certificate does not decode, or the name of its issuer is no trust anchor ID (draft-ietf-plants-merkle-tree-certs-09, Section 6.2).", nameof(chain));
		}

		if (cosigned && (trustAnchorId is null ? !requireAcceptableIssuer : trustAnchorId == authority))
		{
			return new PathTrustAnchor(authority, [.. groups, TrustAnchorIdPattern.Parse($"{authority}.2.{{0-}}.{{0-}}")], isLandmarkRelative: false);
		}

		// The serial number is (log_number << 48) | index (Section 6.2), and landmark 0 has no entries (Section 6.4.1).
		BigInteger log = new BigInteger(last.SerialNumber.Span, isUnsigned: true, isBigEndian: true) >> 48;
		if (trustAnchorId is not null && TrustAnchorIdPattern.TryParse($"{authority}.1.{log}.{{1-}}", out TrustAnchorIdPattern? landmarks) && landmarks.Contains(trustAnchorId))
		{
			string id = trustAnchorId.ToString();
			ReadOnlySpan<char> landmark = id.AsSpan(id.LastIndexOf('.') + 1);
			TrustAnchorIdPattern group = TrustAnchorIdPattern.Parse($"{authority}.2.{log}.{{{landmark}-}}");
			return new PathTrustAnchor(trustAnchorId, [.. groups, group], isLandmarkRelative: true);
		}

		string problem = !cosigned ? "A landmark-relative certificate requires the ID of a landmark of its log (draft-ietf-plants-merkle-tree-certs-09, Section 8.2)."
			: trustAnchorId is null ? "Specify the trust anchor ID explicitly for a chain that requires an acceptable issuer: a server advertises it even to clients that do not receive the chain (draft-ietf-tls-trust-anchor-ids-08, Section 5.6)."
			: "The trust anchor ID identifies neither the Merkle Tree CA nor a landmark of the certificate's log (draft-ietf-plants-merkle-tree-certs-09, Sections 8.1 and 8.2).";
		throw new ArgumentException(problem, nameof(trustAnchorId));
	}

	/// <summary>Checks that each certificate of the chain certifies the one before it, and that none represents the trust anchor. That the trust anchor issued the last one cannot be checked.</summary>
	/// <remarks>A signature that the library does not verify passes, as elsewhere in a local chain.</remarks>
	//= draft-ietf-tls-trust-anchor-ids-08-5.5-2 draft-ietf-tls-trust-anchor-ids-08-5.5-3 draft-ietf-tls-trust-anchor-ids-08-7.3-4 draft-ietf-tls-trust-anchor-ids-08-7.3-5
	private static void CheckPath(Certificate[] chain)
	{
		for (int i = 1; i < chain.Length; ++i)
		{
			string? kind = MerkleTreeCertificates.HasProof(chain[i - 1]) ? "that of a Merkle Tree CA"
				: chain[i].SignatureAlgorithm.Oid is Unsigned ? "unsigned"
				: CertificateSignatures.IsSelfSigned(chain[i]) ? "self-signed"
				: null;
			if (kind is not null)
			{
				throw new ArgumentException($"The certificate at index {i} represents a trust anchor, as it is {kind}, which the path of a trust anchor ID leaves out (draft-ietf-tls-trust-anchor-ids-08, Section 5.5).", nameof(chain));
			}

			if (CertificateSignatures.Verifies(chain[i - 1], chain[i].PublicKeyInfo) is false)
			{
				throw new ArgumentException($"The key of the certificate at index {i} does not verify the signature of the one before it, as the path of a trust anchor ID requires (draft-ietf-tls-trust-anchor-ids-08, Section 5.5).", nameof(chain));
			}
		}
	}
}
