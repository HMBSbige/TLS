using CryptoBase.X509;
using Tls.Crypto;
using Tls.Protocol;

namespace Tls;

internal sealed partial class EngineCore
{
	/// <summary>What a failed handshake tells of the trust anchors to retry with (draft-ietf-tls-trust-anchor-ids-08, Section 5.6).</summary>
	private sealed partial class ClientHandshake
	{
		/// <summary>The result that refused the server's certificate, for <see cref="GetRetryTrustAnchors" />; null for none.</summary>
		public CertificateValidationResult? Refusal { private get; set; }

		/// <summary>
		/// The trust anchors that a retry may ask for, by the server's preference, as the content of trust_anchors: those that it has certificates of, while it has sent none, or once the client refused the one that it sent, without those that would bring its like.
		/// Null for a connection that is a retry itself.
		/// </summary>
		//= draft-ietf-tls-trust-anchor-ids-08-5.6-3 draft-ietf-tls-trust-anchor-ids-08-5.6-5 draft-ietf-tls-trust-anchor-ids-08-5.6-C2
		public byte[]? GetRetryTrustAnchors()
		{
			// Also after a certificate that the client could not load, as nothing tells its trust anchor.
			bool awaited = _state is ClientState.Wait13CertificateOrRequest or ClientState.Wait13Certificate;
			if (_session._options.RetryTrustAnchorId is not null || (!awaited && Refusal is null) || _availableTrustAnchors is not { } offered)
			{
				return null;
			}

			TrustAnchorIdPattern? refused = Refusal is { } refusal ? GetRefusedTrustAnchors(refusal) : null;
			// A request for one ID alone would only be repeated.
			TrustAnchorId? repeated = _requestedTrustAnchorIds is [var only] ? only : null;
			if (refused is null && repeated is null)
			{
				return offered;
			}

			IReadOnlyList<TrustAnchorId> available = ExtensionCodec.ParseTrustAnchorIds(offered, allowEmpty: false);
			return ExtensionCodec.WriteTrustAnchorIds(available.Where(id => id != repeated && refused?.Contains(id) is not true));
		}

		/// <summary>The pattern of the trust anchors whose request would bring a path like the one refused; null for none.</summary>
		//= draft-ietf-tls-trust-anchor-ids-08-5.6-4
		private static TrustAnchorIdPattern? GetRefusedTrustAnchors(CertificateValidationResult refusal)
		{
			if (refusal.TrustAnchor is not { Id: { } id } anchor)
			{
				return null;
			}

			// The certificate that the trust anchor issued comes last, but for its own; null for a path of its own alone.
			Certificate? issued = refusal.Path.ElementAtOrDefault(refusal.Path.Count - (anchor.Certificate is null ? 1 : 2));
			if (anchor.MerkleTreeAuthority is null)
			{
				// Signed with another key, it is of another CA of the same name.
				bool isOfAnother = refusal.Errors.Contains(CertificateValidationError.InvalidSignature) && issued is not null && CertificateSignatures.Verifies(issued, anchor.PublicKeyInfo) is false;
				return isOfAnother ? null : TrustAnchorIdPattern.Parse(id.ToString());
			}

			// Nothing in a landmark-relative certificate names its landmark, so the refusal of one leaves only the standalone certificate of the CA (draft-ietf-plants-merkle-tree-certs-09, Section 8.2).
			bool standalone = issued is not null && MerkleTreeCertificates.IsCosignedBy(issued.Signature.Span, id) is true;
			return TrustAnchorIdPattern.Parse(standalone ? id.ToString() : $"{id}.1.{{0-}}.{{0-}}");
		}
	}
}
