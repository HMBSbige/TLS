using CryptoBase.Abstractions.Signatures;
using CryptoBase.X509;
using Tls.Engine;
using Tls.Protocol;

namespace Tls;

/// <summary>A local certificate chain and the private key of its leaf, validated once, that configurations and engines authenticate with.</summary>
/// <remarks>
/// <para>
/// The context holds the private key by reference and never disposes it, and neither do the configurations and engines that use it.
/// The caller keeps the key alive while any of them may sign; a handshake that signs with a disposed key fails with internal_error.
/// </para>
/// <para>
/// All engines that share the context sign with the one key concurrently, so the key must allow concurrent calls, as <see cref="PlatformEcdsaKey" /> and <see cref="PlatformRsaKey" /> do.
/// The context is immutable apart from its OCSP response and SignedCertificateTimestampList, and needs no disposal.
/// </para>
/// </remarks>
public sealed class TlsCertificateContext
{
	/// <summary>The longest OCSP response accepted, 65,523 bytes: the most that status_request of a TLS 1.3 CertificateEntry carries beside an empty trust_anchors (RFC 9846, Section 4.5.1; draft-ietf-tls-trust-anchor-ids-08, Section 5.5).</summary>
	public const int MaxOcspResponseLength = CertificateStatus.MaxResponseLength13 - Extension.HeaderSize;

	/// <summary>The longest SignedCertificateTimestampList accepted, 65,527 bytes: the most that signed_certificate_timestamp of a TLS 1.3 CertificateEntry carries beside an empty trust_anchors (RFC 9846, Section 4.5.1; draft-ietf-tls-trust-anchor-ids-08, Section 5.5).</summary>
	public const int MaxSignedCertificateTimestampListLength = Protocol.SignedCertificateTimestampList.MaxLength - Extension.HeaderSize;

	private TlsCertificateContext(LocalIdentity identity)
	{
		Identity = identity;
		IntermediateCertificates = Array.AsReadOnly(identity.Certificates[1..]);
	}

	/// <summary>The leaf certificate, chain[0] of <see cref="Create" />.</summary>
	public Certificate TargetCertificate => Identity.Certificate;

	/// <summary>The certificates sent after the leaf, in chain order; empty when the leaf goes alone.</summary>
	public IReadOnlyList<Certificate> IntermediateCertificates { get; }

	/// <summary>Whether the context goes only to a peer that accepts an issuer of the chain, as <see cref="Create" /> describes; always true for a landmark-relative Merkle Tree certificate.</summary>
	public bool RequiresAcceptableIssuer => Identity.RequiresAcceptableIssuer;

	/// <summary>The trust anchor ID by which a peer can ask for the chain in trust_anchors (draft-ietf-tls-trust-anchor-ids-08); null for a chain that takes no part.</summary>
	/// <remarks>A server names it to every (D)TLS 1.3 client that sends trust_anchors and asks for a service that the certificate is for, as <see cref="TlsServerOptionsBase.ServerCertificateContexts" /> describes.</remarks>
	public TrustAnchorId? TrustAnchorId => Identity.TrustAnchor?.Id;

	/// <summary>The OCSP response that a server staples to <see cref="TargetCertificate" />; empty for none.
	/// An expired validated response remains available here after stapling stops.</summary>
	public ReadOnlyMemory<byte> OcspResponse => Identity.Attachments.OcspResponse?.Encoded;

	/// <summary>
	/// The last time a server staples <see cref="OcspResponse" />, five minutes before the earliest matching nextUpdate or the delegated responder certificate expiry, whichever comes first.
	/// Null without a response and for one set by <see cref="UpdateOcspResponseUnchecked" />.
	/// </summary>
	/// <remarks>The application replaces the response before this time.
	/// The 5-minute margin covers clients whose clocks run ahead.</remarks>
	public DateTimeOffset? OcspResponseExpiration => Identity.Attachments.OcspResponse?.Expiration;

	/// <summary>The SignedCertificateTimestampList (RFC 6962, Section 3.3) that a server sends with <see cref="TargetCertificate" />; empty for none.</summary>
	public ReadOnlyMemory<byte> SignedCertificateTimestampList => Identity.Attachments.TimestampList;

	internal LocalIdentity Identity { get; }

	/// <summary>Validates an OCSP response and sets it as the one that a server staples to <see cref="TargetCertificate" />; an empty span clears it.</summary>
	/// <remarks>
	/// <para>
	/// A server staples the response in a full handshake for a client that sends status_request: in TLS 1.2 and DTLS 1.2 as a CertificateStatus message (RFC 6066, Section 8), in TLS 1.3 and DTLS 1.3 in the leaf's CertificateEntry (RFC 9846, Section 4.5.1.1).
	/// It staples by each engine's clock (<see cref="TlsEngineOptions.TimeProvider" />, <see cref="DtlsEngineOptions.TimeProvider" />), from the latest matching thisUpdate or delegated responder notBefore, whichever is later, through <see cref="OcspResponseExpiration" />.
	/// The library fetches no response itself; the application supplies one, which serves many handshakes.
	/// </para>
	/// <para>
	/// Clients abort on an unsatisfactory stapled response (RFC 6066, Section 8).
	/// Validation requires a successful id-pkix-ocsp-basic response with a good status in every matching SingleResponse (RFC 6960, Section 4.2.1), whose signed certificate timestamps, if any, decode (RFC 6962, Section 3.3), and no critical response extension (RFC 6960, Section 4.4; RFC 5280, Section 4.2).
	/// Each matching thisUpdate may be at most 5 minutes ahead of <paramref name="timeProvider" />, and each nextUpdate must be at least 5 minutes away (Section 4.2.2.1).
	/// The leaf issuer or a valid responder it authorizes must sign the response (Section 4.2.2.2).
	/// A response without nextUpdate is refused, as no time is known until which every client accepts it.
	/// A refused response leaves the previous one in place; <see cref="UpdateOcspResponseUnchecked" /> skips these checks.
	/// </para>
	/// <para>
	/// The context copies the response.
	/// This method is thread-safe: a handshake reads the response once, when it selects this certificate.
	/// </para>
	/// </remarks>
	/// <param name="ocspResponse">The DER OCSPResponse, of at most <see cref="MaxOcspResponseLength" /> bytes, or an empty span for none.</param>
	/// <param name="issuer">
	/// The certificate of the CA that issued <see cref="TargetCertificate" />; null for the next certificate of the chain, or for the leaf itself when it is alone and self-signed.
	/// </param>
	/// <param name="timeProvider">The clock to validate by; null for <see cref="TimeProvider.System" />.</param>
	/// <exception cref="ArgumentException">
	/// <paramref name="ocspResponse" /> is too long, fails the checks or does not fit beside <see cref="SignedCertificateTimestampList" />, or <paramref name="issuer" /> is null for a leaf that is alone and not self-signed.
	/// </exception>
	/// <exception cref="NotSupportedException">
	/// The signature of the response or of <see cref="TargetCertificate" />, or the key of the issuer, is of an algorithm that the library does not verify.
	/// A Merkle Tree certificate holds a proof, which no key of its issuer verifies, in place of a signature (draft-ietf-plants-merkle-tree-certs-09, Section 6.2), so set its response with <see cref="UpdateOcspResponseUnchecked" />.
	/// </exception>
	public void UpdateOcspResponse(ReadOnlySpan<byte> ocspResponse, Certificate? issuer = null, TimeProvider? timeProvider = null)
	{
		CheckOcspResponseLength(ocspResponse);
		if (ocspResponse.IsEmpty)
		{
			Attach(static attachments => attachments with { OcspResponse = null }, nameof(ocspResponse));
			return;
		}

		Certificate[] chain = Identity.Certificates;
		if (issuer is null)
		{
			if (chain.Length > 1)
			{
				issuer = chain[1];
			}
			else if (Identity.EndsSelfSigned)
			{
				issuer = chain[0];
			}
			else
			{
				throw new ArgumentException($"The chain holds the leaf alone, which is not self-signed, so the check of an OCSP response needs the certificate of its issuer; {nameof(UpdateOcspResponseUnchecked)} sets a response without the check.", nameof(issuer));
			}
		}

		OcspStaple staple = OcspStaple.Check(ocspResponse, chain[0], issuer, (timeProvider ?? TimeProvider.System).GetUtcNow(), nameof(ocspResponse));
		Attach(attachments => attachments with { OcspResponse = staple }, nameof(ocspResponse));
	}

	/// <summary>Sets the OCSP response that a server staples to <see cref="TargetCertificate" /> without validating it; an empty span clears it.</summary>
	/// <remarks>
	/// The server staples the bytes as given, regardless of their validity period, and <see cref="OcspResponseExpiration" /> is null.
	/// This suits a response that <see cref="UpdateOcspResponse" /> cannot check or refuses, such as one from a responder that the clients trust by configuration (RFC 6960, Section 4.2.2.2) or one without nextUpdate.
	/// </remarks>
	/// <param name="ocspResponse">The DER OCSPResponse, of at most <see cref="MaxOcspResponseLength" /> bytes, or an empty span for none.</param>
	/// <exception cref="ArgumentException"><paramref name="ocspResponse" /> is longer than <see cref="MaxOcspResponseLength" /> bytes or does not fit beside <see cref="SignedCertificateTimestampList" />.</exception>
	public void UpdateOcspResponseUnchecked(ReadOnlySpan<byte> ocspResponse)
	{
		CheckOcspResponseLength(ocspResponse);
		OcspStaple? staple = ocspResponse.IsEmpty ? null : new OcspStaple(ocspResponse.ToArray(), null, null);
		Attach(attachments => attachments with { OcspResponse = staple }, nameof(ocspResponse));
	}

	/// <summary>Checks a SignedCertificateTimestampList (RFC 6962, Section 3.3) and sets it as the one that a server sends with <see cref="TargetCertificate" />; an empty span clears it.</summary>
	/// <remarks>
	/// <para>
	/// A server sends the list in a full handshake for a client that sends signed_certificate_timestamp (RFC 6962, Section 3.3.1): in TLS 1.2 and DTLS 1.2 in the ServerHello's signed_certificate_timestamp, in TLS 1.3 and DTLS 1.3 in that of the leaf's CertificateEntry (RFC 9846, Section 4.5.1.1).
	/// The library obtains no timestamp itself: the application gets them from the logs that it submitted the certificate to, and sends timestamps of several logs, as a client may trust only some (RFC 6962, Section 3.3).
	/// Timestamps that the certificate embeds or that its stapled OCSP response carries go to the client without a list.
	/// </para>
	/// <para>
	/// The list is checked as a client decodes it: it holds a timestamp at least, each SerializedSCT holds a byte at least, and each timestamp of version 1 holds its fields and nothing else.
	/// The signatures, which only the keys of the logs verify, are not checked.
	/// Together with <see cref="OcspResponse" /> and an empty trust_anchors, the list must fit the 2^16-1 bytes of extensions of the leaf's TLS 1.3 CertificateEntry (RFC 9846, Section 4.5.1).
	/// A (D)TLS 1.2 ServerHello leaves out a list near <see cref="MaxSignedCertificateTimestampListLength" /> bytes that its other extensions leave no room for.
	/// A list near that length makes a TLS 1.3 Certificate, with the chain, or a 1.2 ServerHello, with its other fields, longer than the 64 KiB of MaxHandshakeMessageSize that a client of this library takes by default.
	/// A refused list leaves the previous one in place.
	/// </para>
	/// <para>
	/// The context copies the list.
	/// This method is thread-safe: a handshake reads the list once, when it selects this certificate.
	/// </para>
	/// </remarks>
	/// <param name="signedCertificateTimestampList">
	/// The SignedCertificateTimestampList as signed_certificate_timestamp carries it, its 2-byte length first, of at most <see cref="MaxSignedCertificateTimestampListLength" /> bytes, or an empty span for none.
	/// </param>
	/// <exception cref="ArgumentException"><paramref name="signedCertificateTimestampList" /> is too long, does not decode, or does not fit beside <see cref="OcspResponse" />.</exception>
	//= 6962-3-3 6962-3.3-1 6962-3.3-2 6962-3.3-5
	public void UpdateSignedCertificateTimestampList(ReadOnlySpan<byte> signedCertificateTimestampList)
	{
		byte[]? list = null;
		if (!signedCertificateTimestampList.IsEmpty)
		{
			if (signedCertificateTimestampList.Length > MaxSignedCertificateTimestampListLength)
			{
				throw new ArgumentException($"A SignedCertificateTimestampList of {signedCertificateTimestampList.Length} bytes is longer than the {MaxSignedCertificateTimestampListLength} bytes that the signed_certificate_timestamp of a TLS 1.3 CertificateEntry carries beside an empty trust_anchors (RFC 9846, Section 4.5.1).", nameof(signedCertificateTimestampList));
			}

			try
			{
				_ = SignedCertificateTimestamp.DecodeList(signedCertificateTimestampList);
			}
			catch (ArgumentException exception)
			{
				throw new ArgumentException("The SignedCertificateTimestampList does not decode, or holds no timestamp, which a client refuses with decode_error (RFC 6962, Section 3.3).", nameof(signedCertificateTimestampList), exception);
			}

			list = signedCertificateTimestampList.ToArray();
		}

		Attach(attachments => attachments with { TimestampList = list }, nameof(signedCertificateTimestampList));
	}

	/// <summary>Validates a chain and the private key of its leaf, and creates a context from them.</summary>
	/// <remarks>
	/// <para>
	/// The chain goes to the peer as given, leaf first, each certificate certified by the next (RFC 9846, Section 4.5.1.2; RFC 5246, Section 7.4.2).
	/// The context checks the order by issuer and subject names, and neither builds nor reorders the chain.
	/// </para>
	/// <para>
	/// The leaf must be X.509 version 3, have digitalSignature in any key usage extension, and hold an ECDSA key on P-256, P-384 or P-521, an SM2, Ed25519, Ed448 or ML-DSA key, or an RSA key of at least 2048 bits, the minimum that RFC 9325, Section 4.5 sets for servers' certificates and that the library applies to clients' certificates as well.
	/// The parameters of an id-RSASSA-PSS key, if present, must name SHA-256, SHA-384 or SHA-512 with matching MGF1 and salt length (RFC 9846, Section 4.3.3).
	/// No certificate may be signed with MD5, SHA-1, SHA-224 or DSA (RFC 9846, Sections 4.3.3 and 4.5.1.2; RFC 9325, Section 4.5), except a self-signed one at the end of the chain.
	/// </para>
	/// <para>
	/// <paramref name="privateKey" /> must match the leaf's SubjectPublicKeyInfo byte for byte, and must sign during validation.
	/// A key that prompts the user may prompt again for an RSA fallback or a handshake signature.
	/// A key that allows only some algorithms or hashes, such as one under an HSM policy, is accepted.
	/// An rsaEncryption key that cannot sign with RSASSA-PSS falls back to RSASSA-PKCS1-v1_5; TLS 1.3 and DTLS 1.3 then use it only for a client CertificateVerify, with RFC 9963's code points, where AllowLegacyRsaPkcs1ClientSignatures or a list that names them allows it.
	/// </para>
	/// <para>
	/// An id-RSASSA-PSS key signs with rsa_pss_pss_* only.
	/// An SM2 key signs with sm2sig_sm3 in TLS 1.3 only (RFC 8998), so a DTLS configuration refuses the context; it must be CryptoBase's SM2Key, as the signature needs the SM2 identifier.
	/// The SM suites of <see cref="TlsCipherSuites" /> take such a certificate only when its CA signed it with SM2 and SM3.
	/// An ML-DSA key signs in TLS 1.3 and DTLS 1.3 only, and its key usage extension, if present, must not allow key establishment or encryption (RFC 9881, Section 5).
	/// </para>
	/// <para>
	/// With <paramref name="requireAcceptableIssuer" />, the context goes only to a peer that accepts an issuer of the chain: one that asks for its trust anchor in trust_anchors, or that names the issuer of one of its certificates among the CAs it accepts, a client in certificate_authorities (RFC 9846, Section 4.3.4), a server in its CertificateRequest (RFC 5246, Section 7.4.4).
	/// Names match byte for byte.
	/// Without it, a server prefers a chain whose issuer the client accepts and falls back to the others, and a client sends a certificate unless what the server names leaves its issuer out.
	/// It suits a chain that not every peer trusts, such as that of a private CA, listed before one that they all do, and belongs to the context rather than the options as it is a property of the chain.
	/// A context that the application chooses at CertificateRequested goes regardless, to the later requests of the connection too.
	/// </para>
	/// <para>
	/// A chain with a trust anchor ID goes out as a complete path (draft-ietf-tls-trust-anchor-ids-08, Section 5.5), so it leaves out the certificate of the trust anchor, and the key of each certificate must verify the one before it, unless the library does not support the signature algorithm.
	/// That the trust anchor issued the last one is for the caller to ensure.
	/// A client does not send the chain to a server that asks for certificates of other trust anchors alone, but the ID does not keep a server from sending it to a client that asks for others or for none: <paramref name="requireAcceptableIssuer" /> does.
	/// A server names the ID to clients that send trust_anchors, that of a standalone Merkle Tree certificate included, so a CA whose use is a secret belongs in a configuration of its own, selected by server name (Section 10.2).
	/// </para>
	/// <para>
	/// A certificate that a Merkle Tree CA issued (draft-ietf-plants-merkle-tree-certs-09) ends the chain, without that of the CA, and goes to (D)TLS 1.3 peers alone.
	/// A standalone one also goes, as the last choice, to a peer that asks for no trust anchor, but a landmark-relative one only to a peer that asks for its landmark (Section 8.2).
	/// </para>
	/// </remarks>
	/// <param name="chain">The chain, leaf first; the context copies the list.</param>
	/// <param name="privateKey">The private key of the leaf, which the caller keeps and disposes.</param>
	/// <param name="requireAcceptableIssuer">Whether the context goes only to a peer that accepts an issuer of the chain, as the remarks describe.</param>
	/// <param name="trustAnchorId">
	/// The ID of the trust anchor that issued the last certificate of the chain, for peers that send trust_anchors (draft-ietf-tls-trust-anchor-ids-08, Section 5.3).
	/// Null for none, or for the ID that the issuer name of a standalone Merkle Tree certificate holds.
	/// A landmark-relative Merkle Tree certificate needs the ID of its landmark (draft-ietf-plants-merkle-tree-certs-09, Section 8.2).
	/// A standalone one with <paramref name="requireAcceptableIssuer" /> needs that of its CA, as the server then names a CA to clients that do not get its certificate.
	/// </param>
	/// <param name="trustAnchorGroups">The patterns of the groups that hold the trust anchor (draft-ietf-tls-trust-anchor-ids-08, Section 5.3.1), beside the landmark groups that a Merkle Tree CA has by definition; null for none.</param>
	/// <exception cref="ArgumentNullException"><paramref name="chain" /> or <paramref name="privateKey" /> is null.</exception>
	/// <exception cref="ArgumentException">
	/// <paramref name="chain" /> is empty, holds null, is out of order or exceeds the 2^24-1 bytes of a Certificate message, or the trust anchor ID or groups do not fit the chain, as the remarks describe, or <paramref name="privateKey" /> holds no private key, fails to sign, or does not belong to the leaf.
	/// </exception>
	/// <exception cref="NotSupportedException">The leaf, its key or a signature of the chain is not one the remarks allow.</exception>
	/// <exception cref="ObjectDisposedException"><paramref name="privateKey" /> has been disposed.</exception>
	public static TlsCertificateContext Create(IReadOnlyList<Certificate> chain, ISignatureKey privateKey, bool requireAcceptableIssuer = false, TrustAnchorId? trustAnchorId = null, IReadOnlyList<TrustAnchorIdPattern>? trustAnchorGroups = null)
	{
		return new TlsCertificateContext(LocalIdentity.Create(chain, privateKey, requireAcceptableIssuer, trustAnchorId, trustAnchorGroups));
	}

	/// <summary>
	/// Creates a context for each certification path of a PEM text, in its order: of a PEM credential list, whose paths each start with a CERTIFICATE PROPERTIES block that gives their trust anchor ID and groups (draft-ietf-tls-trust-anchor-ids-08, Sections 7.3 and 7.5), or of a plain certificate chain, which is one path.
	/// </summary>
	/// <remarks>
	/// An ACME server delivers either, application/pem-certificate-chain-with-properties or application/pem-certificate-chain.
	/// Properties that the library does not know, PEM blocks of other labels and text outside the blocks are ignored.
	/// </remarks>
	/// <param name="pem">The text.</param>
	/// <param name="privateKey">The private key of the leaf of every path, which the caller keeps and disposes.</param>
	/// <param name="requireAcceptableIssuer">As for <see cref="Create" />, of every path.</param>
	/// <exception cref="ArgumentNullException"><paramref name="privateKey" /> is null.</exception>
	/// <exception cref="ArgumentException"><paramref name="pem" /> holds no certificate, a path without one, a certificate ahead of the first CERTIFICATE PROPERTIES block, or a block that is cut off or does not decode; or <see cref="Create" /> refuses a path.</exception>
	/// <exception cref="NotSupportedException">As for <see cref="Create" />.</exception>
	/// <exception cref="ObjectDisposedException">As for <see cref="Create" />.</exception>
	//= draft-ietf-tls-trust-anchor-ids-08-7.5-2
	public static TlsCertificateContext[] CreateAllFromPem(ReadOnlySpan<char> pem, ISignatureKey privateKey, bool requireAcceptableIssuer = false)
	{
		ArgumentNullException.ThrowIfNull(privateKey);
		return [.. PemCredentialList.Read(pem).Select(path => Create(path.Chain, privateKey, requireAcceptableIssuer, path.Properties?.TrustAnchorId, path.Properties?.TrustAnchorGroups))];
	}

	/// <summary>
	/// Whether a peer that asks for certificates of <paramref name="requested" /> in trust_anchors asks for the chain: one of the IDs is its <see cref="TrustAnchorId" />, or that of a group that holds it (draft-ietf-tls-trust-anchor-ids-08, Section 5.3).
	/// </summary>
	/// <remarks>
	/// For an application that chooses itself: a certificate at CertificateRequested, by <see cref="TlsEngineBase.GetPeerAdvertisedTrustAnchorIds" />, or a configuration by <see cref="TlsClientHelloInfo.GetTrustAnchorIds" />.
	/// A configuration does it for the contexts that it holds.
	/// </remarks>
	/// <param name="requested">The IDs that the peer asks for; null for a peer that sent no trust_anchors.</param>
	/// <returns>False for null, and for a chain without an ID.</returns>
	public bool MatchesTrustAnchorIds(IReadOnlyList<TrustAnchorId>? requested)
	{
		return Identity.TrustAnchor?.Matches(requested) is true;
	}

	/// <summary>Replaces the attachments of the identity with what <paramref name="change" /> makes of them, if the OCSP response and the list still fit the leaf's TLS 1.3 CertificateEntry.</summary>
	/// <exception cref="ArgumentException">They do not fit; the attachments stay as they were.</exception>
	private void Attach(Func<IdentityAttachments, IdentityAttachments> change, string paramName)
	{
		lock (Identity.UpdateLock)
		{
			IdentityAttachments changed = change(Identity.Attachments);
			Identity.Attachments = changed.FitOneEntry
				? changed
				: throw new ArgumentException($"The OCSP response, of {changed.OcspResponse?.Encoded.Length} bytes, and the SignedCertificateTimestampList, of {changed.TimestampList?.Length} bytes, do not fit together, beside an empty trust_anchors, in the 2^16-1 bytes of extensions of the TLS 1.3 CertificateEntry that carries them (RFC 9846, Section 4.5.1).", paramName);
		}
	}

	private static void CheckOcspResponseLength(ReadOnlySpan<byte> ocspResponse)
	{
		if (ocspResponse.Length > MaxOcspResponseLength)
		{
			throw new ArgumentException($"An OCSP response of {ocspResponse.Length} bytes is longer than the {MaxOcspResponseLength} bytes that the status_request of a TLS 1.3 CertificateEntry carries beside an empty trust_anchors (RFC 9846, Section 4.5.1).", nameof(ocspResponse));
		}
	}
}
