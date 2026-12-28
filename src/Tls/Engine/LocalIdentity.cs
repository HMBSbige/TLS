using CryptoBase.Abstractions.Signatures;
using CryptoBase.X509;
using System.Security.Cryptography;
using Tls.Crypto;
using Tls.Protocol;

namespace Tls.Engine;

/// <summary>A local certificate chain and the private key of its leaf.</summary>
/// <remarks>
/// The caller owns and disposes the private key.
/// It is immutable except for its attachments, the OCSP response and the SignedCertificateTimestampList, which are replaced whole and shared by every context that shares the identity.
/// <paramref name="chainSignatures12" /> holds, for each certificate whose signature a peer validates, the TLS 1.2 pairs that name its signature algorithm.
/// <paramref name="chainSignatures13" /> holds the same as TLS 1.3 schemes; ECDSA schemes also name the issuer's curve.
/// Neither covers a Merkle Tree proof, which <see cref="HasProof" /> tells of.
/// </remarks>
internal sealed class LocalIdentity(Certificate[] certificates, byte[][] chain, TlsSignatureScheme[][] chainSignatures12, TlsSignatureScheme[][] chainSignatures13, bool endsSelfSigned, CertificateKey key, bool requiresAcceptableIssuer, PathTrustAnchor? trustAnchor)
	: LocalCredential(key, chain)
{
	/// <summary>The chain, leaf first.</summary>
	public Certificate[] Certificates { get; } = certificates;

	public Certificate Certificate => Certificates[0];

	/// <summary>Whether the last certificate is self-signed, so it begins the certification path.</summary>
	public bool EndsSelfSigned { get; } = endsSelfSigned;

	/// <summary>The trust anchor by which a peer can ask for the chain in trust_anchors; null for a chain that takes no part.</summary>
	public PathTrustAnchor? TrustAnchor { get; } = trustAnchor;

	/// <summary>Whether the identity goes only to a peer that accepts an issuer of its chain; always true for a landmark-relative Merkle Tree certificate (draft-ietf-plants-merkle-tree-certs-09, Section 8.2).</summary>
	//= draft-ietf-tls-trust-anchor-ids-08-5.4.1-1 draft-ietf-plants-merkle-tree-certs-09-8.2-1
	public bool RequiresAcceptableIssuer { get; } = requiresAcceptableIssuer || trustAnchor is { IsLandmarkRelative: true };

	/// <summary>Whether the last certificate holds a Merkle Tree proof, which no signature scheme names.</summary>
	public bool HasProof { get; } = MerkleTreeCertificates.HasProof(certificates[^1]);

	/// <summary>The earliest expiration among the certificates of the chain.</summary>
	public DateTimeOffset NotAfter { get; } = certificates.Min(static certificate => certificate.NotAfter);

	/// <summary>The DNS names of the leaf; empty without one, and when its subjectAltName does not decode.</summary>
	public IReadOnlyList<string> DnsNames { get; } = ReadDnsNames(certificates[0]);

	/// <summary>Whether the identity fits the RFC 8998 cipher suites: an SM2 key on a certificate signed with sm2sig_sm3 (RFC 8998, Section 3.3.3).</summary>
	//= 8998-3.3.3-2
	public override bool FitsShangMi { get; } = key.KeyAlgorithm is PublicKeyAlgorithm.SM2 && CertificateSignatures.GetSchemes(certificates[0], null, Versions.V13) is [TlsSignatureScheme.Sm2SigSm3];

	/// <summary>What a server sends beside the leaf, replaced whole under <see cref="UpdateLock" />, so that a handshake reads an OCSP response and a SignedCertificateTimestampList that were checked together.</summary>
	public IdentityAttachments Attachments
	{
		get => Volatile.Read(ref field);
		set => Volatile.Write(ref field, value);
	} = IdentityAttachments.None;

	/// <summary>Serializes the updates of <see cref="Attachments" />, each of which checks its new part against the other.</summary>
	public Lock UpdateLock { get; } = new();

	/// <summary>Validates a chain (leaf first) and the private key of its leaf.</summary>
	/// <exception cref="ArgumentException">The chain is empty, holds null, is out of order or is too long for a Certificate message, the trust anchor ID or groups do not fit it, or the key is not the leaf's private key or fails to sign.</exception>
	/// <exception cref="NotSupportedException">The leaf, its key or a chain signature is one TLS does not allow.</exception>
	/// <exception cref="ObjectDisposedException">The private key has been disposed.</exception>
	//= 5246-7.4.2-2 5246-7.4.2-3 5246-7.4.2-4 5246-7.4.2-5 5246-7.4.2-7 5246-7.4.2-8 5246-7.4.2-9 5246-7.4.2-10 5246-7.4.2-11 5246-7.4.2-15
	//= 5246-7.4.6-4 5246-7.4.6-5 5246-7.4.6-6 5246-7.4.6-7 7925-4.4.4-4 7925-4.4.4-5 8422-2.2-1 8998-3.3.3-3 9325-4.2-4 9846-4.5.1-9 9846-4.5.1-10
	//= 9846-4.5.1-11 9846-4.5.1-16 9846-4.5.1.2-1 9846-4.5.1.2-3 9846-4.5.1.2-4 9846-C.3-1 10015-2-5
	//= draft-ietf-plants-merkle-tree-certs-09-8-C1
	public static LocalIdentity Create(IReadOnlyList<Certificate> chain, ISignatureKey privateKey, bool requireAcceptableIssuer, TrustAnchorId? trustAnchorId, IReadOnlyList<TrustAnchorIdPattern>? trustAnchorGroups)
	{
		ArgumentNullException.ThrowIfNull(chain);
		ArgumentNullException.ThrowIfNull(privateKey);
		if (chain.Count is 0)
		{
			throw new ArgumentException("The chain needs the leaf certificate.", nameof(chain));
		}

		Certificate[] certificates = new Certificate[chain.Count];
		for (int i = 0; i < certificates.Length; ++i)
		{
			certificates[i] = chain[i] ?? throw new ArgumentException("The chain holds null.", nameof(chain));
		}

		// The supplied chain is sent leaf first, with each issuer following its subject (required by RFC 5246, Section 7.4.2 and recommended by RFC 9846, Section 4.5.1).
		// Names compare byte for byte because a CA copies its subject into what it issues.
		for (int i = 1; i < certificates.Length; ++i)
		{
			if (!certificates[i - 1].Issuer.Span.SequenceEqual(certificates[i].Subject.Span))
			{
				throw new ArgumentException($"The certificate at index {i} of the chain is not the issuer of the one before it; the chain goes leaf first, each certificate followed by its issuer (RFC 5246, Section 7.4.2).", nameof(chain));
			}
		}

		Certificate leaf = certificates[0];
		if (leaf.Version is not 3)
		{
			throw new NotSupportedException($"The certificate is X.509 version {leaf.Version}; RFC 9846, Section 4.5.1.2 and RFC 5246, Sections 7.4.2 and 7.4.6 require version 3.");
		}

		byte[][] encoded = Array.ConvertAll(certificates, static certificate => certificate.Encoded.ToArray());
		// An oversized chain would fail every handshake, so it is refused here.
		long longest = CertificateMessage.GetLongestLength(encoded);
		if (longest > BufferWriter.MaxUInt24)
		{
			throw new ArgumentException($"The chain goes in a Certificate of up to {longest} bytes, more than the {BufferWriter.MaxUInt24} bytes that a handshake message holds (RFC 9846, Section 4).", nameof(chain));
		}

		bool endsSelfSigned = CertificateSignatures.IsSelfSigned(certificates[^1]);
		(TlsSignatureScheme[][] chainSignatures12, TlsSignatureScheme[][] chainSignatures13) = GetChainSignatures(certificates, endsSelfSigned);
		PathTrustAnchor? trustAnchor = PathTrustAnchor.Create(certificates, requireAcceptableIssuer, trustAnchorId, trustAnchorGroups);
		// Last, as the key signs, which may prompt the user.
		CertificateKey key = CertificateKey.FromLocalCertificate(leaf, privateKey);
		return new LocalIdentity(certificates, encoded, chainSignatures12, chainSignatures13, endsSelfSigned, key, requireAcceptableIssuer, trustAnchor);
	}

	/// <summary>How well the chain suits a peer, its name aside; <paramref name="asked" /> tells that the peer asks for its trust anchor, which a caller limits to the service that a client asks for.</summary>
	/// <remarks>The name of a CA does not tell that the peer has a landmark, even if the peer trusts the CA, so it counts for no landmark-relative Merkle Tree certificate (draft-ietf-plants-merkle-tree-certs-09, Section 8.2).</remarks>
	//= draft-ietf-tls-trust-anchor-ids-08-5.3-3 draft-ietf-tls-trust-anchor-ids-08-5.3-4 draft-ietf-tls-trust-anchor-ids-08-5.4-1 draft-ietf-tls-trust-anchor-ids-08-5.4-2
	//= draft-ietf-plants-merkle-tree-certs-09-8.1-1 draft-ietf-plants-merkle-tree-certs-09-8.2-2
	public CertificateRank Rank(CertificateCriteria criteria, bool asked)
	{
		IssuerSignal signal = asked ? IssuerSignal.TrustAnchorId
			: TrustAnchor is not { IsLandmarkRelative: true } && criteria.Authorities is { } authorities && IsIssuedByAnyOf(authorities) ? IssuerSignal.DistinguishedName
			: IssuerSignal.None;
		return new CertificateRank(
			Unlisted: !IsChainSignedWith(criteria.SignatureSchemes, criteria.Protocol, takesProof: asked),
			signal,
			Unnamed: false,
			Doubtful: asked ? NotAfter < criteria.Time : HasProof);
	}

	/// <summary>
	/// Whether <paramref name="schemes" /> name every signature of the chain that a peer validates (RFC 5246, Sections 7.4.2 and 7.4.6; RFC 9846, Section 4.5.1.2); <paramref name="takesProof" /> tells that the peer takes the proof, if the chain ends with one.
	/// </summary>
	/// <remarks>In TLS 1.3 an ECDSA scheme also fixes the issuer's curve, which a TLS 1.2 pair does not.</remarks>
	//= 5246-7.4.2-13 5246-7.4.4-2 5246-7.4.6-10 8701-4.2-3 9846-4.5.1.2-9
	private bool IsChainSignedWith(IReadOnlyList<TlsSignatureScheme> schemes, Versions protocol, bool takesProof)
	{
		return (!HasProof || takesProof) && Array.TrueForAll(protocol is Versions.V12 ? chainSignatures12 : chainSignatures13, signature => Array.Exists(signature, schemes.Contains));
	}

	/// <summary>Whether one of <paramref name="authorities" /> (DER names of CAs the peer accepts) issued a certificate of the chain.</summary>
	/// <remarks>Names compare byte for byte: a CA copies its subject into the issuer field of what it issues (RFC 5280, Section 4.1.2.6).</remarks>
	//= 5246-7.4.6-9 9846-4.3.4-1 9846-4.5.1.2-5
	private bool IsIssuedByAnyOf(IReadOnlyList<ReadOnlyMemory<byte>> authorities)
	{
		for (int index = 0; index < authorities.Count; ++index)
		{
			if (IsIssuedBy(authorities[index].Span))
			{
				return true;
			}
		}

		return false;
	}

	private bool IsIssuedBy(ReadOnlySpan<byte> authority)
	{
		foreach (Certificate certificate in Certificates)
		{
			if (certificate.Issuer.Span.SequenceEqual(authority))
			{
				return true;
			}
		}

		return false;
	}

	private static IReadOnlyList<string> ReadDnsNames(Certificate leaf)
	{
		try
		{
			return leaf.GetSubjectAlternativeName()?.DnsNames ?? [];
		}
		catch (CryptographicException)
		{
			return [];
		}
	}

	/// <summary>The signature code points of each chain certificate except a last one that is self-signed or holds a Merkle Tree proof, as TLS 1.2 pairs and TLS 1.3 schemes.</summary>
	/// <remarks>
	/// <para>
	/// Path validation does not check the signature of the certificate that a path begins with (RFC 5280, Section 6.1; RFC 9846, Section 4.5.1.2), so a last certificate the library takes as self-signed may use any algorithm (RFC 9846, Section 4.3.3).
	/// (D)TLS 1.2 takes the same exemption, which RFC 5246, Sections 7.4.2, 7.4.4 and 7.4.6 do not have: a client's signature_algorithms_cert can bring it only to the chain a server sends (RFC 9846, Section 4.3.3), and a (D)TLS 1.2 CertificateRequest has no such extension, so a client's chain has none.
	/// It is kept so that a chain that works over (D)TLS 1.3 also works over 1.2 and goes as given.
	/// Every other signature must avoid MD5, SHA-224 and DSA (RFC 9846, Section 4.3.3) and SHA-1 (RFC 9325, Section 4.5).
	/// </para>
	/// <para>
	/// Only the last certificate can begin a path, and only when <see cref="CertificateSignatures.IsSelfSigned" /> holds: its own key verifies its signature, or, when the library cannot verify it, its authority key identifier, if present, matches its subject key identifier.
	/// Where the library can verify the signature, matching names alone are not enough: a CA can issue a certificate under its own name with another key, and peers validate that signature with the CA's key.
	/// </para>
	/// </remarks>
	//= 5246-7.4.2-13 5246-7.4.4-2 5246-7.4.6-10 9325-4.5-5 9846-4.3.3-16 9846-4.5.1.2-10 9846-4.5.1.2-12
	private static (TlsSignatureScheme[][] Tls12, TlsSignatureScheme[][] Tls13) GetChainSignatures(Certificate[] certificates, bool endsSelfSigned)
	{
		int validated = endsSelfSigned || MerkleTreeCertificates.HasProof(certificates[^1]) ? certificates.Length - 1 : certificates.Length;
		TlsSignatureScheme[][] signatures12 = new TlsSignatureScheme[validated][];
		TlsSignatureScheme[][] signatures13 = new TlsSignatureScheme[validated][];
		for (int i = 0; i < validated; ++i)
		{
			Certificate certificate = certificates[i];
			// Unsupported passes: the peer may verify an algorithm that the library does not.
			if (CertificateAlgorithmPolicy.GetSignatureStrength(certificate.SignatureAlgorithm) >= CertificateSignatureStrength.Weak)
			{
				throw new NotSupportedException($"Certificate {i} of the chain, the leaf being 0, is signed with MD2, MD4, MD5, SHA-0, SHA-1, SHA-224 or DSA, or with RSASSA-PSS or ecdsa-with-Specified parameters that are absent or do not decode ({certificate.SignatureAlgorithm.Oid}), which RFC 9846, Sections 4.3.3 and 4.5.1.2 and RFC 9325, Section 4.5 do not allow.");
			}

			// The issuer's key, the next certificate's (Create checks the order), tells rsa_pss_rsae_* from rsa_pss_pss_* and fixes the curve of a TLS 1.3 ECDSA scheme.
			SubjectPublicKeyInfo? issuerKey = i + 1 < certificates.Length ? certificates[i + 1].PublicKeyInfo : null;
			signatures12[i] = CertificateSignatures.GetSchemes(certificate, issuerKey, Versions.V12);
			signatures13[i] = CertificateSignatures.GetSchemes(certificate, issuerKey, Versions.V13);
		}

		return (signatures12, signatures13);
	}
}
