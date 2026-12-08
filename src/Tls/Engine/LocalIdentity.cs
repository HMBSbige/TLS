using CryptoBase.Abstractions.Signatures;
using CryptoBase.X509;
using System.Runtime.InteropServices;
using Tls.Crypto;
using Tls.Protocol;

namespace Tls.Engine;

/// <summary>A local certificate chain and the private key of its leaf.</summary>
/// <remarks>
/// The caller owns and disposes the private key.
/// It is immutable except for its attachments, the OCSP response and the SignedCertificateTimestampList, which are replaced whole and shared by every context that shares the identity.
/// <paramref name="chainSignatures12" /> holds, for each certificate whose signature a peer validates, the TLS 1.2 pairs that name its signature algorithm.
/// <paramref name="chainSignatures13" /> holds the same as TLS 1.3 schemes; ECDSA schemes also name the issuer's curve.
/// </remarks>
internal sealed class LocalIdentity(Certificate[] certificates, byte[][] chain, ushort[][] chainSignatures12, ushort[][] chainSignatures13, bool endsSelfSigned, CertificateKey key, bool requiresAcceptableIssuer)
{
	/// <summary>The chain, leaf first.</summary>
	public Certificate[] Certificates { get; } = certificates;

	public Certificate Certificate => Certificates[0];

	/// <summary>The DER certificates to send, leaf first.</summary>
	public byte[][] Chain { get; } = chain;

	/// <summary>Whether the last certificate is self-signed, so it begins the certification path.</summary>
	public bool EndsSelfSigned { get; } = endsSelfSigned;

	public CertificateKey Key { get; } = key;

	/// <summary>Whether the identity goes only to a peer whose certificate_authorities names an issuer of its chain.</summary>
	public bool RequiresAcceptableIssuer { get; } = requiresAcceptableIssuer;

	/// <summary>Whether the identity fits the RFC 8998 cipher suites: an SM2 key on a certificate signed with sm2sig_sm3 (RFC 8998, Section 3.3.3).</summary>
	//= 8998-3.3.3-2
	public bool FitsShangMi { get; } = key.Type is CertificateKeyType.Sm2 && CertificateSignatures.GetSchemes(certificates[0], null, Versions.V13) is [(ushort)SignatureScheme.Sm2SigSm3];

	/// <summary>What a server sends beside the leaf, replaced whole under <see cref="UpdateLock" />, so that a handshake reads an OCSP response and a SignedCertificateTimestampList that were checked together.</summary>
	public IdentityAttachments Attachments
	{
		get => Volatile.Read(ref field);
		set => Volatile.Write(ref field, value);
	} = IdentityAttachments.None;

	/// <summary>Serializes the updates of <see cref="Attachments" />, each of which checks its new part against the other.</summary>
	public Lock UpdateLock { get; } = new();

	/// <summary>Validates a chain (leaf first) and the private key of its leaf.</summary>
	/// <exception cref="ArgumentException">The chain is empty, holds null, is out of order or is too long for a Certificate message, or the key is not the leaf's private key or fails to sign.</exception>
	/// <exception cref="NotSupportedException">The leaf, its key or a chain signature is one TLS does not allow.</exception>
	/// <exception cref="ObjectDisposedException">The private key has been disposed.</exception>
	//= 5246-7.4.2-2 5246-7.4.2-3 5246-7.4.2-4 5246-7.4.2-5 5246-7.4.2-7 5246-7.4.2-8 5246-7.4.2-9 5246-7.4.2-10 5246-7.4.2-11 5246-7.4.2-15
	//= 5246-7.4.6-4 5246-7.4.6-5 5246-7.4.6-6 5246-7.4.6-7 7925-4.4.4-4 7925-4.4.4-5 8422-2.2-1 8998-3.3.3-3 9325-4.2-4 9846-4.5.1-9 9846-4.5.1-10
	//= 9846-4.5.1-11 9846-4.5.1-16 9846-4.5.1.2-1 9846-4.5.1.2-3 9846-4.5.1.2-4 9846-C.3-1 10015-2-5
	public static LocalIdentity Create(IReadOnlyList<Certificate> chain, ISignatureKey privateKey, bool requireAcceptableIssuer, string chainParamName, string keyParamName)
	{
		ArgumentNullException.ThrowIfNull(chain, chainParamName);
		ArgumentNullException.ThrowIfNull(privateKey, keyParamName);
		if (chain.Count is 0)
		{
			throw new ArgumentException("The chain needs the leaf certificate.", chainParamName);
		}

		Certificate[] certificates = new Certificate[chain.Count];
		for (int i = 0; i < certificates.Length; ++i)
		{
			certificates[i] = chain[i] ?? throw new ArgumentException("The chain holds null.", chainParamName);
		}

		// The supplied chain is sent leaf first, with each issuer following its subject (required by RFC 5246, Section 7.4.2 and recommended by RFC 9846, Section 4.5.1).
		// Names compare byte for byte because a CA copies its subject into what it issues.
		for (int i = 1; i < certificates.Length; ++i)
		{
			if (!certificates[i - 1].Issuer.Span.SequenceEqual(certificates[i].Subject.Span))
			{
				throw new ArgumentException($"The certificate at index {i} of the chain is not the issuer of the one before it; the chain goes leaf first, each certificate followed by its issuer (RFC 5246, Section 7.4.2).", chainParamName);
			}
		}

		Certificate leaf = certificates[0];
		if (leaf.Version is not 3)
		{
			throw new NotSupportedException($"The certificate is X.509 version {leaf.Version}; RFC 9846, Section 4.5.1.2 and RFC 5246, Sections 7.4.2 and 7.4.6 require version 3.");
		}

		CertificateKeyType type = CertificateKey.GetKeyType(leaf.PublicKeyInfo) ?? throw new NotSupportedException("The certificate key must be ECDSA on P-256, P-384 or P-521, SM2, Ed25519, Ed448, or RSA.");
		if (!CertificateKey.AllowsSigning(leaf.KeyUsage))
		{
			throw new NotSupportedException("The certificate's key usage extension leaves out digitalSignature; RFC 9846, Section 4.5.1.2 and RFC 5246, Sections 7.4.2 and 7.4.6 require it for the handshake signatures.");
		}

		if (!privateKey.HasPrivateKey)
		{
			throw new ArgumentException("The certificate context needs the private key of the certificate.", keyParamName);
		}

		if (!CertificateKey.HasSubjectPublicKeyInfo(privateKey, leaf.PublicKeyInfo.Encoded.Span))
		{
			// .NET RSA keys export rsaEncryption, so they never match an id-RSASSA-PSS certificate.
			throw new ArgumentException(type is CertificateKeyType.RsaPss
				? "The private key does not belong to the certificate: their SubjectPublicKeyInfo differ. The key of an id-RSASSA-PSS certificate must export the certificate's AlgorithmIdentifier, as CryptoBase's RsaKey does once imported from the PKCS #8 of such a key; one that exports rsaEncryption does not belong to it."
				: "The private key does not belong to the certificate: their SubjectPublicKeyInfo differ.", keyParamName);
		}

		byte[][] encoded = Array.ConvertAll(certificates, static certificate => certificate.Encoded.ToArray());
		// An oversized chain would fail every handshake, so it is refused here.
		long longest = CertificateMessage.GetLongestLength(encoded);
		if (longest > BufferWriter.MaxUInt24)
		{
			throw new ArgumentException($"The chain goes in a Certificate of up to {longest} bytes, more than the {BufferWriter.MaxUInt24} bytes that a handshake message holds (RFC 9846, Section 4).", chainParamName);
		}

		bool endsSelfSigned = CertificateSignatures.IsSelfSigned(certificates[^1]);
		(ushort[][] chainSignatures12, ushort[][] chainSignatures13) = GetChainSignatures(certificates, endsSelfSigned);
		CertificateKey key = CertificateKey.FromLocalKey(privateKey, keyParamName, "The certificate's");
		return new LocalIdentity(certificates, encoded, chainSignatures12, chainSignatures13, endsSelfSigned, key, requireAcceptableIssuer);
	}

	/// <summary>Whether every validated signature of the chain is among <paramref name="schemes" /> (RFC 5246, Sections 7.4.2 and 7.4.6; RFC 9846, Section 4.5.1.2).</summary>
	/// <remarks>In TLS 1.3 an ECDSA scheme also fixes the issuer's curve, which a TLS 1.2 pair does not.</remarks>
	//= 5246-7.4.2-13 5246-7.4.4-2 5246-7.4.6-10 8701-4.2-3 9846-4.5.1.2-9
	public bool IsChainSignedWith(List<ushort> schemes, Versions protocol)
	{
		ReadOnlySpan<ushort> offered = CollectionsMarshal.AsSpan(schemes);
		foreach (ushort[] signature in protocol is Versions.V12 ? chainSignatures12 : chainSignatures13)
		{
			if (!offered.ContainsAny(signature))
			{
				return false;
			}
		}

		return true;
	}

	/// <summary>Whether one of <paramref name="authorities" /> (DER names of CAs the peer accepts) issued a certificate of the chain.</summary>
	/// <remarks>Names compare byte for byte: a CA copies its subject into the issuer field of what it issues (RFC 5280, Section 4.1.2.6).</remarks>
	//= 5246-7.4.6-9 9846-4.3.4-1 9846-4.5.1.2-5
	public bool IsIssuedByAnyOf(List<byte[]> authorities)
	{
		foreach (byte[] authority in authorities)
		{
			if (IsIssuedBy(authority))
			{
				return true;
			}
		}

		return false;
	}

	/// <inheritdoc cref="IsIssuedByAnyOf(List{byte[]})" />
	//= 5246-7.4.6-9 9846-4.3.4-1 9846-4.5.1.2-5
	public bool IsIssuedByAnyOf(IReadOnlyList<ReadOnlyMemory<byte>> authorities)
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

	public bool MatchesRequestedIssuers(IReadOnlyList<ReadOnlyMemory<byte>>? authorities)
	{
		return !RequiresAcceptableIssuer || (authorities is not null && IsIssuedByAnyOf(authorities));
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

	/// <summary>The signature code points of each chain certificate except a self-signed last one, as TLS 1.2 pairs and TLS 1.3 schemes.</summary>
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
	private static (ushort[][] Tls12, ushort[][] Tls13) GetChainSignatures(Certificate[] certificates, bool endsSelfSigned)
	{
		int validated = endsSelfSigned ? certificates.Length - 1 : certificates.Length;
		ushort[][] signatures12 = new ushort[validated][];
		ushort[][] signatures13 = new ushort[validated][];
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
