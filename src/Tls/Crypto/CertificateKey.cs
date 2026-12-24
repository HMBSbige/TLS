using CryptoBase.Abstractions.Signatures;
using CryptoBase.Rsa;
using CryptoBase.Signatures;
using CryptoBase.SM2;
using CryptoBase.X509;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Tls.Crypto.Primitives;
using Tls.Engine;

namespace Tls.Crypto;

/// <summary>A certificate key for handshake signatures: a local signing key or a peer's verification key.</summary>
/// <remarks>The caller owns local keys and this instance owns imported peer keys.</remarks>
internal sealed class CertificateKey : IDisposable
{
	/// <summary>The library's minimum RSA modulus length for certificate authentication, in bits (RFC 9325, Section 4.5).</summary>
	public const int MinRsaKeySize = 2048;

	/// <summary>
	/// The signer identifier of sm2sig_sm3 handshake signatures (RFC 8998, Section 3.2.1).
	/// Certificate verification uses a separate signer identifier, normally 1234567812345678 (RFC 8998, Section 3.2.1).
	/// </summary>
	//= 8998-3.2.1-3
	private static ReadOnlySpan<byte> Sm2HandshakeId => "TLSv1.3+GM+Cipher+Suite"u8;

	private static readonly SignatureAlgorithm[] PssAlgorithms = [SignatureAlgorithm.RsaPssSha256, SignatureAlgorithm.RsaPssSha384, SignatureAlgorithm.RsaPssSha512];

	private readonly bool _ownsKey;

	/// <summary>The algorithms that a local id-RSASSA-PSS key's parameters allow; null for other keys.</summary>
	private readonly SignatureAlgorithm[]? _pssAlgorithms;

	private CertificateKey(ISignatureKey key, PublicKeyAlgorithm algorithm, int? rsaKeySize, bool ownsKey, SignatureAlgorithm[]? pssAlgorithms = null)
	{
		Key = key;
		KeyAlgorithm = algorithm;
		RsaKeySize = rsaKeySize;
		_ownsKey = ownsKey;
		_pssAlgorithms = pssAlgorithms;
	}

	public ISignatureKey Key { get; }

	/// <summary>The algorithm that decides the key's signature schemes (RFC 9846, Section 4.3.3).</summary>
	public PublicKeyAlgorithm KeyAlgorithm { get; }

	/// <summary>The RSA modulus length in bits; null for other keys.</summary>
	public int? RsaKeySize { get; }

	/// <summary>The supported_groups value of an ECDSA key's curve, or null for other keys.</summary>
	/// <remarks>A TLS 1.2 server's ECDSA certificate must use a listed curve when the client sends supported_groups (RFC 8422, Section 5.3).</remarks>
	public TlsKeyExchangeGroup? Curve => KeyAlgorithm switch
	{
		PublicKeyAlgorithm.EcP256 => TlsKeyExchangeGroup.Secp256r1,
		PublicKeyAlgorithm.EcP384 => TlsKeyExchangeGroup.Secp384r1,
		PublicKeyAlgorithm.EcP521 => TlsKeyExchangeGroup.Secp521r1,
		_ => null
	};

	/// <summary>Imports the public key of a peer's leaf certificate.</summary>
	/// <returns>The key, or null if its algorithm, curve or key usage is unsupported.</returns>
	/// <exception cref="CryptographicException">The key is invalid, or its id-RSASSA-PSS parameters are not those TLS allows.</exception>
	//= 7925-4.4.4-1 8422-2.2-1 9846-4.5.1.2-3 9846-4.5.1.3-7 10015-2-6
	public static CertificateKey? FromPeerCertificate(Certificate certificate)
	{
		return KeyUsageError(certificate) is null ? FromSubjectPublicKeyInfo(certificate.PublicKeyInfo) : null;
	}

	/// <summary>Imports a peer's certificate key or raw public key (RFC 7250), without a key usage check.</summary>
	/// <returns>The key, or null if its algorithm or curve is unsupported.</returns>
	/// <exception cref="CryptographicException">The key is invalid, or its id-RSASSA-PSS parameters are not those TLS allows.</exception>
	//= 7925-4.4.4-1 8422-5.3-1 9846-4.5.1.3-7
	public static CertificateKey? FromSubjectPublicKeyInfo(SubjectPublicKeyInfo publicKey)
	{
		if (GetHandshakeKeyAlgorithm(publicKey) is not { } algorithm)
		{
			return null;
		}

		try
		{
			//= 8998-3.2.1-2 8998-3.3.3-1 9881-4-C1
			ISignatureKey key = algorithm is PublicKeyAlgorithm.Rsa or PublicKeyAlgorithm.RsaPss ? RsaPeerKeys.ImportSubjectPublicKeyInfo(publicKey) : SignatureKey.ImportSubjectPublicKeyInfo(publicKey.Encoded.Span);
			return new CertificateKey(key, algorithm, (key as RsaKey)?.ModulusBits, ownsKey: true);
		}
		catch (ArgumentException exception)
		{
			// EC keys refuse points off the curve, EdDSA keys non-canonical points (RFC 8032, Sections 5.1.3 and 5.2.3), ML-DSA keys another parameter set's length, and RsaPeerKeys id-RSASSA-PSS parameters that TLS forbids (RFC 9846, Section 4.3.3).
			throw new CryptographicException("The certificate key is invalid.", exception);
		}
		catch (NotSupportedException exception)
		{
			// RsaKey refuses moduli under 512 or over 16384 bits and public exponents over 33 bits.
			throw new CryptographicException("The certificate key is outside the sizes that the library verifies with.", exception);
		}
	}

	/// <summary>Checks that the key belongs to the leaf before using its SubjectPublicKeyInfo for the signing probe.</summary>
	public static CertificateKey FromLocalCertificate(Certificate leaf, ISignatureKey privateKey)
	{
		PublicKeyAlgorithm algorithm = GetLocalKeyAlgorithm(leaf.PublicKeyInfo, "The certificate");
		if (KeyUsageError(leaf) is { } error)
		{
			throw new NotSupportedException(error);
		}

		if (!privateKey.HasPrivateKey)
		{
			throw new ArgumentException("The certificate context needs the private key of the certificate.", nameof(privateKey));
		}

		if (!HasSubjectPublicKeyInfo(privateKey, leaf.PublicKeyInfo.Encoded.Span))
		{
			// .NET RSA keys export rsaEncryption, so they never match an id-RSASSA-PSS certificate.
			throw new ArgumentException(algorithm is PublicKeyAlgorithm.RsaPss
				? "The private key does not belong to the certificate: their SubjectPublicKeyInfo differ. The key of an id-RSASSA-PSS certificate must export the certificate's AlgorithmIdentifier, as CryptoBase's RsaKey does once imported from the PKCS #8 of such a key; one that exports rsaEncryption does not belong to it."
				: "The private key does not belong to the certificate: their SubjectPublicKeyInfo differ.", nameof(privateKey));
		}

		return FromLocalKey(privateKey, leaf.PublicKeyInfo, algorithm, nameof(privateKey), "The certificate's");
	}

	/// <summary>Loads a raw key, retaining the exact SubjectPublicKeyInfo checked before the signing probe for transmission.</summary>
	/// <exception cref="ArgumentException"><paramref name="key" /> holds no private key, fails to sign, or exports a SubjectPublicKeyInfo that is not DER.</exception>
	/// <exception cref="NotSupportedException">The key or its parameters are unsupported.</exception>
	/// <exception cref="ObjectDisposedException"><paramref name="key" /> has been disposed.</exception>
	public static (CertificateKey Key, SubjectPublicKeyInfo PublicKey, byte[] Encoded) FromLocalRawKey(ISignatureKey key, string paramName)
	{
		const string owner = "The raw public key's";
		if (!key.HasPrivateKey)
		{
			throw new ArgumentException($"{owner} key needs its private key.", paramName);
		}

		byte[] encoded = new byte[key.SubjectPublicKeyInfoLength];
		int length = key.ExportSubjectPublicKeyInfo(encoded);
		SubjectPublicKeyInfo publicKey;
		try
		{
			publicKey = SubjectPublicKeyInfo.Decode(encoded.AsSpan(0, length));
		}
		catch (ArgumentException exception)
		{
			throw new ArgumentException($"{owner} key exports a SubjectPublicKeyInfo that is not DER.", paramName, exception);
		}

		CertificateKey loaded = FromLocalKey(key, publicKey, GetLocalKeyAlgorithm(publicKey, owner), paramName, owner);
		Array.Resize(ref encoded, length);
		return (loaded, publicKey, encoded);
	}

	private static PublicKeyAlgorithm GetLocalKeyAlgorithm(SubjectPublicKeyInfo key, string owner)
	{
		return GetHandshakeKeyAlgorithm(key) ?? throw new NotSupportedException($"{owner} key must be ECDSA on P-256, P-384 or P-521, SM2, Ed25519, Ed448, ML-DSA, or RSA.");
	}

	/// <summary>Wraps a caller-owned private key for certificate or raw public key authentication (RFC 7250), using the SubjectPublicKeyInfo already exported from it or matched byte for byte.</summary>
	/// <remarks>
	/// <para>
	/// The key signs once to prove it holds the private key, with the first algorithm it supports in <see cref="SignatureSchemes.AlgorithmsOf" />.
	/// A key that supports only some of them, as in a KMS or an HSM, is accepted.
	/// If an rsaEncryption key cannot sign with RSASSA-PSS, the probe retries with a supported RSASSA-PKCS1-v1_5 algorithm, for devices that lack RSASSA-PSS, such as some TPMs and smart cards.
	/// Such a key signs 1.2 handshakes with rsa_pkcs1_* and 1.3 client CertificateVerify messages with the RFC 9963 code points.
	/// A key that prompts the user may prompt twice.
	/// </para>
	/// <para>An id-RSASSA-PSS key signs only RSASSA-PSS, with the hashes its parameters allow.</para>
	/// <para>
	/// An SM2 key must be CryptoBase's <see cref="SM2Key" />: sm2sig_sm3 needs the signer identifier of RFC 8998, Section 3.2.1, which <see cref="ISignatureKey.Sign" /> cannot pass.
	/// </para>
	/// <para>
	/// Error messages call the key by <paramref name="owner" />, such as "The certificate's", and an <see cref="ArgumentException" /> names <paramref name="paramName" />.
	/// </para>
	/// </remarks>
	/// <exception cref="ArgumentException"><paramref name="key" /> fails to sign.</exception>
	/// <exception cref="NotSupportedException">
	/// The key type or its id-RSASSA-PSS parameters are unsupported, an rsaEncryption key lacks NULL parameters, an SM2 key is not an <see cref="SM2Key" />, an RSA modulus is shorter than <see cref="MinRsaKeySize" /> bits, or the key supports none of its type's algorithms.
	/// </exception>
	/// <exception cref="ObjectDisposedException"><paramref name="key" /> has been disposed.</exception>
	//= 5246-7.4.2-15 5246-D.3-C1 8422-5.10-3 9325-4.2-4 9325-4.5-3 9846-4.5.1.2-4 9846-C.3-1
	private static CertificateKey FromLocalKey(ISignatureKey key, SubjectPublicKeyInfo subjectPublicKeyInfo, PublicKeyAlgorithm algorithm, string paramName, string owner)
	{
		//= 8998-3.2.1-3
		if (algorithm is PublicKeyAlgorithm.SM2 && key is not SM2Key)
		{
			throw new NotSupportedException($"{owner} SM2 key must be CryptoBase's SM2Key: sm2sig_sm3 signs with the identifier of RFC 8998, Section 3.2.1, which ISignatureKey.Sign has no parameter for.");
		}

		SignatureAlgorithm[]? pssAlgorithms = algorithm is PublicKeyAlgorithm.RsaPss ? GetPssAlgorithms(subjectPublicKeyInfo, owner) : null;
		int? rsaKeySize = subjectPublicKeyInfo.GetRsaKeySize();
		if (algorithm is PublicKeyAlgorithm.Rsa && rsaKeySize is null)
		{
			throw new NotSupportedException($"{owner} key is rsaEncryption without the NULL parameters that RFC 3279, Section 2.3.1 requires.");
		}

		if (rsaKeySize is int bits and < MinRsaKeySize)
		{
			throw new NotSupportedException($"{owner} RSA key has {bits} bits; the library requires at least {MinRsaKeySize}, the minimum that RFC 9325, Section 4.5 sets for server certificates.");
		}

		CertificateKey local = new(key, algorithm, rsaKeySize, ownsKey: false, pssAlgorithms);
		ProvePrivateKey(local, paramName, owner);
		return local;
	}

	/// <summary>Whether <paramref name="key" /> exports <paramref name="subjectPublicKeyInfo" />, byte for byte.</summary>
	/// <exception cref="ObjectDisposedException"><paramref name="key" /> has been disposed.</exception>
	private static bool HasSubjectPublicKeyInfo(ISignatureKey key, ReadOnlySpan<byte> subjectPublicKeyInfo)
	{
		if (key.SubjectPublicKeyInfoLength != subjectPublicKeyInfo.Length)
		{
			return false;
		}

		byte[] encoded = new byte[subjectPublicKeyInfo.Length];
		return key.ExportSubjectPublicKeyInfo(encoded) == encoded.Length && subjectPublicKeyInfo.SequenceEqual(encoded);
	}

	/// <summary>
	/// Whether the key makes or verifies <paramref name="algorithm" />, within a local id-RSASSA-PSS key's parameters.
	/// A peer's RsaKey enforces its parameters itself.
	/// </summary>
	/// <remarks>
	/// A local key is application code.
	/// It runs outside the engine call mark (<see cref="EngineCall.EnterApplicationCode" />), and anything but a CryptographicException that it throws within an engine call is wrapped as an <see cref="ApplicationFailure" />.
	/// </remarks>
	//= 9846-4.3.3-12
	public bool Supports(SignatureAlgorithm algorithm)
	{
		return (_ownsKey ? Key.Supports(algorithm) : LocalKeySupports(algorithm)) && ParametersAllow(algorithm);
	}

	private bool LocalKeySupports(SignatureAlgorithm algorithm)
	{
		using EngineCall.Scope application = EngineCall.EnterApplicationCode(out bool withinCall);
		try
		{
			return Key.Supports(algorithm);
		}
		catch (Exception exception) when (withinCall && exception is not CryptographicException)
		{
			throw new ApplicationFailure(exception);
		}
	}

	private bool ParametersAllow(SignatureAlgorithm algorithm)
	{
		return _pssAlgorithms is null || Array.IndexOf(_pssAlgorithms, algorithm) >= 0;
	}

	/// <remarks>
	/// <para>sm2sig_sm3 signs with the TLS 1.3 identifier (RFC 8998, Section 3.2.1), which needs an <see cref="SM2Key" />.</para>
	/// <para>
	/// The key runs as application code outside the engine call mark (<see cref="EngineCall.EnterApplicationCode" />), so library calls it makes behave as anywhere else.
	/// The failures that <see cref="HandshakeContext.Sign" /> maps (CryptographicException, ArgumentException, InvalidOperationException, NotSupportedException) propagate unchanged; anything else thrown within an engine call is wrapped as an <see cref="ApplicationFailure" />.
	/// </para>
	/// </remarks>
	//= 5246-4.7-1 5246-4.7-2 8422-5.10-3 9963-4-1 9963-4-2
	//= draft-ietf-tls-mldsa-06-3-C2 draft-ietf-tls-mldsa-06-3.2-1 draft-ietf-tls-mldsa-06-3.2-2
	public byte[] Sign(TlsSignatureScheme scheme, ReadOnlySpan<byte> content)
	{
		SignatureAlgorithm algorithm = SignatureSchemes.GetAlgorithm(scheme);
		byte[] signature;
		int length;
		using (EngineCall.Scope application = EngineCall.EnterApplicationCode(out bool withinCall))
		{
			try
			{
				signature = new byte[Key.GetMaxSignatureLength(algorithm)];
				//= 8998-3.2.1-3
				length = scheme is TlsSignatureScheme.Sm2SigSm3
					? (Key as SM2Key ?? throw new NotSupportedException("Only an SM2Key makes sm2sig_sm3 signatures.")).Sign(content, signature, Sm2HandshakeId)
					: Key.Sign(algorithm, content, signature);
			}
			catch (Exception exception) when (withinCall && exception is not (CryptographicException or ArgumentException or InvalidOperationException or NotSupportedException))
			{
				throw new ApplicationFailure(exception);
			}
		}

		return length == signature.Length ? signature : signature.AsSpan(0, length).ToArray();
	}

	/// <remarks>
	/// The legacy RSASSA-PKCS1-v1_5 code points require a DigestInfo with NULL parameters (RFC 9963, Section 4); 1.2's rsa_pkcs1_* also accept it without them (RFC 5246, Section 4.7).
	/// sm2sig_sm3 verifies with the TLS 1.3 identifier (RFC 8998, Section 3.2.1).
	/// A peer's RSA and SM2 keys are always an <see cref="RsaKey" /> and an <see cref="SM2Key" />.
	/// </remarks>
	//= 5246-4.7-3 8422-5.10-3 9963-4-1 9963-4-3
	//= draft-ietf-tls-mldsa-06-3-C2 draft-ietf-tls-mldsa-06-3.2-1 draft-ietf-tls-mldsa-06-3.2-2
	public bool Verify(TlsSignatureScheme scheme, ReadOnlySpan<byte> content, ReadOnlySpan<byte> signature)
	{
		SignatureAlgorithm algorithm = SignatureSchemes.GetAlgorithm(scheme);
		if (scheme.IsLegacy)
		{
			return Key is RsaKey rsa && RsaPeerKeys.VerifyPkcs1WithNullParameters(rsa, algorithm, content, signature);
		}

		//= 8998-3.2.1-3
		if (scheme is TlsSignatureScheme.Sm2SigSm3)
		{
			return Key is SM2Key sm2 && sm2.Verify(content, signature, Sm2HandshakeId);
		}

		return Key.Verify(algorithm, content, signature);
	}

	/// <summary>
	/// The key exchange of the 1.2 suites that authenticate with the key: ECDHE_ECDSA for ECDSA, Ed25519 and Ed448, and ECDHE_RSA for RSA (RFC 8422, Sections 2.1 and 5.3).
	/// Null for a key that signs 1.3 handshakes alone: SM2 (RFC 8998, Section 3.2.1) and ML-DSA.
	/// </summary>
	//= 5246-7.4.2-2 5246-7.4.2-8 8422-2.1-1 8998-3.2.1-C1
	public KeyExchangeKind? KeyExchange12 => KeyAlgorithm switch
	{
		PublicKeyAlgorithm.EcP256 or PublicKeyAlgorithm.EcP384 or PublicKeyAlgorithm.EcP521 or PublicKeyAlgorithm.Ed25519 or PublicKeyAlgorithm.Ed448 => KeyExchangeKind.EcdheEcdsa,
		PublicKeyAlgorithm.Rsa or PublicKeyAlgorithm.RsaPss => KeyExchangeKind.EcdheRsa,
		_ => null
	};

	public void Dispose()
	{
		if (_ownsKey)
		{
			Key.Dispose();
		}
	}

	/// <summary>
	/// Why the leaf's key usage rules out handshake signatures; null if it allows them or the extension is absent.
	/// </summary>
	//= 7925-4.4.4-5 8422-2.2-1 9846-4.5.1.2-3 9881-5-1 9881-5-2 10015-2-6
	private static string? KeyUsageError(Certificate leaf)
	{
		if (leaf.KeyUsage is not { } usages)
		{
			return null;
		}

		if (!usages.HasFlag(X509KeyUsageFlags.DigitalSignature))
		{
			return "The certificate's key usage extension leaves out digitalSignature; RFC 9846, Section 4.5.1.2 and RFC 5246, Sections 7.4.2 and 7.4.6 require it for the handshake signatures.";
		}

		const X509KeyUsageFlags signing = X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.NonRepudiation | X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign;
		return (usages & ~signing) != 0 && leaf.PublicKeyInfo.KeyAlgorithm is PublicKeyAlgorithm.MLDsa44 or PublicKeyAlgorithm.MLDsa65 or PublicKeyAlgorithm.MLDsa87
			? "The certificate's key usage extension allows key establishment or encryption with an ML-DSA key, which RFC 9881, Section 5 forbids."
			: null;
	}

	/// <summary>Signs once to prove the private key, as <see cref="FromLocalKey" /> describes.</summary>
	/// <remarks>
	/// The candidates are those a handshake may sign with, so loading demands no more of a key than a handshake does.
	/// An rsaEncryption key that fails RSASSA-PSS retries once with its first supported RSASSA-PKCS1-v1_5 algorithm, as its handshakes do.
	/// Other hashes are not tried: the hash does not decide whether a device makes RSASSA-PSS.
	/// </remarks>
	//= 9963-3-5
	private static void ProvePrivateKey(CertificateKey local, string paramName, string owner)
	{
		SignatureAlgorithm[] candidates = Array.FindAll(SignatureSchemes.AlgorithmsOf(local.KeyAlgorithm), local.ParametersAllow);
		SignatureAlgorithm[] supported = Array.FindAll(candidates, local.Supports);
		if (supported.Length is 0)
		{
			throw new NotSupportedException($"{owner} key supports none of {string.Join(", ", candidates)}.");
		}

		int fallback = local.KeyAlgorithm is PublicKeyAlgorithm.Rsa && IsPss(supported[0]) ? Array.FindIndex(supported, static algorithm => !IsPss(algorithm)) : -1;
		SignatureAlgorithm[] attempts = fallback < 0 ? [supported[0]] : [supported[0], supported[fallback]];
		for (int i = 0; ; ++i)
		{
			try
			{
				byte[] signature = new byte[local.Key.GetMaxSignatureLength(attempts[i])];
				_ = local.Key.Sign(attempts[i], [], signature);
				return;
			}
			catch (Exception exception) when (exception is CryptographicException or NotSupportedException or InvalidOperationException and not ObjectDisposedException)
			{
				if (i == attempts.Length - 1)
				{
					throw new ArgumentException($"{owner} key needs its private key, and failed to sign with it.", paramName, exception);
				}
			}
		}
	}

	private static bool IsPss(SignatureAlgorithm algorithm)
	{
		return Array.IndexOf(PssAlgorithms, algorithm) >= 0;
	}

	/// <summary>
	/// The RSASSA-PSS algorithms that a local id-RSASSA-PSS key's parameters allow, as a peer would verify them: every hash when the parameters are absent, otherwise the one they name, with MGF1 of that hash and a salt of its length (RFC 9846, Section 4.3.3).
	/// </summary>
	/// <exception cref="NotSupportedException">The parameters are not ones that TLS allows.</exception>
	//= 9846-4.3.3-9 9846-4.3.3-12
	private static SignatureAlgorithm[] GetPssAlgorithms(SubjectPublicKeyInfo subjectPublicKeyInfo, string owner)
	{
		try
		{
			using RsaKey publicKey = RsaPeerKeys.ImportSubjectPublicKeyInfo(subjectPublicKeyInfo);
			return Array.FindAll(PssAlgorithms, publicKey.Supports);
		}
		catch (ArgumentException exception)
		{
			throw new NotSupportedException($"{owner} key is id-RSASSA-PSS with parameters that TLS does not allow: present, they must name SHA-256, SHA-384 or SHA-512, MGF1 with the same hash and a salt as long as the hash (RFC 9846, Section 4.3.3).", exception);
		}
	}

	/// <summary>
	/// Recognizes rsaEncryption, id-RSASSA-PSS, id-ecPublicKey on supported named curves (RFC 5480, Section 2.1.1), including sm2p256v1 (RFC 8998, Section 3.2.1), and id-Ed25519, id-Ed448 (RFC 8410, Section 3) or id-ml-dsa-44, -65 or -87 (RFC 9881, Section 2) with absent parameters.
	/// </summary>
	/// <remarks>
	/// An RSA key counts by its algorithm alone: <see cref="RsaPeerKeys" /> refuses the parameters that TLS does not allow as it imports the key, so such a key is bad_certificate rather than unsupported_certificate.
	/// </remarks>
	/// <returns>The algorithm, or null for one that signs no handshake.</returns>
	//= 8422-5.3-1 8422-5.9-1 8422-5.9-2 8422-5.9-6 8998-3.2.1-1 9846-4.3.3-1 9846-4.3.3-8 9846-4.3.3-10 9881-2-1 9881-8.3-2 10015-2-6
	private static PublicKeyAlgorithm? GetHandshakeKeyAlgorithm(SubjectPublicKeyInfo key)
	{
		PublicKeyAlgorithm algorithm = key.Algorithm.Oid switch
		{
			RsaPeerKeys.RsaEncryptionOid => PublicKeyAlgorithm.Rsa,
			RsaPeerKeys.RsassaPssOid => PublicKeyAlgorithm.RsaPss,
			_ => key.KeyAlgorithm
		};
		return SignatureSchemes.IsHandshakeKey(algorithm) ? algorithm : null;
	}
}
