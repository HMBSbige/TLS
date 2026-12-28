using CryptoBase.X509;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Tls.Crypto;

namespace Tls.Engine;

/// <summary>
/// Validates the peer's certificates: the context's validator decides, then the library applies rules that no validator can relax.
/// A raw public key goes to the raw public key callback instead.
/// </summary>
internal static class CertificateValidation
{
	/// <summary>The system's trusted roots, without revocation checks and without certificate downloads.</summary>
	/// <remarks>
	/// Disabling issuer downloads avoids requests to peer-supplied URLs and delays on offline nodes.
	/// The policy is explicit because the validator's default allows downloads.
	/// </remarks>
	//= 5246-7.4.2-14 5246-D.2-C1 5246-D.2-C2 5246-F.1.1-C1 5246-F.1.1-C2 7925-4.4.4-1 8422-5.9-1 9325-7.5-1 9846-4.5.1.3-7 9846-9.1-4
	public static ICertificateValidator DefaultValidator { get; } = new PlatformCertificateValidator(new X509ChainPolicy { RevocationMode = X509RevocationMode.NoCheck, DisableCertificateDownloads = true });

	private static CertificateValidationResult NoCertificate { get; } = CertificateValidationResult.Invalid(CertificateValidationError.Unspecified, "The peer sent no certificate.");

	/// <remarks>
	/// <paramref name="hostName" /> is the name the server's certificate must identify.
	/// A server checks no name, since a client certificate identifies no host.
	/// <paramref name="stapledOcspResponse" /> carries the server's stapled OCSP response (RFC 6066, Section 8), or is empty when absent or validating a client certificate.
	/// A validator checks a certificate without one as it would without stapling, so a server that omits it to hide a revocation gains nothing (RFC 6066, Section 11.6).
	/// </remarks>
	//= 6066-8-9 6066-11.6-C1 6066-11.6-1 7925-4.4.4-2 7925-4.4.4-6 9325-3.7-5 9846-4.5.1-12 9846-4.5.1-13 9849-6.1.7-1 9849-6.1.7-4
	//= draft-ietf-plants-merkle-tree-certs-09-7.2-2
	public static CertificateValidationContext CreateContext(bool isServer, IReadOnlyList<Certificate> certificates, string? hostName, byte[] stapledOcspResponse, DateTimeOffset deadline, TimeProvider timeProvider)
	{
		return new CertificateValidationContext(certificates, isServer ? CertificateUsage.ClientAuthentication : CertificateUsage.ServerAuthentication)
		{
			HostName = isServer ? null : hostName,
			StapledOcspResponse = stapledOcspResponse,
			Deadline = deadline,
			TimeProvider = timeProvider
		};
	}

	/// <summary>
	/// Applies the library's own rules to the validator's <paramref name="result" /> and picks the alert that refuses the certificates.
	/// <paramref name="stapled" /> tells whether the server stapled an OCSP response; false on a server.
	/// </summary>
	/// <remarks>
	/// <para>
	/// The reported path, with the key of a trust anchor of a name and a key that ends it, must not rely on MD5 (RFC 9846, Section 4.5.1.3), SHA-1, SHA-224 or DSA signatures, nor on an RSA key that is invalid, under 2048 bits or not a whole number of bytes long, an EC key off P-256, P-384, P-521 and the SM2 curve, or a DSA key (RFC 9846, Section 4.5.1.3 and Appendix C.2; RFC 9325, Section 4.5).
	/// A result without a path, such as a pinned certificate, leaves the algorithms to the validator.
	/// </para>
	/// <para>
	/// With a host name, a subjectAltName that does not decode makes the certificate corrupt (RFC 9846, Section 6.2).
	/// Without one, nothing binds the certificate to the server, so a result that accepts it must trust the leaf itself: a path of the leaf alone whose trust anchor is the leaf, not one of a name and a key that issued it.
	/// RFC 9525 leaves such pinning to the application.
	/// </para>
	/// <para>
	/// A refused result gets no NameMismatch for the missing name: a name would not make it acceptable, and the hint to set one would hide the validator's own reason, such as a certificate that matches no pin.
	/// </para>
	/// </remarks>
	/// <returns>The result with the added errors, and the alert, null when the result is accepted.</returns>
	//= 5246-7.4.6-3 7925-4.4.4-1 9325-3.7-5 9846-4.5.1.2-14 9846-C.5-1 9846-E-5
	//= draft-ietf-plants-merkle-tree-certs-09-7.2-2
	private static Verdict Review(CertificateValidationResult result, IReadOnlyList<Certificate> certificates, bool isServer, string? hostName, bool stapled)
	{
		Certificate leaf = certificates[0];
		List<CertificateValidationError> errors = [.. result.Errors];
		List<string> reasons = [];
		if (CheckPath(result) is { } weakness)
		{
			errors.Add(CertificateValidationError.WeakAlgorithm);
			reasons.Add(weakness);
		}

		if (!isServer && hostName is null && result.IsValid && !TrustsItself(result, leaf))
		{
			errors.Add(CertificateValidationError.NameMismatch);
			reasons.Add("No host name binds the certificate to the server: set TargetHost, or validate with a validator that trusts the server's certificate itself.");
		}

		if (!isServer && hostName is not null && !HasDecodableSubjectAlternativeName(leaf))
		{
			errors.Add(CertificateValidationError.Malformed);
			reasons.Add("The subjectAltName extension does not decode.");
		}

		if (errors.Count == result.Errors.Count)
		{
			return new Verdict(result, result.IsValid ? null : Alert(result.Errors, stapled), "");
		}

		string reason = string.Join(" ", reasons);
		CertificateValidationResult reviewed = CertificateValidationResult.Create(errors, result.Path, result.PathEnd, WithReason(result.Message, reason), result.TrustAnchor);
		return new Verdict(reviewed, Alert(reviewed.Errors, stapled), reason);
	}

	/// <summary>The validator's <paramref name="message" /> followed by the library's <paramref name="reason" />, for the message of a result that the library refuses.</summary>
	internal static string WithReason(string? message, string reason)
	{
		return message is { Length: > 0 } ? $"{message} {reason}" : reason;
	}

	/// <summary>Describes a refused result for an exception message: its errors, then the library's added <paramref name="reason" />.</summary>
	/// <remarks>
	/// Validator messages may contain the ECH-protected host name or a certificate subject that may name a person, so exception logs include only the errors and library-generated reason.
	/// </remarks>
	public static string Describe(CertificateValidationResult result, string reason = "")
	{
		string errors = string.Join(", ", result.Errors);
		return reason.Length is not 0 ? $"{errors}. {reason}" : $"{errors}.";
	}

	/// <summary>The certificate alert of RFC 9846, Section 6.2 (as in RFC 5246, Section 7.2.2) for a refused result with <paramref name="errors" />.</summary>
	/// <remarks>
	/// <para>
	/// Precedence: a corrupt certificate or a bad or refused signature gives bad_certificate (RFC 9846, Section 4.5.1.3 names it for MD5 and SHA-1); then an untrusted root, since nothing else about the path can be relied on; then revocation before expiry.
	/// A disallowed usage gives unsupported_certificate (RFC 9846, Section 4.5.1.2).
	/// Then a stapled OCSP response that the validator refuses gives bad_certificate_status_response (RFC 6066, Section 8): the response is checked only for a path that passes every other check, and a revoked status in it is a revocation.
	/// Everything else gives certificate_unknown.
	/// </para>
	/// <para>
	/// An unknown revocation status never outranks another error: PlatformCertificateValidator reports every status of a refused chain, including ones the policy ignores, so it must not hide the real reason.
	/// </para>
	/// <para>
	/// InvalidOcspResponse maps to bad_certificate_status_response only when <paramref name="stapled" /> is true (RFC 9846, Section 6.2).
	/// </para>
	/// </remarks>
	//= 5246-7.4.6-3 9846-4.5.1.2-14 9846-6.2-9 9849-6.1.7-2
	internal static TlsAlertDescription Alert(IReadOnlyList<CertificateValidationError> errors, bool stapled)
	{
		if (errors.Contains(CertificateValidationError.Malformed) || errors.Contains(CertificateValidationError.WeakAlgorithm) || errors.Contains(CertificateValidationError.UnsupportedAlgorithm) || errors.Contains(CertificateValidationError.InvalidSignature))
		{
			return TlsAlertDescription.BadCertificate;
		}

		if (errors.Contains(CertificateValidationError.UntrustedRoot))
		{
			return TlsAlertDescription.UnknownCa;
		}

		if (errors.Contains(CertificateValidationError.Revoked))
		{
			return TlsAlertDescription.CertificateRevoked;
		}

		// certificate_expired: "A certificate has expired or is not currently valid" (RFC 9846, Section 6.2).
		if (errors.Contains(CertificateValidationError.Expired))
		{
			return TlsAlertDescription.CertificateExpired;
		}

		if (errors.Contains(CertificateValidationError.NotValidForUsage))
		{
			return TlsAlertDescription.UnsupportedCertificate;
		}

		//= 6066-8-9
		return stapled && errors.Contains(CertificateValidationError.InvalidOcspResponse) ? TlsAlertDescription.BadCertificateStatusResponse : TlsAlertDescription.CertificateUnknown;
	}

	/// <summary>
	/// Checks path keys and signatures against <see cref="CertificateAlgorithmPolicy.Default" />, independently of validator policy (RFC 9846, Section 4.5.1.3 and Appendix C.2).
	/// </summary>
	/// <remarks>
	/// An accepted path's last signature is not relied on (trust anchor, root, or unknown issuer), unless a trust anchor of a name and a key, which the path does not hold, made it with its key, which then counts as one of the path's.
	/// A refused path that misses an issuer still counts it, so a weak signature yields bad_certificate rather than unknown_ca.
	/// </remarks>
	/// <returns>Why the path is refused, or null.</returns>
	//= 9325-4.5-5 9846-4.3.3-17 9846-4.3.3-21 9846-4.5.1.2-10 9846-4.5.1.2-14 9846-4.5.1.3-4 9846-4.5.1.3-5 9846-C.2-1 9846-E-5
	private static string? CheckPath(CertificateValidationResult result)
	{
		IReadOnlyList<Certificate> path = result.Path;
		SubjectPublicKeyInfo? anchorKey = result.TrustAnchor is { Certificate: null } anchor ? anchor.PublicKeyInfo : null;
		bool forbidden = false;
		bool weak = anchorKey is not null && !CertificateAlgorithmPolicy.Default.IsAcceptableInPath(anchorKey);
		for (int i = 0; i < path.Count; ++i)
		{
			Certificate certificate = path[i];
			bool relied = i < path.Count - 1 || anchorKey is not null;
			// The validator evaluates signature algorithms classified as Unsupported.
			CertificateSignatureStrength strength = !relied && (result.IsValid || result.PathEnd is not CertificatePathEnd.MissingIssuer) ? CertificateSignatureStrength.Acceptable : CertificateAlgorithmPolicy.GetSignatureStrength(certificate.SignatureAlgorithm);
			forbidden |= strength is CertificateSignatureStrength.Forbidden;
			weak |= strength >= CertificateSignatureStrength.Weak || !CertificateAlgorithmPolicy.Default.IsAcceptableInPath(certificate.PublicKeyInfo);
		}

		return forbidden ? "The path relies on a signature with MD2, MD4, MD5 or SHA-0, or with RSASSA-PSS or ecdsa-with-Specified parameters that are absent or do not decode (RFC 9846, Section 4.5.1.3)."
			: weak ? "The path relies on a signature with SHA-1, SHA-224 or DSA, or on an RSA key that is invalid, shorter than 2048 bits or not a whole number of bytes long, an EC key on another curve than P-256, P-384, P-521 and that of SM2, or a DSA key."
			: null;
	}

	/// <summary>Refuses an accepted path that relies on a signature whose scheme <paramref name="required" /> leaves out, with the default alert of RFC 9846, Section 4.5.1.2.</summary>
	/// <remarks>
	/// <para>
	/// The last signature of the path is relied on only when a trust anchor of a name and a key made it, as in <see cref="CheckPath" />.
	/// </para>
	/// <para>
	/// A Merkle Tree certificate has a proof in place of a signature, which no scheme names, so the signature of its CA counts, which makes the proof authentic (draft-ietf-plants-merkle-tree-certs-09, Section 7.3), also for a landmark-relative certificate, which does not hold it.
	/// Its algorithm is that of the trust anchor, as the certificate tells none, so no list covers a proof under an anchor without a <see cref="TrustAnchor.MerkleTreeAuthority" />, nor one that another CA of the path made.
	/// The signatures of other cosigners are left to <see cref="MerkleTreeCosignerPolicy" />.
	/// </para>
	/// </remarks>
	//= 9846-4.5.1.2-10 9846-4.5.1.2-14
	private static Verdict RefuseUnlistedSignature(Verdict verdict, (TlsSignatureScheme[] Schemes, string Option) required, Versions protocol)
	{
		CertificateValidationResult result = verdict.Result;
		int relied = result.TrustAnchor is { Certificate: null } ? result.Path.Count : result.Path.Count - 1;
		for (int i = 0; i < relied; ++i)
		{
			// The trust anchor, if there is one, issued only the last of them.
			TrustAnchor? anchor = i + 1 == relied ? result.TrustAnchor : null;
			TlsSignatureScheme[] schemes = anchor?.MerkleTreeAuthority is { } authority && MerkleTreeCertificates.HasProof(result.Path[i])
				? SignatureSchemes.OfCertificateSignature(authority.SignatureAlgorithm, authority.PublicKeyInfo.KeyAlgorithm, protocol)
				: CertificateSignatures.GetSchemes(result.Path[i], anchor?.PublicKeyInfo ?? result.Path[i + 1].PublicKeyInfo, protocol);
			if (!required.Schemes.ContainsAny(schemes))
			{
				string reason = $"The path relies on a signature that {required.Option} does not cover in (D)TLS {(protocol is Versions.V12 ? "1.2" : "1.3")}.";
				CertificateValidationResult refused = CertificateValidationResult.Create([CertificateValidationError.UnsupportedAlgorithm], result.Path, result.PathEnd, WithReason(result.Message, reason), result.TrustAnchor);
				return new Verdict(refused, TlsAlertDescription.UnsupportedCertificate, reason);
			}
		}

		return verdict;
	}

	private static bool TrustsItself(CertificateValidationResult result, Certificate leaf)
	{
		return result is { IsValid: true, Path: [_], TrustAnchor.Certificate: { } anchor } && anchor.Encoded.Span.SequenceEqual(leaf.Encoded.Span);
	}

	private static bool HasDecodableSubjectAlternativeName(Certificate leaf)
	{
		try
		{
			_ = leaf.GetSubjectAlternativeName();
			return true;
		}
		catch (CryptographicException)
		{
			return false;
		}
	}

	/// <summary>A validation as the library's rules decide it: the result, the alert that refuses the peer, null when accepted, and the reasons that the rules added, for <see cref="Describe" />; they name no host and no certificate.</summary>
	internal readonly record struct Verdict(CertificateValidationResult Result, TlsAlertDescription? Alert, string Reason);

	/// <summary>The library's rules on what the peer authenticated with, with what they need read under the session's lock, so that a transport applies them away from it.</summary>
	/// <param name="certificates">The peer's certificates; null for a raw public key or no credential, whose refused result gets <paramref name="refusal" />.</param>
	/// <param name="isServer">Whether the session is a server's.</param>
	/// <param name="hostName">The name that the server's certificate must identify; null on a server.</param>
	/// <param name="stapled">Whether the server stapled an OCSP response; false on a server.</param>
	/// <param name="refusal">The alert that refuses a raw public key or a missing certificate.</param>
	/// <param name="required">The schemes that every signature the path relies on must be of, and their option (<see cref="SignaturePolicy.RequiredOfCertificates" />); null for any.</param>
	/// <param name="protocol">The negotiated version, which decides what the schemes name.</param>
	/// <param name="timestamps">The application's check of the server's signed certificate timestamps, if any.</param>
	internal readonly struct Rules(IReadOnlyList<Certificate>? certificates, bool isServer, string? hostName, bool stapled, TlsAlertDescription refusal, (TlsSignatureScheme[] Schemes, string Option)? required, Versions protocol, SignedCertificateTimestampCheck? timestamps)
	{
		/// <summary>
		/// Applies the library's rules to the validator's <paramref name="result" />, then hands what they accept to the check of the timestamps, so that the application judges the timestamps of certificates that the library takes alone.
		/// </summary>
		/// <remarks>Only a transport that gave the validation up cancels <paramref name="cancellationToken" />, which then stops the rules, and the timestamp callback, from starting.</remarks>
		public Verdict Apply(CertificateValidationResult result, CancellationToken cancellationToken = default)
		{
			cancellationToken.ThrowIfCancellationRequested();
			if (certificates is null)
			{
				return new Verdict(result, result.IsValid ? null : refusal, "");
			}

			Verdict verdict = Review(result, certificates, isServer, hostName, stapled);
			if (verdict.Alert is null && required is { } listed)
			{
				verdict = RefuseUnlistedSignature(verdict, listed, protocol);
			}

			return verdict.Alert is null && timestamps is not null ? timestamps.Run(verdict, cancellationToken) : verdict;
		}
	}

	/// <summary>Validation prepared under the session's lock and run elsewhere, such as on the thread pool.</summary>
	/// <remarks>Its inputs stay unchanged while the session waits for the result.</remarks>
	//= 9325-7.5-1
	internal closed class Request
	{
		/// <summary>Validates and blocks until the verdict is in, applying the rules, and so running the timestamp callback, on the caller's thread, which may hold a lock that the callback takes.</summary>
		public abstract Verdict Run();

		/// <summary>Runs on the caller's thread until the validator awaits. Only certificate validation can be canceled.</summary>
		public virtual ValueTask<Verdict> RunAsync(CancellationToken cancellationToken)
		{
			return ValueTask.FromResult(Run());
		}

		/// <summary>Runs <paramref name="validator" />, then <paramref name="rules" /> on its result.</summary>
		internal sealed class Certificates(ICertificateValidator validator, CertificateValidationContext context, Rules rules) : Request
		{
			public override Verdict Run()
			{
				ValueTask<CertificateValidationResult> validation = validator.ValidateAsync(context);
				return rules.Apply(validation.IsCompleted ? validation.GetAwaiter().GetResult() : validation.AsTask().GetAwaiter().GetResult());
			}

			public override ValueTask<Verdict> RunAsync(CancellationToken cancellationToken)
			{
				ValueTask<CertificateValidationResult> validation = validator.ValidateAsync(context, cancellationToken);
				return validation.IsCompletedSuccessfully ? ValueTask.FromResult(rules.Apply(validation.Result, cancellationToken)) : ApplyAsync(validation.AsTask(), cancellationToken);
			}

			/// <summary>Applies the rules to a validation that ends later, on the thread pool.</summary>
			/// <remarks>
			/// What awaits the validator's task may run on the thread that ends it, which may hold a lock that the timestamp callback takes, so the rules leave that thread first.
			/// A transport that gives the validation up stops the wait, so that a validator that never ends keeps none of the request; its late exception is observed.
			/// </remarks>
			private async ValueTask<Verdict> ApplyAsync(Task<CertificateValidationResult> validation, CancellationToken cancellationToken)
			{
				CertificateValidationResult result = await ApplicationCall.WaitAsync(validation, cancellationToken).ConfigureAwait(false);
				await ApplicationCall.LeaveEndingThread();
				return rules.Apply(result, cancellationToken);
			}
		}

		/// <summary>
		/// Asks <paramref name="callback" /> to confirm a raw public key for <paramref name="hostName" />, since nothing else binds it to the peer (RFC 7250, Sections 4.3, 4.4 and 6).
		/// Without a callback the key is refused.
		/// </summary>
		//= 7250-C7 7250-C8 7925-6-3
		internal sealed class RawPublicKey(TlsRawPublicKeyValidationCallback? callback, SubjectPublicKeyInfo rawPublicKey, string? hostName, Rules rules) : Request
		{
			public override Verdict Run()
			{
				return rules.Apply(callback?.Invoke(rawPublicKey, hostName) is true
					? CertificateValidationResult.Valid
					: CertificateValidationResult.Invalid(CertificateValidationError.Unspecified, "RawPublicKeyValidationCallback did not confirm the raw public key."));
			}
		}

		/// <summary>For a client that answers a post-handshake request without a certificate.</summary>
		internal sealed class NoCredential(Rules rules) : Request
		{
			public override Verdict Run()
			{
				return rules.Apply(NoCertificate);
			}
		}
	}
}
