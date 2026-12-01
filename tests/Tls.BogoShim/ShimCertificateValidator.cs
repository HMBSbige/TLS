using CryptoBase.X509;

namespace Tls.BogoShim;

/// <summary>
/// Validates the peer's certificates as the verify callbacks of test_config.cc do, and the OCSP response that a client with -enable-ocsp-stapling asks the server to staple.
/// </summary>
/// <remarks>
/// <para>
/// <see cref="UsesStapledOcspResponse" /> enables the status_request extension, and the validation context supplies the stapled bytes at NeedsCertificateValidation.
/// BoGo supplies opaque OCSP bytes, so validation checks presence and the handshake check compares the recorded bytes.
/// </para>
/// <para>A certificate that it accepts is trusted itself, as the library takes no other without a host name.</para>
/// </remarks>
internal sealed class ShimCertificateValidator(ShimConfig config) : ICertificateValidator
{
	/// <summary>The refusal of -verify-fail, for which test_config.cc gives no reason.</summary>
	public static CertificateValidationResult VerifyFailure { get; } = CertificateValidationResult.Invalid(CertificateValidationError.Unspecified, "-verify-fail");

	public bool UsesStapledOcspResponse => config.EnableOcspStapling;

	public ValueTask<CertificateValidationResult> ValidateAsync(CertificateValidationContext context, CancellationToken cancellationToken = default)
	{
		return ValueTask.FromResult(Validate(context));
	}

	/// <exception cref="ShimException">The expected OCSP response is absent when CheckVerifyCallback would inspect it.</exception>
	public CertificateValidationResult Validate(CertificateValidationContext context)
	{
		if (config.ExpectOcspResponse is not null && context.StapledOcspResponse.IsEmpty)
		{
			throw new ShimException("OCSP response not available in verify callback.");
		}

		// -verify-fail fails the handshake only under SSL_VERIFY_PEER; otherwise the verification counts as good, and the OCSP callback follows it.
		if (config.VerifyFail && config.VerificationIsFatal)
		{
			return VerifyFailure;
		}

		Certificate leaf = context.PresentedCertificates[0];
		return config.ClientOcspCallbackFails
			? CertificateValidationResult.Create([OcspCallbackFailure(context)], [leaf], CertificatePathEnd.TrustAnchor, "-fail-ocsp-callback")
			: CertificateValidationResult.Create([], [leaf], CertificatePathEnd.TrustAnchor);
	}

	/// <summary>
	/// What a failed client OCSP callback refuses: the stapled response, or, when the server stapled none, the revocation status, as CryptoBase.X509 has a validator report InvalidOcspResponse only for a response that it was given.
	/// </summary>
	private static CertificateValidationError OcspCallbackFailure(CertificateValidationContext context)
	{
		return context.StapledOcspResponse.IsEmpty ? CertificateValidationError.RevocationUnknown : CertificateValidationError.InvalidOcspResponse;
	}
}
