using System.Net.Security;

namespace Tls;

/// <summary>
/// Cipher suites the library implements that <see cref="TlsCipherSuite" /> does not name: the ShangMi suites of RFC 8998 for TLS 1.3 (SM4 GCM or CCM with a 16-byte tag, SM3 hash).
/// </summary>
/// <remarks>
/// The IETF does not recommend them, so no default enables them; list them in CipherSuites.
/// They are TLS 1.3 only: a DTLS configuration refuses them, as the IANA registry marks them not DTLS-OK.
/// They require <see cref="TlsKeyExchangeGroup.CurveSM2" /> and <see cref="TlsSignatureScheme.Sm2SigSm3" />: a configuration that lists one adds both to its default lists and refuses explicit lists without them.
/// A server with configured credentials needs an SM2 raw public key or an SM2 certificate signed with SM2 and SM3.
/// The whole ShangMi profile is enforced, as these suites serve deployments that must use SM algorithms throughout.
/// </remarks>
//= 8998-2-C1
public static class TlsCipherSuites
{
	/// <summary>TLS_SM4_GCM_SM3, {0x00,0xC6}: AEAD_SM4_GCM (RFC 8998, Section 3.5.1) with SM3.</summary>
	public const TlsCipherSuite TLS_SM4_GCM_SM3 = (TlsCipherSuite)0x00C6;

	/// <summary>TLS_SM4_CCM_SM3, {0x00,0xC7}: AEAD_SM4_CCM (RFC 8998, Section 3.5.2), with a 16-byte tag, and SM3.</summary>
	public const TlsCipherSuite TLS_SM4_CCM_SM3 = (TlsCipherSuite)0x00C7;
}
