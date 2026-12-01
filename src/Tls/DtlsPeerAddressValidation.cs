namespace Tls;

/// <summary>How a DtlsListener validates a client address change (RFC 9146, Section 6).</summary>
public enum DtlsPeerAddressValidation
{
	/// <summary>
	/// A path_challenge to the new address (RFC 9853, Section 5.1).
	/// A client that did not negotiate the rrc extension stays at its old address.
	/// </summary>
	ReturnRoutabilityCheck,

	/// <summary>
	/// A path_challenge to the old address first, so an off-path attacker forwarding the client's datagrams cannot move the connection; the new address is checked once the old one is dead or the client prefers the new one (RFC 9853, Section 5.2).
	/// </summary>
	EnhancedReturnRoutabilityCheck
}
