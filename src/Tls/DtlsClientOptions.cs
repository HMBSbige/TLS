namespace Tls;

/// <summary>
/// DTLS client credentials and policy: those of <see cref="TlsClientOptionsBase" />, plus the DTLS versions, DTLS-SRTP and the return routability check.
/// </summary>
public sealed class DtlsClientOptions : TlsClientOptionsBase
{
	/// <summary>The versions the client offers.</summary>
	//= 9325-3.1.2-2
	public DtlsProtocols EnabledProtocols { get; set; } = DtlsProtocols.Dtls12 | DtlsProtocols.Dtls13;

	internal override Versions Protocols => (Versions)EnabledProtocols;

	/// <summary>The offered DTLS-SRTP protection profiles, or null or empty to omit use_srtp.</summary>
	public List<DtlsSrtpProfile>? SrtpProfiles { get; set; }

	/// <summary>Fails the handshake with handshake_failure when the server selects none of SrtpProfiles.</summary>
	/// <remarks>RFC 5764, Section 4.1.1.
	/// Needs SrtpProfiles.</remarks>
	//= 9846-4.2.2-21
	public bool SrtpRequired { get; set; }

	/// <summary>
	/// Negotiates the return routability check (RFC 9853) when connection IDs are in use.
	/// Either peer can verify that the other receives datagrams at an address, as DtlsListener does before accepting a client address change.
	/// Turn it off only for applications that check addresses themselves.
	/// </summary>
	//= 9853-3-3
	public bool AllowReturnRoutabilityCheck { get; set; } = true;
}
