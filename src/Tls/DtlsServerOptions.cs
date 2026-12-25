namespace Tls;

/// <summary>
/// DTLS server credentials and policy: those of <see cref="TlsServerOptionsBase" />, plus the DTLS versions, the configuration selector, the cookie exchange, DTLS-SRTP, the return routability check and Encrypted Client Hello padding across datagrams.
/// </summary>
public sealed class DtlsServerOptions : TlsServerOptionsBase
{
	/// <summary>The versions the server accepts.</summary>
	//= 9325-3.1.2-2
	public DtlsProtocols EnabledProtocols { get; set; } = DtlsProtocols.Dtls12 | DtlsProtocols.Dtls13;

	/// <summary>Selects a configuration by server name when this one has neither a certificate nor a raw public key.
	/// DtlsTransport and DtlsListener call it; DtlsEngine returns NeedsConfiguration instead.</summary>
	/// <remarks>
	/// With PskKeyResolver beside it, a DTLS 1.3 client that offers an unknown PSK identity with a key share falls back to a certificate handshake through the selected configuration (RFC 9846, Section 4.3.11).
	/// In DTLS 1.2 a client that offers a PSK suite of this configuration gets a PSK handshake, and the selector is not asked.
	/// When the configuration has neither credentials nor a selector, DtlsTransport and DtlsListener fail every handshake that needs certificate authentication with handshake_failure, as RejectCertificateHandshake does for a DtlsEngine.
	/// </remarks>
	public DtlsServerConfigurationSelector? ServerConfigurationSelector { get; set; }

	/// <summary>Requires a cookie exchange.
	/// Engines perform it themselves unless the ClientHello carries a cookie from VerifyClientHello, which they check against <see cref="DtlsEngineOptions.RemoteAddress" />.</summary>
	/// <remarks>
	/// Without it, a ClientHello from a spoofed address draws the whole first flight and its retransmissions, making the server an amplifier (RFC 9147, Sections 5.1 and 11).
	/// Turn it off only where the transport has already checked the address, as ICE does.
	/// DtlsListener always performs the exchange.
	/// </remarks>
	//= 6347-4.2.1-14 6347-4.2.1-15 6347-4.2.1-16 6347-5-1 9147-5.1-6 9147-5.1-7 9147-5.1-8 9147-5.1-10 9147-11-1
	public bool CookieRequired { get; set; } = true;

	/// <summary>The accepted DTLS-SRTP protection profiles, or null or empty to disable use_srtp.</summary>
	public List<DtlsSrtpProfile>? SrtpProfiles { get; set; }

	/// <summary>Fails the handshake with handshake_failure when the client offers none of SrtpProfiles.</summary>
	/// <remarks>RFC 5764, Section 4.1.1.
	/// A client without use_srtp is refused too.
	/// Needs SrtpProfiles.</remarks>
	//= 5764-4.1.1-6
	public bool SrtpRequired { get; set; }

	/// <summary>
	/// The minimum number of datagrams, 1 to 8, that the server's certificate flight takes when it pads (<see cref="TlsOptionsBase.UseEncryptedClientHelloPadding" />); null, the default, pads each datagram only.
	/// </summary>
	/// <remarks>
	/// <para>
	/// The flight, EncryptedExtensions through Finished, spreads evenly over at least this many full datagrams, so that an observer cannot tell which certificate chain, and so which server behind the public name, sent it (RFC 9849, Section 6.1.3).
	/// Set it to the most datagrams any of those servers' flights takes.
	/// Resumptions are not spread.
	/// </para>
	/// <para>
	/// The configuration with the ECH keys decides.
	/// Setting it without UseEncryptedClientHelloPadding makes creating the configuration throw.
	/// Each added datagram costs a full one, possibly to an unverified address when no cookie exchange runs.
	/// The limit of 8 keeps the flight within one transmission of at most 10 records (RFC 9147, Section 5.8.3).
	/// </para>
	/// </remarks>
	public int? EncryptedClientHelloPaddedDatagramCount { get; set; }

	/// <summary>
	/// Negotiates the return routability check (RFC 9853) when connection IDs are in use.
	/// Either peer can verify that the other receives datagrams at an address, as DtlsListener does before accepting a client address change.
	/// Turn it off only for applications that check addresses themselves.
	/// </summary>
	/// <remarks>
	/// In DTLS 1.3 the answer is in the cleartext ServerHello, so only the configuration the engine was created with decides, not one selected by server name; an observer then cannot tell which server behind an Encrypted Client Hello answered (RFC 9849, Section 10.10.4).
	/// </remarks>
	public bool AllowReturnRoutabilityCheck { get; set; } = true;
}
