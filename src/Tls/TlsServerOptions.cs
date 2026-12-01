namespace Tls;

/// <summary>TLS server credentials and policy: those of <see cref="TlsServerOptionsBase" /> plus the TLS versions, configuration selector and ECH flight padding.</summary>
public sealed class TlsServerOptions : TlsServerOptionsBase
{
	/// <summary>The versions the server accepts.</summary>
	//= 9325-3.1.1-5 9325-3.1.1-6
	public TlsProtocols EnabledProtocols { get; set; } = TlsProtocols.Tls12 | TlsProtocols.Tls13;

	internal override Versions Protocols => (Versions)EnabledProtocols;

	/// <summary>
	/// Selects a configuration by server name when this one has neither a certificate nor a raw public key; a TlsEngine returns NeedsConfiguration instead.
	/// </summary>
	/// <remarks>
	/// Without a selector, such a configuration fails every handshake that needs certificate authentication with handshake_failure, as a server with external PSKs alone must.
	/// </remarks>
	public TlsServerConfigurationSelector? ServerConfigurationSelector { get; set; }

	/// <summary>
	/// The minimum wire length, from 1 to 65536 bytes, of the padded flight that carries the server's certificate (<see cref="TlsServerOptionsBase.UseEncryptedClientHelloPadding" />); null pads to 1024-byte steps only.
	/// </summary>
	/// <remarks>
	/// Set it to the longest such flight of the servers behind one public name, so that observers cannot tell their certificate chains apart (RFC 9849, Section 6.1.3).
	/// A longer flight keeps its length, and a resumption is not padded to it.
	/// Setting it without UseEncryptedClientHelloPadding makes creating the configuration throw.
	/// It is the TLS counterpart of <see cref="DtlsServerOptions.EncryptedClientHelloPaddedDatagramCount" />.
	/// </remarks>
	public int? EncryptedClientHelloPaddedFlightLength { get; set; }
}
