namespace Tls;

/// <summary>Client credentials, policy and enabled TLS versions.</summary>
public sealed class TlsClientOptions : TlsClientOptionsBase
{
	/// <summary>The versions the client offers.</summary>
	//= 9325-3.1.1-5 9325-3.1.1-6
	public TlsProtocols EnabledProtocols { get; set; } = TlsProtocols.Tls12 | TlsProtocols.Tls13;

	internal override Versions Protocols => (Versions)EnabledProtocols;
}
