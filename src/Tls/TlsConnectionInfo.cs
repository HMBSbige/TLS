namespace Tls;

/// <summary>What a <see cref="TlsStream" /> or <see cref="TlsPipe" /> negotiated, as <see cref="TlsConnectionInfoBase" /> describes.</summary>
public sealed class TlsConnectionInfo : TlsConnectionInfoBase
{
	internal TlsConnectionInfo(EngineCore core)
		: base(core)
	{
		Protocol = (TlsProtocols)core.NegotiatedProtocol;
	}

	/// <summary>The negotiated protocol version.</summary>
	public TlsProtocols Protocol { get; }
}
