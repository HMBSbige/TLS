namespace Tls;

/// <summary>What a <see cref="DtlsTransport" /> negotiated, as <see cref="TlsConnectionInfoBase" /> describes.</summary>
public sealed class DtlsConnectionInfo : TlsConnectionInfoBase
{
	internal DtlsConnectionInfo(EngineCore core)
		: base(core)
	{
		Protocol = (DtlsProtocols)core.NegotiatedProtocol;
		SrtpProfile = core.NegotiatedSrtpProfile;
		LocalConnectionId = core.LocalConnectionId;
		PeerConnectionId = core.PeerConnectionId;
	}

	/// <summary>The negotiated protocol version.</summary>
	public DtlsProtocols Protocol { get; }

	/// <summary>The DTLS-SRTP protection profile negotiated (RFC 5764); null when none was.</summary>
	public DtlsSrtpProfile? SrtpProfile { get; }

	/// <summary>
	/// The connection ID that the peer writes into the records it sends here, as the handshake negotiated it, from <see cref="DtlsEngineOptions.ConnectionId" /> or the <see cref="DtlsEngineOptions.ConnectionIdGenerator" />.
	/// Empty unless negotiated.
	/// </summary>
	/// <remarks>Under DTLS 1.3 the peer may also write the spares that the connection handed out since with NewConnectionId.</remarks>
	public ReadOnlyMemory<byte> LocalConnectionId { get; }

	/// <summary>The connection ID that this end writes into the records it sends; empty unless the peer asked for one.</summary>
	/// <remarks>
	/// Under DTLS 1.3 it changes when <see cref="DtlsTransport.UseNewPeerConnectionId" /> switches, when a DtlsListener connection follows its client to a new address, and when the peer's NewConnectionId asks for a switch at once (RFC 9147, Section 9).
	/// The transport then publishes a new snapshot.
	/// </remarks>
	public ReadOnlyMemory<byte> PeerConnectionId { get; }
}
