namespace Tls.Tests;

/// <summary>The signature schemes that the engines of a connection give, each side for its own credential and for its peer's.</summary>
internal readonly record struct AuthenticationSchemes(TlsSignatureScheme? ClientLocal, TlsSignatureScheme? ClientRemote, TlsSignatureScheme? ServerLocal, TlsSignatureScheme? ServerRemote)
{
	/// <summary>Those after a handshake in which each side signed with its scheme; null for a side that sent no credential.</summary>
	public static AuthenticationSchemes Signed(TlsSignatureScheme? client, TlsSignatureScheme? server)
	{
		return new AuthenticationSchemes(client, server, server, client);
	}

	/// <summary>Those after a resumption of such a session, in which neither side signs.</summary>
	public static AuthenticationSchemes Resumed(TlsSignatureScheme? client, TlsSignatureScheme? server)
	{
		return new AuthenticationSchemes(null, server, null, client);
	}

	public static AuthenticationSchemes Of(ProtocolPeers peers)
	{
		return new AuthenticationSchemes(peers.Client.LocalSignatureScheme, peers.Client.RemoteSignatureScheme, peers.Server.LocalSignatureScheme, peers.Server.RemoteSignatureScheme);
	}
}
