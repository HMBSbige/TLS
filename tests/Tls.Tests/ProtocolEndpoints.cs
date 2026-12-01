namespace Tls.Tests;

/// <summary>
/// A client and a server configuration of either protocol, kept across connections so that the engines of each <see cref="Connect(DtlsEngineOptions?)" /> resume the session of an earlier one.
/// </summary>
/// <remarks>
/// The configurations hold what a session resumes from: the client's 1.3 tickets and its 1.2 session (RFC 5077 ticket or session ID), the server's ticket keys and session cache or store.
/// A connection that ends before the client read its 1.3 tickets leaves none, so <see cref="Connect(DtlsEngineOptions?)" /> delivers them.
/// </remarks>
internal sealed class ProtocolEndpoints : IDisposable
{
	public ProtocolEndpoints(TestProtocol protocol, DtlsClientOptions clientOptions, DtlsServerOptions serverOptions)
	{
		Protocol = protocol;
		ClientConfiguration = ProtocolPeers.CreateClientConfiguration(protocol, clientOptions);
		try
		{
			ServerConfiguration = ProtocolPeers.CreateServerConfiguration(protocol, serverOptions);
		}
		catch
		{
			ClientConfiguration.Dispose();
			throw;
		}
	}

	public TestProtocol Protocol { get; }

	public TlsConfigurationBase ClientConfiguration { get; }

	public TlsConfigurationBase ServerConfiguration { get; }

	/// <inheritdoc cref="ProtocolPeers.CachedTickets" />
	public int CachedTickets => ProtocolPeers.CachedTickets(ClientConfiguration);

	/// <summary>Creates engines before the handshake so tests can install hooks.</summary>
	public ProtocolPeers CreatePeers(DtlsEngineOptions? engineOptions = null)
	{
		return new ProtocolPeers(Protocol, ClientConfiguration, ServerConfiguration, engineOptions);
	}

	/// <inheritdoc cref="CreatePeers(DtlsEngineOptions?)" />
	public ProtocolPeers CreatePeers(DtlsEngineOptions? clientEngineOptions, DtlsEngineOptions? serverEngineOptions)
	{
		return new ProtocolPeers(Protocol, ClientConfiguration, ServerConfiguration, clientEngineOptions, serverEngineOptions);
	}

	/// <summary>New engines of the configurations after their handshake and what follows it, such as 1.3 tickets.</summary>
	/// <exception cref="InvalidOperationException">The handshake did not complete.</exception>
	/// <exception cref="TlsException">An engine failed.</exception>
	public ProtocolPeers Connect(DtlsEngineOptions? engineOptions = null)
	{
		return Connect(CreatePeers(engineOptions));
	}

	/// <inheritdoc cref="Connect(DtlsEngineOptions?)" />
	public ProtocolPeers Connect(DtlsEngineOptions? clientEngineOptions, DtlsEngineOptions? serverEngineOptions)
	{
		return Connect(CreatePeers(clientEngineOptions, serverEngineOptions));
	}

	public void Dispose()
	{
		ClientConfiguration.Dispose();
		ServerConfiguration.Dispose();
	}

	private static ProtocolPeers Connect(ProtocolPeers peers)
	{
		try
		{
			peers.Handshake();
			return peers;
		}
		catch
		{
			peers.Dispose();
			throw;
		}
	}
}
