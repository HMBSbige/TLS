//= 9846-4.3.7-4
namespace Tls.Engine;

/// <summary>The key exchange group a client remembers per server name, from the last completed TLS 1.3 handshake or the server's stated preference.</summary>
/// <remarks>
/// RFC 9846, Section 4.3.7 permits clients to use group preferences from a completed handshake when choosing subsequent key shares.
/// Entries hold no secret, so they never expire.
/// Beyond <see cref="MaxEntries" /> the oldest entry goes.
/// </remarks>
internal sealed class ServerGroupCache
{
	public const int MaxEntries = 256;

	private readonly Lock _sync = new();
	private readonly Dictionary<string, (TlsKeyExchangeGroup Group, long Stored)> _groups = new(StringComparer.OrdinalIgnoreCase);
	private long _stores;

	public int Count
	{
		get
		{
			lock (_sync)
			{
				return _groups.Count;
			}
		}
	}

	public TlsKeyExchangeGroup? Find(string? serverName)
	{
		if (serverName is null)
		{
			return null;
		}

		lock (_sync)
		{
			return _groups.TryGetValue(serverName, out (TlsKeyExchangeGroup Group, long) entry) ? entry.Group : null;
		}
	}

	public void Set(string serverName, TlsKeyExchangeGroup group)
	{
		lock (_sync)
		{
			if (_groups.Count >= MaxEntries && !_groups.ContainsKey(serverName))
			{
				RemoveOldest();
			}

			_groups[serverName] = (group, ++_stores);
		}
	}

	public void Remove(string serverName)
	{
		lock (_sync)
		{
			_groups.Remove(serverName);
		}
	}

	/// <summary>Forgets a server name unless another handshake has stored a different group since.</summary>
	public void Remove(string serverName, TlsKeyExchangeGroup group)
	{
		lock (_sync)
		{
			if (_groups.TryGetValue(serverName, out (TlsKeyExchangeGroup Group, long) entry) && entry.Group == group)
			{
				_groups.Remove(serverName);
			}
		}
	}

	private void RemoveOldest()
	{
		string? oldest = null;
		long stored = long.MaxValue;
		foreach ((string serverName, (TlsKeyExchangeGroup _, long Stored) entry) in _groups)
		{
			if (entry.Stored < stored)
			{
				oldest = serverName;
				stored = entry.Stored;
			}
		}

		if (oldest is not null)
		{
			_groups.Remove(oldest);
		}
	}
}
