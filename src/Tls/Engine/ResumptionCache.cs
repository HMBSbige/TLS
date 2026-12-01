using System.Runtime.ExceptionServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Tls.Crypto;

namespace Tls.Engine;

/// <summary>Client resumption state for a ticket or a TLS/DTLS 1.2 session ID.</summary>
internal sealed class ClientTicket
{
	public required Versions Protocol { get; init; }

	public required CipherSuiteInfo Suite { get; init; }

	/// <summary>The ticket; empty for a 1.2 session that resumes by <see cref="SessionId" /> alone.</summary>
	public required byte[] Ticket { get; init; }

	/// <summary>1.2: the session ID from the ServerHello, offered again on resumption (RFC 5246, Section 7.4.1.2; RFC 9147, Section 5.3); empty if none.</summary>
	public byte[] SessionId { get; init; } = [];

	/// <summary>1.2: the master secret.
	/// 1.3: the resumption PSK.</summary>
	public required byte[] Secret { get; init; }

	public uint AgeAdd { get; init; }

	/// <summary>1.2: the negotiated max_fragment_length, which resumption keeps (RFC 6066, Section 4).</summary>
	public int? MaxFragmentLength { get; init; }

	public required DateTimeOffset ReceivedAt { get; init; }

	/// <summary>When the original full handshake completed.</summary>
	public required DateTimeOffset AuthenticatedAt { get; init; }

	public required DateTimeOffset ExpiresAt { get; init; }

	/// <summary>The server's DER chain from the original handshake, or its raw public key.</summary>
	public required byte[][] PeerChain { get; init; }

	public TlsCertificateType PeerCertificateType { get; init; }

	/// <summary>The round trip measured by the connection that received the ticket.</summary>
	public TimeSpan? RoundTrip { get; init; }

	/// <summary>Identifies tickets to discard if their receiving session fails, without retaining the session.</summary>
	public object? Source { get; init; }

	/// <summary>The obfuscated_ticket_age of a 1.3 ticket (RFC 9846, Section 4.3.11.1).</summary>
	public uint GetObfuscatedAge(DateTimeOffset now)
	{
		return unchecked((uint)(long)(now - ReceivedAt).TotalMilliseconds + AgeAdd);
	}
}

/// <summary>A client context's tickets, several per server name.
/// Each ticket serves one handshake only.</summary>
/// <remarks>
/// <para>
/// Several tickets let a client resume parallel connections without reusing a ticket (RFC 9846, Appendix C.4).
/// Each name keeps its eight newest, and the total is capped at 256 because the server decides how many it sends.
/// A handshake takes the newest ticket, which the server most likely still accepts.
/// </para>
/// <para>
/// A timer removes and clears each ticket as it expires (RFC 5077, Section 3.3).
/// It uses the TimeProvider of the session that added the last ticket and holds the cache weakly, so an undisposed context can still be collected.
/// </para>
/// </remarks>
//= 9846-C.4-2
internal sealed class ResumptionCache : IDisposable
{
	public const int MaxTicketsPerServer = 8;

	private const int MaxTickets = 256;

	private readonly Lock _sync = new();

	/// <summary>Oldest first.
	/// A name without tickets has no entry.</summary>
	private readonly Dictionary<string, List<ClientTicket>> _tickets = new(StringComparer.OrdinalIgnoreCase);
	private int _count;
	private bool _disposed;

	//= 5077-3.3-7
	private ExpiryTimer<ResumptionCache> Expiry => field ??= new ExpiryTimer<ResumptionCache>(this, _sync, static (cache, time, now) =>
	{
		cache.RemoveExpired(now);
		cache.ScheduleExpiry(time, now);
	});

	public int Count
	{
		get
		{
			lock (_sync)
			{
				return _count;
			}
		}
	}

	/// <summary>Keeps a ticket, taking ownership of its secret, which it clears if it cannot keep the ticket.</summary>
	/// <remarks>
	/// The clock and the timer run before any change, so the call either throws with the cache unchanged or keeps the ticket, unless the cache is disposed.
	/// The session relies on this to remove only kept tickets if a fatal alert ends it (RFC 9846, Section 6).
	/// The clock is application code, so it is read outside the shared lock.
	/// </remarks>
	//= 5077-3.3-7 9846-4.3.11-5 9846-6-5 9846-C.4-2 9846-C.4-4
	public void Add(string? serverName, ClientTicket ticket, TimeProvider time)
	{
		DateTimeOffset now;
		try
		{
			now = time.GetUtcNow();
		}
		catch
		{
			CryptographicOperations.ZeroMemory(ticket.Secret);
			throw;
		}

		lock (_sync)
		{
			if (_disposed)
			{
				CryptographicOperations.ZeroMemory(ticket.Secret);
				return;
			}

			try
			{
				// Eviction below can only postpone the next expiry; the timer then fires early and reschedules.
				Expiry.Schedule(time, NextExpiry(now, ticket.ExpiresAt) - now);
			}
			catch
			{
				CryptographicOperations.ZeroMemory(ticket.Secret);
				throw;
			}

			RemoveExpired(now);
			string name = serverName ?? "";
			if (_tickets.TryGetValue(name, out List<ClientTicket>? held) && held.Count >= MaxTicketsPerServer)
			{
				RemoveAt(held, 0);
			}
			else if (_count >= MaxTickets)
			{
				RemoveOldest();
			}

			(CollectionsMarshal.GetValueRefOrAddDefault(_tickets, name, out _) ??= []).Add(ticket);
			++_count;
		}
	}

	/// <summary>Removes and returns the newest unexpired ticket for a server name.</summary>
	//= 5077-3.2-5 5077-3.3-7 6066-3-13 9846-4.3.11-5 9846-4.3.11.1-1 9846-4.7.1-7 9846-4.7.1-8 9846-C.4-1 9846-C.4-2 9846-C.4-4
	public ClientTicket? Take(string? serverName, DateTimeOffset now)
	{
		lock (_sync)
		{
			RemoveExpired(now);
			string name = serverName ?? "";
			if (!_tickets.TryGetValue(name, out List<ClientTicket>? tickets))
			{
				return null;
			}

			ClientTicket ticket = tickets[^1];
			tickets.RemoveAt(tickets.Count - 1);
			--_count;
			if (tickets.Count is 0)
			{
				_tickets.Remove(name);
			}

			return ticket;
		}
	}

	/// <summary>Drops the still-held tickets that <paramref name="source" /> added.</summary>
	//= 9846-6-5
	public void Remove(string? serverName, object source)
	{
		lock (_sync)
		{
			string name = serverName ?? "";
			if (_tickets.TryGetValue(name, out List<ClientTicket>? tickets))
			{
				RemoveWhere(name, tickets, static (ticket, source) => ticket.Source == source, source);
			}
		}
	}

	//= 5077-3.3-7 9846-4.7.1-13
	private void RemoveExpired(DateTimeOffset now)
	{
		foreach ((string serverName, List<ClientTicket> tickets) in _tickets)
		{
			RemoveWhere(serverName, tickets, static (ticket, now) => ticket.ExpiresAt <= now, now);
		}
	}

	private void RemoveWhere<TState>(string serverName, List<ClientTicket> tickets, Func<ClientTicket, TState, bool> match, TState state)
	{
		for (int index = tickets.Count - 1; index >= 0; --index)
		{
			if (match(tickets[index], state))
			{
				RemoveAt(tickets, index);
			}
		}

		if (tickets.Count is 0)
		{
			_tickets.Remove(serverName);
		}
	}

	private void RemoveAt(List<ClientTicket> tickets, int index)
	{
		CryptographicOperations.ZeroMemory(tickets[index].Secret);
		tickets.RemoveAt(index);
		--_count;
	}

	private void RemoveOldest()
	{
		(string ServerName, List<ClientTicket> Tickets)? victim = null;
		foreach ((string serverName, List<ClientTicket> tickets) in _tickets)
		{
			if (tickets.Count is not 0 && (victim is not { } oldest || tickets[0].ReceivedAt < oldest.Tickets[0].ReceivedAt))
			{
				victim = (serverName, tickets);
			}
		}

		if (victim is { } removed)
		{
			RemoveAt(removed.Tickets, 0);
			if (removed.Tickets.Count is 0)
			{
				_tickets.Remove(removed.ServerName);
			}
		}
	}

	/// <summary>The earliest expiry among unexpired tickets and <paramref name="adding" />.</summary>
	private DateTimeOffset NextExpiry(DateTimeOffset now, DateTimeOffset adding)
	{
		DateTimeOffset next = adding;
		foreach (List<ClientTicket> tickets in _tickets.Values)
		{
			foreach (ClientTicket held in tickets)
			{
				if (held.ExpiresAt > now && held.ExpiresAt < next)
				{
					next = held.ExpiresAt;
				}
			}
		}

		return next;
	}

	//= 5077-3.3-7
	private void ScheduleExpiry(TimeProvider time, DateTimeOffset now)
	{
		DateTimeOffset? next = null;
		foreach (List<ClientTicket> tickets in _tickets.Values)
		{
			foreach (ClientTicket ticket in tickets)
			{
				if (next is not { } earliest || ticket.ExpiresAt < earliest)
				{
					next = ticket.ExpiresAt;
				}
			}
		}

		Expiry.Schedule(time, next is { } due ? due - now : null);
	}

	/// <remarks>Secrets are cleared even if stopping the timer throws; the exception is rethrown afterwards.</remarks>
	public void Dispose()
	{
		lock (_sync)
		{
			_disposed = true;
			ExceptionDispatchInfo? failure = DisposingSteps.Run(Expiry.Dispose, null);
			foreach (List<ClientTicket> tickets in _tickets.Values)
			{
				foreach (ClientTicket ticket in tickets)
				{
					CryptographicOperations.ZeroMemory(ticket.Secret);
				}
			}

			_tickets.Clear();
			_count = 0;
			failure?.Throw();
		}
	}
}
