//= 7925-7-2
using System.Buffers.Binary;
using System.Security.Cryptography;
using Tls.Engine;
using Tls.Protocol;

namespace Tls;

internal sealed partial class EngineCore
{
	/// <summary>
	/// Manages tickets in both versions and session ID resumption in TLS and DTLS 1.2.
	/// A server seals tickets and keeps sessions of clients without tickets; a client caches what it receives.
	/// A fatal alert drops the client's cached tickets and the server's kept session.
	/// Whether to offer or accept one is the handshake's decision.
	/// </summary>
	private sealed class SessionTickets(EngineCore session)
	{
		/// <summary>The longest a chain of resumptions may follow one full handshake (RFC 9846, Section 4.7.1).</summary>
		//= 9846-4.7.1-21
		private static readonly TimeSpan MaxResumptionAge = TimeSpan.FromSeconds(NewSessionTicketMessage.MaxLifetimeSeconds);

		/// <summary>
		/// How long a client keeps a 1.2 session for session ID resumption: the server gives no lifetime, so this is the 24-hour upper limit that RFC 5246, Appendix F.1.4 suggests.
		/// </summary>
		private static readonly TimeSpan SessionIdLifetime = TimeSpan.FromHours(24);

		private readonly EngineCore _session = session;
		private readonly HandshakeContext _context = session._context;

		/// <summary>Identifies this connection's client-cache entries for selective invalidation.</summary>
		private readonly object _source = new();

		private bool _cached;

		/// <summary>Client: the server's credential, which every ticket of this session shares, as it does not change after the handshake.</summary>
		private byte[][]? _peerCredential;

		public int NewSessions { get; private set; }

		/// <summary>
		/// Client: 1.3 tickets with lifetime 0, dropped at once (RFC 9846, Section 4.7.1) but still counted by <see cref="EngineCore.NewSessionNotifications" />.
		/// </summary>
		public int ZeroLifetimeTickets { get; private set; }

		/// <summary>Server: the session ID under which the cache or store holds this session, kept or resumed; empty for none.</summary>
		private byte[] _keptSessionId = [];

		/// <summary>Server: when that session expires, in Unix milliseconds; its invalidation lasts until then.</summary>
		private long _keptExpiresAt;

		/// <summary>
		/// Server: the store request not yet taken, creating the kept session or invalidating the session kept or resumed.
		/// A fatal alert drops a creation not yet taken, as nothing was written, and otherwise requests an invalidation.
		/// A connection keeps one session, so no second request arises.
		/// </summary>
		private TlsSessionStoreRequest? _storeRequest;

		private ContextSettings Settings => _session._settings;

		//= 7925-7-1 9147-5.8.2-6 9846-4.7.1-3 9846-4.7.1-4
		public void HandleNewSessionTicket13(HandshakeMessage message)
		{
			// Clients without resumption support silently ignore NewSessionTicket (RFC 9846, Section 4.7.1).
			if (Settings.ClientTickets is not { } cache || _context.ResumptionMasterSecret is not { } resumptionMaster)
			{
				return;
			}

			NewSessionTicketMessage ticket = NewSessionTicketMessage.Parse13(message.Body);
			if (ticket.LifetimeSeconds is 0)
			{
				// RFC 9846, Section 4.7.1: a lifetime of 0 means discard at once.
				// It still counts as a new session for a client that keeps sessions (one with a target host, see CacheTicket).
				if (_context.TargetHostName is not null)
				{
					++ZeroLifetimeTickets;
				}

				return;
			}

			DateTimeOffset now = _session.TimeProvider.GetUtcNow();
			CacheTicket(cache, new ClientTicket
			{
				Protocol = Versions.V13,
				Suite = _context.Suite,
				Ticket = ticket.Ticket,
				Secret = _context.Schedule.ResumptionPsk(resumptionMaster, ticket.Nonce),
				AgeAdd = ticket.AgeAdd,
				ReceivedAt = now,
				AuthenticatedAt = DateTimeOffset.FromUnixTimeMilliseconds(_context.AuthenticatedAt),
				ExpiresAt = ClientTicketExpiry(now, ticket.LifetimeSeconds),
				PeerChain = _peerCredential ??= _context.GetPeerCredentialBytes(),
				PeerCertificateType = _context.PeerCredentialType,
				RoundTrip = _session._timer.RoundTrip,
				Source = _source
			});
		}

		/// <summary>Caches a 1.2 ticket, which resumes with this session's master secret, together with the server's session ID, if any.</summary>
		//= 5077-3.3-7 7925-7-1 9147-5.8.2-6
		public void CacheTicket12(NewSessionTicketMessage ticket, byte[] sessionId)
		{
			if (Settings.ClientTickets is not { } cache)
			{
				return;
			}

			// RFC 5077, Section 3.3: a lifetime hint of zero leaves the lifetime to the client.
			uint lifetime = ticket.LifetimeSeconds is 0 or > NewSessionTicketMessage.MaxLifetimeSeconds ? NewSessionTicketMessage.MaxLifetimeSeconds : ticket.LifetimeSeconds;
			DateTimeOffset now = _session.TimeProvider.GetUtcNow();
			Cache12(cache, ticket.Ticket, sessionId, now, ClientTicketExpiry(now, lifetime));
		}

		/// <summary>
		/// Caches a 1.2 session that got a session ID but no ticket (RFC 5246, Section 7.4.1.3), until <see cref="SessionIdLifetime" /> after its full handshake.
		/// A resumption puts it back unchanged.
		/// </summary>
		//= 7925-7-1 7925-7-4
		public void CacheSession12(byte[] sessionId)
		{
			if (Settings.ClientTickets is not { } cache)
			{
				return;
			}

			DateTimeOffset now = _session.TimeProvider.GetUtcNow();
			DateTimeOffset expiry = ResumableUntil(_context.AuthenticatedAt, SessionIdLifetime);
			if (expiry > now)
			{
				Cache12(cache, [], sessionId, now, expiry, putBack: _context.Resumed);
			}
		}

		/// <summary>
		/// Caches a 1.2 session by <paramref name="ticket" /> or, with an empty ticket, by <paramref name="sessionId" />.
		/// <paramref name="putBack" /> is true when putting back the session that this handshake resumed by session ID, which is no new session.
		/// </summary>
		private void Cache12(ResumptionCache cache, byte[] ticket, byte[] sessionId, DateTimeOffset now, DateTimeOffset expiresAt, bool putBack = false)
		{
			CacheTicket(cache, new ClientTicket
			{
				Protocol = Versions.V12,
				Suite = _context.Suite,
				Ticket = ticket,
				SessionId = sessionId,
				Secret = [.. _context.MasterSecret12 ?? throw new InvalidOperationException()],
				MaxFragmentLength = _session._recordSizeLimits.MaxFragmentLength,
				ReceivedAt = now,
				AuthenticatedAt = DateTimeOffset.FromUnixTimeMilliseconds(_context.AuthenticatedAt),
				ExpiresAt = expiresAt,
				PeerChain = _peerCredential ??= _context.GetPeerCredentialBytes(),
				PeerCertificateType = _context.PeerCredentialType,
				RoundTrip = _session._timer.RoundTrip,
				Source = _source
			}, putBack);
		}

		/// <summary>
		/// A received ticket expires at the end of its lifetime, seven days after its full handshake, or when the server certificate expires, whichever comes first (RFC 9846, Section 4.7.1).
		/// </summary>
		//= 5077-3.3-7 5077-3.3-8 5246-F.1.4-C1 7925-7-1 9846-4.3.11.1-1 9846-4.7.1-13 9846-4.7.1-14 9846-4.7.1-21
		private DateTimeOffset ClientTicketExpiry(DateTimeOffset now, uint lifetimeSeconds)
		{
			DateTimeOffset expiry = now.AddSeconds(lifetimeSeconds);
			DateTimeOffset limit = ResumableUntil(_context.AuthenticatedAt, MaxResumptionAge);
			return limit < expiry ? limit : expiry;
		}

		/// <remarks>
		/// A client without a target host keeps no tickets: they would share one cache entry, and offering one server's ticket to another links connections meant to be apart (RFC 9846, Appendix C.4).
		/// </remarks>
		//= 7925-7-1 9846-4.3.11-5 9846-4.7.1-4 9846-4.7.1-7 9846-C.4-4
		private void CacheTicket(ResumptionCache cache, ClientTicket ticket, bool putBack = false)
		{
			if (_context.TargetHostName is null)
			{
				CryptographicOperations.ZeroMemory(ticket.Secret);
				return;
			}

			cache.Add(_context.TargetHostName, ticket, _session.TimeProvider);
			_cached = true;
			if (!putBack)
			{
				++NewSessions;
			}
		}

		/// <summary>
		/// Drops the client's cached tickets and the server's kept session after a fatal alert, as such a session must not be resumed (RFC 5246, Section 7.2).
		/// </summary>
		//= 5077-3.3-8 5246-7.2-1 5246-7.2.2-2 5246-F.1.4-C1 9846-6-5
		public void ForgetCachedSessions()
		{
			if (_cached)
			{
				Settings.ClientTickets?.Remove(_context.TargetHostName, _source);
				_cached = false;
			}

			if (_keptSessionId.Length is not 0)
			{
				if (_session.SessionStore is not null)
				{
					InvalidateStoredSession();
				}
				else
				{
					_session.RoutingSettings.Sessions?.Remove(_keptSessionId);
				}

				_keptSessionId = [];
			}
		}

		public TlsSessionStoreRequest? TakeStoreRequest()
		{
			TlsSessionStoreRequest? request = _storeRequest;
			_storeRequest = null;
			return request;
		}

		/// <summary>Session store key: the length-prefixed resumption scope, then the session ID.</summary>
		public byte[] StoreKey(ReadOnlySpan<byte> sessionId)
		{
			byte[] scope = _session.RoutingSettings.ResumptionScope;
			return [(byte)scope.Length, .. scope, .. sessionId];
		}

		/// <summary>
		/// Asks the store to invalidate the session a fatal alert ended (RFC 5246, Section 7.2).
		/// A creation not taken yet was never written, so it is dropped instead.
		/// </summary>
		//= 5246-7.2-1
		private void InvalidateStoredSession()
		{
			_storeRequest = _storeRequest is { Operation: TlsSessionStoreOperation.Create }
				? null
				: new TlsSessionStoreRequest(TlsSessionStoreOperation.Invalidate, StoreKey(_keptSessionId), [], DateTimeOffset.FromUnixTimeMilliseconds(_keptExpiresAt));
		}

		/// <summary>Keeps a full handshake's 1.2 session under its session ID (RFC 5246, Section 7.4.1.3), for at most the cache lifetime.</summary>
		//= 7925-7-4
		public void KeepSession12(byte[] sessionId)
		{
			if (_session.SessionStore is not null)
			{
				KeepStoredSession12(sessionId);
				return;
			}

			// The state, which reads the application's clock, is made before the secret is copied, so a clock exception leaves no copy to clear.
			if (_session.RoutingSettings.Sessions is not { } sessions || SessionState(sessions.Lifetime) is not { } state)
			{
				return;
			}

			byte[] secret = [.. _context.MasterSecret12 ?? throw new InvalidOperationException()];
			_session.SessionSecretTaken?.Invoke(secret);
			if (state.With(secret, DateTimeOffset.MaxValue) is not { } kept)
			{
				CryptographicOperations.ZeroMemory(secret);
				return;
			}

			// The cache owns the secret from here on and clears it if it fails to keep it.
			sessions.Add(sessionId, kept.State, _session.TimeProvider);
			_keptSessionId = sessionId;
			_keptExpiresAt = kept.State.ExpiresAt;
			++NewSessions;
		}

		/// <summary>Asks the store to keep the session sealed with the resumption keys, so the store learns no secret, for at most TicketLifetime.</summary>
		//= 5246-F.1.4-C2 7925-7-4 9325-3.4-1
		private void KeepStoredSession12(byte[] sessionId)
		{
			TicketProtector sealer = _session.RoutingSettings.StoredSessions ?? throw new InvalidOperationException();
			// The state is made outside the resumption key lock, which SealStoredSession takes.
			UnsealedState? state = SessionState(sealer.Lifetime);
			byte[] secret = [.. _context.MasterSecret12 ?? throw new InvalidOperationException()];
			try
			{
				long expiresAt = 0;
				byte[]? record = sealer.SealStoredSession(sessionId, keyExpiry =>
				{
					if (state?.With(secret, keyExpiry) is not { } kept)
					{
						return null;
					}

					expiresAt = kept.State.ExpiresAt;
					return kept.State;
				}, out bool reportMissingKey);
				if (reportMissingKey)
				{
					_session._logger.NoResumptionKeySeals(_session.PeerEndPoint);
				}

				if (record is null)
				{
					return;
				}

				_storeRequest = new TlsSessionStoreRequest(TlsSessionStoreOperation.Create, StoreKey(sessionId), record, DateTimeOffset.FromUnixTimeMilliseconds(expiresAt));
				_keptSessionId = sessionId;
				_keptExpiresAt = expiresAt;
				++NewSessions;
			}
			finally
			{
				CryptographicOperations.ZeroMemory(secret);
			}
		}

		/// <summary>Notes the resumed session so that a fatal alert drops it (RFC 5246, Section 7.2).</summary>
		public void ResumeSession12(byte[] sessionId, long expiresAt)
		{
			_keptSessionId = sessionId;
			_keptExpiresAt = expiresAt;
		}

		/// <summary>
		/// Sends TicketsPerHandshake tickets after a certificate or resumed handshake, so that a client can resume several connections at a time without reusing a ticket (RFC 9846, Appendix C.4).
		/// (D)TLS 1.3 sessions that an external PSK authenticated get none, so that a post-handshake certificate never joins an external PSK (RFC 9846, Appendix F.1).
		/// </summary>
		/// <remarks>
		/// All tickets go in one flight without waiting for ACKs between them (RFC 9147, Section 5.8.4).
		/// The resumption master secret and each PSK are erased on every path out (RFC 9846, Section 7.1), as neither session failure nor disposal reaches them and the clock and the resumption keys may both throw.
		/// </remarks>
		//= 9147-5.8.4-1 9846-4.7.1-1 9846-4.7.1-5 9846-4.7.1-16 9846-7.1-1 9846-C.4-2
		public void SendNewSessionTickets13()
		{
			byte[]? resumptionMaster = _context.TakeResumptionMasterSecret();
			if (resumptionMaster is null)
			{
				return;
			}

			List<byte[]> messages = [];
			try
			{
				_session.SessionSecretTaken?.Invoke(resumptionMaster);
				TicketProtector tickets = _session.RoutingSettings.Tickets ?? throw new InvalidOperationException();
				UnsealedState? state = SessionState(tickets.Lifetime);
				for (int i = 0; i < _session.RoutingSettings.TicketsPerHandshake; ++i)
				{
					// RFC 9846, Section 4.7.1: the nonce is unique per connection, so each ticket has its own PSK.
					// TicketsPerHandshake keeps it to one byte.
					byte[] nonce = [(byte)i];
					byte[] psk = _context.Schedule.ResumptionPsk(resumptionMaster, nonce);
					(byte[] Ticket, uint LifetimeSeconds)? issued;
					try
					{
						_session.SessionSecretTaken?.Invoke(psk);
						issued = IssueTicket(tickets, state, psk);
					}
					finally
					{
						CryptographicOperations.ZeroMemory(psk);
					}

					// What stops one ticket (session age, client certificate length) stops the rest too.
					if (issued is not { } ticket)
					{
						break;
					}

					messages.Add(new NewSessionTicketMessage
					{
						LifetimeSeconds = ticket.LifetimeSeconds,
						AgeAdd = BinaryPrimitives.ReadUInt32BigEndian(RandomNumberGenerator.GetBytes(4)),
						Nonce = nonce,
						Ticket = ticket.Ticket,
						Grease = _session.Server.Grease
					}.Encode13());
				}
			}
			finally
			{
				CryptographicOperations.ZeroMemory(resumptionMaster);
			}

			if (messages.Count is not 0)
			{
				_session.SendPostHandshakeMessages(new OutgoingFlight(FlightCategory.NewSessionTicket) { NeedsAck = true, Padded = _session.Server.PadsSensitiveFlights }, HandshakeType.NewSessionTicket, messages);
			}
		}

		/// <summary>Encodes a 1.2 NewSessionTicket with an empty ticket when no ticket can be issued (RFC 5077, Section 3.3).</summary>
		//= 5077-3.3-1 5077-5.7-1 7925-7-3
		public byte[] NewSessionTicket12()
		{
			TicketProtector tickets = _session.RoutingSettings.Tickets ?? throw new InvalidOperationException();
			if (IssueTicket(tickets, SessionState(tickets.Lifetime), _context.MasterSecret12 ?? throw new InvalidOperationException()) is not { } ticket)
			{
				return new NewSessionTicketMessage { Ticket = [] }.Encode12();
			}

			return new NewSessionTicketMessage { LifetimeSeconds = ticket.LifetimeSeconds, Ticket = ticket.Ticket }.Encode12();
		}

		/// <summary>How long after its full handshake a session still resumes.</summary>
		/// <remarks>
		/// TLS and DTLS 1.2 reuse the master secret, so the chain is capped at two ticket lifetimes (two rotations of a context's own key) or seven days, whichever is shorter (RFC 9325, Section 3.4).
		/// TLS and DTLS 1.3 derive fresh secrets and cap the chain at seven days (RFC 9846, Section 4.7.1).
		/// </remarks>
		//= 9325-3.4-6 9846-4.7.1-21
		private static TimeSpan MaxResumptionAgeFor(Versions protocol, TimeSpan lifetime)
		{
			return protocol is Versions.V12 && lifetime * 2 < MaxResumptionAge ? lifetime * 2 : MaxResumptionAge;
		}

		/// <summary>
		/// Seals the session with <paramref name="secret" /> into a ticket.
		/// Null when resumption would outlive its limit, the ticket would be too long, or no resumption key seals now.
		/// </summary>
		//= 5077-3.3-1 5077-3.3-9 9325-3.4-5 9846-4.7.1-12 9846-4.7.1-21
		private (byte[] Ticket, uint LifetimeSeconds)? IssueTicket(TicketProtector tickets, UnsealedState? state, byte[] secret)
		{
			TimeSpan lifetime = default;
			byte[]? ticket = tickets.Seal(keyExpiry =>
			{
				// A ticket holds at most 2^16-1 bytes (RFC 5077, Section 3.3; RFC 9846, Section 4.7.1): the client picks its certificate length, which may leave no room.
				if (state?.With(secret, keyExpiry) is not { } session || TicketProtector.GetTicketLength(session.State.EncodedLength) > ushort.MaxValue)
				{
					return null;
				}

				lifetime = session.Lifetime;
				return session.State;
			}, out bool reportMissingKey);
			if (reportMissingKey)
			{
				_session._logger.NoResumptionKeySeals(_session.PeerEndPoint);
			}

			return ticket is null ? null : (ticket, (uint)lifetime.TotalSeconds);
		}

		/// <summary>
		/// This session's state for a ticket or the session cache, valid for at most <paramref name="maxLifetime" />, without its secret and key expiry (<see cref="UnsealedState.With" />).
		/// Null when resumption would outlive its limit.
		/// </summary>
		/// <remarks>
		/// The stored resumption deadline prevents another server from extending the authenticating server's limit.
		/// It is made outside the resumption key lock, which every sharing server's handshakes take, and once per flight: it reads the clock, hashes the server name and copies the client's leaf certificate.
		/// </remarks>
		//= 9325-3.4-6 9846-4.7.1-21
		private UnsealedState? SessionState(TimeSpan maxLifetime)
		{
			DateTimeOffset now = _session.TimeProvider.GetUtcNow();
			long authenticatedAt = _context.Resumed ? _context.AuthenticatedAt : now.ToUnixTimeMilliseconds();
			DateTimeOffset resumableUntil = ResumableUntil(authenticatedAt, MaxResumptionAgeFor(_session._protocol, maxLifetime));
			if (_context.Resumed && _context.ResumableUntil < resumableUntil.ToUnixTimeMilliseconds())
			{
				resumableUntil = DateTimeOffset.FromUnixTimeMilliseconds(_context.ResumableUntil);
			}

			DateTimeOffset expiresAt = now + maxLifetime;
			expiresAt = resumableUntil < expiresAt ? resumableUntil : expiresAt;
			if (expiresAt - now < UnsealedState.MinLifetime)
			{
				return null;
			}

			SessionTicketState state = new()
			{
				Protocol = _session._protocol,
				Suite = _context.Suite,
				AuthenticatedAt = authenticatedAt,
				ExpiresAt = expiresAt.ToUnixTimeMilliseconds(),
				ResumableUntil = resumableUntil.ToUnixTimeMilliseconds(),
				Secret = [],
				ServerNameHash = SessionTicketState.HashServerName(_context.TargetHostName),
				PeerCertificate = _context.GetPeerLeafBytes(),
				PeerCertificateType = _context.PeerCredentialType,
				MaxFragmentLength = _session._recordSizeLimits.MaxFragmentLength,
				// Only a (D)TLS 1.2 PSK suite authenticates with the identity, which its sessions resume with; a 1.3 server issues no tickets after an external PSK handshake.
				PskIdentity = _context.Suite.UsesPsk ? _context.PskIdentity : [],
				ResumptionIdentity = Settings.ResumptionIdentity
			};
			return new UnsealedState(state, now, expiresAt);
		}

		/// <summary>A session state before its secret and sealing key are known.</summary>
		/// <param name="State">The state, without a secret.</param>
		/// <param name="MadeAt">When the state was made; its lifetime counts from then.</param>
		/// <param name="ExpiresAt">Expiry by lifetime and resumption limit, unless the sealing key stops opening sooner.</param>
		private readonly record struct UnsealedState(SessionTicketState State, DateTimeOffset MadeAt, DateTimeOffset ExpiresAt)
		{
			public static readonly TimeSpan MinLifetime = TimeSpan.FromSeconds(1);

			/// <summary>
			/// The state with <paramref name="secret" /> (still owned by the caller), expiring no later than <paramref name="keyExpiry" />, and its lifetime; null when that is less than <see cref="MinLifetime" />.
			/// </summary>
			public (SessionTicketState State, TimeSpan Lifetime)? With(byte[] secret, DateTimeOffset keyExpiry)
			{
				DateTimeOffset expiresAt = keyExpiry < ExpiresAt ? keyExpiry : ExpiresAt;
				TimeSpan lifetime = expiresAt - MadeAt;
				return lifetime < MinLifetime ? null : (State with { Secret = secret, ExpiresAt = expiresAt.ToUnixTimeMilliseconds() }, lifetime);
			}
		}

		/// <summary>Resumption ends <paramref name="maxAge" /> after the full handshake, or earlier when the peer certificate expires (RFC 9846, Section 4.7.1).</summary>
		//= 5077-3.3-7 5077-3.3-8 5246-F.1.4-C1 9846-4.7.1-15 9846-4.7.1-21
		private DateTimeOffset ResumableUntil(long authenticatedAt, TimeSpan maxAge)
		{
			DateTimeOffset limit = DateTimeOffset.FromUnixTimeMilliseconds(authenticatedAt) + maxAge;
			DateTimeOffset notAfter = _context.PeerCertificates is [var leaf, ..] ? leaf.NotAfter : DateTimeOffset.MaxValue;
			return notAfter < limit ? notAfter : limit;
		}
	}
}
