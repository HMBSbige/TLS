using System.Collections.ObjectModel;
using System.Diagnostics;
using System.Net.Security;
using System.Security.Cryptography;
using Tls.Crypto;
using Tls.Engine;
using Tls.Protocol;
using Tls.Records;

namespace Tls;

internal sealed partial class EngineCore
{
	/// <summary>The server side of the 1.2 and 1.3 handshakes.</summary>
	/// <remarks>It reads the settings from the session on each use, as SetConfiguration can replace them.</remarks>
	private sealed partial class ServerHandshake(EngineCore session)
	{
		/// <summary>The record numbers a ClientHello must leave below 2^48 to get a stateless answer.</summary>
		private const ulong StatelessAnswerRoom = 1UL << 16;

		private readonly EngineCore _session = session;
		private readonly HandshakeContext _context = session._context;
		private ServerState _state;
		private byte[]? _sessionCookieId;
		private bool _clientCertificateExpected;

		/// <summary>The CertificateRequest's signature_algorithms, the only schemes the client's CertificateVerify may use (RFC 9963, Section 3).</summary>
		//= 9963-3-4
		private IReadOnlyList<ushort>? _requestedSignatureSchemes;
		private bool _clientCertificateReceived;
		private bool _clientKeyExchangeReceived;
		private bool _clientCertificateVerified;

		/// <summary>Whether the handshake used the client's server_name (RFC 6066, Section 3); a full handshake then acknowledges it with an empty one.</summary>
		private bool _serverNameUsed;

		/// <summary>Whether the 1.3 client offered psk_dhe_ke, the only mode its tickets resume with (RFC 9846, Section 4.3.9).</summary>
		private bool _pskDheOffered;

		/// <summary>The external or resumption PSK; zeroed once nothing more derives from it.</summary>
		private byte[]? _pskKey;

		/// <summary>Whether a 1.2 ClientHello carried session_ticket to a server with a ticket protector, so that a full handshake issues a ticket.</summary>
		private bool _ticketRequested;

		/// <summary>Whether this 1.2 handshake sends a NewSessionTicket (RFC 5077, Section 3.2).</summary>
		private bool _ticketPromised;

		/// <summary>The session ID of a 1.2 full handshake's ServerHello, which keys the session cache; empty when the session gets a ticket or is not cached.</summary>
		private byte[] _sessionId = [];

		private ushort _selectedPsk;

		/// <summary>
		/// How many 1.3 PSK identities the server considers; the rest are ignored like unknown PSKs (RFC 9846, Section 4.3.11).
		/// Each may cost a ticket decryption or a PskKeyResolver call.
		/// </summary>
		/// <remarks>This library's client offers three at most: a ticket and an external PSK imported for each of SHA-256 and SHA-384.</remarks>
		//= 9846-4.3.11-6
		private const int MaxConsideredPsks = 8;

		private bool _storeAsked;

		/// <summary>The session ID the session store was asked about, and the key the store keeps that session under.</summary>
		private byte[] _storedSessionId = [];

		private byte[] _storedSessionKey = [];

		/// <summary>The session the store returned, until the handshake resumes it or falls back to a full handshake.</summary>
		private SessionTicketState? _storedState;

		/// <summary>The opened tickets among the ClientHello's PSK identities; null until they are examined.</summary>
		private OfferedTickets? _offeredTickets;

		/// <summary>The client's compress_certificate algorithms (RFC 8879, Section 3).</summary>
		private List<ushort>? _clientCompressionAlgorithms;

		/// <summary>The OCSP response stapled to the server's certificate (RFC 6066, Section 8), read once; null when none applies.</summary>
		private byte[]? _ocspResponse;

		private EchOutcome _echOutcome;

		/// <summary>The accepted ECH of a ClientHello answered with a HelloRetryRequest, to open the second ClientHelloOuter without the cookie.</summary>
		private EchCookieState? _helloRetryEch;

		/// <summary>The ECH keys for this handshake's first ClientHellos, fixed so that a key rotation cannot change them mid-handshake (RFC 9147, Section 5.5).</summary>
		private EchKeySnapshot? _echKeys;

		/// <summary>The random of the last ClientHello received, which tells a repeat from a new ClientHello.</summary>
		private byte[] _receivedRandom = [];

		/// <summary>Whether the last ClientHello got a stateless answer, which then serves its repeats.</summary>
		private bool _answeredStatelessly;

		private enum ServerState
		{
			WaitClientHello,
			Wait12ClientFlight,
			Wait12ClientFinished,
			Wait13ClientFlight
		}

		private ContextSettings Settings => _session._settings;

		/// <summary>The GREASE values of the server's 1.3 messages (RFC 8701, Section 4.1), drawn once per connection.</summary>
		public Grease? Grease => Settings.UseGrease ? field ??= new Grease() : null;

		public byte[] ClientHelloBody { get; private set; } = [];

		/// <summary>The ClientHelloOuter as received when ECH is accepted and <see cref="ClientHelloBody" /> holds the ClientHelloInner; empty otherwise.</summary>
		public byte[] ClientHelloOuterBody { get; private set; } = [];

		/// <summary>The random of the last ClientHello as sent: the ClientHelloOuter's when ECH is accepted.</summary>
		public ReadOnlySpan<byte> ReceivedRandom => _receivedRandom;

		/// <summary>Whether a ClientHello was accepted, rather than answered statelessly or not yet received.</summary>
		/// <remarks>
		/// Until then, malformed or conflicting unprotected fragments are dropped instead of ending the handshake (<see cref="HandleHandshakeRecord" />): a client may restart its ClientHello with a new random at the same message_seq.
		/// Other unprotected content errors still end the handshake (<see cref="CountsUnprotectedContent" />).
		/// </remarks>
		//= 9147-4.5.2-1 9147-5.5-7
		public bool ClientHelloAccepted { get; private set; }

		/// <summary>The ClientHello's certificate_authorities (RFC 9846, Section 4.3.4), as slices of <see cref="ClientHelloBody" />; null without it, never empty.</summary>
		public IReadOnlyList<ReadOnlyMemory<byte>>? ClientCertificateAuthorities { get; private set; }

		public bool HoldsPreSharedKey => _pskKey is not null;

		/// <summary>The key under which the session store keeps the session that the 1.2 ClientHello offers to resume.</summary>
		public ReadOnlyMemory<byte> StoredSessionKey => _storedSessionKey;

		public bool EncryptedClientHelloAccepted => _echOutcome is EchOutcome.Accepted;

		/// <summary>Whether sensitive-length flights are padded (RFC 9849, Section 6.1.3): after an ECH ClientHello, when the context with the ECH keys pads.</summary>
		public bool PadsSensitiveFlights => _echOutcome is EchOutcome.Accepted or EchOutcome.Rejected or EchOutcome.Backend && _session.RoutingSettings.EchPadding;

		/// <summary>
		/// Whether the state takes a message that anyone could have sent (<see cref="HandshakeMessage.Provisional" />): it must come next and pass every check of <see cref="HandleMessage" />, the signature included.
		/// The session drops it otherwise (<see cref="TryDequeueMessage" />).
		/// </summary>
		/// <remarks>
		/// Only a DTLS 1.2 client's unprotected Certificate, ClientKeyExchange and CertificateVerify can be anyone's; DTLS 1.3 buffers nothing unprotected once the ClientHello is accepted.
		/// </remarks>
		//= 6347-4.1-4 6347-4.2.2-3 9147-5.2-3
		public bool Takes(HandshakeMessage message)
		{
			if (!Takes(message.Type, message.Epoch))
			{
				return false;
			}

			try
			{
				switch (message.Type)
				{
					case HandshakeType.Certificate:
						ReadClientCertificate12(message.Body)?.Key.Dispose();
						break;
					case HandshakeType.ClientKeyExchange when _context.Suite.KeyExchange is KeyExchangeKind.Psk:
						KeyExchangeMessages.ParsePskIdentity(message.Body);
						break;
					case HandshakeType.ClientKeyExchange:
						CryptographicOperations.ZeroMemory(ReadClientKeyExchange12(message.Body).SharedSecret);
						break;
					case HandshakeType.CertificateVerify:
						VerifyCertificateVerify12(message.Body);
						break;
				}

				return true;
			}
			catch (Exception exception) when (exception is AlertException or CryptographicException)
			{
				return false;
			}
		}

		/// <summary>Whether the state takes a message of this type and epoch next (RFC 9846, Section 4); the single source of message order.</summary>
		//= 9846-4-2
		public bool Takes(HandshakeType type, ulong epoch)
		{
			return (_state, type, epoch) switch
			{
				(ServerState.WaitClientHello, HandshakeType.ClientHello, 0) => true,
				// RFC 5246, Section 7.3; RFC 4279, Section 2.
				(ServerState.Wait12ClientFlight, HandshakeType.Certificate, 0) => _clientCertificateExpected && !_clientCertificateReceived,
				(ServerState.Wait12ClientFlight, HandshakeType.ClientKeyExchange, 0) => !_clientKeyExchangeReceived
					&& (_context.Suite.KeyExchange is KeyExchangeKind.Psk || _clientCertificateReceived || !_clientCertificateExpected),
				(ServerState.Wait12ClientFlight, HandshakeType.CertificateVerify, 0) => _clientKeyExchangeReceived && _context.PeerKey is not null && !_clientCertificateVerified,
				(ServerState.Wait12ClientFlight, HandshakeType.Finished, 1) => _context.MasterSecret12 is not null && (_context.PeerKey is null || _clientCertificateVerified),
				(ServerState.Wait12ClientFinished, HandshakeType.Finished, 1) => true,
				// RFC 9846, Section 4.5.
				(ServerState.Wait13ClientFlight, HandshakeType.Certificate or HandshakeType.CompressedCertificate, 2) => _clientCertificateExpected && !_clientCertificateReceived,
				(ServerState.Wait13ClientFlight, HandshakeType.CertificateVerify, 2) => _context.PeerKey is not null && !_clientCertificateVerified,
				(ServerState.Wait13ClientFlight, HandshakeType.Finished, 2) => (!_clientCertificateExpected || _clientCertificateReceived) && (_context.PeerKey is null || _clientCertificateVerified),
				_ => false
			};
		}

		//= 9846-4-2 9846-4.7.3-1
		public void HandleMessage(HandshakeMessage message)
		{
			if (!Takes(message.Type, message.Epoch))
			{
				throw AlertException.Unexpected($"Unexpected {message.Type} in server state {_state}.");
			}

			switch (_state)
			{
				case ServerState.WaitClientHello:
					HandleClientHello(message);
					break;
				case ServerState.Wait12ClientFlight:
					HandleClientFlight12(message);
					break;
				case ServerState.Wait12ClientFinished:
					HandleResumedFinished12(message);
					break;
				default:
					HandleClientFlight13(message);
					break;
			}
		}

		/// <summary>Until a ClientHello is accepted, the reassembler takes only the next message (<see cref="FollowClientHelloSequence" />).</summary>
		//= 6347-4.2.2-3 9147-5.2-3
		public void Start()
		{
			_session._reassembler.Window = 1;
		}

		/// <summary>
		/// Before a ClientHello is accepted, restarts reassembly at a new ClientHello: one with message_seq 0 other than the last, which starts a new handshake, or a whole ClientHello with a cookie at the next message_seq, which answers a stateless HelloVerifyRequest or HelloRetryRequest of this server (RFC 9147, Section 5.2; RFC 6347, Section 4.2.2).
		/// Fragments of other ClientHellos are dropped.
		/// </summary>
		/// <remarks>
		/// A fragment of the ClientHello already answered is a repeat that the kept flight serves (RFC 6347, Section 4.2.4): a client that lost the first fragment resends them all, so restarting would drop the next ClientHello.
		/// A ClientHello that got no answer keeps nothing, so its repeats start over.
		/// </remarks>
		//= 6347-4.2.2-3 9147-5.2-1 9147-5.2-3 9147-5.11-1
		public void FollowClientHelloSequence(ReadOnlySpan<byte> record, ulong epoch)
		{
			if (!ClientHelloAccepted && epoch is 0 && HandshakeMessage.TryPeekClientHelloSequence(record, out ushort sequence) && sequence != _session._reassembler.NextSequence
				&& (sequence is 0 ? !_answeredStatelessly || StartsAnotherClientHello(record) : StartsWithClientHelloWithCookie(record)))
			{
				_session._reassembler.Reset(sequence);
				if (sequence is 0)
				{
					// A restarted handshake (RFC 9147, Section 5.11) has no second ClientHelloOuter to open; a later ClientHello of its own would pass for one.
					_helloRetryEch = null;
				}
			}
		}

		/// <summary>Whether a handshake record starts a ClientHello other than the last: its first fragment is at offset 0 and holds another random.</summary>
		private bool StartsAnotherClientHello(ReadOnlySpan<byte> record)
		{
			const int randomEnd = 2 + ClientHello.RandomLength;
			try
			{
				BufferReader reader = new(record);
				HandshakeFragmentHeader header = HandshakeMessage.ReadHeader(ref reader);
				return header.FragmentOffset is 0 && header.FragmentLength >= randomEnd && !reader.ReadBytes(randomEnd).Slice(2).SequenceEqual(_receivedRandom);
			}
			catch (AlertException)
			{
				// Before acceptance, the reassembler drops a record that does not decode, so it starts nothing over.
				return false;
			}
		}

		/// <summary>Takes the answer to NeedsPreSharedKey: the key, or null for an unknown identity.</summary>
		public void ResolvePreSharedKey(byte[]? key)
		{
			_pskKey = key;
		}

		public void ClearSecrets()
		{
			HandshakeContext.Zero(ref _pskKey);
			if (_storedState is { } stored)
			{
				CryptographicOperations.ZeroMemory(stored.Secret);
				_storedState = null;
			}

			_offeredTickets?.Erase();
		}

		public bool HoldsHelloState => _echKeys is not null || _helloRetryEch is not null || _offeredTickets is not null || _clientCompressionAlgorithms is not null || _ocspResponse is not null
			|| _requestedSignatureSchemes is not null || _sessionCookieId is not null || _storedSessionKey.Length is not 0;

		/// <summary>Releases what only the ClientHellos and the server's answers need, once the handshake completes, fails or is disposed.</summary>
		/// <remarks>
		/// A session lives as long as its connection, so the ECH key snapshot would otherwise outlive ring rotations.
		/// The session retains the state exposed by the API or needed by post-handshake messages.
		/// </remarks>
		public void ReleaseHelloState()
		{
			_echKeys = null;
			_helloRetryEch = null;
			_offeredTickets?.Erase();
			_offeredTickets = null;
			_clientCompressionAlgorithms = null;
			_ocspResponse = null;
			_requestedSignatureSchemes = null;
			_sessionCookieId = null;
			_storedSessionId = [];
			_storedSessionKey = [];
		}

		private void Complete()
		{
			_session.CompleteHandshake();
			ReleaseHelloState();
		}

		/// <summary>Whether a handshake record starts with a whole ClientHello that carries a cookie for the version it negotiates.</summary>
		private bool StartsWithClientHelloWithCookie(ReadOnlySpan<byte> record)
		{
			try
			{
				BufferReader reader = new(record);
				HandshakeFragmentHeader header = HandshakeMessage.ReadHeader(ref reader);
				if (header.FragmentOffset is not 0 || header.FragmentLength != header.Length)
				{
					return false;
				}

				ClientHello hello = ClientHello.Parse(reader.ReadBytes(header.Length));
				Versions protocol = ClientHelloVerifier.SelectProtocol(Settings, hello);
				return ClientHelloVerifier.CountsCookieExtension(Settings, hello, protocol) && hello.FindExtension(ExtensionType.Cookie) is { } cookie
					? ExtensionCodec.ParseCookie(cookie) is { Length: > 0 }
					: protocol is Versions.V12 && hello.Cookie.Length is not 0;
			}
			catch (AlertException)
			{
				// Before acceptance, the reassembler drops a record that does not decode, so it starts nothing over.
				return false;
			}
		}

		/// <remarks>ECH picks the ClientHello before anything is negotiated, the version included (RFC 9849, Section 7.1): the ClientHelloInner offers only 1.3.</remarks>
		//= 5246-E.1-3 7925-18-4 8996-4-5 8996-5-5 8996-6-3 9325-3.1.2-1 9846-2.1-1 9846-4.2.4-12 9846-4.3.10-6 9846-E.2-3 9846-E.4-1 9849-7.2-2
		private void HandleClientHello(HandshakeMessage message)
		{
			ClientHello received = ClientHello.Parse(message.Body, Settings.IsStream);
			// A TLS 1.3 server sends a compatibility ChangeCipherSpec after its first handshake message even for an empty session ID, as every client drops such records (RFC 9846, Section 5 and Appendix E.4).
			if (_session._streamWriter is { } writer && message.Sequence is 0)
			{
				writer.ChangeCipherSpecAfterFirstMessage = true;
			}

			ClientHelloBody = message.Body;
			ClientHelloOuterBody = [];
			_receivedRandom = received.Random;
			(EchOpening ech, (byte[] Cookie, ClientHelloVerifier.CookiePayload13 Payload)? retry) = OpenClientHello(received, message);
			_echOutcome = ech.Outcome;
			if (ech.Outcome is EchOutcome.Accepted)
			{
				ClientHelloOuterBody = message.Body;
			}

			ClientHello hello = ech.Hello;
			Versions protocol = ClientHelloVerifier.SelectProtocol(Settings, ech);
			// A TLS 1.3 server rejects 0-RTT and skips the client's early data, which it cannot decrypt (RFC 9846, Section 4.3.10).
			if (_session._stream is { } records && message.Sequence is 0 && protocol is Versions.V13 && hello.FindExtension(StreamRecords.EarlyDataExtension) is not null)
			{
				records.SkipEarlyData();
			}

			TakeClientHello(hello, ech.Body);
			if (protocol is Versions.V13)
			{
				HandleClientHello13(received, ech, retry, message);
			}
			else if (retry is not null || (Settings.IsStream && message.Sequence is not 0))
			{
				// TLS has no HelloVerifyRequest, so a later TLS ClientHello can only answer a HelloRetryRequest, which selected 1.3.
				throw AlertException.IllegalParameter("The ClientHello does not follow the HelloRetryRequest.");
			}
			else
			{
				HandleClientHello12(hello, message);
			}
		}

		/// <summary>
		/// Decides on ECH (RFC 9849, Section 7.1), or for a ClientHello that answers a HelloRetryRequest, opens it as its cookie records (Section 7.1.1).
		/// </summary>
		/// <remarks>
		/// The cookie belongs to the ClientHelloInner, so the second ClientHelloOuter may omit it (Section 6.1.5); a session that sent the HelloRetryRequest kept the ECH state to open it.
		/// VerifyClientHello keeps nothing, so it needs the cookie in the ClientHelloOuter.
		/// </remarks>
		//= 9849-7.1.1-1
		private (EchOpening Ech, (byte[] Cookie, ClientHelloVerifier.CookiePayload13 Payload)? Retry) OpenClientHello(ClientHello received, HandshakeMessage message)
		{
			// The context the session was created with holds the ECH keys, whatever context the server name selects later.
			ContextSettings routing = _session.RoutingSettings;
			if (ClientHelloVerifier.CountsCookieExtension(routing, received, ClientHelloVerifier.SelectProtocol(routing, received)) && received.FindExtension(ExtensionType.Cookie) is { } extension)
			{
				(byte[] Cookie, ClientHelloVerifier.CookiePayload13 Payload) retry = VerifyRetryCookie(extension, received.Random);
				return (EncryptedClientHelloServer.OpenSecond(routing, received, message.Body, retry.Payload.Ech), retry);
			}

			if (message.Sequence is not 0 && _helloRetryEch is { } kept)
			{
				EchOpening ech = EncryptedClientHelloServer.OpenSecond(routing, received, message.Body, kept);
				byte[] innerExtension = ech.Hello.FindExtension(ExtensionType.Cookie) ?? throw AlertException.IllegalParameter("The ClientHello that follows a HelloRetryRequest lacks its cookie.");
				(byte[] Cookie, ClientHelloVerifier.CookiePayload13 Payload) retry = VerifyRetryCookie(innerExtension, received.Random);
				return kept.Matches(retry.Payload.Ech) ? (ech, retry) : throw AlertException.IllegalParameter("Invalid cookie.");
			}

			// Section 7.1 decrypts only an initial ClientHello.
			// A later one without a cookie or kept ECH can only answer a DTLS 1.2 HelloVerifyRequest.
			_echKeys ??= routing.EchKeysForFirstHello();
			return (EncryptedClientHelloServer.OpenFirst(routing, _echKeys, received, message.Body, decrypt: message.Sequence is 0), null);
		}

		/// <exception cref="AlertException">illegal_parameter: the cookie is not one of this server's for the ClientHello (RFC 9147, Section 5.1).</exception>
		//= 9147-5.1-12 9846-9.2-2
		private (byte[] Cookie, ClientHelloVerifier.CookiePayload13 Payload) VerifyRetryCookie(byte[] extension, byte[] random)
		{
			byte[] cookie = ExtensionCodec.ParseCookie(extension);
			byte[] payload = VerifyCookie(cookie, random) ?? throw AlertException.IllegalParameter(!Settings.IsStream && _session._options.RemoteAddress is null && CookieProtector.IsAddressBound(cookie)
				? "Invalid cookie: a cookie from VerifyClientHello needs DtlsEngineOptions.RemoteAddress."
				: "Invalid cookie.");
			return (cookie, ClientHelloVerifier.ParseCookiePayload13(payload));
		}

		/// <summary>Takes the fields of the ClientHello the handshake goes on with: the ClientHelloInner when ECH is accepted.</summary>
		//= 7925-14-1 9325-3.7-1 9846-4.3.4-1 9846-4.5.1.2-5 9846-4.7.1-10 9846-9.2-7
		private void TakeClientHello(ClientHello hello, byte[] body)
		{
			ClientHelloBody = body;
			_context.ClientRandom = hello.Random;
			_context.TargetHostName = hello.FindExtension(ExtensionType.ServerName) is { } serverName ? ExtensionCodec.ParseServerName(serverName) : null;
			(int offset, int length) = ClientHello.LocateExtension(body, ExtensionType.CertificateAuthorities, hello.IsStream);
			ClientCertificateAuthorities = offset < 0 ? null : new ReadOnlyCollection<ReadOnlyMemory<byte>>(ExtensionCodec.SliceCertificateAuthorities(body.AsMemory(offset, length)));
		}

		/// <summary>Cookies are bound to the client address when the session knows it, and to the session otherwise (RFC 9147, Section 11).</summary>
		//= 9147-11-3
		private CookieScope CookieScope => _session._options.RemoteAddress is null ? CookieScope.Session : CookieScope.Address;

		//= 9147-11-3
		private ReadOnlySpan<byte> CookiePeer => _session._options.RemoteAddress is { } address ? SocketAddresses.GetBytes(address) : _sessionCookieId ??= RandomNumberGenerator.GetBytes(16);

		//= 9147-11-3
		private byte[] CreateCookie(ReadOnlySpan<byte> payload, byte[] hello)
		{
			return (Settings.Cookies ?? throw new InvalidOperationException()).Create(payload, hello, CookieScope, CookiePeer);
		}

		//= 9147-11-3
		private byte[]? VerifyCookie(ReadOnlySpan<byte> cookie, byte[] hello)
		{
			return Settings.Cookies?.Verify(cookie, hello, CookieScope, CookiePeer);
		}

		/// <summary>Answers a ClientHello statelessly with a HelloVerifyRequest or HelloRetryRequest, in a flight that the timer does not resend.</summary>
		/// <remarks>
		/// A repeated ClientHello gets the kept answer again (RFC 6347, Section 4.2.4).
		/// The answer reuses the ClientHello's record number (Section 4.2.1) unless this server already used it, as a number the client sees twice looks like a copy.
		/// A ClientHello forged so near 2^48-1 that it leaves fewer than <see cref="StatelessAnswerRoom" /> numbers gets no answer (RFC 9147, Section 4).
		/// </remarks>
		//= 6347-4.2.1-10 6347-4.2.6-2 9147-3.1-C1 9147-4-1
		private void SendStatelessRetry(HandshakeType type, ushort messageSequence, byte[] body)
		{
			_answeredStatelessly = _session._lastPlaintextRecordSequence <= RecordProtection.MaxDtls12Sequence - StatelessAnswerRoom;
			if (!_answeredStatelessly)
			{
				return;
			}

			_session._writeEpochs.FollowPlaintextSequence(_session._lastPlaintextRecordSequence);
			OutgoingFlight flight = new(FlightCategory.Handshake) { ArmsTimer = false };
			flight.AddHandshake(type, messageSequence, body, 0);
			_session.SendFlight(flight);
		}

		/// <summary>Accepts the ClientHello; DTLS mirrors its message and record sequence numbers in the first flight (RFC 6347, Section 4.2.1).</summary>
		//= 5246-6.1-3 6347-4.2.1-12 9147-5.2-C1
		private void AcceptClientHello(HandshakeMessage message)
		{
			ClientHelloAccepted = true;
			_session._reassembler.Window = Reassembler.DefaultWindow;
			if (Settings.IsStream)
			{
				return;
			}

			_session._nextSendSequence = message.Sequence;
			_session._writeEpochs.FollowPlaintextSequence(_session._lastPlaintextRecordSequence);
		}

		//= 5246-7.4.1.2-8 5246-7.4.2-12 5746-3.6-1 5746-3.6-2 5746-3.6-3 5746-3.6-4 5746-3.6-6 5746-4.3-1 6347-4.2.1-1 6347-4.2.1-14
		//= 6347-4.2.1-17 6347-4.2.1-19 6347-4.2.6-2 7507-3-1 7627-4-1 7627-5.2-3 7627-5.3-6 7627-5.4-6 7925-8-1 8422-4-2 8422-5.1-4
		//= 8422-5.1-6 8422-5.1.2-4 9147-5.1-10 9147-5.2-4 9147-5.2-C1 9147-11-1 9325-3.1.2-2 9325-3.3-1 9325-3.5-1 9325-3.5-4 9846-4.2.2-17
		//= 9846-E-6
		private void HandleClientHello12(ClientHello hello, HandshakeMessage message)
		{
			// A later DTLS ClientHello answers a stateless HelloVerifyRequest, so it needs a valid cookie even where cookies are not required.
			if (Settings.CookieRequired || message.Sequence is not 0)
			{
				byte[] binding = ClientHelloVerifier.CookieBinding12(hello);
				if (hello.Cookie.Length is 0 || VerifyCookie(hello.Cookie, binding) is null)
				{
					SendStatelessRetry(HandshakeType.HelloVerifyRequest, message.Sequence, HelloVerifyRequest.Encode(CreateCookie([], binding)));
					return;
				}
			}

			// RFC 7507, Section 3: TLS_FALLBACK_SCSV marks a downgraded retry; only protocol_version precedes its alert.
			if (Settings.EnabledProtocols.HasFlag(Versions.V13) && hello.CipherSuites.Contains(0x5600))
			{
				throw new AlertException(TlsAlertDescription.InappropriateFallback, $"The client fell back from {(Settings.IsStream ? "TLS" : "DTLS")} 1.3.");
			}

			if (hello.FindExtension(ExtensionType.ExtendedMasterSecret) is not { Length: 0 })
			{
				throw AlertException.HandshakeFailure("The client does not support the extended master secret.");
			}

			// RFC 5246, Section 7.4.1.2: every client offers the null compression method, the one a server may pick.
			if (!hello.CompressionMethods.Contains((byte)0))
			{
				throw AlertException.IllegalParameter("The ClientHello does not offer null compression.");
			}

			// RFC 8422, Section 5.1.2: ec_point_formats must list the uncompressed format when supported_groups lists a curve defined there, x25519 and x448 included.
			if (hello.FindExtension(ExtensionType.EcPointFormats) is { } formats && !ExtensionCodec.ParseByteList(formats).Contains((byte)0)
				&& hello.FindExtension(ExtensionType.SupportedGroups) is { } curves && ExtensionCodec.ParseUInt16List(curves).Exists(static group => group is >= 23 and <= 25 or 29 or 30))
			{
				throw AlertException.IllegalParameter("ec_point_formats lacks the uncompressed format.");
			}

			bool secureRenegotiation = hello.CipherSuites.Contains(0x00FF);
			if (hello.FindExtension(ExtensionType.RenegotiationInfo) is { } renegotiation)
			{
				if (renegotiation is not [0])
				{
					throw AlertException.HandshakeFailure("Invalid renegotiation_info.");
				}

				secureRenegotiation = true;
			}

			AcceptClientHello(message);
			_context.Transcript.Clear();
			_context.Transcript.Add(message);
			ResumeOrContinue12(hello, secureRenegotiation);
		}

		private void ResumeOrContinue12(ClientHello hello, bool secureRenegotiation)
		{
			// RFC 5077, Section 3.4: a client with a ticket resumes by it alone, so only one without asks the store about its session ID.
			bool byTicket = hello.FindExtension(ExtensionType.SessionTicket) is { Length: > 0 };
			if (!byTicket && !_storeAsked && _session.SessionStore is not null && hello.SessionId.Length is SessionCache.SessionIdLength)
			{
				_storeAsked = true;
				_storedSessionId = hello.SessionId;
				_storedSessionKey = _session._tickets.StoreKey(hello.SessionId);
				_session.Suspend(TlsEngineStatus.NeedsStoredSession, () => ResumeOrContinue12(hello, secureRenegotiation));
				return;
			}

			// One ticket decryption serves both the routing and the resumption, across the NeedsConfiguration that the routing brings.
			OfferedTickets? tickets = byTicket ? _offeredTickets ??= OpenOfferedTickets([hello.FindExtension(ExtensionType.SessionTicket) ?? []]) : null;
			if (tickets is not null ? IsRoutedTicket(tickets) : IsRoutedSession(hello.SessionId))
			{
				// The resumption follows the context for the server name, as the handshake of the session did (RFC 6066, Section 3).
				_serverNameUsed = true;
				_session.Suspend(TlsEngineStatus.NeedsConfiguration, () => ResumeOrContinue12(hello, secureRenegotiation));
				return;
			}

			if (!TryResume12(hello, secureRenegotiation))
			{
				ContinueClientHello12(hello, secureRenegotiation);
			}
		}

		//= 4279-5.2-1 5077-3.2-3 5077-3.2-4 5077-3.4-1 5246-7.4-1 5246-7.4.1.2-2 5246-7.4.1.2-3 5246-7.4.2-1 5246-7.4.2-13 5246-7.4.3-2
		//= 5246-7.4.6-2 5246-7.4.8-2 5489-2-1 6066-3-9 7250-4.2-5 7925-9-1 8422-2.1-2 8422-5.3-5 8442-3-2 8701-3.2-2 8701-3.2-3 9155-3-1
		//= 9155-4-1 9325-4.2.1-2 9325-7.4-3 9846-4.2.2-13 9846-4.2.3-13 9846-4.3.1-11 9846-4.3.8-12 9846-F.1-1 9963-3-4 10015-2-2 10015-2-4
		//= 10015-2-6 10015-3-2 10015-4-2 10015-5.2-2
		private void ContinueClientHello12(ClientHello hello, bool secureRenegotiation)
		{
			bool certificateSuiteOffered = Settings.CipherSuites.Any(candidate => candidate is { Protocol: Versions.V12, UsesCertificate: true } && hello.CipherSuites.Contains((ushort)candidate.Id));
			TlsCertificateType[] types = OfferedServerCertificateTypes(hello, out bool typeAnswered);
			ServerCredentialChoice? choice = null;
			AlertException? failure = null;
			if (certificateSuiteOffered && !Settings.RoutesByServerName)
			{
				choice = SelectServerCredential(hello, types, Versions.V12, out failure);
			}

			CipherSuiteInfo? suite = SelectSuite12(hello, choice?.Suite12);
			if (suite is null && certificateSuiteOffered)
			{
				if (Settings.RoutesByServerName)
				{
					_serverNameUsed = true;
					_session.Suspend(TlsEngineStatus.NeedsConfiguration, () => ContinueClientHello12(hello, secureRenegotiation));
					return;
				}

				throw failure ?? NoCommonServerCertificateType(hello);
			}

			_context.NegotiatedSuite = suite ?? throw AlertException.HandshakeFailure("No common cipher suite.");
			_session._protocol = Versions.V12;
			bool psk = suite.UsesPsk;
			bool ecdhe = suite.KeyExchange is not KeyExchangeKind.Psk;
			TlsKeyExchangeGroup group = ecdhe ? SelectGroup12(hello) ?? throw new InvalidOperationException() : default;
			SignatureScheme? scheme = null;
			CertificateKey? key = null;
			if (!psk)
			{
				ServerCredentialChoice used = choice ?? throw new InvalidOperationException();
				key = UseServerCredential(used, typeAnswered);
				_ocspResponse = StapledOcspResponse(hello);
				scheme = used.Scheme;
				_clientCertificateExpected = Settings.ClientCertificateRequested;
				if (_clientCertificateExpected)
				{
					SelectClientCertificateType(hello);
				}
			}

			_context.ServerRandom = NewServerRandom12();
			// An external PSK session resumes too, saving a round trip and the key exchange (RFC 4279, Section 2; RFC 7925, Section 7).
			_ticketPromised = _ticketRequested && Settings.AllowsResumption;
			// RFC 5077, Section 3.4: a session that gets a ticket gets no session ID.
			_sessionId = !_ticketPromised && (_session.Sessions is not null || _session.SessionStore is not null) && Settings.AllowsResumption ? RandomNumberGenerator.GetBytes(SessionCache.SessionIdLength) : [];
			// Only the client's Finished implicitly acknowledges this flight and stops its retransmission timer (RFC 6347, Section 4.2.4).
			//= 6347-4.2.4-C1
			OutgoingFlight flight = new(FlightCategory.Handshake) { AnsweredBy = HandshakeType.Finished };
			_session.AddMessage(flight, HandshakeType.ServerHello, new ServerHello { LegacyVersion = ProtocolVersion.Version12(Settings.IsStream), Random = _context.ServerRandom, SessionId = _sessionId, CipherSuite = (ushort)suite.Id, Extensions = ServerHelloExtensions12(hello, secureRenegotiation) }.Encode(), 0);
			if (key is not null)
			{
				_session.AddMessage(flight, HandshakeType.Certificate, EncodeServerCertificate12(), 0);
				_context.LocalCertificateSent = true;
				//= 6066-1.1-1 6066-8-8 6066-8-C1
				if (_ocspResponse is { } ocspResponse)
				{
					// RFC 6066, Section 8: immediately after the Certificate, before any ServerKeyExchange or CertificateRequest.
					_session.AddMessage(flight, HandshakeType.CertificateStatus, CertificateStatus.Encode(ocspResponse), 0);
				}
			}

			if (ecdhe)
			{
				_context.DisposeKeyShares();
				KeyShare share = KeyShare.Generate(group);
				_context.KeyShares.Add(share);
				_context.KeyExchangeGroup = group;
				byte[] parameters = KeyExchangeMessages.EncodeServerParameters((ushort)group, share.PublicKey);
				byte[] serverKeyExchange;
				if (key is not null && scheme is { } signatureScheme)
				{
					// A key that fails to sign with RSASSA-PSS falls back to an rsa_pkcs1_* scheme the client lists, as a key without PSS support would.
					SignatureScheme? fallback = SignatureSchemes.SelectRsaPkcs1(OfferedSignatureSchemes(hello), key, Versions.V12);
					serverKeyExchange = KeyExchangeMessages.EncodeEcdheServerKeyExchange(parameters, HandshakeContext.Sign(key, signatureScheme, fallback, [.. _context.ClientRandom, .. _context.ServerRandom, .. parameters]));
				}
				else
				{
					serverKeyExchange = KeyExchangeMessages.EncodePskServerKeyExchange(Settings.PskIdentityHint, parameters);
				}

				_session.AddMessage(flight, HandshakeType.ServerKeyExchange, serverKeyExchange, 0);
			}
			else if (Settings.PskIdentityHint.Length is not 0)
			{
				// RFC 4279, Section 2: a plain PSK server sends ServerKeyExchange only to carry an identity hint.
				_session.AddMessage(flight, HandshakeType.ServerKeyExchange, KeyExchangeMessages.EncodePskIdentity(Settings.PskIdentityHint), 0);
			}

			if (_clientCertificateExpected)
			{
				// The legacy code points are for 1.3 (RFC 9963, Section 3); 1.2 signs with rsa_pkcs1_* itself.
				_requestedSignatureSchemes = SignatureSchemes.Codes12;
				_session.AddMessage(flight, HandshakeType.CertificateRequest, new CertificateRequestMessage { SignatureSchemes = [.. _requestedSignatureSchemes], CertificateAuthorities = [.. Settings.ClientCertificateIssuers] }.Encode12(), 0);
			}

			_session.AddMessage(flight, HandshakeType.ServerHelloDone, [], 0);
			_session.SendFlight(flight);
			_state = ServerState.Wait12ClientFlight;
		}

		//= 5246-7.4.1.3-1 5246-D.1-C1 7925-12-1 9147-5.3-C2 9325-3.1.2-4 9846-4.2.3-3 9846-4.2.3-4 9846-4.2.3-5 9846-4.2.3-13 9846-4.2.3-14 9846-C.1-1
		private byte[] NewServerRandom12()
		{
			byte[] random = RandomNumberGenerator.GetBytes(ClientHello.RandomLength);
			if (Settings.EnabledProtocols.HasFlag(Versions.V13))
			{
				// RFC 9846, Section 4.2.3: a 1.3 server negotiating 1.2 marks its random.
				ServerHello.DowngradeSentinel12.CopyTo(random.AsSpan(24));
			}

			return random;
		}

		//= 5077-3.2-3 5246-7.4.1.4-1 5246-7.4.1.4.1-6 5746-3.6-5 5746-3.6-8 5746-4.3-1 7250-4.2-1 7301-3.1-6 7627-5.2-2 7627-5.3-8 8422-4-2
		//= 8422-5.1.2-3 8422-5.2-1 8422-5.2-2 8701-3.2-2 9325-3.5-1 9325-3.5-4 9846-4.3.1-12
		private List<Extension> ServerHelloExtensions12(ClientHello hello, bool secureRenegotiation)
		{
			List<Extension> extensions = [new(ExtensionType.ExtendedMasterSecret, [])];
			if (secureRenegotiation)
			{
				extensions.Add(new Extension(ExtensionType.RenegotiationInfo, [0]));
			}

			if (hello.FindExtension(ExtensionType.EcPointFormats) is not null)
			{
				extensions.Add(new Extension(ExtensionType.EcPointFormats, ExtensionCodec.WriteByteList([0])));
			}

			AddConnectionIdExtension(hello, extensions, Settings);
			AddNegotiatedExtensions(hello, extensions);
			AddCertificateTypeAnswers(extensions);
			//= 6066-8-6
			if (_ocspResponse is not null)
			{
				// RFC 6066, Section 8: an empty status_request announces the CertificateStatus, which goes only after it.
				// A resumption sends neither.
				extensions.Add(new Extension(ExtensionType.StatusRequest, []));
			}

			if (_ticketPromised)
			{
				// RFC 5077, Section 3.2: an empty session_ticket promises a NewSessionTicket.
				extensions.Add(new Extension(ExtensionType.SessionTicket, []));
			}

			return extensions;
		}

		/// <summary>
		/// The best-ranked 1.2 credential of <paramref name="type" /> that may go to the client and that a certificate suite works with; its first suite in the context's order decides the suite.
		/// Without AllowUnrecognizedServerName, an X.509 credential must name the server name.
		/// <paramref name="failure" /> receives null on success; otherwise unrecognized_name or handshake_failure.
		/// </summary>
		/// <remarks>Credential preference takes precedence over cipher suite preference.</remarks>
		//= 5246-7.4.2-15
		private ServerCredentialChoice? SelectServerCredential12(ClientHello hello, TlsCertificateType type, out AlertException? failure)
		{
			foreach (RankedCredential credential in RankServerCredentials(hello, type, dtls13: false))
			{
				if (MatchesRequestedIssuers(credential.Credential) && FirstCertificateSuite12(hello, credential.Credential) is { } suite)
				{
					// Credentials that name the server rank first, so an unnamed one comes up only when no named one has a suite.
					if (!credential.Named && !Settings.AllowUnrecognizedServerName)
					{
						failure = UnrecognizedServerName();
						return null;
					}

					failure = null;
					return new ServerCredentialChoice(type, credential, SignatureSchemes.Select(OfferedSignatureSchemes(hello), credential.Credential.Key, Versions.V12) ?? throw new InvalidOperationException(), suite);
				}
			}

			failure = AlertException.HandshakeFailure(type is TlsCertificateType.X509 ? NoCertificateSuite12(hello) : "No common cipher suite.");
			return null;
		}

		/// <summary>The 1.2 suite: <paramref name="certificateSuite" />, unless a usable PSK suite precedes it in the context's order.</summary>
		/// <remarks>The PSK identity comes only in the ClientKeyExchange (RFC 4279, Section 2), so only the suite order can decide.</remarks>
		private CipherSuiteInfo? SelectSuite12(ClientHello hello, CipherSuiteInfo? certificateSuite)
		{
			foreach (CipherSuiteInfo candidate in Settings.CipherSuites)
			{
				if (candidate == certificateSuite)
				{
					return candidate;
				}

				if (candidate is { Protocol: Versions.V12, UsesCertificate: false } && hello.CipherSuites.Contains((ushort)candidate.Id) && CanNegotiate12(candidate, hello, null))
				{
					return candidate;
				}
			}

			return null;
		}

		/// <summary>Why no certificate suite goes to a client that offered one, for the alert message.</summary>
		private string NoCertificateSuite12(ClientHello hello)
		{
			LocalIdentity[] allowed = Array.FindAll(Settings.Identities, identity => identity.MatchesRequestedIssuers(ClientCertificateAuthorities));
			if (allowed.Length is 0)
			{
				return NoMatchingIssuer;
			}

			if (Array.TrueForAll(allowed, identity => !ListsCurveOf(hello, identity.Key)))
			{
				return "The client lists the curve of none of the certificates (RFC 8422, Section 5.3).";
			}

			List<ushort> schemes = OfferedCertificateSignatureSchemes(hello);
			return Array.TrueForAll(allowed, identity => !identity.IsChainSignedWith(schemes, Versions.V12))
				? "Every certificate chain has a certificate signed with an algorithm that the client does not list (RFC 5246, Section 7.4.2)."
				: "No common cipher suite.";
		}

		private CipherSuiteInfo? FirstCertificateSuite12(ClientHello hello, ServerCredential credential)
		{
			foreach (CipherSuiteInfo candidate in Settings.CipherSuites)
			{
				if (candidate is { Protocol: Versions.V12, UsesCertificate: true } && hello.CipherSuites.Contains((ushort)candidate.Id) && CanNegotiate12(candidate, hello, credential))
				{
					return candidate;
				}
			}

			return null;
		}

		/// <summary>
		/// Whether the handshake can complete with <paramref name="suite" />, given what the client supports (RFC 8422, Sections 5.1 and 5.3; RFC 5246, Section 7.4.2).
		/// <paramref name="credential" /> is the credential that would authenticate a certificate suite, or null when none would.
		/// </summary>
		//= 5246-7.4.1.4.1-4 5246-7.4.2-2 5246-7.4.2-8 5246-7.4.2-12 5246-7.4.2-13 5246-7.4.2-15 5246-7.4.3-3 8422-2.1-1 8422-4-3 8422-5.1-4
		//= 8422-5.1-5 8422-5.1-6 8422-5.3-2 8422-5.3-3 8422-5.3-4 9325-4.2.1-2 9846-4.3.3-4 9846-4.3.3-18
		private bool CanNegotiate12(CipherSuiteInfo suite, ClientHello hello, ServerCredential? credential)
		{
			if (suite.KeyExchange is not KeyExchangeKind.Psk && SelectGroup12(hello) is null)
			{
				return false;
			}

			if (!suite.UsesCertificate)
			{
				return Settings.HasPsk;
			}

			// A raw public key has no chain whose signatures the client must take.
			return credential is { } candidate && candidate.Key.Authenticates(suite.KeyExchange)
				&& ListsCurveOf(hello, candidate.Key)
				&& SignatureSchemes.Select(OfferedSignatureSchemes(hello), candidate.Key, Versions.V12) is not null
				&& candidate.Identity?.IsChainSignedWith(OfferedCertificateSignatureSchemes(hello), Versions.V12) is not false;
		}

		/// <summary>Whether the client lists an ECDSA key's curve in supported_groups or omits the extension (RFC 8422, Section 5.3).</summary>
		//= 8422-4-C1
		private static bool ListsCurveOf(ClientHello hello, CertificateKey key)
		{
			return key.Curve is not { } curve || hello.FindExtension(ExtensionType.SupportedGroups) is not { } groups || ExtensionCodec.ParseUInt16List(groups).Contains((ushort)curve);
		}

		//= 5246-7.4.1.4.1-4 5246-7.4.1.4.1-7 8701-3.2-2 8701-3.2-3
		private static List<ushort> OfferedSignatureSchemes(ClientHello hello)
		{
			return hello.FindExtension(ExtensionType.SignatureAlgorithms) is { } algorithms ? ExtensionCodec.ParseUInt16List(algorithms) : [];
		}

		/// <summary>signature_algorithms_cert, which TLS 1.2 also honors (RFC 9846, Section 4.3.3), or else signature_algorithms (RFC 5246, Section 7.4.2).</summary>
		//= 5246-7.4.2-13 8701-3.2-2 8701-3.2-3 9846-4.3.3-4
		private static List<ushort> OfferedCertificateSignatureSchemes(ClientHello hello)
		{
			return hello.FindExtension(ExtensionType.SignatureAlgorithmsCert) is { } algorithms ? ExtensionCodec.ParseUInt16List(algorithms) : OfferedSignatureSchemes(hello);
		}

		/// <summary>The first ECDHE group in the server's list that the client supports; a client without supported_groups is assumed to support secp256r1.</summary>
		/// <remarks>None when ec_point_formats omits the uncompressed format, the only one this server sends (RFC 8422, Section 5.1).</remarks>
		//= 8422-4-2 8422-4-3 8422-4-C1 8422-5.1-4 8422-5.1-5 8422-5.1-6 8701-3.2-2 8701-3.2-3
		private TlsKeyExchangeGroup? SelectGroup12(ClientHello hello)
		{
			if (hello.FindExtension(ExtensionType.EcPointFormats) is { } formats && !ExtensionCodec.ParseByteList(formats).Contains((byte)0))
			{
				return null;
			}

			List<ushort> offered = hello.FindExtension(ExtensionType.SupportedGroups) is { } groups ? ExtensionCodec.ParseUInt16List(groups) : [(ushort)TlsKeyExchangeGroup.Secp256r1];
			foreach (TlsKeyExchangeGroup group in Settings.KeyExchangeGroups)
			{
				if (KeyShare.IsEcdhe((ushort)group) && offered.Contains((ushort)group))
				{
					return group;
				}
			}

			return null;
		}

		/// <summary>Selects ALPN and DTLS-SRTP from the client's offer in server preference order.</summary>
		//= 5246-7.4.1.4-1 5764-4.1-1 5764-4.1.1-2 5764-4.1.1-3 5764-4.1.1-4 5764-4.1.1-5 5764-4.1.1-6 5764-4.1.3-5 6066-1.1-4 6066-3-10
		//= 6066-3-11 6066-3-15 6066-4-3 7301-3.1-5 7301-3.1-7 7301-3.2-1 7301-3.2-2 7301-3.2-3 7301-3.2-4 7714-1-3 8449-4-8 8701-3.2-2
		//= 8701-3.2-3 9325-3.8-1 9325-3.8-2 9846-4.3-5 9846-4.3.6-2 9846-4.3.9-6 9846-4.5.1.1-3 9846-9.2-7
		private void AddNegotiatedExtensions(ClientHello hello, List<Extension> extensions)
		{
			if (Settings.ApplicationProtocols.Length is not 0 && hello.FindExtension(ExtensionType.ApplicationLayerProtocolNegotiation) is { } alpn)
			{
				List<SslApplicationProtocol> offered = ExtensionCodec.ParseApplicationProtocols(alpn);
				SslApplicationProtocol? selected = null;
				foreach (SslApplicationProtocol protocol in Settings.ApplicationProtocols)
				{
					if (offered.Contains(protocol))
					{
						selected = protocol;
						break;
					}
				}

				// RFC 7301, Section 3.2.
				_context.ApplicationProtocol = selected ?? throw new AlertException(TlsAlertDescription.NoApplicationProtocol, "No common application protocol.");
				extensions.Add(new Extension(ExtensionType.ApplicationLayerProtocolNegotiation, ExtensionCodec.WriteApplicationProtocols([_context.ApplicationProtocol])));
			}

			if (Settings.SrtpProfiles.Length is not 0 && hello.FindExtension(ExtensionType.UseSrtp) is { } srtp)
			{
				// The server uses no MKI and answers with an empty one, whatever the client offered (RFC 5764, Section 4.1.3).
				(List<ushort> offered, _) = ExtensionCodec.ParseUseSrtp(srtp);
				foreach (DtlsSrtpProfile profile in Settings.SrtpProfiles)
				{
					if (offered.Contains((ushort)profile))
					{
						_context.SrtpProfile = profile;
						extensions.Add(new Extension(ExtensionType.UseSrtp, ExtensionCodec.WriteUseSrtp([(ushort)profile])));
						break;
					}
				}
			}

			// RFC 5764, Section 4.1.1: without a shared profile, the server SHOULD send an alert if falling back to plain DTLS is not acceptable.
			if (Settings.SrtpRequired && Extension.Find(extensions, ExtensionType.UseSrtp) is null)
			{
				throw AlertException.HandshakeFailure("No common SRTP protection profile.");
			}

			// RFC 6066, Section 3: a handshake that used the name acknowledges it, and a resumption does not, whatever it used.
			if (_serverNameUsed && _context.TargetHostName is not null && !_context.Resumed)
			{
				extensions.Add(new Extension(ExtensionType.ServerName, []));
			}

			_session._recordSizeLimits.Answer(hello, extensions);
		}

		/// <summary>Answers connection_id, and rrc when also offered and allowed, unless the version refuses connection IDs (RFC 9146, Section 8).</summary>
		/// <remarks>
		/// <paramref name="settings" /> is the context whose AllowReturnRoutabilityCheck decides.
		/// For DTLS 1.3 it is the routing context, so that the cleartext ServerHello does not reveal a context selected behind ECH.
		/// </remarks>
		//= 5246-7.4.1.4-1 9146-8-1 9846-4.2.3-10 9846-4.3-5 9847-D3 9853-3-2 9853-9-2
		private void AddConnectionIdExtension(ClientHello hello, List<Extension> extensions, ContextSettings settings)
		{
			if (_session._connectionIds.MayAnswer(_session._protocol) && hello.FindExtension(ExtensionType.ConnectionId) is { } offer)
			{
				_session._connectionIds.Accept(offer);
				extensions.Add(new Extension(ExtensionType.ConnectionId, _session._connectionIds.Extension));
				// RFC 9853, Section 3: never without connection_id.
				if (settings.ReturnRoutabilityCheck && hello.FindExtension(ExtensionType.ReturnRoutabilityCheck) is { Length: 0 })
				{
					_session._returnRoutability.IsNegotiated = true;
					extensions.Add(new Extension(ExtensionType.ReturnRoutabilityCheck, []));
				}
			}
		}

		//= 4279-2-2 5077-3.3-1 5077-3.3-2 5077-3.3-3 5246-7.3-2 5246-7.4-1 5246-7.4.6-2 5246-7.4.8-1 5246-7.4.8-2 5246-7.4.9-1 6347-4.2.4-1
		//= 6347-4.2.5-1 7748-6.1-2 7925-4.2-2 8422-5.10-2 8422-5.11-1 8701-4.1-7 9147-5-2 9155-5-2 9846-7.1-1 9963-3-4 10015-2-6
		private void HandleClientFlight12(HandshakeMessage message)
		{
			// Each message is checked whole before anything changes.
			switch (message.Type)
			{
				case HandshakeType.Certificate:
					HandshakeContext.PeerCredential? credential = ReadClientCertificate12(message.Body);
					_clientCertificateReceived = true;
					if (credential is { } sent)
					{
						_context.TakePeerCredential(sent);
					}

					break;
				case HandshakeType.ClientKeyExchange when _context.Suite.KeyExchange is KeyExchangeKind.Psk:
					_context.PskIdentity = KeyExchangeMessages.ParsePskIdentity(message.Body);
					_clientKeyExchangeReceived = true;
					_context.Transcript.Add(message);
					_session.Suspend(TlsEngineStatus.NeedsPreSharedKey, DerivePskOnlyKeys12);
					return;
				case HandshakeType.ClientKeyExchange:
					(byte[] identity, byte[] sharedSecret) = ReadClientKeyExchange12(message.Body);
					// The shared secret is all that derives from the private key.
					_context.DisposeKeyShares();
					_clientKeyExchangeReceived = true;
					_context.Transcript.Add(message);
					if (_context.Suite.UsesPsk)
					{
						_context.PskIdentity = identity;
						_context.HoldSharedSecret12(sharedSecret);
						_session.Suspend(TlsEngineStatus.NeedsPreSharedKey, DerivePskKeys12);
					}
					else
					{
						_session.InstallKeys(_context.DeriveKeys12(sharedSecret));
					}

					return;
				case HandshakeType.CertificateVerify:
					VerifyCertificateVerify12(message.Body);
					_clientCertificateVerified = true;
					_context.Transcript.Add(message);
					_session.Suspend(TlsEngineStatus.NeedsCertificateValidation);
					return;
				case HandshakeType.Finished:
					_context.AcceptFinished(_context.VerifyData12(client: true), message);
					// The last flight of a full handshake is resent only when the client repeats its own (RFC 6347, Section 4.2.4).
					OutgoingFlight flight = new(FlightCategory.Handshake) { ArmsTimer = false };
					if (_ticketPromised)
					{
						_session.AddMessage(flight, HandshakeType.NewSessionTicket, _session._tickets.NewSessionTicket12(), 0);
					}

					flight.AddChangeCipherSpec(0);
					_session.AddMessage(flight, HandshakeType.Finished, _context.VerifyData12(client: false), 1);
					_session.SendFlight(flight);
					// The session resumes once its handshake has completed (RFC 5246, Section 7.4.1.2).
					if (_sessionId.Length is not 0)
					{
						_session._tickets.KeepSession12(_sessionId);
					}

					Complete();
					return;
				default:
					throw new UnreachableException();
			}

			_context.Transcript.Add(message);
		}

		/// <summary>Reads the client's 1.2 Certificate; a required one that is missing fails with handshake_failure (RFC 5246, Section 7.4.6).</summary>
		/// <returns>The credential, whose key the caller takes or disposes; null when the client sent none.</returns>
		private HandshakeContext.PeerCredential? ReadClientCertificate12(ReadOnlySpan<byte> body)
		{
			List<byte[]> entries = _context.PeerCertificateType is TlsCertificateType.RawPublicKey ? CertificateTypeExtension.ParseRawPublicKey12(body) : CertificateMessage.Parse12(body);
			if (entries.Count is not 0)
			{
				return ReadClientCredential(entries);
			}

			return Settings.ClientCertificateRequired ? throw new AlertException(TlsAlertDescription.HandshakeFailure, "The client sent no certificate.") { IsAuthentication = true } : null;
		}

		/// <summary>Reads the client's 1.2 ECDHE ClientKeyExchange and derives the shared secret with the server's key share.</summary>
		/// <returns>The PSK identity, empty without a PSK, and the shared secret, which the caller takes or erases.</returns>
		private (byte[] Identity, byte[] SharedSecret) ReadClientKeyExchange12(ReadOnlySpan<byte> body)
		{
			(byte[] publicKey, byte[] identity) = KeyExchangeMessages.ParseClientKeyExchange(body, _context.Suite.UsesPsk);
			KeyShare share = _context.KeyShares is [{ } own] ? own : throw new InvalidOperationException();
			return (identity, share.DeriveSharedSecret(publicKey) ?? throw AlertException.IllegalParameter("Invalid client key share."));
		}

		/// <summary>Verifies the client's 1.2 CertificateVerify, which signs every handshake message before it with a scheme of the CertificateRequest.</summary>
		private void VerifyCertificateVerify12(ReadOnlySpan<byte> body)
		{
			_context.VerifyPeerSignature(SignedData.Parse(body), _context.Transcript.GetBytes(Versions.V12), _session._protocol, _requestedSignatureSchemes ?? throw new InvalidOperationException());
		}

		//= 5246-7.3-5 5246-7.4.9-1
		private void HandleResumedFinished12(HandshakeMessage message)
		{
			_context.AcceptFinished(_context.VerifyData12(client: true), message);
			Complete();
		}

		/// <param name="received">The ClientHello received (the ClientHelloOuter under ECH), whose random a cookie binds.</param>
		/// <param name="ech">The ClientHello the handshake goes on with.</param>
		/// <param name="retry">The cookie of a ClientHello that answers a HelloRetryRequest, holding what that HelloRetryRequest settled.</param>
		/// <param name="message">The handshake message of the ClientHello.</param>
		//= 8701-3.2-3 8879-3-1 9147-5.1-1 9147-5.1-6 9147-5.1-10 9147-5.1-12 9147-5.1-C1 9147-5.2-C1 9147-5.3-5 9147-11-1 9325-3.1.2-3
		//= 9846-2.1-1 9846-4.2.1-2 9846-4.2.1-3 9846-4.2.1-4 9846-4.2.4-9 9846-4.3.2-1 9846-4.3.6-1 9846-4.3.9-4 9846-4.3.9-8 9846-4.3.10-6
		//= 9846-5.1-6 9846-9.2-2 9846-9.2-17 9849-5-5
		private void HandleClientHello13(ClientHello received, EchOpening ech, (byte[] Cookie, ClientHelloVerifier.CookiePayload13 Payload)? retry, HandshakeMessage message)
		{
			if (retry is null && message.Sequence is not 0)
			{
				// This server includes a cookie in every HelloRetryRequest and requires the client to echo it (RFC 9147, Section 5.1).
				throw AlertException.IllegalParameter("The ClientHello that follows a HelloRetryRequest lacks its cookie.");
			}

			ClientHello hello = ech.Hello;
			byte[] body = ech.Body;
			ClientHelloVerifier.CheckFixedFields13(hello);
			ClientHelloVerifier.KeyExchangeOffer13 offer = ClientHelloVerifier.CheckExtensions13(hello);
			CipherSuiteInfo suite = ClientHelloVerifier.SelectSuite13(Settings, hello) ?? throw AlertException.HandshakeFailure("No common cipher suite.");
			// psk_ke: the PSK needs no key share.
			// A share the client sent anyway serves a certificate handshake if no PSK is accepted (RFC 9846, Section 4.3.11).
			bool pskOnly = ClientHelloVerifier.OffersPskOnly(Settings, offer);
			// The group goes with the suite, which a HelloRetryRequest fixed: a suite of RFC 8998 takes curveSM2 alone (Section 3.3.1.2).
			CipherSuiteInfo groupSuite = retry?.Payload.Suite ?? suite;
			(KeyShareEntry? share, TlsKeyExchangeGroup? retryGroup) = pskOnly ? (ClientHelloVerifier.FindShare13(Settings, offer, groupSuite), null) : ClientHelloVerifier.SelectGroup13(Settings, offer, groupSuite);
			if (retry is (var retryCookie, var cookiePayload))
			{
				(CipherSuiteInfo cookieSuite, TlsKeyExchangeGroup? cookieGroup, byte[] firstHelloHash, _) = cookiePayload;
				if (!hello.CipherSuites.Contains((ushort)cookieSuite.Id) || (share is null && !pskOnly) || (cookieGroup is { } group && share?.Group != (ushort)group))
				{
					throw AlertException.IllegalParameter("The ClientHello does not follow the HelloRetryRequest.");
				}

				// Rebuild the transcript the HelloRetryRequest started (RFC 9147, Section 5.1), its confirmation of ECH included.
				suite = cookieSuite;
				_context.Transcript.Clear();
				_context.Transcript.Add(HandshakeType.MessageHash, 0, firstHelloHash);
				_context.Transcript.Add(HandshakeType.ServerHello, 0, ClientHelloVerifier.BuildHelloRetryRequest(cookieSuite, cookieGroup, retryCookie, ech, firstHelloHash, Settings.IsStream ? hello.SessionId : null));
			}
			else if (Settings.CookieRequired || retryGroup is not null)
			{
				byte[] firstHelloHash = Transcript.HashMessage(suite.Hash, HandshakeType.ClientHello, body);
				byte[] payload = ClientHelloVerifier.CreateCookiePayload13(suite, retryGroup, firstHelloHash, ech.CookieState);
				byte[] cookie = CreateCookie(payload, received.Random);
				_helloRetryEch = ech.Outcome is EchOutcome.Accepted ? ech.CookieState : null;
				SendStatelessRetry(HandshakeType.ServerHello, message.Sequence, ClientHelloVerifier.BuildHelloRetryRequest(suite, retryGroup, cookie, ech, firstHelloHash, Settings.IsStream ? hello.SessionId : null));
				return;
			}
			else
			{
				_context.Transcript.Clear();
			}

			AcceptClientHello(message);
			_session._protocol = Versions.V13;
			// Every later client handshake message is protected, in epoch 2 or later (RFC 9147, Section 6.1).
			_session._reassembler.RaiseMinimumEpoch(2);
			_session._clientAuthentication.IsOffered = hello.FindExtension(ExtensionType.PostHandshakeAuth) is not null;
			_pskDheOffered = offer.PskDheKe;
			_clientCompressionAlgorithms = hello.FindExtension(ExtensionType.CompressCertificate) is { } compression ? CompressedCertificateMessage.ParseAlgorithms(compression) : null;
			KeyShareEntry? clientShare = share ?? (pskOnly ? null : throw AlertException.HandshakeFailure("No usable key share."));
			ContinueWithPsk13(hello, body, message, suite, clientShare, pskOnly, suiteFixed: retry is not null);
		}

		/// <summary>Resumes from a ticket or takes an external PSK when the client offers one that this server accepts, then continues the handshake.</summary>
		/// <remarks>
		/// <paramref name="body" /> is the ClientHello, whose binders the PSK checks, as the transcript takes it: the ClientHelloInner when ECH is accepted.
		/// <paramref name="suiteFixed" /> is true when a HelloRetryRequest already fixed the suite.
		/// </remarks>
		//= 7925-4.2-2 9257-6-8 9257-6-9 9257-6.1.2-1 9325-3.4-8 9846-2.2-2 9846-4.2.1-2 9846-4.3.8-20 9846-4.3.9-4 9846-4.3.9-7
		//= 9846-4.3.11-2 9846-4.3.11-3 9846-4.3.11-4 9846-4.3.11-6 9846-4.3.11-7 9846-4.3.11-9 9846-4.3.11-11 9846-4.3.11-12 9846-6.2-8
		private void ContinueWithPsk13(ClientHello hello, byte[] body, HandshakeMessage message, CipherSuiteInfo suite, KeyShareEntry? clientShare, bool pskOnly, bool suiteFixed)
		{
			if (hello.FindExtension(ExtensionType.PreSharedKey) is not null && (_pskDheOffered || pskOnly))
			{
				(List<PskIdentity> identities, List<byte[]> binders, int bindersSize) = ExtensionCodec.ParseClientPreSharedKey(hello.Extensions[^1].Data);
				// Each considered identity costs one decryption per ClientHello; the NeedsConfiguration below does not repeat it.
				OfferedTickets tickets = _offeredTickets ??= OpenOfferedTickets([.. identities.Take(MaxConsideredPsks).Select(static identity => identity.Identity)]);
				if (_pskDheOffered && Settings.RoutesByServerName && Array.Exists(tickets.Suites, ticketSuite => ticketSuite is not null && IsRoutedSuite(ticketSuite)))
				{
					// The resumption follows the context for the server name, as the handshake that issued the ticket did (RFC 6066, Section 3).
					_serverNameUsed = true;
					_session.Suspend(TlsEngineStatus.NeedsConfiguration, () => ContinueWithPsk13(hello, body, message, suite, clientShare, pskOnly, suiteFixed));
					return;
				}

				// Tickets resume with ECDHE only (RFC 9325, Section 3.4).
				// After that decision the other tickets' secrets are erased; only which identities are tickets still counts.
				bool resumed = _pskDheOffered && TryResume13(hello, body, tickets, binders, bindersSize, ref suite, suiteFixed);
				tickets.Erase();
				if (resumed)
				{
					_context.NegotiatedSuite = suite;
					_context.Transcript.Add(message.Type, message.Sequence, body);
					ContinueClientHello13(hello, clientShare);
					return;
				}

				if (Settings.HasPsk && (Settings.UsesPskImporter || suite.Hash is HashKind.Sha256))
				{
					_context.NegotiatedSuite = suite;
					ResolveExternalPsk13(new ExternalPskOffer(hello, body, message, suite, clientShare, pskOnly, identities, tickets.Suites, binders, bindersSize), 0);
					return;
				}
			}

			_context.NegotiatedSuite = suite;
			_context.Transcript.Add(message.Type, message.Sequence, body);
			ContinueClientHello13(hello, clientShare);
		}

		/// <summary>
		/// Asks at NeedsPreSharedKey for the key of the next external identity from <paramref name="start" /> on (<see cref="TakeExternalPsk13" />).
		/// When none is left, the handshake falls back to no PSK where it can (RFC 9846, Section 4.3.11), and otherwise fails as for an unknown identity if the client offered an external one.
		/// </summary>
		/// <remarks>With the importer, only identities imported for this handshake count (RFC 9258, Section 5.2); the others never reach the resolver.</remarks>
		//= 9846-4.3.11-6 9846-4.3.11-7 9846-6.2-8
		private void ResolveExternalPsk13(ExternalPskOffer offer, int start)
		{
			(int index, byte[] externalIdentity) = FindExternalPsk(offer.Identities, offer.TicketSuites, offer.Suite, start);
			if (index >= 0)
			{
				_context.PskIdentity = externalIdentity;
				_session.Suspend(TlsEngineStatus.NeedsPreSharedKey, () => TakeExternalPsk13(offer, index));
				return;
			}

			if (!CanFallBackFromPsk(offer.ClientShare) && Array.Exists(offer.TicketSuites, static ticketSuite => ticketSuite is null))
			{
				throw UnknownPskIdentity();
			}

			// The client never proved it holds the key of the identity last asked about, and an application that identifies clients by PskIdentity would trust it.
			_context.PskIdentity = [];
			_context.Transcript.Add(offer.Message.Type, offer.Message.Sequence, offer.Body);
			ContinueClientHello13(offer.Hello, offer.ClientShare);
		}

		/// <summary>
		/// Takes the answer to NeedsPreSharedKey for the identity at <paramref name="index" />.
		/// A known key selects the PSK, and an invalid binder aborts the handshake; an unknown identity is skipped for the next one (RFC 9846, Section 4.3.11).
		/// </summary>
		//= 9257-6-9 9846-4.3.11-6 9846-4.3.11-9 9846-4.3.11-10 9846-4.3.11-11 9846-4.3.11-12
		private void TakeExternalPsk13(ExternalPskOffer offer, int index)
		{
			if (_pskKey is null)
			{
				ResolveExternalPsk13(offer, index + 1);
				return;
			}

			PskKind kind = PskKind.External;
			if (Settings.UsesPskImporter)
			{
				// The key resolved is the main PSK, which goes as soon as the imported one exists (RFC 9257, Section 6).
				byte[] external = _pskKey;
				_pskKey = PskImporter.Import(external, offer.Identities[index].Identity, offer.Suite.Hash, Settings.IsStream);
				CryptographicOperations.ZeroMemory(external);
				kind = PskKind.Imported;
			}

			VerifyBinder(offer.Body, offer.BindersSize, offer.Binders[index], _pskKey, offer.Suite.Hash, kind);
			_context.PskAccepted = true;
			_selectedPsk = (ushort)index;
			_context.Transcript.Add(offer.Message.Type, offer.Message.Sequence, offer.Body);
			ContinueClientHello13(offer.Hello, offer.PskOnly ? null : offer.ClientShare);
		}

		/// <summary>
		/// The best-ranked 1.3 credential of <paramref name="type" /> that may go to the client and signs with a scheme it lists, ECDSA only on its own curve (RFC 9846, Section 4.3.3).
		/// Without AllowUnrecognizedServerName, an X.509 credential must name the server name.
		/// </summary>
		/// <remarks>
		/// An RFC 8998 suite needs an SM2 credential and sm2sig_sm3 (RFC 8998, Sections 3.3.3 and 3.3.4).
		/// <paramref name="failure" /> receives null on success; otherwise unrecognized_name, missing_extension or handshake_failure.
		/// </remarks>
		//= 9846-4.5.1.2-2 9846-4.5.2-4
		private ServerCredentialChoice? SelectServerCredential13(ClientHello hello, TlsCertificateType type, out AlertException? failure)
		{
			List<RankedCredential> credentials = RankServerCredentials(hello, type, dtls13: true);
			if (!Settings.AllowUnrecognizedServerName)
			{
				_ = credentials.RemoveAll(static credential => !credential.Named);
				if (credentials.Count is 0)
				{
					failure = UnrecognizedServerName();
					return null;
				}
			}

			if (hello.FindExtension(ExtensionType.SignatureAlgorithms) is not { } algorithms)
			{
				failure = AlertException.MissingExtension("The ClientHello lacks signature_algorithms.");
				return null;
			}

			_ = credentials.RemoveAll(credential => !MatchesRequestedIssuers(credential.Credential));
			if (credentials.Count is 0)
			{
				failure = AlertException.HandshakeFailure(NoMatchingIssuer);
				return null;
			}

			//= 8998-3.3.3-1 8998-3.3.3-2 8998-3.3.4-1
			if (_context.Suite.IsShangMi)
			{
				_ = credentials.RemoveAll(static credential => credential.Credential.Identity is { } identity ? !identity.FitsShangMi : credential.Credential.Key.Type is not CertificateKeyType.Sm2);
				if (credentials.Count is 0)
				{
					failure = AlertException.HandshakeFailure("The server has no SM2 certificate signed with SM2 and SM3 for the negotiated cipher suite.");
					return null;
				}
			}

			List<ushort> offered = ExtensionCodec.ParseUInt16List(algorithms);
			foreach (RankedCredential credential in credentials)
			{
				if (SignatureSchemes.Select(offered, credential.Credential.Key, Versions.V13) is { } scheme)
				{
					failure = null;
					return new ServerCredentialChoice(type, credential, scheme, null);
				}
			}

			failure = AlertException.HandshakeFailure(credentials.Count is 1 ? "The client does not accept the certificate's signature scheme." : "The client accepts the signature scheme of none of the server's credentials.");
			return null;
		}

		/// <summary>Goes on with <paramref name="hello" /> and <paramref name="clientShare" />, the client's key share, or null for psk_ke.</summary>
		//= 6066-3-9 7250-4.2-1 7250-4.2-5 7301-3.1-6 7301-3.2-2 7748-6.1-2 8701-3.2-2 8701-3.2-3 8701-4.1-1 8701-4.1-3 8879-4-1
		//= 9147-4.2.1-3 9147-5-1 9147-5.8.1-3 9147-5.8.1-4 9155-3-1 9846-2-1 9846-2.1-1 9846-4-1 9846-4.2.1-1 9846-4.2.1-4 9846-4.2.3-4
		//= 9846-4.2.3-5 9846-4.2.3-10 9846-4.2.3-11 9846-4.2.4-12 9846-4.3-5 9846-4.3.1-13 9846-4.3.3-3 9846-4.3.3-16 9846-4.3.4-3
		//= 9846-4.3.6-2 9846-4.3.7-5 9846-4.3.7-6 9846-4.3.8-18 9846-4.3.8-19 9846-4.3.8-20 9846-4.3.8.2-1 9846-4.3.9-6 9846-4.3.9-7
		//= 9846-4.3.9-8 9846-4.3.10-11 9846-4.3.11-7 9846-4.4.1-1 9846-4.4.2-1 9846-4.4.2-2 9846-4.4.2-4 9846-4.4.2-6 9846-4.4.2-8
		//= 9846-4.4.2-10 9846-4.5.1-1 9846-4.5.1-5 9846-4.5.1-16 9846-4.5.1.2-2 9846-4.5.1.2-11 9846-4.5.2-1 9846-4.5.2-3 9846-4.5.2-4
		//= 9846-4.5.3-4 9846-7.1-1 9846-7.4.2-3 9846-9.2-3 9846-9.2-4 9846-9.2-6 9846-9.2-9 9846-9.2-10 9846-9.2-12 9846-9.2-13 9846-C.1-1
		//= 9846-F.1-1 9849-5-3 9849-7.1-8 9849-7.1.1-4 9849-7.2-1 9954-2-3 9963-3-3 9963-3-4 10024-4.2-1
		private void ContinueClientHello13(ClientHello hello, KeyShareEntry? clientShare)
		{
			if (!_context.PskAccepted && clientShare is null)
			{
				// psk_ke brings no key exchange, and without an accepted PSK the handshake needs (EC)DHE (RFC 9846, Section 4.2.1).
				throw AlertException.HandshakeFailure("The client offered its PSKs only with psk_ke, and none was accepted.");
			}

			TlsCertificateType[] types = [];
			bool typeAnswered = false;
			if (!_context.PskAccepted)
			{
				types = OfferedServerCertificateTypes(hello, out typeAnswered);
				if (types.Length is 0)
				{
					throw NoCommonServerCertificateType(hello);
				}

				if (Settings.RoutesByServerName)
				{
					_serverNameUsed = true;
					_session.Suspend(TlsEngineStatus.NeedsConfiguration, () => ContinueClientHello13(hello, clientShare));
					return;
				}
			}
			else if (_context.Resumed)
			{
				// Only answers server_certificate_type; a resumption goes on even when no type has a credential.
				AnswerServerCertificateTypeOfResumption(hello, Versions.V13);
			}

			// The routing context negotiated the suite and group before a context was selected by server name, which must allow them too.
			if (!Settings.CipherSuites.Contains(_context.Suite) || (clientShare?.Group is { } group && !Settings.KeyExchangeGroups.Contains((TlsKeyExchangeGroup)group)))
			{
				throw AlertException.HandshakeFailure("The configuration for the server name does not allow the negotiated cipher suite or group.");
			}

			CertificateKey? key = null;
			SignatureScheme scheme = default;
			if (!_context.PskAccepted)
			{
				ServerCredentialChoice choice = SelectServerCredential(hello, types, Versions.V13, out AlertException? failure) ?? throw failure ?? NoCommonServerCertificateType(hello);
				key = UseServerCredential(choice, typeAnswered);
				scheme = choice.Scheme;
				_ocspResponse = StapledOcspResponse(hello);
				_clientCertificateExpected = Settings.ClientCertificateRequested;
				if (_clientCertificateExpected)
				{
					SelectClientCertificateType(hello);
				}
			}

			// Negotiated before the handshake keys exist, so that no_application_protocol goes out unprotected, which the client can still read.
			List<Extension> encrypted = [];
			AddNegotiatedExtensions(hello, encrypted);
			AddCertificateTypeAnswers(encrypted);
			// RFC 9846, Section 4.3.7: a server that prefers a group other than the client's key share SHOULD send its supported_groups.
			TlsKeyExchangeGroup[] groups = _session.RoutingSettings.KeyExchangeGroups;
			if (clientShare is { } share && share.Group != (ushort)groups[0])
			{
				encrypted.Add(new Extension(ExtensionType.SupportedGroups, ExtensionCodec.WriteUInt16List(groups.Select(static group => (ushort)group))));
			}

			// A server that rejects ECH sends retry configs (RFC 9849, Section 7.1).
			// They go last, so that as many fit as the other extensions leave room for.
			if (_echOutcome is EchOutcome.Rejected && RetryConfigs(ushort.MaxValue - Extension.GetListSize(encrypted) - Extension.HeaderSize) is { } retryConfigs)
			{
				encrypted.Add(new Extension(ExtensionType.EncryptedClientHello, retryConfigs));
			}

			_context.ServerRandom = RandomNumberGenerator.GetBytes(ClientHello.RandomLength);
			byte[] sharedSecret = [];
			List<Extension> extensions = [new(ExtensionType.SupportedVersions, ExtensionCodec.WriteUInt16(ProtocolVersion.Version13(Settings.IsStream)))];
			// Before the key exchange, so that a refused connection ID leaves no shared secret behind.
			// The ServerHello goes in the clear, so it follows the context that negotiated the suite and group, not the one the server name selected.
			AddConnectionIdExtension(hello, extensions, _session.RoutingSettings);
			if (clientShare is { } entry)
			{
				(byte[] keyExchange, sharedSecret) = KeyShare.Respond((TlsKeyExchangeGroup)entry.Group, entry.KeyExchange.Span) ?? throw AlertException.IllegalParameter("Invalid client key share.");
				_context.KeyExchangeGroup = (TlsKeyExchangeGroup)entry.Group;
				extensions.Add(new Extension(ExtensionType.KeyShare, ExtensionCodec.WriteServerKeyShare(new KeyShareEntry(entry.Group, keyExchange))));
			}

			if (_context.PskAccepted)
			{
				extensions.Add(new Extension(ExtensionType.PreSharedKey, ExtensionCodec.WriteUInt16(_selectedPsk)));
			}

			// ServerHello is unprotected and unpadded even when ECH padding applies to the protected flight (RFC 9849, Section 6.1.3).
			// A flight with a certificate is also spread over as many datagrams, or TLS bytes, as the ECH context asks.
			// ServerHello identifies the selected PSK in cleartext, so a PSK flight is not spread.
			OutgoingFlight flight = new(FlightCategory.Handshake)
			{
				Padded = PadsSensitiveFlights,
				PaddedDatagrams = PadsSensitiveFlights && key is not null ? _session.RoutingSettings.EchPaddedDatagrams ?? 0 : 0,
				PaddedLength = PadsSensitiveFlights && key is not null ? _session.RoutingSettings.EchPaddedFlightLength ?? 0 : 0
			};
			// A TLS server echoes legacy_session_id (RFC 9846, Section 4.2.3), which a DTLS 1.3 server leaves empty (RFC 9147, Section 5).
			byte[] serverHello = new ServerHello { LegacyVersion = ProtocolVersion.Version12(Settings.IsStream), Random = _context.ServerRandom, SessionId = Settings.IsStream ? hello.SessionId : [], CipherSuite = (ushort)_context.Suite.Id, Extensions = extensions }.Encode();
			if (_echOutcome.Confirms)
			{
				// The last eight bytes of the random confirm ECH, computed with them zeroed over the ClientHelloInner transcript through ServerHello (RFC 9849, Section 7.2).
				byte[] confirmation = EncryptedClientHello.ServerHelloConfirmation(_context.Suite.Hash, _context.ClientRandom, _context.Transcript, EncryptedClientHello.ZeroServerHelloConfirmation(serverHello));
				EncryptedClientHello.WriteServerHelloConfirmation(serverHello, confirmation);
				confirmation.CopyTo(_context.ServerRandom, ClientHello.RandomLength - EchClientHello.ConfirmationLength);
			}

			_session.AddMessage(flight, HandshakeType.ServerHello, serverHello, 0);
			_session.InstallKeys(_context.DeriveHandshakeKeys13(sharedSecret, _context.PskAccepted ? _pskKey : null));
			// Before reading ServerHello, a client can still send a cleartext alert (RFC 9846, Appendix A.1).
			// A TLS server reads them until the client protects its records, as DTLS does in epoch 0.
			_session._stream?.AcceptPlaintextAlerts();
			// The early secret is all that derives from the PSK, so the PSK is erased now (RFC 9846, Section 7.1).
			HandshakeContext.Zero(ref _pskKey);
			BufferWriter writer = new(64);
			Extension.WriteList(writer, encrypted);
			_session.AddMessage(flight, HandshakeType.EncryptedExtensions, writer.ToArray(), 2);
			if (key is not null)
			{
				if (_clientCertificateExpected)
				{
					CertificateRequestMessage request = Settings.CertificateRequest13([], _context.Suite.IsShangMi, Grease);
					_requestedSignatureSchemes = request.SignatureSchemes;
					_session.AddMessage(flight, HandshakeType.CertificateRequest, request.Encode13(), 2);
				}

				_session.AddCertificate13(flight, CertificateMessage.Encode13([], ServerCertificateEntries(), _ocspResponse), _clientCompressionAlgorithms, 2);
				_session.AddMessage(flight, HandshakeType.CertificateVerify, HandshakeContext.Sign(key, scheme, fallback: null, _context.CertificateVerifyContent13(server: true)).Encode(), 2);
				_context.LocalCertificateSent = true;
			}

			_session.AddMessage(flight, HandshakeType.Finished, _context.Finished13(_context.ServerHandshakeSecret), 2);
			_context.DeriveApplicationSecrets13();
			_session.InstallWriteKeys(_context.CreateKeys13(3, _context.ServerApplicationSecret));
			// TLS activates the client application read keys after Finished, while DTLS uses the staged keys to recognize and discard records that arrive earlier.
			_session.StageReadKeys(_context.CreateKeys13(3, _context.ClientApplicationSecret));
			_session.SendFlight(flight);
			_session.ReleaseHandshakeWriteKeys();
			_state = ServerState.Wait13ClientFlight;
		}

		/// <summary>The retry configs of a rejected ECH (RFC 9849, Section 7.1); null when there are none.</summary>
		/// <remarks>
		/// RFC 9849, Section 7.1 asks for up-to-date keys: the current ring's configs, not the handshake's snapshot, whose keys an update may have dropped.
		/// A key that an update adds waits until the cookie period's set holds it (<see cref="EchKeySnapshot.RetryConfigsWithin" />), as a second rejection ends the client's retries (RFC 9849, Section 6.1.6).
		/// An empty key ring supplies no retry configs.
		/// </remarks>
		/// <param name="room">The bytes that EncryptedExtensions leaves for the ECHConfigList, filled with retry configs in the set's order.</param>
		/// <exception cref="AlertException">internal_error: the ring was disposed; the handshake fails rather than go on without ECH.</exception>
		//= 9849-7.1-8 9849-7.1.1-4
		private byte[]? RetryConfigs(int room)
		{
			ContextSettings routing = _session.RoutingSettings;
			EchKeySnapshot current = routing.CurrentEchKeys;
			EchKeySnapshot decrypting = routing.EchKeysForFirstHello();
			return current.IsDisposed || decrypting.IsDisposed ? throw AlertException.InternalError("The ring of the server's ECH keys was disposed.") : current.RetryConfigsWithin(room, decrypting);
		}

		//= 8701-4.1-6 8701-4.1-7 8879-5-1 9147-4.2.1-3 9147-5.7-C1 9147-5.8.1-3 9147-5.8.1-4 9147-9-10 9846-4-2 9846-4.2.2-3 9846-4.3.9-5
		//= 9846-4.5.1.3-2 9846-4.5.2-8 9846-4.5.3-1 9846-4.5.3-3 9846-4.7.1-1 9846-4.7.1-11 9846-4.7.3-1 9846-C.4-3 9963-3-3 9963-3-4
		private void HandleClientFlight13(HandshakeMessage message)
		{
			switch (message.Type)
			{
				case HandshakeType.Certificate or HandshakeType.CompressedCertificate:
					(byte[] context, List<byte[]> chain, _) = CertificateMessage.Parse13(_session.ReadCertificate13(message));
					if (context.Length is not 0)
					{
						throw AlertException.IllegalParameter("Unexpected certificate_request_context.");
					}

					_clientCertificateReceived = true;
					if (chain.Count is not 0)
					{
						_context.TakePeerCredential(ReadClientCredential(chain));
					}
					else if (Settings.ClientCertificateRequired)
					{
						// RFC 9846, Section 4.5.1.3: the server continues without client authentication or aborts with certificate_required.
						throw new AlertException(TlsAlertDescription.CertificateRequired, "The client sent no certificate.");
					}

					break;
				case HandshakeType.CertificateVerify:
					_context.VerifyPeerSignature(SignedData.Parse(message.Body), _context.CertificateVerifyContent13(server: false), _session._protocol, _requestedSignatureSchemes ?? throw new InvalidOperationException());
					_clientCertificateVerified = true;
					_context.Transcript.Add(message);
					_session.Suspend(TlsEngineStatus.NeedsCertificateValidation);
					return;
				case HandshakeType.Finished:
					_context.AcceptFinished(_context.Finished13(_context.ClientHandshakeSecret), message);
					// RFC 9846, Section 4.3.9: tickets go to clients that offer psk_dhe_ke, when the context resumes at all.
					// A session that an external PSK authenticated gets none, so that every resumption descends from a certificate handshake, and a post-handshake certificate (Section 4.4.2) never joins an external PSK (Appendix F.1).
					//= 9846-F.1-1
					_context.DeriveResumptionSecret13(_session.Tickets is not null && Settings.AllowsResumption && _pskDheOffered && !_context.AuthenticatedByExternalPsk);
					_session.InstallStagedReadKeys();
					Complete();
					// RFC 9147, Section 7.1: the client's final flight must be acknowledged.
					// The ACK goes out at once, ahead of the NewSessionTickets in their own flight.
					if (_session._acknowledgements.HasUnsent)
					{
						_session.SendAck();
					}

					_session._tickets.SendNewSessionTickets13();
					_session._connectionIds.RequestSpares();
					return;
				default:
					throw new UnreachableException();
			}

			_context.Transcript.Add(message);
		}

		/// <summary>Whether this session routes by server name and the 1.2 ticket was issued under the context selected then.</summary>
		private bool IsRoutedTicket(OfferedTickets ticket)
		{
			return Settings.RoutesByServerName && ticket.Suites[0] is { } suite && IsRoutedSuite(suite);
		}

		/// <summary>Whether a routing context holds the session that a 1.2 ClientHello offers by session ID, so the context for the server name resumes it.</summary>
		private bool IsRoutedSession(byte[] sessionId)
		{
			return Settings.RoutesByServerName && sessionId.Length is not 0 && (_storedState?.Suite ?? _session.Sessions?.FindSuite(sessionId)) is { } suite && IsRoutedSuite(suite);
		}

		/// <summary>Whether a routing context's session of <paramref name="suite" /> came from the context selected by name: all but a 1.2 external PSK session.</summary>
		private bool IsRoutedSuite(CipherSuiteInfo suite)
		{
			return !suite.UsesPsk || !Settings.HasPsk;
		}

		/// <summary>Takes the record that the session store keeps under the session ID; empty for none.</summary>
		//= 9325-3.4-1
		public void ResolveStoredSession(ReadOnlySpan<byte> record)
		{
			_storedState = record.IsEmpty ? null : _session.StoredSessions?.OpenStoredSession(_storedSessionId, record);
		}

		/// <summary>
		/// Opens the tickets a ClientHello offers: the first <see cref="MaxConsideredPsks" /> 1.3 identities, or the 1.2 ticket.
		/// Each costs one decryption, as the handshake keeps what it opened until it decides whether to resume.
		/// </summary>
		/// <remarks>An external identity may look like a ticket; it stays external unless it opens (RFC 9257, Section 6.1.2).</remarks>
		//= 5077-3.3-6 5077-3.4-4 9257-6.1.2-1 9846-4.3.11-6
		private OfferedTickets OpenOfferedTickets(byte[][] identities)
		{
			SessionTicketState?[] states = new SessionTicketState?[identities.Length];
			try
			{
				for (int index = 0; index < states.Length; ++index)
				{
					if (_session.Tickets?.Open(identities[index]) is { } state)
					{
						_session.ResumptionSecretTaken?.Invoke(state.Secret);
						states[index] = state;
					}
				}
			}
			catch
			{
				OfferedTickets.Erase(states);
				throw;
			}

			return new OfferedTickets(states);
		}

		/// <summary>The session of the 1.2 ticket, if it opened and fits this handshake; otherwise null, with its secret erased.</summary>
		private SessionTicketState? TakeFittingTicket12()
		{
			OfferedTickets tickets = _offeredTickets ?? throw new InvalidOperationException("The ticket was not opened.");
			SessionTicketState? state = tickets[0] is { } opened && Fits(opened, Versions.V12) ? tickets.Take(0) : null;
			tickets.Erase();
			return state;
		}

		/// <summary>The cached or stored session that a 1.2 ClientHello offers by session ID, if it fits this handshake.</summary>
		//= 5246-7.4.1.2-1 6066-3-12 6066-3-14 7925-7-4
		private SessionTicketState? FindSession12(byte[] sessionId)
		{
			SessionTicketState? found = null;
			if (sessionId.Length is not 0 && _session.SessionStore is not null)
			{
				// The handshake owns the record returned by the store.
				SessionTicketState? stored = _storedState;
				_storedState = null;
				found = sessionId.AsSpan().SequenceEqual(_storedSessionId) ? stored : null;
				if (found is null && stored is not null)
				{
					CryptographicOperations.ZeroMemory(stored.Secret);
				}
			}
			else if (sessionId.Length is not 0)
			{
				found = _session.Sessions?.Find(sessionId, _session.TimeProvider.GetUtcNow());
			}

			return found is null ? null : FittingOrErased(found, Versions.V12);
		}

		/// <summary>
		/// Returns a session that <see cref="Fits" /> this handshake, which then holds its secret.
		/// Otherwise, or when the check throws (the application's clock may), the secret is erased first.
		/// </summary>
		/// <remarks>Until this returns, nothing else holds the secret, so neither a session failure nor disposal would erase it.</remarks>
		//= 5246-7.2.2-1
		private SessionTicketState? FittingOrErased(SessionTicketState state, Versions protocol)
		{
			_session.ResumptionSecretTaken?.Invoke(state.Secret);
			bool fits;
			try
			{
				fits = Fits(state, protocol);
			}
			catch
			{
				CryptographicOperations.ZeroMemory(state.Secret);
				throw;
			}

			if (fits)
			{
				return state;
			}

			CryptographicOperations.ZeroMemory(state.Secret);
			return null;
		}

		/// <summary>
		/// Whether a ticket or cached session resumes in this handshake: same version, unexpired, same server name (RFC 6066, Section 3) and same resumption scope.
		/// The context must still allow resumption and take the session's suite and its client credential or external PSK.
		/// </summary>
		//= 5077-3.3-9 6066-1.1-3 6066-3-12 6066-3-14 9846-4.7.1-10 9846-4.7.1-15
		private bool Fits(SessionTicketState state, Versions protocol)
		{
			return Settings.AllowsResumption
				&& state.Protocol == protocol
				&& _session.TimeProvider.GetUtcNow().ToUnixTimeMilliseconds() < state.ExpiresAt
				&& state.IsForServerName(_context.TargetHostName)
				&& state.ResumptionIdentity.AsSpan().SequenceEqual(Settings.ResumptionIdentity)
				&& Settings.CipherSuites.Contains(state.Suite)
				// A PSK suite asks for no client certificate, so a context that requires one still resumes its sessions, as it takes their full handshakes.
				&& (state.Suite.UsesPsk || state.PeerCertificate.Length is not 0 || !Settings.ClientCertificateRequired)
				&& (state.PeerCertificate.Length is 0 || Array.IndexOf(Settings.PeerCertificateTypes, state.PeerCertificateType) >= 0)
				&& (!state.Suite.UsesPsk || Settings.HasPsk);
		}

		/// <summary>Accepts the first offered ticket that fits, after checking its binder (RFC 9846, Section 4.3.11).</summary>
		/// <remarks>
		/// The accepted ticket's secret goes to the handshake, which erases it once the early secret is derived.
		/// <paramref name="tickets" /> keeps the others, including one whose binder fails, for the caller or the session failure to erase.
		/// <paramref name="suiteFixed" /> is true when a HelloRetryRequest already fixed the suite, so the ticket must share its hash.
		/// </remarks>
		//= 6066-3-15 9846-4.3.11-4 9846-4.3.11-6 9846-4.3.11-9 9846-4.3.11-11 9846-4.3.11-12 9846-4.4.2-8 9846-4.7.1-6 9846-7.1-1
		private bool TryResume13(ClientHello hello, byte[] body, OfferedTickets tickets, List<byte[]> binders, int bindersSize, ref CipherSuiteInfo suite, bool suiteFixed)
		{
			for (int index = 0; index < tickets.Count; ++index)
			{
				if (tickets[index] is not { } state || !Fits(state, Versions.V13))
				{
					continue;
				}

				// A ticket of another hash switches to the first suite of its hash that the client offers, in the routing context's order, and that the selected context allows.
				// The ServerHello goes in the clear, so the selected context's order would reveal which name ECH hid.
				// No ticket moves to an RFC 8998 suite, as its group curveSM2 was not selected (Section 3.3.1.2).
				HashKind hash = state.Suite.Hash;
				//= 8998-3.3.1.2-5
				CipherSuiteInfo? chosen = suite.Hash == hash ? suite
					: suiteFixed ? null
					: Array.Find(_session.RoutingSettings.CipherSuites, candidate => candidate.Protocol is Versions.V13 && !candidate.IsShangMi && candidate.Hash == hash && hello.CipherSuites.Contains((ushort)candidate.Id) && Settings.CipherSuites.Contains(candidate));
				if (chosen is null)
				{
					continue;
				}

				VerifyBinder(body, bindersSize, binders[index], state.Secret, hash, PskKind.Resumption);
				suite = chosen;
				_context.Resumed = true;
				_context.PskAccepted = true;
				_selectedPsk = (ushort)index;
				_pskKey = tickets.Take(index).Secret;
				_context.AuthenticatedAt = state.AuthenticatedAt;
				_context.ResumableUntil = state.ResumableUntil;
				_context.RestorePeerCredential(state.PeerCertificateType, state.PeerCredential);
				return true;
			}

			return false;
		}

		/// <summary>
		/// Resumes from a 1.2 ticket (RFC 5077, Section 3.1), or from the session cache by session ID (RFC 5246, Section 7.3), with an abbreviated handshake that keeps the original extended master secret.
		/// </summary>
		//= 5077-3.2-3 5077-3.2-4 5077-3.3-1 5077-3.3-5 5077-3.4-3 5077-3.4-4 5077-3.4-5 5246-7.3-4 5246-7.4.1.2-2 5246-7.4.1.3-C1 5246-7.4.1.3-C2 5746-3.6-5 6066-3-15
		//= 6347-4.2.5-1 7627-5.3-8 7925-7-4 9147-5-2 9846-4.2.3-13 9846-C.4-3
		private bool TryResume12(ClientHello hello, bool secureRenegotiation)
		{
			byte[]? offered = hello.FindExtension(ExtensionType.SessionTicket);
			_ticketRequested = _session.Tickets is not null && offered is not null;
			// RFC 5077, Section 3.4: a client with a ticket resumes by it alone, whatever its session ID.
			// It recognizes the abbreviated handshake by the NewSessionTicket and Finished in place of a Certificate, so the echoed session ID may be empty.
			bool byTicket = offered is { Length: > 0 };
			if ((byTicket ? TakeFittingTicket12() : FindSession12(hello.SessionId)) is not { } state)
			{
				return false;
			}

			// The handshake owns the state's copy of the master secret until the context takes it, so a malformed max_fragment_length must erase it.
			int? requestedFragmentLength;
			try
			{
				requestedFragmentLength = RecordSizeLimits.RequestedMaxFragmentLength(hello);
			}
			catch
			{
				//= 5246-7.2.2-1
				CryptographicOperations.ZeroMemory(state.Secret);
				throw;
			}

			// RFC 6066, Section 4: the max_fragment_length of a session lasts through its resumptions, so a request for another one gets a full handshake.
			if (!hello.CipherSuites.Contains((ushort)state.Suite.Id) || state.MaxFragmentLength != requestedFragmentLength)
			{
				CryptographicOperations.ZeroMemory(state.Secret);
				return false;
			}

			_context.NegotiatedSuite = state.Suite;
			_session._protocol = Versions.V12;
			_context.Resumed = true;
			_context.AuthenticatedAt = state.AuthenticatedAt;
			_context.ResumableUntil = state.ResumableUntil;
			_context.ResumeMasterSecret12(state.Secret);
			// A resumption by ticket always issues the next one; one by session ID issues a ticket to a client that asks for one.
			_ticketPromised = _ticketRequested;
			if (!byTicket)
			{
				_session._tickets.ResumeSession12(hello.SessionId, state.ExpiresAt);
			}

			_context.RestorePeerCredential(state.PeerCertificateType, state.PeerCredential);
			_context.PskIdentity = state.PskIdentity;
			// Only answers server_certificate_type; a resumption goes on even when no type has a credential.
			// An external PSK session answers none, like its full handshake.
			if (state.Suite.UsesPsk)
			{
				_negotiatedServerCertificateType = null;
			}
			else
			{
				AnswerServerCertificateTypeOfResumption(hello, Versions.V12);
			}

			_context.ServerRandom = NewServerRandom12();
			OutgoingFlight flight = new(FlightCategory.Handshake);
			_session.AddMessage(flight, HandshakeType.ServerHello, new ServerHello { LegacyVersion = ProtocolVersion.Version12(Settings.IsStream), Random = _context.ServerRandom, SessionId = hello.SessionId, CipherSuite = (ushort)state.Suite.Id, Extensions = ServerHelloExtensions12(hello, secureRenegotiation) }.Encode(), 0);
			if (_ticketPromised)
			{
				_session.AddMessage(flight, HandshakeType.NewSessionTicket, _session._tickets.NewSessionTicket12(), 0);
			}

			_session.InstallKeys(_context.CreateKeys12());
			flight.AddChangeCipherSpec(0);
			_session.AddMessage(flight, HandshakeType.Finished, _context.VerifyData12(client: false), 1);
			_session.SendFlight(flight);
			_state = ServerState.Wait12ClientFinished;
			return true;
		}

		/// <summary>Whether a handshake whose external PSK is unknown can go on without it, authenticated by a certificate or raw public key (RFC 9846, Section 4.3.11).</summary>
		/// <remarks>
		/// Fallback requires a client key share and a credential of this context, or else a configuration selector, which may supply one.
		/// A fallback can reveal whether the server recognizes the PSK identity.
		/// </remarks>
		//= 9846-4.3.11-6 9846-4.3.11-7 9846-6.2-8
		private bool CanFallBackFromPsk(KeyShareEntry? clientShare)
		{
			return clientShare is not null && (!Settings.RoutesByServerName || Settings.HasConfigurationSelector);
		}

		/// <summary>The index of the next external PSK identity from <paramref name="start" /> on, or -1, and the identity to resolve its key by.</summary>
		/// <remarks>
		/// It skips this server's tickets, so that an expired ticket offered beside it does not hide it (RFC 9257, Section 6.1.2).
		/// With the importer, it takes the first identity imported for 1.3, this suite's KDF and this server's context (RFC 9258, Section 5.1).
		/// </remarks>
		//= 7925-4.2-2 9257-6-8 9257-6.1.2-1 9257-8-3 9846-4.3.11-4
		private (int Index, byte[] ExternalIdentity) FindExternalPsk(List<PskIdentity> identities, CipherSuiteInfo?[] ticketSuites, CipherSuiteInfo suite, int start)
		{
			for (int index = start; index < ticketSuites.Length; ++index)
			{
				byte[] identity = identities[index].Identity;
				byte[]? external = Settings.UsesPskImporter ? PskImporter.FindExternalIdentity(identity, Settings.PskImporterContext, suite.Hash, Settings.IsStream)?.ToArray() : identity;
				if (external is not null && ticketSuites[index] is null)
				{
					return (index, external);
				}
			}

			return (-1, []);
		}

		//= 9846-4.3.11-9 9846-4.3.11-10
		private void VerifyBinder(byte[] body, int bindersSize, byte[] binder, byte[] psk, HashKind hash, PskKind kind)
		{
			byte[] expected = _context.ComputeBinder(psk, hash, kind, HandshakeContext.TruncateClientHello(body, bindersSize));
			if (!CryptographicOperations.FixedTimeEquals(expected, binder))
			{
				throw AlertException.DecryptError("PSK binder verification failed.");
			}
		}

		/// <summary>
		/// Refuses a 1.3 ClientHello whose external PSK identities are all unknown with decrypt_error, the alert of a wrong key's binder, so that the alert does not tell which identities exist (RFC 9846, Section 6.2).
		/// </summary>
		//= 9846-6.2-7 9846-6.2-8
		private static AlertException UnknownPskIdentity()
		{
			return AlertException.DecryptError("Unknown PSK identity.");
		}

		/// <summary>A 1.3 ClientHello whose external PSKs the server resolves one at a time, across NeedsPreSharedKey.</summary>
		/// <remarks>
		/// <paramref name="Body" /> is the ClientHello as the transcript takes it, whose binders the PSK checks: the ClientHelloInner when ECH is accepted.
		/// <paramref name="PskOnly" /> tells whether the server accepts psk_ke alone, so that a PSK taken goes without the key share.
		/// </remarks>
		private sealed record ExternalPskOffer(ClientHello Hello, byte[] Body, HandshakeMessage Message, CipherSuiteInfo Suite, KeyShareEntry? ClientShare, bool PskOnly, List<PskIdentity> Identities, CipherSuiteInfo?[] TicketSuites, List<byte[]> Binders, int BindersSize);

		/// <summary>The tickets among a ClientHello's PSK identities, opened once for the routing, the resumption and the external PSK search.</summary>
		/// <remarks>
		/// Each state holds its secret until the resumption takes it (<see cref="Take" />) or <see cref="Erase()" /> clears it, including when the session fails or is disposed during NeedsConfiguration.
		/// </remarks>
		private sealed class OfferedTickets(SessionTicketState?[] states)
		{
			/// <summary>Each identity's ticket suite, usable or not; null for an external identity.</summary>
			public CipherSuiteInfo?[] Suites { get; } = Array.ConvertAll(states, static state => state?.Suite);

			public int Count => states.Length;

			/// <summary>The ticket at <paramref name="index" />, still holding its secret; null for an external identity, or once taken or erased.</summary>
			public SessionTicketState? this[int index] => states[index];

			/// <summary>Hands the state at <paramref name="index" /> to the caller, which must erase its secret from then on.</summary>
			public SessionTicketState Take(int index)
			{
				SessionTicketState state = states[index] ?? throw new InvalidOperationException("No ticket to take.");
				states[index] = null;
				return state;
			}

			public void Erase()
			{
				Erase(states);
			}

			public static void Erase(SessionTicketState?[] states)
			{
				for (int index = 0; index < states.Length; ++index)
				{
					if (states[index] is { } state)
					{
						CryptographicOperations.ZeroMemory(state.Secret);
						states[index] = null;
					}
				}
			}
		}

		/// <summary>The length of the key that stands in for an unknown PSK identity in 1.2, enough for every suite.</summary>
		private const int StandInPskLength = 32;

		/// <summary>
		/// The PSK resolved for a 1.2 server; for an unknown identity, or a key too short for the negotiated suite (RFC 8442, Section 5), a random key that the client cannot hold.
		/// </summary>
		/// <remarks>
		/// The handshake then fails where a wrong key fails, at the client's Finished, so a prober learns neither which identities exist nor which have short keys (RFC 4279, Section 2).
		/// A key can be too short because the suite is chosen before the ClientKeyExchange names the PSK.
		/// </remarks>
		//= 4279-2-2 7925-6-5 8442-5-1
		private byte[] ResolvedPsk12()
		{
			if (_pskKey is not { } key || !ContextSettings.PskKeyFits(_context.Suite, key.Length))
			{
				HandshakeContext.Zero(ref _pskKey);
				key = GC.AllocateArray<byte>(StandInPskLength, pinned: true);
				RandomNumberGenerator.Fill(key);
				_pskKey = key;
			}

			return key;
		}

		/// <summary>Derives the ECDHE_PSK keys once the PSK resolved (RFC 5489), clearing the shared secret and the PSK whether or not the PSK is known.</summary>
		//= 9846-7.1-1
		private void DerivePskKeys12()
		{
			byte[] sharedSecret = _context.TakeSharedSecret12();
			try
			{
				_session.InstallKeys(_context.DeriveKeys12(HandshakeContext.PskPreMasterSecret(sharedSecret, ResolvedPsk12())));
			}
			finally
			{
				CryptographicOperations.ZeroMemory(sharedSecret);
				// The master secret is all that derives from the PSK.
				HandshakeContext.Zero(ref _pskKey);
			}
		}

		/// <summary>Derives the keys of a PSK-only suite once the PSK resolved (RFC 4279, Section 2), clearing the PSK whether or not it is known.</summary>
		//= 9846-7.1-1
		private void DerivePskOnlyKeys12()
		{
			try
			{
				_session.InstallKeys(_context.DeriveKeys12(HandshakeContext.PskOnlyPreMasterSecret(ResolvedPsk12())));
			}
			finally
			{
				HandshakeContext.Zero(ref _pskKey);
			}
		}
	}
}
