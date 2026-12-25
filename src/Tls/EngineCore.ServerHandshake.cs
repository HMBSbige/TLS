using System.Collections.ObjectModel;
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

		/// <summary>The CertificateRequest's signature_algorithms, the only schemes the client's CertificateVerify may use (RFC 9963, Section 3).</summary>
		//= 9963-3-4
		private IReadOnlyList<ushort>? _requestedSignatureSchemes;
		private bool _clientCertificateReceived;
		private bool _clientKeyExchangeReceived;

		/// <summary>Whether the handshake used the client's server_name (RFC 6066, Section 3); a full handshake then acknowledges it with an empty one.</summary>
		private bool _serverNameUsed;

		/// <summary>Whether the 1.3 client offered psk_dhe_ke, the only mode its tickets resume with (RFC 9846, Section 4.3.9).</summary>
		private bool _pskDheOffered;

		/// <summary>The external or resumption PSK; zeroed once nothing more derives from it.</summary>
		private byte[]? _pskKey;

		/// <summary>The external PSK identity that the client offered, whose key NeedsPreSharedKey asks for.</summary>
		private byte[] _offeredPskIdentity = [];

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

		/// <summary>The SignedCertificateTimestampList sent with the server's certificate (RFC 6962, Section 3.3.1), read once; null when none applies.</summary>
		private byte[]? _timestampList;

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

		/// <summary><see cref="ClientHello.Algorithms" /> of the ClientHello the handshake goes on with, which the public API gives after the handshake too; null until it is read.</summary>
		public ClientHelloAlgorithms? Algorithms { get; private set; }

		public bool HoldsPreSharedKey => _pskKey is not null;

		public ReadOnlyMemory<byte> OfferedPskIdentity => _offeredPskIdentity;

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
						_ = ReadCertificateVerify12(message.Body);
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
			bool waitingForCertificate = _requestedSignatureSchemes is not null && !_clientCertificateReceived;
			return (_state, type, epoch) switch
			{
				(ServerState.WaitClientHello, HandshakeType.ClientHello, 0) => true,
				// RFC 5246, Section 7.3; RFC 4279, Section 2.
				(ServerState.Wait12ClientFlight, HandshakeType.Certificate, 0) => waitingForCertificate,
				(ServerState.Wait12ClientFlight, HandshakeType.ClientKeyExchange, 0) => !_clientKeyExchangeReceived && !waitingForCertificate,
				(ServerState.Wait12ClientFlight, HandshakeType.CertificateVerify, 0) => _clientKeyExchangeReceived && _context.UnprovenPeer is not null,
				(ServerState.Wait12ClientFlight, HandshakeType.Finished, 1) => _context.MasterSecret12 is not null && _context.UnprovenPeer is null,
				(ServerState.Wait12ClientFinished, HandshakeType.Finished, 1) => true,
				// RFC 9846, Section 4.5.
				(ServerState.Wait13ClientFlight, HandshakeType.Certificate or HandshakeType.CompressedCertificate, 2) => waitingForCertificate,
				(ServerState.Wait13ClientFlight, HandshakeType.CertificateVerify, 2) => _context.UnprovenPeer is not null,
				(ServerState.Wait13ClientFlight, HandshakeType.Finished, 2) => !waitingForCertificate && _context.UnprovenPeer is null,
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

		public bool HoldsHelloState => _echKeys is not null || _helloRetryEch is not null || _offeredTickets is not null || _clientCompressionAlgorithms is not null || _ocspResponse is not null || _timestampList is not null
			|| _requestedSignatureSchemes is not null || _sessionCookieId is not null || _storedSessionKey.Length is not 0 || _offeredPskIdentity.Length is not 0;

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
			_timestampList = null;
			_requestedSignatureSchemes = null;
			_sessionCookieId = null;
			_storedSessionId = [];
			_storedSessionKey = [];
			_offeredPskIdentity = [];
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
			KeepClientHello(message.Body);
			ClientHello received = ClientHello.Parse(message.Body, Settings.IsStream);
			// A TLS 1.3 server sends a compatibility ChangeCipherSpec after its first handshake message even for an empty session ID, as every client drops such records (RFC 9846, Section 5 and Appendix E.4).
			if (_session._streamWriter is { } writer && message.Sequence is 0)
			{
				writer.ChangeCipherSpecAfterFirstMessage = true;
			}

			_receivedRandom = received.Random;
			(EchOpening ech, (byte[] Cookie, ClientHelloVerifier.CookiePayload13 Payload)? retry) = OpenClientHello(received, message);
			TakeClientHello(ech, message.Body);
			ClientHello hello = ech.Hello;
			// A ClientHelloOuter whose legacy_version is not 1.2 fails too (RFC 9846, Section 4.2.2).
			_ = ClientHelloVerifier.SelectProtocol(Settings, received);
			Versions protocol = ClientHelloVerifier.SelectProtocol(Settings, ech);
			// A TLS 1.3 server rejects 0-RTT and skips the client's early data, which it cannot decrypt (RFC 9846, Section 4.3.10).
			if (_session._stream is { } records && message.Sequence is 0 && protocol is Versions.V13 && hello.FindExtension(StreamRecords.EarlyDataExtension) is not null)
			{
				records.SkipEarlyData();
			}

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
			if (received.FindExtension(ExtensionType.Cookie) is { } extension && ClientHelloVerifier.CountsCookieExtension(routing, received, ClientHelloVerifier.SelectProtocol(routing, received)))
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

		/// <summary>Keeps the bytes of a ClientHello received, and nothing that an earlier one said, as this one may be refused before its contents are read (<see cref="TakeClientHello" />).</summary>
		private void KeepClientHello(byte[] body)
		{
			ClientHelloBody = body;
			ClientHelloOuterBody = [];
			_echOutcome = EchOutcome.None;
			_context.TargetHostName = null;
			ClientCertificateAuthorities = null;
			Algorithms = null;
		}

		/// <summary>Takes the fields of the ClientHello the handshake goes on with: the ClientHelloInner when ECH is accepted.</summary>
		/// <remarks>It comes ahead of every choice, so that a malformed list fails a PSK handshake and a resumption too, and the application can tell from the ClientHello why a later choice failed.</remarks>
		//= 7925-14-1 9325-3.7-1 9846-4.3.4-1 9846-4.5.1.2-5 9846-4.7.1-10 9846-9.2-7
		private void TakeClientHello(EchOpening ech, byte[] received)
		{
			(ClientHello hello, byte[] body) = (ech.Hello, ech.Body);
			_echOutcome = ech.Outcome;
			ClientHelloBody = body;
			ClientHelloOuterBody = ech.Outcome is EchOutcome.Accepted ? received : [];
			_context.ClientRandom = hello.Random;
			_context.TargetHostName = hello.FindExtension(ExtensionType.ServerName) is { } serverName ? ExtensionCodec.ParseServerName(serverName) : null;
			(int offset, int length) = ClientHello.LocateExtension(body, ExtensionType.CertificateAuthorities, hello.IsStream);
			ClientCertificateAuthorities = offset < 0 ? null : new ReadOnlyCollection<ReadOnlyMemory<byte>>(ExtensionCodec.SliceCertificateAuthorities(body.AsMemory(offset, length)));
			// Last, as it tells that the ClientHello is read (GetClientHelloInfo).
			Algorithms = hello.Algorithms;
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
		private static List<ushort> OfferedCertificateSignatureSchemes(ClientHello hello, List<ushort>? signatureSchemes = null)
		{
			return hello.FindExtension(ExtensionType.SignatureAlgorithmsCert) is { } algorithms ? ExtensionCodec.ParseUInt16List(algorithms) : signatureSchemes ?? OfferedSignatureSchemes(hello);
		}

		/// <summary>Selects ALPN and DTLS-SRTP from the client's offer in server preference order.</summary>
		//= 5246-7.4.1.4-1 5764-4.1-1 5764-4.1.1-2 5764-4.1.1-3 5764-4.1.1-4 5764-4.1.1-5 5764-4.1.1-6 5764-4.1.3-5 6066-1.1-4 6066-3-10
		//= 6066-3-11 6066-3-15 7301-3.1-5 7301-3.1-7 7301-3.2-1 7301-3.2-2 7301-3.2-3 7301-3.2-4 7714-1-3 8449-4-8 8701-3.2-2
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

			_session.AnswerRecordSizeLimit(hello, extensions);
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

		/// <summary>Whether this session routes by server name and the 1.2 ticket was issued under the context selected then.</summary>
		private bool IsRoutedTicket(OfferedTickets ticket)
		{
			return Settings.RoutesByServerName && ticket.Suites[0] is { } suite && IsRoutedSuite(suite);
		}

		/// <summary>Whether a routing context holds the session that a 1.2 ClientHello offers by session ID, so the context for the server name resumes it.</summary>
		private bool IsRoutedSession(byte[] sessionId)
		{
			return Settings.RoutesByServerName && sessionId.Length is not 0 && (_storedState?.Suite ?? _session.RoutingSettings.Sessions?.FindSuite(sessionId)) is { } suite && IsRoutedSuite(suite);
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
			_storedState = record.IsEmpty ? null : _session.RoutingSettings.StoredSessions?.OpenStoredSession(_storedSessionId, record);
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
					if (_session.RoutingSettings.Tickets?.Open(identities[index]) is { } state)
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

		/// <summary>
		/// Returns a session that <see cref="Fits" /> this handshake, which then holds its secret.
		/// Otherwise, or when the check throws (the application's clock may), the secret is erased first.
		/// </summary>
		/// <remarks>Until this returns, nothing else holds the secret, so neither a session failure nor disposal would erase it.</remarks>
		//= 5246-7.2.2-1
		private SessionTicketState? FittingOrErased(SessionTicketState state)
		{
			bool fits = false;
			try
			{
				_session.ResumptionSecretTaken?.Invoke(state.Secret);
				fits = Fits(state, Versions.V12);
				return fits ? state : null;
			}
			finally
			{
				if (!fits)
				{
					CryptographicOperations.ZeroMemory(state.Secret);
				}
			}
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
				&& (state.Suite.UsesPsk || state.Peer is not null || !Settings.ClientCertificateRequired)
				&& (state.Peer is not { Type: var type } || Settings.PeerCertificateTypes.Contains(type))
				&& (!state.Suite.UsesPsk || Settings.HasPsk);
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
	}
}
