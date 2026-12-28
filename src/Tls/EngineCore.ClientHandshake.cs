using CryptoBase.X509;
using System.Diagnostics.CodeAnalysis;
using System.Net.Security;
using System.Security.Cryptography;
using Tls.Crypto;
using Tls.Engine;
using Tls.Protocol;

namespace Tls;

internal sealed partial class EngineCore
{
	/// <summary>The client side of the handshake in both versions, from the ClientHello to the server's Finished.</summary>
	/// <remarks>It also answers the CertificateRequests that come after the handshake (<see cref="AddCertificateAnswer13" />).</remarks>
	private sealed partial class ClientHandshake(EngineCore session) : IDisposable
	{
		[SuppressMessage("Usage", "CA2213", Justification = "The handshake belongs to the session, which it only refers to.")]
		private readonly EngineCore _session = session;
		[SuppressMessage("Usage", "CA2213", Justification = "The session owns the context and disposes it.")]
		private readonly HandshakeContext _context = session._context;
		private ClientState _state;
		private ClientHello? _clientHello;
		private bool _offered12;

		/// <summary>Fixed by the first ClientHello, as a HelloRetryRequest may drop every PSK.</summary>
		private bool _offersPskModes;

		private bool _serverKeyExchangeReceived;
		private bool _serverCertificateReceived;

		/// <summary>Whether the ClientHellos ask for a stapled OCSP response (RFC 6066, Section 8); fixed by the first, which the others repeat.</summary>
		private bool _requestsOcsp;

		/// <summary>Whether the ClientHellos ask for signed certificate timestamps (RFC 6962, Section 3.3.1); fixed by the first, which the others repeat.</summary>
		private bool _requestsTimestamps;

		/// <summary>The trust anchor IDs that every ClientHello of the connection asks for, fixed by the first whatever the validator names meanwhile; null for no trust_anchors.</summary>
		private TrustAnchorId[]? _requestedTrustAnchorIds;

		/// <summary>The trust_anchors of the server's EncryptedExtensions, which decodes; null for none.</summary>
		private byte[]? _availableTrustAnchors;

		/// <summary>Whether the 1.2 ServerHello answered status_request, after which a CertificateStatus may follow the Certificate (RFC 6066, Section 8).</summary>
		private bool _certificateStatusAnnounced;

		private bool _certificateStatusReceived;

		/// <summary>The ClientKeyExchange carries this after the private key is gone.</summary>
		private byte[]? _ecdhePublicKey;

		/// <summary>The identity the application gave at CertificateRequested; it goes regardless of the CAs and the trust anchors the server names.</summary>
		private LocalIdentity? _applicationIdentity;

		private ClientTicket? _ticket;

		//= 9846-4.2.2-12
		private byte[] _legacySessionId = [];
		private readonly List<OfferedPsk> _offeredPsks = [];

		/// <summary>Whether the 1.2 ServerHello promised a NewSessionTicket (RFC 5077, Section 3.2).</summary>
		private bool _ticketPromised;

		/// <summary>Kept until the server's Finished authenticates it.</summary>
		private NewSessionTicketMessage? _pendingTicket12;

		/// <summary>The session ID of a 1.2 full handshake's ServerHello, or of the resumed session; empty when the server gave none.</summary>
		private byte[] _serverSessionId = [];

		private TlsKeyExchangeGroup? _rememberedGroup;

		/// <summary>Kept until the handshake completes, when it becomes authenticated (RFC 9846, Section 4.3.7).</summary>
		private TlsKeyExchangeGroup? _serverPreferredGroup;

		private bool _serverAnswered;

		/// <summary>After a HelloVerifyRequest only DTLS 1.2 is acceptable (RFC 9147, Section 5.2).</summary>
		private bool _helloVerifyReceived;

		private const string HelloVerifyRequestThenDtls13 = "The server chose DTLS 1.3 after a HelloVerifyRequest.";

		/// <summary>The GREASE values that both ClientHellos share (RFC 8701, Section 3.1).</summary>
		private Grease? _grease;

		/// <summary>Whether a HelloRetryRequest asked for a group, whose share then stands alone in the second ClientHello.</summary>
		private bool _groupRequested;

		/// <summary>Extension ranks drawn once per handshake from ClientHelloLayout; null keeps the order of <see cref="BuildHelloContents" />.</summary>
		private IReadOnlyDictionary<ushort, int>? _extensionRanks;

		private enum ClientState
		{
			WaitServerHello,
			Wait12ServerFlight,
			Wait12Finished,
			Wait12ResumedFinished,
			Wait13EncryptedExtensions,
			Wait13CertificateOrRequest,
			Wait13Certificate,
			Wait13CertificateVerify,
			Wait13Finished
		}

		private ContextSettings Settings => _session._settings;

		public bool Offered13 { get; private set; }

		/// <summary>The DER OCSPResponse that the server stapled for its certificate, which goes to the validator; empty for none.</summary>
		/// <remarks>Handshake validation consumes the response before the hello state is released.</remarks>
		public byte[] StapledOcspResponse { get; private set; } = [];

		/// <summary>The SignedCertificateTimestampList of the server's signed_certificate_timestamp (RFC 6962, Section 3.3.1), which decodes; empty for none.</summary>
		/// <remarks>Handshake validation consumes it before the hello state is released.</remarks>
		public byte[] ExtensionTimestampList { get; private set; } = [];

		/// <summary>The trust anchors that the server has certificates of, by its preference, decoded anew; null for none.</summary>
		public IReadOnlyList<TrustAnchorId>? GetAvailableTrustAnchorIds()
		{
			return _availableTrustAnchors is { } data ? ExtensionCodec.ParseTrustAnchorIds(data, allowEmpty: false) : null;
		}

		/// <summary>Whether the server said that its certificate matches the trust anchors asked for (draft-ietf-tls-trust-anchor-ids-08, Section 5.5); the validation does not rely on it.</summary>
		public bool MatchesTrustAnchors { get; private set; }

		/// <summary>The check of the timestamps of the server's certificate, made as the handshake stops for its validation; null without one.</summary>
		public SignedCertificateTimestampCheck? TimestampCheck { get; private set; }

		/// <summary>Stops for the validation of the server's credential, with the check of its timestamps made now, so that both ways to resolve it judge them by the same time.</summary>
		private void SuspendForValidation(Action? resume = null)
		{
			TimestampCheck = _session.CreateTimestampCheck(ExtensionTimestampList);
			_session.Suspend(TlsEngineStatus.NeedsCertificateValidation, resume);
		}

		/// <summary>Whether the server can answer only in 1.3: the ClientHello offered nothing else, or a HelloRetryRequest selected it.</summary>
		public bool Expects13 => !_offered12 || _session.UsedHelloRetryRequest;

		public CertificateRequestMessage? CertificateRequest
		{
			get;
			private set
			{
				field = value;
				LatestCertificateRequest = value;
			}
		}

		/// <summary>The CertificateRequest behind <see cref="AcceptableIssuers" />; a valid post-handshake one replaces the handshake's (<see cref="ClientAuthentication.HandleRequest" />).</summary>
		public CertificateRequestMessage? LatestCertificateRequest { get; set; }

		/// <summary>The certificate_authorities of <see cref="LatestCertificateRequest" />, or null when it names none (RFC 9846, Section 4.3.4; RFC 5246, Section 7.4.4).</summary>
		public IReadOnlyList<ReadOnlyMemory<byte>>? AcceptableIssuers => LatestCertificateRequest?.CertificateAuthorities;

		/// <summary>
		/// The schemes of signature_algorithms, which the server signs with (RFC 9846, Section 4.5.2; RFC 5246, Section 7.4.1.4.1).
		/// Every ClientHello carries the same list, so a 1.3-only ClientHelloInner lists the schemes of the ClientHelloOuter too.
		/// </summary>
		/// <remarks>
		/// The default lists the schemes that sign the handshakes of the offered versions, with sm2sig_sm3 for RFC 8998 suites (RFC 8998, Section 3.3.1.1); the RFC 9963 legacy code points never go in a ClientHello (RFC 9963, Section 3).
		/// </remarks>
		//= 8998-3.3.1.1-2 9846-4.3.3-6 9963-3-1 9963-3-2
		private TlsSignatureScheme[] _offeredSignatureSchemes = [];

		/// <summary>The schemes of signature_algorithms_cert, which certificates may be signed with; null sends no such extension.</summary>
		//= 8998-3.3.1.1-3
		private TlsSignatureScheme[]? _offeredCertificateSchemes;

		/// <summary>The schemes the server's CertificateVerify may use; RFC 8998 suites allow sm2sig_sm3 alone (RFC 8998, Section 3.3.4).</summary>
		//= 8998-3.3.4-1
		private TlsSignatureScheme[] ServerSignatureSchemes => _context.Suite.IsShangMi ? SignatureSchemes.ShangMiCodes : _offeredSignatureSchemes;

		/// <summary>Ticket-keeping clients offer session_ticket for certificate and PSK sessions alike; resumption saves a round trip (RFC 7925, Section 7).</summary>
		//= 5077-3.2-1 5077-3.2-2
		private bool OffersSessionTicket => Settings.ClientTickets is not null;

		private sealed record OfferedPsk(byte[] Identity, byte[] Key, HashKind Hash, ClientTicket? Ticket, PskKind Kind);

		//= 5077-3.3-8 5246-D.1-C1 7925-9-1 8701-5-1 9257-6-8 9325-3.4-7 9846-2.2-1 9846-2.2-2 9846-4.2.2-1 9846-4.3.2-3 9846-4.3.7-4 9846-4.3.8-1
		//= 9846-4.3.8-3 9846-4.3.8-5 9846-4.3.8-6 9846-4.3.8-10 9846-4.3.8-12 9846-4.3.9-1 9846-4.3.9-2 9846-4.3.9-8 9846-4.3.11-3
		//= 9846-9.2-14 9846-9.3-2 9846-C.1-1 9849-10.5-1 9849-10.5-3 9954-2-2 9954-3.2-3
		public void Start()
		{
			_context.ClientRandom = RandomNumberGenerator.GetBytes(ClientHello.RandomLength);
			_grease = Settings.UseGrease ? new Grease() : null;
			// Drawn before any ClientHello is built, as GREASE ECH is sized by one.
			_extensionRanks = Settings.ClientHelloLayout?.DrawRanks();
			_offered12 = Settings.CipherSuites.Any(suite => IsUsableClientSuite(suite, Versions.V12));
			Offered13 = Settings.CipherSuites.Any(suite => IsUsableClientSuite(suite, Versions.V13));
			Versions offeredVersions = (_offered12 ? Versions.V12 : Versions.None) | (Offered13 ? Versions.V13 : Versions.None);
			_offeredSignatureSchemes = Settings.Signatures.Accepted(offeredVersions);
			_offeredCertificateSchemes = Settings.Signatures.AcceptedInCertificates(offeredVersions);
			// A 1.2 client with a PSK offers PSK suites alone, under which no certificate comes to staple a response to.
			//= 6066-8-1
			_requestsOcsp = Settings.RequestsStapledOcspResponse && (Offered13 || (_offered12 && !Settings.HasPsk));
			_requestsTimestamps = Settings.RequestsSignedCertificateTimestamps && (Offered13 || (_offered12 && !Settings.HasPsk));
			// Only a certificate has a trust anchor, and trust_anchors is for 1.3 (draft-ietf-tls-trust-anchor-ids-08, Section 12.1).
			//= draft-ietf-tls-trust-anchor-ids-08-5.6-C3 draft-ietf-tls-trust-anchor-ids-08-12.1-C2
			_requestedTrustAnchorIds = !Offered13 || !Settings.AcceptsPeerCertificate ? null
				: _session._options.RetryTrustAnchorId is { } retry ? [retry]
				: Settings.GetRequestedTrustAnchorIds(_session.TimeProvider);
			// Before the ticket: a ClientHelloInner offers no 1.2 session (RFC 9849, Section 6.1).
			StartEncryptedClientHello();
			TakeTicket();
			UseCompatibilityMode();
			if (Offered13)
			{
				// psk_ke needs no key share; a server that wants a key exchange asks for one with a HelloRetryRequest.
				if (!Settings.PskWithoutForwardSecrecy)
				{
					// A remembered group can avoid a HelloRetryRequest on a later connection (RFC 9846, Section 4.3.7).
					// A real ECH offer omits remembered groups because an outer key share associated with the private name could link visits (RFC 9849, Section 10.5).
					_rememberedGroup = _ech is null && Settings.ServerGroups?.Find(_context.TargetHostName) is { } remembered && Array.IndexOf(Settings.KeyExchangeGroups, remembered) >= 0 ? remembered : null;
					// RFC 8998, Section 3.3.1.1: SM cipher suites need a curveSM2 share, besides the remembered group.
					//= 8998-3.3.1.1-4
					TlsKeyExchangeGroup[] initial = _rememberedGroup is not { } group ? Settings.InitialKeyShareGroups
						: Settings.OffersShangMi ? [.. Settings.KeyExchangeGroups.Where(candidate => candidate == group || candidate is TlsKeyExchangeGroup.CurveSM2)]
						: [group];
					foreach (TlsKeyExchangeGroup offered in initial)
					{
						_context.KeyShares.Add(KeyShare.Generate(offered));
					}
				}

				// Keys shorter than 128 bits are limited to 1.2 PSK suites (RFC 9257, Section 6).
				if (Settings.PskKey13 is { } key)
				{
					_offeredPsks.Add(new OfferedPsk(Settings.PskIdentity, key, HashKind.Sha256, null, PskKind.External));
				}

				// The importer derives one PSK per offered TLS 1.3 hash with a registered target KDF (RFC 9258, Sections 5.1 and 10).
				foreach (ImportedPsk imported in Settings.ImportedPsks)
				{
					_offeredPsks.Add(new OfferedPsk(imported.Identity, imported.Key, imported.Hash, null, PskKind.Imported));
				}

				// RFC 9846, Section 4.3.9: the modes also govern which tickets a server may issue, so a ticket-keeping client sends them before it has one.
				_offersPskModes = _offeredPsks.Count is not 0 || Settings.ClientTickets is not null;
			}

			_clientHello = BuildFirstClientHello();
			if (_clientHello is null && _ticket is not null)
			{
				// A ticket that does not fit in the ClientHello, the ClientHelloInner or the sealed payload, or that leaves a DTLS cookie exchange no room, is not offered.
				// The cache already gave it up.
				ForgoTicket();
				UseCompatibilityMode();
				_clientHello = BuildFirstClientHello();
			}

			if (_clientHello is null)
			{
				// Each configured list was size-checked alone, but together with per-handshake additions, such as the server name or the trust anchor IDs that a validator names, they may overflow.
				// Fail without an alert, as nothing went out; failing also releases the key shares and forgets a remembered group (HandleFailure).
				throw _session.FailWith(new TlsException(TlsError.InternalError, message: "The ClientHello does not fit: its extensions, with the application protocols, PSK identities, trust anchor IDs, key shares and server name of this handshake, take more than the 65535 bytes that their length allows (RFC 9846, Section 4.2.2)."), description: null);
			}

			SendClientHello();
			if (_session._streamWriter is { } writer && Offered13)
			{
				writer.ChangeCipherSpecBeforeNextFlight = true;
			}
		}

		/// <summary>
		/// TLS 1.3 middlebox compatibility mode (RFC 9846, Appendix E.4): without a 1.2 session to resume, send a random 32-byte legacy_session_id, and a dummy ChangeCipherSpec before the next flight (<see cref="Records.StreamRecordWriter.ChangeCipherSpecBeforeNextFlight" />).
		/// DTLS 1.3 has no such mode (RFC 9147, Section 5).
		/// </summary>
		//= 9846-4.2.2-9 9846-4.2.2-10 9846-4.2.2-11
		private void UseCompatibilityMode()
		{
			if (Settings.IsStream && Offered13 && _legacySessionId.Length is 0)
			{
				_legacySessionId = RandomNumberGenerator.GetBytes(32);
			}
		}

		public void UseIdentity(LocalIdentity identity)
		{
			_applicationIdentity = identity;
		}

		public void Dispose()
		{
			ReleaseHelloState();
		}

		/// <summary>A 1.2 PSK client offers only PSK suites, and a certificate client only ECDHE suites.</summary>
		/// <remarks>A PSK shorter than 192 bits skips the AES-256 suites, whose security level it lacks (RFC 8442, Section 5).</remarks>
		//= 4279-2-C1 8422-4-4 8442-5-1 9846-9.3-4
		private bool IsUsableClientSuite(CipherSuiteInfo suite, Versions protocol)
		{
			return suite.Protocol == protocol && Settings.EnabledProtocols.HasFlag(protocol) && suite.KeyExchange switch
			{
				KeyExchangeKind.Tls13 => true,
				KeyExchangeKind.EcdhePsk or KeyExchangeKind.Psk => Settings.PskKey is { } key && ContextSettings.PskKeyFits(suite, key.Length),
				_ => !Settings.HasPsk
			};
		}

		/// <summary>Builds the first ClientHello, with GREASE ECH when <see cref="SendsGreaseEch" />; null when it or its ClientHelloInner does not fit.</summary>
		/// <remarks>GREASE ECH is sized by the ClientHelloInner, ticket included, so a retry without the ticket draws it anew.</remarks>
		//= 9849-6.2.1-1
		private ClientHello? BuildFirstClientHello()
		{
			if (SendsGreaseEch)
			{
				_greaseEch = CreateGreaseEch();
				if (_greaseEch is null)
				{
					return null;
				}
			}

			return BuildClientHello();
		}

		//= 9147-5.1-2 9147-5.1-C5 9846-4.7.1-2
		private ClientHello? BuildClientHello(byte[]? cookie13 = null)
		{
			return _ech switch
			{
				null => BuildPlainClientHello(cookie13),
				{ Status: EchStatus.Rejected } ech => BuildRejectedClientHello(ech, cookie13),
				{ } ech => BuildEncryptedClientHello(ech, cookie13)
			};
		}

		private ClientHello? BuildPlainClientHello(byte[]? cookie13)
		{
			(List<ushort> suites, List<Extension> extensions) = BuildHelloContents(HelloKind.Plain, cookie13, _greaseEch);
			return Assemble(_context.ClientRandom, suites, extensions, BuildPreSharedKey());
		}

		/// <summary>
		/// The cipher suites and the extensions, except pre_shared_key, of a ClientHello of <paramref name="kind" />.
		/// <paramref name="cookie13" /> is the cookie of a HelloRetryRequest to echo, and <paramref name="echExtension" /> the encrypted_client_hello to send; each is null for none.
		/// </summary>
		/// <remarks>
		/// A ClientHelloInner offers 1.3 alone, without 1.2 suites or extensions (RFC 9849, Section 6.1).
		/// A ClientHelloOuter names the public_name in server_name, leaves out trust_anchors, and otherwise offers what a plain ClientHello would; its key share is the inner one.
		/// </remarks>
		//= 5077-3.2-1 5246-7.4.1.2-4 5246-7.4.1.2-5 5246-7.4.1.2-9 5246-7.4.1.4-5 5246-7.4.1.4.1-3 5746-3.4-1 5746-3.4-2 5764-4.1-1
		//= 5764-4.1.1-1 6066-1.1-2 6066-3-1 6066-3-8 7301-3.1-1 7507-4-1 7507-4-3 7507-4-4 7627-5.2-1 7627-5.3-3 7925-5-1 7925-7-1 7925-7-2
		//= 7925-14-1 7925-16-1 7925-18-2 8422-4-1 8422-4-4 8422-5.1-1 8422-5.1-2 8422-5.1-3 8422-5.1.2-3 8422-5.1.2-5 8449-4-8 8701-3.1-1
		//= 8701-3.1-2 8701-3.1-3 8701-3.1-4 8701-3.1-5 8701-3.1-6 8701-3.1-7 8701-3.1-8 8701-3.1-9 8701-3.1-10 8701-5-2 8701-5-3 8879-3-1
		//= 9146-3-1 9146-8-1 9147-1-C1 9147-5.1-2 9147-5.1-3 9147-5.1-14 9147-5.3-C1 9155-2-1 9257-6-3 9325-3.1.1-7 9325-3.1.3-1 9325-3.5-1 9325-3.5-2
		//= 9325-3.5-4 9325-3.7-1 9325-3.8-1 9325-4.2.1-5 9325-4.2.1-8 9325-4.5-6 9846-2.2-1 9846-4.3-10 9846-4.3.1-1 9846-4.3.1-2
		//= 9846-4.3.2-2 9846-4.3.3-2 9846-4.3.3-6 9846-4.3.3-19 9846-4.3.8-1 9846-4.3.8-2 9846-4.3.8-3 9846-4.3.8-4 9846-4.3.8-9
		//= 9846-4.3.8-10 9846-4.3.8-17 9846-4.3.9-1 9846-4.3.9-2 9846-4.3.9-8 9846-4.5.1.1-5 9846-4.5.1.2-8 9846-9.2-1 9846-9.2-2
		//= 9846-9.2-3 9846-9.2-4 9846-9.2-5 9846-9.2-6 9846-9.2-7 9846-9.2-9 9846-9.2-10 9846-9.2-11 9846-9.2-12 9846-9.2-14 9846-9.2-15
		//= 9846-9.2-16 9846-9.2-18 9846-9.3-4 9846-E.1-1 9847-D3 9849-5.1-4 9849-6.1-3 9849-6.1-4 9849-6.1-7 9849-6.1-9 9849-6.1-13
		//= 9849-6.1-16 9849-6.1.5-3 9849-10.5-1 9849-10.5-2 9849-10.5-3 9849-10.5-5 9849-10.5-6 9849-10.5-9 9853-3-1 9853-3-3 9954-3.2-3
		//= 9954-3.2-5 9963-3-1 10015-2-1 10015-2-3 10015-3-1 10015-4-1 10015-5.2-1
		private (List<ushort> Suites, List<Extension> Extensions) BuildHelloContents(HelloKind kind, byte[]? cookie13, byte[]? echExtension)
		{
			bool offered12 = _offered12 && kind is not HelloKind.Inner;
			List<ushort> suites = GreaseOf(TlsGreaseFields.CipherSuites)?.CipherSuite is { } greaseSuite
				? [with(capacity: Settings.CipherSuites.Length + 1), greaseSuite]
				: new(Settings.CipherSuites.Length);
			foreach (CipherSuiteInfo suite in Settings.CipherSuites)
			{
				if ((offered12 && IsUsableClientSuite(suite, Versions.V12)) || (Offered13 && IsUsableClientSuite(suite, Versions.V13)))
				{
					suites.Add((ushort)suite.Id);
				}
			}

			List<Extension> extensions = GreaseOf(TlsGreaseFields.Extensions)?.FirstExtension is { } firstGrease ? [new Extension(firstGrease, [])] : [];
			if (Offered13)
			{
				extensions.Add(new Extension(ExtensionType.SupportedVersions, ExtensionCodec.WriteUInt16List(WithGrease(GreaseOf(TlsGreaseFields.SupportedVersions)?.Version, offered12 ? [ProtocolVersion.Version13(Settings.IsStream), ProtocolVersion.Version12(Settings.IsStream)] : [ProtocolVersion.Version13(Settings.IsStream)]), lengthSize: 1)));
			}

			// RFC 8422, Section 4: 1.2 sends the group and point format extensions only with ECDHE suites.
			bool offersEcdhe12 = offered12 && Settings.CipherSuites.Any(suite => IsUsableClientSuite(suite, Versions.V12) && suite.KeyExchange is not KeyExchangeKind.Psk);
			if (Offered13 || offersEcdhe12)
			{
				// The whole preference list, so a server can choose by it (RFC 9846, Section 4.3.7); a 1.2-only offer leaves out the groups that 1.2 cannot use.
				IEnumerable<TlsKeyExchangeGroup> supportedGroups = Offered13 ? Settings.KeyExchangeGroups : Settings.KeyExchangeGroups.Where(static group => KeyShare.IsEcdhe((ushort)group));
				extensions.Add(new Extension(ExtensionType.SupportedGroups, ExtensionCodec.WriteUInt16List(WithGrease(GreaseOf(TlsGreaseFields.SupportedGroups)?.Group, supportedGroups.Select(static group => (ushort)group)))));
			}

			if (Offered13)
			{
				// RFC 9846, Section 9.2: supported_groups requires key_share, even when empty.
				// Shares keep the order of supported_groups (RFC 9846, Section 4.3.8), which the context checked.
				List<KeyShareEntry> shares = [.. _context.KeyShares.Select(static share => new KeyShareEntry((ushort)share.Group, share.PublicKey))];
				// RFC 8701, Section 3.1: a GREASE share leads, matching supported_groups, with the one byte key_exchange<1..2^16-1> needs.
				// The share a HelloRetryRequest asks for stands alone (RFC 9846, Section 4.2.2).
				if (GreaseOf(TlsGreaseFields.KeyShare) is { } shareGrease && !_groupRequested)
				{
					shares.Insert(0, new KeyShareEntry(shareGrease.Group, new byte[1]));
				}

				extensions.Add(new Extension(ExtensionType.KeyShare, ExtensionCodec.WriteClientKeyShares(shares)));
			}

			// The same list goes in every ClientHello, so ech_outer_extensions can repeat it from the ClientHelloOuter (RFC 9849, Section 5.1).
			extensions.Add(new Extension(ExtensionType.SignatureAlgorithms, ExtensionCodec.WriteUInt16List(WithGrease(GreaseOf(TlsGreaseFields.SignatureAlgorithms)?.SignatureScheme, _offeredSignatureSchemes.Select(static scheme => (ushort)scheme)))));
			// RFC 9846, Section 4.3.3: in 1.3 certificates may also be signed with RSASSA-PKCS1-v1_5.
			// Without this extension servers apply signature_algorithms to certificates, which an empty AcceptedCertificateSignatureAlgorithms requests.
			//= 9846-4.3.3-5
			if (_offeredCertificateSchemes is { } certificateSchemes)
			{
				extensions.Add(new Extension(ExtensionType.SignatureAlgorithmsCert, ExtensionCodec.WriteUInt16List(WithGrease(GreaseOf(TlsGreaseFields.CertificateSignatureAlgorithms)?.SignatureScheme, certificateSchemes.Select(static scheme => (ushort)scheme)))));
			}
			// RFC 9849, Section 6.1: the ClientHelloOuter names the public_name, which the server authenticates for when it rejects ECH.
			// Only DNS names go in server_name; a public_name always is one (EchConfig.IsUsable).
			string? serverName = kind is HelloKind.Outer ? _ech?.Config.PublicName : _context.TargetHostName;
			if (serverName is { } host && !ContextSettings.IsIPAddress(host))
			{
				extensions.Add(new Extension(ExtensionType.ServerName, ExtensionCodec.WriteServerName(host)));
			}

			// RFC 9849, Section 10.5: the ClientHelloOuter may offer other protocols than the ClientHelloInner, or none.
			if ((kind is HelloKind.Outer ? Settings.EchOuterApplicationProtocols ?? Settings.ApplicationProtocols : Settings.ApplicationProtocols) is { Length: > 0 } protocols)
			{
				extensions.Add(new Extension(ExtensionType.ApplicationLayerProtocolNegotiation, ExtensionCodec.WriteApplicationProtocols(GreaseOf(TlsGreaseFields.ApplicationProtocols) is { } protocolGrease ? protocols.Prepend(protocolGrease.ApplicationProtocol) : protocols)));
			}

			if (Settings.SrtpProfiles is { Length: > 0 } profiles)
			{
				extensions.Add(new Extension(ExtensionType.UseSrtp, ExtensionCodec.WriteUseSrtp(profiles.Select(static profile => (ushort)profile))));
			}

			_session.AddRecordSizeLimit(extensions, Offered13 ? Versions.V13 : Versions.V12);

			if (offered12)
			{
				extensions.Add(new Extension(ExtensionType.ExtendedMasterSecret, []));
				extensions.Add(new Extension(ExtensionType.RenegotiationInfo, [0]));
				if (offersEcdhe12)
				{
					extensions.Add(new Extension(ExtensionType.EcPointFormats, ExtensionCodec.WriteByteList([0])));
				}

				if (OffersSessionTicket)
				{
					extensions.Add(new Extension(ExtensionType.SessionTicket, _ticket is { Protocol: Versions.V12 } ticket ? ticket.Ticket : []));
				}
			}

			AddCertificateTypes(extensions);
			// RFC 9846, Section 4.3.6: offer post-handshake authentication only with a credential to answer with (RFC 9846, Section 4.5.1).
			if (Offered13 && (Settings.HasCertificate || Settings.HasRawPublicKey))
			{
				extensions.Add(new Extension(ExtensionType.PostHandshakeAuth, []));
				_session._clientAuthentication.IsOffered = true;
			}

			// RFC 8879, Section 3: TLS 1.3 only; a 1.2 server ignores it.
			if (Offered13 && CertificateCompression.Offer(Settings.CertificateDecompressionAlgorithms) is { } compression)
			{
				extensions.Add(new Extension(ExtensionType.CompressCertificate, CompressedCertificateMessage.WriteAlgorithms(compression)));
			}

			// RFC 6066, Section 8: alike in the ClientHelloInner and the ClientHelloOuter, as a server that rejects ECH authenticates with a certificate too.
			//= 6066-8-1 6066-8-2
			if (_requestsOcsp)
			{
				extensions.Add(new Extension(ExtensionType.StatusRequest, CertificateStatus.EncodeOcspRequest()));
			}

			// RFC 6962, Section 3.3.1: empty, also in a ClientHello that offers a session to resume, and alike in the ClientHelloInner and the ClientHelloOuter.
			//= 6962-3.3.1-1 6962-3.3.1-3
			if (_requestsTimestamps)
			{
				extensions.Add(new Extension(ExtensionType.SignedCertificateTimestamp, []));
			}

			// RFC 9849, Section 10.5: the IDs can tell which server the client means, as one learned from an earlier connection to it does, so the ClientHelloOuter goes without them.
			//= draft-ietf-tls-trust-anchor-ids-08-5.2-C1
			if (kind is not HelloKind.Outer && _requestedTrustAnchorIds is { } trustAnchorIds)
			{
				extensions.Add(new Extension(ExtensionType.TrustAnchors, ExtensionCodec.WriteTrustAnchorIds(trustAnchorIds)));
			}

			// RFC 9147, Section 5.1: offer connection_id even without asking for one, so a server can; RFC 9146, Section 8: not where it is refused.
			if (_session._connectionIds.MayOffer(offered12, Offered13))
			{
				extensions.Add(new Extension(ExtensionType.ConnectionId, _session._connectionIds.Extension));
				// RFC 9853, Section 3: offer rrc with connection_id, never alone.
				if (Settings.ReturnRoutabilityCheck)
				{
					extensions.Add(new Extension(ExtensionType.ReturnRoutabilityCheck, []));
				}
			}

			// The ClientHelloOuter carries the inner cookie too, where a stateless server finds it (RFC 9849, Section 6.1.5).
			if (cookie13 is not null)
			{
				extensions.Add(new Extension(ExtensionType.Cookie, ExtensionCodec.WriteCookie(cookie13)));
			}

			if (_offersPskModes)
			{
				byte mode = Settings.PskWithoutForwardSecrecy ? ExtensionCodec.PskKeyExchange : ExtensionCodec.PskDheKeyExchange;
				extensions.Add(new Extension(ExtensionType.PskKeyExchangeModes, ExtensionCodec.WriteByteList(GreaseOf(TlsGreaseFields.PskKeyExchangeModes) is { } modeGrease ? [modeGrease.PskKeyExchangeMode, mode] : [mode])));
			}

			// Same position for real and GREASE ECH, so the two look alike (RFC 9849, Section 10.10.4).
			if (echExtension is not null)
			{
				extensions.Add(new Extension(ExtensionType.EncryptedClientHello, echExtension));
			}

			// RFC 8701, Section 3.1: GREASE extensions vary in length and content, so the second has one byte of data.
			if (GreaseOf(TlsGreaseFields.Extensions) is { } lastGrease)
			{
				extensions.Add(new Extension(lastGrease.SecondExtension, [0]));
			}

			// RFC 7685: empty until Pad knows the length of the rest.
			// A ClientHelloInner is padded its own way (RFC 9849, Section 6.1.3).
			if (kind is not HelloKind.Inner && Settings.ClientHelloLayout is { PaddedLength: not null })
			{
				extensions.Add(new Extension(ExtensionType.Padding, []));
			}

			Arrange(extensions);
			return (suites, extensions);
		}

		/// <summary>
		/// Orders the extensions by the ClientHelloLayout ranks; unranked ones follow in their original order.
		/// GREASE extensions keep the first and last places (RFC 8701, Section 3.1), padding follows them unless ranked, and <see cref="Assemble" /> appends pre_shared_key (RFC 9846, Section 4.3).
		/// </summary>
		/// <remarks>
		/// Every ClientHello of the handshake uses the same order, so the one after a HelloRetryRequest differs only where RFC 9846, Section 4.2.2 allows.
		/// The ClientHelloInner and ClientHelloOuter share it, so repeated extensions keep their relative order (RFC 9849, Section 5.1).
		/// </remarks>
		//= 8701-5-2 9846-4.2.2-2 9846-4.3-9 9846-4.3-10 9849-5.1-4
		private void Arrange(List<Extension> extensions)
		{
			if (_extensionRanks is not { } ranks)
			{
				return;
			}

			int padding = extensions is [.., { Type: (ushort)ExtensionType.Padding }] ? 1 : 0;
			int first = extensions.Count > padding && Grease.IsReserved(extensions[0].Type) ? 1 : 0;
			int last = extensions.Count > first + padding && Grease.IsReserved(extensions[^(1 + padding)].Type) ? 1 + padding : padding;
			bool paddingRanked = padding is 1 && ranks.ContainsKey((ushort)ExtensionType.Padding);
			List<Extension> middle = extensions.GetRange(first, extensions.Count - first - last);
			if (paddingRanked)
			{
				middle.Add(extensions[^1]);
				extensions.RemoveAt(extensions.Count - 1);
				--last;
			}

			// OrderBy is stable, so unranked extensions keep the library's order.
			Extension[] ranked = [.. middle.OrderBy(extension => ranks.TryGetValue(extension.Type, out int rank) ? rank : int.MaxValue)];
			extensions.RemoveRange(first, extensions.Count - first - last);
			extensions.InsertRange(first, ranked);
		}

		/// <summary>pre_shared_key with zeroed binders; null without PSKs or when it would not fit in a ClientHello.</summary>
		//= 6066-1.1-2 7925-7-1 9846-4.3.11-1 9846-4.7.1-2 9846-9.2-13 9846-E.1-1
		private Extension? BuildPreSharedKey()
		{
			if (_offeredPsks.Count is 0)
			{
				return null;
			}

			DateTimeOffset now = _session.TimeProvider.GetUtcNow();
			List<PskIdentity> identities = [.. _offeredPsks.Select(psk => new PskIdentity(psk.Identity, psk.Ticket?.GetObfuscatedAge(now) ?? 0))];
			return ExtensionCodec.CreateClientPreSharedKey(identities, GetBinderLengths());
		}

		private int[] GetBinderLengths()
		{
			return [.. _offeredPsks.Select(static psk => HashFunctions.GetLength(psk.Hash))];
		}

		/// <summary>Appends pre_shared_key (RFC 9846, Section 4.3.11) and makes the ClientHello, or returns null when the extensions do not fit or a ticket leaves a DTLS cookie exchange no room.</summary>
		//= 9147-5.1-3 9147-5.3-1 9147-5.3-3 9846-4.3-9 9846-4.3.11-19 9846-9.2-13 9849-6.1-10
		private ClientHello? Assemble(byte[] random, List<ushort> suites, List<Extension> extensions, Extension? preSharedKey)
		{
			if (preSharedKey is { } psk)
			{
				extensions.Add(psk);
			}
			else if (_offeredPsks.Count is not 0)
			{
				return null;
			}

			// The empty padding only marks its place, and counts for nothing until the rest is measured.
			int padding = extensions.FindIndex(static extension => extension.Type is (ushort)ExtensionType.Padding);
			if (padding >= 0)
			{
				extensions.RemoveAt(padding);
			}

			// extensions<8..2^16-1> (RFC 9147, Section 5.3): a server-chosen cookie or ticket may take up to 2^16-1 bytes and leave no room.
			if (Extension.GetListSize(extensions) > ushort.MaxValue)
			{
				return null;
			}

			ClientHello hello = new() { LegacyVersion = ProtocolVersion.Version12(Settings.IsStream), Random = random, SessionId = _legacySessionId, CipherSuites = suites, Extensions = extensions, IsStream = Settings.IsStream };
			// Until its cookie returns, a DTLS server takes a ClientHello only if it fits one record whole, and the ClientHello that returns it keeps the ticket (RFC 9846, Section 4.2.2).
			if (_ticket is not null && _clientHello is null && !Settings.IsStream && hello.EncodedLength + RetryAllowance > DtlsClientHelloAssembler.MaxMessageSize)
			{
				return null;
			}

			if (padding >= 0 && Settings.ClientHelloLayout is { PaddedLength: { } paddedLength })
			{
				Pad(hello, padding, paddedLength);
			}

			return hello;
		}

		/// <summary>The room that a DTLS ClientHello with a ticket leaves for what the next one adds.</summary>
		/// <remarks>
		/// A HelloVerifyRequest adds a cookie of up to 255 bytes to a field that the ClientHello already has.
		/// A HelloRetryRequest adds an extension for the cookie, and puts the share of one listed group in place of those sent.
		/// That cookie may take up to 2^16-1 bytes, but a server needs only a few hashes in it, so the allowance is that of a HelloVerifyRequest: a budget, not a limit of the protocol.
		/// </remarks>
		private int RetryAllowance
		{
			get
			{
				if (!Offered13)
				{
					return HelloVerifyRequest.MaxCookieLength;
				}

				const int entryHeader = 2 * sizeof(ushort);
				int sent = _context.KeyShares.Sum(static share => entryHeader + share.PublicKey.Length);
				int longest = entryHeader + Settings.KeyExchangeGroups.Max(KeyShare.GetClientKeyExchangeLength);
				return Extension.HeaderSize + sizeof(ushort) + HelloVerifyRequest.MaxCookieLength + Math.Max(0, longest - sent);
			}
		}

		/// <summary>Inserts at <paramref name="index" /> the padding that the handshake message, header included, needs to take at least <paramref name="paddedLength" /> bytes, if any (RFC 7685, Section 4).</summary>
		/// <remarks>
		/// It runs once the rest is final, with zeroed binders of their final length, so the binders cover the padding.
		/// The client pads ClientHelloOuter before sealing ClientHelloInner because ClientHelloOuterAAD includes the padding (RFC 9849, Section 5.2).
		/// A ClientHello after a HelloRetryRequest is padded anew (RFC 9846, Section 4.2.2).
		/// The extensions still fit: <paramref name="paddedLength" /> is at most 2^16-1 bytes, and the padding overshoots it by at most 3, fewer than the fields before the extensions take.
		/// </remarks>
		//= 7685-3-1 7685-3-2
		private void Pad(ClientHello hello, int index, int paddedLength)
		{
			// RFC 7685, Section 4 counts the 4-byte TLS handshake header; DTLS has 12 (RFC 9147, Section 5.2).
			int missing = paddedLength - (Settings.IsStream ? HandshakeMessage.TlsHeaderSize : HandshakeMessage.HeaderSize) - hello.EncodedLength;
			if (missing > 0)
			{
				// The padding extension needs at least its 4-byte header, so a ClientHello short by 1 to 3 bytes overshoots.
				hello.Extensions.Insert(index, new Extension(ExtensionType.Padding, new byte[Math.Max(0, missing - Extension.HeaderSize)]));
			}
		}

		/// <summary>The GREASE values when ClientHelloLayout.GreaseFields includes <paramref name="field" />, or null.</summary>
		private Grease? GreaseOf(TlsGreaseFields field)
		{
			return _grease is not null && (Settings.ClientHelloLayout?.GreaseFields ?? TlsGreaseFields.All).HasFlag(field) ? _grease : null;
		}

		//= 8701-3.1-1
		private static IEnumerable<ushort> WithGrease(ushort? grease, IEnumerable<ushort> values)
		{
			return grease is { } value ? values.Prepend(value) : values;
		}

		/// <remarks>
		/// The transcript takes the ClientHello sent, which is the ClientHelloOuter under ECH; the ClientHelloInner goes into its own transcript.
		/// Only a ClientHello without ECH gets its binders here: a ClientHelloInner has them already, and a ClientHelloOuter's are random.
		/// </remarks>
		//= 6347-4.2.1-20
		private void SendClientHello()
		{
			ClientHello hello = _clientHello ?? throw new InvalidOperationException();
			byte[] body = hello.Encode();
			if (_ech is null && hello.FindExtension(ExtensionType.PreSharedKey) is not null)
			{
				WriteBinders(body, _context.Transcript);
			}

			// RFC 9147, Section 4: every ClientHello not sent after a HelloRetryRequest is initial, including the answer to a HelloVerifyRequest.
			//= 9147-4-2 9846-5.1-16
			OutgoingFlight flight = new(FlightCategory.Handshake) { InitialClientHello = !_session.UsedHelloRetryRequest };
			_session.AddMessage(flight, HandshakeType.ClientHello, body, 0);
			if (_ech is { Status: not EchStatus.Rejected } ech)
			{
				ech.InnerTranscript.Add(HandshakeType.ClientHello, 0, ech.InnerBody);
			}

			// RFC 9147, Section 5.2 lets an implementation discard messages ahead of the next expected one.
			// Anything buffered now predates this ClientHello, as the server answers only once it has it, so a stale ServerHello, such as one on a reused socket, would pass for the answer.
			//= 6347-4.2.2-3 9147-5.2-3
			_session._reassembler.DiscardBuffered();
			_session.SendFlight(flight);
			_state = ClientState.WaitServerHello;
		}

		/// <summary>
		/// Whether the state takes a message that may be anyone's (<see cref="HandshakeMessage.Provisional" />): next in its epoch and passing every check <see cref="HandleMessage" /> makes before state changes, ServerKeyExchange signature included.
		/// The session drops a refused message instead of failing with an alert (<see cref="TryDequeueMessage" />).
		/// </summary>
		/// <remarks>
		/// Only unprotected DTLS 1.2 server messages may be anyone's: Certificate through ServerHelloDone, CertificateStatus among them, and NewSessionTicket.
		/// Other messages are protected, or arrive before anything unauthenticated can be next: the client discards its buffer when it resends the ClientHello, and DTLS 1.3 buffers nothing unprotected after the ServerHello.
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
						ReadServerCertificate12(message.Body).Key.Dispose();
						break;
					case HandshakeType.CertificateStatus:
						_ = ReadCertificateStatus12(message.Body);
						break;
					case HandshakeType.ServerKeyExchange:
						if (ReadServerKeyExchange12(message.Body) is { } agreed)
						{
							CryptographicOperations.ZeroMemory(agreed.SharedSecret);
						}

						break;
					case HandshakeType.CertificateRequest:
						CertificateRequestMessage.Parse12(message.Body);
						break;
					case HandshakeType.ServerHelloDone:
						CheckServerHelloDone(message.Body);
						break;
					case HandshakeType.NewSessionTicket:
						NewSessionTicketMessage.Parse12(message.Body);
						break;
				}

				return true;
			}
			catch (Exception exception) when (exception is AlertException or CryptographicException)
			{
				return false;
			}
		}

		/// <summary>
		/// Whether the state takes a message of this type and epoch next; <see cref="HandleMessage" /> refuses others with unexpected_message (RFC 9846, Section 4).
		/// This is the single source of the server's message order.
		/// </summary>
		//= 6347-4.1-4 9846-4-2
		public bool Takes(HandshakeType type, ulong epoch)
		{
			return _state switch
			{
				// A HelloVerifyRequest comes only from a DTLS 1.2 server, so it cannot follow a HelloRetryRequest.
				ClientState.WaitServerHello => epoch is 0 && (type is HandshakeType.ServerHello || (type is HandshakeType.HelloVerifyRequest && _offered12 && !_session.UsedHelloRetryRequest && !Settings.IsStream)),
				ClientState.Wait12ServerFlight => epoch is 0 && TakesInServerFlight12(type),
				ClientState.Wait12Finished or ClientState.Wait12ResumedFinished => (type, epoch) switch
				{
					(HandshakeType.NewSessionTicket, 0) => _ticketPromised && _pendingTicket12 is null,
					(HandshakeType.Finished, 1) => !_ticketPromised || _pendingTicket12 is not null,
					_ => false
				},
				_ => epoch is 2 && (_state, type) switch
				{
					(ClientState.Wait13EncryptedExtensions, HandshakeType.EncryptedExtensions) => true,
					(ClientState.Wait13CertificateOrRequest, HandshakeType.CertificateRequest) => true,
					(ClientState.Wait13CertificateOrRequest or ClientState.Wait13Certificate, HandshakeType.Certificate or HandshakeType.CompressedCertificate) => true,
					(ClientState.Wait13CertificateVerify, HandshakeType.CertificateVerify) => true,
					(ClientState.Wait13Finished, HandshakeType.Finished) => true,
					_ => false
				}
			};
		}

		//= 5077-3.3-4 5077-3.4-6 6347-4.1-4 6347-4.2.1-18 6347-4.2.1-20 6347-5-2 9147-5.1-11 9147-5.2-4 9147-5.2-5 9147-5.3-4 9846-4-2
		//= 9846-4.2.3-12 9846-4.6-4
		public void HandleMessage(HandshakeMessage message)
		{
			_serverAnswered = true;
			if (!Takes(message.Type, message.Epoch))
			{
				throw AlertException.Unexpected($"Unexpected {message.Type} in client state {_state}.");
			}

			switch (_state, message.Type)
			{
				case (ClientState.WaitServerHello, HandshakeType.HelloVerifyRequest):
					HandleHelloVerifyRequest(message);
					break;
				case (ClientState.WaitServerHello, _):
					ServerHello hello = ServerHello.Parse(message.Body);
					if (hello.IsHelloRetryRequest)
					{
						HandleHelloRetryRequest(hello, message);
					}
					else
					{
						HandleServerHello(hello, message);
					}

					break;
				case (ClientState.Wait12ServerFlight, _):
					HandleServerFlight12(message);
					break;
				case (ClientState.Wait12Finished or ClientState.Wait12ResumedFinished, HandshakeType.NewSessionTicket):
					_pendingTicket12 = NewSessionTicketMessage.Parse12(message.Body);
					_context.Transcript.Add(message);
					break;
				case (ClientState.Wait12Finished or ClientState.Wait12ResumedFinished, _):
					HandleServerFinished12(message);
					break;
				default:
					HandleServerFlight13(message);
					break;
			}
		}

		//= 6347-4.2.1-2 6347-4.2.1-5 6347-4.2.1-6 6347-4.2.6-2 8701-3.1-12 9147-5.2-5 9147-5.3-4 9147-11-2
		private void HandleHelloVerifyRequest(HandshakeMessage message)
		{
			ClientHello hello = _clientHello ?? throw new InvalidOperationException();
			hello.Cookie = HelloVerifyRequest.ParseCookie(message.Body);
			_helloVerifyReceived = true;
			// RFC 6347, Section 4.2.1: neither the first ClientHello nor the HelloVerifyRequest enters the transcript.
			// Only DTLS 1.2 servers send it, so the ClientHelloOuter keeps its first payload, which no server decrypts again.
			_context.Transcript.Clear();
			_ech?.InnerTranscript.Clear();
			SendClientHello();
		}

		//= 8701-3.1-12 8701-3.1-13 8701-3.1-15 8996-5-5 9147-5.1-2 9147-5.1-4 9147-5.1-11 9147-5.1-13 9147-5.1-C1 9147-5.1-C5 9147-5.4-C1
		//= 9147-11-2 9846-4.2.2-2 9846-4.2.3-6 9846-4.2.4-4 9846-4.2.4-5 9846-4.2.4-6 9846-4.2.4-7 9846-4.2.4-8 9846-4.2.4-11 9846-4.3-6 9846-4.3.1-15
		//= 9846-4.3.2-2 9846-4.3.8-3 9846-4.3.8-10 9846-4.3.8-14 9846-4.3.8-15 9846-4.3.8-16 9846-4.3.8-17 9846-4.3.8-21 9846-4.7.1-6
		//= 9846-9.2-2 9846-E.5-9 9954-2-2 9954-3.2-3
		private void HandleHelloRetryRequest(ServerHello retry, HandshakeMessage message)
		{
			if (_session.UsedHelloRetryRequest || !Offered13)
			{
				throw AlertException.Unexpected("Unexpected HelloRetryRequest.");
			}

			// RFC 9147, Section 5.2: a DTLS 1.3 server sends no HelloVerifyRequest, and a HelloRetryRequest selects DTLS 1.3, so this version is not acceptable (RFC 9846, Appendix E.1).
			//= 9147-5.2-4 9147-5.2-5 9846-E.1-3
			if (_helloVerifyReceived)
			{
				throw AlertException.ProtocolVersion(HelloVerifyRequestThenDtls13);
			}

			byte[] versions = retry.FindExtension(ExtensionType.SupportedVersions) ?? throw AlertException.IllegalParameter("HelloRetryRequest lacks supported_versions.");
			// RFC 9846, Section 4.2.4: the fixed fields are checked as in a ServerHello (Section 4.2.3; RFC 9147, Section 5.4).
			if (retry.LegacyVersion != ProtocolVersion.Version12(Settings.IsStream))
			{
				throw AlertException.ProtocolVersion($"A HelloRetryRequest must have {(Settings.IsStream ? "TLS" : "DTLS")} 1.2 in legacy_version.");
			}

			CheckSessionIdEcho13(retry);
			if (ExtensionCodec.ParseUInt16(versions) != ProtocolVersion.Version13(Settings.IsStream) || retry.CompressionMethod is not 0)
			{
				throw AlertException.IllegalParameter("Invalid HelloRetryRequest.");
			}

			CipherSuiteInfo suite = OfferedSuite(retry.CipherSuite) is { Protocol: Versions.V13 } offered ? offered : throw AlertException.IllegalParameter("HelloRetryRequest selected an unoffered suite.");
			byte[]? cookie = null;
			TlsKeyExchangeGroup? group = null;
			foreach (Extension extension in retry.Extensions)
			{
				ExtensionRules.CheckAnswer(extension, ExtensionContext.HelloRetryRequest, Offer.Extensions);
				switch ((ExtensionType)extension.Type)
				{
					case ExtensionType.Cookie:
						cookie = ExtensionCodec.ParseCookie(extension.Data);
						break;
					case ExtensionType.KeyShare:
						ushort requested = ExtensionCodec.ParseUInt16(extension.Data);
						if (!Settings.KeyExchangeGroups.Contains((TlsKeyExchangeGroup)requested) || _context.KeyShares.Exists(share => (ushort)share.Group == requested))
						{
							throw AlertException.IllegalParameter("HelloRetryRequest requested an unusable group.");
						}

						group = (TlsKeyExchangeGroup)requested;
						break;
				}
			}

			if (cookie is null && group is null)
			{
				throw AlertException.IllegalParameter("HelloRetryRequest would not change the ClientHello.");
			}

			// RFC 8998, Section 3.3.1.2: SM cipher suites require a key share on curveSM2.
			//= 8998-3.3.1.2-5
			if (group is { } asked && !ClientHelloVerifier.TakesGroup(suite, asked))
			{
				throw AlertException.IllegalParameter("The HelloRetryRequest selected a cipher suite of RFC 8998 and another group than curveSM2.");
			}

			_session.UsedHelloRetryRequest = true;
			_context.NegotiatedSuite = suite;
			// RFC 9846, Section 4.2.2: drop PSKs whose hash does not fit the suite; the rest get new binders.
			_offeredPsks.RemoveAll(psk => psk.Hash != suite.Hash);
			_context.Transcript.ReplaceWithMessageHash(suite.Hash);
			_context.Transcript.Add(message);
			CheckHelloRetryRequestEch(message, suite);
			if (group is { } newGroup)
			{
				_groupRequested = true;
				_context.DisposeKeyShares();
				_context.KeyShares.Add(KeyShare.Generate(newGroup));
			}

			// The second ClientHello repeats the first apart from the requested changes, the PSK offer and the padding (RFC 9846, Section 4.2.2).
			// A cookie too large to fit is well formed but unusable, hence illegal_parameter (RFC 9846, Section 6.2).
			_clientHello = BuildClientHello(cookie) ?? throw AlertException.IllegalParameter("The HelloRetryRequest would make the ClientHello too long.");
			SendClientHello();
		}

		//= 5246-7.4.1.2-8 5246-A.5-1 5246-E.1-1 6347-4.2.1-9 7627-6.4-1 8442-3-3 8701-3.1-11 8701-3.1-12 8701-3.1-13 8996-4-2 8996-4-5 8996-5-2
		//= 8996-5-5 8996-6-3 8998-3.1-1 9147-5.2-5 9147-5.3-C2 9147-5.4-C1 9325-3.1.1-2 9325-3.1.2-1 9325-3.1.2-4 9325-3.3-1 9846-4.2.3-2
		//= 9846-4.2.3-7 9846-4.2.3-9 9846-4.2.3-16 9846-4.2.3-18 9846-4.2.4-10 9846-4.2.4-13 9846-4.3.1-15 9846-4.3.1-16 9846-4.3.1-17 9846-4.3.1-18
		//= 9846-4.3.1-19 9846-5.1-6 9846-9.2-1 9846-E.1-3 9846-E.5-4 9846-E.5-9 10015-5.2-1
		private void HandleServerHello(ServerHello hello, HandshakeMessage message)
		{
			byte[]? versions = hello.FindExtension(ExtensionType.SupportedVersions);
			bool dtls13 = versions is not null && ExtensionCodec.ParseUInt16(versions) == ProtocolVersion.Version13(Settings.IsStream);
			// RFC 9846, Section 4.3.1: supported_versions must select an offered version, and a 1.2-only offer has no 1.3.
			if (versions is not null && (!dtls13 || !Offered13))
			{
				throw AlertException.IllegalParameter("supported_versions selected an unoffered version.");
			}

			// RFC 9147, Section 5.2: DTLS 1.3 after a HelloVerifyRequest is not acceptable (RFC 9846, Appendix E.1).
			//= 9147-5.2-4 9147-5.2-5 9846-E.1-3
			if (dtls13 && _helloVerifyReceived)
			{
				throw AlertException.ProtocolVersion(HelloVerifyRequestThenDtls13);
			}

			// RFC 9846, Section 4.2.4: the ServerHello keeps the version the HelloRetryRequest selected.
			if (_session.UsedHelloRetryRequest && !dtls13)
			{
				throw AlertException.IllegalParameter("The ServerHello does not keep the version of the HelloRetryRequest.");
			}

			// RFC 9846, Section 4.2.3: legacy_version is 1.2 in both versions (RFC 9147, Section 5.4).
			if ((!dtls13 && !_offered12) || hello.LegacyVersion != ProtocolVersion.Version12(Settings.IsStream))
			{
				throw AlertException.ProtocolVersion("The server selected an unoffered version.");
			}

			if (!dtls13 && Offered13 && hello.HasDowngradeSentinel)
			{
				throw AlertException.IllegalParameter($"Downgrade to {(Settings.IsStream ? "TLS" : "DTLS")} 1.2 detected.");
			}

			CipherSuiteInfo suite = OfferedSuite(hello.CipherSuite) ?? throw AlertException.IllegalParameter("The server selected an unoffered suite.");
			if (suite.Protocol != (dtls13 ? Versions.V13 : Versions.V12) || hello.CompressionMethod is not 0 || (_session.UsedHelloRetryRequest && _context.Suite != suite))
			{
				throw AlertException.IllegalParameter("Invalid ServerHello parameters.");
			}

			_session._protocol = dtls13 ? Versions.V13 : Versions.V12;
			if (dtls13)
			{
				// The server protects subsequent 1.3 handshake messages (RFC 9147, Section 6.1).
				_session._peerProtects = true;
			}

			if (_ech is { } ech)
			{
				CheckServerHelloEch(ech, message, suite, dtls13);
			}

			// RFC 9849, Section 6.1.7: a server that rejected ECH must authenticate for the public name with a certificate, which 1.2 PSK suites lack.
			// The ClientHelloOuter still offers them so it looks like a GREASE ECH ClientHello.
			// Refusing before answering keeps the PSK identity, which only the encrypted ClientHelloInner carried, out of a cleartext ClientKeyExchange.
			//= 9849-6.1.7-1
			if (EchRejected && suite.UsesPsk)
			{
				throw new AlertException(TlsAlertDescription.HandshakeFailure, $"The server rejected Encrypted Client Hello and selected {suite.Id}, which cannot authenticate it for the public name of the ECHConfig.")
				{
					IsAuthentication = true
				};
			}

			_context.NegotiatedSuite = suite;
			_context.ServerRandom = hello.Random;
			_context.Transcript.Add(message);
			if (dtls13)
			{
				HandleServerHello13(hello);
				// Raise the minimum epoch only now, so the alert goes out under handshake keys, which the server reads.
				// Buffered epoch 0 fragments of later messages would mean the server continued in epoch 0 past its key change, which ends the handshake.
				_session._reassembler.RaiseMinimumEpoch(2);
			}
			else
			{
				HandleServerHello12(hello);
			}
		}

		//= 9846-4.2.3-7
		private CipherSuiteInfo? OfferedSuite(ushort id)
		{
			return _clientHello is { } hello && hello.CipherSuites.Contains(id) ? CipherSuiteInfo.Find(id) : null;
		}

		private ClientHello Offer => _clientHello ?? throw new InvalidOperationException();

		//= 5764-4.1.1-3 5764-4.1.1-4 5764-4.1.3-6 5764-4.1.3-7 7301-3.1-7 7301-3.2-3 7714-1-3 9325-3.8-1 9325-3.8-3 9849-10.5-5
		private void AcceptServerExtension(Extension extension)
		{
			if ((ExtensionType)extension.Type is ExtensionType.ApplicationLayerProtocolNegotiation)
			{
				List<SslApplicationProtocol> chosen = ExtensionCodec.ParseApplicationProtocols(extension.Data);
				// A server that rejected ECH answers the ClientHelloOuter and its protocols.
				SslApplicationProtocol[] offered = EchRejected ? Settings.EchOuterApplicationProtocols ?? Settings.ApplicationProtocols : Settings.ApplicationProtocols;
				if (chosen is not [var protocol] || !offered.Contains(protocol))
				{
					throw AlertException.IllegalParameter("The server selected an unoffered application protocol.");
				}

				_context.ApplicationProtocol = protocol;
				return;
			}

			(List<ushort> profiles, byte[] mki) = ExtensionCodec.ParseUseSrtp(extension.Data);
			if (profiles is not [var profile] || !Settings.SrtpProfiles.Contains((DtlsSrtpProfile)profile))
			{
				throw AlertException.IllegalParameter("The server selected an unoffered SRTP profile.");
			}

			// RFC 5764, Section 4.1.3: the client offered no MKI, so the server may not name one.
			if (mki.Length is not 0)
			{
				throw AlertException.IllegalParameter("The server's use_srtp has an MKI the client did not offer.");
			}

			_context.SrtpProfile = (DtlsSrtpProfile)profile;
		}

		//= 5764-4.1.1-6 9846-4.2.2-21
		private void RequireSrtp(List<Extension> serverExtensions)
		{
			if (Settings.SrtpRequired && Extension.Find(serverExtensions, ExtensionType.UseSrtp) is null)
			{
				throw AlertException.HandshakeFailure("The server selected no SRTP protection profile.");
			}
		}

		/// <summary>
		/// Refuses an OCSP response stapled beside a raw public key with bad_certificate_status_response: a CertID names a certificate by its issuer and serial number (RFC 6960, Section 4.1.1), which a raw public key does not have (RFC 7250), so no response for it can be satisfactory (RFC 6066, Section 8).
		/// </summary>
		//= 6066-8-9
		private void CheckStapledCredential()
		{
			if (_context.PeerCertificateType is TlsCertificateType.RawPublicKey)
			{
				throw new AlertException(TlsAlertDescription.BadCertificateStatusResponse, "The server stapled an OCSP response to a raw public key, which no OCSP response can name.");
			}
		}

		/// <summary>
		/// Refuses with illegal_parameter what only a certificate can have beside a raw public key: signed certificate timestamps, as a log signs no raw public key (RFC 6962, Section 3.2), and a match of trust anchors, as it has none.
		/// </summary>
		private void RequireCertificate(string extension)
		{
			if (_context.PeerCertificateType is TlsCertificateType.RawPublicKey)
			{
				throw AlertException.IllegalParameter($"The server sent {extension} with a raw public key, which is no certificate.");
			}
		}

		private static void CheckServerHelloDone(ReadOnlySpan<byte> body)
		{
			if (body.Length is not 0)
			{
				throw AlertException.Decode("The ServerHelloDone is not empty.");
			}
		}

		private void SendClientFlightOrRequestCertificate(Action send)
		{
			// RFC 9849, Section 6.1.7: after a rejected ECH the client sends no certificate, so it has none to ask for.
			if (CertificateRequest is not null && _clientCertificateType is TlsCertificateType.X509 && _applicationIdentity is null && Settings is { HasCertificate: false, LocalCertificateTypes: null } && !EchRejected)
			{
				_session.Suspend(TlsEngineStatus.CertificateRequested, send);
				return;
			}

			send();
		}

		/// <summary>The local credential and scheme to answer a CertificateRequest with, or null to send no certificate; <paramref name="trustAnchorIds" /> are those of its trust_anchors, null without it, as always in 1.2.</summary>
		/// <remarks>
		/// <para>
		/// The best identity (<see cref="LocalIdentity.Rank" />) that may answer the request (<see cref="MayAnswer" />) and suits it wins; the context's order breaks ties.
		/// Its key must make a scheme that both <see cref="ContextSettings.Signatures" /> and the server's request list, and in 1.2 also fit the requested certificate_types (RFC 5246, Section 7.4.4; RFC 8422, Section 3).
		/// In 1.2 every certificate of the chain must be signed with a pair the server lists (RFC 5246, Section 7.4.6); the library exempts a last one it takes as self-signed, as RFC 9846, Section 4.3.3 does in 1.3, though RFC 5246 has no such exception.
		/// In 1.3 a chain signed with other algorithms goes only as the fallback that RFC 9846, Section 4.5.1.2 allows.
		/// </para>
		/// <para>
		/// An identity selected at CertificateRequested goes whatever CAs and trust anchors the server names, if its key and, in 1.2, its chain suit the request.
		/// </para>
		/// </remarks>
		//= 5246-7.4.4-1 5246-7.4.4-2 5246-7.4.4-3 5246-7.4.4-4 5246-7.4.6-8 5246-7.4.6-9 5246-7.4.6-10 5246-7.4.8-2 8422-3-1 8422-3.1-1
		//= 8422-5.6-1 8701-4.2-2 8701-4.2-3 9155-5-1 9846-4.3.4-1 9846-4.5.1-3 9846-4.5.1.2-2 9846-4.5.1.2-5 9846-4.5.1.2-13 9846-4.5.2-5
		//= 9847-D9 9849-6.1.7-3 9963-3-5 10015-2-5 draft-ietf-tls-trust-anchor-ids-08-5.4-1
		private SigningCredential? SelectClientCredential(CertificateRequestMessage request, IReadOnlyList<TrustAnchorId>? trustAnchorIds)
		{
			// RFC 9849, Section 6.1.7: a server that rejected ECH gets an empty Certificate.
			if (EchRejected)
			{
				return null;
			}

			Versions protocol = _session._protocol;
			CertificateCriteria criteria = new(protocol, request.CertificateSignatureSchemes ?? request.SignatureSchemes, request.CertificateAuthorities, trustAnchorIds, trustAnchorIds is null ? default : _session.TimeProvider.GetUtcNow());
			ReadOnlySpan<LocalCredential> candidates = _applicationIdentity is { } chosen ? [chosen] : Settings.CredentialsOf(_clientCertificateType);
			(CertificateRank Rank, SigningCredential Signing)? best = null;
			foreach (LocalCredential credential in candidates)
			{
				if (!SuitsRequest(request, credential))
				{
					continue;
				}

				CertificateRank rank = CertificateRank.RawPublicKey;
				if (credential is LocalIdentity identity)
				{
					rank = identity.Rank(criteria, asked: identity.TrustAnchor?.Matches(trustAnchorIds) is true);
					if ((protocol is Versions.V12 && rank.Unlisted) || (_applicationIdentity is null && !MayAnswer(identity, rank, criteria)))
					{
						continue;
					}
				}

				if ((best is not { } current || rank.CompareTo(current.Rank) < 0)
					&& Settings.Signatures.Select(credential, request.SignatureSchemes, protocol) is { } signing)
				{
					best = (rank, signing);
				}
			}

			return best?.Signing;
		}

		/// <summary>Whether an identity of the context may answer a request: the server accepts its issuer, or says nothing that leaves the issuer out.</summary>
		/// <remarks>
		/// certificate_authorities leaves out every issuer that it does not name (RFC 9846, Section 4.5.1.2; RFC 5246, Section 7.4.6).
		/// trust_anchors leaves out every trust anchor with an ID that it does not ask for, unless it is empty, as only the list of a client may be inaccurate (draft-ietf-tls-trust-anchor-ids-08, Section 5.2).
		/// A chain without an ID takes no part in it and stays a fallback (Section 5.3).
		/// </remarks>
		//= 5246-7.4.6-9 9846-4.5.1.2-5 draft-ietf-tls-trust-anchor-ids-08-5.3-4 draft-ietf-tls-trust-anchor-ids-08-5.4-2 draft-ietf-plants-merkle-tree-certs-09-8.2-1
		private static bool MayAnswer(LocalIdentity identity, CertificateRank rank, CertificateCriteria criteria)
		{
			return rank.Signal is not IssuerSignal.None
				|| (!identity.RequiresAcceptableIssuer && criteria.Authorities is null && (identity.TrustAnchor is null || criteria.TrustAnchorIds is null or []));
		}

		/// <summary>Whether the key of <paramref name="credential" /> is of a type that a 1.2 request names, and of SM2 for an RFC 8998 suite.</summary>
		//= 5246-7.4.4-3 8422-3-1 8422-3.1-1 8998-3.3.2-3 8998-3.3.4-1
		private bool SuitsRequest(CertificateRequestMessage request, LocalCredential credential)
		{
			// TLS 1.2 uses ecdsa_sign for both ECDSA and EdDSA (RFC 8422, Section 3).
			bool requested = request.CertificateTypes is not { } types || credential.Key.KeyExchange12 switch
			{
				KeyExchangeKind.EcdheRsa => types.Contains(CertificateRequestMessage.RsaSign),
				KeyExchangeKind.EcdheEcdsa => types.Contains(CertificateRequestMessage.EcdsaSign),
				_ => false
			};
			return requested && (!_context.Suite.IsShangMi || credential.FitsShangMi);
		}

		//= 9846-4.3.7-4
		private void Complete()
		{
			_session.CompleteHandshake();
			ReleaseHelloState();
			RememberGroup();
		}

		public bool HoldsHelloState => _clientHello is not null || _offeredPsks.Count is not 0 || _ticket is not null || _greaseEch is not null || _ech is { HoldsHelloState: true }
			|| StapledOcspResponse.Length is not 0 || ExtensionTimestampList.Length is not 0 || TimestampCheck is not null || _requestedTrustAnchorIds is not null || _availableTrustAnchors is not null || Refusal is not null;

		/// <summary>Drops what only the ClientHellos and the server's answer need, once the handshake completes, fails or is disposed.</summary>
		/// <remarks>
		/// The context owns the external and imported PSKs, which other handshakes share, so they are not erased.
		/// This handshake owns and erases its ticket secret.
		/// The transcript stays for post-handshake authentication.
		/// </remarks>
		//= 9180-9.7.1-5
		public void ReleaseHelloState()
		{
			_clientHello = null;
			_offeredPsks.Clear();
			_greaseEch = null;
			StapledOcspResponse = [];
			ExtensionTimestampList = [];
			TimestampCheck = null;
			_requestedTrustAnchorIds = null;
			_availableTrustAnchors = null;
			Refusal = null;
			ReleaseTicket();
			_ech?.ReleaseHelloState();
		}

		//= 9846-4.3.7-3
		private TlsKeyExchangeGroup? PreferredGroup(List<ushort> serverGroups)
		{
			foreach (ushort group in serverGroups)
			{
				if (Array.IndexOf(Settings.KeyExchangeGroups, (TlsKeyExchangeGroup)group) >= 0)
				{
					return (TlsKeyExchangeGroup)group;
				}
			}

			return null;
		}

		/// <summary>
		/// Remembers the group the server prefers, or else the one it negotiated, for the next 1.3 handshake.
		/// Both are authenticated only once the handshake completes (RFC 9846, Section 4.3.7).
		/// A 1.2 handshake clears the group of the server name, as the server no longer negotiates 1.3.
		/// </summary>
		/// <remarks>A handshake that offers ECH leaves the cache alone, as such handshakes never use it (RFC 9849, Section 10.5).</remarks>
		//= 9846-4.3.7-3 9846-4.3.7-4 9849-10.5-1
		private void RememberGroup()
		{
			if (_ech is not null || Settings.ServerGroups is not { } cache || _context.TargetHostName is not { } serverName)
			{
				return;
			}

			if (_session._protocol is Versions.V12)
			{
				cache.Remove(serverName);
			}
			else if ((_serverPreferredGroup ?? _context.KeyExchangeGroup) is { } group)
			{
				cache.Set(serverName, group);
			}
		}

		/// <summary>Forgets the remembered group if the handshake fails before the client handles any server handshake message.</summary>
		/// <remarks>Removing the cached group lets the next handshake use the default key shares.</remarks>
		//= 9846-4.3.7-4
		public void HandleFailure()
		{
			if (!_serverAnswered && _rememberedGroup is { } group && _context.TargetHostName is { } serverName)
			{
				Settings.ServerGroups?.Remove(serverName, group);
			}
		}

		//= 5077-3.2-5 5077-3.4-2 5246-7.4.1.2-1 5246-7.4.1.2-5 5246-E.1-4 6066-3-13 6347-4.2.4.1-1 7507-4-5 7925-7-4 9147-5.3-3
		//= 9147-5.3-2 9147-5.8.2-6 9846-4.2.2-8 9846-4.2.2-12 9846-4.2.2-14 9846-4.7.1-2 9846-4.7.1-6 9846-4.7.1-7 9846-4.7.1-8 9846-C.4-1
		//= 9846-E.1-1 9849-6.1-4 9849-6.2.1-6 9849-10.5-3
		private void TakeTicket()
		{
			if (Settings.ClientTickets?.Take(_context.TargetHostName, _session.TimeProvider.GetUtcNow()) is not { } ticket)
			{
				return;
			}

			// RFC 9147, Section 5.8.2: a round trip known from an earlier connection sets the timer, unless the caller set one.
			if (_session._options.InitialRetransmissionTimeout is null && ticket.RoundTrip is { } roundTrip)
			{
				_session._timer.Assume(roundTrip);
			}

			// RFC 9849, Section 6.1: a ClientHelloInner offers no 1.2 session, and the ClientHelloOuter none tied to the server name (Section 10.5).
			bool usable = ticket.Protocol is Versions.V12
				? _offered12 && OffersSessionTicket && IsUsableClientSuite(ticket.Suite, Versions.V12) && _ech is null
				: Offered13 && Settings.CipherSuites.Any(suite => IsUsableClientSuite(suite, Versions.V13) && suite.Hash == ticket.Suite.Hash);
			if (!usable)
			{
				CryptographicOperations.ZeroMemory(ticket.Secret);
				return;
			}

			_ticket = ticket;
			if (ticket.Protocol is Versions.V12)
			{
				// The legacy_session_id carries the 1.2 session ID, also when offering 1.3, and the server echoes it on resumption (RFC 9846, Section 4.2.2; RFC 5246, Section 7.4.1.3).
				// A ticket without one gets a random ID, which the server echoes on accepting the ticket (RFC 5077, Section 3.4).
				// RFC 9147, Section 5.3 sends the cached DTLS 1.2 session ID when there is one, and otherwise an empty one.
				// For tickets without a cached ID, the generated ID allows the client to recognize resumption at ServerHello (draft-ietf-tls-rfc9147bis-02, Section 5.3 and erratum 8067).
				_legacySessionId = ticket.SessionId.Length is not 0 ? [.. ticket.SessionId] : RandomNumberGenerator.GetBytes(32);
			}
			else
			{
				_offeredPsks.Add(new OfferedPsk(ticket.Ticket, ticket.Secret, ticket.Suite.Hash, ticket, PskKind.Resumption));
			}
		}

		/// <summary>
		/// Computes each PSK binder of <paramref name="body" /> over the ClientHello truncated before the binders (RFC 9846, Section 4.3.11.2).
		/// <paramref name="transcript" /> is the handshake before this ClientHello; the inner one for the binders of a ClientHelloInner.
		/// </summary>
		//= 9147-5.1-4 9846-4.2.2-2
		private void WriteBinders(byte[] body, Transcript transcript)
		{
			int bindersSize = ExtensionCodec.GetBindersSize(GetBinderLengths());
			int offset = body.Length - bindersSize + 2;
			foreach (OfferedPsk psk in _offeredPsks)
			{
				byte[] binder = _context.ComputeBinder(psk.Key, psk.Hash, psk.Kind, body, bindersSize, transcript);
				binder.CopyTo(body, offset + 1);
				offset += 1 + binder.Length;
			}
		}

		/// <summary>Withdraws the ticket that <see cref="TakeTicket" /> took, before the ClientHello goes, with its GREASE stand-in.</summary>
		//= 5077-3.3-8
		private void ForgoTicket()
		{
			foreach (OfferedPsk psk in _offeredPsks)
			{
				if (psk.Ticket is not null)
				{
					_ech?.GreaseIdentities.Remove(psk);
				}
			}

			_offeredPsks.RemoveAll(static psk => psk.Ticket is not null);
			_legacySessionId = [];
			ReleaseTicket();
		}

		private void ReleaseTicket()
		{
			if (_ticket is { } ticket)
			{
				CryptographicOperations.ZeroMemory(ticket.Secret);
				_ticket = null;
			}
		}
	}
}
