using System.Collections.ObjectModel;
using System.Diagnostics;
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
	/// <remarks>The client credential chosen here for a handshake CertificateRequest also answers post-handshake ones.</remarks>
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

		private CipherSuiteInfo? _retrySuite;
		private bool _serverKeyExchangeReceived;
		private bool _serverCertificateReceived;

		/// <summary>Whether the ClientHellos ask for a stapled OCSP response (RFC 6066, Section 8); fixed by the first, which the others repeat.</summary>
		private bool _requestsOcsp;

		/// <summary>Whether the 1.2 ServerHello answered status_request, after which a CertificateStatus may follow the Certificate (RFC 6066, Section 8).</summary>
		private bool _certificateStatusAnnounced;

		private bool _certificateStatusReceived;

		/// <summary>The ClientKeyExchange carries this after the private key is gone.</summary>
		private byte[]? _ecdhePublicKey;

		/// <summary>The identity the application gave at CertificateRequested; it goes regardless of the CAs the server names.</summary>
		private LocalIdentity? _applicationIdentity;

		/// <summary>Cache of <see cref="AcceptableIssuers" /> for the current <see cref="LatestCertificateRequest" />.</summary>
		private ReadOnlyCollection<ReadOnlyMemory<byte>>? _acceptableIssuers;

		private ClientTicket? _ticket;

		//= 9846-4.2.2-12
		private byte[] _legacySessionId = [];
		private List<OfferedPsk> _offeredPsks = [];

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

		/// <summary>Whether the server can answer only in 1.3: the ClientHello offered nothing else, or a HelloRetryRequest selected it.</summary>
		public bool Expects13 => !_offered12 || _retrySuite is not null;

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
		public CertificateRequestMessage? LatestCertificateRequest
		{
			get;
			set
			{
				field = value;
				_acceptableIssuers = null;
			}
		}

		/// <summary>The certificate_authorities of <see cref="LatestCertificateRequest" />, or null when it names none (RFC 9846, Section 4.3.4; RFC 5246, Section 7.4.4).</summary>
		/// <remarks>Cached per request, so repeated calls do not allocate.</remarks>
		public IReadOnlyList<ReadOnlyMemory<byte>>? AcceptableIssuers => LatestCertificateRequest?.CertificateAuthorities is { Count: > 0 } names ? _acceptableIssuers ??= new(names.ConvertAll(static name => new ReadOnlyMemory<byte>(name))) : null;

		/// <summary>
		/// The schemes of signature_algorithms, which the server signs with (RFC 9846, Section 4.5.2; RFC 5246, Section 7.4.1.4.1).
		/// Every ClientHello carries the same list, so a 1.3-only ClientHelloInner lists the schemes of the ClientHelloOuter too.
		/// </summary>
		/// <remarks>
		/// The rsa_pkcs1_* code points sign no TLS 1.3 handshake message (RFC 9846, Section 4.3.3), so a 1.3-only list leaves them out, and the RFC 9963 legacy code points never go in a ClientHello (RFC 9963, Section 3).
		/// With RFC 8998 suites, the default list includes sm2sig_sm3 (RFC 8998, Section 3.3.1.1).
		/// </remarks>
		//= 9963-3-1 9963-3-2
		private ushort[] OfferedSignatureSchemes => Settings.SignatureAlgorithms ?? DefaultSignatureSchemes;

		/// <summary>Built once the offered versions are known.</summary>
		//= 8998-3.3.1.1-2 9846-4.3.3-6
		[field: MaybeNull]
		private ushort[] DefaultSignatureSchemes => field ??= (Settings.OffersShangMi, _offered12) switch
		{
			(false, true) => SignatureSchemes.Codes12,
			(false, false) => SignatureSchemes.Codes13,
			(true, true) => SignatureSchemes.WithShangMi(SignatureSchemes.Codes12, Settings.PrefersShangMi),
			(true, false) => SignatureSchemes.WithShangMi(SignatureSchemes.Codes13, Settings.PrefersShangMi)
		};

		/// <summary>The schemes the server's CertificateVerify may use; RFC 8998 suites allow sm2sig_sm3 alone (RFC 8998, Section 3.3.4).</summary>
		//= 8998-3.3.4-1
		private ushort[] ServerSignatureSchemes => _context.Suite.IsShangMi ? SignatureSchemes.ShangMiCodes : OfferedSignatureSchemes;

		/// <summary>Ticket-keeping clients offer session_ticket for certificate and PSK sessions alike; resumption saves a round trip (RFC 7925, Section 7).</summary>
		//= 5077-3.2-1 5077-3.2-2
		private bool OffersSessionTicket => Settings.ClientTickets is not null;

		/// <summary>
		/// Whether the only PSK mode is psk_ke rather than psk_dhe_ke (RFC 9846, Section 4.3.9).
		/// The external PSK then goes without forward secrecy, and no tickets are kept, as they resume with psk_dhe_ke alone.
		/// </summary>
		private bool OffersPskKe => Settings.PskWithoutForwardSecrecy;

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
			// A 1.2 client with a PSK offers PSK suites alone, under which no certificate comes to staple a response to.
			//= 6066-8-1
			_requestsOcsp = Settings.RequestsStapledOcspResponse && (Offered13 || (_offered12 && !Settings.HasPsk));
			// Before the ticket: a ClientHelloInner offers no 1.2 session (RFC 9849, Section 6.1).
			StartEncryptedClientHello();
			TakeTicket();
			UseCompatibilityMode();
			if (Offered13)
			{
				// psk_ke needs no key share; a server that wants ECDHE asks for one with a HelloRetryRequest.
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
				// A ticket that does not fit in the ClientHello, the ClientHelloInner, or the sealed payload is not offered.
				// The cache already gave it up.
				ForgoTicket();
				UseCompatibilityMode();
				_clientHello = BuildFirstClientHello();
			}

			if (_clientHello is null)
			{
				// Each configured list was size-checked alone, but together with per-handshake additions such as the server name they may overflow.
				// Fail without an alert, as nothing went out; failing also releases the key shares and forgets a remembered group (HandleFailure).
				throw _session.FailWith(new TlsException(TlsError.InternalError, message: "The ClientHello does not fit: its extensions, with the application protocols, PSK identities, key shares and server name of this handshake, take more than the 65535 bytes that their length allows (RFC 9846, Section 4.2.2)."), description: null);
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
		/// A ClientHelloOuter names the public_name in server_name and otherwise offers what a plain ClientHello would; its key share is the inner one.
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
			List<ushort> suites = GreaseOf(TlsGreaseFields.CipherSuites)?.CipherSuite is { } greaseSuite ? [greaseSuite] : [];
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
				// The whole preference list, so a server can choose by it (RFC 9846, Section 4.3.7); a 1.2-only offer leaves out the hybrids, which 1.2 cannot use.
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
			extensions.Add(new Extension(ExtensionType.SignatureAlgorithms, ExtensionCodec.WriteUInt16List(WithGrease(GreaseOf(TlsGreaseFields.SignatureAlgorithms)?.SignatureScheme, OfferedSignatureSchemes))));
			// RFC 9846, Section 4.3.3: in 1.3 certificates may also be signed with RSASSA-PKCS1-v1_5.
			// Without this extension servers apply signature_algorithms to certificates, which an empty CertificateSignatureAlgorithms requests.
			//= 9846-4.3.3-5
			if (Settings.CertificateSignatureAlgorithms is { Length: not 0 } certificateSchemes)
			{
				extensions.Add(new Extension(ExtensionType.SignatureAlgorithmsCert, ExtensionCodec.WriteUInt16List(WithGrease(GreaseOf(TlsGreaseFields.CertificateSignatureAlgorithms)?.SignatureScheme, certificateSchemes))));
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

			_session._recordSizeLimits.AddClientExtensions(extensions, Offered13 ? Versions.V13 : Versions.V12);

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
				byte mode = OffersPskKe ? ExtensionCodec.PskKeyExchange : ExtensionCodec.PskDheKeyExchange;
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

			int padding = extensions.Count is not 0 && extensions[^1].Type is (ushort)ExtensionType.Padding ? 1 : 0;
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
			int[] binderLengths = [.. _offeredPsks.Select(static psk => HashFunctions.GetLength(psk.Hash))];
			return 4 + ExtensionCodec.GetClientPreSharedKeySize(identities, binderLengths) <= ushort.MaxValue ? new Extension(ExtensionType.PreSharedKey, ExtensionCodec.WriteClientPreSharedKey(identities, binderLengths)) : null;
		}

		/// <summary>Appends pre_shared_key (RFC 9846, Section 4.3.11) and makes the ClientHello, or returns null when the extensions do not fit.</summary>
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

			// extensions<8..2^16-1> (RFC 9147, Section 5.3): a server-chosen cookie or ticket may take up to 2^16-1 bytes and leave no room.
			// Pad encodes the list to size the padding and would fail on an oversized one, so check without the empty padding.
			// Padding goes only into a ClientHello shorter than PaddedLength, at most 2^16-1 bytes, and overshoots by at most 3 bytes, fewer than the fields before the list take, so the list still fits.
			int emptyPadding = extensions.Exists(static extension => extension.Type is (ushort)ExtensionType.Padding) ? Extension.HeaderSize : 0;
			if (Extension.GetListSize(extensions) - emptyPadding > ushort.MaxValue)
			{
				return null;
			}

			ClientHello hello = new() { LegacyVersion = ProtocolVersion.Version12(Settings.IsStream), Random = random, SessionId = _legacySessionId, CipherSuites = suites, Extensions = extensions, IsStream = Settings.IsStream };
			Pad(hello);
			return hello;
		}

		/// <summary>Sizes the padding so that the handshake message, header included, takes at least PaddedLength bytes, or removes it when not needed (RFC 7685, Section 4).</summary>
		/// <remarks>
		/// It runs once the rest is final, with zeroed binders of their final length, so the binders cover the padding.
		/// The client pads ClientHelloOuter before sealing ClientHelloInner because ClientHelloOuterAAD includes the padding (RFC 9849, Section 5.2).
		/// A ClientHello after a HelloRetryRequest is padded anew (RFC 9846, Section 4.2.2).
		/// </remarks>
		//= 7685-3-1 7685-3-2
		private void Pad(ClientHello hello)
		{
			int index = hello.Extensions.FindIndex(static extension => extension.Type is (ushort)ExtensionType.Padding);
			if (index < 0 || Settings.ClientHelloLayout is not { PaddedLength: { } paddedLength })
			{
				return;
			}

			// RFC 7685, Section 4 counts the 4-byte TLS handshake header; DTLS has 12 (RFC 9147, Section 5.2).
			// The padding extension needs at least its 4-byte header, so a ClientHello short by 1 to 3 bytes overshoots.
			// Measure without the empty padding, so a list that just fits takes none.
			hello.Extensions.RemoveAt(index);
			int unpadded = (Settings.IsStream ? 4 : HandshakeMessage.HeaderSize) + hello.Encode().Length;
			if (unpadded < paddedLength)
			{
				hello.Extensions.Insert(index, new Extension(ExtensionType.Padding, new byte[Math.Max(0, paddedLength - unpadded - Extension.HeaderSize)]));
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
			OutgoingFlight flight = new(FlightCategory.Handshake) { InitialClientHello = _retrySuite is null };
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
				ClientState.WaitServerHello => epoch is 0 && (type is HandshakeType.ServerHello || (type is HandshakeType.HelloVerifyRequest && _offered12 && _retrySuite is null && !Settings.IsStream)),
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

		/// <summary>
		/// Whether the server's 1.2 flight takes this type next: Certificate, CertificateStatus, ServerKeyExchange, CertificateRequest, ServerHelloDone, as the suite and the ServerHello require (RFC 5246, Section 7.3; RFC 4279, Section 2; RFC 6066, Section 8).
		/// </summary>
		/// <remarks>
		/// After acknowledging status_request, the server may send one CertificateStatus immediately after Certificate or omit it and proceed to ServerKeyExchange.
		/// </remarks>
		//= 6066-8-8 6066-8-C1
		private bool TakesInServerFlight12(HandshakeType type)
		{
			CipherSuiteInfo suite = _context.Suite;
			bool psk = suite.UsesPsk;
			bool ecdhe = suite.KeyExchange is not KeyExchangeKind.Psk;
			return type switch
			{
				HandshakeType.Certificate => !psk && !_serverCertificateReceived,
				HandshakeType.CertificateStatus => _certificateStatusAnnounced && _serverCertificateReceived && !_certificateStatusReceived && !_serverKeyExchangeReceived,
				// Plain PSK may send one for its identity hint; other suites must, after the certificate unless the PSK authenticates.
				HandshakeType.ServerKeyExchange => !_serverKeyExchangeReceived && (!ecdhe || psk || _serverCertificateReceived),
				HandshakeType.CertificateRequest => !psk && _serverKeyExchangeReceived && CertificateRequest is null,
				HandshakeType.ServerHelloDone => _serverKeyExchangeReceived || !ecdhe,
				_ => false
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

		//= 5077-3.3-4 5077-3.3-C1 5246-7.3-4 5246-7.3-5 5246-7.4.9-1 6347-4.2.4-1 6347-4.2.5-1 9147-5-2 9849-6.1.6-6 9849-6.1.7-7
		private void HandleServerFinished12(HandshakeMessage message)
		{
			_context.AcceptFinished(_context.VerifyData12(client: false), message);
			// RFC 9849, Section 6.1.6: a 1.2 server rejected ECH without retry configs, which disables it; the ticket goes unused.
			if (EchRejected)
			{
				throw EncryptedClientHelloRejected();
			}

			if (_state is ClientState.Wait12ResumedFinished)
			{
				// The last flight of an abbreviated handshake is resent only when the server repeats its own (RFC 6347, Section 4.2.4).
				OutgoingFlight flight = new(FlightCategory.Handshake) { ArmsTimer = false };
				flight.AddChangeCipherSpec(0);
				_session.AddMessage(flight, HandshakeType.Finished, _context.VerifyData12(client: true), 1);
				_session.SendFlight(flight);
			}

			Complete();
			CommitSession12();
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
			if (_retrySuite is not null || !Offered13)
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

			_retrySuite = suite;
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
			if (_retrySuite is not null && !dtls13)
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
			if (suite.Protocol != (dtls13 ? Versions.V13 : Versions.V12) || hello.CompressionMethod is not 0 || (_retrySuite is { } retrySuite && retrySuite != suite))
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

		/// <summary>
		/// Checks legacy_session_id_echo of a 1.3 ServerHello or HelloRetryRequest.
		/// TLS 1.3 echoes legacy_session_id (RFC 9846, Section 4.2.3); DTLS 1.3 leaves it empty, even when the ClientHello offered a DTLS 1.2 session ID (RFC 9147, Section 5).
		/// </summary>
		private void CheckSessionIdEcho13(ServerHello hello)
		{
			if (!hello.SessionId.AsSpan().SequenceEqual(Settings.IsStream ? _legacySessionId : []))
			{
				throw AlertException.IllegalParameter(Settings.IsStream ? $"The {(hello.IsHelloRetryRequest ? "HelloRetryRequest" : "ServerHello")} does not echo legacy_session_id." : "DTLS 1.3 servers must not echo legacy_session_id.");
			}
		}

		//= 9846-4.2.3-7
		private CipherSuiteInfo? OfferedSuite(ushort id)
		{
			return _clientHello is { } hello && hello.CipherSuites.Contains(id) ? CipherSuiteInfo.Find(id) : null;
		}

		private ClientHello Offer => _clientHello ?? throw new InvalidOperationException();

		//= 7748-6.1-2 8701-3.1-14 9846-4.2.3-6 9846-4.3-6 9846-4.3.8-21 9846-4.3.8-22 9846-4.3.8.2-1 9846-4.3.9-8 9846-4.3.11-13 9846-4.3.11-14
		//= 9846-4.3.11-15 9846-4.3.11-16 9846-4.7.1-6 9846-7.1-1 9846-7.4.2-3 9846-9.2-6 9846-9.2-12 9849-6.1.2-2 9954-2-2 10024-4.2-2
		private void HandleServerHello13(ServerHello hello)
		{
			CheckSessionIdEcho13(hello);
			ReadOnlyMemory<byte>? serverKeyExchange = null;
			KeyShare? selected = null;
			OfferedPsk? accepted = null;
			foreach (Extension extension in hello.Extensions)
			{
				ExtensionRules.CheckAnswer(extension, ExtensionContext.ServerHello13, Offer.Extensions);
				switch ((ExtensionType)extension.Type)
				{
					case ExtensionType.ConnectionId:
						_session._connectionIds.Accept(extension.Data);
						break;
					case ExtensionType.ReturnRoutabilityCheck:
						_session._returnRoutability.IsNegotiated = true;
						break;
					case ExtensionType.KeyShare:
						// RFC 9846, Section 4.3.8: the server answers in the group of one of the client's key shares.
						KeyShareEntry share = ExtensionCodec.ParseServerKeyShare(extension.Data);
						selected = _context.KeyShares.Find(own => (ushort)own.Group == share.Group) ?? throw AlertException.IllegalParameter("The server key share uses another group.");
						serverKeyExchange = share.KeyExchange;
						break;
					case ExtensionType.PreSharedKey when EchRejected:
						// RFC 9849, Section 6.1.2: the PSKs of the ClientHelloOuter are random, so a server that rejected ECH cannot resume.
						throw AlertException.IllegalParameter("The server rejected Encrypted Client Hello and selected a PSK of the ClientHelloOuter.");
					case ExtensionType.PreSharedKey:
						ushort index = ExtensionCodec.ParseUInt16(extension.Data);
						if (index >= _offeredPsks.Count || _offeredPsks[index].Hash != _context.Suite.Hash)
						{
							throw AlertException.IllegalParameter("Invalid pre_shared_key selection.");
						}

						accepted = _offeredPsks[index];
						_context.PskAccepted = true;
						break;
				}
			}

			// RFC 9846, Section 4.3.9: a PSK with a key share is psk_dhe_ke and one without is psk_ke, and it must be the one mode the client listed.
			// A psk_ke client still sends the key share a HelloRetryRequest asks for, to fall back to a certificate.
			// Without a PSK the key share is required.
			//= 9846-4.3.9-4 9846-4.3.9-7
			if (accepted is not null && (serverKeyExchange is null) != OffersPskKe)
			{
				// RFC 9846, Section 4.3.11: illegal_parameter, as for a PSK the selected cipher suite cannot use.
				throw AlertException.IllegalParameter(serverKeyExchange is null
					? "The server accepted the PSK without the key share psk_dhe_ke needs."
					: "The server accepted the PSK with a key share, which is psk_dhe_ke, and the client listed psk_ke alone.");
			}

			if (accepted is null && serverKeyExchange is null)
			{
				throw AlertException.MissingExtension("The ServerHello lacks key_share.");
			}

			// RFC 8998, Section 3.3.1.2: SM cipher suites require a key share on curveSM2.
			//= 8998-3.3.1.2-5
			if (selected is not null && !ClientHelloVerifier.TakesGroup(_context.Suite, selected.Group))
			{
				throw AlertException.IllegalParameter("The server selected a cipher suite of RFC 8998 and another group than curveSM2.");
			}

			// Derived only now, so a ServerHello refused for another reason leaves no shared secret behind.
			byte[] sharedSecret = [];
			if (serverKeyExchange is { } peerKeyExchange)
			{
				KeyShare own = selected ?? throw new InvalidOperationException();
				sharedSecret = own.DeriveSharedSecret(peerKeyExchange.Span) ?? throw AlertException.IllegalParameter("Invalid server key share.");
				_context.KeyExchangeGroup = own.Group;
			}

			// Only the shared secret derives from the private key (RFC 9846, Section 7.1).
			// The other shares are unused, as is a share requested from a psk_ke client whose PSK the server takes anyway.
			_context.DisposeKeyShares();
			_session.InstallKeys(_context.DeriveHandshakeKeys13(sharedSecret, accepted?.Key));
			if (accepted?.Ticket is { } ticket)
			{
				_context.Resumed = true;
				_context.AuthenticatedAt = ticket.AuthenticatedAt.ToUnixTimeMilliseconds();
				_context.RestorePeerCredential(ticket.PeerCertificateType, ticket.PeerChain);
			}

			_state = ClientState.Wait13EncryptedExtensions;
		}

		//= 5246-7.4.1.2-10 5246-7.4.1.3-2 5746-3.4-3 5746-3.4-4 5746-3.4-5 5746-4.1-1 6066-1.1-4 6066-3-15 7627-4-1 7627-5.2-5 7627-5.3-10 7627-5.4-6
		//= 7925-7-1 7925-7-4 7925-16-1 8422-5.2-3 8701-3.1-11 8701-3.1-14 9325-3.5-1 9325-3.5-3 9325-3.5-4 9846-E-6
		private void HandleServerHello12(ServerHello hello)
		{
			bool resumed = _legacySessionId.Length is not 0 && hello.SessionId.AsSpan().SequenceEqual(_legacySessionId);
			// A TLS client offering 1.3 sends a random legacy_session_id that names no session (RFC 9846, Appendix E.4); a 1.2 server that echoes it claims to resume a session that does not exist (RFC 5246, Section 7.4.1.3).
			if (resumed && _ticket is not { Protocol: Versions.V12 })
			{
				throw AlertException.IllegalParameter("The server echoed a session ID that offered no session.");
			}

			bool extendedMasterSecret = false;
			bool secureRenegotiation = false;
			foreach (Extension extension in hello.Extensions)
			{
				ExtensionRules.CheckAnswer(extension, ExtensionContext.ServerHello12, Offer.Extensions);
				// RFC 6066, Section 1.1: a server that resumes the session answers none of the extensions of RFC 6066.
				if (resumed && (ExtensionType)extension.Type is ExtensionType.ServerName or ExtensionType.MaxFragmentLength or ExtensionType.StatusRequest)
				{
					throw AlertException.IllegalParameter($"The server answered {(ExtensionType)extension.Type} in the ServerHello that resumes a session.");
				}

				switch ((ExtensionType)extension.Type)
				{
					case ExtensionType.ExtendedMasterSecret:
						extendedMasterSecret = true;
						break;
					case ExtensionType.RenegotiationInfo:
						// RFC 5746, Section 3.4: an initial handshake renegotiates no connection.
						secureRenegotiation = extension.Data is [0] ? true : throw AlertException.HandshakeFailure("The server's renegotiation_info is not empty.");
						break;
					case ExtensionType.EcPointFormats:
						// RFC 8422, Section 5.2: the server must parse uncompressed points, the only ones this client sends.
						if (!ExtensionCodec.ParseByteList(extension.Data).Contains((byte)0))
						{
							throw AlertException.IllegalParameter("ec_point_formats lacks the uncompressed format.");
						}

						break;
					case ExtensionType.ConnectionId:
						_session._connectionIds.Accept(extension.Data);
						break;
					case ExtensionType.ReturnRoutabilityCheck:
						_session._returnRoutability.IsNegotiated = true;
						break;
					case ExtensionType.SessionTicket:
						_ticketPromised = true;
						break;
					// RFC 6066, Section 8: a CertificateStatus may follow the Certificate, and a server that answered may still send none, as with a PSK suite, which sends no Certificate.
					case ExtensionType.StatusRequest:
						_certificateStatusAnnounced = true;
						break;
					case ExtensionType.ApplicationLayerProtocolNegotiation:
					case ExtensionType.UseSrtp:
						AcceptServerExtension(extension);
						break;
					case ExtensionType.ClientCertificateType:
					case ExtensionType.ServerCertificateType:
						AcceptCertificateType(extension, resumed);
						break;
				}
			}

			// RFC 7627: without it the master secret is not bound to the handshake, so a resumption never goes on (Section 5.3), and a full handshake only where allowed (Section 5.2).
			if (!extendedMasterSecret)
			{
				if (resumed || !Settings.AllowLegacyMainSecret)
				{
					throw AlertException.HandshakeFailure("The server does not support the extended master secret.");
				}

				// Section 5.4 disables the exporter, which SRTP takes its keys from (RFC 5764, Section 4.2).
				if (_context.SrtpProfile is not null)
				{
					throw AlertException.HandshakeFailure("The server selected an SRTP profile without the extended master secret that exporting its keys needs.");
				}

				_context.LegacyMasterSecret = true;
			}

			// A server without secure renegotiation is unsafe even if nobody renegotiates (RFC 9325, Section 3.5).
			if (!secureRenegotiation)
			{
				throw AlertException.HandshakeFailure("The server does not support secure renegotiation.");
			}

			RequireSrtp(hello.Extensions);
			_session._recordSizeLimits.AcceptServerExtensions(hello.Extensions);
			// RFC 6347, Section 4.2.4: the server's flight ends with its Finished on resumption and with ServerHelloDone otherwise; until then the ClientHello timer keeps running.
			//= 6347-4.2.4-C1
			_session.AwaitWholeFlight12(resumed ? HandshakeType.Finished : HandshakeType.ServerHelloDone);

			if (resumed)
			{
				ResumeSession12();
				return;
			}

			// RFC 5246, Section 7.4.1.3: in a full handshake the session ID names a session the server keeps for later resumption.
			_serverSessionId = hello.SessionId;
			_state = ClientState.Wait12ServerFlight;
		}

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

		//= 5246-7.4-1 5246-7.4.5-1
		private void HandleServerFlight12(HandshakeMessage message)
		{
			// Each message is parsed and checked whole before any state changes.
			switch (message.Type)
			{
				case HandshakeType.Certificate:
					_context.TakePeerCredential(ReadServerCertificate12(message.Body));
					_serverCertificateReceived = true;
					break;
				//= 6066-1.1-1
				case HandshakeType.CertificateStatus:
					StapledOcspResponse = ReadCertificateStatus12(message.Body).ToArray();
					_certificateStatusReceived = true;
					break;
				case HandshakeType.ServerKeyExchange:
					if (ReadServerKeyExchange12(message.Body) is { } agreed)
					{
						// Negotiating 1.2 releases the unused 1.3 key shares.
						// The ClientKeyExchange only needs the public key of this share; its private key is gone.
						_context.DisposeKeyShares();
						_context.HoldSharedSecret12(agreed.SharedSecret);
						_ecdhePublicKey = agreed.PublicKey;
						_context.KeyExchangeGroup = agreed.Group;
					}

					_serverKeyExchangeReceived = true;
					break;
				case HandshakeType.CertificateRequest:
					CertificateRequest = CertificateRequestMessage.Parse12(message.Body);
					break;
				case HandshakeType.ServerHelloDone:
					CheckServerHelloDone(message.Body);
					_context.Transcript.Add(message);
					if (_context.Suite.UsesPsk)
					{
						AfterServerAuthentication12();
					}
					else
					{
						_session.Suspend(TlsEngineStatus.NeedsCertificateValidation, AfterServerAuthentication12);
					}

					return;
				default:
					throw new UnreachableException();
			}

			_context.Transcript.Add(message);
		}

		/// <summary>
		/// Reads the server's 1.2 Certificate, a chain or a raw public key, which may not be empty.
		/// An ECDSA key must use a curve in supported_groups (RFC 8422, Section 5.3), and the leaf key must authenticate the suite.
		/// </summary>
		/// <returns>The credential; the caller takes or disposes its key.</returns>
		//= 7925-6-2 7925-6-3 8422-2.1-1 8422-5.3-2 8422-5.3-3
		private HandshakeContext.PeerCredential ReadServerCertificate12(ReadOnlySpan<byte> body)
		{
			List<byte[]> entries = ParseServerCertificate12(body);
			if (entries.Count is 0)
			{
				throw AlertException.BadCertificate("The server sent no certificate.");
			}

			HandshakeContext.PeerCredential credential = _context.ReadPeerCredential(entries);
			try
			{
				// ECDHE_ECDSA accepts ECDSA or EdDSA keys, and ECDHE_RSA requires RSA (RFC 8422, Section 5.3).
				CipherSuiteInfo suite = _context.Suite;
				if (!credential.Key.Authenticates(suite.KeyExchange))
				{
					throw AlertException.UnsupportedCertificate($"The server's certificate key does not fit {suite.Id}.");
				}

				// RFC 8422, Section 5.3: an ECDSA key must lie on a curve of supported_groups; EdDSA keys name no curve.
				// This fails before the application validates the chain, like a ServerKeyExchange with an unoffered group.
				//= 8422-5.3-C1
				if (credential.Key.Curve is { } curve && !Settings.KeyExchangeGroups.Contains(curve))
				{
					throw AlertException.IllegalParameter("The curve of the server's key is not in supported_groups.");
				}

				return credential;
			}
			catch
			{
				credential.Key.Dispose();
				throw;
			}
		}

		/// <summary>
		/// Reads the server's 1.2 ServerKeyExchange.
		/// For ECDHE, the group must be one the client offered and the signature, absent for PSK suites, must verify (RFC 8422, Section 5.4).
		/// A plain PSK suite sends only an identity hint, which this client ignores (RFC 4279, Section 2).
		/// </summary>
		/// <returns>
		/// The client's public key and group for the ClientKeyExchange, and the shared secret, which the caller takes or erases; null for plain PSK.
		/// </returns>
		//= 4279-5.2-2 5489-2-1 7748-6.1-2 7925-9-1 8422-2.1-2 8422-5.10-2 8422-5.11-1 8701-3.1-16 8701-3.1-17 9155-4-2 9846-7.1-1 9847-D6
		private (byte[] PublicKey, TlsKeyExchangeGroup Group, byte[] SharedSecret)? ReadServerKeyExchange12(ReadOnlySpan<byte> body)
		{
			CipherSuiteInfo suite = _context.Suite;
			if (suite.KeyExchange is KeyExchangeKind.Psk)
			{
				KeyExchangeMessages.ParsePskIdentity(body);
				return null;
			}

			(ushort group, byte[] publicKey, byte[] parameters, SignedData? signature, _) = KeyExchangeMessages.ParseServerKeyExchange(body, suite.UsesPsk);
			// RFC 8422, Section 5.4: an unoffered group fails the handshake before the signature is verified.
			//= 8422-5.4-C1
			if (!KeyShare.IsEcdhe(group) || !Settings.KeyExchangeGroups.Contains((TlsKeyExchangeGroup)group))
			{
				throw AlertException.IllegalParameter("The server chose an unoffered group.");
			}

			if (signature is { } signed)
			{
				_context.VerifyPeerSignature(signed, [.. _context.ClientRandom, .. _context.ServerRandom, .. parameters], _session._protocol, OfferedSignatureSchemes);
			}

			using KeyShare share = KeyShare.Generate((TlsKeyExchangeGroup)group);
			return (share.PublicKey, share.Group, share.DeriveSharedSecret(publicKey) ?? throw AlertException.IllegalParameter("Invalid server key share."));
		}

		/// <summary>Reads the server's 1.2 CertificateStatus (RFC 6066, Section 8), which <see cref="TakesInServerFlight12" /> has placed after the Certificate.</summary>
		/// <returns>The DER OCSPResponse, within <paramref name="body" />, for the validator to check.</returns>
		//= 6066-8-9
		private ReadOnlySpan<byte> ReadCertificateStatus12(ReadOnlySpan<byte> body)
		{
			ReadOnlySpan<byte> response = CertificateStatus.ReadOcspResponse(body);
			CheckStapledCredential();
			return response;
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

		private static void CheckServerHelloDone(ReadOnlySpan<byte> body)
		{
			if (body.Length is not 0)
			{
				throw AlertException.Decode("The ServerHelloDone is not empty.");
			}
		}

		private void AfterServerAuthentication12()
		{
			SendClientFlightOrRequestCertificate(SendClientFlight12);
		}

		private void SendClientFlightOrRequestCertificate(Action send)
		{
			// RFC 9849, Section 6.1.7: after a rejected ECH the client sends no certificate, so it has none to ask for.
			if (CertificateRequest is not null && _context.LocalCertificateType is TlsCertificateType.X509 && _applicationIdentity is null && !Settings.HasCertificate && !EchRejected)
			{
				_session.Suspend(TlsEngineStatus.CertificateRequested, send);
				return;
			}

			send();
		}

		/// <summary>The local credential and scheme to answer a CertificateRequest with, or null to send no certificate.</summary>
		/// <remarks>
		/// <para>
		/// The first identity in the context's order that suits the request wins, subject to the 1.3 chain preference below.
		/// Its key must make a scheme the server lists, and in 1.2 also fit the requested certificate_types (RFC 5246, Section 7.4.4; RFC 8422, Section 3).
		/// In 1.2 every certificate of the chain must be signed with a pair the server lists (RFC 5246, Section 7.4.6); the library exempts a last one it takes as self-signed, as RFC 9846, Section 4.3.3 does in 1.3, though RFC 5246 has no such exception.
		/// In 1.3 a chain signed with listed algorithms is preferred; another one goes only as the fallback that RFC 9846, Section 4.5.1.2 allows.
		/// </para>
		/// <para>
		/// When the server names acceptable CAs, a context identity goes only if one of them issued it (RFC 9846, Section 4.5.1.2; RFC 5246, Section 7.4.6).
		/// An identity with RequiresAcceptableIssuer also needs the server to name CAs.
		/// An identity selected at CertificateRequested bypasses only the CA filter.
		/// </para>
		/// </remarks>
		//= 5246-7.4.4-1 5246-7.4.4-2 5246-7.4.4-3 5246-7.4.4-4 5246-7.4.6-8 5246-7.4.6-9 5246-7.4.6-10 5246-7.4.8-2 8422-3-1 8422-3.1-1
		//= 8422-5.6-1 8701-4.2-2 8701-4.2-3 9155-5-1 9846-4.3.4-1 9846-4.5.1-3 9846-4.5.1.2-2 9846-4.5.1.2-5 9846-4.5.1.2-13 9846-4.5.2-5
		//= 9847-D9 9849-6.1.7-3 9963-3-5 10015-2-5
		private ClientCredential? SelectClientCredential(CertificateRequestMessage request)
		{
			// RFC 9849, Section 6.1.7: a server that rejected ECH gets an empty Certificate.
			if (EchRejected)
			{
				return null;
			}

			if (_context.LocalCertificateType is TlsCertificateType.RawPublicKey)
			{
				return SelectRawPublicKey(request);
			}

			bool dtls13 = _session._protocol is Versions.V13;
			List<ushort> certificateSchemes = request.CertificateSignatureSchemes ?? request.SignatureSchemes;
			ClientCredential? fallback = null;
			foreach (LocalIdentity identity in _applicationIdentity is { } chosen ? [chosen] : Settings.Identities)
			{
				// RFC 8998, Section 3.3.2: with an SM cipher suite the certificate must be signed by its CA with SM2 and SM3.
				if (!FitsCertificateTypes(request, identity.Key)
					|| (_context.Suite.IsShangMi && !identity.FitsShangMi)
					|| (!dtls13 && !identity.IsChainSignedWith(request.SignatureSchemes, Versions.V12))
					|| (_applicationIdentity is null && (request.CertificateAuthorities.Count is not 0 || identity.RequiresAcceptableIssuer) && !identity.IsIssuedByAnyOf(request.CertificateAuthorities))
					|| SelectScheme(request, identity.Key) is not { } scheme)
				{
					continue;
				}

				ClientCredential credential = new(identity.Key, identity.Chain, scheme, identity, null);
				if (!dtls13 || identity.IsChainSignedWith(certificateSchemes, Versions.V13))
				{
					return credential;
				}

				fallback ??= credential;
			}

			return fallback;
		}

		/// <summary>Whether a 1.3 CertificateVerify may use the legacy RSASSA-PKCS1-v1_5 code points of RFC 9963.</summary>
		//= 9963-3-5
		private bool LegacyRsaPkcs1Allowed => _session._protocol is Versions.V13 && Settings.AllowLegacyRsaPkcs1ClientSignatures;

		/// <summary>The scheme for <paramref name="key" /> to answer a CertificateRequest with, or null when it makes none the server lists.</summary>
		/// <remarks>
		/// When allowed, a 1.3 RSA key that reports it cannot make RSASSA-PSS takes the first listed legacy code point, in the order of <see cref="SignatureSchemes.Legacy" /> (RFC 9963, Section 3).
		/// A key that claims RSASSA-PSS falls back only if signing then fails (<see cref="SignCertificateVerify" />).
		/// In 1.2 such a key fits only rsa_pkcs1_*, which <see cref="SignatureSchemes.Select" /> handles.
		/// </remarks>
		//= 9846-4.5.1.2-2 9963-3-5 9963-3-6
		private SignatureScheme? SelectScheme(CertificateRequestMessage request, CertificateKey key)
		{
			// RFC 8998, Section 3.3.4: SM suites require sm2sig_sm3, which only an SM2 key makes.
			//= 8998-3.3.2-3 8998-3.3.4-1
			if (_context.Suite.IsShangMi && key.Type is not CertificateKeyType.Sm2)
			{
				return null;
			}

			return SignatureSchemes.Select(request.SignatureSchemes, key, _session._protocol)
				?? (LegacyRsaPkcs1Allowed && !SignatureSchemes.MakesRsaPss(key) ? SignatureSchemes.SelectRsaPkcs1(request.SignatureSchemes, key, Versions.V13) : null);
		}

		/// <summary>Signs a CertificateVerify with the chosen scheme, or with RSASSA-PKCS1-v1_5 when the key fails to make RSASSA-PSS.</summary>
		/// <remarks>
		/// The fallback is the first listed rsa_pkcs1_* scheme by SHA-256, SHA-384, SHA-512 in 1.2 (RFC 5246, Section 7.4.8), and the first listed legacy code point in 1.3 when allowed (RFC 9963, Section 3).
		/// RFC 9963 discourages the fallback for keys that support RSASSA-PSS, but probing a key may prompt the user, so the key tells by failing (<see cref="HandshakeContext.Sign" />).
		/// </remarks>
		//= 5246-7.4.8-2 9963-3-5 9963-3-6
		private SignedData SignCertificateVerify(ClientCredential credential, CertificateRequestMessage request, ReadOnlySpan<byte> content)
		{
			SignatureScheme? fallback = _session._protocol is Versions.V12 || LegacyRsaPkcs1Allowed ? SignatureSchemes.SelectRsaPkcs1(request.SignatureSchemes, credential.Key, _session._protocol) : null;
			return HandshakeContext.Sign(credential.Key, credential.Scheme, fallback, content);
		}

		//= 5246-7.1-1 5246-7.3-2 5246-7.4.2-6 5246-7.4.6-1 5246-7.4.7-1 5246-7.4.7-2 5246-7.4.8-1 6347-4.2.5-1 8422-3-1 8422-3-2 8422-3-3
		//= 9147-5-2 9849-6.1.7-3 10015-2-5
		private void SendClientFlight12()
		{
			CipherSuiteInfo suite = _context.Suite;
			bool psk = suite.UsesPsk;
			// The server's Finished answers this flight; a NewSessionTicket ahead of it does not, so the timer keeps running.
			//= 6347-4.2.4-C1
			OutgoingFlight flight = new(FlightCategory.Handshake) { AnsweredBy = HandshakeType.Finished };
			ClientCredential? signing = null;
			if (CertificateRequest is { } request)
			{
				signing = SelectClientCredential(request);
				_session.AddMessage(flight, HandshakeType.Certificate, EncodeCertificate12(signing), 0);
				UseCredential(signing);
			}

			if (suite.KeyExchange is KeyExchangeKind.Psk)
			{
				_session.AddMessage(flight, HandshakeType.ClientKeyExchange, KeyExchangeMessages.EncodePskIdentity(Settings.PskIdentity), 0);
				_session.InstallKeys(_context.DeriveKeys12(HandshakeContext.PskOnlyPreMasterSecret(Settings.PskKey ?? throw new InvalidOperationException())));
			}
			else
			{
				_session.AddMessage(flight, HandshakeType.ClientKeyExchange, KeyExchangeMessages.EncodeClientKeyExchange(_ecdhePublicKey ?? throw new InvalidOperationException(), Settings.PskIdentity, psk), 0);
				byte[] sharedSecret = _context.TakeSharedSecret12();
				try
				{
					_session.InstallKeys(_context.DeriveKeys12(psk ? HandshakeContext.PskPreMasterSecret(sharedSecret, Settings.PskKey ?? throw new InvalidOperationException()) : sharedSecret));
				}
				finally
				{
					CryptographicOperations.ZeroMemory(sharedSecret);
				}
			}

			if (signing is { } chosen)
			{
				_session.AddMessage(flight, HandshakeType.CertificateVerify, SignCertificateVerify(chosen, CertificateRequest ?? throw new InvalidOperationException(), _context.Transcript.GetBytes(Versions.V12)).Encode(), 0);
			}

			flight.AddChangeCipherSpec(0);
			_session.AddMessage(flight, HandshakeType.Finished, _context.VerifyData12(client: true), 1);
			_session.SendFlight(flight);
			_state = ClientState.Wait12Finished;
		}

		//= 8701-3.1-15 8701-3.1-18 8879-5-1 9147-4.2.1-3 9147-5.8.1-3 9846-4-2 9846-4.3-6 9846-4.3.7-3 9846-4.4.1-2 9846-4.5.1.3-1
		//= 9846-4.5.2-8 9846-4.5.3-1 9846-4.6-4 9846-4.7.3-1 9846-F.1-1 9963-3-2
		private void HandleServerFlight13(HandshakeMessage message)
		{
			switch (_state, message.Type)
			{
				case (ClientState.Wait13EncryptedExtensions, HandshakeType.EncryptedExtensions):
					BufferReader reader = new(message.Body);
					List<Extension> extensions = Extension.ParseList(reader.ReadVector16());
					reader.EnsureEmpty();
					foreach (Extension extension in extensions)
					{
						ExtensionRules.CheckAnswer(extension, ExtensionContext.EncryptedExtensions, Offer.Extensions);
						switch ((ExtensionType)extension.Type)
						{
							case ExtensionType.ApplicationLayerProtocolNegotiation or ExtensionType.UseSrtp:
								AcceptServerExtension(extension);
								break;
							case ExtensionType.ClientCertificateType or ExtensionType.ServerCertificateType:
								AcceptCertificateType(extension, _context.Resumed);
								break;
							case ExtensionType.SupportedGroups:
								// RFC 9846, Section 4.3.7: the server's preference counts only once the handshake completes.
								_serverPreferredGroup = PreferredGroup(ExtensionCodec.ParseUInt16List(extension.Data));
								break;
							case ExtensionType.EncryptedClientHello:
								AcceptEncryptedExtensionsEch(extension.Data);
								break;
						}
					}

					RequireSrtp(extensions);
					_session._recordSizeLimits.AcceptServerExtensions(extensions);
					_state = _context.PskAccepted ? ClientState.Wait13Finished : ClientState.Wait13CertificateOrRequest;
					break;
				case (ClientState.Wait13CertificateOrRequest, HandshakeType.CertificateRequest):
					CertificateRequest = CertificateRequestMessage.Parse13(message.Body);
					// RFC 9846, Section 4.4.2: certificate_request_context is empty outside post-handshake authentication.
					if (CertificateRequest.Context.Length is not 0)
					{
						throw AlertException.IllegalParameter("The CertificateRequest of the handshake has a certificate_request_context.");
					}

					_state = ClientState.Wait13Certificate;
					break;
				// RFC 9846, Section 4.5.1.1: the entries may carry status_request only as the ClientHello did, the ClientHelloInner once ECH is accepted.
				case (ClientState.Wait13CertificateOrRequest or ClientState.Wait13Certificate, HandshakeType.Certificate or HandshakeType.CompressedCertificate):
					(byte[] context, List<byte[]> chain, byte[] ocspResponse) = CertificateMessage.Parse13(_session.ReadCertificate13(message), Offer.Extensions);
					if (context.Length is not 0)
					{
						throw AlertException.IllegalParameter("The server's Certificate has a certificate_request_context.");
					}

					// RFC 9846, Section 4.5.1.3.
					if (chain.Count is 0)
					{
						throw AlertException.Decode("The server sent an empty Certificate.");
					}

					CheckServerCertificateType();
					if (ocspResponse.Length is not 0)
					{
						CheckStapledCredential();
					}

					_context.LoadPeerCredential(chain);
					StapledOcspResponse = ocspResponse;
					_state = ClientState.Wait13CertificateVerify;
					break;
				case (ClientState.Wait13CertificateVerify, HandshakeType.CertificateVerify):
					_context.VerifyPeerSignature(SignedData.Parse(message.Body), _context.CertificateVerifyContent13(server: true), _session._protocol, ServerSignatureSchemes);
					_context.Transcript.Add(message);
					_state = ClientState.Wait13Finished;
					_session.Suspend(TlsEngineStatus.NeedsCertificateValidation);
					return;
				case (ClientState.Wait13Finished, HandshakeType.Finished):
					_context.AcceptFinished(_context.Finished13(_context.ServerHandshakeSecret), message);
					_context.DeriveApplicationSecrets13();
					_session.InstallReadKeys(_context.CreateKeys13(3, _context.ServerApplicationSecret));
					SendClientFlightOrRequestCertificate(SendClientFlight13);
					return;
				default:
					throw new UnreachableException();
			}

			_context.Transcript.Add(message);
		}

		//= 9147-4.2.1-1 9147-5.7-C1 9147-9-10 9846-4-1 9846-4.3.7-3 9846-4.3.7-4 9846-4.5.1-2 9846-4.5.1-4 9846-4.5.2-3 9846-4.5.3-4
		//= 9849-6.1.6-6
		private void SendClientFlight13()
		{
			// The handshake read keys go once the server acknowledges this flight, as it then repeats none of its own (RFC 9147, Section 4.2.1).
			// Spare connection IDs wait for the same ACK, until which the server may lack the keys to read the request.
			// ECH padding limits disclosure of the client credential length when the flight contains a Certificate (RFC 9849, Section 6.1.3).
			OutgoingFlight flight = new(FlightCategory.Handshake)
			{
				NeedsAck = true,
				Padded = CertificateRequest is not null && PadsSensitiveFlights,
				OnAcknowledged = () =>
				{
					_session._readEpochs.Remove(HandshakeEpoch);
					_session._connectionIds.RequestSpares();
				}
			};
			if (CertificateRequest is { } request)
			{
				AddCertificateAnswer13(flight, request, 2);
			}

			_session.AddMessage(flight, HandshakeType.Finished, _context.Finished13(_context.ClientHandshakeSecret), 2);
			// RFC 9849, Section 6.1.7: ignore tickets from a server authenticated for the public name.
			// Tickets from a server that took an external PSK are ignored too: their resumptions would be authenticated by the PSK alone.
			//= 9846-F.1-1
			_context.DeriveResumptionSecret13(Settings.ClientTickets is not null && !EchRejected && !_context.AuthenticatedByExternalPsk);
			_session.InstallWriteKeys(_context.CreateKeys13(3, _context.ClientApplicationSecret));
			_session.SendFlight(flight);
			_session.ReleaseHandshakeWriteKeys();
			// RFC 9849, Section 6.1.6: abort with ech_required once the handshake completes, before any application data.
			if (EchRejected)
			{
				throw EncryptedClientHelloRejected();
			}

			Complete();
		}

		/// <summary>
		/// Adds to <paramref name="flight" /> the answer to <paramref name="request" />, a 1.3 CertificateRequest: a Certificate, plus a CertificateVerify when a local credential fits.
		/// <paramref name="transcript" /> is the transcript of a post-handshake authentication, which the answer extends; null during the handshake.
		/// </summary>
		//= 8879-4-1 9846-4.5.1-2 9846-4.5.1-3 9846-4.5.2-2 9846-4.5.2-3 9846-4.7.2-3 9846-4.7.2-4 9849-6.1.7-3 9963-3-5
		public void AddCertificateAnswer13(OutgoingFlight flight, CertificateRequestMessage request, ulong epoch, Transcript? transcript = null)
		{
			ClientCredential? signing = SelectClientCredential(request);
			byte[] certificate = CertificateMessage.Encode13(request.Context, signing?.Entries ?? []);
			(HandshakeType type, byte[] body) = _session.AddCertificate13(flight, certificate, request.CompressionAlgorithms, epoch);
			transcript?.Add(type, 0, body);
			if (signing is { } chosen)
			{
				byte[] verify = SignCertificateVerify(chosen, request, _context.CertificateVerifyContent13(server: false, transcript)).Encode();
				_session.AddMessage(flight, HandshakeType.CertificateVerify, verify, epoch);
				transcript?.Add(HandshakeType.CertificateVerify, 0, verify);
				UseCredential(chosen);
			}
		}

		private void UseCredential(ClientCredential? credential)
		{
			if (credential is not { } used)
			{
				return;
			}

			_context.LocalCertificateSent = true;
			_context.UsedIdentity = used.Identity;
			_context.UsedRawPublicKey = used.RawPublicKey;
			_session.ConnectionInfoVersion++;
		}

		//= 9846-4.3.7-4
		private void Complete()
		{
			_session.CompleteHandshake();
			ReleaseHelloState();
			RememberGroup();
		}

		public bool HoldsHelloState => _clientHello is not null || _offeredPsks.Count is not 0 || _ticket is not null || _greaseEch is not null || _ech is { HoldsHelloState: true }
			|| StapledOcspResponse.Length is not 0;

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
			int bindersSize = ExtensionCodec.GetBindersSize([.. _offeredPsks.Select(static psk => HashFunctions.GetLength(psk.Hash))]);
			byte[] partial = HandshakeContext.TruncateClientHello(body, bindersSize);
			int offset = body.Length - bindersSize + 2;
			foreach (OfferedPsk psk in _offeredPsks)
			{
				byte[] binder = _context.ComputeBinder(psk.Key, psk.Hash, psk.Kind, partial, transcript);
				binder.CopyTo(body, offset + 1);
				offset += 1 + binder.Length;
			}
		}

		//= 5246-7.4.1.3-C1 5246-7.4.1.3-C2
		private void ResumeSession12()
		{
			ClientTicket ticket = _ticket ?? throw new InvalidOperationException();
			if (_context.Suite != ticket.Suite)
			{
				throw AlertException.IllegalParameter("The server resumed the session with another cipher suite.");
			}

			_context.Resumed = true;
			_context.AuthenticatedAt = ticket.AuthenticatedAt.ToUnixTimeMilliseconds();
			_context.ResumeMasterSecret12([.. ticket.Secret]);
			_serverSessionId = ticket.SessionId;
			_session._recordSizeLimits.Resume12(ticket.MaxFragmentLength);
			_session.InstallKeys(_context.CreateKeys12());
			_context.RestorePeerCredential(ticket.PeerCertificateType, ticket.PeerChain);
			_state = ClientState.Wait12ResumedFinished;
		}

		/// <summary>Caches the 1.2 ticket, which the server's Finished has authenticated, or else the session under its session ID.</summary>
		/// <remarks>
		/// A session without the extended master secret is not offered again (RFC 7627, Section 5.3); as it exports nothing either, its master secret goes at once.
		/// </remarks>
		//= 5077-3.3-4 5077-4-1 7627-5.3-1 7627-5.3-2 7925-7-4 9147-5.3-2
		private void CommitSession12()
		{
			NewSessionTicketMessage? ticket = _pendingTicket12;
			_pendingTicket12 = null;
			if (_context.LegacyMasterSecret)
			{
				_context.EraseExporterSecrets();
			}
			else if (ticket is { Ticket.Length: > 0 })
			{
				_session._tickets.CacheTicket12(ticket, _serverSessionId);
			}
			else if (_serverSessionId.Length is not 0)
			{
				_session._tickets.CacheSession12(_serverSessionId);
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
