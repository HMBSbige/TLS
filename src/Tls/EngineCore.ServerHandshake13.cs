using CryptoBase.X509;
using System.Diagnostics;
using System.Security.Cryptography;
using Tls.Crypto;
using Tls.Engine;
using Tls.Protocol;

namespace Tls;

internal sealed partial class EngineCore
{
	/// <summary>The 1.3 messages of the server handshake, over TLS and DTLS, and their PSKs.</summary>
	private sealed partial class ServerHandshake
	{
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
			_session.UsedHelloRetryRequest = retry is not null;
			// Every later client handshake message is protected, in epoch 2 or later (RFC 9147, Section 6.1).
			_session._reassembler.RaiseMinimumEpoch(2);
			_session._clientAuthentication.IsOffered = hello.FindExtension(ExtensionType.PostHandshakeAuth) is not null;
			_pskDheOffered = offer.PskDheKe;
			_clientCompressionAlgorithms = hello.FindExtension(ExtensionType.CompressCertificate) is { } compression ? CompressedCertificateMessage.ParseAlgorithms(compression) : null;
			// Only now that the version is known, as a 1.2 server ignores trust_anchors, malformed or not (draft-ietf-tls-trust-anchor-ids-08, Section 12.1), but ahead of the PSKs, so that a malformed list fails a handshake that takes one too.
			//= draft-ietf-tls-trust-anchor-ids-08-12.1-C2
			(int offset, int length) = ClientHello.LocateExtension(body, ExtensionType.TrustAnchors, hello.IsStream);
			if (offset >= 0)
			{
				ReadOnlyMemory<byte> trustAnchors = body.AsMemory(offset, length);
				_ = ExtensionCodec.ParseTrustAnchorIds(trustAnchors.Span, allowEmpty: true);
				TrustAnchors = trustAnchors;
			}

			KeyShareEntry? clientShare = share ?? (pskOnly ? null : throw AlertException.HandshakeFailure("No usable key share."));
			ContinueWithPsk13(hello, body, message, suite, clientShare, pskOnly);
		}

		/// <summary>Resumes from a ticket or takes an external PSK when the client offers one that this server accepts, then continues the handshake.</summary>
		/// <remarks>
		/// <paramref name="body" /> is the ClientHello, whose binders the PSK checks, as the transcript takes it: the ClientHelloInner when ECH is accepted.
		/// </remarks>
		//= 7925-4.2-2 9257-6-8 9257-6-9 9257-6.1.2-1 9325-3.4-8 9846-2.2-2 9846-4.2.1-2 9846-4.3.8-20 9846-4.3.9-4 9846-4.3.9-7
		//= 9846-4.3.11-2 9846-4.3.11-3 9846-4.3.11-4 9846-4.3.11-6 9846-4.3.11-7 9846-4.3.11-9 9846-4.3.11-11 9846-4.3.11-12 9846-6.2-8
		private void ContinueWithPsk13(ClientHello hello, byte[] body, HandshakeMessage message, CipherSuiteInfo suite, KeyShareEntry? clientShare, bool pskOnly)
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
					_session.Suspend(TlsEngineStatus.NeedsConfiguration, () => ContinueWithPsk13(hello, body, message, suite, clientShare, pskOnly));
					return;
				}

				// Tickets resume only with psk_dhe_ke, which does a new key exchange (RFC 9325, Section 3.4).
				// After that decision the other tickets' secrets are erased; only which identities are tickets still counts.
				bool resumed = _pskDheOffered && TryResume13(hello, body, tickets, binders, bindersSize, ref suite);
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
				_offeredPskIdentity = externalIdentity;
				_session.Suspend(TlsEngineStatus.NeedsPreSharedKey, () => TakeExternalPsk13(offer, index));
				return;
			}

			if (!CanFallBackFromPsk(offer.ClientShare) && Array.Exists(offer.TicketSuites, static ticketSuite => ticketSuite is null))
			{
				throw UnknownPskIdentity();
			}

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
			_context.PskIdentity = _offeredPskIdentity;
			_selectedPsk = (ushort)index;
			_context.Transcript.Add(offer.Message.Type, offer.Message.Sequence, offer.Body);
			ContinueClientHello13(offer.Hello, offer.PskOnly ? null : offer.ClientShare);
		}

		/// <summary>
		/// The best <paramref name="limit" /> 1.3 credentials of <paramref name="type" /> that may go to the client and sign with a scheme that it lists, best first, ECDSA only on its own curve (RFC 9846, Section 4.3.3).
		/// Without AllowUnrecognizedServerName, an X.509 credential must name the server name.
		/// </summary>
		/// <remarks>
		/// An RFC 8998 suite needs an SM2 credential and sm2sig_sm3 (RFC 8998, Sections 3.3.3 and 3.3.4).
		/// Without any, <paramref name="failure" /> receives unrecognized_name, missing_extension or handshake_failure, and otherwise null.
		/// </remarks>
		//= 9846-4.5.1.2-2 9846-4.5.2-4 draft-ietf-tls-trust-anchor-ids-08-5.4-3
		private List<ServerCredentialChoice> UsableServerCredentials13(ClientHello hello, TlsCertificateType type, CertificateCriteria criteria, bool? assumeRequested, int limit, out AlertException? failure)
		{
			List<RankedCredential> credentials = RankServerCredentials(type, criteria, assumeRequested);
			if (credentials.Count is 0)
			{
				failure = UnrecognizedServerName();
				return [];
			}

			if (hello.Algorithms.SignatureAlgorithms is not { } accepted)
			{
				failure = AlertException.MissingExtension("The ClientHello lacks signature_algorithms.");
				return [];
			}

			_ = credentials.RemoveAll(static candidate => !candidate.IssuerAllowed);
			if (credentials.Count is 0)
			{
				failure = AlertException.HandshakeFailure(NoMatchingIssuer);
				return [];
			}

			//= 8998-3.3.3-1 8998-3.3.3-2 8998-3.3.4-1
			if (_context.Suite.IsShangMi)
			{
				_ = credentials.RemoveAll(static candidate => !candidate.Credential.FitsShangMi);
				if (credentials.Count is 0)
				{
					failure = AlertException.HandshakeFailure("The server has no SM2 certificate signed with SM2 and SM3 for the negotiated cipher suite.");
					return [];
				}
			}

			List<ServerCredentialChoice> choices = [];
			foreach (RankedCredential candidate in credentials)
			{
				if (choices.Count == limit)
				{
					break;
				}

				if (Settings.Signatures.Select(candidate.Credential, accepted, Versions.V13) is { } signing)
				{
					choices.Add(new ServerCredentialChoice(signing, candidate.Rank, Suite12: null));
				}
			}

			failure = choices.Count is 0 ? AlertException.HandshakeFailure(NoSignatureScheme(type, credentials, Versions.V13)) : null;
			return choices;
		}

		/// <summary>The trust anchors of the requested service of which a client that asks for them gets a certificate, by the server's preference; empty for none (draft-ietf-tls-trust-anchor-ids-08, Section 5.6).</summary>
		//= draft-ietf-tls-trust-anchor-ids-08-5.1-C2 draft-ietf-tls-trust-anchor-ids-08-5.6-2 draft-ietf-tls-trust-anchor-ids-08-5.6-C1
		private List<TrustAnchorId> FindAvailableTrustAnchorIds(ClientHello hello, CertificateCriteria criteria)
		{
			// What a client that asks for none of them gets: a chain that does not rank ahead of it once its trust anchor is asked for goes to no client.
			CertificateRank? fallback = UsableServerCredentials13(hello, TlsCertificateType.X509, criteria, assumeRequested: false, limit: 1, out _) is [var first] ? first.Rank : null;
			return
			[
				.. UsableServerCredentials13(hello, TlsCertificateType.X509, criteria, assumeRequested: true, int.MaxValue, out _)
					.TakeWhile(choice => fallback is not { } other || choice.Rank.CompareTo(other) < 0)
					.Select(static choice => (choice.Signing.Credential as LocalIdentity)?.TrustAnchor?.Id)
					.OfType<TrustAnchorId>()
					.Distinct()
			];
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

			List<TlsCertificateType> types = [];
			bool typeAnswered = false;
			if (!_context.PskAccepted)
			{
				types = OfferedServerCertificateTypes(hello, out typeAnswered);
				if (types.Count is 0)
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

			CertificateCriteria criteria = CriteriaOf(hello, Versions.V13);
			if (_context.Resumed)
			{
				// Only answers server_certificate_type; a resumption goes on even when no type has a credential.
				AnswerServerCertificateTypeOfResumption(hello, criteria);
			}

			// The routing context negotiated the version, suite and group before a context was selected by server name, which must allow them too.
			if (!Settings.CipherSuites.Contains(_context.Suite) || (clientShare?.Group is { } group && !Settings.KeyExchangeGroups.Contains((TlsKeyExchangeGroup)group)))
			{
				throw AlertException.HandshakeFailure($"The configuration for the server name does not enable (D)TLS 1.3 with {_context.Suite.Name} and {(TlsKeyExchangeGroup?)clientShare?.Group}, which were negotiated before it was selected.");
			}

			SigningCredential? signing = null;
			if (!_context.PskAccepted)
			{
				ServerCredentialChoice choice = SelectServerCredential(hello, types, criteria, out AlertException? failure) ?? throw failure ?? NoCommonServerCertificateType(hello);
				signing = UseServerCredential(hello, choice, criteria, typeAnswered);
			}

			// Negotiated before the handshake keys exist, so that no_application_protocol goes out unprotected, which the client can still read.
			List<Extension> encrypted = [];
			AddNegotiatedExtensions(hello, encrypted);
			AddCertificateTypeAnswers(hello, encrypted);
			// RFC 9846, Section 4.3.7: a server that prefers a group other than the client's key share SHOULD send its supported_groups.
			TlsKeyExchangeGroup[] groups = _session.RoutingSettings.KeyExchangeGroups;
			if (clientShare is { } share && share.Group != (ushort)groups[0])
			{
				encrypted.Add(new Extension(ExtensionType.SupportedGroups, ExtensionCodec.WriteUInt16List(groups.Select(static group => (ushort)group))));
			}

			// A PSK handshake sends the list too, as it tells of the certificates that the server has, not of the one that it sends.
			//= draft-ietf-tls-trust-anchor-ids-08-5.1-4 draft-ietf-tls-trust-anchor-ids-08-5.1-5 draft-ietf-tls-trust-anchor-ids-08-5.6-2
			if (criteria.TrustAnchorIds is not null && _negotiatedServerCertificateType is not TlsCertificateType.RawPublicKey && FindAvailableTrustAnchorIds(hello, criteria) is { Count: not 0 } available)
			{
				encrypted.Add(new Extension(ExtensionType.TrustAnchors, ExtensionCodec.WriteTrustAnchorIds(available)));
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
			ContextSettings? padding = PadsSensitiveFlights && signing is not null ? _session.RoutingSettings : null;
			OutgoingFlight flight = new(FlightCategory.Handshake)
			{
				Padded = PadsSensitiveFlights,
				PaddedDatagrams = padding?.EchPaddedDatagrams ?? 0,
				PaddedLength = padding?.EchPaddedFlightLength ?? 0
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
			if (signing is { } signer)
			{
				if (_requestedCertificateType is not null)
				{
					_certificateRequest = _session.CreateCertificateRequest13([]);
					_session.AddMessage(flight, HandshakeType.CertificateRequest, _certificateRequest.Encode13(), 2);
				}

				_session.AddCertificate13(flight, CertificateMessage.Encode13([], signer.Credential.Entries, _leaf), _clientCompressionAlgorithms, 2);
				_session.AddMessage(flight, HandshakeType.CertificateVerify, _context.Sign(signer, _context.CertificateVerifyContent13(server: true)).Encode(), 2);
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

		//= 8701-4.1-6 8701-4.1-7 8879-5-1 9147-4.2.1-3 9147-5.7-C1 9147-5.8.1-3 9147-5.8.1-4 9147-9-10 9846-4-2 9846-4.2.2-3 9846-4.3.9-5
		//= 9846-4.5.1.3-2 9846-4.5.2-8 9846-4.5.3-1 9846-4.5.3-3 9846-4.7.1-1 9846-4.7.1-11 9846-4.7.3-1 9846-C.4-3 9963-3-3 9963-3-4
		private void HandleClientFlight13(HandshakeMessage message)
		{
			switch (message.Type)
			{
				case HandshakeType.Certificate or HandshakeType.CompressedCertificate:
					(byte[] context, List<byte[]> chain, _) = CertificateMessage.Parse13(_session.ReadCertificate13(message), SentCertificateRequest.AnswerableExtensions13);
					if (context.Length is not 0)
					{
						throw AlertException.IllegalParameter("Unexpected certificate_request_context.");
					}

					_clientCertificateReceived = true;
					if (chain.Count is not 0)
					{
						_context.HoldPeerCredential(_context.ReadPeerCredential(chain));
					}
					else if (Settings.ClientCertificateRequired)
					{
						// RFC 9846, Section 4.5.1.3: the server continues without client authentication or aborts with certificate_required.
						throw new AlertException(TlsAlertDescription.CertificateRequired, "The client sent no certificate.");
					}

					break;
				case HandshakeType.CertificateVerify:
					_context.TakePeer(_context.AuthenticatePeer(SignedData.Parse(message.Body), _context.CertificateVerifyContent13(server: false), _session._protocol, SentCertificateRequest.SignatureSchemes));
					_context.Transcript.Add(message);
					_session.Suspend(TlsEngineStatus.NeedsCertificateValidation);
					return;
				case HandshakeType.Finished:
					_context.AcceptFinished(_context.Finished13(_context.ClientHandshakeSecret), message);
					// RFC 9846, Section 4.3.9: tickets go to clients that offer psk_dhe_ke, when the context resumes at all.
					// A session that an external PSK authenticated gets none, so that every resumption descends from a certificate handshake, and a post-handshake certificate (Section 4.4.2) never joins an external PSK (Appendix F.1).
					//= 9846-F.1-1
					_context.DeriveResumptionSecret13(_session.RoutingSettings.Tickets is not null && Settings.AllowsResumption && _pskDheOffered && !_context.AuthenticatedByExternalPsk);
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

		/// <summary>Accepts the first offered ticket that fits, after checking its binder (RFC 9846, Section 4.3.11).</summary>
		/// <remarks>
		/// The accepted ticket's secret goes to the handshake, which erases it once the early secret is derived.
		/// <paramref name="tickets" /> keeps the others, including one whose binder fails, for the caller or the session failure to erase.
		/// A HelloRetryRequest fixes the suite, so the ticket must share its hash.
		/// </remarks>
		//= 6066-3-15 9846-4.3.11-4 9846-4.3.11-6 9846-4.3.11-9 9846-4.3.11-11 9846-4.3.11-12 9846-4.4.2-8 9846-4.7.1-6 9846-7.1-1
		private bool TryResume13(ClientHello hello, byte[] body, OfferedTickets tickets, List<byte[]> binders, int bindersSize, ref CipherSuiteInfo suite)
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
					: _session.UsedHelloRetryRequest ? null
					: Array.Find(_session.RoutingSettings.CipherSuites, candidate => candidate.Protocol is Versions.V13 && !candidate.IsShangMi && candidate.Hash == hash && hello.CipherSuites.Contains((ushort)candidate.Id) && Settings.CipherSuites.Contains(candidate));
				if (chosen is null)
				{
					continue;
				}

				VerifyBinder(body, bindersSize, binders[index], state.Secret, hash, PskKind.Resumption);
				suite = chosen;
				_context.Resumed = true;
				_selectedPsk = (ushort)index;
				_pskKey = tickets.Take(index).Secret;
				_context.AuthenticatedAt = state.AuthenticatedAt;
				_context.ResumableUntil = state.ResumableUntil;
				_context.TakePeer(state.Peer);
				return true;
			}

			return false;
		}
	}
}
