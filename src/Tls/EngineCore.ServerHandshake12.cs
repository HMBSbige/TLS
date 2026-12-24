using System.Diagnostics;
using System.Security.Cryptography;
using Tls.Crypto;
using Tls.Engine;
using Tls.Protocol;

namespace Tls;

internal sealed partial class EngineCore
{
	/// <summary>The 1.2 messages of the server handshake, over TLS and DTLS, and the resumption of 1.2 sessions.</summary>
	private sealed partial class ServerHandshake
	{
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
			ReadOnlySpan<TlsCertificateType> types = OfferedServerCertificateTypes(hello, out bool typeAnswered);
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
			bool ecdhe = suite.KeyExchange is not KeyExchangeKind.Psk;
			TlsKeyExchangeGroup group = ecdhe ? SelectGroup12(hello) ?? throw new InvalidOperationException() : default;
			SigningCredential? signing = suite.UsesPsk ? null : UseServerCredential(hello, choice ?? throw new InvalidOperationException(), typeAnswered);

			_context.ServerRandom = NewServerRandom12();
			// An external PSK session resumes too, saving a round trip and the key exchange (RFC 4279, Section 2; RFC 7925, Section 7).
			_ticketPromised = _ticketRequested && Settings.AllowsResumption;
			// RFC 5077, Section 3.4: a session that gets a ticket gets no session ID.
			_sessionId = !_ticketPromised && (_session.RoutingSettings.Sessions is not null || _session.SessionStore is not null) && Settings.AllowsResumption ? RandomNumberGenerator.GetBytes(SessionCache.SessionIdLength) : [];
			// Only the client's Finished implicitly acknowledges this flight and stops its retransmission timer (RFC 6347, Section 4.2.4).
			//= 6347-4.2.4-C1
			OutgoingFlight flight = new(FlightCategory.Handshake) { AnsweredBy = HandshakeType.Finished };
			_session.AddMessage(flight, HandshakeType.ServerHello, new ServerHello { LegacyVersion = ProtocolVersion.Version12(Settings.IsStream), Random = _context.ServerRandom, SessionId = _sessionId, CipherSuite = (ushort)suite.Id, Extensions = ServerHelloExtensions12(hello, secureRenegotiation) }.Encode(), 0);
			if (signing is { Credential: var credential })
			{
				_session.AddMessage(flight, HandshakeType.Certificate, credential.Encode12(), 0);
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
				if (signing is { } signer)
				{
					// A key that fails to sign with RSASSA-PSS falls back to an rsa_pkcs1_* scheme the client lists, as a key without PSS support would.
					TlsSignatureScheme? fallback = SignatureSchemes.SelectRsaPkcs1(OfferedSignatureSchemes(hello), signer.Credential.Key, Versions.V12);
					serverKeyExchange = KeyExchangeMessages.EncodeEcdheServerKeyExchange(parameters, _context.Sign(signer, fallback, [.. _context.ClientRandom, .. _context.ServerRandom, .. parameters]));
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

			if (signing is not null && Settings.ClientCertificateRequested)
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

			// RFC 6962, Section 3.3.1: the list in extension_data, when the other extensions leave it room; a 1.3 CertificateEntry carries a longer one.
			// A client then finds the timestamps that the certificate embeds or that the OCSP response carries, if any.
			if (_timestampList is { } timestampList && Extension.GetListSize(extensions) + Extension.HeaderSize + timestampList.Length <= ushort.MaxValue)
			{
				extensions.Add(new Extension(ExtensionType.SignedCertificateTimestamp, timestampList));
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
			List<RankedCredential> credentials = RankServerCredentials(hello, type, dtls13: false);
			_ = credentials.RemoveAll(static candidate => !candidate.IssuerAllowed);
			foreach (RankedCredential candidate in credentials)
			{
				if (FirstCertificateSuite12(hello, candidate) is { } choice)
				{
					// Credentials that name the server rank first, so an unnamed one comes up only when no named one has a suite.
					if (!candidate.Named && !Settings.AllowUnrecognizedServerName)
					{
						failure = UnrecognizedServerName();
						return null;
					}

					failure = null;
					return choice;
				}
			}

			failure = AlertException.HandshakeFailure(type is TlsCertificateType.X509 ? NoCertificateSuite12(hello, credentials) : "No common cipher suite.");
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

				if (candidate is { Protocol: Versions.V12, UsesCertificate: false } && hello.CipherSuites.Contains((ushort)candidate.Id)
					&& (candidate.KeyExchange is KeyExchangeKind.Psk || SelectGroup12(hello) is not null) && Settings.HasPsk)
				{
					return candidate;
				}
			}

			return null;
		}

		/// <summary>Why no certificate suite goes to a client that offered one, for the alert message.</summary>
		private static string NoCertificateSuite12(ClientHello hello, List<RankedCredential> allowed)
		{
			if (allowed.Count is 0)
			{
				return NoMatchingIssuer;
			}

			if (allowed.TrueForAll(static candidate => candidate.Credential.Key.KeyExchange12 is null))
			{
				return "Every key signs (D)TLS 1.3 handshakes alone, as SM2 and ML-DSA keys do.";
			}

			if (allowed.TrueForAll(candidate => !ListsCurveOf(hello, candidate.Credential.Key)))
			{
				return "The client lists the curve of none of the certificates (RFC 8422, Section 5.3).";
			}

			List<ushort> schemes = OfferedCertificateSignatureSchemes(hello);
			return allowed.TrueForAll(candidate => candidate.Credential is LocalIdentity identity && !identity.IsChainSignedWith(schemes, Versions.V12))
				? "Every certificate chain has a certificate signed with an algorithm that the client does not list for (D)TLS 1.2 (RFC 5246, Section 7.4.2)."
				: "No common cipher suite.";
		}

		/// <summary>The first common suite that the credential can authenticate, with the signature scheme to use.</summary>
		//= 5246-7.4.1.4.1-4 5246-7.4.2-2 5246-7.4.2-8 5246-7.4.2-12 5246-7.4.2-13 5246-7.4.2-15 5246-7.4.3-3 8422-2.1-1 8422-4-3 8422-5.1-4
		//= 8422-5.1-5 8422-5.1-6 8422-5.3-2 8422-5.3-3 8422-5.3-4 9325-4.2.1-2 9846-4.3.3-4 9846-4.3.3-18
		private ServerCredentialChoice? FirstCertificateSuite12(ClientHello hello, RankedCredential candidate)
		{
			CertificateKey key = candidate.Credential.Key;
			foreach (CipherSuiteInfo suite in Settings.CipherSuites)
			{
				if (suite is not { Protocol: Versions.V12, UsesCertificate: true } || !hello.CipherSuites.Contains((ushort)suite.Id)
					|| SelectGroup12(hello) is null || key.KeyExchange12 != suite.KeyExchange)
				{
					continue;
				}

				// The curve, signature scheme and chain depend on the credential, not on the cipher suite.
				if (!ListsCurveOf(hello, key))
				{
					return null;
				}

				List<ushort> offered = OfferedSignatureSchemes(hello);
				return SignatureSchemes.Select(offered, key, Versions.V12) is { } scheme
					&& (candidate.Credential is not LocalIdentity identity || identity.IsChainSignedWith(OfferedCertificateSignatureSchemes(hello, offered), Versions.V12))
					? candidate.Choose(scheme, suite)
					: null;
			}

			return null;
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

		//= 4279-2-2 5077-3.3-1 5077-3.3-2 5077-3.3-3 5246-7.3-2 5246-7.4-1 5246-7.4.6-2 5246-7.4.8-1 5246-7.4.8-2 5246-7.4.9-1 6347-4.2.4-1
		//= 6347-4.2.5-1 7748-6.1-2 7925-4.2-2 8422-5.10-2 8422-5.11-1 8701-4.1-7 9147-5-2 9155-5-2 9846-7.1-1 9963-3-4 10015-2-6
		private void HandleClientFlight12(HandshakeMessage message)
		{
			// Each message is checked whole before anything changes.
			switch (message.Type)
			{
				case HandshakeType.Certificate:
					_context.HoldPeerCredential(ReadClientCertificate12(message.Body));
					_clientCertificateReceived = true;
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
					_context.TakePeer(ReadCertificateVerify12(message.Body));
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

					flight.AddChangeCipherSpec();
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
		private PeerCredential? ReadClientCertificate12(ReadOnlySpan<byte> body)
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
		/// <returns>What the client authenticated with.</returns>
		private PeerAuthentication ReadCertificateVerify12(ReadOnlySpan<byte> body)
		{
			return _context.AuthenticatePeer(SignedData.Parse(body), _context.Transcript.GetBytes(Versions.V12), _session._protocol, _requestedSignatureSchemes ?? throw new InvalidOperationException());
		}

		//= 5246-7.3-5 5246-7.4.9-1
		private void HandleResumedFinished12(HandshakeMessage message)
		{
			_context.AcceptFinished(_context.VerifyData12(client: true), message);
			Complete();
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
				found = _session.RoutingSettings.Sessions?.Find(sessionId, _session.TimeProvider.GetUtcNow());
			}

			return found is null ? null : FittingOrErased(found);
		}

		/// <summary>
		/// Resumes from a 1.2 ticket (RFC 5077, Section 3.1), or from the session cache by session ID (RFC 5246, Section 7.3), with an abbreviated handshake that keeps the original extended master secret.
		/// </summary>
		//= 5077-3.2-3 5077-3.2-4 5077-3.3-1 5077-3.3-5 5077-3.4-3 5077-3.4-4 5077-3.4-5 5246-7.3-4 5246-7.4.1.2-2 5246-7.4.1.3-C1 5246-7.4.1.3-C2 5746-3.6-5 6066-3-15
		//= 6347-4.2.5-1 7627-5.3-8 7925-7-4 9147-5-2 9846-4.2.3-13 9846-C.4-3
		private bool TryResume12(ClientHello hello, bool secureRenegotiation)
		{
			byte[]? offered = hello.FindExtension(ExtensionType.SessionTicket);
			_ticketRequested = _session.RoutingSettings.Tickets is not null && offered is not null;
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

			_context.TakePeer(state.Peer);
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
			flight.AddChangeCipherSpec();
			_session.AddMessage(flight, HandshakeType.Finished, _context.VerifyData12(client: false), 1);
			_session.SendFlight(flight);
			_state = ServerState.Wait12ClientFinished;
			return true;
		}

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
