using System.Diagnostics;
using System.Security.Cryptography;
using Tls.Crypto;
using Tls.Engine;
using Tls.Protocol;

namespace Tls;

internal sealed partial class EngineCore
{
	/// <summary>The 1.2 messages of the client handshake, over TLS and DTLS, and the resumption of 1.2 sessions.</summary>
	private sealed partial class ClientHandshake
	{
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
				flight.AddChangeCipherSpec();
				_session.AddMessage(flight, HandshakeType.Finished, _context.VerifyData12(client: true), 1);
				_session.SendFlight(flight);
			}

			Complete();
			CommitSession12();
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
			bool timestamps = false;
			_session.AcceptRecordSizeLimit(hello.Extensions);
			foreach (Extension extension in hello.Extensions)
			{
				ExtensionRules.CheckAnswer(extension, ExtensionContext.ServerHello12, Offer.Extensions);
				// RFC 6066, Section 1.1: a server that resumes the session answers none of the extensions of RFC 6066.
				if (resumed && (ExtensionType)extension.Type is ExtensionType.ServerName or ExtensionType.StatusRequest)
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
					// RFC 6962, Section 3.3.1: a resumption uses the original session information, so the client reads the timestamps of a resuming server, which RFC 6962 does not forbid it to send, and drops them.
					//= 6962-3.3.1-3
					case ExtensionType.SignedCertificateTimestamp:
						_ = SignedCertificateTimestampList.Read(extension.Data);
						if (!resumed)
						{
							ExtensionTimestampList = extension.Data;
							timestamps = true;
						}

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

			// After the loop, as server_certificate_type may follow.
			if (timestamps)
			{
				CheckTimestampedCredential();
			}

			RequireSrtp(hello.Extensions);
			// RFC 6347, Section 4.2.4: the server's flight ends with its Finished on resumption and with ServerHelloDone otherwise; until then the ClientHello timer keeps running.
			//= 6347-4.2.4-C1
			_session.AwaitWholeFlight12(resumed ? HandshakeType.Finished : HandshakeType.ServerHelloDone);

			// The configuration has one PSK, so a session of a PSK suite that its cache resumes is of that PSK too.
			_context.PskIdentity = _context.Suite.UsesPsk ? Settings.PskIdentity : null;
			if (resumed)
			{
				ResumeSession12();
				return;
			}

			// RFC 5246, Section 7.4.1.3: in a full handshake the session ID names a session the server keeps for later resumption.
			_serverSessionId = hello.SessionId;
			_state = ClientState.Wait12ServerFlight;
		}

		//= 5246-7.4-1 5246-7.4.5-1
		private void HandleServerFlight12(HandshakeMessage message)
		{
			// Each message is parsed and checked whole before any state changes.
			switch (message.Type)
			{
				case HandshakeType.Certificate:
					_context.HoldPeerCredential(ReadServerCertificate12(message.Body));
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
						_context.TakePeer(agreed.Peer);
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
						SuspendForValidation(AfterServerAuthentication12);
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
		private PeerCredential ReadServerCertificate12(ReadOnlySpan<byte> body)
		{
			List<byte[]> entries = ParseServerCertificate12(body);
			if (entries.Count is 0)
			{
				throw AlertException.BadCertificate("The server sent no certificate.");
			}

			PeerCredential credential = _context.ReadPeerCredential(entries);
			try
			{
				// ECDHE_ECDSA accepts ECDSA or EdDSA keys, and ECDHE_RSA requires RSA (RFC 8422, Section 5.3).
				CipherSuiteInfo suite = _context.Suite;
				if (credential.Key.KeyExchange12 != suite.KeyExchange)
				{
					throw AlertException.IllegalParameter($"The server's certificate key does not fit {suite.Id}.");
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
		/// What the server authenticated with, null for a PSK suite; the client's public key and group for the ClientKeyExchange; and the shared secret, which the caller takes or erases. Null for plain PSK.
		/// </returns>
		//= 4279-5.2-2 5489-2-1 7748-6.1-2 7925-9-1 8422-2.1-2 8422-5.10-2 8422-5.11-1 8701-3.1-16 8701-3.1-17 9155-4-2 9846-7.1-1 9847-D6
		private (PeerAuthentication? Peer, byte[] PublicKey, TlsKeyExchangeGroup Group, byte[] SharedSecret)? ReadServerKeyExchange12(ReadOnlySpan<byte> body)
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

			PeerAuthentication? peer = signature is { } signed
				? _context.AuthenticatePeer(signed, [.. _context.ClientRandom, .. _context.ServerRandom, .. parameters], _session._protocol, _offeredSignatureSchemes)
				: null;
			using KeyShare share = KeyShare.Generate((TlsKeyExchangeGroup)group);
			return (peer, share.PublicKey, share.Group, share.DeriveSharedSecret(publicKey) ?? throw AlertException.IllegalParameter("Invalid server key share."));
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

		private void AfterServerAuthentication12()
		{
			SendClientFlightOrRequestCertificate(SendClientFlight12);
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
			SigningCredential? signing = null;
			if (CertificateRequest is { } request)
			{
				signing = SelectClientCredential(request);
				// Declining either type sends an empty 24-bit vector, even though RFC 7250, Section 3 only defines nonempty keys.
				_session.AddMessage(flight, HandshakeType.Certificate, signing?.Credential.Encode12() ?? BufferWriter.EncodeVector([], 3), 0);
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

			flight.AddChangeCipherSpec();
			_session.AddMessage(flight, HandshakeType.Finished, _context.VerifyData12(client: true), 1);
			_session.SendFlight(flight);
			_state = ClientState.Wait12Finished;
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
			_session.InstallKeys(_context.CreateKeys12());
			_context.TakePeer(ticket.Peer);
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
	}
}
