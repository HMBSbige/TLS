using CryptoBase.X509;
using System.Diagnostics;
using Tls.Crypto;
using Tls.Engine;
using Tls.Protocol;

namespace Tls;

internal sealed partial class EngineCore
{
	/// <summary>The 1.3 messages of the client handshake, over TLS and DTLS.</summary>
	private sealed partial class ClientHandshake
	{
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
						break;
				}
			}

			// RFC 9846, Section 4.3.9: a PSK with a key share is psk_dhe_ke and one without is psk_ke, and it must be the one mode the client listed.
			// A psk_ke client still sends the key share a HelloRetryRequest asks for, to fall back to a certificate.
			// Without a PSK the key share is required.
			//= 9846-4.3.9-4 9846-4.3.9-7
			if (accepted is not null && (serverKeyExchange is null) != Settings.PskWithoutForwardSecrecy)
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
				_context.TakePeer(ticket.Peer);
			}
			else if (accepted is not null)
			{
				_context.PskIdentity = Settings.PskIdentity;
			}

			_state = ClientState.Wait13EncryptedExtensions;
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
					_session.AcceptRecordSizeLimit(extensions);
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
							case ExtensionType.TrustAnchors:
								// A malformed list fails with the message that holds it, not where the IDs are needed.
								_ = ExtensionCodec.ParseTrustAnchorIds(extension.Data, allowEmpty: false);
								_availableTrustAnchors = extension.Data;
								break;
							case ExtensionType.EncryptedClientHello:
								AcceptEncryptedExtensionsEch(extension.Data);
								break;
						}
					}

					RequireSrtp(extensions);
					_state = _context.PskAccepted ? ClientState.Wait13Finished : ClientState.Wait13CertificateOrRequest;
					break;
				case (ClientState.Wait13CertificateOrRequest, HandshakeType.CertificateRequest):
					CertificateRequestMessage request = CertificateRequestMessage.Parse13(message.Body);
					// RFC 9846, Section 4.4.2: certificate_request_context is empty outside post-handshake authentication.
					if (request.Context.Length is not 0)
					{
						throw AlertException.IllegalParameter("The CertificateRequest of the handshake has a certificate_request_context.");
					}

					CertificateRequest = request;
					_state = ClientState.Wait13Certificate;
					break;
				// RFC 9846, Section 4.5.1: the entries carry only answers to the extensions of the ClientHello, the ClientHelloInner once ECH is accepted.
				case (ClientState.Wait13CertificateOrRequest or ClientState.Wait13Certificate, HandshakeType.Certificate or HandshakeType.CompressedCertificate):
					(byte[] context, List<byte[]> chain, LeafExtensions leaf) = CertificateMessage.Parse13(_session.ReadCertificate13(message), Offer.Extensions);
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
					if (leaf.OcspResponse is not null)
					{
						CheckStapledCredential();
					}

					if (leaf.TimestampList is not null)
					{
						RequireCertificate("signed_certificate_timestamp");
					}

					if (leaf.MatchesTrustAnchors)
					{
						RequireCertificate("trust_anchors");
					}

					_context.HoldPeerCredential(_context.ReadPeerCredential(chain));
					StapledOcspResponse = leaf.OcspResponse ?? [];
					ExtensionTimestampList = leaf.TimestampList ?? [];
					MatchesTrustAnchors = leaf.MatchesTrustAnchors;
					_state = ClientState.Wait13CertificateVerify;
					break;
				case (ClientState.Wait13CertificateVerify, HandshakeType.CertificateVerify):
					_context.TakePeer(_context.AuthenticatePeer(SignedData.Parse(message.Body), _context.CertificateVerifyContent13(server: true), _session._protocol, ServerSignatureSchemes));
					_context.Transcript.Add(message);
					_state = ClientState.Wait13Finished;
					SuspendForValidation();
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
		//= 8879-4-1 9846-4.3-3 9846-4.5.1-2 9846-4.5.1-3 9846-4.5.2-2 9846-4.5.2-3 9846-4.7.2-3 9846-4.7.2-4 9849-6.1.7-3 9963-3-5
		//= draft-ietf-tls-trust-anchor-ids-08-5.5-1
		public void AddCertificateAnswer13(OutgoingFlight flight, CertificateRequestMessage request, ulong epoch, Transcript? transcript = null)
		{
			IReadOnlyList<TrustAnchorId>? trustAnchorIds = request.GetTrustAnchorIds();
			SigningCredential? signing = SelectClientCredential(request, trustAnchorIds);
			// A chain that matches the request says so, whatever it was chosen for (draft-ietf-tls-trust-anchor-ids-08, Section 5.5).
			LeafExtensions leaf = new(MatchesTrustAnchors: (signing?.Credential as LocalIdentity)?.TrustAnchor?.Matches(trustAnchorIds) is true);
			byte[] certificate = CertificateMessage.Encode13(request.Context, signing?.Credential.Entries ?? [], leaf);
			(HandshakeType type, byte[] body) = _session.AddCertificate13(flight, certificate, request.CompressionAlgorithms, epoch);
			transcript?.Add(type, 0, body);
			if (signing is { } chosen)
			{
				byte[] verify = _context.Sign(chosen, _context.CertificateVerifyContent13(server: false, transcript)).Encode();
				_session.AddMessage(flight, HandshakeType.CertificateVerify, verify, epoch);
				transcript?.Add(HandshakeType.CertificateVerify, 0, verify);
			}
			else
			{
				_context.SendNoCredential();
			}
		}
	}
}
