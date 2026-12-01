using CryptoBase.X509;
using System.Security.Cryptography;
using Tls.Crypto;
using Tls.Engine;
using Tls.Protocol;

namespace Tls;

internal sealed partial class EngineCore
{
	//= 9147-5.8.4-2 9846-4.3.6-1 9846-4.4.2-3 9846-4.4.2-9 9846-4.4.2-11 9846-4.7.2-1 9846-F.1-1
	public void RequestClientCertificate()
	{
		using CallEntry entry = EnterCall();
		ThrowIfUnavailable();
		EnsureHandshakeComplete();
		if (!_settings.IsServer || _protocol is not Versions.V13)
		{
			throw new InvalidOperationException($"Only {(_settings.IsStream ? "TLS" : "DTLS")} 1.3 servers request certificates after the handshake.");
		}

		// RFC 9846, Section 4.4.2: a server that authenticated with an external PSK requests no certificate.
		if (_context.AuthenticatedByExternalPsk)
		{
			throw new InvalidOperationException("A session authenticated with an external PSK cannot request a client certificate.");
		}

		if (!_clientAuthentication.IsOffered)
		{
			throw new InvalidOperationException("The client did not offer post-handshake authentication.");
		}

		if (_clientAuthentication.IsPending || _suspension is not null)
		{
			throw new InvalidOperationException("A certificate request is outstanding.");
		}

		if (_localClosed || _peerClosed)
		{
			throw new InvalidOperationException("The connection is closed.");
		}

		try
		{
			using EngineCall.Scope call = EngineCall.Begin();
			_clientAuthentication.Request();
		}
		catch (Exception exception)
		{
			throw Halt(exception);
		}
	}

	/// <summary>
	/// Server: whether a <see cref="RequestClientCertificate" /> request waits for its answer, or the answer for its validation.
	/// </summary>
	internal bool IsClientAuthenticationOutstanding => _failure is null && !_disposed && (_clientAuthentication.IsPending || (IsHandshakeComplete && _suspension is TlsEngineStatus.NeedsCertificateValidation && !_resolved));

	/// <summary>Whether <see cref="AbandonClientAuthentication" /> ended the server session.</summary>
	internal bool IsClientAuthenticationAbandoned { get; private set; }

	/// <summary>
	/// Ends the server session when the transport cancels post-handshake authentication or cannot send its request.
	/// After the handshake, a canceled operation closes with close_notify, not user_canceled (RFC 9846, Section 6.1), which the transport sends first through <see cref="Shutdown" /> unless its writes were aborted.
	/// Later calls throw <see cref="InvalidOperationException" /> instead of meeting a suspension that no one resolves.
	/// </summary>
	/// <returns>The exception the session throws from then on, or null when no authentication was outstanding.</returns>
	//= 9846-6.1-7
	internal Exception? AbandonClientAuthentication()
	{
		if (!IsClientAuthenticationOutstanding)
		{
			return null;
		}

		_clientAuthentication.Release();
		if (_suspension is TlsEngineStatus.NeedsCertificateValidation)
		{
			// The answer replaced the peer credential for a validation that did not take place.
			_context.ReplacePeerCredential(null, null, null);
		}

		// Anything queued now would reach the client after close_notify, so it is dropped.
		// StreamRecordWriter.Clear preserves the remainder of a partially sent record.
		_output.Clear();
		_streamWriter?.Clear();
		IsClientAuthenticationAbandoned = true;
		return FailWith(new InvalidOperationException("The client certificate negotiation was given up, which closed the connection."), description: null, Ending.Abandoned);
	}

	/// <summary>1.3 post-handshake client authentication (RFC 9846, Section 4.7.2; RFC 9147, Section 5.8.4).</summary>
	//= 9846-4.7.2-1
	private sealed class ClientAuthentication(EngineCore session)
	{
		private const int CertificateRequestContextLength = 8;

		/// <summary>Client: the most answers that may wait behind one that awaits its ACK, or behind a KeyUpdate of ours.</summary>
		/// <remarks>
		/// RFC 9147, Section 5.8.4 lets a server send several requests at once, and the client answers one flight at a time.
		/// Each waiting answer keeps a transcript copy and its request (up to MaxHandshakeMessageSize, 64 KiB by default), and nothing else bounds them once they leave the reassembler.
		/// </remarks>
		private const int MaxWaitingAnswers = 8;

		private readonly EngineCore _session = session;
		private readonly HandshakeContext _context = session._context;
		private PendingRequest? _pending;

		/// <summary>Whether the client offered post_handshake_auth.</summary>
		public bool IsOffered { get; set; }

		public bool IsPending => _pending is not null;

		/// <summary>Server: sends a CertificateRequest over a copy of the handshake transcript.</summary>
		//= 8879-4-1 9155-3-1 9846-4.3.4-3 9846-4.4.2-3 9846-4.4.2-5 9846-4.4.2-6 9963-3-3 9963-3-4
		public void Request()
		{
			CertificateRequestMessage request = _session._settings.CertificateRequest13(RandomNumberGenerator.GetBytes(CertificateRequestContextLength), _context.Suite.IsShangMi, _session.Server.Grease);
			byte[] body = request.Encode13();
			Transcript transcript = _context.Transcript.Clone();
			transcript.Add(HandshakeType.CertificateRequest, 0, body);
			// The client's Certificate answers the request, so the flight needs no ACK (RFC 9147, Section 7.1).
			_session.SendWhenIdle(FlightCategory.ClientAuthentication, () => _session.SendPostHandshakeMessage(new OutgoingFlight(FlightCategory.ClientAuthentication) { AnsweredBy = HandshakeType.Certificate, Padded = _session.Server.PadsSensitiveFlights }, HandshakeType.CertificateRequest, body));
			_pending = new PendingRequest(request.Context, request.SignatureSchemes, transcript);
		}

		/// <summary>Client: answers a post-handshake CertificateRequest with a certificate, or with none.</summary>
		/// <remarks>
		/// <para>
		/// No CertificateRequested pause happens after the handshake.
		/// The client reuses the handshake credential selection rules, including the application-selected identity when present (<see cref="ClientHandshake.AddCertificateAnswer13" />).
		/// </para>
		/// <para>
		/// A session authenticated by an external PSK refuses requests with unexpected_message.
		/// A server that took the PSK must request none (RFC 9846, Section 4.4.2), and any holder of the PSK could otherwise get the client to sign (Appendix F.1).
		/// </para>
		/// <para>
		/// In DTLS, each response waits for acknowledgment of the preceding response (RFC 9147, Section 5.8.4).
		/// A request beyond <see cref="MaxWaitingAnswers" /> fails with unexpected_message before it is parsed.
		/// </para>
		/// <para>
		/// In DTLS, a request reordered after the server's close_notify still gets an answer until local closure (RFC 9147, Section 5.10), resent until the flight deadline as nothing acknowledges it (<see cref="EndFlightsAtPeerClosure" />).
		/// No answer starts if a KeyUpdate of ours was pending at that close_notify.
		/// </para>
		/// </remarks>
		//= 9147-7.1-5 9846-4.5.1-4 9846-4.7.2-2 9846-4.7.2-3 9846-4.7.2-4 9846-4.7.2-5 9846-4.7.2-8
		public void HandleRequest(HandshakeMessage message)
		{
			//= 9846-F.1-1
			if (_context.AuthenticatedByExternalPsk)
			{
				throw AlertException.Unexpected("The server requests a certificate after a handshake that an external PSK authenticated.");
			}

			if (_session._flights.Waiting(FlightCategory.ClientAuthentication) >= MaxWaitingAnswers)
			{
				throw AlertException.Unexpected("The server requests a certificate while it acknowledges none of the answers that wait to go out.");
			}

			CertificateRequestMessage request = CertificateRequestMessage.Parse13(message.Body);
			// GetAcceptableIssuers reflects the latest request and returns null when it names no issuers.
			_session.Client.LatestCertificateRequest = request;
			_session.ConnectionInfoVersion++;
			// Local close_notify ends outgoing authentication responses (RFC 9846, Section 6.1).
			if (_session._localClosed)
			{
				return;
			}

			Transcript transcript = _context.Transcript.Clone();
			transcript.Add(message);
			_session.SendWhenIdle(FlightCategory.ClientAuthentication, () =>
			{
				ulong epoch = _session._writeEpochs.Application?.Epoch ?? throw new InvalidOperationException();
				// The answer always carries a Certificate, possibly empty (RFC 9846, Section 4.7.2).
				OutgoingFlight flight = new(FlightCategory.ClientAuthentication) { NeedsAck = true, Padded = _session.Client.PadsSensitiveFlights };
				_session.Client.AddCertificateAnswer13(flight, request, epoch, transcript);
				// The Finished key comes from the current client application traffic secret (RFC 9846, Section 4.5).
				_session.AddMessage(flight, HandshakeType.Finished, _context.Finished13(_context.ClientApplicationSecret, transcript), epoch);
				// The answer acknowledges the request implicitly (RFC 9147, Section 7.1).
				// An answer that had to wait finds the request already listed for an ACK, and that ACK still goes out.
				_session._acknowledgements.ForgetAnswered(message.Sequence);
				_session.SendFlight(flight);
			});
		}

		/// <summary>Processes the client's Certificate or CompressedCertificate, any CertificateVerify, and Finished.
		/// Returns false when the message does not advance the outstanding request.</summary>
		//= 7250-C10 8701-4.1-6 8701-4.1-7 8879-5-1 9846-4.5.2-8 9846-4.5.3-1 9846-4.7.2-7 9963-3-3 9963-3-4
		public bool HandleAnswer(HandshakeMessage message)
		{
			if (_pending is not { } pending)
			{
				return false;
			}

			switch (message.Type)
			{
				case HandshakeType.Certificate or HandshakeType.CompressedCertificate when !pending.CertificateReceived:
					(byte[] context, List<byte[]> chain, _) = CertificateMessage.Parse13(_session.ReadCertificate13(message));
					if (!context.AsSpan().SequenceEqual(pending.Context))
					{
						throw AlertException.IllegalParameter("The Certificate answers an unknown certificate_request_context.");
					}

					pending.CertificateReceived = true;
					if (chain.Count is not 0)
					{
						// RFC 9846, Section 4.5.1: the type negotiated by client_certificate_type holds after the handshake, X.509 when none was.
						// A resumed session may hold a raw public key from its original handshake.
						if (_context.PeerCertificateType is TlsCertificateType.RawPublicKey)
						{
							(pending.RawPublicKey, pending.Key) = HandshakeContext.LoadRawPublicKey(chain);
						}
						else if (_session._settings.AcceptsPeerCertificate)
						{
							(pending.Certificates, pending.Key) = HandshakeContext.LoadChain(chain);
						}
						else
						{
							throw AlertException.UnsupportedCertificate("The client sent an X.509 certificate, and the server takes raw public keys alone.");
						}
					}

					break;
				case HandshakeType.CertificateVerify when pending is { CertificateReceived: true, Key: { } key, Verified: false }:
					_context.VerifyPeerSignature(SignedData.Parse(message.Body), _context.CertificateVerifyContent13(server: false, pending.Transcript), _session._protocol, pending.SignatureSchemes, key);
					pending.Verified = true;
					break;
				case HandshakeType.Finished when pending.CertificateReceived && (pending.Key is null || pending.Verified):
					_context.VerifyFinished(_context.Finished13(_context.ClientApplicationSecret, pending.Transcript), message.Body);
					_pending = null;
					// The answer ends the exchange, so its ACK goes out at once.
					_session._acknowledgements.Hurry();
					// Validation also observes an empty client Certificate.
					_context.ReplacePeerCredential(pending.Certificates, pending.RawPublicKey, pending.Key);
					pending.Certificates = null;
					pending.RawPublicKey = null;
					pending.Key = null;
					_session.Suspend(TlsEngineStatus.NeedsCertificateValidation);
					return true;
				default:
					return false;
			}

			pending.Transcript.Add(message);
			return true;
		}

		public void Release()
		{
			if (_pending is { } pending)
			{
				pending.Key?.Dispose();
				_pending = null;
			}
		}

		private sealed class PendingRequest(byte[] context, List<ushort> signatureSchemes, Transcript transcript)
		{
			public byte[] Context { get; } = context;

			/// <summary>The client's CertificateVerify may use only these schemes (RFC 9963, Section 3).</summary>
			public List<ushort> SignatureSchemes { get; } = signatureSchemes;

			public Transcript Transcript { get; } = transcript;

			public bool CertificateReceived { get; set; }

			public IReadOnlyList<Certificate>? Certificates { get; set; }

			public SubjectPublicKeyInfo? RawPublicKey { get; set; }

			public CertificateKey? Key { get; set; }

			public bool Verified { get; set; }
		}
	}
}
