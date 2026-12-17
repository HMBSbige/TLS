using CryptoBase.X509;
using Tls.Crypto;
using Tls.Engine;
using Tls.Protocol;

namespace Tls;

internal sealed partial class EngineCore
{
	/// <summary>Server credential selection and certificate type negotiation (RFC 7250).</summary>
	/// <remarks>
	/// The server ignores each certificate type extension unless it supports raw public keys in that direction (RFC 7250, Section 4.2, outcome 1).
	/// </remarks>
	private sealed partial class ServerHandshake
	{
		/// <summary>
		/// The type answered in server_certificate_type; in a resumption, the type a full handshake would take.
		/// Null when the extension takes no part.
		/// </summary>
		private TlsCertificateType? _negotiatedServerCertificateType;

		private bool _clientCertificateTypeAnswered;

		/// <summary>
		/// The types of the client's server_certificate_type list that the server has a credential of, in the client's order of preference (RFC 7250, Sections 4.1 and 4.2).
		/// Without the list, X.509 alone, unless the server has only raw public keys.
		/// </summary>
		/// <remarks>
		/// A context without a raw public key offers X.509 even without a certificate, which NeedsConfiguration may then supply (<see cref="ContextSettings.RoutesByServerName" />).
		/// Unsupported types, including OpenPGP, are skipped.
		/// <paramref name="answered" /> receives whether the server answers server_certificate_type: it has a raw public key and the client sent the list.
		/// </remarks>
		//= 7250-C3 7250-C4 7925-4.3-1 9846-4.5.1-15
		private ReadOnlySpan<TlsCertificateType> OfferedServerCertificateTypes(ClientHello hello, out bool answered)
		{
			answered = false;
			if (!Settings.HasRawPublicKey)
			{
				return [TlsCertificateType.X509];
			}

			if (hello.FindExtension(ExtensionType.ServerCertificateType) is not { } offer)
			{
				return Settings.HasCertificate ? [TlsCertificateType.X509] : [];
			}

			answered = true;
			// The first occurrence sets the preference, even when a type appears more than once.
			ReadOnlySpan<TlsCertificateType> types = CertificateTypeExtension.ParseList(offer);
			int certificate = Settings.HasCertificate ? types.IndexOf(TlsCertificateType.X509) : -1;
			int raw = types.IndexOf(TlsCertificateType.RawPublicKey);
			return (certificate, raw) switch
			{
				(-1, -1) => [],
				(-1, _) => [TlsCertificateType.RawPublicKey],
				(_, -1) => [TlsCertificateType.X509],
				_ when certificate < raw => [TlsCertificateType.X509, TlsCertificateType.RawPublicKey],
				_ => [TlsCertificateType.RawPublicKey, TlsCertificateType.X509]
			};
		}

		/// <summary>
		/// unsupported_certificate for a client whose server_certificate_type list matches nothing (RFC 7250, Section 4.2, outcome 2), and handshake_failure for a client that takes X.509 alone from a server without a certificate.
		/// </summary>
		//= 7250-C5 7925-6-3
		private static AlertException NoCommonServerCertificateType(ClientHello hello)
		{
			return hello.FindExtension(ExtensionType.ServerCertificateType) is not null
				? AlertException.UnsupportedCertificate("The client takes none of the server's certificate types.")
				: AlertException.HandshakeFailure("The client takes X.509 alone, and the server has only a raw public key.");
		}

		/// <summary>A raw public key has neither a name nor an issuer, so both checks pass.</summary>
		private readonly record struct RankedCredential(LocalCredential Credential, bool Named, bool IssuerAllowed, (int Rank, int Order) Preference = default)
		{
			public ServerCredentialChoice Choose(SignatureScheme scheme, CipherSuiteInfo? suite12 = null)
			{
				return new ServerCredentialChoice(new SigningCredential(Credential, scheme), Named, suite12);
			}
		}

		/// <summary><paramref name="Suite12" /> is, in 1.2, the first certificate suite in the context's order that the credential authenticates; null in 1.3.</summary>
		private readonly record struct ServerCredentialChoice(SigningCredential Signing, bool Named, CipherSuiteInfo? Suite12);

		/// <summary>
		/// Selects the first type of <paramref name="types" /> that has a credential able to authenticate this handshake, and the best credential of it (RFC 7250, Section 4.2).
		/// </summary>
		/// <remarks>
		/// A type whose credentials fail the client's signature schemes, server name or (in 1.2) suites falls through to the next, so the type answered is always that of the credential used.
		/// On failure, <paramref name="failure" /> holds the first type's error, or null for an empty list.
		/// </remarks>
		//= 7250-C3
		private ServerCredentialChoice? SelectServerCredential(ClientHello hello, ReadOnlySpan<TlsCertificateType> types, Versions protocol, out AlertException? failure)
		{
			failure = null;
			foreach (TlsCertificateType type in types)
			{
				ServerCredentialChoice? choice = protocol is Versions.V13 ? SelectServerCredential13(hello, type, out AlertException? typeFailure) : SelectServerCredential12(hello, type, out typeFailure);
				if (choice is not null)
				{
					failure = null;
					return choice;
				}

				failure ??= typeFailure;
			}

			return null;
		}

		/// <summary>
		/// Answers server_certificate_type in a resumption with the type a full handshake would take.
		/// The session keeps what it restored.
		/// </summary>
		private void AnswerServerCertificateTypeOfResumption(ClientHello hello, Versions protocol)
		{
			ReadOnlySpan<TlsCertificateType> types = OfferedServerCertificateTypes(hello, out bool answered);
			_negotiatedServerCertificateType = answered ? SelectServerCredential(hello, types, protocol, out _)?.Signing.Credential.Type : null;
		}

		/// <summary>The server's credentials of <paramref name="type" />, best first.</summary>
		/// <remarks>
		/// Without AllowUnrecognizedServerName, certificates that name the server name rank first, as only they may serve it.
		/// Next, in 1.3, chains signed with algorithms the client lists, which RFC 9846, Section 4.5.1.2 requires when available.
		/// Next, chains with a certificate issued by a CA in the client's certificate_authorities (RFC 9846, Section 4.3.4).
		/// Next, with AllowUnrecognizedServerName, certificates that name the server name.
		/// The context's order breaks ties.
		/// In 1.2, <see cref="FirstCertificateSuite12" /> checks chain signatures (RFC 5246, Section 7.4.2).
		/// </remarks>
		//= 5246-7.4.6-9 9846-4.3.4-1 9846-4.5.1.2-5 9846-4.5.1.2-9 9846-4.5.1.2-11
		private List<RankedCredential> RankServerCredentials(ClientHello hello, TlsCertificateType type, bool dtls13)
		{
			if (type is TlsCertificateType.RawPublicKey)
			{
				return [.. Settings.RawPublicKeys.Select(static key => new RankedCredential(key, Named: true, IssuerAllowed: true))];
			}

			bool strict = !Settings.AllowUnrecognizedServerName;
			List<ushort>? certificateSchemes = dtls13 ? OfferedCertificateSignatureSchemes(hello) : null;
			IReadOnlyList<ReadOnlyMemory<byte>>? authorities = ClientCertificateAuthorities;
			List<RankedCredential> ranked = [with(capacity: Settings.Identities.Length)];
			foreach (LocalIdentity identity in Settings.Identities)
			{
				bool named = NamesServerName(identity);
				bool issued = authorities is not null && identity.IsIssuedByAnyOf(authorities);
				int rank = (named ? 0 : strict ? 8 : 1)
					+ (certificateSchemes is null || identity.IsChainSignedWith(certificateSchemes, Versions.V13) ? 0 : 4)
					+ (authorities is null || issued ? 0 : 2);
				ranked.Add(new RankedCredential(identity, named, !identity.RequiresAcceptableIssuer || issued, (rank, ranked.Count)));
			}

			// List.Sort is unstable, so the context's order is part of the sort key.
			ranked.Sort(static (left, right) => left.Preference.CompareTo(right.Preference));
			return ranked;
		}

		private const string NoMatchingIssuer = "The client names no CA that issued a certificate that requires an acceptable issuer.";

		/// <summary>Whether a certificate names the client's server name (RFC 9525 matching, wildcards included), or the client sent none.</summary>
		private bool NamesServerName(LocalIdentity identity)
		{
			if (_context.TargetHostName is not { } name)
			{
				return true;
			}

			try
			{
				return identity.Certificate.MatchHostName(name) is IdentityMatch.Match;
			}
			catch (ArgumentException)
			{
				// The client's name is not a valid host name, such as one with an empty label.
				return false;
			}
		}

		/// <summary>
		/// RFC 9325, Section 3.7: a server that does not recognize the server name SHOULD fail with unrecognized_name.
		/// A raw public key has no host name, so the application must establish its association with the server name (RFC 9846, Appendix F.9).
		/// </summary>
		//= 6066-3-4 6066-3-5 6066-9-1 9325-3.7-2 9325-3.7-3 9325-3.7-4
		private AlertException UnrecognizedServerName()
		{
			return new AlertException(TlsAlertDescription.UnrecognizedName, Settings.Identities.Length is 1
				? "The certificate does not name the server name that the client sent."
				: "No certificate names the server name that the client sent.");
		}

		/// <summary>Settles the credential and the certificate types the server answers.</summary>
		/// <remarks>
		/// The server acknowledges server_name only when the name decided the certificate (RFC 6066, Section 3): several were ranked, or without AllowUnrecognizedServerName a non-matching one would have failed.
		/// A lone certificate under AllowUnrecognizedServerName, or a raw public key, is chosen regardless of the name.
		/// </remarks>
		//= 6066-3-9 6066-3-10
		private SigningCredential UseServerCredential(ClientHello hello, ServerCredentialChoice choice, bool typeAnswered)
		{
			LocalIdentity? identity = choice.Signing.Credential as LocalIdentity;
			_negotiatedServerCertificateType = typeAnswered ? choice.Signing.Credential.Type : null;
			if (identity is not null && choice.Named && _context.TargetHostName is not null && (!Settings.AllowUnrecognizedServerName || Settings.Identities.Length > 1))
			{
				_serverNameUsed = true;
			}

			// Read the two attachments together: the application can replace them during the handshake.
			IdentityAttachments attachments = identity?.Attachments ?? IdentityAttachments.None;
			_ocspResponse = StapledOcspResponse(hello, attachments.OcspResponse);
			_timestampList = TimestampList(hello, attachments.TimestampList);
			if (Settings.ClientCertificateRequested)
			{
				SelectClientCertificateType(hello);
			}

			return choice.Signing;
		}

		/// <summary>The OCSP response to staple when the client's status_request asks for OCSP (RFC 6066, Section 8).</summary>
		/// <remarks>
		/// Only a current response goes out (<see cref="TlsCertificateContext.UpdateOcspResponse" />).
		/// A client treats a stale response as unreliable (RFC 6960, Section 4.2.2.1) but a missing one as a server without stapling.
		/// </remarks>
		/// <exception cref="AlertException">decode_error: the status_request does not parse.</exception>
		//= 6066-8-4 6066-8-8 9325-7.5-2 9849-10.7-2
		private byte[]? StapledOcspResponse(ClientHello hello, OcspStaple? staple)
		{
			if (hello.FindExtension(ExtensionType.StatusRequest) is not { } request || !CertificateStatus.RequestsOcsp(request))
			{
				return null;
			}

			return staple is not null && staple.IsCurrent(_session.TimeProvider.GetUtcNow()) ? staple.Encoded : null;
		}

		/// <summary>The SignedCertificateTimestampList to send when the client's ClientHello has signed_certificate_timestamp (RFC 6962, Section 3.3.1).</summary>
		/// <remarks>
		/// The request is empty, so data in it is left over after the structure, whether or not the server has a list to send (RFC 9846, Section 4.3).
		/// A resumption sends none, as it uses the session's original information (RFC 6962, Section 3.3.1).
		/// </remarks>
		/// <exception cref="AlertException">decode_error: the signed_certificate_timestamp has data.</exception>
		//= 6962-3.3.1-2 6962-3.3.1-3 9846-4.3-2
		private static byte[]? TimestampList(ClientHello hello, byte[]? list)
		{
			return hello.FindExtension(ExtensionType.SignedCertificateTimestamp) switch
			{
				null => null,
				[] => list,
				_ => throw AlertException.Decode("signed_certificate_timestamp of the ClientHello must be empty.")
			};
		}

		/// <summary>
		/// Selects the type the CertificateRequest asks for: the first of the client's client_certificate_type list that the server takes (RFC 7250, Section 4.2), or X.509 without the list.
		/// </summary>
		/// <remarks>
		/// When the server takes none of the client's types, it leaves client_certificate_type out, which means X.509 (RFC 7250, Section 4.2).
		/// </remarks>
		//= 7250-C3 7250-C4 7250-4.2-1 7250-4.2-2 7250-4.2-4 9846-4.5.1-15
		private void SelectClientCertificateType(ClientHello hello)
		{
			_context.PeerCertificateType = TlsCertificateType.X509;
			_clientCertificateTypeAnswered = false;
			if (!Settings.AcceptsPeerRawPublicKey || hello.FindExtension(ExtensionType.ClientCertificateType) is not { } offer)
			{
				return;
			}

			foreach (TlsCertificateType type in CertificateTypeExtension.ParseList(offer))
			{
				if (type is TlsCertificateType.X509 or TlsCertificateType.RawPublicKey && Array.IndexOf(Settings.PeerCertificateTypes, type) >= 0)
				{
					_context.PeerCertificateType = type;
					_clientCertificateTypeAnswered = true;
					return;
				}
			}
		}

		/// <summary>Answers the negotiated certificate type extensions in the 1.2 ServerHello or the 1.3 EncryptedExtensions.</summary>
		/// <remarks>
		/// <para>
		/// client_certificate_type goes only with a CertificateRequest (RFC 7250, Section 4.2).
		/// </para>
		/// <para>
		/// RFC 7250 does not cover resumption; the server still answers server_certificate_type there for a client that checks the type before any Certificate, as no answer means X.509.
		/// If no type has a credential, the server omits the extension and the resumption still proceeds.
		/// External PSK handshakes and their resumptions omit both extensions.
		/// </para>
		/// </remarks>
		//= 7250-C6 7250-4.2-1 7250-4.2-3 7250-4.2-4
		private void AddCertificateTypeAnswers(List<Extension> extensions)
		{
			if (_negotiatedServerCertificateType is { } serverType)
			{
				extensions.Add(new Extension(ExtensionType.ServerCertificateType, CertificateTypeExtension.Write(serverType)));
			}

			if (_clientCertificateTypeAnswered)
			{
				extensions.Add(new Extension(ExtensionType.ClientCertificateType, CertificateTypeExtension.Write(_context.PeerCertificateType)));
			}
		}

		/// <summary>
		/// Reads the client's credential without taking it (<see cref="HandshakeContext.ReadPeerCredential" />).
		/// The caller takes or disposes its key.
		/// </summary>
		public HandshakeContext.PeerCredential ReadClientCredential(List<byte[]> entries)
		{
			if (_context.PeerCertificateType is TlsCertificateType.X509 && !Settings.AcceptsPeerCertificate)
			{
				throw AlertException.UnsupportedCertificate("The client sent an X.509 certificate, and the server takes raw public keys alone.");
			}

			return _context.ReadPeerCredential(entries);
		}
	}
}
