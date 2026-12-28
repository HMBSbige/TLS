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

		/// <summary>The type that this handshake's CertificateRequest asks for; null when it sends none.</summary>
		private TlsCertificateType? _requestedCertificateType;

		/// <summary>
		/// The types of the client's server_certificate_type list that the server may send and has a credential of, in the order of LocalCertificateTypes, or without it in the client's (RFC 7250, Sections 4.1 and 4.2).
		/// Without the list, X.509 alone, unless the server has only raw public keys.
		/// </summary>
		/// <remarks>
		/// A context without a raw public key offers X.509 even without a certificate, which NeedsConfiguration may then supply (<see cref="ContextSettings.RoutesByServerName" />).
		/// Unsupported types, including OpenPGP, are skipped.
		/// <paramref name="answered" /> receives whether the server answers server_certificate_type: it has a raw public key and the client sent the list.
		/// </remarks>
		//= 7250-C3 7250-C4 7925-4.3-1 9846-4.5.1-15
		private List<TlsCertificateType> OfferedServerCertificateTypes(ClientHello hello, out bool answered)
		{
			byte[]? offer = Settings.HasRawPublicKey ? hello.FindExtension(ExtensionType.ServerCertificateType) : null;
			answered = offer is not null;
			if (offer is null)
			{
				return Settings.HasCertificate || !Settings.HasRawPublicKey ? [TlsCertificateType.X509] : [];
			}

			ReadOnlySpan<TlsCertificateType> offered = CertificateTypeExtension.ParseList(offer);
			List<TlsCertificateType> types = [];
			foreach (TlsCertificateType type in Settings.LocalCertificateTypes ?? offered)
			{
				// The first occurrence sets the preference, even when a type appears more than once.
				if (offered.Contains(type) && Settings.CredentialsOf(type).Length is not 0 && !types.Contains(type))
				{
					types.Add(type);
				}
			}

			return types;
		}

		/// <summary>
		/// unsupported_certificate for a client whose server_certificate_type list matches nothing (RFC 7250, Section 4.2, outcome 2), and handshake_failure for a client that takes X.509 alone from a server without a certificate.
		/// </summary>
		//= 7250-C5 7925-6-3
		private static AlertException NoCommonServerCertificateType(ClientHello hello)
		{
			return hello.FindExtension(ExtensionType.ServerCertificateType) is not null
				? AlertException.UnsupportedCertificate("The client takes none of the server's certificate types.")
				: AlertException.HandshakeFailure("The client takes X.509 alone, and the server sends raw public keys alone.");
		}

		private readonly record struct RankedCredential(LocalCredential Credential, CertificateRank Rank)
		{
			/// <summary>Whether what the client says of issuers lets the credential go; a raw public key has none.</summary>
			//= draft-ietf-plants-merkle-tree-certs-09-8.2-1
			public bool IssuerAllowed => Credential is not LocalIdentity { RequiresAcceptableIssuer: true } || Rank.Signal is not IssuerSignal.None;
		}

		/// <summary><paramref name="Suite12" /> is, in 1.2, the first certificate suite in the context's order that the credential authenticates; null in 1.3.</summary>
		private readonly record struct ServerCredentialChoice(SigningCredential Signing, CertificateRank Rank, CipherSuiteInfo? Suite12);

		/// <summary>What the client says of the certificates that it takes.</summary>
		private CertificateCriteria CriteriaOf(ClientHello hello, Versions protocol)
		{
			IReadOnlyList<TrustAnchorId>? trustAnchorIds = GetRequestedTrustAnchorIds();
			return new CertificateCriteria(protocol, hello.Algorithms.ForCertificates, ClientCertificateAuthorities, trustAnchorIds, trustAnchorIds is null ? default : _session.TimeProvider.GetUtcNow());
		}

		/// <summary>
		/// Selects the first type of <paramref name="types" /> that has a credential able to authenticate this handshake, and the best credential of it (RFC 7250, Section 4.2).
		/// </summary>
		/// <remarks>
		/// A type whose credentials fail the client's signature schemes, server name or (in 1.2) suites falls through to the next, so the type answered is always that of the credential used.
		/// On failure, <paramref name="failure" /> holds the first type's error, or null for an empty list.
		/// </remarks>
		//= 7250-C3
		private ServerCredentialChoice? SelectServerCredential(ClientHello hello, List<TlsCertificateType> types, CertificateCriteria criteria, out AlertException? failure)
		{
			failure = null;
			foreach (TlsCertificateType type in types)
			{
				ServerCredentialChoice? choice = criteria.Protocol is Versions.V12
					? SelectServerCredential12(hello, type, criteria, out AlertException? typeFailure)
					: UsableServerCredentials13(hello, type, criteria, assumeRequested: null, limit: 1, out typeFailure) is [var best] ? best : null;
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
		private void AnswerServerCertificateTypeOfResumption(ClientHello hello, CertificateCriteria criteria)
		{
			List<TlsCertificateType> types = OfferedServerCertificateTypes(hello, out bool answered);
			_negotiatedServerCertificateType = answered ? SelectServerCredential(hello, types, criteria, out _)?.Signing.Credential.Type : null;
		}

		/// <summary>
		/// The server's credentials of <paramref name="type" /> that may serve the server name, best first by <see cref="CertificateRank" /> and then in the context's order; without AllowUnrecognizedServerName, only certificates that name it.
		/// For the list of available IDs, <paramref name="assumeRequested" /> simulates a request for all or none of the service's trust anchors.
		/// </summary>
		//= 5246-7.4.6-9 9846-4.3.4-1 9846-4.5.1.2-5 9846-4.5.1.2-9 9846-4.5.1.2-11
		//= draft-ietf-tls-trust-anchor-ids-08-5.3-4 draft-ietf-tls-trust-anchor-ids-08-5.4-1 draft-ietf-tls-trust-anchor-ids-08-10.2-C1
		//= draft-ietf-plants-merkle-tree-certs-09-6.4-1 draft-ietf-plants-merkle-tree-certs-09-8.1-3
		private List<RankedCredential> RankServerCredentials(TlsCertificateType type, CertificateCriteria criteria, bool? assumeRequested = null)
		{
			if (type is TlsCertificateType.RawPublicKey)
			{
				return [.. Settings.RawPublicKeys.Select(static key => new RankedCredential(key, CertificateRank.RawPublicKey))];
			}

			// trust_anchors chooses only among the certificates of the service that the client asks for, so that a client learns nothing of the others from it (draft-ietf-tls-trust-anchor-ids-08, Section 10.2).
			bool recognized = criteria.TrustAnchorIds is not null && _context.TargetHostName is not null && Array.Exists(Settings.Identities, NamesServerName);
			List<RankedCredential> ranked = [with(capacity: Settings.Identities.Length)];
			foreach (LocalIdentity identity in Settings.Identities)
			{
				bool named = NamesServerName(identity);
				if (!named && !Settings.AllowUnrecognizedServerName)
				{
					continue;
				}

				bool asked = criteria.TrustAnchorIds is { } ids && identity.TrustAnchor is { } anchor
					&& (recognized ? named : Settings.DefaultService.Contains(identity)) && (assumeRequested ?? anchor.Matches(ids));
				ranked.Add(new RankedCredential(identity, identity.Rank(criteria, asked) with { Unnamed = !named }));
			}

			// Unlike List.Sort, stable: the context's order breaks ties.
			return ranked.Count <= 1 ? ranked : [.. ranked.OrderBy(static candidate => candidate.Rank)];
		}

		private const string NoMatchingIssuer = "The client accepts no issuer of a certificate that requires an acceptable issuer.";

		/// <summary>What the alert messages call the credentials of <paramref name="type" /> that may go to the client, as they tell of no others.</summary>
		private static string NameOf(TlsCertificateType type)
		{
			return type is TlsCertificateType.RawPublicKey ? "raw public key of the server" : "certificate of the server for this client";
		}

		/// <summary>Why the server signs with none of its credentials of <paramref name="type" />, for the alert message: its own policy rules them all out, or else the client's list does.</summary>
		private string NoSignatureScheme(TlsCertificateType type, List<RankedCredential> credentials, Versions protocol)
		{
			string version = protocol is Versions.V12 ? "1.2" : "1.3";
			return credentials.Exists(candidate => Settings.Signatures.CanSign(candidate.Credential.Key, protocol))
				? $"The client accepts no signature scheme that a {NameOf(type)} signs (D)TLS {version} handshakes with."
				: $"No {NameOf(type)} makes a (D)TLS {version} handshake signature that LocalSignatureAlgorithms allows{(protocol is Versions.V13 ? "; an RSA key needs RSASSA-PSS" : "")}.";
		}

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
		//= 6066-3-9 6066-3-10 draft-ietf-tls-trust-anchor-ids-08-5.5-1
		private SigningCredential UseServerCredential(ClientHello hello, ServerCredentialChoice choice, CertificateCriteria criteria, bool typeAnswered)
		{
			LocalIdentity? identity = choice.Signing.Credential as LocalIdentity;
			_negotiatedServerCertificateType = typeAnswered ? choice.Signing.Credential.Type : null;
			if (identity is not null && !choice.Rank.Unnamed && _context.TargetHostName is not null && (!Settings.AllowUnrecognizedServerName || Settings.Identities.Length > 1))
			{
				_serverNameUsed = true;
			}

			// Read the two attachments together: the application can replace them during the handshake.
			IdentityAttachments attachments = identity?.Attachments ?? IdentityAttachments.None;
			// A chain outside the requested service, which goes out for another reason, says that it matches too.
			_leaf = new LeafExtensions(StapledOcspResponse(hello, attachments.OcspResponse), TimestampList(hello, attachments.TimestampList), identity?.TrustAnchor?.Matches(criteria.TrustAnchorIds) is true);
			if (Settings.ClientCertificateRequested && SelectClientCertificateType(hello) is { } type)
			{
				_requestedCertificateType = _context.PeerCertificateType = type;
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

		/// <summary>The type to ask the client for: the first that the server accepts and the client offers, which is X.509 alone without its list; null to ask for none.</summary>
		/// <remarks>
		/// Without its list a client may have no credential at all, as it must then leave the list out (RFC 7250, Section 4.1), so a server that only requests a raw public key goes on without one.
		/// </remarks>
		/// <exception cref="AlertException">unsupported_certificate: the client's list has none of the server's types (RFC 7250, Section 4.2, outcome 2), or it sent none to a server that requires a raw public key.</exception>
		//= 7250-C3 7250-C4 7250-C5 7250-4.2-1 7250-4.2-2 7250-4.2-4 9846-4.5.1-15
		private TlsCertificateType? SelectClientCertificateType(ClientHello hello)
		{
			// A server that accepts X.509 alone does not support the extension (outcome 1).
			byte[]? offer = Settings.AcceptsPeerRawPublicKey ? hello.FindExtension(ExtensionType.ClientCertificateType) : null;
			ReadOnlySpan<TlsCertificateType> offered = offer is null ? [TlsCertificateType.X509] : CertificateTypeExtension.ParseList(offer);
			foreach (TlsCertificateType type in Settings.AcceptedCertificateTypes)
			{
				if (offered.Contains(type))
				{
					return type;
				}
			}

			return offer is null && !Settings.ClientCertificateRequired ? null : throw AlertException.UnsupportedCertificate("The client has none of the certificate types that the server accepts.");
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
		private void AddCertificateTypeAnswers(ClientHello hello, List<Extension> extensions)
		{
			if (_negotiatedServerCertificateType is { } serverType)
			{
				extensions.Add(new Extension(ExtensionType.ServerCertificateType, CertificateTypeExtension.Write(serverType)));
			}

			if (_requestedCertificateType is { } clientType && Settings.AcceptsPeerRawPublicKey && hello.FindExtension(ExtensionType.ClientCertificateType) is not null)
			{
				extensions.Add(new Extension(ExtensionType.ClientCertificateType, CertificateTypeExtension.Write(clientType)));
			}
		}
	}
}
