using Tls.Engine;
using Tls.Protocol;

namespace Tls;

internal sealed partial class EngineCore
{
	/// <summary>The client's side of raw public keys (RFC 7250).</summary>
	private sealed partial class ClientHandshake
	{
		/// <summary>What client_certificate_type offers: the types whose credentials can sign, in the configured order; empty when X.509 alone is left.</summary>
		//= 7250-4.1-1 7250-4.1-2
		private TlsCertificateType[] OfferedClientCertificateTypes
		{
			get
			{
				if (!Settings.HasRawPublicKey)
				{
					return [];
				}

				TlsCertificateType[] types = Array.FindAll(Settings.LocalCertificateTypes ?? [TlsCertificateType.RawPublicKey, TlsCertificateType.X509], type => Array.Exists(Settings.CredentialsOf(type), CanSign));
				return types.Contains(TlsCertificateType.RawPublicKey) ? types : [];
			}
		}

		/// <summary>Whether <paramref name="credential" /> can sign, with a scheme that <see cref="ContextSettings.Signatures" /> allows, for a cipher suite that the client offers.</summary>
		/// <remarks>
		/// An SM2 or ML-DSA key signs nothing in 1.2, and the suites of RFC 8998 take SM2 alone.
		/// A server that chose the type of a credential that cannot sign would get an empty Certificate, even from a client whose credential of the other type can.
		/// </remarks>
		private bool CanSign(LocalCredential credential)
		{
			return Settings.CipherSuites.Any(suite => IsUsableClientSuite(suite, suite.Protocol) && Settings.Signatures.CanSign(credential.Key, suite.Protocol) && (!suite.IsShangMi || credential.FitsShangMi));
		}

		/// <summary>What to send if asked for a client certificate; X.509 unless negotiated otherwise (RFC 7250).</summary>
		private TlsCertificateType _clientCertificateType;

		/// <summary>Offers client_certificate_type and server_certificate_type (RFC 7250, Section 4.1).</summary>
		/// <remarks>
		/// Each extension is omitted unless the client supports raw public keys in that direction.
		/// By default raw public keys go ahead of X.509 in client_certificate_type, as whoever configures one means to use it.
		/// </remarks>
		//= 7250-C3 7250-4.1-1 7250-4.1-2 7250-4.1-3 7250-4.1-4 7925-4.3-1 9846-4.5.1-15
		private void AddCertificateTypes(List<Extension> extensions)
		{
			if (OfferedClientCertificateTypes is { Length: not 0 } types)
			{
				extensions.Add(new Extension(ExtensionType.ClientCertificateType, CertificateTypeExtension.WriteList(types)));
			}

			if (Settings.AcceptsPeerRawPublicKey)
			{
				extensions.Add(new Extension(ExtensionType.ServerCertificateType, CertificateTypeExtension.WriteList(Settings.AcceptedCertificateTypes)));
			}
		}

		/// <summary>Takes the type a server selected, which must be one the ClientHello listed (RFC 7250, Section 4.2).</summary>
		/// <remarks>
		/// A server may answer server_certificate_type in a resumption too.
		/// The answer is checked, but the session keeps its server credential type (<see cref="HandshakeContext.TakePeer" />).
		/// </remarks>
		//= 7250-C6 9846-4.5.1-15
		private void AcceptCertificateType(Extension extension, bool resumed)
		{
			TlsCertificateType type = (TlsCertificateType)CertificateTypeExtension.Parse(extension.Data);
			bool client = extension.Type is (ushort)ExtensionType.ClientCertificateType;
			ReadOnlySpan<TlsCertificateType> offered = client ? OfferedClientCertificateTypes : Settings.AcceptedCertificateTypes;
			if (!offered.Contains(type))
			{
				throw AlertException.UnsupportedCertificate($"The server selected the {(client ? "client" : "server")} certificate type {(byte)type}, which the client did not offer.");
			}

			if (client)
			{
				_clientCertificateType = type;
			}
			else if (!resumed)
			{
				_context.PeerCertificateType = type;
			}
		}

		/// <summary>
		/// Refuses an X.509 server Certificate when the client takes raw public keys alone; a server that leaves server_certificate_type unanswered sends one (RFC 7250, Section 4.2).
		/// Refuses a raw public key once the server rejected Encrypted Client Hello.
		/// </summary>
		/// <remarks>
		/// After an ECH rejection the certificate must be valid for the public name (RFC 9849, Section 6.1.7).
		/// A raw public key cannot authenticate that name, so it fails with certificate_unknown (RFC 9846, Section 6.2) before any callback sees the key.
		/// </remarks>
		//= 7250-C6 7925-6-3 9849-6.1.7-1
		private void CheckServerCertificateType()
		{
			if (_context.PeerCertificateType is TlsCertificateType.X509 && !Settings.AcceptsPeerCertificate)
			{
				throw AlertException.UnsupportedCertificate("The server sends an X.509 certificate, and the client takes raw public keys alone.");
			}

			if (_context.PeerCertificateType is TlsCertificateType.RawPublicKey && EchRejected)
			{
				throw new AlertException(TlsAlertDescription.CertificateUnknown, "The server rejected Encrypted Client Hello and sends a raw public key, which cannot authenticate it for the public name of the ECHConfig.")
				{
					IsAuthentication = true
				};
			}
		}

		private List<byte[]> ParseServerCertificate12(ReadOnlySpan<byte> body)
		{
			CheckServerCertificateType();
			if (_context.PeerCertificateType is TlsCertificateType.X509)
			{
				return CertificateMessage.Parse12(body);
			}

			// RFC 7250, Section 3: opaque ASN.1_subjectPublicKeyInfo<1..2^24-1>.
			List<byte[]> entries = CertificateTypeExtension.ParseRawPublicKey12(body);
			return entries.Count is 0 ? throw AlertException.Decode("The server sent an empty raw public key.") : entries;
		}
	}
}
