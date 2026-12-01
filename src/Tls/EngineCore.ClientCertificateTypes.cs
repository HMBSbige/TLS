using Tls.Crypto;
using Tls.Engine;
using Tls.Protocol;

namespace Tls;

internal sealed partial class EngineCore
{
	/// <summary>The client's side of raw public keys (RFC 7250).</summary>
	private sealed partial class ClientHandshake
	{
		/// <summary>Empty when the ClientHello leaves client_certificate_type out.</summary>
		private TlsCertificateType[] _offeredClientCertificateTypes = [];

		private readonly record struct ClientCredential(CertificateKey Key, byte[][] Entries, SignatureScheme Scheme, LocalIdentity? Identity, LocalRawPublicKey? RawPublicKey);

		/// <summary>Offers client_certificate_type and server_certificate_type (RFC 7250, Section 4.1).</summary>
		/// <remarks>
		/// Each extension is omitted unless the client supports raw public keys in that direction.
		/// Configured raw public keys go ahead of X.509 in client_certificate_type, as whoever configures one means to use it.
		/// </remarks>
		//= 7250-C3 7250-4.1-1 7250-4.1-2 7250-4.1-3 7250-4.1-4 7925-4.3-1 9846-4.5.1-15
		private void AddCertificateTypes(List<Extension> extensions)
		{
			if (Settings.HasRawPublicKey)
			{
				_offeredClientCertificateTypes = Settings.HasCertificate ? [TlsCertificateType.RawPublicKey, TlsCertificateType.X509] : [TlsCertificateType.RawPublicKey];
				extensions.Add(new Extension(ExtensionType.ClientCertificateType, CertificateTypeExtension.WriteList(_offeredClientCertificateTypes)));
			}

			if (Settings.AcceptsPeerRawPublicKey)
			{
				extensions.Add(new Extension(ExtensionType.ServerCertificateType, CertificateTypeExtension.WriteList(Settings.PeerCertificateTypes)));
			}
		}

		/// <summary>Takes the type a server selected, which must be one the ClientHello listed (RFC 7250, Section 4.2).</summary>
		/// <remarks>
		/// A server may answer server_certificate_type in a resumption too.
		/// The answer is checked, but the session keeps its server credential type (<see cref="HandshakeContext.RestorePeerCredential" />).
		/// </remarks>
		//= 7250-C6 9846-4.5.1-15
		private void AcceptCertificateType(Extension extension, bool resumed)
		{
			TlsCertificateType type = (TlsCertificateType)CertificateTypeExtension.Parse(extension.Data);
			bool client = extension.Type is (ushort)ExtensionType.ClientCertificateType;
			if (Array.IndexOf(client ? _offeredClientCertificateTypes : Settings.PeerCertificateTypes, type) < 0)
			{
				throw AlertException.UnsupportedCertificate($"The server selected the {(client ? "client" : "server")} certificate type {(byte)type}, which the client did not offer.");
			}

			if (client)
			{
				_context.LocalCertificateType = type;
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

		/// <summary>The first raw public key that answers a CertificateRequest, or null to send none.</summary>
		/// <remarks>
		/// The key must support an offered signature scheme and, in 1.2, match a requested certificate type (RFC 5246, Section 7.4.4 and RFC 8422, Section 3).
		/// Certificate authorities do not apply, as a raw public key has no issuer.
		/// </remarks>
		//= 5246-7.4.4-3 8422-3-1 8422-3.1-1 8422-5.6-1 9846-4.5.1-14 9847-D9 9963-3-5 10015-2-5
		private ClientCredential? SelectRawPublicKey(CertificateRequestMessage request)
		{
			foreach (LocalRawPublicKey rawPublicKey in Settings.RawPublicKeys)
			{
				if (FitsCertificateTypes(request, rawPublicKey.Key) && SelectScheme(request, rawPublicKey.Key) is { } scheme)
				{
					return new ClientCredential(rawPublicKey.Key, [rawPublicKey.SubjectPublicKeyInfo], scheme, null, rawPublicKey);
				}
			}

			return null;
		}

		/// <summary>rsa_sign for RSA, ecdsa_sign for ECDSA and EdDSA (RFC 5246, Section 7.4.4; RFC 8422, Section 3).</summary>
		private static bool FitsCertificateTypes(CertificateRequestMessage request, CertificateKey key)
		{
			return request.CertificateTypes?.Contains(key.IsRsa ? CertificateRequestMessage.RsaSign : CertificateRequestMessage.EcdsaSign) is not false;
		}

		/// <remarks>
		/// RFC 7250, Section 3 defines a nonempty SubjectPublicKeyInfo vector.
		/// A client without a usable key sends a zero-length vector, which <see cref="CertificateTypeExtension.ParseRawPublicKey12" /> treats as an absent credential.
		/// </remarks>
		private byte[] EncodeCertificate12(ClientCredential? credential)
		{
			return _context.LocalCertificateType is TlsCertificateType.RawPublicKey
				? CertificateTypeExtension.EncodeRawPublicKey12(credential is { Entries: [var subjectPublicKeyInfo] } ? subjectPublicKeyInfo : [])
				: CertificateMessage.Encode12(credential?.Entries ?? []);
		}
	}
}
