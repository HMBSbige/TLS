using System.Net.Security;
using Tls;

namespace Interop;

internal static class Matrix
{
	public static IReadOnlyList<TlsCipherSuite> Suites13 { get; } =
	[
		TlsCipherSuite.TLS_AES_128_GCM_SHA256,
		TlsCipherSuite.TLS_AES_256_GCM_SHA384,
		TlsCipherSuite.TLS_CHACHA20_POLY1305_SHA256,
		TlsCipherSuite.TLS_AES_128_CCM_SHA256,
		TlsCipherSuite.TLS_AES_128_CCM_8_SHA256
	];

	private static readonly TlsCipherSuite[] Suites12 =
	[
		TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
		TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
		TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
		TlsCipherSuite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		TlsCipherSuite.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
		TlsCipherSuite.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
		TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_CCM,
		TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_CCM,
		TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8,
		TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8
	];

	private static readonly TlsKeyExchangeGroup[] ClassicGroups =
	[
		TlsKeyExchangeGroup.X25519,
		TlsKeyExchangeGroup.Secp256r1,
		TlsKeyExchangeGroup.Secp384r1,
		TlsKeyExchangeGroup.Secp521r1,
		TlsKeyExchangeGroup.X448
	];

	private static readonly TlsKeyExchangeGroup[] KemGroups =
	[
		TlsKeyExchangeGroup.X25519MLKEM768,
		TlsKeyExchangeGroup.SecP256r1MLKEM768,
		TlsKeyExchangeGroup.SecP384r1MLKEM1024,
		TlsKeyExchangeGroup.MLKEM512,
		TlsKeyExchangeGroup.MLKEM768,
		TlsKeyExchangeGroup.MLKEM1024
	];

	private static readonly TlsSignatureScheme[] Schemes =
	[
		TlsSignatureScheme.RsaPssRsaeSha256,
		TlsSignatureScheme.EcdsaSecp256r1Sha256,
		TlsSignatureScheme.EcdsaSecp384r1Sha384,
		TlsSignatureScheme.Ed25519,
		TlsSignatureScheme.Ed448
	];

	private static readonly TlsSignatureScheme[] Schemes13 =
	[
		.. Schemes,
		TlsSignatureScheme.MLDsa44,
		TlsSignatureScheme.MLDsa65,
		TlsSignatureScheme.MLDsa87
	];

	private static readonly TlsSignatureScheme[] Schemes12 = [.. Schemes, TlsSignatureScheme.RsaPkcs1Sha256];

	public static IReadOnlyList<InteropCase> All { get; } = Build();

	public static IReadOnlySet<TlsCipherSuite> Suites { get; } = new HashSet<TlsCipherSuite>([.. Suites13, .. Suites12]);

	private static List<InteropCase> Build()
	{
		List<InteropCase> cases = [];
		foreach (WireProtocol protocol in Enum.GetValues<WireProtocol>())
		{
			bool is13 = protocol is WireProtocol.Tls13 or WireProtocol.Dtls13;
			bool datagram = protocol is WireProtocol.Dtls12 or WireProtocol.Dtls13;
			foreach (LibrarySide side in Enum.GetValues<LibrarySide>())
			{
				void Add(Feature feature, string? parameter = null)
				{
					cases.Add(new InteropCase(protocol, side, feature, parameter));
				}

				Add(Feature.Handshake);
				if (is13)
				{
					Add(Feature.Handshake, InteropCase.MLDsaChain);
					if (side is LibrarySide.Client)
					{
						Add(Feature.Handshake, InteropCase.CrossSigned);
						Add(Feature.Handshake, InteropCase.CrossSignedStrict);
					}
				}

				foreach (TlsCipherSuite suite in is13 ? Suites13 : Suites12)
				{
					Add(Feature.Suite, suite.ToString());
				}

				foreach (TlsKeyExchangeGroup group in is13 ? [.. ClassicGroups, .. KemGroups] : ClassicGroups)
				{
					Add(Feature.Group, group.ToString());
				}

				foreach (TlsSignatureScheme scheme in is13 ? Schemes13 : Schemes12)
				{
					Add(Feature.Signature, scheme.ToString());
				}

				if (is13)
				{
					Add(Feature.HelloRetryRequest, nameof(TlsKeyExchangeGroup.Secp256r1));
					Add(Feature.HelloRetryRequest, nameof(TlsKeyExchangeGroup.MLKEM1024));
				}

				Add(Feature.Alpn);
				Add(Feature.Sni);
				Add(Feature.TicketResumption);
				if (is13)
				{
					Add(Feature.TicketResumption, "mldsa87");
					Add(Feature.TicketResumption, InteropCase.MLDsaChain);
				}
				else
				{
					Add(Feature.SessionIdResumption);
					Add(Feature.ExtendedMainSecret);
				}

				Add(Feature.MutualAuthentication, "ecdsa");
				Add(Feature.MutualAuthentication, "rsa");
				if (is13)
				{
					Add(Feature.MutualAuthentication, "mldsa87");
					Add(Feature.MutualAuthentication, InteropCase.MLDsaChain);
					Add(Feature.PostHandshakeAuthentication, "mldsa87");
					Add(Feature.PostHandshakeAuthentication, InteropCase.MLDsaChain);
				}

				Add(Feature.BulkData);
				Add(Feature.LibraryCloses);
				Add(Feature.PeerCloses);
				if (is13)
				{
					Add(Feature.KeyUpdate, "requested");
					Add(Feature.KeyUpdate, "not-requested");
					Add(Feature.KeyUpdate, "by-library");
				}

				if (datagram)
				{
					Add(Feature.Cookie);
					Add(Feature.PacketLoss);
				}

				Add(Feature.RecordSizeLimit);
				if (is13)
				{
					foreach (TlsCertificateCompressionAlgorithm algorithm in Enum.GetValues<TlsCertificateCompressionAlgorithm>())
					{
						Add(Feature.CertificateCompression, algorithm.ToString());
					}

					Add(Feature.Ech);
					foreach (TrustAnchorPath path in Enum.GetValues<TrustAnchorPath>())
					{
						string name = path.ToString().ToLowerInvariant();
						Add(Feature.TrustAnchors, name);
						Add(Feature.TrustAnchors, "mutual-" + name);
					}
				}

				Add(Feature.Psk);
				Add(Feature.OcspStapling, "good");
				// Only a client refuses a revoked status; a server staples whatever response it is given.
				if (side is LibrarySide.Client)
				{
					Add(Feature.OcspStapling, "revoked");
				}
			}
		}

		return cases;
	}
}
