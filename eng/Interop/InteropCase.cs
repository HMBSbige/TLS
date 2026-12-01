using System.Net.Security;
using Tls;

namespace Interop;

internal enum WireProtocol
{
	Tls12,
	Tls13,
	Dtls12,
	Dtls13
}

internal enum LibrarySide
{
	Client,
	Server
}

internal enum Feature
{
	Handshake,
	Suite,
	Group,
	Signature,
	HelloRetryRequest,
	Alpn,
	Sni,
	TicketResumption,
	SessionIdResumption,
	MutualAuthentication,
	ExtendedMainSecret,
	BulkData,
	LibraryCloses,
	PeerCloses,
	KeyUpdate,
	Cookie,
	PacketLoss,
	RecordSizeLimit,
	MaxFragmentLength,
	CertificateCompression,
	Ech,
	Psk,
	OcspStapling
}

internal enum CredentialKind
{
	EcdsaP256,
	EcdsaP384,
	Rsa,
	Ed25519,
	Ed448,

	/// <summary>ECDSA P-256 leaf with a large compressible private extension, for certificate compression.</summary>
	Large
}

internal sealed record InteropCase(WireProtocol Protocol, LibrarySide Side, Feature Feature, string? Parameter = null)
{
	public string Id => $"{ProtocolName}/lib-{(Side is LibrarySide.Client ? "client" : "server")}/{FeatureName}{(Parameter is null ? "" : "/" + Parameter)}";

	public string ProtocolName => Protocol switch
	{
		WireProtocol.Tls12 => "tls12",
		WireProtocol.Tls13 => "tls13",
		WireProtocol.Dtls12 => "dtls12",
		WireProtocol.Dtls13 => "dtls13"
	};

	public string FeatureName => Feature switch
	{
		Feature.Handshake => "handshake",
		Feature.Suite => "suite",
		Feature.Group => "group",
		Feature.Signature => "signature",
		Feature.HelloRetryRequest => "hello-retry-request",
		Feature.Alpn => "alpn",
		Feature.Sni => "sni",
		Feature.TicketResumption => "resumption-ticket",
		Feature.SessionIdResumption => "resumption-session-id",
		Feature.MutualAuthentication => "mutual-auth",
		Feature.ExtendedMainSecret => "extended-master-secret",
		Feature.BulkData => "bulk-data",
		Feature.LibraryCloses => "close-by-library",
		Feature.PeerCloses => "close-by-peer",
		Feature.KeyUpdate => "key-update",
		Feature.Cookie => "cookie",
		Feature.PacketLoss => "packet-loss",
		Feature.RecordSizeLimit => "record-size-limit",
		Feature.MaxFragmentLength => "max-fragment-length",
		Feature.CertificateCompression => "certificate-compression",
		Feature.Ech => "ech",
		Feature.Psk => "psk",
		Feature.OcspStapling => "ocsp-stapling"
	};

	public bool IsDatagram => Protocol is WireProtocol.Dtls12 or WireProtocol.Dtls13;

	public bool Is13 => Protocol is WireProtocol.Tls13 or WireProtocol.Dtls13;

	public TlsCipherSuite? Suite => this is { Feature: Feature.Suite, Parameter: { } name } ? Enum.Parse<TlsCipherSuite>(name) : null;

	public TlsKeyExchangeGroup? Group => this is { Feature: Feature.Group, Parameter: { } name } ? Enum.Parse<TlsKeyExchangeGroup>(name) : null;

	public TlsSignatureScheme? Scheme => this is { Feature: Feature.Signature, Parameter: { } name } ? Enum.Parse<TlsSignatureScheme>(name) : null;

	public TlsCertificateCompressionAlgorithm? Compression => this is { Feature: Feature.CertificateCompression, Parameter: { } name } ? Enum.Parse<TlsCertificateCompressionAlgorithm>(name) : null;

	/// <summary>The number of connections: two in the resumption cases, whose second must resume the first.</summary>
	public int Connections => Feature is Feature.TicketResumption or Feature.SessionIdResumption ? 2 : 1;

	public CredentialKind ServerCredential => this switch
	{
		{ Suite: { } suite } when suite.ToString().Contains("_RSA_", StringComparison.Ordinal) => CredentialKind.Rsa,
		{ Scheme: TlsSignatureScheme.RsaPssRsaeSha256 or TlsSignatureScheme.RsaPkcs1Sha256 } => CredentialKind.Rsa,
		// In 1.2, supported_groups also limits the curves of ECDSA certificates (RFC 8422, Section 5.3), so a case that offers one group needs an RSA key.
		{ Group: not null, Is13: false } => CredentialKind.Rsa,
		{ Scheme: TlsSignatureScheme.EcdsaSecp384r1Sha384 } => CredentialKind.EcdsaP384,
		{ Scheme: TlsSignatureScheme.Ed25519 } => CredentialKind.Ed25519,
		{ Scheme: TlsSignatureScheme.Ed448 } => CredentialKind.Ed448,
		{ Feature: Feature.CertificateCompression } => CredentialKind.Large,
		{ Feature: Feature.OcspStapling } => Credentials.StapledKind,
		_ => CredentialKind.EcdsaP256
	};

	/// <summary>
	/// The scheme that a 1.2 peer lists beside the case's scheme, or null when none is needed.
	/// In 1.2 the list must also cover the signatures of the server's chain (RFC 5246, Section 7.4.2), which the root makes with ecdsa_secp384r1_sha384 for the P-384 leaf and ecdsa_secp256r1_sha256 for the others.
	/// </summary>
	public TlsSignatureScheme? ChainScheme12 => this switch
	{
		{ Is13: true } or { Scheme: null or TlsSignatureScheme.EcdsaSecp256r1Sha256 or TlsSignatureScheme.EcdsaSecp384r1Sha384 } => null,
		_ => TlsSignatureScheme.EcdsaSecp256r1Sha256
	};

	public CredentialKind ClientCredential => Parameter is "rsa" ? CredentialKind.Rsa : CredentialKind.EcdsaP256;

	/// <summary>Whether the server staples a revoked status, which the library's client must refuse.</summary>
	public bool StaplesRevocation => this is { Feature: Feature.OcspStapling, Parameter: "revoked" };
}
