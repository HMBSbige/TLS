using CryptoBase.X509;
using System.Net.Security;

namespace Tls;

/// <summary>What a connection's handshake negotiated and authenticated: an immutable snapshot that <see cref="TlsConnectionInfo" /> and <see cref="DtlsConnectionInfo" /> share.</summary>
/// <remarks>
/// <para>
/// A transport publishes one once its handshake completes.
/// It publishes a new instance whenever what it holds changes: after a post-handshake client authentication, on either side and even if the client answers with no certificate, and in DTLS when the connection ID that this end writes changes.
/// An instance never changes, and stays valid after the connection is disposed or failed.
/// Unlike properties that read the engine under the connection's lock, it gives a consistent view that no concurrent call, failure or disposal changes, and code running under that lock may read it.
/// </para>
/// <para>
/// The memory and lists it exposes are the engine's own, and the engine never writes them again.
/// A later change uses new ones.
/// </para>
/// </remarks>
public closed class TlsConnectionInfoBase
{
	private protected TlsConnectionInfoBase(EngineCore core)
	{
		Version = core.ConnectionInfoVersion;
		CipherSuite = core.NegotiatedCipherSuite;
		KeyExchangeGroup = core.NegotiatedKeyExchangeGroup;
		ApplicationProtocol = core.NegotiatedApplicationProtocol;
		ServerName = core.TargetHostName;
		IsResumed = core.IsResumed;
		IsEncryptedClientHelloAccepted = core.IsEncryptedClientHelloAccepted;
		UsesExtendedMainSecret = core.UsesExtendedMainSecret;
		MaxFragmentLength = core.NegotiatedMaxFragmentLength;
		RemoteRecordSizeLimit = core.RemoteRecordSizeLimit;
		RemoteCertificates = core.GetRemoteCertificates();
		RemoteRawPublicKey = core.GetRemoteRawPublicKey();
		RemoteSignatureScheme = core.RemoteSignatureScheme;
		LocalCertificate = core.LocalCertificate;
		LocalRawPublicKey = core.LocalRawPublicKey;
		LocalSignatureScheme = core.LocalSignatureScheme;
		PskIdentity = core.PskIdentity;
		ClientHello = core.ClientHelloBody;
		ClientHelloOuter = core.ClientHelloOuterBody;
		AcceptableIssuers = core.GetAcceptableIssuers();
	}

	/// <summary>The <see cref="EngineCore.ConnectionInfoVersion" /> this was taken at.</summary>
	internal int Version { get; }

	/// <inheritdoc cref="TlsEngineBase.NegotiatedCipherSuite" />
	public TlsCipherSuite CipherSuite { get; }

	/// <inheritdoc cref="TlsEngineBase.NegotiatedKeyExchangeGroup" />
	public TlsKeyExchangeGroup? KeyExchangeGroup { get; }

	/// <inheritdoc cref="TlsEngineBase.NegotiatedApplicationProtocol" />
	public SslApplicationProtocol ApplicationProtocol { get; }

	/// <summary>
	/// Client: the target from <see cref="TlsEngineOptions.TargetHostName" /> or the configuration's TargetHost, either a DNS name in lowercase A-labels, which it sent as SNI, or an IP address, which it did not.
	/// Server: the SNI received, in lowercase; null without one.
	/// </summary>
	/// <remarks>A server that authenticates with a raw public key, which names nobody, checks the name itself (RFC 9846, Appendix F.9).</remarks>
	public string? ServerName { get; }

	/// <inheritdoc cref="TlsEngineBase.IsResumed" />
	public bool IsResumed { get; }

	/// <summary>Whether the handshake used the ClientHelloInner of Encrypted Client Hello (RFC 9849).</summary>
	public bool IsEncryptedClientHelloAccepted { get; }

	/// <inheritdoc cref="TlsEngineBase.UsesExtendedMainSecret" />
	//= 9846-E-6
	public bool UsesExtendedMainSecret { get; }

	/// <summary>
	/// The max_fragment_length negotiated (RFC 6066, Section 4), which bounds the records of both sides; null when none was.
	/// A client that asked for it learns here whether the server took it.
	/// </summary>
	public int? MaxFragmentLength { get; }

	/// <inheritdoc cref="TlsEngineBase.RemoteRecordSizeLimit" />
	public int? RemoteRecordSizeLimit { get; }

	/// <summary>The peer's leaf certificate, or null when it sent a raw public key or none.</summary>
	public Certificate? RemoteCertificate => RemoteCertificates?[0];

	/// <inheritdoc cref="TlsEngineBase.GetRemoteCertificates" />
	public IReadOnlyList<Certificate>? RemoteCertificates { get; }

	/// <inheritdoc cref="TlsEngineBase.GetRemoteRawPublicKey" />
	public SubjectPublicKeyInfo? RemoteRawPublicKey { get; }

	/// <inheritdoc cref="TlsEngineBase.RemoteSignatureScheme" />
	public TlsSignatureScheme? RemoteSignatureScheme { get; }

	/// <inheritdoc cref="TlsEngineBase.LocalCertificate" />
	public Certificate? LocalCertificate { get; }

	/// <inheritdoc cref="TlsEngineBase.LocalRawPublicKey" />
	public SubjectPublicKeyInfo? LocalRawPublicKey { get; }

	/// <inheritdoc cref="TlsEngineBase.LocalSignatureScheme" />
	public TlsSignatureScheme? LocalSignatureScheme { get; }

	/// <summary>
	/// Server: the identity of the external PSK that authenticated the handshake.
	/// Empty when none did, as after the fallback from identities that the PskKeyResolver does not know.
	/// Client: the configured identity, whether or not the server took the PSK.
	/// </summary>
	public ReadOnlyMemory<byte> PskIdentity { get; }

	/// <summary>
	/// Server: the last ClientHello received, from legacy_version through its extensions, for example to fingerprint the client.
	/// It is the ClientHelloInner when the server accepted Encrypted Client Hello.
	/// Otherwise it is the ClientHello as received, after a HelloRetryRequest or HelloVerifyRequest the one that answered it.
	/// Empty on a client.
	/// </summary>
	/// <remarks>A ServerConfigurationSelector gets the same bytes in <see cref="TlsClientHelloInfo.ClientHelloBytes" />.</remarks>
	public ReadOnlyMemory<byte> ClientHello { get; }

	/// <summary>
	/// Server: the ClientHelloOuter as the client sent it, when the server accepted Encrypted Client Hello (RFC 9849).
	/// <see cref="ClientHello" /> gives the ClientHelloInner.
	/// Empty otherwise, and on a client.
	/// </summary>
	public ReadOnlyMemory<byte> ClientHelloOuter { get; }

	/// <summary>
	/// The distinguished names of the CAs that the peer accepts; null when it listed none.
	/// Client: those of the server's latest CertificateRequest, in the handshake or, in (D)TLS 1.3, after it.
	/// The client answers post-handshake requests automatically with a suitable credential or an empty Certificate.
	/// Server: those of the ClientHello's certificate_authorities.
	/// </summary>
	//= 9846-4.3.4-1 9846-4.5.1.2-5
	public IReadOnlyList<ReadOnlyMemory<byte>>? AcceptableIssuers { get; }
}
