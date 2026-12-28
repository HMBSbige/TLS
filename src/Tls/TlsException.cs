using CryptoBase.X509;
using Tls.Crypto;
using Tls.Protocol;

namespace Tls;

/// <summary>A TLS or DTLS protocol failure.
/// Authentication failures throw AuthenticationException instead.</summary>
public sealed class TlsException(TlsError error, TlsAlertDescription? alert = null, string? message = null, Exception? innerException = null) : IOException(message ?? $"TLS or DTLS error: {error}.", innerException)
{
	/// <summary>Why the connection ended, which tells how to read <see cref="Alert" />.</summary>
	public TlsError Error { get; } = error;

	/// <summary>
	/// The fatal alert this side sent, or with TlsError.AlertReceived the one the peer sent; null when no alert went out, such as after this side's close_notify (RFC 9846, Section 6.1) or on a timeout.
	/// </summary>
	/// <remarks>
	/// A sent alert was queued, not necessarily delivered.
	/// DtlsTransport, TlsStream and TlsPipe send it without another call of the application, best effort and unless a send to the transport failed before; the failure may reach the caller before the alert reaches the transport.
	/// A caller driving the engine sends it with DrainPendingOutput.
	/// </remarks>
	public TlsAlertDescription? Alert { get; } = alert;

	/// <summary>
	/// With TlsError.EncryptedClientHelloRejected: the server's retry_configs ECHConfigList (RFC 9849, Section 6.1.6), to use as <see cref="TlsClientOptionsBase.EncryptedClientHelloConfigList" /> on a new connection to the same server.
	/// Empty when no retry config has a supported version, when the server negotiated TLS 1.2 or DTLS 1.2, and for other errors.
	/// In the first two cases the client may reconnect without ECH.
	/// </summary>
	/// <remarks>
	/// <para>
	/// RFC 9849, Section 6.1.6: retry once with these configs, use them for that retry only, as they could track the client, and take no further retry configs from that retry.
	/// </para>
	/// <para>
	/// A non-empty list may still hold no config this client can use (unsupported KEM, cipher suites or mandatory extensions).
	/// Without a usable config, the client sends the server name in the clear and includes GREASE ECH if enabled.
	/// Creating the configuration throws ArgumentException if <see cref="TlsClientOptionsBase.EncryptedClientHelloRequired" /> is set.
	/// </para>
	/// </remarks>
	//= 9849-6.1.6-7 9849-6.1.6-8 9849-6.1.6-9
	public ReadOnlyMemory<byte> EncryptedClientHelloRetryConfigList { get; init; }

	/// <summary>Client: the trust anchors that a retry may ask for, by the server's preference, as the content of trust_anchors; null for none.</summary>
	/// <remarks>Bytes, as an application may keep the exception, and a server chooses the list, whose IDs take many times the memory.</remarks>
	internal byte[]? RetryTrustAnchors { get; set; }

	/// <summary>
	/// Client: chooses the trust anchor to ask for on one new connection to the same server, as RetryTrustAnchorId of the engine options (draft-ietf-tls-trust-anchor-ids-08, Section 5.6): the first, by the server's preference, that the server has a certificate of and <paramref name="trusted" /> names.
	/// </summary>
	/// <remarks>
	/// <para>
	/// Only a client that sends trust_anchors, if only an empty one, learns what the server has.
	/// A refused certificate, such as one that does not decode or that the validator does not trust, throws an AuthenticationException, whose InnerException is the TlsException.
	/// A transport that ends without an alert throws another IOException, which has nothing to choose from.
	/// </para>
	/// <para>
	/// The trust anchor that the refused certificate chains to is left out, and for a landmark-relative Merkle Tree certificate every landmark of its CA, so that the retry gets another certificate.
	/// Only the ID of <see cref="CertificateValidationResult.TrustAnchor" /> in the validator's result tells which trust anchor that is.
	/// That of a <see cref="PlatformCertificateValidator" /> has none for most CAs, so the retry may then ask for the same trust anchor and fail in the same way.
	/// </para>
	/// <para>
	/// The retry tells the server, and without Encrypted Client Hello the network, that this client trusts the CA, and with the ID of a landmark how recent its landmarks are.
	/// The server is not authenticated and chooses its list, so it can probe for both: leave out of <paramref name="trusted" /> the CAs that must stay unknown (Section 10.1).
	/// The ID of a Merkle Tree CA, in place of those of its landmark groups, keeps the landmarks unknown.
	/// The certificate of the new connection goes through the same validation.
	/// </para>
	/// </remarks>
	/// <param name="trusted">The IDs of the CAs, and of the landmark groups of Merkle Tree CAs, that this client trusts and lets the server know of, such as those of <see cref="ICertificateValidator.GetTrustAnchorIds" />.</param>
	/// <returns>
	/// Null when the server has no certificate of any of them but one like that which this client just refused, as the remarks describe, or the only one that the connection asked for; for a failure after the server's certificate came other than its refusal; for a connection that was itself such a retry; and on a server.
	/// </returns>
	/// <exception cref="ArgumentNullException"><paramref name="trusted" /> is null.</exception>
	/// <exception cref="ArgumentException"><paramref name="trusted" /> holds null.</exception>
	//= draft-ietf-tls-trust-anchor-ids-08-5.2-12 draft-ietf-tls-trust-anchor-ids-08-5.6-3 draft-ietf-tls-trust-anchor-ids-08-5.6-C2
	//= draft-ietf-tls-trust-anchor-ids-08-5.6-C4 draft-ietf-tls-trust-anchor-ids-08-6-3 draft-ietf-tls-trust-anchor-ids-08-10.1-3
	public TrustAnchorId? SelectRetryTrustAnchorId(IReadOnlyList<TrustAnchorId> trusted)
	{
		ArgumentNullException.ThrowIfNull(trusted);
		if (trusted.Any(static id => id is null))
		{
			throw new ArgumentException("The trust anchor IDs hold null.", nameof(trusted));
		}

		if (RetryTrustAnchors is not { } offered || trusted is [])
		{
			return null;
		}

		TrustAnchorIdPattern[] patterns = [.. trusted.SelectMany(MerkleTreeCertificates.TrustAnchorsNamedBy)];
		return ExtensionCodec.ParseTrustAnchorIds(offered, allowEmpty: true).FirstOrDefault(id => Array.Exists(patterns, pattern => pattern.Contains(id)));
	}

	/// <summary>The same failure without <see cref="Alert" />, for a session whose alert did not go out.</summary>
	internal TlsException WithoutAlert()
	{
		return new TlsException(Error, message: Message, innerException: InnerException) { EncryptedClientHelloRetryConfigList = EncryptedClientHelloRetryConfigList, RetryTrustAnchors = RetryTrustAnchors };
	}
}
