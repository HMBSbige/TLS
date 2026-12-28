using CryptoBase.X509;

namespace Tls;

/// <summary>Options of one TLS engine.</summary>
public sealed class TlsEngineOptions
{
	/// <summary>The clock of certificate validation and of the handshake's timestamps; <see cref="TimeProvider.System" /> by default.</summary>
	/// <remarks>
	/// The engine reads <see cref="TimeProvider.TimestampFrequency" /> once, when it is created, and throws <see cref="ArgumentException" /> when it is not positive.
	/// Clock exceptions propagate unchanged.
	/// If the call changes session state, as <see cref="TlsEngine.Handshake" /> and <see cref="TlsEngine.Read" /> do, the engine fails the session and queues internal_error when it can send an alert.
	/// </remarks>
	public TimeProvider TimeProvider { get; set; } = TimeProvider.System;

	/// <summary>
	/// The longest handshake message body accepted, in bytes, from 1024 to 16777215; 64 KiB by default.
	/// It bounds the memory a peer can make the engine hold.
	/// </summary>
	/// <remarks>
	/// A longer message fails with illegal_parameter as soon as its header arrives, and a CompressedCertificate with a longer uncompressed_length fails with bad_certificate before decompression (RFC 8879, Section 5).
	/// </remarks>
	public int MaxHandshakeMessageSize { get; set; } = 64 * 1024;

	/// <summary>
	/// The server DNS name or IP address for certificate validation on this connection, or null to use <see cref="TlsClientOptionsBase.TargetHost" />.
	/// The client sends only DNS names in SNI.
	/// A server ignores it.
	/// </summary>
	/// <remarks>
	/// It takes a name as <see cref="TlsEngineBase.TargetHostName" /> describes; the engine, stream or pipe that the options are given to throws an <see cref="ArgumentException" /> for another.
	/// <see cref="TlsConnectionInfoBase.ServerName" /> reports the effective name.
	/// </remarks>
	public string? TargetHostName { get; set; }

	/// <summary>
	/// Client: the one trust anchor ID to ask for on this connection, in place of what the configuration asks for: what <see cref="TlsException.SelectRetryTrustAnchorId" /> gives for the failed connection that this one retries (draft-ietf-tls-trust-anchor-ids-08, Section 5.6).
	/// Null, the default, leaves it to the configuration.
	/// A server ignores it.
	/// </summary>
	/// <remarks>
	/// The failure of such a connection gives no other ID, so that a client retries once.
	/// Set it on options of that connection alone: others would ask for this one CA too, which links them to this one (Section 10.1), and could not recover.
	/// </remarks>
	//= draft-ietf-tls-trust-anchor-ids-08-10.1-4
	public TrustAnchorId? RetryTrustAnchorId { get; set; }

	internal DtlsEngineOptions ToEngineOptions()
	{
		ArgumentNullException.ThrowIfNull(TimeProvider);
		DtlsEngineOptions options = new() { TimeProvider = TimeProvider, MaxHandshakeMessageSize = MaxHandshakeMessageSize, TargetHostName = TargetHostName, RetryTrustAnchorId = RetryTrustAnchorId };
		EngineCore.ValidateOptions(options);
		return options;
	}
}
