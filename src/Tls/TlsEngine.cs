namespace Tls;

/// <summary>Caller-driven TLS state machine that performs no I/O and starts no timers for the session.</summary>
/// <remarks>
/// <para>The call order, failure and reentrancy rules of <see cref="TlsEngineBase" /> apply.</para>
/// <para>
/// Pass received bytes to <see cref="Handshake" /> or <see cref="Read" />.
/// Both consume whole records, so retain bytes after <c>bytesConsumed</c> and prepend them to the next input.
/// </para>
/// </remarks>
/// <param name="configuration">The configuration that selects the client or server role.</param>
/// <param name="options">Options to copy, or null for the defaults.</param>
public sealed class TlsEngine(TlsConfiguration configuration, TlsEngineOptions? options = null) : TlsEngineBase(configuration, ValidatedOptions(configuration, options))
{
	/// <summary>The negotiated TLS version, or None until the handshake completes.</summary>
	public TlsProtocols NegotiatedProtocol => (TlsProtocols)Core.NegotiatedProtocol;

	/// <summary>Processes the whole records of <paramref name="source" />.
	/// Call with an empty source to start; a client queues its ClientHello.</summary>
	/// <remarks>Stops after a record that completes or suspends the handshake.
	/// On Complete, the unconsumed rest belongs to <see cref="Read" />.</remarks>
	/// <returns>Complete; NeedMoreData when the source holds no further whole record; or the status that suspends the handshake.</returns>
	public TlsEngineStatus Handshake(ReadOnlySpan<byte> source, out int bytesConsumed)
	{
		return Core.StreamHandshake(source, out bytesConsumed);
	}

	/// <summary>Processes whole records of <paramref name="source" /> and writes at most one record of application data.
	/// Requires a completed handshake.</summary>
	/// <returns>
	/// Complete when it wrote a record's data, which may be empty; NeedMoreData when the source holds no further whole record; DestinationTooSmall when the next record may not fit, leaving it unconsumed; Closed once close_notify arrived; on a server, NeedsCertificateValidation once the answer to <see cref="TlsEngineBase.RequestClientCertificate" /> arrived.
	/// </returns>
	public TlsEngineStatus Read(ReadOnlySpan<byte> source, Span<byte> destination, out int bytesConsumed, out int bytesWritten)
	{
		return Core.StreamRead(source, destination, out bytesConsumed, out bytesWritten);
	}

	/// <summary>Protects <paramref name="source" /> as one record, of at most <see cref="TlsEngineBase.MaxApplicationDataSize" /> bytes.</summary>
	/// <remarks>
	/// Drain and send pending output before sending this record, then drain and send any output the write queues, including a TLS 1.3 KeyUpdate at half the key's record limit (RFC 9846, Section 5.5).
	/// Pending output can include a partial record or the KeyUpdate that selected this record's keys, and implicit sequence numbers order the records within each key.
	/// In any other order the peer fails with bad_record_mac.
	/// </remarks>
	/// <returns>Complete; DestinationTooSmall when the record does not fit; Closed after <see cref="Shutdown" />, and in TLS 1.2 also once the peer closed.</returns>
	public TlsEngineStatus Write(ReadOnlySpan<byte> source, Span<byte> destination, out int bytesWritten)
	{
		return Core.Write(source, destination, out bytesWritten);
	}

	/// <summary>Writes close_notify, after the output already pending.</summary>
	/// <remarks>
	/// <para>
	/// After close_notify the engine sends no further records, including KeyUpdate responses and alerts (RFC 9846, Section 6.1).
	/// A subsequent read error fails the engine without sending an alert.
	/// The read side stays open.
	/// </para>
	/// <para>
	/// During the handshake it abandons the handshake: it writes user_canceled and close_notify and the engine fails with an <see cref="InvalidOperationException" />.
	/// It writes no alerts when the peer has not heard from this side yet (a server without a ClientHello, or a client before any of its ClientHello was drained; RFC 9846, Section 4.2.2), but the engine fails all the same.
	/// </para>
	/// <para>
	/// Pending output, including the rest of a partly drained record, goes into <paramref name="destination" /> ahead of the alerts (RFC 5246, Section 6.2.1); nothing is pending once it returns Complete.
	/// </para>
	/// </remarks>
	/// <returns>
	/// Complete; DestinationTooSmall when the pending output and the alerts do not fit, leaving both as they were; Closed when close_notify was already written or the handshake already abandoned.
	/// </returns>
	public TlsEngineStatus Shutdown(Span<byte> destination, out int bytesWritten)
	{
		return Core.Shutdown(destination, out bytesWritten);
	}

	/// <summary>Drains queued bytes up to the size of <paramref name="destination" /> for transmission in order.</summary>
	public TlsEngineStatus DrainPendingOutput(Span<byte> destination, out int bytesWritten)
	{
		return Core.StreamDrainPendingOutput(destination, out bytesWritten);
	}

	/// <summary>Server, at NeedsConfiguration: continues with a TLS server configuration that has a certificate.</summary>
	public void SetConfiguration(TlsConfiguration configuration)
	{
		Core.SetConfiguration(configuration, nameof(configuration));
	}

	private static DtlsEngineOptions ValidatedOptions(TlsConfiguration configuration, TlsEngineOptions? options)
	{
		ArgumentNullException.ThrowIfNull(configuration);
		return (options ?? new TlsEngineOptions()).ToEngineOptions();
	}
}
