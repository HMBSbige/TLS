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
	public override TlsEngineStatus Handshake(ReadOnlySpan<byte> source, out int bytesConsumed)
	{
		return Core.StreamHandshake(source, out bytesConsumed);
	}

	/// <summary>Processes whole records of <paramref name="source" /> and writes at most one record of application data.
	/// Requires a completed handshake.</summary>
	/// <returns>
	/// Complete when it wrote a record's data, which may be empty; NeedMoreData when the source holds no further whole record; DestinationTooSmall when the next record may not fit, leaving it unconsumed; Closed once close_notify arrived; on a server, NeedsCertificateValidation once the answer to <see cref="TlsEngineBase.RequestClientCertificate" /> arrived.
	/// </returns>
	public override TlsEngineStatus Read(ReadOnlySpan<byte> source, Span<byte> destination, out int bytesConsumed, out int bytesWritten)
	{
		return Core.StreamRead(source, destination, out bytesConsumed, out bytesWritten);
	}

	/// <summary>Drains queued bytes up to the size of <paramref name="destination" /> for transmission in order.</summary>
	public override TlsEngineStatus DrainPendingOutput(Span<byte> destination, out int bytesWritten)
	{
		return Core.StreamDrainPendingOutput(destination, out bytesWritten);
	}

	/// <summary>Server, at NeedsConfiguration: continues with a TLS server configuration that has a certificate or raw public key.</summary>
	public void SetConfiguration(TlsConfiguration configuration)
	{
		Core.SetConfiguration(configuration);
	}

	private static DtlsEngineOptions ValidatedOptions(TlsConfiguration configuration, TlsEngineOptions? options)
	{
		ArgumentNullException.ThrowIfNull(configuration);
		return (options ?? new TlsEngineOptions()).ToEngineOptions();
	}
}
