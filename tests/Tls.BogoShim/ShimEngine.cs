namespace Tls.BogoShim;

/// <summary>
/// Dispatches protocol-specific operations on <see cref="TlsEngineBase" /> to the TLS or DTLS engine.
/// </summary>
internal static class ShimEngine
{
	/// <summary>Creates the engine of the protocol that the contexts were created for.</summary>
	public static TlsEngineBase Create(ShimConfig config, ShimContexts contexts, TimeProvider clock)
	{
		return contexts.Context switch
		{
			TlsConfiguration tls => new TlsEngine(tls, new TlsEngineOptions { TimeProvider = clock }),
			DtlsConfiguration dtls => new DtlsEngine(dtls, config.CreateSessionOptions(clock))
		};
	}

	extension(TlsEngineBase engine)
	{
		/// <summary>The negotiated version on the wire, or 0 before the handshake negotiates one.</summary>
		public ushort NegotiatedWireVersion => engine switch
		{
			DtlsEngine { NegotiatedProtocol: DtlsProtocols.Dtls12 } => 0xFEFD,
			DtlsEngine { NegotiatedProtocol: DtlsProtocols.Dtls13 } => 0xFEFC,
			TlsEngine { NegotiatedProtocol: TlsProtocols.Tls12 } => 0x0303,
			TlsEngine { NegotiatedProtocol: TlsProtocols.Tls13 } => 0x0304,
			_ => 0
		};

		/// <summary>
		/// How many new sessions the engine learned of, which bssl_shim learns from its new session callback and the public API does not tell: <see cref="EngineCore.NewSessionNotifications" />.
		/// It counts, beside the sessions that the engine kept, the 1.3 tickets of lifetime 0 that a client drops at once, for which BoringSSL calls its callback all the same.
		/// </summary>
		public int NewSessionNotifications => engine.Core.NewSessionNotifications;

		public bool Negotiated13 => engine is DtlsEngine { NegotiatedProtocol: DtlsProtocols.Dtls13 } or TlsEngine { NegotiatedProtocol: TlsProtocols.Tls13 };
	}
}
