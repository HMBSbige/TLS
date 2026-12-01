namespace Tls.BogoShim;

/// <summary>
/// Dispatches protocol-specific operations on <see cref="TlsEngineBase" /> to the TLS or DTLS engine.
/// </summary>
internal static class ShimEngine
{
	/// <summary>Creates the engine of the protocol that the contexts were created for.</summary>
	public static TlsEngineBase Create(ShimConfig config, ShimContexts contexts, TimeProvider clock)
	{
		return contexts.Context is TlsConfiguration tls
			? new TlsEngine(tls, new TlsEngineOptions { TimeProvider = clock })
			: new DtlsEngine((DtlsConfiguration)contexts.Context, config.CreateSessionOptions(clock));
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

		public TlsEngineStatus Handshake(ReadOnlySpan<byte> source, out int bytesConsumed)
		{
			return engine is TlsEngine tls ? tls.Handshake(source, out bytesConsumed) : ((DtlsEngine)engine).Handshake(source, out bytesConsumed);
		}

		public TlsEngineStatus Read(ReadOnlySpan<byte> source, Span<byte> destination, out int bytesConsumed, out int bytesWritten)
		{
			return engine is TlsEngine tls ? tls.Read(source, destination, out bytesConsumed, out bytesWritten) : ((DtlsEngine)engine).Read(source, destination, out bytesConsumed, out bytesWritten);
		}

		public TlsEngineStatus Write(ReadOnlySpan<byte> source, Span<byte> destination, out int bytesWritten)
		{
			return engine is TlsEngine tls ? tls.Write(source, destination, out bytesWritten) : ((DtlsEngine)engine).Write(source, destination, out bytesWritten);
		}

		public TlsEngineStatus DrainPendingOutput(Span<byte> destination, out int bytesWritten)
		{
			return engine is TlsEngine tls ? tls.DrainPendingOutput(destination, out bytesWritten) : ((DtlsEngine)engine).DrainPendingOutput(destination, out bytesWritten);
		}

		public TlsEngineStatus Shutdown(Span<byte> destination, out int bytesWritten)
		{
			return engine is TlsEngine tls ? tls.Shutdown(destination, out bytesWritten) : ((DtlsEngine)engine).Shutdown(destination, out bytesWritten);
		}

		/// <summary>Resumes a server at NeedsConfiguration with a configuration for its protocol.</summary>
		public void SetConfiguration(TlsConfigurationBase configuration)
		{
			if (engine is TlsEngine tls)
			{
				tls.SetConfiguration((TlsConfiguration)configuration);
			}
			else
			{
				((DtlsEngine)engine).SetConfiguration((DtlsConfiguration)configuration);
			}
		}
	}
}
