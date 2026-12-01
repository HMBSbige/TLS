using Microsoft.Extensions.Logging;
using System.Net;
using System.Threading.RateLimiting;
using Tls.Engine;

namespace Tls;

/// <summary>Immutable, thread-safe credentials and policy shared by engines.
/// Existing engines retain the settings after the configuration is disposed.</summary>
public sealed class DtlsConfiguration : TlsConfigurationBase
{
	private DtlsConfiguration(ContextSettings settings, Loggers loggers)
		: base(settings, loggers.Engine)
	{
		TransportLogger = new BestEffortLogger(loggers.Transport);
		ListenerLogger = new BestEffortLogger(loggers.Listener);
	}

	/// <summary>Creates a client configuration from a snapshot of <paramref name="options" />.</summary>
	/// <exception cref="ArgumentNullException"><paramref name="options" /> is null.</exception>
	/// <exception cref="ArgumentException">The options are not valid together, as their members describe.</exception>
	public static DtlsConfiguration CreateClient(DtlsClientOptions options)
	{
		return CreateClient(options, null);
	}

	/// <summary>Exposes allocated secrets to <paramref name="secretMade" /> for erasure checks.</summary>
	internal static DtlsConfiguration CreateClient(DtlsClientOptions options, Action<byte[]>? secretMade)
	{
		ArgumentNullException.ThrowIfNull(options);
		Loggers loggers = Loggers.Create(options.LoggerFactory);
		return new DtlsConfiguration(ContextSettings.ForClient(options, secretMade), loggers);
	}

	/// <summary>Creates a server configuration from a snapshot of <paramref name="options" />.</summary>
	/// <exception cref="ArgumentNullException"><paramref name="options" /> is null.</exception>
	/// <exception cref="ArgumentException">The options are not valid together, as their members describe.</exception>
	public static DtlsConfiguration CreateServer(DtlsServerOptions options)
	{
		return CreateServer(options, null);
	}

	/// <summary>Uses <paramref name="cookieTime" /> to control cookie key rotation.</summary>
	internal static DtlsConfiguration CreateServer(DtlsServerOptions options, TimeProvider? cookieTime)
	{
		ArgumentNullException.ThrowIfNull(options);
		Loggers loggers = Loggers.Create(options.LoggerFactory);
		return new DtlsConfiguration(ContextSettings.ForServer(options, cookieTime), loggers);
	}

	internal ILogger TransportLogger { get; }

	internal ILogger ListenerLogger { get; }

	/// <summary>Stateless cookie exchange for a datagram from an address that has no engine yet.
	/// Server configurations only.</summary>
	/// <remarks>
	/// <para>
	/// The cookie is bound to the address and expires with a rotating secret.
	/// The answer is one record in one datagram: at most 256 bytes, or 331 with <see cref="TlsServerOptionsBase.EncryptedClientHelloKeys" />, whose HelloRetryRequest cookie holds the enc of the ClientHelloOuter.
	/// It is never fragmented, as fragments would use record numbers after the ClientHello's that the engine created for the second ClientHello does not know.
	/// </para>
	/// <para>
	/// The first record of the datagram must hold the whole ClientHello.
	/// Pass one that spans datagrams through a <see cref="DtlsClientHelloAssembler" /> first.
	/// A body longer than one record holds (16,372 bytes) gets illegal_parameter regardless of <see cref="DtlsEngineOptions.MaxHandshakeMessageSize" />.
	/// </para>
	/// </remarks>
	/// <param name="datagram">The datagram as received, or as <see cref="DtlsClientHelloAssembler.TryAssemble" /> returned it.</param>
	/// <param name="remoteAddress">The address the datagram came from.</param>
	/// <param name="destination">Receives the answer to send back, for <see cref="DtlsClientHelloStatus.CookieRequested" /> and <see cref="DtlsClientHelloStatus.Rejected" />.</param>
	/// <param name="bytesWritten">The length of the answer; zero when there is none.</param>
	/// <exception cref="ArgumentNullException"><paramref name="remoteAddress" /> is null.</exception>
	/// <exception cref="ArgumentException"><paramref name="destination" /> is shorter than the answer.</exception>
	/// <exception cref="InvalidOperationException">The configuration is a client's.</exception>
	/// <exception cref="ObjectDisposedException">The configuration is disposed.</exception>
	public DtlsClientHelloStatus VerifyClientHello(ReadOnlySpan<byte> datagram, SocketAddress remoteAddress, Span<byte> destination, out int bytesWritten)
	{
		return VerifyClientHello(datagram, remoteAddress, destination, out bytesWritten, null, out _);
	}

	/// <summary>
	/// The longest answer of <see cref="VerifyClientHello(ReadOnlySpan{byte}, SocketAddress, Span{byte}, out int)" />, fixed for the configuration's life; 0 for a client configuration.
	/// </summary>
	internal int LongestStatelessAnswer
	{
		get
		{
			ContextSettings settings = AcquireSettings();
			try
			{
				return settings.IsServer ? ClientHelloVerifier.GetLongestResponse(settings) : 0;
			}
			finally
			{
				settings.Release();
			}
		}
	}

	/// <summary>
	/// Refuses a <paramref name="datagramMtu" /> too small for the longest stateless answer, which would otherwise never go out and leave the client retransmitting until it times out.
	/// </summary>
	/// <exception cref="ArgumentOutOfRangeException">The answer may be longer than <paramref name="datagramMtu" />.</exception>
	internal void CheckStatelessAnswersFit(int datagramMtu)
	{
		CheckStatelessAnswerFits(LongestStatelessAnswer, datagramMtu);
	}

	/// <exception cref="ArgumentOutOfRangeException">The answer may be longer than <paramref name="datagramMtu" />.</exception>
	//= 9147-5.5-2
	internal static void CheckStatelessAnswerFits(int longestAnswer, int datagramMtu)
	{
		if (datagramMtu < longestAnswer)
		{
			throw new ArgumentOutOfRangeException(nameof(DtlsEngineOptions.DatagramMtu), datagramMtu, $"The stateless answer to a ClientHello goes out in one datagram of up to {longestAnswer} bytes, as its cookie holds the enc of Encrypted Client Hello for a key of any KEM that the ring may take; DatagramMtu must be at least {longestAnswer}.");
		}
	}

	/// <summary>
	/// VerifyClientHello with <paramref name="echDecryptionLimiter" /> on the Encrypted Client Hello decryptions made before a cookie proves the address.
	/// <paramref name="throttled" /> receives whether the limiter refused the decryption, in which case the status is Invalid and nothing was written.
	/// </summary>
	internal DtlsClientHelloStatus VerifyClientHello(ReadOnlySpan<byte> datagram, SocketAddress remoteAddress, Span<byte> destination, out int bytesWritten, RateLimiter? echDecryptionLimiter, out bool throttled)
	{
		return TryVerifyClientHello(datagram, remoteAddress, destination, out bytesWritten, echDecryptionLimiter, out throttled) ?? throw new ObjectDisposedException(GetType().FullName);
	}

	/// <summary>
	/// VerifyClientHello that returns null once the configuration is disposed, so that a caller can tell that apart from an ObjectDisposedException of the application's limiter.
	/// <paramref name="throttled" /> receives whether <paramref name="echDecryptionLimiter" /> refused the decryption, in which case the status is Invalid and nothing was written.
	/// </summary>
	internal DtlsClientHelloStatus? TryVerifyClientHello(ReadOnlySpan<byte> datagram, SocketAddress remoteAddress, Span<byte> destination, out int bytesWritten, RateLimiter? echDecryptionLimiter, out bool throttled)
	{
		ArgumentNullException.ThrowIfNull(remoteAddress);
		if (TryAcquireSettings() is not { } settings)
		{
			bytesWritten = 0;
			throttled = false;
			return null;
		}

		try
		{
			if (!settings.IsServer)
			{
				throw new InvalidOperationException("Only server configurations verify ClientHello messages.");
			}

			return ClientHelloVerifier.Verify(settings, datagram, SocketAddresses.GetBytes(remoteAddress), destination, out bytesWritten, echDecryptionLimiter, out throttled);
		}
		finally
		{
			settings.Release();
		}
	}

	/// <remarks>
	/// Created before the settings, as the application's logger factory can throw and the settings hold secrets that only disposing the configuration erases.
	/// </remarks>
	private readonly record struct Loggers(ILogger Engine, ILogger Transport, ILogger Listener)
	{
		public static Loggers Create(ILoggerFactory? factory)
		{
			ArgumentNullException.ThrowIfNull(factory, nameof(DtlsClientOptions.LoggerFactory));
			return new Loggers(factory.CreateLogger<DtlsEngine>(), factory.CreateLogger<DtlsTransport>(), factory.CreateLogger<DtlsListener>());
		}
	}
}
