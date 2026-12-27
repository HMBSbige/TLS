using CryptoBase.X509;
using System.Net.Security;
using System.Runtime.CompilerServices;
using System.Security.Cryptography.X509Certificates;
using Tls.Records;

namespace Tls.Tests;

/// <summary>The certificate and options of tests that run either protocol, as their <see cref="TestProtocol" /> argument says.</summary>
public abstract class ProtocolTestBase : IDisposable
{
	protected static readonly byte[] PskKey = "0123456789abcdef0123456789abcdef"u8.ToArray();

	protected readonly X509Certificate2 Cert = TestCertificateFactory.CreateEcdsaSelfSigned();
	private readonly Lazy<TrustAnchorCertificateValidator> _fixtureTrust;

	protected ProtocolTestBase()
	{
		_fixtureTrust = new(() => TestValidators.TrustAnchor(TestCredentials.Decode(Cert)));
	}

	/// <summary>Validates the local fixture without calling the platform chain builder for every handshake.</summary>
	protected ICertificateValidator FixtureTrust => _fixtureTrust.Value;

	public void Dispose()
	{
		if (_fixtureTrust.IsValueCreated)
		{
			_fixtureTrust.Value.Dispose();
		}

		Cert.Dispose();
		GC.SuppressFinalize(this);
	}

	/// <summary>A chain policy with <paramref name="certificate" /> as the only trust anchor, without revocation checks or certificate downloads.</summary>
	protected static X509ChainPolicy Trust(X509Certificate2 certificate)
	{
		return TestValidators.Policy(certificate);
	}

	/// <summary>Validates through the platform with <paramref name="certificate" /> as the only trust anchor.</summary>
	protected static ICertificateValidator Trusting(X509Certificate2 certificate)
	{
		return TestValidators.Trusting(certificate);
	}

	/// <summary>The trust anchor IDs in <paramref name="text" />, separated by spaces.</summary>
	protected static List<TrustAnchorId> TrustAnchorIds(string text)
	{
		return [.. text.Split(' ', StringSplitOptions.RemoveEmptyEntries).Select(static id => TrustAnchorId.Parse(id))];
	}

	private protected static IEnumerable<TlsAlertDescription> SentAlerts(TlsEngineBase session)
	{
		return (session.DequeueAlerts() ?? []).Where(static alert => !alert.IsReceived).Select(static alert => alert.Description);
	}

	private protected static async Task AssertIssuerNamesAsync(IReadOnlyList<ReadOnlyMemory<byte>>? names, params byte[][] expected)
	{
		if (expected.Length is 0)
		{
			await Assert.That(names).IsNull();
			return;
		}

		names ??= [];
		await Assert.That(names).Count().IsEqualTo(expected.Length);
		for (int index = 0; index < expected.Length; ++index)
		{
			await Assert.That(names[index]).IsSequenceEqualTo(expected[index]);
		}
	}

	private protected static async Task AssertStableIssuersAsync(TlsEngineBase engine, byte[][] expected)
	{
		IReadOnlyList<ReadOnlyMemory<byte>>? issuers = engine.GetAcceptableIssuers();
		await AssertIssuerNamesAsync(issuers, expected);

		// A thousand calls amplify per-call allocations above the measurement tolerance.
		long before = GC.GetAllocatedBytesForCurrentThread();
		for (int call = 0; call < 1000; ++call)
		{
			_ = engine.GetAcceptableIssuers();
		}

		long allocated = GC.GetAllocatedBytesForCurrentThread() - before;
		// What callers do through the list must not change the names the engine gives.
		if (issuers is IList<ReadOnlyMemory<byte>> { Count: not 0 } list)
		{
			try
			{
				list[0] = default;
			}
			catch (NotSupportedException)
			{
			}
		}

		await Assert.That(allocated).IsLessThan(AllocationMeasurement.CollectionSlack);
		await Assert.That(engine.GetAcceptableIssuers()).IsSameReferenceAs(issuers);
		await AssertIssuerNamesAsync(engine.GetAcceptableIssuers(), expected);
	}

	/// <summary>A client of the versions of <paramref name="protocol" /> that trusts <see cref="Cert" />.</summary>
	protected DtlsClientOptions ClientOptions(TestProtocol protocol)
	{
		return new DtlsClientOptions { TargetHost = "localhost", CertificateValidator = FixtureTrust, EnabledProtocols = protocol.Versions };
	}

	/// <summary>A server of both versions with <see cref="Cert" />.</summary>
	protected DtlsServerOptions ServerOptions()
	{
		return new DtlsServerOptions { ServerCertificateContexts = [TestCredentials.Context(Cert)] };
	}

	/// <summary>Sets <see cref="DtlsServerOptions.CookieRequired" /> for DTLS; TLS has no cookie exchange, so its options keep the default.</summary>
	internal static DtlsServerOptions WithCookie(TestProtocol protocol, DtlsServerOptions options, bool cookieRequired)
	{
		if (!protocol.IsStream)
		{
			options.CookieRequired = cookieRequired;
		}

		return options;
	}

	/// <summary>A client that authenticates with <see cref="PskKey" /> as device-1, offering <paramref name="suite" /> alone when given.</summary>
	protected static DtlsClientOptions PskClientOptions(TestProtocol protocol, TlsCipherSuite? suite = null, bool withoutForwardSecrecy = false)
	{
		return new DtlsClientOptions
		{
			PskIdentity = "device-1"u8.ToArray(),
			PskKey = PskKey,
			CipherSuites = suite is { } id ? [id] : null,
			UsePskWithoutForwardSecrecy = withoutForwardSecrecy,
			EnabledProtocols = protocol.Versions
		};
	}

	/// <summary>
	/// A client of <see cref="ClientOptions(TestProtocol)" /> that offers <see cref="PskKey" /> as device-1 too, with psk_ke alone unless <paramref name="pskKeOnly" /> is false.
	/// </summary>
	protected DtlsClientOptions ClientOptionsWithPsk(TestProtocol protocol, bool pskKeOnly = true)
	{
		DtlsClientOptions options = ClientOptions(protocol);
		options.PskIdentity = "device-1"u8.ToArray();
		options.PskKey = PskKey;
		options.UsePskWithoutForwardSecrecy = pskKeOnly;
		return options;
	}

	/// <summary>A server that knows <see cref="PskKey" /> as device-1 and no other identity, with <paramref name="suite" /> alone when given.</summary>
	protected static DtlsServerOptions PskServerOptions(TlsCipherSuite? suite = null)
	{
		return new DtlsServerOptions
		{
			PskKeyResolver = static (identity, _) => ValueTask.FromResult(identity.Span.SequenceEqual("device-1"u8) ? new ReadOnlyMemory<byte>?(PskKey) : null),
			CipherSuites = suite is { } id ? [id] : null
		};
	}

	/// <summary>A client that offers <paramref name="certificate" /> when the server asks for one.</summary>
	protected DtlsClientOptions ClientOptionsWithCertificate(X509Certificate2 certificate, TestProtocol protocol)
	{
		DtlsClientOptions options = ClientOptions(protocol);
		options.ClientCertificateContexts = [TestCredentials.Context(certificate)];
		return options;
	}

	/// <summary>A server that trusts <paramref name="clientCertificate" />, and with <paramref name="required" /> demands a client certificate.</summary>
	protected DtlsServerOptions ServerOptionsTrusting(X509Certificate2 clientCertificate, bool required)
	{
		DtlsServerOptions options = ServerOptions();
		options.ClientCertificateRequired = required;
		options.CertificateValidator = Trusting(clientCertificate);
		return options;
	}

	/// <summary>A source that <paramref name="cancellationToken" /> cancels, and that cancels itself after <paramref name="delay" />.</summary>
	protected static CancellationTokenSource Within(TimeSpan delay, CancellationToken cancellationToken)
	{
		CancellationTokenSource source = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
		source.CancelAfter(delay);
		return source;
	}

	/// <summary>Peers with <see cref="ClientOptions(TestProtocol)" /> and <see cref="ServerOptions()" />, after their handshake.</summary>
	private protected ProtocolPeers Connect(TestProtocol protocol)
	{
		ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptions());
		try
		{
			peers.Handshake();
			return peers;
		}
		catch
		{
			peers.Dispose();
			throw;
		}
	}

	/// <summary>The application write keys of an engine, whose record count a test moves near its limit, which no test could reach by sending.</summary>
	private protected static RecordProtection ApplicationWriteKeys(TlsEngineBase engine)
	{
		return ApplicationWriteKeys(engine.Core);
	}

	/// <summary>
	/// The keys that a TLS peer opens records with, whose implicit record number (RFC 5246, Section 6.1) a test moves along with the sender's <see cref="ApplicationWriteKeys(TlsEngineBase)" />.
	/// </summary>
	private protected static RecordProtection StreamReadKeys(TlsEngineBase peer)
	{
		return StreamReadKeys(peer.Core);
	}

	/// <inheritdoc cref="StreamReadKeys(TlsEngineBase)" />
	private protected static RecordProtection StreamReadKeys(EngineCore core)
	{
		StreamRecords stream = StreamField(core) ?? throw new InvalidOperationException("No TLS records.");
		return ReadKeysField(stream) ?? throw new InvalidOperationException("No read keys.");
	}

	/// <summary>The epochs whose write keys an engine holds, in order.</summary>
	private protected static List<ulong> WriteKeyEpochs(TlsEngineBase engine)
	{
		return [.. WriteEpochsOf(engine.Core).All.Select(static keys => keys.Epoch).Order()];
	}

	/// <inheritdoc cref="ApplicationWriteKeys(TlsEngineBase)" />
	private protected static RecordProtection ApplicationWriteKeys(EngineCore core)
	{
		return WriteEpochsOf(core).Application ?? throw new InvalidOperationException("No application keys.");
	}

	/// <summary>Exposes the write-side record limit so tests can simulate a peer exceeding its negotiated limit.</summary>
	internal static WriteEpochs WriteEpochsOf(EngineCore core)
	{
		return WriteEpochsField(core);
	}

	private protected static async Task AssertRoundTripAsync(ProtocolPeers peers)
	{
		byte[] ping = "ping"u8.ToArray();
		(byte[] atServer, byte[] atClient) = peers.Exchange(ping);
		await Assert.That(atServer).IsSequenceEqualTo(ping);
		await Assert.That(atClient).IsSequenceEqualTo(ping);
	}

	[UnsafeAccessor(UnsafeAccessorKind.Field, Name = "_stream")]
	private static extern ref StreamRecords? StreamField(EngineCore core);

	[UnsafeAccessor(UnsafeAccessorKind.Field, Name = "_read")]
	private static extern ref RecordProtection? ReadKeysField(StreamRecords records);

	[UnsafeAccessor(UnsafeAccessorKind.Field, Name = "_writeEpochs")]
	private static extern ref WriteEpochs WriteEpochsField(EngineCore core);
}
