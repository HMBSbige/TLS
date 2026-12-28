using CryptoBase.Abstractions.Signatures;
using CryptoBase.Signatures;
using CryptoBase.Signatures.MLDsa;
using CryptoBase.X509;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using Tls;
using Tls.Crypto;
using Tls.Protocol;

namespace Fuzz;

/// <summary>The versions a scenario enables; Tls and Dtls enable both 1.2 and 1.3.</summary>
internal enum Protocol
{
	Tls12,
	Tls13,
	Tls,
	Dtls12,
	Dtls13,
	Dtls
}

internal static class Protocols
{
	public static readonly Protocol[] All = Enum.GetValues<Protocol>();

	extension(Protocol protocol)
	{
		public bool IsStream => protocol is Protocol.Tls12 or Protocol.Tls13 or Protocol.Tls;

		public bool Has13 => protocol is not (Protocol.Tls12 or Protocol.Dtls12);

		public TlsProtocols TlsVersions => protocol switch
		{
			Protocol.Tls12 => TlsProtocols.Tls12,
			Protocol.Tls13 => TlsProtocols.Tls13,
			_ => TlsProtocols.Tls12 | TlsProtocols.Tls13
		};

		public DtlsProtocols DtlsVersions => protocol switch
		{
			Protocol.Dtls12 => DtlsProtocols.Dtls12,
			Protocol.Dtls13 => DtlsProtocols.Dtls13,
			_ => DtlsProtocols.Dtls12 | DtlsProtocols.Dtls13
		};
	}
}

/// <summary>A clock that stands still unless a target moves it, so that a run depends on its input, not on when it runs.</summary>
internal sealed class FixedClock : TimeProvider
{
	/// <summary>Initial engine time within the validity period of the test credentials and keys.</summary>
	public static readonly DateTimeOffset Start = new(2026, 6, 1, 0, 0, 0, TimeSpan.Zero);

	/// <summary>Fixed time source for the shared key rings.</summary>
	public static readonly FixedClock Frozen = new();

	private long _elapsed;

	public override long TimestampFrequency => TimeSpan.TicksPerSecond;

	public override DateTimeOffset GetUtcNow()
	{
		return Start.AddTicks(_elapsed);
	}

	public override long GetTimestamp()
	{
		return _elapsed;
	}

	public void Advance(TimeSpan by)
	{
		_elapsed += by.Ticks;
	}
}

/// <summary>
/// Fixed credentials and keys, for fuzzing only, so that a seed recorded by one process means the same to another: the ECH key decrypts its inner ClientHellos and the resumption key opens its tickets.
/// </summary>
internal static class Material
{
	public const string ServerName = "localhost";

	public const string EchPublicName = "public.example";

	public static readonly byte[] PskIdentity = "device-1"u8.ToArray();

	public static readonly byte[] ResumptionScope = "fuzz"u8.ToArray();

	public static readonly byte[] PskKey = "0123456789abcdef0123456789abcdef"u8.ToArray();

	public static readonly SslApplicationProtocol[] ApplicationProtocols = [SslApplicationProtocol.Http2, SslApplicationProtocol.Http11];

	private const string EcdsaPkcs8 = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgMRPRYNOqUO30x/gnrAsYsubfHpxO4oQS28h21Pblz9ChRANCAAR4lCLt03ke39No+LzJH9udl8dYZHv3e1j+yKVGh84N9NusVxPlN39+27WK/VJJXMAIVA0IkNJRh8fMFZaYFzRi";

	private const string EchPrivateKey = "cEk9ajpW9z5BlXD210tBPWFN1mIfhic4X7Pi4BpZfX0=";

	private const string ResumptionKeyName = "WOwx4JmEqOF2F+7jwR7fBw==";

	private const string ResumptionKeyBytes = "SNz6+ZUMf+sJ0wOSrLZdUmlFUFYdcMPZ8BMh08ziKBY=";

	public static ISignatureKey Key { get; } = SignatureKey.ImportPkcs8PrivateKey(Convert.FromBase64String(EcdsaPkcs8));

	public static Certificate Certificate { get; } = CreateCertificate(Key, SignatureAlgorithm.EcdsaSha256);

	/// <summary>The trust anchor ID of <see cref="Context" /> (draft-ietf-tls-trust-anchor-ids-08).</summary>
	public static TrustAnchorId TrustAnchorId { get; } = TrustAnchorId.Parse("32473.1");

	/// <summary>The groups that hold the trust anchor of the first of <see cref="StaplingContexts" />.</summary>
	public static TrustAnchorIdPattern TrustAnchorGroups { get; } = TrustAnchorIdPattern.Parse("32473.3.{0-}");

	/// <summary>What the rich clients and <see cref="ServerKind.ClientAuth" /> ask for: one of <see cref="TrustAnchorGroups" />, and <see cref="TrustAnchorId" />.</summary>
	public static readonly TrustAnchorId[] RequestedTrustAnchorIds = [TrustAnchorId.Parse("32473.3.7"), TrustAnchorId];

	public static TlsCertificateContext Context { get; } = TlsCertificateContext.Create([Certificate], Key, trustAnchorId: TrustAnchorId);

	// The seed is all zeros, so that every process has the same key.
	private static readonly MLDsa44 PostQuantumKey = MLDsa44.ImportPrivateSeed(new byte[MLDsa44.PrivateSeedLength]);

	/// <summary>An ML-DSA-44 certificate and its key.</summary>
	/// <remarks>The scenarios send it uncompressed: its signature differs in each process and decides whether compression shortens it, so the messages, which an input names by index, would differ too.</remarks>
	public static TlsCertificateContext PostQuantumContext { get; } = TlsCertificateContext.Create([CreatePostQuantumCertificate()], PostQuantumKey);

	/// <summary>
	/// Two contexts with an OCSP response to staple: one that goes only to clients that ask for its trust anchor or a group that holds it, and one of <see cref="Certificate" /> for all others.
	/// The validators ignore the OCSP payload, so the fixture uses a successful DER OCSPResponse with only a type in responseBytes.
	/// </summary>
	public static TlsCertificateContext[] StaplingContexts { get; } =
	[
		CreateStaplingContext(CreateCertificate(Key, SignatureAlgorithm.EcdsaSha256), requireAcceptableIssuer: true, TrustAnchorId.Parse("32473.2"), TrustAnchorGroups),
		CreateStaplingContext(Certificate, requireAcceptableIssuer: false, TrustAnchorId)
	];

	public static TlsEncryptedClientHelloKey EchKey { get; } = CreateEchKey();

	public static byte[] EchConfigList { get; } = TlsEncryptedClientHelloKey.CreateConfigList([EchKey]);

	public static TlsEncryptedClientHelloKeyRing EchKeys { get; } = new([EchKey], FixedClock.Frozen);

	public static TlsResumptionKeyRing ResumptionKeys { get; } = new([new TlsResumptionKey(Convert.FromBase64String(ResumptionKeyName), Convert.FromBase64String(ResumptionKeyBytes), FixedClock.Start.AddDays(-1), FixedClock.Start.AddDays(6), FixedClock.Start.AddDays(13))], FixedClock.Frozen);

	public static ICertificateValidator AcceptAny { get; } = new AcceptingValidator();

	/// <summary><see cref="AcceptAny" /> that asks for a stapled OCSP response, so that the client sends status_request.</summary>
	public static ICertificateValidator AcceptAnyStapled { get; } = new StaplingValidator(AcceptAny);

	public static bool AcceptRawPublicKey(SubjectPublicKeyInfo _1, string? _2)
	{
		return true;
	}

	public static ValueTask<ReadOnlyMemory<byte>?> ResolvePsk(ReadOnlyMemory<byte> identity, CancellationToken _)
	{
		return ValueTask.FromResult(identity.Span.SequenceEqual(PskIdentity) ? new ReadOnlyMemory<byte>?(PskKey) : null);
	}

	public static Certificate CreatePostQuantumCertificate(X509KeyUsageFlags? usage = null)
	{
		return CreateCertificate(PostQuantumKey, SignatureAlgorithm.MLDsa44, usage);
	}

	private static Certificate CreateCertificate(ISignatureKey key, SignatureAlgorithm algorithm, X509KeyUsageFlags? usage = null)
	{
		CertificateBuilder builder = new(new X500DistinguishedName($"CN={ServerName}").RawData) { SerialNumber = new byte[] { 1, 2, 3, 4, 5, 6, 7, 8 } };
		SubjectAlternativeNameBuilder names = new();
		names.AddDnsName(ServerName);
		names.AddDnsName(EchPublicName);
		X509Extension extension = names.Build();
		builder.Extensions.Add(new CertificateExtension(extension.Oid?.Value ?? "2.5.29.17", extension.Critical, extension.RawData));
		if (usage is { } flags)
		{
			X509KeyUsageExtension keyUsage = new(flags, true);
			builder.Extensions.Add(new CertificateExtension(CertificateExtension.KeyUsage, keyUsage.Critical, keyUsage.RawData));
		}

		return builder.CreateSelfSigned(key, algorithm, FixedClock.Start.AddDays(-30), FixedClock.Start.AddDays(365));
	}

	/// <summary>
	/// The content of a trust_anchors of <paramref name="length" /> bytes that costs its reader the most: IDs of one byte take the most memory, and a search goes through all of them to <see cref="RequestedTrustAnchorIds" /> at the end.
	/// </summary>
	public static byte[] LongTrustAnchors(int length)
	{
		int rest = length - ExtensionCodec.WriteTrustAnchorIds(RequestedTrustAnchorIds).Length;
		return ExtensionCodec.WriteTrustAnchorIds([.. Enumerable.Repeat(TrustAnchorId.Parse("1"), rest / 2), .. RequestedTrustAnchorIds]);
	}

	private static TlsCertificateContext CreateStaplingContext(Certificate certificate, bool requireAcceptableIssuer, TrustAnchorId id, params TrustAnchorIdPattern[] groups)
	{
		TlsCertificateContext context = TlsCertificateContext.Create([certificate], Key, requireAcceptableIssuer, id, groups);
		context.UpdateOcspResponseUnchecked([0x30, 0x0A, 0x0A, 0x01, 0x00, 0xA0, 0x05, 0x30, 0x03, 0x06, 0x01, 0x00]);
		return context;
	}

	private static TlsEncryptedClientHelloKey CreateEchKey()
	{
		byte[] privateKey = Convert.FromBase64String(EchPrivateKey);
		byte[] publicKey = new byte[HpkeKem.X25519.PublicKeyLength];
		if (!HpkeKem.X25519.TryGetPublicKey(privateKey, publicKey))
		{
			throw new InvalidOperationException("The fixed ECH key is not an X25519 key.");
		}

		EchCipherSuite[] suites = [new(Hpke.HkdfSha256, Hpke.Aes128Gcm), new(Hpke.HkdfSha256, Hpke.ChaCha20Poly1305)];
		return new TlsEncryptedClientHelloKey(EchConfig.Encode(7, HpkeKem.X25519.Id, publicKey, suites, 32, EchPublicName, [0x2A2A]), privateKey);
	}

	private sealed class AcceptingValidator : ICertificateValidator
	{
		public ValueTask<CertificateValidationResult> ValidateAsync(CertificateValidationContext context, CancellationToken cancellationToken = default)
		{
			return ValueTask.FromResult(context.PresentedCertificates is [Certificate leaf, ..]
				? CertificateValidationResult.Create([], [leaf], CertificatePathEnd.TrustAnchor)
				: CertificateValidationResult.Invalid(CertificateValidationError.Unspecified));
		}
	}

	private sealed class StaplingValidator(ICertificateValidator inner) : ICertificateValidator
	{
		public bool UsesStapledOcspResponse => true;

		public ValueTask<CertificateValidationResult> ValidateAsync(CertificateValidationContext context, CancellationToken cancellationToken = default)
		{
			return inner.ValidateAsync(context, cancellationToken);
		}
	}
}

internal enum ServerKind
{
	/// <summary>The defaults with the certificate and resumption keys, as the golden tests' server has them.</summary>
	Default,

	/// <summary>
	/// Offers certificates of two trust anchors with stapled OCSP, raw public keys, PSKs, ALPN and tickets, and requests a client certificate, with an empty trust_anchors.
	/// Version 1.3 adds ECH, and DTLS adds SRTP.
	/// </summary>
	Rich,

	/// <summary>No credentials of its own: a <c>ServerConfigurationSelector</c> picks <see cref="Rich" />, so engines pause at NeedsConfiguration.</summary>
	Selector,

	/// <summary><see cref="Rich" /> with DTLS's cookie exchange, or in TLS with secp256r1 alone, which in 1.3 asks for its key share with a HelloRetryRequest.</summary>
	Cookie,

	/// <summary>The defaults with secp256r1 alone, which in 1.3 asks the client for its key share with a HelloRetryRequest.</summary>
	Retry,

	/// <summary><see cref="Rich" /> that requires a client certificate, and names the trust anchors that it takes.</summary>
	ClientAuth,

	/// <summary>Post-quantum algorithms alone, which a configuration that enables version 1.2 cannot have: ML-KEM-768 and an ML-DSA-44 certificate, with one required of the client.</summary>
	PostQuantum
}

internal enum ClientKind
{
	/// <summary>Default client for the golden handshakes.</summary>
	Default,

	/// <summary>GREASE and ALPN for the grease-alpn golden handshake.</summary>
	Grease,

	/// <summary>ALPN and, when version 1.3 is enabled, ECH with the fixed key for the ech-outer golden handshake.</summary>
	Ech,

	/// <summary>ALPN, a client certificate, raw public keys accepted, and a stapled OCSP response and certificates of trust anchors requested, with ECH in 1.3 and SRTP in DTLS.</summary>
	Rich,

	/// <summary>
	/// <see cref="Rich" /> without ECH, which would hide the trust anchor IDs from an input that changes them, and with X25519 alone, whose key share the first ClientHello of DTLS carries too, so that a server chooses its certificate by it.
	/// </summary>
	RichWithoutEch,

	/// <summary>The external PSK device-1.</summary>
	Psk,

	/// <summary>Enables session caching for the resumption golden handshake.</summary>
	Resuming,

	/// <summary><see cref="Rich" /> that keeps sessions to resume.</summary>
	RichResuming,

	/// <summary>The client of <see cref="ServerKind.PostQuantum" />, with the same group and certificate.</summary>
	PostQuantum
}

/// <summary>The configurations of the scenarios, made once per process and shared by every input, as none keeps state that an input can see; a resuming client's, which keeps sessions, is made anew for each call.</summary>
internal static class Configurations
{
	private static readonly Dictionary<(Protocol, ServerKind), TlsConfigurationBase> Servers = [];
	private static readonly Dictionary<(Protocol, ClientKind), TlsConfigurationBase> Clients = [];
	private static readonly Lock Gate = new();

	public static TlsConfigurationBase Server(Protocol protocol, ServerKind kind)
	{
		lock (Gate)
		{
			if (!Servers.TryGetValue((protocol, kind), out TlsConfigurationBase? configuration))
			{
				configuration = CreateServer(protocol, kind);
				Servers[(protocol, kind)] = configuration;
			}

			return configuration;
		}
	}

	public static TlsConfigurationBase Client(Protocol protocol, ClientKind kind)
	{
		if (kind is ClientKind.Resuming or ClientKind.RichResuming)
		{
			return CreateClient(protocol, kind);
		}

		lock (Gate)
		{
			if (!Clients.TryGetValue((protocol, kind), out TlsConfigurationBase? configuration))
			{
				configuration = CreateClient(protocol, kind);
				Clients[(protocol, kind)] = configuration;
			}

			return configuration;
		}
	}

	public static TlsCertificateContext? ClientCertificate(ClientKind kind)
	{
		return kind switch
		{
			ClientKind.Rich or ClientKind.RichWithoutEch or ClientKind.RichResuming => Material.Context,
			ClientKind.PostQuantum => Material.PostQuantumContext,
			_ => null
		};
	}

	private static TlsConfigurationBase CreateServer(Protocol protocol, ServerKind kind)
	{
		if (protocol.IsStream)
		{
			TlsServerOptions options = new() { EnabledProtocols = protocol.TlsVersions };
			ApplyServer(options, protocol, kind);
			if (kind is ServerKind.Selector)
			{
				TlsConfiguration rich = (TlsConfiguration)Server(protocol, ServerKind.Rich);
				options.ServerConfigurationSelector = (_, _) => ValueTask.FromResult<TlsConfiguration?>(rich);
			}

			return TlsConfiguration.CreateServer(options);
		}

		DtlsServerOptions dtls = new() { EnabledProtocols = protocol.DtlsVersions, CookieRequired = kind is ServerKind.Cookie };
		ApplyServer(dtls, protocol, kind);
		if (kind is not ServerKind.Default)
		{
			dtls.SrtpProfiles = [DtlsSrtpProfile.AeadAes128Gcm, DtlsSrtpProfile.Aes128CmHmacSha1_80];
		}

		if (kind is ServerKind.Selector)
		{
			DtlsConfiguration rich = (DtlsConfiguration)Server(protocol, ServerKind.Rich);
			dtls.ServerConfigurationSelector = (_, _) => ValueTask.FromResult<DtlsConfiguration?>(rich);
		}

		return DtlsConfiguration.CreateServer(dtls);
	}

	private static void ApplyServer(TlsServerOptionsBase options, Protocol protocol, ServerKind kind)
	{
		if (kind is ServerKind.Default or ServerKind.Retry)
		{
			options.ServerCertificateContexts = [Material.Context];
			options.ResumptionKeys = Material.ResumptionKeys;
			options.ResumptionScope = Material.ResumptionScope;
			options.KeyExchangeGroups = kind is ServerKind.Retry ? [TlsKeyExchangeGroup.Secp256r1] : null;
			return;
		}

		if (kind is ServerKind.Selector)
		{
			// The initial configuration decrypts ECH before the inner server name selects a configuration.
			options.EncryptedClientHelloKeys = protocol.Has13 ? Material.EchKeys : null;
			return;
		}

		if (kind is ServerKind.PostQuantum)
		{
			options.ServerCertificateContexts = [Material.PostQuantumContext];
			options.CertificateCompressionAlgorithms = [];
			options.ClientCertificateRequired = true;
			options.CertificateValidator = Material.AcceptAny;
			options.KeyExchangeGroups = [TlsKeyExchangeGroup.MLKEM768];
			options.ResumptionKeys = Material.ResumptionKeys;
			options.ResumptionScope = Material.ResumptionScope;
			return;
		}

		options.ServerCertificateContexts = [.. Material.StaplingContexts];
		options.ServerRawPublicKeys = [Material.Key];
		options.PskKeyResolver = Material.ResolvePsk;
		options.ClientCertificateRequested = true;
		options.ClientCertificateRequired = kind is ServerKind.ClientAuth;
		options.RequestedTrustAnchorIds = kind is ServerKind.ClientAuth ? [.. Material.RequestedTrustAnchorIds] : [];
		options.CertificateValidator = Material.AcceptAny;
		options.AcceptedCertificateTypes = [TlsCertificateType.X509, TlsCertificateType.RawPublicKey];
		options.RawPublicKeyValidationCallback = Material.AcceptRawPublicKey;
		options.ApplicationProtocols = [.. Material.ApplicationProtocols];
		options.ResumptionKeys = Material.ResumptionKeys;
		options.ResumptionScope = Material.ResumptionScope;
		if (protocol.Has13)
		{
			options.EncryptedClientHelloKeys = Material.EchKeys;
		}

		if (kind is ServerKind.Cookie && protocol.IsStream)
		{
			options.KeyExchangeGroups = [TlsKeyExchangeGroup.Secp256r1];
		}
	}

	private static TlsConfigurationBase CreateClient(Protocol protocol, ClientKind kind)
	{
		if (protocol.IsStream)
		{
			TlsClientOptions options = new() { EnabledProtocols = protocol.TlsVersions };
			ApplyClient(options, protocol, kind);
			return TlsConfiguration.CreateClient(options);
		}

		DtlsClientOptions dtls = new() { EnabledProtocols = protocol.DtlsVersions };
		ApplyClient(dtls, protocol, kind);
		if (kind is ClientKind.Rich or ClientKind.RichWithoutEch or ClientKind.RichResuming)
		{
			dtls.SrtpProfiles = [DtlsSrtpProfile.AeadAes128Gcm];
		}

		return DtlsConfiguration.CreateClient(dtls);
	}

	private static void ApplyClient(TlsClientOptionsBase options, Protocol protocol, ClientKind kind)
	{
		options.CertificateValidator = Material.AcceptAny;
		options.AllowResumption = kind is ClientKind.Resuming or ClientKind.RichResuming;
		if (kind is ClientKind.Psk)
		{
			options.PskIdentity = Material.PskIdentity;
			options.PskKey = Material.PskKey;
			return;
		}

		options.TargetHost = Material.ServerName;
		if (kind is ClientKind.Default or ClientKind.Resuming)
		{
			return;
		}

		if (kind is ClientKind.PostQuantum)
		{
			options.ClientCertificateContexts = [Material.PostQuantumContext];
			options.CertificateCompressionAlgorithms = [];
			options.KeyExchangeGroups = [TlsKeyExchangeGroup.MLKEM768];
			return;
		}

		options.ApplicationProtocols = [.. Material.ApplicationProtocols];
		options.UseGrease = kind is ClientKind.Grease;
		if (kind is ClientKind.Grease)
		{
			return;
		}

		if (kind is ClientKind.RichWithoutEch)
		{
			options.KeyExchangeGroups = [TlsKeyExchangeGroup.X25519];
		}
		else if (protocol.Has13)
		{
			options.EncryptedClientHelloConfigList = Material.EchConfigList;
		}

		if (kind is ClientKind.Rich or ClientKind.RichWithoutEch or ClientKind.RichResuming)
		{
			options.CertificateValidator = Material.AcceptAnyStapled;
			options.RequestedTrustAnchorIds = [.. Material.RequestedTrustAnchorIds];
			options.ClientCertificateContexts = [Material.Context];
			options.AcceptedCertificateTypes = [TlsCertificateType.X509, TlsCertificateType.RawPublicKey];
			options.RawPublicKeyValidationCallback = Material.AcceptRawPublicKey;
		}
	}
}
