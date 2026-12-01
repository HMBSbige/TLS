using Tls.Engine;
using Tls.Protocol;

namespace Tls.Tests;

/// <summary>The server parses the TLS 1.3 ClientHello key exchange offer once for use throughout negotiation.</summary>
[RunsTls]
[RunsDtls]
public class KeyExchangeOfferTests
{
	/// <summary>A GREASE value of psk_key_exchange_modes (RFC 8701, Section 2).</summary>
	private const byte GreaseMode = 0x0B;

	[Test]
	[Arguments(new byte[] { ExtensionCodec.PskKeyExchange }, true, true)]
	[Arguments(new byte[] { GreaseMode, ExtensionCodec.PskKeyExchange }, true, true)]
	[Arguments(new byte[] { ExtensionCodec.PskKeyExchange, ExtensionCodec.PskDheKeyExchange }, true, false)]
	[Arguments(new byte[] { ExtensionCodec.PskDheKeyExchange }, true, false)]
	[Arguments(new byte[] { ExtensionCodec.PskKeyExchange }, false, false)]
	public async Task PskWithoutAKeyShare_IsTakenFromTheModesOfTheClientHelloThatOffersIt(byte[] modes, bool preSharedKey, bool pskOnly)
	{
		List<Extension> extensions =
		[
			new(ExtensionType.SupportedGroups, ExtensionCodec.WriteUInt16List([(ushort)TlsKeyExchangeGroup.X25519])),
			new(ExtensionType.SignatureAlgorithms, ExtensionCodec.WriteUInt16List([0x0403])),
			new(ExtensionType.KeyShare, ExtensionCodec.WriteClientKeyShares([new KeyShareEntry((ushort)TlsKeyExchangeGroup.X25519, new byte[32])])),
			new(ExtensionType.PskKeyExchangeModes, ExtensionCodec.WriteByteList(modes))
		];
		if (preSharedKey)
		{
			// Only its presence counts here; the identities are read once a PSK is considered.
			extensions.Add(new Extension(ExtensionType.PreSharedKey, [0]));
		}

		ClientHello hello = new() { Random = new byte[ClientHello.RandomLength], CipherSuites = [0x1301], Extensions = extensions };
		using TlsConfiguration configuration = TlsConfiguration.CreateServer(new TlsServerOptions
		{
			PskKeyResolver = static (_, _) => ValueTask.FromResult<ReadOnlyMemory<byte>?>(null),
			AllowPskWithoutForwardSecrecy = true
		});
		ContextSettings settings = configuration.AcquireSettings();
		bool offersPskOnly;
		try
		{
			offersPskOnly = ClientHelloVerifier.OffersPskOnly(settings, ClientHelloVerifier.CheckExtensions13(hello));
		}
		finally
		{
			settings.Release();
		}

		// RFC 9846, Section 4.3.9: psk_ke alone, beside a PSK that the ClientHello offers, asks for a PSK without a key exchange, which the server accepts here; psk_dhe_ke beside it, or no PSK, leaves the key share in play.
		// A mode that the RFC does not define, such as GREASE, is ignored.
		await Assert.That(offersPskOnly).IsEqualTo(pskOnly);
	}
}
