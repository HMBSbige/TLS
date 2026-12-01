using System.Net.Security;
using Tls.Protocol;

namespace Tls.Tests;

/// <summary>Checks <see cref="ClientHelloFingerprint" /> against the examples of the JA3 and JA4 specifications, so that the golden files rest on a correct tool.</summary>
public class ClientHelloFingerprintTests
{
	[Test]
	public async Task Ja4_OfTheExampleOfTheSpecification_IsItsFingerprint()
	{
		// JA4.md (FoxIO-LLC/ja4 at c6469a7b0dbf8fe963810162429fbfd9d1acc4d5) counts 15 suites and 16 extensions after removing GREASE and excludes server_name and ALPN from the extension hash.
		ClientHello hello = new()
		{
			LegacyVersion = 0x0303,
			Random = new byte[ClientHello.RandomLength],
			IsStream = true,
			CipherSuites = [0x0a0a, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035],
			Extensions =
			[
				new Extension(0x1a1a, []),
				new Extension(ExtensionType.ServerName, ExtensionCodec.WriteServerName("example.com")),
				new Extension(ExtensionType.ExtendedMasterSecret, []),
				new Extension(ExtensionType.RenegotiationInfo, [0]),
				new Extension(ExtensionType.SupportedGroups, ExtensionCodec.WriteUInt16List([0x2a2a, 0x001d, 0x0017, 0x0018])),
				new Extension(ExtensionType.EcPointFormats, ExtensionCodec.WriteByteList([0])),
				new Extension(ExtensionType.SessionTicket, []),
				new Extension(ExtensionType.ApplicationLayerProtocolNegotiation, ExtensionCodec.WriteApplicationProtocols([SslApplicationProtocol.Http2, SslApplicationProtocol.Http11])),
				new Extension(0x0005, [1, 0, 0, 0, 0]),
				new Extension(ExtensionType.SignatureAlgorithms, ExtensionCodec.WriteUInt16List([0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601])),
				new Extension(0x0012, []),
				new Extension(ExtensionType.KeyShare, ExtensionCodec.WriteClientKeyShares([new KeyShareEntry(0x2a2a, new byte[1]), new KeyShareEntry(0x001d, new byte[32])])),
				new Extension(ExtensionType.PskKeyExchangeModes, ExtensionCodec.WriteByteList([1])),
				new Extension(ExtensionType.SupportedVersions, ExtensionCodec.WriteUInt16List([0x3a3a, 0x0304, 0x0303], lengthSize: 1)),
				new Extension(ExtensionType.CompressCertificate, [2, 0, 2]),
				new Extension(0x4469, [0, 3, 2, 0x68, 0x32]),
				new Extension(0x4a4a, [0]),
				new Extension(0x0015, new byte[100])
			]
		};

		await Assert.That(ClientHelloFingerprint.Ja4Raw(hello)).IsEqualTo("t13d1516h2_002f,0035,009c,009d,1301,1302,1303,c013,c014,c02b,c02c,c02f,c030,cca8,cca9_0005,000a,000b,000d,0012,0015,0017,001b,0023,002b,002d,0033,4469,ff01_0403,0804,0401,0503,0805,0501,0806,0601");
		await Assert.That(ClientHelloFingerprint.Ja4(hello)).IsEqualTo("t13d1516h2_8daaf6152771_e5627efa2ab1");
	}

	[Test]
	public async Task Ja3_OfTheExampleOfTheSpecification_IsItsFingerprint()
	{
		// The example of the README of salesforce/ja3 at 502cc6395811c54743b0561419d61900a6df3ff7, with GREASE values, which JA3 ignores completely.
		ClientHello hello = new()
		{
			LegacyVersion = 769,
			Random = new byte[ClientHello.RandomLength],
			IsStream = true,
			CipherSuites = [0x5a5a, 47, 53, 5, 10, 49161, 49162, 49171, 49172, 50, 56, 19, 4],
			Extensions =
			[
				new Extension(0x6a6a, []),
				new Extension(ExtensionType.ServerName, ExtensionCodec.WriteServerName("example.com")),
				new Extension(ExtensionType.SupportedGroups, ExtensionCodec.WriteUInt16List([0x7a7a, 23, 24, 25])),
				new Extension(ExtensionType.EcPointFormats, ExtensionCodec.WriteByteList([0])),
				new Extension(0x8a8a, [0])
			]
		};

		await Assert.That(ClientHelloFingerprint.Ja3String(hello)).IsEqualTo("769,47-53-5-10-49161-49162-49171-49172-50-56-19-4,0-10-11,23-24-25,0");
		await Assert.That(ClientHelloFingerprint.Ja3(hello)).IsEqualTo("ada70206e40642a3e4461f35503241d5");
	}

	[Test]
	public async Task Ja4_OfADtlsClientHelloWithoutServerNameOrAlpn_SaysSo()
	{
		// JA4.md: d for DTLS, d3 for DTLS 1.3 as the highest of supported_versions, i without server_name, 00 without ALPN.
		ClientHello hello = new()
		{
			LegacyVersion = 0xfefd,
			Random = new byte[ClientHello.RandomLength],
			CipherSuites = [0x1301],
			Extensions = [new Extension(ExtensionType.SupportedVersions, ExtensionCodec.WriteUInt16List([0xfefd, 0xfefc], lengthSize: 1))]
		};

		await Assert.That(ClientHelloFingerprint.Ja4Raw(hello)).IsEqualTo("dd3i010100_1301_002b");
	}
}
