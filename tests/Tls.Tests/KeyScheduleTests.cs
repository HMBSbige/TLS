using Tls.Crypto;
using Tls.Engine;

namespace Tls.Tests;

/// <summary>
/// Checks the key schedule of each protocol against the RFC 8448 "Simple 1-RTT Handshake" trace: over TLS 1.3 its values, and over DTLS 1.3 those that its inputs give under the "dtls13" label prefix (RFC 9147, Section 5.9).
/// </summary>
/// <remarks>
/// RFC 9147 has no trace of its own.
/// The DTLS 1.3 values come from a Python program, apart from the library, that builds each HkdfLabel by hand over hmac and hashlib, and that gives the values of RFC 8448 with the "tls13 " prefix.
/// </remarks>
public class KeyScheduleTests
{
	private static readonly byte[] SharedSecret = Convert.FromHexString("8bd4054fb55b9d63fdfbacf9f04b9f0d35e6d63f537563efd46272900f89492d");
	private static readonly byte[] HelloHash = Convert.FromHexString("860c06edc07858ee8e78f0e7428c58edd6b43f2ca3e6e95f02ed063cf0e1cad8");

	/// <summary>The key schedule of the protocol, with its label prefix, as handshakes over it make it.</summary>
	private static KeySchedule Schedule(TestProtocol protocol)
	{
		return new KeySchedule(HashKind.Sha256, protocol.IsStream);
	}

	[Test]
	[Covers("9846-F.1.1-1")]
	[Arguments(TestProtocol.Tls13, "1dc826e93606aa6fdc0aadc12f741b01046aa6b99f691ed221a9f0ca043fbeac")]
	[Arguments(TestProtocol.Dtls13, "ca3b00400dda5821d05b71540280b71dff23443b9bf31cb2c5ce0dd3f755e643")]
	public async Task EarlyAndHandshakeSecrets_MatchRfc8448(TestProtocol protocol, string handshakeSecret)
	{
		KeySchedule schedule = Schedule(protocol);
		byte[] early = schedule.EarlySecret([]);
		byte[] handshake = schedule.HandshakeSecret(early, SharedSecret);

		// The early secret is an Extract alone, which no label enters; the handshake secret goes through Derive-Secret(., "derived", "") in between.
		await Assert.That(Convert.ToHexStringLower(early)).IsEqualTo("33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a");
		await Assert.That(Convert.ToHexStringLower(handshake)).IsEqualTo(handshakeSecret);
	}

	[Test]
	[Covers("9846-4.5.3-1")]
	[Arguments(TestProtocol.Tls13, "b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38", "3fce516009c21727d0f2e4e86ee403bc", "5d313eb2671276ee13000b30", "008d3b66f816ea559f96b537e885c31fc068bf492c652f01f288a1d8cdc19fc8")]
	[Arguments(TestProtocol.Dtls13, "6d05b4d8ef3771d0b4dfa393174f6ab2a6be24b1e04616f335a49a8960c2865b", "12f611f4342abaef95b288b8c8d3214f", "b591a94e51d6613c57230bf2", "dbc4ccb9fa28a8a8a39fdba69e6d999536e7818f257344bba51d3802589cfd0c")]
	public async Task HandshakeTrafficKeysAndFinished_MatchRfc8448(TestProtocol protocol, string trafficSecret, string expectedKey, string expectedIv, string finishedKey)
	{
		KeySchedule schedule = Schedule(protocol);
		byte[] handshake = schedule.HandshakeSecret(schedule.EarlySecret([]), SharedSecret);
		byte[] serverSecret = schedule.DeriveSecret(handshake, "s hs traffic", HelloHash);
		(byte[] key, byte[] iv, _) = schedule.TrafficKeys(serverSecret, 16);

		await Assert.That(Convert.ToHexStringLower(serverSecret)).IsEqualTo(trafficSecret);
		await Assert.That(Convert.ToHexStringLower(key)).IsEqualTo(expectedKey);
		await Assert.That(Convert.ToHexStringLower(iv)).IsEqualTo(expectedIv);
		await Assert.That(Convert.ToHexStringLower(schedule.ExpandLabel(serverSecret, "finished", [], 32))).IsEqualTo(finishedKey);
	}

	[Test]
	[Arguments(TestProtocol.Tls13, "7df235f2031d2a051287d02b0241b0bfdaf86cc856231f2d5aba46c434ec196c", "4ecd0eb6ec3b4d87f5d6028f922ca4c5851a277fd41311c9e62d2c9492e1c4f3")]
	[Arguments(TestProtocol.Dtls13, "30e061dae61db7f70706f53fa852e52a5672bf51b96d77c16dc132bab68e2922", "9837f255184c7f21ef1044bf4e411eff93a6f681c629321dc414131a77523a9b")]
	public async Task ResumptionPsk_MatchesRfc8448(TestProtocol protocol, string resumptionMasterSecret, string psk)
	{
		KeySchedule schedule = Schedule(protocol);
		byte[] master = Convert.FromHexString("18df06843d13a08bf2a449844c5f8a478001bc4d4c627984d5a41da8d0402919");
		byte[] transcriptHash = Convert.FromHexString("209145a96ee8e2a122ff810047cc952684658d6049e86429426db87c54ad143d");
		byte[] resumptionMaster = schedule.DeriveSecret(master, "res master", transcriptHash);

		await Assert.That(Convert.ToHexStringLower(resumptionMaster)).IsEqualTo(resumptionMasterSecret);
		await Assert.That(Convert.ToHexStringLower(schedule.ResumptionPsk(resumptionMaster, [0, 0]))).IsEqualTo(psk);
	}

	[Test]
	[Arguments(TestProtocol.Tls13, "69fe131a3bbad5d63c64eebcc30e395b9d8107726a13d074e389dbc8a4e47256", "3add4fb2d8fdf822a0ca3cf7678ef5e88dae990141c5924d57bb6fa31b9e5f9d")]
	[Arguments(TestProtocol.Dtls13, "ff78e4eef4cde8601f26c9b6c092c5bbf3c39d9ec00dde5fa2df46d72cf20224", "092405d833f5a2ba553e00f695e7cda7c6acaf4b11b4e6a834a1b2c28e3a5922")]
	public async Task ResumptionBinder_MatchesRfc8448(TestProtocol protocol, string expectedBinderKey, string binder)
	{
		// RFC 8448, Section 4: the binder of the resumed ClientHello, from the PSK of the first connection over TLS 1.3.
		KeySchedule schedule = Schedule(protocol);
		byte[] early = schedule.EarlySecret(Convert.FromHexString("4ecd0eb6ec3b4d87f5d6028f922ca4c5851a277fd41311c9e62d2c9492e1c4f3"));
		byte[] binderKey = schedule.BinderKey(early, PskKind.Resumption);
		byte[] binderHash = Convert.FromHexString("63224b2e4573f2d3454ca84b9d009a04f6be9e05711a8396473aefa01e924a14");

		await Assert.That(Convert.ToHexStringLower(early)).IsEqualTo("9b2188e9b2fc6d64d71dc329900e20bb41915000f678aa839cbb797cb7d8332c");
		await Assert.That(Convert.ToHexStringLower(binderKey)).IsEqualTo(expectedBinderKey);
		await Assert.That(Convert.ToHexStringLower(schedule.FinishedMac(binderKey, binderHash))).IsEqualTo(binder);
	}

	[Test]
	[Covers("9147-5.9-1")]
	public async Task Dtls13Label_UsesPrefixWithoutTrailingSpace()
	{
		// RFC 9147, Section 5.9: "dtls13" + label, so "dtls13key" has the same length as "tls13 key".
		KeySchedule dtls = new(HashKind.Sha256);
		byte[] secret = new byte[32];
		byte[] expected = new byte[16];
		byte[] info = [0x00, 0x10, 0x09, .. "dtls13key"u8, 0x00];
		HashFunctions.HkdfExpand(HashKind.Sha256, secret, expected, info);

		await Assert.That(Convert.ToHexString(dtls.ExpandLabel(secret, "key", [], 16))).IsEqualTo(Convert.ToHexString(expected));
	}

	[Test]
	[Covers("5489-2-1")]
	// The premaster secret is the same bytes in TLS 1.2 and DTLS 1.2, which the handshake of either protocol computes with these methods, without a version or label.
	[RunsTls]
	[RunsDtls]
	public async Task PskPremasterSecrets_MatchRfc4279AndRfc5489()
	{
		// Both peers of this library would agree on a wrong layout, so the expected values come from the RFC text.
		// RFC 5489, Section 2: uint16 length, the ECDHE shared secret, uint16 length, the PSK.
		await Assert.That(Convert.ToHexString(HandshakeContext.PskPreMasterSecret([0x0a, 0x0b, 0x0c], [0x01, 0x02]))).IsEqualTo("00030A0B0C00020102");

		// RFC 4279, Section 2: as many zero bytes as the PSK has where the shared secret would go.
		await Assert.That(Convert.ToHexString(HandshakeContext.PskOnlyPreMasterSecret([0x01, 0x02]))).IsEqualTo("0002000000020102");
	}
}
