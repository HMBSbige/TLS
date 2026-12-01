using System.Net.Security;
using System.Numerics;
using System.Security.Cryptography;
using Tls.Protocol;
using static Tls.Tests.Conformance.ConformanceHandshake;

namespace Tls.Tests.Conformance;

/// <summary>
/// Invalid NIST-curve public keys inside a 1.2 handshake, in ClientKeyExchange and ServerKeyExchange (RFC 8422, Section 5.11), ECDSA signatures of ServerKeyExchange that do not verify (Section 2.1), and a curve of less than 224 bits (RFC 9325, Section 4.5), over TLS and DTLS.
/// </summary>
public class Rfc8422NistCurveHandshakeTests : DtlsTestBase
{
	private const ushort Secp192r1 = 19;

	// The base point of secp192r1, uncompressed (SEC 2, Section 2.2.2).
	private static readonly byte[] Secp192r1BasePoint = Convert.FromHexString("04" + "188DA80EB03090F67CBF20EB43A18800F4FF0AFD82FF1012" + "07192B95FFC8DA78631011ED6B24CDD573F977A11E794811");

	[Test]
	[Covers("8422-5.11-1")]
	[Covers("8422-5.11-2")]
	[Arguments(TestProtocol.Tls12, false, TlsKeyExchangeGroup.Secp256r1, "off the curve")]
	[Arguments(TestProtocol.Tls12, false, TlsKeyExchangeGroup.Secp384r1, "off the curve")]
	[Arguments(TestProtocol.Tls12, false, TlsKeyExchangeGroup.Secp521r1, "off the curve")]
	[Arguments(TestProtocol.Tls12, false, TlsKeyExchangeGroup.Secp256r1, "x beyond the prime")]
	[Arguments(TestProtocol.Tls12, false, TlsKeyExchangeGroup.Secp256r1, "compressed")]
	[Arguments(TestProtocol.Tls12, true, TlsKeyExchangeGroup.Secp256r1, "off the curve")]
	[Arguments(TestProtocol.Tls12, true, TlsKeyExchangeGroup.Secp384r1, "off the curve")]
	[Arguments(TestProtocol.Tls12, true, TlsKeyExchangeGroup.Secp521r1, "off the curve")]
	[Arguments(TestProtocol.Tls12, true, TlsKeyExchangeGroup.Secp521r1, "y plus the prime")]
	[Arguments(TestProtocol.Tls12, false, TlsKeyExchangeGroup.Secp521r1, "y plus the prime")]
	[Arguments(TestProtocol.Dtls12, false, TlsKeyExchangeGroup.Secp256r1, "off the curve")]
	[Arguments(TestProtocol.Dtls12, false, TlsKeyExchangeGroup.Secp384r1, "off the curve")]
	[Arguments(TestProtocol.Dtls12, false, TlsKeyExchangeGroup.Secp521r1, "off the curve")]
	[Arguments(TestProtocol.Dtls12, false, TlsKeyExchangeGroup.Secp256r1, "x beyond the prime")]
	[Arguments(TestProtocol.Dtls12, false, TlsKeyExchangeGroup.Secp256r1, "compressed")]
	[Arguments(TestProtocol.Dtls12, true, TlsKeyExchangeGroup.Secp256r1, "off the curve")]
	[Arguments(TestProtocol.Dtls12, true, TlsKeyExchangeGroup.Secp384r1, "off the curve")]
	[Arguments(TestProtocol.Dtls12, true, TlsKeyExchangeGroup.Secp521r1, "off the curve")]
	[Arguments(TestProtocol.Dtls12, true, TlsKeyExchangeGroup.Secp521r1, "y plus the prime")]
	[Arguments(TestProtocol.Dtls12, false, TlsKeyExchangeGroup.Secp521r1, "y plus the prime")]
	public async Task InvalidPeerPublicKey_IsRefusedWithIllegalParameter(TestProtocol protocol, bool fromServer, TlsKeyExchangeGroup group, string change)
	{
		// ECDHE_PSK uses an unsigned ServerKeyExchange (RFC 5489, Section 2), isolating public point validation on either side.
		using ProtocolPeers peers = new(protocol, new DtlsClientOptions
		{
			PskIdentity = "device-1"u8.ToArray(),
			PskKey = PskKey,
			EnabledProtocols = protocol.Versions,
			CipherSuites = [TlsCipherSuite.TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256],
			KeyExchangeGroups = [group]
		}, PskServerOptions(TlsCipherSuite.TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256));
		// The ECPoint ends both messages, after its one-byte length (RFC 8422, Sections 5.4 and 5.7).
		HandshakeType edited = fromServer ? HandshakeType.ServerKeyExchange : HandshakeType.ClientKeyExchange;
		(fromServer ? peers.Server : peers.Client).Core.OutgoingMessageFilter = (type, body) => type == edited ? WithPoint(body, change) : body;

		TlsAlertDescription? alert = Refusal(peers, fromServer ? peers.Client : peers.Server);

		// 8422-5.11-1 and 8422-5.11-2 require both parties to validate the peer's NIST-curve point, including checking its coordinates against the curve equation.
		// RFC 9846, Section 4.3.8.2 has a failed check end the handshake with illegal_parameter.
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Covers("8422-2.1-2")]
	[Arguments(TestProtocol.Tls12, "signature")]
	[Arguments(TestProtocol.Tls12, "point")]
	[Arguments(TestProtocol.Dtls12, "signature")]
	[Arguments(TestProtocol.Dtls12, "point")]
	public async Task ServerKeyExchangeOf12WithAnEcdsaSignatureThatDoesNotVerify_IsRefusedWithDecryptError(TestProtocol protocol, string change)
	{
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.Secp256r1];
		using ProtocolPeers peers = new(protocol, clientOptions, ServerOptions());
		using ECDiffieHellman other = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
		ECPoint q = other.ExportParameters(includePrivateParameters: false).Q;
		byte[] otherPoint = [0x04, .. q.X ?? [], .. q.Y ?? []];
		// The last byte of the DER ECDSA-Sig-Value is the last byte of s, so the signature stays well formed; or the server's point gives way to another valid point, as an attacker's would, under the signature of the first.
		peers.Server.Core.OutgoingMessageFilter = (type, body) =>
		{
			if (type is not HandshakeType.ServerKeyExchange)
			{
				return body;
			}

			(ushort group, _, byte[] parameters, SignedData? signature, _) = KeyExchangeMessages.ParseServerKeyExchange(body, psk: false);
			SignedData signed = signature ?? throw new InvalidOperationException("No signature.");
			return change is "signature"
				? KeyExchangeMessages.EncodeEcdheServerKeyExchange(parameters, signed with { Signature = [.. signed.Signature[..^1], (byte)(signed.Signature[^1] ^ 1)] })
				: KeyExchangeMessages.EncodeEcdheServerKeyExchange(KeyExchangeMessages.EncodeServerParameters(group, otherPoint), signed);
		};
		TlsAlertDescription? alert = Refusal(peers, peers.Client);
		(_, _, _, SignedData? received, _) = KeyExchangeMessages.ParseServerKeyExchange(LastMessage(protocol, peers.ServerSent, HandshakeType.ServerKeyExchange), psk: false);

		// 8422-2.1-2: "These parameters MUST be signed with ECDSA or EdDSA using the private key corresponding to the public key in the server's Certificate"; a signature that does not verify with that key is decrypt_error (RFC 5246, Section 7.2.2).
		await Assert.That(received?.Scheme).IsEqualTo((ushort)0x0403);
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.DecryptError);
	}

	[Test]
	[Covers("9325-4.5-2")]
	[Arguments(TestProtocol.Tls12, false)]
	[Arguments(TestProtocol.Tls13, false)]
	[Arguments(TestProtocol.Tls12, true)]
	[Arguments(TestProtocol.Tls13, true)]
	[Arguments(TestProtocol.Dtls12, false)]
	[Arguments(TestProtocol.Dtls13, false)]
	[Arguments(TestProtocol.Dtls12, true)]
	[Arguments(TestProtocol.Dtls13, true)]
	public async Task Secp192r1OfAClient_IsNeverSelected(TestProtocol protocol, bool alone)
	{
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.Secp256r1];
		using ProtocolPeers peers = new(protocol, clientOptions, ServerOptions());
		// secp192r1 (19) first in supported_groups, alone or before the client's secp256r1, and in 1.3 a share of its base point first in key_share.
		peers.Client.Core.OutgoingMessageFilter = EditClientHelloExtensions(extensions => [.. extensions.Select(extension => (ExtensionType)extension.Type switch
		{
			ExtensionType.SupportedGroups => new Extension(extension.Type, ExtensionCodec.WriteUInt16List(alone ? [Secp192r1] : [Secp192r1, .. ExtensionCodec.ParseUInt16List(extension.Data)])),
			ExtensionType.KeyShare => new Extension(extension.Type, ExtensionCodec.WriteClientKeyShares(alone ? [new KeyShareEntry(Secp192r1, Secp192r1BasePoint)] : [new KeyShareEntry(Secp192r1, Secp192r1BasePoint), .. ExtensionCodec.ParseClientKeyShares(extension.Data)])),
			_ => extension
		})], protocol.IsStream);
		List<(HandshakeType Type, byte[] Body)> sent = HandshakeEdits.RecordMessages(peers.Server);

		TlsAlertDescription? alert = Refusal(peers, peers.Server);

		// 9325-4.5-2: "Curves of less than 224 bits MUST NOT be used."
		// The server takes the client's secp256r1 when it is there, and otherwise finds no group, as for any group it does not support (RFC 8422, Section 5.1.1; RFC 9846, Section 4.3.8.2).
		if (alone)
		{
			await Assert.That(alert).IsEqualTo(TlsAlertDescription.HandshakeFailure);
			return;
		}

		ushort selected = protocol.Versions is DtlsProtocols.Dtls12
			? KeyExchangeMessages.ParseServerKeyExchange(HandshakeEdits.Single(sent, HandshakeType.ServerKeyExchange), psk: false).Group
			: ExtensionCodec.ParseServerKeyShare(ServerHello.Parse(HandshakeEdits.Single(sent, HandshakeType.ServerHello)).FindExtension(ExtensionType.KeyShare) ?? []).Group;
		await Assert.That(alert).IsNull();
		await Assert.That(selected).IsEqualTo((ushort)TlsKeyExchangeGroup.Secp256r1);
	}

	/// <summary>Replaces the uncompressed point 04 || x || y that ends a key exchange message.</summary>
	private static byte[] WithPoint(byte[] body, string change)
	{
		int offset = FindPointLength(body);
		byte[] prefix = body.AsSpan(0, offset).ToArray();
		byte[] point = body.AsSpan(offset + 1).ToArray();
		int coordinate = (point.Length - 1) / 2;
		switch (change)
		{
			case "off the curve":
				point[^1] ^= 1;
				break;
			case "x beyond the prime":
				point.AsSpan(1, coordinate).Fill(0xFF);
				break;
			case "y plus the prime":
				// P-521 has p = 2^521 - 1 in 66 bytes, so y + p still fits and satisfies the curve equation modulo p, but is no field element.
				BigInteger y = new BigInteger(point.AsSpan(1 + coordinate), isUnsigned: true, isBigEndian: true) + (BigInteger.One << 521) - 1;
				y.TryWriteBytes(point.AsSpan(1 + coordinate), out _, isUnsigned: true, isBigEndian: true);
				break;
			default:
				// The compressed form: 02 or 03, then x alone (SEC 1, Section 2.3.3), which the uncompressed-only ec_point_formats does not allow.
				point = [(byte)(2 | (point[^1] & 1)), .. point.AsSpan(1, coordinate)];
				break;
		}

		return [.. prefix, (byte)point.Length, .. point];
	}

	/// <summary>The offset of the point's length byte: one that gives an uncompressed point of P-256, P-384 or P-521 reaching the end of the message.</summary>
	private static int FindPointLength(byte[] body)
	{
		for (int offset = 0; offset < body.Length - 1; ++offset)
		{
			if (offset + 1 + body[offset] == body.Length && body[offset + 1] is 0x04 && body[offset] is 65 or 97 or 133)
			{
				return offset;
			}
		}

		throw new InvalidOperationException("No uncompressed point.");
	}
}
