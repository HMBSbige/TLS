using System.Reflection;
using Tls.Crypto;
using Tls.Engine;
using Tls.Protocol;
using static Tls.Tests.Conformance.ConformanceHandshake;
using static Tls.Tests.Conformance.HandshakeEdits;

namespace Tls.Tests.Conformance;

/// <summary>
/// The checks of a key share with ML-KEM in a handshake of TLS 1.3 or DTLS 1.3, and a decapsulation that fails for a reason other than the ciphertext length: in a hybrid (RFC 10024, Section 4.2) and, by the same words, alone (draft-ietf-tls-mlkem, Section 4.2).
/// </summary>
public class Rfc10024HybridKeyExchangeTests : DtlsTestBase
{
	[Test]
	[Covers("10024-4.2-1")]
	[Covers("10024-4.2-2")]
	[Covers("10024-4.2-4")]
	[Covers("10024-4.3-1")]
	[Covers("draft-ietf-tls-mlkem-11-4.2-1")]
	[Covers("draft-ietf-tls-mlkem-11-4.2-2")]
	[Arguments(TestProtocol.Tls13, TlsKeyExchangeGroup.X25519MLKEM768, "encapsulation key")]
	[Arguments(TestProtocol.Tls13, TlsKeyExchangeGroup.SecP256r1MLKEM768, "encapsulation key")]
	[Arguments(TestProtocol.Tls13, TlsKeyExchangeGroup.SecP384r1MLKEM1024, "encapsulation key")]
	[Arguments(TestProtocol.Tls13, TlsKeyExchangeGroup.X25519MLKEM768, "client ecdhe part")]
	[Arguments(TestProtocol.Tls13, TlsKeyExchangeGroup.SecP384r1MLKEM1024, "client ecdhe part")]
	[Arguments(TestProtocol.Tls13, TlsKeyExchangeGroup.X25519MLKEM768, "ciphertext length")]
	[Arguments(TestProtocol.Tls13, TlsKeyExchangeGroup.SecP256r1MLKEM768, "ciphertext length")]
	[Arguments(TestProtocol.Tls13, TlsKeyExchangeGroup.SecP384r1MLKEM1024, "ciphertext length")]
	[Arguments(TestProtocol.Tls13, TlsKeyExchangeGroup.SecP256r1MLKEM768, "server ecdhe part")]
	[Arguments(TestProtocol.Dtls13, TlsKeyExchangeGroup.X25519MLKEM768, "encapsulation key")]
	[Arguments(TestProtocol.Dtls13, TlsKeyExchangeGroup.SecP256r1MLKEM768, "encapsulation key")]
	[Arguments(TestProtocol.Dtls13, TlsKeyExchangeGroup.SecP384r1MLKEM1024, "encapsulation key")]
	[Arguments(TestProtocol.Dtls13, TlsKeyExchangeGroup.X25519MLKEM768, "client ecdhe part")]
	[Arguments(TestProtocol.Dtls13, TlsKeyExchangeGroup.SecP384r1MLKEM1024, "client ecdhe part")]
	[Arguments(TestProtocol.Dtls13, TlsKeyExchangeGroup.X25519MLKEM768, "ciphertext length")]
	[Arguments(TestProtocol.Dtls13, TlsKeyExchangeGroup.SecP256r1MLKEM768, "ciphertext length")]
	[Arguments(TestProtocol.Dtls13, TlsKeyExchangeGroup.SecP384r1MLKEM1024, "ciphertext length")]
	[Arguments(TestProtocol.Dtls13, TlsKeyExchangeGroup.SecP256r1MLKEM768, "server ecdhe part")]
	[Arguments(TestProtocol.Tls13, TlsKeyExchangeGroup.MLKEM512, "encapsulation key")]
	[Arguments(TestProtocol.Tls13, TlsKeyExchangeGroup.MLKEM768, "encapsulation key")]
	[Arguments(TestProtocol.Tls13, TlsKeyExchangeGroup.MLKEM1024, "encapsulation key")]
	[Arguments(TestProtocol.Tls13, TlsKeyExchangeGroup.MLKEM512, "encapsulation key length")]
	[Arguments(TestProtocol.Tls13, TlsKeyExchangeGroup.MLKEM768, "encapsulation key length")]
	[Arguments(TestProtocol.Tls13, TlsKeyExchangeGroup.MLKEM1024, "encapsulation key length")]
	[Arguments(TestProtocol.Tls13, TlsKeyExchangeGroup.MLKEM512, "ciphertext length")]
	[Arguments(TestProtocol.Tls13, TlsKeyExchangeGroup.MLKEM768, "ciphertext length")]
	[Arguments(TestProtocol.Tls13, TlsKeyExchangeGroup.MLKEM1024, "ciphertext length")]
	[Arguments(TestProtocol.Dtls13, TlsKeyExchangeGroup.MLKEM512, "encapsulation key")]
	[Arguments(TestProtocol.Dtls13, TlsKeyExchangeGroup.MLKEM768, "encapsulation key")]
	[Arguments(TestProtocol.Dtls13, TlsKeyExchangeGroup.MLKEM1024, "encapsulation key")]
	[Arguments(TestProtocol.Dtls13, TlsKeyExchangeGroup.MLKEM512, "encapsulation key length")]
	[Arguments(TestProtocol.Dtls13, TlsKeyExchangeGroup.MLKEM768, "encapsulation key length")]
	[Arguments(TestProtocol.Dtls13, TlsKeyExchangeGroup.MLKEM1024, "encapsulation key length")]
	[Arguments(TestProtocol.Dtls13, TlsKeyExchangeGroup.MLKEM512, "ciphertext length")]
	[Arguments(TestProtocol.Dtls13, TlsKeyExchangeGroup.MLKEM768, "ciphertext length")]
	[Arguments(TestProtocol.Dtls13, TlsKeyExchangeGroup.MLKEM1024, "ciphertext length")]
	public async Task ShareWithMLKemThatFailsACheck_IsRefusedWithIllegalParameter(TestProtocol protocol, TlsKeyExchangeGroup group, string change)
	{
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.KeyExchangeGroups = [group];
		DtlsServerOptions serverOptions = ServerOptions(protocol.Versions);
		serverOptions.KeyExchangeGroups = [group];
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		// X25519MLKEM768 puts the ML-KEM part first, and the other two hybrids the ECDHE part, of 65 or 97 bytes (RFC 10024, Sections 4.1 to 4.3).
		int ecdheLength = group switch { TlsKeyExchangeGroup.X25519MLKEM768 => 32, TlsKeyExchangeGroup.SecP256r1MLKEM768 => 65, TlsKeyExchangeGroup.SecP384r1MLKEM1024 => 97, _ => 0 };
		bool kemFirst = ecdheLength is 0 or 32;
		bool fromServer = change is "ciphertext length" or "server ecdhe part";
		Func<HandshakeType, byte[], byte[]> filter = fromServer
			? EditServerHelloExtensions(extensions => Replace(extensions, new Extension(ExtensionType.KeyShare, ExtensionCodec.WriteServerKeyShare(Damage(ExtensionCodec.ParseServerKeyShare(Extension.Find(extensions, ExtensionType.KeyShare) ?? []))))))
			: EditClientHelloExtensions(extensions => Replace(extensions, new Extension(ExtensionType.KeyShare, ExtensionCodec.WriteClientKeyShares([.. ExtensionCodec.ParseClientKeyShares(Extension.Find(extensions, ExtensionType.KeyShare) ?? []).Select(Damage)]))), protocol.IsStream);
		(fromServer ? peers.Server : peers.Client).Core.OutgoingMessageFilter = filter;

		TlsAlertDescription? alert = Refusal(peers, fromServer ? peers.Client : peers.Server);

		// 10024-4.2-1 and 10024-4.2-2 require illegal_parameter for an invalid ML-KEM encapsulation key (FIPS 203, Section 7.2) or an incorrect ciphertext length.
		// 10024-4.2-4 and 10024-4.3-1 require the same alert for an invalid ECDHE share, including an off-curve point or an all-zero X25519 shared secret.
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.IllegalParameter);

		KeyShareEntry Damage(KeyShareEntry entry)
		{
			return entry with { KeyExchange = DamageKeyExchange(entry.KeyExchange.Span, change, ecdheLength, kemFirst) };
		}
	}

	private static byte[] DamageKeyExchange(ReadOnlySpan<byte> keyExchange, string change, int ecdheLength, bool kemFirst)
	{
		byte[] damaged = [.. keyExchange];
		int ecdhe = kemFirst ? damaged.Length - ecdheLength : 0;
		switch (change)
		{
			case "encapsulation key":
				// FIPS 203, Section 7.2: 0xFFF exceeds q = 3329, so the first coefficients of the encapsulation key are out of range.
				damaged.AsSpan(kemFirst ? 0 : ecdheLength, 3).Fill(0xff);
				return damaged;
			case "encapsulation key length" or "ciphertext length":
				return damaged[..^1];
			default:
				// The X25519 u-coordinate 0 (RFC 7748, Section 6.1), or a NIST point with its last bit flipped, which leaves the curve.
				if (ecdheLength is 32)
				{
					damaged.AsSpan(ecdhe, 32).Clear();
				}
				else
				{
					damaged[ecdhe + ecdheLength - 1] ^= 1;
				}

				return damaged;
		}
	}

	[Test]
	[Covers("10024-4.2-3")]
	[Covers("draft-ietf-tls-mlkem-11-4.2-3")]
	[Arguments(TestProtocol.Tls13, TlsKeyExchangeGroup.X25519MLKEM768)]
	[Arguments(TestProtocol.Tls13, TlsKeyExchangeGroup.MLKEM768)]
	[Arguments(TestProtocol.Dtls13, TlsKeyExchangeGroup.X25519MLKEM768)]
	[Arguments(TestProtocol.Dtls13, TlsKeyExchangeGroup.MLKEM768)]
	public async Task FailedDecapsulation_EndsTheHandshakeWithInternalError(TestProtocol protocol, TlsKeyExchangeGroup group)
	{
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.KeyExchangeGroups = [group];
		DtlsServerOptions serverOptions = ServerOptions(protocol.Versions);
		serverOptions.KeyExchangeGroups = [group];
		using ProtocolPeers peers = new(protocol, clientOptions, WithCookie(protocol, serverOptions, cookieRequired: false));
		List<byte[]> serverFlight = peers.DeliverTo(peers.Server, peers.Start());
		// Disposing the client's key makes the decapsulation throw though the ciphertext has the right length.
		HandshakeContext context = HandshakeContextOf(peers.Client);
		KeyShare share = context.KeyShares is [{ } only] ? only : throw new InvalidOperationException("Not one key share.");
		(share.GetType().GetField("_key", BindingFlags.NonPublic | BindingFlags.Instance)?.GetValue(share) as IDisposable ?? throw new InvalidOperationException("No KEM key.")).Dispose();

		Exception? failure = null;
		try
		{
			peers.DeliverTo(peers.Client, serverFlight);
		}
		catch (Exception exception)
		{
			failure = exception;
		}

		// 10024-4.2-3: "If ML-KEM decapsulation fails for any other reason, the connection MUST be aborted with an internal_error alert."
		await Assert.That(failure).IsTypeOf<TlsException>();
		await Assert.That((failure as TlsException)?.Alert).IsEqualTo(TlsAlertDescription.InternalError);
		await Assert.That(peers.Client.Core.IsFaulted).IsTrue();
		await Assert.That(peers.Client.Core.HasPendingOutput).IsTrue();
	}
}
