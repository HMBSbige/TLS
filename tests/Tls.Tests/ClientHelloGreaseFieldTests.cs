using System.Net.Security;
using Tls.Protocol;
using Tls.Tests.Conformance;

namespace Tls.Tests;

/// <summary>
/// The fields that TlsClientHelloLayout.GreaseFields gives GREASE values (RFC 8701, Section 3.1), over TLS and DTLS.
/// </summary>
public class ClientHelloGreaseFieldTests : ProtocolTestBase
{
	[Test]
	[Covers("8701-3.1-1")]
	[MatrixDataSource]
	public async Task GreaseFields_PutGreaseInTheFieldsTheyName_AndNowhereElse(
		[Matrix(TestProtocol.Tls, TestProtocol.Dtls)] TestProtocol protocol,
		[Matrix(TlsGreaseFields.None, TlsGreaseFields.CipherSuites, TlsGreaseFields.Extensions, TlsGreaseFields.SupportedVersions, TlsGreaseFields.SupportedGroups, TlsGreaseFields.SupportedGroups | TlsGreaseFields.KeyShare, TlsGreaseFields.SignatureAlgorithms, TlsGreaseFields.CertificateSignatureAlgorithms, TlsGreaseFields.PskKeyExchangeModes, TlsGreaseFields.ApplicationProtocols, TlsGreaseFields.All)] TlsGreaseFields fields)
	{
		DtlsClientOptions options = ClientOptions(protocol);
		options.UseGrease = true;
		options.ApplicationProtocols = [SslApplicationProtocol.Http2];
		options.ClientHelloLayout = new TlsClientHelloLayout { GreaseFields = fields };
		ClientHello hello = ConformanceHandshake.FirstClientHello(protocol, options);
		using ProtocolPeers peers = new(protocol, options, ServerOptions());

		peers.Handshake();

		// RFC 8701, Section 3.1: a client "MAY" send GREASE values in each of these fields, so each goes on its own; the GREASE extensions go in twos, first and last.
		await Assert.That(Greased(hello)).IsEqualTo(fields);
		await Assert.That(hello.Extensions.Count(static extension => Grease.IsReserved(extension.Type))).IsEqualTo(fields.HasFlag(TlsGreaseFields.Extensions) ? 2 : 0);
		await Assert.That(peers.Client.IsHandshakeComplete).IsTrue();
	}

	[Test]
	[Covers("8701-3.1-4")]
	[Covers("9846-4.3.8-10")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task GreaseKeyShareWithoutGreaseGroup_IsRefused(TestProtocol protocol)
	{
		DtlsClientOptions options = ClientOptions(protocol);
		options.UseGrease = true;
		options.ClientHelloLayout = new TlsClientHelloLayout { GreaseFields = TlsGreaseFields.KeyShare | TlsGreaseFields.CipherSuites };

		// RFC 8701, Section 3.1 draws the GREASE key shares from the GREASE groups in supported_groups, and RFC 9846, Section 4.3.8 forbids key shares for groups not listed there.
		await Assert.That(SignatureAlgorithmOptionTests.Refused(protocol, options)).IsEqualTo((typeof(ArgumentException), nameof(TlsClientHelloLayout.GreaseFields)));
	}

	[Test]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task GreaseFieldsWithoutUseGrease_IsRefused(TestProtocol protocol)
	{
		DtlsClientOptions options = ClientOptions(protocol);
		options.ClientHelloLayout = new TlsClientHelloLayout { GreaseFields = TlsGreaseFields.All };
		DtlsClientOptions undefined = ClientOptions(protocol);
		undefined.UseGrease = true;
		undefined.ClientHelloLayout = new TlsClientHelloLayout { GreaseFields = (TlsGreaseFields)0x400 };

		await Assert.That(SignatureAlgorithmOptionTests.Refused(protocol, options)).IsEqualTo((typeof(ArgumentException), nameof(TlsClientHelloLayout.GreaseFields)));
		await Assert.That(SignatureAlgorithmOptionTests.Refused(protocol, undefined)).IsEqualTo((typeof(ArgumentOutOfRangeException), nameof(TlsClientHelloLayout.GreaseFields)));
	}

	private static TlsGreaseFields Greased(ClientHello hello)
	{
		TlsGreaseFields fields = TlsGreaseFields.None;
		if (hello.CipherSuites.Exists(Grease.IsReserved))
		{
			fields |= TlsGreaseFields.CipherSuites;
		}

		if (hello.Extensions.Exists(static extension => Grease.IsReserved(extension.Type)))
		{
			fields |= TlsGreaseFields.Extensions;
		}

		fields |= Has(ExtensionType.SupportedVersions, TlsGreaseFields.SupportedVersions, static data => ExtensionCodec.ParseUInt16List(data, 1).Exists(Grease.IsReserved));
		fields |= Has(ExtensionType.SupportedGroups, TlsGreaseFields.SupportedGroups, static data => ExtensionCodec.ParseUInt16List(data).Exists(Grease.IsReserved));
		fields |= Has(ExtensionType.KeyShare, TlsGreaseFields.KeyShare, static data => ExtensionCodec.ParseClientKeyShares(data).Exists(static share => Grease.IsReserved(share.Group)));
		fields |= Has(ExtensionType.SignatureAlgorithms, TlsGreaseFields.SignatureAlgorithms, static data => ExtensionCodec.ParseUInt16List(data).Exists(Grease.IsReserved));
		fields |= Has(ExtensionType.SignatureAlgorithmsCert, TlsGreaseFields.CertificateSignatureAlgorithms, static data => ExtensionCodec.ParseUInt16List(data).Exists(Grease.IsReserved));
		fields |= Has(ExtensionType.PskKeyExchangeModes, TlsGreaseFields.PskKeyExchangeModes, static data => ExtensionCodec.ParseByteList(data).Any(static mode => mode is not (0 or 1)));
		fields |= Has(ExtensionType.ApplicationLayerProtocolNegotiation, TlsGreaseFields.ApplicationProtocols, static data => ExtensionCodec.ParseApplicationProtocols(data).Exists(static protocol => Grease.IsReserved(protocol.Protocol.Span)));
		return fields;

		TlsGreaseFields Has(ExtensionType type, TlsGreaseFields field, Func<byte[], bool> greased)
		{
			return hello.FindExtension(type) is { } data && greased(data) ? field : TlsGreaseFields.None;
		}
	}
}
