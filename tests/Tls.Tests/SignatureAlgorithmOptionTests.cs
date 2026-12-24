using System.Net.Security;
using System.Security.Cryptography;
using Tls.Crypto;
using Tls.Engine;
using Tls.Protocol;
using Tls.Tests.Conformance;
using static Tls.Tests.Conformance.ConformanceHandshake;
using static Tls.Tests.Conformance.HandshakeEdits;

namespace Tls.Tests;

/// <summary>
/// The signature schemes that a client offers in signature_algorithms and signature_algorithms_cert when SignatureAlgorithms and CertificateSignatureAlgorithms list them (RFC 9846, Section 4.3.3), and what creating the configuration refuses, over TLS and DTLS.
/// </summary>
public class SignatureAlgorithmOptionTests : ProtocolTestBase
{
	/// <summary>Schemes in a non-default order, the last of which the server's P-256 key signs with; it includes the SHA-256 that 1.2 needs.</summary>
	private static readonly List<TlsSignatureScheme> Listed = [TlsSignatureScheme.RsaPssRsaeSha256, TlsSignatureScheme.Ed25519, TlsSignatureScheme.EcdsaSecp256r1Sha256];

	[Test]
	[Covers("9846-4.3.3-2")]
	[Covers("5246-7.4.1.4.1-3")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task SignatureAlgorithms_GoInTheClientHelloAsListed_AndTheServerSignsWithOne(TestProtocol protocol)
	{
		DtlsClientOptions options = ClientOptions(protocol);
		options.SignatureAlgorithms = Listed;
		ClientHello hello = FirstClientHello(protocol, options);
		using ProtocolPeers peers = new(protocol, options, ServerOptions());

		peers.Handshake();

		// The list goes in its order, as each of its schemes signs the handshakes of every version, and signature_algorithms_cert keeps the library's list for the versions offered.
		await Assert.That(Schemes(hello, ExtensionType.SignatureAlgorithms)).IsSequenceEqualTo((ushort[])[0x0804, 0x0807, 0x0403]);
		await Assert.That(Schemes(hello, ExtensionType.SignatureAlgorithmsCert)).IsSequenceEqualTo(protocol.Versions is DtlsProtocols.Dtls12 ? SignatureSchemes.Codes12 : SignatureSchemes.Codes);
		await Assert.That(peers.Client.IsHandshakeComplete).IsTrue();
	}

	[Test]
	[Covers("5246-7.4.3-2")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task ServerKeyExchangeSignedWithASchemeTheListLeavesOut_IsRefusedWithIllegalParameter(TestProtocol protocol)
	{
		// The list leaves out ecdsa_secp256r1_sha256, which the server's P-256 key signs with by default.
		// A (D)TLS 1.2 ECDSA scheme names the hash alone, so the server signs with ecdsa_secp384r1_sha384 instead.
		DtlsClientOptions options = ClientOptions(protocol);
		options.SignatureAlgorithms = [TlsSignatureScheme.EcdsaSecp384r1Sha384, TlsSignatureScheme.RsaPssRsaeSha256];
		ushort signed;
		using (ProtocolPeers listed = new(protocol, options, ServerOptions()))
		{
			List<(HandshakeType Type, byte[] Body)> sent = RecordMessages(listed.Server);
			listed.Handshake();
			signed = KeyExchangeMessages.ParseServerKeyExchange(Single(sent, HandshakeType.ServerKeyExchange), psk: false).Signature?.Scheme ?? 0;
		}

		using ProtocolPeers peers = new(protocol, options, ServerOptions());
		peers.Server.Core.OutgoingMessageFilter = (type, body) =>
		{
			if (type is not HandshakeType.ServerKeyExchange)
			{
				return body;
			}

			// A valid signature of client_random, server_random and ServerECDHParams (RFC 8422, Section 5.4) with the scheme that the list leaves out.
			HandshakeContext context = HandshakeContextOf(peers.Server);
			byte[] parameters = KeyExchangeMessages.ParseServerKeyExchange(body, psk: false).Parameters;
			using ECDsa key = TestCertificateFactory.PrivateEcdsaKey(Cert) ?? throw new InvalidOperationException("No ECDSA key.");
			byte[] signature = key.SignData([.. context.ClientRandom, .. context.ServerRandom, .. parameters], HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
			return KeyExchangeMessages.EncodeEcdheServerKeyExchange(parameters, new SignedData((ushort)TlsSignatureScheme.EcdsaSecp256r1Sha256, signature));
		};

		TlsAlertDescription? alert = Refusal(peers, peers.Client);

		// RFC 5246, Section 7.4.3: the pair "MUST be a pair listed in that extension", which is the list the client was given.
		await Assert.That(signed).IsEqualTo((ushort)TlsSignatureScheme.EcdsaSecp384r1Sha384);
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Covers("9846-4.5.2-4")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ServerWhoseKeySignsNoListedScheme_FailsTheHandshake(TestProtocol protocol)
	{
		// (D)TLS 1.3 binds an ECDSA scheme to the curve, so the server's P-256 key signs ecdsa_secp256r1_sha256 alone, which the list leaves out.
		DtlsClientOptions options = ClientOptions(protocol);
		options.SignatureAlgorithms = [TlsSignatureScheme.EcdsaSecp384r1Sha384, TlsSignatureScheme.RsaPssRsaeSha256];
		using ProtocolPeers peers = new(protocol, options, ServerOptions());

		TlsAlertDescription? alert = Refusal(peers, peers.Server);

		// RFC 9846, Section 4.5.2: the server's CertificateVerify "MUST be one offered in the client's "signature_algorithms" extension", and the server has no chain whose key could sign one.
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.HandshakeFailure);
	}

	[Test]
	[Covers("9846-4.3.3-5")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task EmptyCertificateSignatureAlgorithms_SendsNoSignatureAlgorithmsCert(TestProtocol protocol)
	{
		DtlsClientOptions options = ClientOptions(protocol);
		options.SignatureAlgorithms = Listed;
		options.CertificateSignatureAlgorithms = [];
		ClientHello hello = FirstClientHello(protocol, options);
		using ProtocolPeers peers = new(protocol, options, ServerOptions());

		peers.Handshake();

		// RFC 9846, Section 4.3.3: "Implementations which have the same policy in both cases MAY omit the "signature_algorithms_cert" extension", and the server then holds its certificates to signature_algorithms; its self-signed ECDSA certificate fits the list.
		await Assert.That(hello.FindExtension(ExtensionType.SignatureAlgorithmsCert)).IsNull();
		await Assert.That(Schemes(hello, ExtensionType.SignatureAlgorithms)).IsSequenceEqualTo((ushort[])[0x0804, 0x0807, 0x0403]);
		await Assert.That(peers.Client.IsHandshakeComplete).IsTrue();
	}

	[Test]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task CertificateSignatureAlgorithms_GoInSignatureAlgorithmsCertAsListed(TestProtocol protocol)
	{
		DtlsClientOptions options = ClientOptions(protocol);
		options.CertificateSignatureAlgorithms = [TlsSignatureScheme.EcdsaSecp384r1Sha384, TlsSignatureScheme.EcdsaSecp256r1Sha256];
		ClientHello hello = FirstClientHello(protocol, options);
		using ProtocolPeers peers = new(protocol, options, ServerOptions());

		peers.Handshake();

		// signature_algorithms keeps the library's list for the versions offered.
		await Assert.That(Schemes(hello, ExtensionType.SignatureAlgorithmsCert)).IsSequenceEqualTo((ushort[])[0x0503, 0x0403]);
		await Assert.That(Schemes(hello, ExtensionType.SignatureAlgorithms)).IsSequenceEqualTo(SignatureSchemes.Codes);
		await Assert.That(peers.Client.IsHandshakeComplete).IsTrue();
	}

	[Test]
	[Covers("9846-4.3.3-2")]
	[Covers("9155-2-1")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task EmptySignatureAlgorithms_IsRefused(TestProtocol protocol)
	{
		DtlsClientOptions options = ClientOptions(protocol);
		options.SignatureAlgorithms = [];

		// RFC 9846, Section 4.3.3: a client that authenticates servers by certificate "MUST send the "signature_algorithms" extension"; RFC 9155, Section 2: "Clients MUST include the signature_algorithms extension".
		await Assert.That(Refused(protocol, options)).IsEqualTo((typeof(ArgumentException), nameof(DtlsClientOptions.SignatureAlgorithms)));
	}

	[Test]
	[Covers("9155-2-2")]
	[Arguments(TestProtocol.Tls, (ushort)0x0201)]
	[Arguments(TestProtocol.Tls, (ushort)0x0203)]
	[Arguments(TestProtocol.Dtls, (ushort)0x0201)]
	[Arguments(TestProtocol.Dtls, (ushort)0x0203)]
	public async Task UndefinedScheme_IsRefused(TestProtocol protocol, ushort code)
	{
		// rsa_pkcs1_sha1 and ecdsa_sha1, which RFC 9155, Section 2 has no client include ("Clients MUST NOT include MD5 and SHA-1 in this extension"), have no value of TlsSignatureScheme, and a cast is refused.
		DtlsClientOptions signatureOptions = ClientOptions(protocol);
		signatureOptions.SignatureAlgorithms = [TlsSignatureScheme.EcdsaSecp256r1Sha256, (TlsSignatureScheme)code];
		DtlsClientOptions certificateOptions = ClientOptions(protocol);
		certificateOptions.CertificateSignatureAlgorithms = [(TlsSignatureScheme)code];

		await Assert.That(Refused(protocol, signatureOptions)).IsEqualTo((typeof(ArgumentOutOfRangeException), nameof(DtlsClientOptions.SignatureAlgorithms)));
		await Assert.That(Refused(protocol, certificateOptions)).IsEqualTo((typeof(ArgumentOutOfRangeException), nameof(DtlsClientOptions.CertificateSignatureAlgorithms)));
	}

	[Test]
	[Covers("9963-3-1")]
	[MatrixDataSource]
	public async Task LegacyScheme_IsRefusedInBothLists([Matrix(TestProtocol.Tls, TestProtocol.Tls13, TestProtocol.Dtls, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix(TlsSignatureScheme.RsaPkcs1Sha256Legacy, TlsSignatureScheme.RsaPkcs1Sha384Legacy, TlsSignatureScheme.RsaPkcs1Sha512Legacy)] TlsSignatureScheme scheme)
	{
		// RFC 9963, Section 3: "Clients MUST NOT advertise these values in the signature_algorithms extension of the ClientHello", and they "are only defined for signatures in the client CertificateVerify message", so they name no certificate signature either.
		// They stay out even for a client that may sign with them.
		DtlsClientOptions signatureOptions = ClientOptions(protocol);
		signatureOptions.AllowLegacyRsaPkcs1ClientSignatures = true;
		signatureOptions.SignatureAlgorithms = [TlsSignatureScheme.EcdsaSecp256r1Sha256, scheme];
		DtlsClientOptions certificateOptions = ClientOptions(protocol);
		certificateOptions.AllowLegacyRsaPkcs1ClientSignatures = true;
		certificateOptions.CertificateSignatureAlgorithms = [TlsSignatureScheme.EcdsaSecp256r1Sha256, scheme];

		await Assert.That(Refused(protocol, signatureOptions)).IsEqualTo((typeof(ArgumentException), nameof(DtlsClientOptions.SignatureAlgorithms)));
		await Assert.That(Refused(protocol, certificateOptions)).IsEqualTo((typeof(ArgumentException), nameof(DtlsClientOptions.CertificateSignatureAlgorithms)));
	}

	[Test]
	[MatrixDataSource]
	public async Task ListOfVersion12Alone_LeavesOutTheSchemesThatSign13Alone([Matrix(TestProtocol.Tls, TestProtocol.Dtls)] TestProtocol protocol, [Matrix] bool narrowedBySuites)
	{
		// The client offers 1.2 alone because it enables 1.2 alone, or because its suites are all of 1.2.
		// draft-ietf-tls-mldsa defines the ML-DSA schemes for TLS 1.3, so they authenticate nothing of 1.2, in signature_algorithms or in signature_algorithms_cert.
		DtlsClientOptions options = ClientOptions(narrowedBySuites ? protocol : protocol.WithVersions(DtlsProtocols.Dtls12));
		options.CipherSuites = narrowedBySuites ? [TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256] : null;
		options.SignatureAlgorithms = [TlsSignatureScheme.MLDsa65, TlsSignatureScheme.EcdsaSecp256r1Sha256, TlsSignatureScheme.MLDsa44];
		options.CertificateSignatureAlgorithms = [TlsSignatureScheme.RsaPkcs1Sha256, TlsSignatureScheme.MLDsa87, TlsSignatureScheme.EcdsaSecp256r1Sha256];
		ClientHello hello = FirstClientHello(protocol, options);
		using ProtocolPeers peers = new(protocol, options, ServerOptions());

		peers.Handshake();

		await Assert.That(Schemes(hello, ExtensionType.SignatureAlgorithms)).IsSequenceEqualTo((ushort[])[0x0403]);
		await Assert.That(Schemes(hello, ExtensionType.SignatureAlgorithmsCert)).IsSequenceEqualTo((ushort[])[0x0401, 0x0403]);
		await Assert.That(peers.Client.NegotiatedProtocol).IsEqualTo(protocol.WithVersions(DtlsProtocols.Dtls12));
	}

	[Test]
	[MatrixDataSource]
	public async Task ListOf13SchemesAlone_IsRefusedWhenTheClientOffers12Alone([Matrix(TestProtocol.Tls12, TestProtocol.Tls13, TestProtocol.Dtls12, TestProtocol.Dtls13)] TestProtocol protocol)
	{
		// With 1.2 alone nothing of the list would be left to send, which must not widen to the defaults or to no extension.
		DtlsClientOptions signatureOptions = ClientOptions(protocol);
		signatureOptions.SignatureAlgorithms = [TlsSignatureScheme.MLDsa44, TlsSignatureScheme.MLDsa65];
		DtlsClientOptions certificateOptions = ClientOptions(protocol);
		certificateOptions.CertificateSignatureAlgorithms = [TlsSignatureScheme.MLDsa87];
		bool refused = protocol.Versions is DtlsProtocols.Dtls12;

		await Assert.That(Refused(protocol, signatureOptions)).IsEqualTo(refused ? (typeof(ArgumentException), nameof(DtlsClientOptions.SignatureAlgorithms)) : null);
		await Assert.That(Refused(protocol, certificateOptions)).IsEqualTo(refused ? (typeof(ArgumentException), nameof(DtlsClientOptions.CertificateSignatureAlgorithms)) : null);
	}

	[Test]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task SchemeListedTwice_IsRefused(TestProtocol protocol)
	{
		DtlsClientOptions signatureOptions = ClientOptions(protocol);
		signatureOptions.SignatureAlgorithms = [TlsSignatureScheme.EcdsaSecp256r1Sha256, TlsSignatureScheme.Ed25519, TlsSignatureScheme.EcdsaSecp256r1Sha256];
		DtlsClientOptions certificateOptions = ClientOptions(protocol);
		certificateOptions.CertificateSignatureAlgorithms = [TlsSignatureScheme.RsaPkcs1Sha256, TlsSignatureScheme.RsaPkcs1Sha256];

		await Assert.That(Refused(protocol, signatureOptions)).IsEqualTo((typeof(ArgumentException), nameof(DtlsClientOptions.SignatureAlgorithms)));
		await Assert.That(Refused(protocol, certificateOptions)).IsEqualTo((typeof(ArgumentException), nameof(DtlsClientOptions.CertificateSignatureAlgorithms)));
	}

	[Test]
	[Covers("9846-4.3.3-6")]
	[Arguments(TestProtocol.Tls13, true)]
	[Arguments(TestProtocol.Tls12, false)]
	[Arguments(TestProtocol.Dtls13, true)]
	[Arguments(TestProtocol.Dtls12, false)]
	public async Task RsaPkcs1Alone_IsRefusedWhenTls13IsEnabled(TestProtocol protocol, bool refused)
	{
		// RFC 9846, Section 4.3.3: the rsa_pkcs1_* schemes "MAY appear in "signature_algorithms"", for certificates, but sign no TLS 1.3 handshake message, so a list of them alone would leave a TLS 1.3 server nothing to sign its CertificateVerify with.
		// TLS 1.2 signs handshakes with them.
		DtlsClientOptions options = ClientOptions(protocol);
		options.SignatureAlgorithms = [TlsSignatureScheme.RsaPkcs1Sha256, TlsSignatureScheme.RsaPkcs1Sha384];

		await Assert.That(Refused(protocol, options)).IsEqualTo(refused ? (typeof(ArgumentException), nameof(DtlsClientOptions.SignatureAlgorithms)) : null);
	}

	[Test]
	[Covers("9325-4.5-6")]
	[Arguments(TestProtocol.Tls12, true)]
	[Arguments(TestProtocol.Tls, true)]
	[Arguments(TestProtocol.Tls13, false)]
	[Arguments(TestProtocol.Dtls12, true)]
	[Arguments(TestProtocol.Dtls, true)]
	[Arguments(TestProtocol.Dtls13, false)]
	public async Task ListWithoutSha256_IsRefusedWhenTls12IsEnabled(TestProtocol protocol, bool refused)
	{
		// RFC 9325, Section 4.5: "Clients MUST indicate to servers that they request SHA-256 by using the "Signature Algorithms" extension defined in TLS 1.2", which the configuration checks whenever TLS 1.2 or DTLS 1.2 is enabled.
		DtlsClientOptions options = ClientOptions(protocol);
		options.SignatureAlgorithms = [TlsSignatureScheme.EcdsaSecp384r1Sha384, TlsSignatureScheme.Ed25519, TlsSignatureScheme.RsaPssRsaeSha512];

		await Assert.That(Refused(protocol, options)).IsEqualTo(refused ? (typeof(ArgumentException), nameof(DtlsClientOptions.SignatureAlgorithms)) : null);
	}

	internal static List<ushort> Schemes(ClientHello hello, ExtensionType type)
	{
		return ExtensionCodec.ParseUInt16List(hello.FindExtension(type) ?? []);
	}

	/// <summary>The type and parameter name of what creating a client configuration of <paramref name="protocol" /> throws, or null when it succeeds.</summary>
	internal static (Type Type, string? ParameterName)? Refused(TestProtocol protocol, DtlsClientOptions options)
	{
		try
		{
			ProtocolPeers.CreateClientConfiguration(protocol, options).Dispose();
			return null;
		}
		catch (ArgumentException exception)
		{
			return (exception.GetType(), exception.ParamName);
		}
	}
}

/// <summary>The signature schemes of the ClientHelloInner of Encrypted Client Hello, which SignatureAlgorithms lists as it does those of every ClientHello.</summary>
public class SignatureAlgorithmOptionEchTests : EncryptedClientHelloTestBase
{
	[Test]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task ClientHelloInner_CarriesTheList(TestProtocol protocol)
	{
		// A list goes in both ClientHellos as it is, RSASSA-PKCS1-v1_5 included, though the ClientHelloInner offers (D)TLS 1.3 alone.
		DtlsClientOptions options = ClientOptions(ConfigList, protocol);
		options.SignatureAlgorithms = [TlsSignatureScheme.EcdsaSecp256r1Sha256, TlsSignatureScheme.RsaPkcs1Sha256, TlsSignatureScheme.RsaPssRsaeSha256];
		(ClientHello outer, byte[] body) = ReadClientHelloWithBody(protocol, ProtocolPeers.FirstFlight(protocol, options).Single());
		(ClientHello inner, _, TestHpkeContext context) = Open(outer, body);
		context.Dispose();
		using ProtocolPeers peers = Peers(protocol, options, ServerOptions(protocol, cookieRequired: false));

		peers.Handshake();

		await Assert.That(SignatureAlgorithmOptionTests.Schemes(inner, ExtensionType.SignatureAlgorithms)).IsSequenceEqualTo((ushort[])[0x0403, 0x0401, 0x0804]);
		await Assert.That(SignatureAlgorithmOptionTests.Schemes(outer, ExtensionType.SignatureAlgorithms)).IsSequenceEqualTo((ushort[])[0x0403, 0x0401, 0x0804]);
		await Assert.That(peers.Client.IsEncryptedClientHelloAccepted).IsTrue();
	}

	[Test]
	[Covers("9849-5.1-2")]
	[Covers("9849-10.5-7")]
	[MatrixDataSource]
	public async Task DefaultList_IsThatOfTheClientHelloOuterAndCompressed([Matrix(TestProtocol.Tls, TestProtocol.Dtls)] TestProtocol protocol, [Matrix] bool grease)
	{
		// By default signature_algorithms goes by the versions that the client offers, not by those of each ClientHello: the ClientHelloInner, which offers (D)TLS 1.3 alone, lists what the ClientHelloOuter lists, RSASSA-PKCS1-v1_5 and the GREASE value included, so ech_outer_extensions references it (RFC 9849, Section 5.1).
		// The rsa_pkcs1_* schemes still sign no 1.3 handshake message (RFC 9846, Section 4.3.3).
		DtlsClientOptions options = ClientOptions(ConfigList, protocol);
		options.UseGrease = grease;
		(ClientHello outer, byte[] body) = ReadClientHelloWithBody(protocol, ProtocolPeers.FirstFlight(protocol, options).Single());
		(ClientHello inner, byte[] encoded, TestHpkeContext context) = Open(outer, body);
		context.Dispose();
		ClientHello encodedHello = ClientHello.Parse(encoded, out _, protocol.IsStream);
		using ProtocolPeers peers = Peers(protocol, options, ServerOptions(protocol, cookieRequired: false));

		peers.Handshake();

		byte[] algorithms = inner.FindExtension(ExtensionType.SignatureAlgorithms) ?? [];
		List<ushort> innerSchemes = ExtensionCodec.ParseUInt16List(algorithms);
		await Assert.That(algorithms).IsSequenceEqualTo(outer.FindExtension(ExtensionType.SignatureAlgorithms) ?? []);
		await Assert.That(innerSchemes.Where(static scheme => !Grease.IsReserved(scheme))).IsSequenceEqualTo(SignatureSchemes.Codes);
		await Assert.That(innerSchemes.Exists(static scheme => Grease.IsReserved(scheme))).IsEqualTo(grease);
		await Assert.That(innerSchemes).Contains((ushort)TlsSignatureScheme.RsaPkcs1Sha256);
		await Assert.That(innerSchemes).Contains((ushort)TlsSignatureScheme.RsaPkcs1Sha384);
		await Assert.That(innerSchemes).Contains((ushort)TlsSignatureScheme.RsaPkcs1Sha512);
		await Assert.That(encodedHello.FindExtension(ExtensionType.SignatureAlgorithms)).IsNull();
		await Assert.That(EchClientHello.ParseOuterExtensions(encodedHello.FindExtension(ExtensionType.EchOuterExtensions) ?? [])).Contains((ushort)ExtensionType.SignatureAlgorithms);
		List<ushort> innerVersions = ExtensionCodec.ParseUInt16List(inner.FindExtension(ExtensionType.SupportedVersions) ?? [], lengthSize: 1);
		await Assert.That(innerVersions.Where(static version => !Grease.IsReserved(version))).IsSequenceEqualTo([ProtocolVersion.Version13(protocol.IsStream)]);
		await Assert.That(peers.Client.IsEncryptedClientHelloAccepted).IsTrue();
	}
}
