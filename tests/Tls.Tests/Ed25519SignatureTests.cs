using CryptoBase.Signatures.EdDsa;
using CryptoBase.X509;

namespace Tls.Tests;

public class Ed25519SignatureTests() : EdDsaSignatureTests<Ed25519>(Ed25519.GenerateKey, TestCertificateFactory.CreateEd25519SelfSigned, (ushort)TlsSignatureScheme.Ed25519, "302A300506032B6570032100")
{
	[Test]
	[Covers("8422-2.1-1")]
	[Covers("8422-2.1-2")]
	[Covers("8422-5.3-2")]
	[Covers("8422-5.9-4")]
	[Covers("8422-5.10-5")]
	[Covers("8422-5.10-7")]
	// RFC 9846, Section 11 marks ed25519 as Recommended, which the client's defaults offer and accept.
	[Covers("9846-11-C1")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public Task Ed25519Server_SignsWithEd25519(TestProtocol protocol)
	{
		return AssertServerSignsWithItsSchemeAsync(protocol);
	}

	[Test]
	[Covers("8422-3.1-1")]
	[Covers("8422-5.6-1")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public Task Ed25519Client_SignsItsCertificateVerifyWithEd25519(TestProtocol protocol)
	{
		return AssertClientSignsItsCertificateVerifyWithItsSchemeAsync(protocol);
	}

	[Test]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public Task Ed25519RawPublicKeys_AuthenticateBothSides(TestProtocol protocol)
	{
		return AssertRawPublicKeysAuthenticateBothSidesAsync(protocol);
	}

	[Test]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public Task Ed25519LeafOfAnEcdsaRoot_IsValidatedByThePlatform(TestProtocol protocol)
	{
		return AssertLeafOfAnEcdsaRootIsValidatedByThePlatformAsync(protocol);
	}

	[Test]
	[Covers("8422-5.9-4")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public Task ClientThatListsNoEd25519_IsRefusedByAServerWhoseKeyIsEd25519(TestProtocol protocol)
	{
		return AssertClientThatListsNoSchemeOfTheServerIsRefusedAsync(protocol);
	}

	[Test]
	[RunsTls]
	[RunsDtls]
	[Covers("8422-5.9-4")]
	[Covers("8422-5.9-6")]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public Task Ed25519Key_TakesItsOwnSchemeAlone(DtlsProtocols protocol)
	{
		return AssertOwnSchemeOnlyAsync(protocol, PublicKeyAlgorithm.Ed25519, TlsSignatureScheme.Ed448, "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
	}

	[Test]
	[RunsTls]
	[RunsDtls]
	[Covers("8422-5.10-5")]
	[Arguments("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "", "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")]
	[Arguments("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb", "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72", "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00")]
	[Arguments("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7", "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "af82", "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a")]
	public async Task Ed25519Signature_MatchesRfc8032(string secretKey, string publicKey, string message, string signature)
	{
		using Ed25519 signer = Ed25519.ImportPrivateKey(Convert.FromHexString(secretKey));
		await AssertSignatureAsync(signer, publicKey, message, signature);
	}

	[Test]
	[RunsTls]
	[RunsDtls]
	[Covers("9846-4.5.2-8")]
	[Covers("9846-4.5.2-9")]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public Task InvalidEd25519Signature_IsRefusedWithDecryptError(DtlsProtocols protocol)
	{
		return AssertInvalidSignatureRefusedAsync(protocol, 0xf0);
	}
}
