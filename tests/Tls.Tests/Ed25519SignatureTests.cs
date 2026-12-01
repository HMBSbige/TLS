using CryptoBase.Signatures.EdDsa;
using Tls.Crypto;

namespace Tls.Tests;

public class Ed25519SignatureTests() : EdDsaSignatureTests<Ed25519>(Ed25519.GenerateKey, TestCertificateFactory.CreateEd25519SelfSigned, (ushort)SignatureScheme.Ed25519)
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

	/// <summary>Formats signature schemes as comma-separated four-digit hexadecimal codes.</summary>
	/// <remarks>It is not on the generic base because the ShangMi conformance tests use it too.</remarks>
	internal static string Codes(IEnumerable<ushort> schemes)
	{
		return string.Join(",", schemes.Select(static scheme => $"{scheme:X4}"));
	}
}
