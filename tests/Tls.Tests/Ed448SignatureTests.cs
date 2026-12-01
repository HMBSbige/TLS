using CryptoBase.Signatures.EdDsa;
using Tls.Crypto;

namespace Tls.Tests;

public class Ed448SignatureTests() : EdDsaSignatureTests<Ed448>(Ed448.GenerateKey, TestCertificateFactory.CreateEd448SelfSigned, (ushort)SignatureScheme.Ed448)
{
	[Test]
	[Covers("8422-2.1-1")]
	[Covers("8422-2.1-2")]
	[Covers("8422-5.3-2")]
	[Covers("8422-5.9-5")]
	[Covers("8422-5.10-7")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public Task Ed448Server_SignsWithEd448(TestProtocol protocol)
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
	public Task Ed448Client_SignsItsCertificateVerifyWithEd448(TestProtocol protocol)
	{
		return AssertClientSignsItsCertificateVerifyWithItsSchemeAsync(protocol);
	}

	[Test]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public Task Ed448RawPublicKeys_AuthenticateBothSides(TestProtocol protocol)
	{
		return AssertRawPublicKeysAuthenticateBothSidesAsync(protocol);
	}

	[Test]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public Task Ed448LeafOfAnEcdsaRoot_IsValidatedByThePlatform(TestProtocol protocol)
	{
		return AssertLeafOfAnEcdsaRootIsValidatedByThePlatformAsync(protocol);
	}

	[Test]
	[Covers("8422-5.9-5")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public Task ClientThatListsNoEd448_IsRefusedByAServerWhoseKeyIsEd448(TestProtocol protocol)
	{
		return AssertClientThatListsNoSchemeOfTheServerIsRefusedAsync(protocol);
	}
}
