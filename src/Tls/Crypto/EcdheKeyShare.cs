using CryptoBase.Abstractions.KeyAgreements;

namespace Tls.Crypto;

/// <summary>ECDHE: the key_exchange (or 1.2 ECPoint) is the public key, and the shared secret is the key agreement's output.</summary>
/// <remarks>
/// NIST curves and curveSM2 encode public keys as uncompressed points and derive the secret from the shared point's x-coordinate (RFC 9846, Sections 4.3.8.2 and 7.4.2; RFC 8422, Sections 5.4.1 and 5.10; RFC 8998, Section 3.3.1).
/// X25519 and X448 send and share raw u-coordinates (RFC 7748, Sections 6.1 and 6.2; RFC 8422, Section 5.4).
/// </remarks>
internal sealed class EcdheKeyShare<TKeyAgreement> : KeyShare where TKeyAgreement : class, IKeyAgreement<TKeyAgreement>
{
	private readonly TKeyAgreement _key;

	public EcdheKeyShare(TlsKeyExchangeGroup group) : this(group, TKeyAgreement.GenerateKey())
	{
	}

	/// <summary>A key share that takes ownership of <paramref name="key" />; tests use it with known keys.</summary>
	//= 8422-5.1.2-1
	public EcdheKeyShare(TlsKeyExchangeGroup group, TKeyAgreement key) : base(group)
	{
		_key = key;
		_key.ExportPublicKey(PublicKey);
	}

	public override byte[] PublicKey { get; } = new byte[TKeyAgreement.PublicKeyLength];

	/// <remarks>
	/// The key agreement refuses a key of the wrong length, a point off the curve, and an X25519 or X448 key that gives the all-zero secret, checked without branching on the secret (RFC 7748, Sections 6.1 and 6.2).
	/// </remarks>
	//= 7748-6.1-2 7748-6.2-1 7748-7-1 8422-5.1.2-1 8422-5.1.2-2 8422-5.10-1 8422-5.10-2 8422-5.11-1 8422-5.11-2 8422-5.11-3 9846-4.3.8.2-1
	//= 9846-7.4.2-1 9846-7.4.2-3
	public override byte[]? DeriveSharedSecret(ReadOnlySpan<byte> peerKeyExchange)
	{
		// A refused key leaves the secret unwritten, so nothing needs erasing.
		byte[] secret = new byte[TKeyAgreement.SharedSecretLength];
		return _key.TryDeriveSharedSecret(peerKeyExchange, secret) ? secret : null;
	}

	public override void Dispose()
	{
		_key.Dispose();
	}
}
