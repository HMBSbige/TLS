using CryptoBase.Kems.Hybrid;
using CryptoBase.Kems.MLKem;
using CryptoBase.KeyAgreements.Ecdh;
using CryptoBase.KeyAgreements.Xdh;

namespace Tls.Crypto;

/// <summary>An ephemeral key exchange: ECDHE or, in 1.3, ML-KEM alone or in a hybrid with ECDHE.</summary>
/// <remarks>
/// An invalid peer key_exchange, such as a point off the curve or an X25519 or X448 key that gives the all-zero secret, yields null, which the handshake refuses with illegal_parameter (RFC 9846, Sections 4.3.8.2 and 7.4.2; RFC 8422, Section 5.11; RFC 10024, Section 4).
/// </remarks>
internal abstract class KeyShare(TlsKeyExchangeGroup group) : IDisposable
{
	public TlsKeyExchangeGroup Group { get; } = group;

	/// <summary>The key_exchange or ECPoint this side sends.</summary>
	public abstract byte[] PublicKey { get; }

	/// <summary>Groups usable with 1.2 ECDHE (RFC 8422, Section 5.1.1).</summary>
	//= 8422-5.9-3
	public static bool IsEcdhe(ushort group)
	{
		return group is (ushort)TlsKeyExchangeGroup.Secp256r1 or (ushort)TlsKeyExchangeGroup.Secp384r1 or (ushort)TlsKeyExchangeGroup.Secp521r1 or (ushort)TlsKeyExchangeGroup.X25519
			or (ushort)TlsKeyExchangeGroup.X448;
	}

	/// <summary>Whether a group uses ML-KEM, alone or in a hybrid; every other group, curveSM2 included, is ECDHE alone.</summary>
	public static bool UsesMLKem(TlsKeyExchangeGroup group)
	{
		return group is TlsKeyExchangeGroup.MLKEM512 or TlsKeyExchangeGroup.MLKEM768 or TlsKeyExchangeGroup.MLKEM1024
			or TlsKeyExchangeGroup.SecP256r1MLKEM768 or TlsKeyExchangeGroup.X25519MLKEM768 or TlsKeyExchangeGroup.SecP384r1MLKEM1024;
	}

	/// <summary>The length of the key_exchange that a client sends for <paramref name="group" />.</summary>
	public static int GetClientKeyExchangeLength(TlsKeyExchangeGroup group)
	{
		return group switch
		{
			TlsKeyExchangeGroup.Secp256r1 => EcdhP256.PublicKeyLength,
			TlsKeyExchangeGroup.Secp384r1 => EcdhP384.PublicKeyLength,
			TlsKeyExchangeGroup.Secp521r1 => EcdhP521.PublicKeyLength,
			TlsKeyExchangeGroup.CurveSM2 => EcdhSM2.PublicKeyLength,
			TlsKeyExchangeGroup.X25519 => X25519.PublicKeyLength,
			TlsKeyExchangeGroup.X448 => X448.PublicKeyLength,
			TlsKeyExchangeGroup.MLKEM512 => MLKem512.EncapsulationKeyLength,
			TlsKeyExchangeGroup.MLKEM768 => MLKem768.EncapsulationKeyLength,
			TlsKeyExchangeGroup.MLKEM1024 => MLKem1024.EncapsulationKeyLength,
			TlsKeyExchangeGroup.X25519MLKEM768 => X25519MLKem768.EncapsulationKeyLength,
			TlsKeyExchangeGroup.SecP256r1MLKEM768 => SecP256r1MLKem768.EncapsulationKeyLength,
			TlsKeyExchangeGroup.SecP384r1MLKEM1024 => SecP384r1MLKem1024.EncapsulationKeyLength,
			_ => throw new ArgumentOutOfRangeException(nameof(group))
		};
	}

	/// <summary>Generates a client key pair or an ECDHE server key pair.</summary>
	/// <remarks>
	/// X25519 and X448 are CryptoBase's RFC 7748 functions: a constant-time Montgomery ladder over the clamped scalar, with the peer's u-coordinate reduced modulo p (X25519 also masks its top bit).
	/// curveSM2 is plain ECDHE on the SM2 curve, not the SM2 key exchange protocol (RFC 8998, Section 3.4).
	/// </remarks>
	//= 9325-4.2.1-7 9846-4.3.8-8 9846-9.1-7 9846-9.1-8 9954-2-1 9954-3.2-3 9954-6-1
	public static KeyShare Generate(TlsKeyExchangeGroup group)
	{
		return group switch
		{
			TlsKeyExchangeGroup.Secp256r1 => new EcdheKeyShare<EcdhP256>(group),
			TlsKeyExchangeGroup.Secp384r1 => new EcdheKeyShare<EcdhP384>(group),
			TlsKeyExchangeGroup.Secp521r1 => new EcdheKeyShare<EcdhP521>(group),
			//= 8998-3.2.1-2 8998-3.4-1
			TlsKeyExchangeGroup.CurveSM2 => new EcdheKeyShare<EcdhSM2>(group),
			//= 7748-5-1 7748-5-2 7748-5-3 7748-5-4 7748-5-5 7748-6.1-1 9846-7.4.2-2
			TlsKeyExchangeGroup.X25519 => new EcdheKeyShare<X25519>(group),
			//= 7748-5-1 7748-5-2 7748-5-4 7748-5-6 7748-6.2-2 9846-7.4.2-2
			TlsKeyExchangeGroup.X448 => new EcdheKeyShare<X448>(group),
			TlsKeyExchangeGroup.MLKEM512 => new KemKeyShare<MLKem512>(group),
			TlsKeyExchangeGroup.MLKEM768 => new KemKeyShare<MLKem768>(group),
			TlsKeyExchangeGroup.MLKEM1024 => new KemKeyShare<MLKem1024>(group),
			//= 7748-5-1 7748-5-2 7748-5-3 7748-5-4 7748-5-5 7748-6.1-1 9846-7.4.2-2
			TlsKeyExchangeGroup.X25519MLKEM768 => new KemKeyShare<X25519MLKem768>(group),
			TlsKeyExchangeGroup.SecP256r1MLKEM768 => new KemKeyShare<SecP256r1MLKem768>(group),
			TlsKeyExchangeGroup.SecP384r1MLKEM1024 => new KemKeyShare<SecP384r1MLKem1024>(group),
			_ => throw new ArgumentOutOfRangeException(nameof(group))
		};
	}

	/// <summary>Answers a 1.3 client's key_exchange; null when it is invalid (illegal_parameter).</summary>
	//= 9846-4.3.8.2-1
	public static (byte[] KeyExchange, byte[] SharedSecret)? Respond(TlsKeyExchangeGroup group, ReadOnlySpan<byte> clientKeyExchange)
	{
		return group switch
		{
			TlsKeyExchangeGroup.MLKEM512 => KemKeyShare<MLKem512>.Encapsulate(clientKeyExchange),
			TlsKeyExchangeGroup.MLKEM768 => KemKeyShare<MLKem768>.Encapsulate(clientKeyExchange),
			TlsKeyExchangeGroup.MLKEM1024 => KemKeyShare<MLKem1024>.Encapsulate(clientKeyExchange),
			TlsKeyExchangeGroup.X25519MLKEM768 => KemKeyShare<X25519MLKem768>.Encapsulate(clientKeyExchange),
			TlsKeyExchangeGroup.SecP256r1MLKEM768 => KemKeyShare<SecP256r1MLKem768>.Encapsulate(clientKeyExchange),
			TlsKeyExchangeGroup.SecP384r1MLKEM1024 => KemKeyShare<SecP384r1MLKem1024>.Encapsulate(clientKeyExchange),
			_ => RespondEcdhe(group, clientKeyExchange)
		};
	}

	/// <summary>The shared secret from the peer's key_exchange; null when it is invalid.
	/// The caller must erase the secret after use.</summary>
	public abstract byte[]? DeriveSharedSecret(ReadOnlySpan<byte> peerKeyExchange);

	/// <summary>Erases the private keys.</summary>
	public abstract void Dispose();

	/// <summary>An ECDHE server answers with a fresh key pair of its own (RFC 9846, Section 4.3.8.2).</summary>
	//= 9325-7.4-3 9846-4.3.8-12
	private static (byte[] KeyExchange, byte[] SharedSecret)? RespondEcdhe(TlsKeyExchangeGroup group, ReadOnlySpan<byte> clientKeyExchange)
	{
		using KeyShare share = Generate(group);
		return share.DeriveSharedSecret(clientKeyExchange) is { } secret ? (share.PublicKey, secret) : null;
	}
}
