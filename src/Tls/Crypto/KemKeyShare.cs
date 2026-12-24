using CryptoBase.Abstractions.Kems;
using System.Security.Cryptography;
using Tls.Protocol;

namespace Tls.Crypto;

/// <summary>
/// A group that CryptoBase implements as one KEM, with the group's encodings and shared secret: ML-KEM alone (draft-ietf-tls-mlkem), or in a hybrid with ECDHE (RFC 10024).
/// The client's key_exchange is the encapsulation key, the server's the ciphertext.
/// </summary>
/// <remarks>
/// The KEM refuses encapsulation keys that fail FIPS 203, Section 7.2, and ECDHE parts that fail the checks of RFC 10024, Section 4.2.
/// A well-formed ciphertext not made for the key decapsulates to a pseudorandom secret (implicit rejection, FIPS 203, Algorithm 18), so the handshake fails later on the derived keys.
/// </remarks>
//= 9954-2-1 9954-6-1
internal sealed class KemKeyShare<TKem> : KeyShare where TKem : class, IKem<TKem>
{
	private readonly TKem _key = TKem.GenerateKey();

	/// <summary>The client side: a fresh key pair.</summary>
	//= 9954-2-2 9954-3.2-1 9954-3.2-2 9954-3.2-4 9954-3.2-5
	//= draft-ietf-tls-mlkem-11-4.2-C1
	public KemKeyShare(TlsKeyExchangeGroup group) : base(group)
	{
		try
		{
			_key.ExportEncapsulationKey(PublicKey);
		}
		catch
		{
			_key.Dispose();
			throw;
		}
	}

	public override byte[] PublicKey { get; } = new byte[TKem.EncapsulationKeyLength];

	/// <summary>The server side: encapsulates to the client's key.</summary>
	/// <returns>The key_exchange to send and the shared secret, or null when the client's key_exchange is invalid.</returns>
	//= 9846-4.3.8-12 9846-4.3.8.2-1 9954-2-3 9954-3.2-1 9954-3.2-2 9954-6-2 10024-4.2-1 10024-4.2-4 10024-4.3-1
	//= draft-ietf-tls-mlkem-11-4.2-1 draft-ietf-tls-mlkem-11-4.2-4 draft-ietf-tls-mlkem-11-4.2-5 draft-ietf-tls-mlkem-11-4.2-C1 draft-ietf-tls-mlkem-11-4.3-C1
	public static (byte[] KeyExchange, byte[] SharedSecret)? Encapsulate(ReadOnlySpan<byte> clientKeyExchange)
	{
		if (clientKeyExchange.Length != TKem.EncapsulationKeyLength)
		{
			return null;
		}

		TKem kem;
		try
		{
			kem = TKem.ImportEncapsulationKey(clientKeyExchange);
		}
		catch (ArgumentException)
		{
			return null;
		}

		using (kem)
		{
			byte[] ciphertext = new byte[TKem.CiphertextLength];
			byte[] secret = new byte[TKem.SharedSecretLength];
			try
			{
				kem.Encapsulate(ciphertext, secret);
			}
			catch
			{
				CryptographicOperations.ZeroMemory(secret);
				throw;
			}

			return (ciphertext, secret);
		}
	}

	/// <remarks>
	/// An invalid ciphertext length or ECDHE component yields null, which the handshake maps to illegal_parameter (RFC 10024, Sections 4.2 and 4.3; draft-ietf-tls-mlkem, Section 4.2).
	/// Other ML-KEM decapsulation failures require internal_error.
	/// </remarks>
	//= 9846-4.3.8.2-1 9954-3.2-1 9954-3.2-2 9954-6-2 10024-4.2-2 10024-4.2-3 10024-4.2-4 10024-4.3-1
	//= draft-ietf-tls-mlkem-11-4.2-2 draft-ietf-tls-mlkem-11-4.2-3 draft-ietf-tls-mlkem-11-4.3-C1
	public override byte[]? DeriveSharedSecret(ReadOnlySpan<byte> peerKeyExchange)
	{
		byte[] secret = new byte[TKem.SharedSecretLength];
		bool decapsulated;
		try
		{
			decapsulated = _key.TryDecapsulate(peerKeyExchange, secret);
		}
		catch (Exception exception) when (exception is ArgumentException or InvalidOperationException or CryptographicException)
		{
			CryptographicOperations.ZeroMemory(secret);
			throw AlertException.InternalError($"ML-KEM decapsulation failed: {exception.Message}");
		}

		if (!decapsulated)
		{
			CryptographicOperations.ZeroMemory(secret);
			return null;
		}

		return secret;
	}

	public override void Dispose()
	{
		_key.Dispose();
	}
}
