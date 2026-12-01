using CryptoBase.Abstractions.Signatures;

namespace Tls.Tests;

/// <summary>
/// An application's own key that signs with <paramref name="key" /> and exports <paramref name="subjectPublicKeyInfo" /> of an id-RSASSA-PSS key, whose parameters CryptoBase's RsaKey may not import.
/// Over an rsaEncryption key it reports algorithms that those parameters rule out.
/// </summary>
internal sealed class ApplicationPssKey(ISignatureKey key, byte[] subjectPublicKeyInfo) : ISignatureKey
{
	public bool HasPrivateKey => key.HasPrivateKey;

	public int SubjectPublicKeyInfoLength => subjectPublicKeyInfo.Length;

	public int Pkcs8PrivateKeyLength => throw new InvalidOperationException("The key exports no PKCS #8.");

	public bool Supports(SignatureAlgorithm algorithm)
	{
		return key.Supports(algorithm);
	}

	public int GetMaxSignatureLength(SignatureAlgorithm algorithm)
	{
		return key.GetMaxSignatureLength(algorithm);
	}

	public int Sign(SignatureAlgorithm algorithm, ReadOnlySpan<byte> message, Span<byte> destination)
	{
		return key.Sign(algorithm, message, destination);
	}

	public bool Verify(SignatureAlgorithm algorithm, ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature)
	{
		return key.Verify(algorithm, message, signature);
	}

	public int ExportSubjectPublicKeyInfo(Span<byte> destination)
	{
		subjectPublicKeyInfo.CopyTo(destination);
		return subjectPublicKeyInfo.Length;
	}

	public int ExportPkcs8PrivateKey(Span<byte> destination)
	{
		throw new InvalidOperationException("The key exports no PKCS #8.");
	}

	public void Dispose()
	{
		key.Dispose();
	}
}
