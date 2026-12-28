using CryptoBase.Abstractions.Signatures;
using CryptoBase.Signatures;
using CryptoBase.X509;
using Tls.Protocol;

namespace Tls.BogoShim;

/// <summary>Loads the runner's credential files: a PEM chain from the leaf up, without the root, and a PKCS #8 private key, which a raw public key has alone.</summary>
internal static class PemCredentials
{
	/// <summary>
	/// Loads the chain of <paramref name="certFile" /> and the key of <paramref name="keyFile" /> as a certificate context, which keeps the key by reference; the caller disposes the key once no context uses it.
	/// With <paramref name="requireAcceptableIssuer" /> (-must-match-issuer), the context goes only to a peer that names a CA of the chain or asks for its trust anchor, which <paramref name="properties" /> (-cert-properties) identify.
	/// </summary>
	/// <exception cref="UnimplementedException">Certificate decoding fails or the key format is unsupported.</exception>
	/// <exception cref="ArgumentException">The library refuses the chain or the key.</exception>
	/// <exception cref="NotSupportedException">The library refuses the chain or the key.</exception>
	public static (TlsCertificateContext Context, ISignatureKey Key) Load(string certFile, string keyFile, bool requireAcceptableIssuer, CertificatePropertyList? properties)
	{
		Certificate[] chain;
		try
		{
			chain = Certificate.DecodePemAll(File.ReadAllText(certFile));
		}
		catch (ArgumentException exception)
		{
			throw new UnimplementedException(Capabilities.CredentialFormat, $"Cannot load the certificates in {certFile}: {exception.Message}");
		}

		if (chain.Length is 0)
		{
			throw new ShimException($"No certificate in {certFile}.");
		}

		ISignatureKey key = LoadKey(keyFile);
		try
		{
			return (TlsCertificateContext.Create(chain, key, requireAcceptableIssuer, properties?.TrustAnchorId, properties?.TrustAnchorGroups), key);
		}
		catch
		{
			key.Dispose();
			throw;
		}
	}

	/// <summary>Loads a private key, which the runner writes as a PKCS #8 PEM block.</summary>
	/// <exception cref="UnimplementedException">PEM key import rejects the encoding or algorithm.</exception>
	public static ISignatureKey LoadKey(string keyFile)
	{
		try
		{
			return SignatureKey.ImportFromPem(File.ReadAllText(keyFile));
		}
		catch (Exception exception) when (exception is ArgumentException or NotSupportedException)
		{
			throw new UnimplementedException(Capabilities.CredentialFormat, $"Cannot load the private key in {keyFile}: {exception.Message}");
		}
	}
}
