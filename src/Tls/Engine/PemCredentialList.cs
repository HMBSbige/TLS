using CryptoBase.X509;
using System.Buffers;
using System.Security.Cryptography;
using Tls.Protocol;

namespace Tls.Engine;

/// <summary>The certification paths of a PEM text (draft-ietf-tls-trust-anchor-ids-08, Sections 7.3 and 7.5).</summary>
internal static class PemCredentialList
{
	private const string CertificateLabel = "CERTIFICATE";

	/// <summary>How the first line of a CERTIFICATE and of a CERTIFICATE PROPERTIES block begins.</summary>
	private const string BeginBoundary = $"-----BEGIN {CertificateLabel}";

	/// <summary>How the boundary lines of these blocks begin.</summary>
	private static readonly SearchValues<string> Boundaries = SearchValues.Create([BeginBoundary, $"-----END {CertificateLabel}"], StringComparison.Ordinal);

	/// <returns>The paths, in the order of the text; the properties are null for a plain certificate chain, which is one path (Section 7.4).</returns>
	/// <exception cref="ArgumentException">As for <see cref="TlsCertificateContext.CreateAllFromPem" />.</exception>
	//= draft-ietf-tls-trust-anchor-ids-08-7.3-1 draft-ietf-tls-trust-anchor-ids-08-7.3-2 draft-ietf-tls-trust-anchor-ids-08-7.3-3 draft-ietf-tls-trust-anchor-ids-08-7.3-6
	//= draft-ietf-tls-trust-anchor-ids-08-7.3-7 draft-ietf-tls-trust-anchor-ids-08-7.3-C1 draft-ietf-tls-trust-anchor-ids-08-7.5-1
	public static List<(CertificatePropertyList? Properties, List<Certificate> Chain)> Read(ReadOnlySpan<char> pem)
	{
		List<(CertificatePropertyList? Properties, List<Certificate> Chain)> paths = [];
		ReadOnlySpan<char> remaining = pem;
		while (PemEncoding.TryFind(remaining, out PemFields block))
		{
			(int start, int length) = block.Location.GetOffsetAndLength(remaining.Length);
			CheckSkipped(remaining.Slice(0, start));
			switch (remaining[block.Label])
			{
				case CertificatePropertyList.PemLabel when paths is [(null, _)]:
					throw new ArgumentException("The PEM text holds a certificate ahead of its first CERTIFICATE PROPERTIES block, with which each path begins (draft-ietf-tls-trust-anchor-ids-08, Section 7.5).", nameof(pem));
				case CertificatePropertyList.PemLabel:
					paths.Add((Decode(remaining, block, static data => CertificatePropertyList.Parse(data)), []));
					break;
				case CertificateLabel:
					if (paths is [])
					{
						paths.Add((null, []));
					}

					paths[^1].Chain.Add(Decode(remaining, block, static data => Certificate.Decode(data)));
					break;
			}

			remaining = remaining.Slice(start + length);
		}

		CheckSkipped(remaining);
		if (paths is [])
		{
			throw new ArgumentException("The PEM text holds no certificate.", nameof(pem));
		}

		return paths.TrueForAll(static path => path.Chain is not []) ? paths : throw new ArgumentException("The PEM text holds a CERTIFICATE PROPERTIES block that no certificate follows (draft-ietf-tls-trust-anchor-ids-08, Section 7.3).", nameof(pem));
	}

	/// <summary>Refuses text that PemEncoding passed over if it holds a boundary line, as that of a block that lacks its other one or whose data is no base64, or ends within the first line of a block.</summary>
	private static void CheckSkipped(ReadOnlySpan<char> pem)
	{
		ReadOnlySpan<char> lastLine = pem.Slice(pem.LastIndexOf('\n') + 1);
		if (pem.ContainsAny(Boundaries) || (!lastLine.IsEmpty && BeginBoundary.StartsWith(lastLine)))
		{
			throw new ArgumentException("The PEM text holds a block that is cut off or damaged.", nameof(pem));
		}
	}

	private static T Decode<T>(ReadOnlySpan<char> pem, PemFields block, Func<byte[], T> decode)
	{
		byte[] data = new byte[block.DecodedDataLength];
		Convert.TryFromBase64Chars(pem[block.Base64Data], data, out _);
		try
		{
			return decode(data);
		}
		catch (Exception exception) when (exception is AlertException or ArgumentException)
		{
			throw new ArgumentException($"A {pem[block.Label]} block of the PEM text does not decode.", nameof(pem), exception);
		}
	}
}
