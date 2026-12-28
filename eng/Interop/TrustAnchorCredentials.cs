using CryptoBase.Abstractions.Signatures;
using CryptoBase.Signatures;
using CryptoBase.Signatures.Ecdsa;
using CryptoBase.X509;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Tls;
using Tls.Tests;

namespace Interop;

/// <summary>What one side of the trust anchor cases authenticates with: a certificate for each <see cref="TrustAnchorPath" />.</summary>
/// <param name="ListFile">The PEM credential list (draft-ietf-tls-trust-anchor-ids-08, Section 7.5) of the paths that only a peer that asks for them gets, the best first: all but the fallback. Their leaves share the key of <paramref name="Plain" />.</param>
/// <param name="TrustAnchorIds">The IDs of the paths in the list, in its order.</param>
/// <param name="Landmark">The certificate of <see cref="TrustAnchorPath.Landmark" />.</param>
/// <param name="Standalone">The certificate of <see cref="TrustAnchorPath.Standalone" />.</param>
/// <param name="Plain">The certificate of <see cref="TrustAnchorPath.Plain" />.</param>
/// <param name="Fallback">The certificate of <see cref="TrustAnchorPath.Fallback" />.</param>
internal sealed record TrustAnchorIdentity(string ListFile, string TrustAnchorIds, Certificate Landmark, Certificate Standalone, Credential Plain, Credential Fallback)
{
	public Certificate this[TrustAnchorPath path] => path switch
	{
		TrustAnchorPath.Landmark => Landmark,
		TrustAnchorPath.Standalone => Standalone,
		TrustAnchorPath.Plain => Plain.Certificate,
		TrustAnchorPath.Fallback => Fallback.Certificate
	};

	public List<TlsCertificateContext> Contexts()
	{
		return [.. TlsCertificateContext.CreateAllFromPem(File.ReadAllText(ListFile), Plain.Key, requireAcceptableIssuer: true), Fallback.Context()];
	}
}

/// <summary>A Merkle Tree CA (draft-ietf-plants-merkle-tree-certs-09) and an ordinary root that have trust anchor IDs, what they issue to both sides of the trust anchor cases, and the files that OpenSSL trusts them by.</summary>
internal sealed class TrustAnchorCredentials
{
	// IDs under the number for documentation (RFC 5612): of the Merkle Tree CA, of the ordinary root, and of nothing here.
	private const string AuthorityId = "32473.1";

	private const string RootId = "32473.2";

	private const string UnknownId = "32473.3";

	private const int LogNumber = 1;

	private readonly Certificate _root;

	private readonly MerkleTreeAuthority _authority;

	private readonly MerkleTreeLandmarkUpdate _landmarks;

	public TrustAnchorCredentials(string directory, DateTimeOffset now, Credential serverFallback, Credential clientFallback)
	{
		(_root, ISignatureKey rootKey, RootFile) = Credentials.CreateRoot(directory, "trust-anchor-root", now);
		EcdsaP256 intermediateKey = EcdsaP256.GenerateKey();
		byte[] publicKeyInfo = new byte[intermediateKey.SubjectPublicKeyInfoLength];
		_ = intermediateKey.ExportSubjectPublicKeyInfo(publicKeyInfo);
		Certificate intermediate = CertifyAuthority(_root, rootKey, new X500DistinguishedName("CN=Interop Intermediate").RawData, SubjectPublicKeyInfo.Decode(publicKeyInfo));

		using TestMerkleTreeAuthority issuer = new(AuthorityId, LogNumber);
		_authority = issuer.Authority;
		// The draft prefers a certificate of a Merkle Tree CA without a signature (Section 5.5), which CertificateBuilder does not make, but nobody verifies the signature of a trust anchor.
		Certificate authority = CertifyAuthority(_root, rootKey, _authority.Id.EncodeName(), _authority.PublicKeyInfo, TestMerkleTreeAuthority.EncodeExtension(_authority.SignatureAlgorithm));
		AuthorityFile = Write("merkle-tree-ca.pem", PemEncoding.WriteString("CERTIFICATE", authority.Encoded.Span));
		Server = Issue("server", "localhost", serverFallback);
		Client = Issue("client", "client", clientFallback);

		// The issuer has a landmark after each of the two certificates.
		// That of the server's is thus not the latest, so that only the group of the landmarks leads to it.
		_landmarks = issuer.CreateUpdate(2);
		// The number of the latest landmark, then the tree size and the expiration of each, the latest first.
		string landmarks = Write("landmarks.txt", string.Concat([$"{_landmarks.Landmarks[^1].Number}\n", .. _landmarks.Landmarks.Reverse().Select(static landmark => $"{landmark.TreeSize} {landmark.Expiration.ToUnixTimeSeconds()}\n")]));
		Landmarks = $"{AuthorityId}:{LogNumber}:{landmarks}";
		SubtreesFile = Write("subtrees.txt", string.Concat(_landmarks.Subtrees.Select(static subtree => $"{AuthorityId} {LogNumber} {subtree.Start} {subtree.End} {Convert.ToBase64String(subtree.Hash.Span)}\n")));

		TrustAnchorIdentity Issue(string side, string commonName, Credential fallback)
		{
			Credential plain = Credentials.Issue(directory, side + "-trust-anchor", CredentialKind.EcdsaP256, intermediate, intermediateKey, commonName);
			(Certificate standalone, Certificate landmarkRelative, ulong landmark) = issuer.Issue(plain.Certificate);
			(string Id, string? Group, Certificate[] Chain)[] paths =
			[
				($"{AuthorityId}.1.{LogNumber}.{landmark}", $"{AuthorityId}.2.{LogNumber}.{{{landmark}-}}", [landmarkRelative]),
				(AuthorityId, AuthorityId + ".2.{0-}.{0-}", [standalone]),
				(RootId, null, [plain.Certificate, intermediate])
			];
			string list = Write(side + "-paths.pem", string.Concat(paths.Select(static path => EncodePath(path.Id, path.Group, path.Chain))));
			return new TrustAnchorIdentity(list, string.Join(' ', paths.Select(static path => path.Id)), landmarkRelative, standalone, plain, fallback);
		}

		string Write(string name, string text)
		{
			string file = Path.Combine(directory, name);
			File.WriteAllText(file, text);
			return file;
		}
	}

	public TrustAnchorIdentity Server { get; }

	public TrustAnchorIdentity Client { get; }

	/// <summary>The certificate of the ordinary root.</summary>
	public string RootFile { get; }

	/// <summary>The certificate of the Merkle Tree CA.</summary>
	public string AuthorityFile { get; }

	/// <summary>The log of the Merkle Tree CA and the file of its landmarks, as -mtc_landmarks takes them.</summary>
	public string Landmarks { get; }

	/// <summary>The hashes of the subtrees of the landmarks, as -mtc_subtrees takes them.</summary>
	public string SubtreesFile { get; }

	/// <summary>The ID that a side asks for to get <paramref name="path" />.</summary>
	public string RequestedId(TrustAnchorPath path)
	{
		return path switch
		{
			TrustAnchorPath.Landmark => $"{AuthorityId}.2.{LogNumber}.{_landmarks.Landmarks[^1].Number}",
			TrustAnchorPath.Standalone => AuthorityId,
			TrustAnchorPath.Plain => RootId,
			TrustAnchorPath.Fallback => UnknownId
		};
	}

	/// <summary>Trusts the CA of <paramref name="path" /> alone, and names it by the ID of <see cref="RequestedId" />.</summary>
	public ICertificateValidator CreateValidator(TrustAnchorPath path)
	{
		TrustAnchor anchor = path is TrustAnchorPath.Plain ? new TrustAnchor(_root, TrustAnchorId.Parse(RootId)) : new TrustAnchor(_authority);
		TrustAnchorCertificateValidator validator = new([anchor], static subjectPublicKeyInfo => SignatureKey.ImportSubjectPublicKeyInfo(subjectPublicKeyInfo));
		if (path is TrustAnchorPath.Landmark && !validator.TryUpdateLandmarks(_landmarks, DateTimeOffset.UtcNow, out string? problem))
		{
			throw new InvalidOperationException($"The validator refuses the landmarks: {problem}");
		}

		return validator;
	}

	/// <summary>Names a certificate of the cases by its side and its path.</summary>
	/// <param name="certificate">The certificate, DER in base64.</param>
	public string Name(string certificate)
	{
		foreach (TrustAnchorPath path in Enum.GetValues<TrustAnchorPath>())
		{
			if (certificate == Convert.ToBase64String(Server[path].Encoded.Span))
			{
				return $"server {path}";
			}

			if (certificate == Convert.ToBase64String(Client[path].Encoded.Span))
			{
				return $"client {path}";
			}
		}

		return "unknown";
	}

	private static Certificate CertifyAuthority(Certificate root, ISignatureKey rootKey, ReadOnlySpan<byte> subject, SubjectPublicKeyInfo publicKeyInfo, params ReadOnlySpan<CertificateExtension> extensions)
	{
		CertificateBuilder builder = new(subject);
		Credentials.AddExtension(builder, new X509BasicConstraintsExtension(true, false, 0, true));
		Credentials.AddExtension(builder, new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
		foreach (CertificateExtension extension in extensions)
		{
			builder.Extensions.Add(extension);
		}

		return builder.CreateSigned(root, rootKey, SignatureAlgorithm.EcdsaSha256, publicKeyInfo, root.NotBefore, root.NotAfter);
	}

	/// <summary>Encodes a path of a PEM credential list: its CertificatePropertyList, with the ID of its trust anchor and the pattern of the groups that hold it, and its certificates (draft-ietf-tls-trust-anchor-ids-08, Sections 7 and 7.3).</summary>
	private static string EncodePath(string id, string? group, Certificate[] chain)
	{
		byte[] properties = Property(0, TrustAnchorId.Parse(id).Encoded.Span);
		if (group is not null)
		{
			ReadOnlySpan<byte> pattern = TrustAnchorIdPattern.Parse(group).Encoded.Span;
			properties = [.. properties, .. Property(1, Vector([(byte)pattern.Length, .. pattern]))];
		}

		string[] blocks = [PemEncoding.WriteString("CERTIFICATE PROPERTIES", Vector(properties)), .. chain.Select(static certificate => PemEncoding.WriteString("CERTIFICATE", certificate.Encoded.Span))];
		return string.Join('\n', blocks) + "\n";

		static byte[] Property(byte type, ReadOnlySpan<byte> data)
		{
			return [0, type, .. Vector(data)];
		}

		static byte[] Vector(ReadOnlySpan<byte> contents)
		{
			return [(byte)(contents.Length >> 8), (byte)contents.Length, .. contents];
		}
	}
}
