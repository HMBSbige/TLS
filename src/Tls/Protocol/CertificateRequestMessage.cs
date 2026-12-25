namespace Tls.Protocol;

/// <summary>The CertificateRequest message in its 1.2 (RFC 5246, Section 7.4.4) and 1.3 (RFC 9846, Section 4.4.2) forms.</summary>
internal sealed class CertificateRequestMessage
{
	/// <summary>ClientCertificateType rsa_sign (RFC 5246, Section 7.4.4).</summary>
	//= 9847-D9 10015-2-5
	public const byte RsaSign = 1;

	/// <summary>ClientCertificateType ecdsa_sign (RFC 8422, Section 5.5).</summary>
	//= 9847-D9 10015-2-5
	public const byte EcdsaSign = 64;

	//= 9846-4.4.2-3 9846-4.4.2-4
	public byte[] Context { get; init; } = [];

	/// <summary>The 1.2 certificate_types, which the client's key must match (RFC 5246, Section 7.4.4); null in 1.3.</summary>
	public byte[]? CertificateTypes { get; init; }

	public required IReadOnlyList<TlsSignatureScheme> SignatureSchemes { get; init; }

	/// <summary>The (D)TLS 1.3 signature_algorithms_cert list; null when absent, so <see cref="SignatureSchemes" /> covers certificates too (RFC 9846, Section 4.3.3).</summary>
	public IReadOnlyList<TlsSignatureScheme>? CertificateSignatureSchemes { get; init; }

	public List<byte[]> CertificateAuthorities { get; init; } = [];

	/// <summary>(D)TLS 1.3: the compress_certificate algorithms (RFC 8879, Section 3); null without the extension.</summary>
	public List<ushort>? CompressionAlgorithms { get; init; }

	/// <summary>Encodes a 1.2 CertificateRequest whose certificate_types, rsa_sign and ecdsa_sign, accept RSA or ECDSA client certificates.</summary>
	//= 9847-D9 10015-2-6
	public byte[] Encode12()
	{
		BufferWriter writer = new();
		writer.WriteVector8([RsaSign, EcdsaSign]);
		ExtensionCodec.WriteUInt16List(writer, SignatureSchemes.Select(static scheme => (ushort)scheme));
		ExtensionCodec.WriteCertificateAuthorities(writer, CertificateAuthorities);
		return writer.ToArray();
	}

	//= 5246-7.4.4-1 8701-4.2-1 8701-4.2-3
	public static CertificateRequestMessage Parse12(ReadOnlySpan<byte> body)
	{
		BufferReader reader = new(body);
		byte[] certificateTypes = reader.ReadVector8().ToArray();
		if (certificateTypes.Length is 0)
		{
			throw AlertException.Decode("Empty certificate type list.");
		}

		ReadOnlySpan<byte> schemes = reader.ReadVector16();
		ReadOnlySpan<byte> authorities = reader.ReadVector16();
		reader.EnsureEmpty();
		return new CertificateRequestMessage
		{
			CertificateTypes = certificateTypes,
			SignatureSchemes = ExtensionCodec.ReadUInt16Items<TlsSignatureScheme>(schemes, "Invalid signature algorithm list.").AsReadOnly(),
			CertificateAuthorities = ExtensionCodec.ReadVector16Items(authorities)
		};
	}

	/// <summary>(D)TLS 1.3: GREASE the server puts ahead of the real extensions and schemes (RFC 8701, Section 4.1), or null.</summary>
	//= 8701-4.1-1 8701-4.1-2 8879-3-2 9846-4.3.4-3 9846-4.4.2-6 9846-4.5.1.1-3 9846-4.5.1.1-6 9846-9.2-3 9846-9.2-10
	public Grease? Grease { get; init; }

	public byte[] Encode13()
	{
		BufferWriter writer = new();
		writer.WriteVector8(Context);
		Extension.WriteList(writer, Extensions13(certificateAuthorities: true));
		return writer.ToArray();
	}

	/// <summary>
	/// (D)TLS 1.3: the bytes left for certificate_authorities names, each with its 2-byte length, within the 2^16-1 bytes of the extensions (RFC 9846, Section 4.4.2).
	/// The current <see cref="CertificateAuthorities" /> are not counted.
	/// </summary>
	public int RoomForCertificateAuthorities13()
	{
		// The extension's type and length, plus the 2-byte length of authorities<3..2^16-1> (RFC 9846, Sections 4.3 and 4.3.4).
		int taken = 4 + 2;
		foreach (Extension extension in Extensions13(certificateAuthorities: false))
		{
			taken += 4 + extension.Data.Length;
		}

		return ushort.MaxValue - taken;
	}

	//= 8701-4.1-1 8701-4.1-2 8701-4.1-3
	private List<Extension> Extensions13(bool certificateAuthorities)
	{
		List<Extension> extensions = Grease is { } grease ? [new(grease.FirstExtension, [])] : [];
		extensions.Add(new Extension(ExtensionType.SignatureAlgorithms, ExtensionCodec.WriteUInt16List(WithGrease(SignatureSchemes))));
		if (CertificateSignatureSchemes is { } certificateSchemes)
		{
			extensions.Add(new Extension(ExtensionType.SignatureAlgorithmsCert, ExtensionCodec.WriteUInt16List(WithGrease(certificateSchemes))));
		}

		if (certificateAuthorities && CertificateAuthorities.Count is not 0)
		{
			extensions.Add(new Extension(ExtensionType.CertificateAuthorities, ExtensionCodec.WriteCertificateAuthorities(CertificateAuthorities)));
		}

		if (CompressionAlgorithms is { } algorithms)
		{
			extensions.Add(new Extension(ExtensionType.CompressCertificate, CompressedCertificateMessage.WriteAlgorithms(algorithms)));
		}

		return extensions;
	}

	private IEnumerable<ushort> WithGrease(IReadOnlyList<TlsSignatureScheme> schemes)
	{
		IEnumerable<ushort> codes = schemes.Select(static scheme => (ushort)scheme);
		return Grease is { } grease ? codes.Prepend(grease.SignatureScheme) : codes;
	}

	//= 8701-4.2-1 8701-4.2-3 8879-3-2 9846-4.3-7 9846-4.3.4-1 9846-4.4.2-7 9846-4.5.1.2-6 9846-4.5.2-5 9846-9.2-3 9846-9.2-10 9846-9.3-6
	public static CertificateRequestMessage Parse13(ReadOnlySpan<byte> body)
	{
		BufferReader reader = new(body);
		byte[] context = reader.ReadVector8().ToArray();
		List<Extension> extensions = Extension.ParseList(reader.ReadVector16());
		reader.EnsureEmpty();
		foreach (Extension extension in extensions)
		{
			// Unknown extensions are ignored (RFC 9846, Section 4.4.2).
			ExtensionRules.CheckContext(extension, ExtensionContext.CertificateRequest);
		}

		byte[] schemes = Extension.Find(extensions, ExtensionType.SignatureAlgorithms) ?? throw AlertException.MissingExtension("CertificateRequest lacks signature_algorithms.");
		return new CertificateRequestMessage
		{
			Context = context,
			SignatureSchemes = ExtensionCodec.ParseCodePoints<TlsSignatureScheme>(schemes),
			CertificateSignatureSchemes = Extension.Find(extensions, ExtensionType.SignatureAlgorithmsCert) is { } certificateSchemes ? ExtensionCodec.ParseCodePoints<TlsSignatureScheme>(certificateSchemes) : null,
			CertificateAuthorities = Extension.Find(extensions, ExtensionType.CertificateAuthorities) is { } authorities ? ExtensionCodec.ParseCertificateAuthorities(authorities) : [],
			CompressionAlgorithms = Extension.Find(extensions, ExtensionType.CompressCertificate) is { } compression ? CompressedCertificateMessage.ParseAlgorithms(compression) : null
		};
	}
}
