using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Tls.Protocol;

namespace Tls.Tests;

/// <summary>The JA3 and JA4 fingerprints of a ClientHello, and its shape, which the golden files of <see cref="ClientHelloGoldenTests" /> hold.</summary>
/// <remarks>
/// <para>
/// JA3 (salesforce/ja3 at 502cc6395811c54743b0561419d61900a6df3ff7, README.md and python/ja3.py) joins legacy_version, the cipher suites, the extension types, the groups and the point formats in decimal and wire order, without GREASE, and takes the MD5.
/// JA4 (FoxIO-LLC/ja4 at c6469a7b0dbf8fe963810162429fbfd9d1acc4d5, technical_details/JA4.md and python/common.py) sorts the suites and the extensions but keeps the order of signature_algorithms, also without GREASE.
/// </para>
/// <para>
/// The shape keeps what is stable across connections and only the length of what is not (random, legacy_session_id, cookie, key_exchange, the ECH enc and payload, PSK identities, binders and tickets); GREASE values read GREASE.
/// Real ECH shows its config_id and cipher suite, which come from the ECHConfig, so a golden file pins them; GREASE ECH draws them per handshake and leaves them out.
/// </para>
/// </remarks>
internal static class ClientHelloFingerprint
{
	/// <summary>The JA3 string, before the MD5: SSLVersion,Cipher,SSLExtension,EllipticCurve,EllipticCurvePointFormat.</summary>
	public static string Ja3String(ClientHello hello)
	{
		IEnumerable<ushort> suites = hello.CipherSuites.Where(static suite => !Grease.IsReserved(suite));
		IEnumerable<ushort> extensions = NonGreaseExtensions(hello);
		IEnumerable<ushort> groups = hello.FindExtension(ExtensionType.SupportedGroups) is { } data ? ExtensionCodec.ParseUInt16List(data).Where(static group => !Grease.IsReserved(group)) : [];
		IEnumerable<byte> formats = hello.FindExtension(ExtensionType.EcPointFormats) is { } points ? ExtensionCodec.ParseByteList(points) : [];
		return string.Create(CultureInfo.InvariantCulture, $"{hello.LegacyVersion},{string.Join("-", suites)},{string.Join("-", extensions)},{string.Join("-", groups)},{string.Join("-", formats)}");
	}

	/// <summary>The JA3 fingerprint: the MD5 of <see cref="Ja3String" /> in lowercase hexadecimal.</summary>
	public static string Ja3(ClientHello hello)
	{
		return Ja3Hash(Ja3String(hello));
	}

	private static string Ja3Hash(string value)
	{
		Span<byte> hash = stackalloc byte[MD5.HashSizeInBytes];
		MD5.HashData(Encoding.ASCII.GetBytes(value), hash);
		return Convert.ToHexStringLower(hash);
	}

	/// <summary>The JA4 fingerprint uses the first 12 hexadecimal digits of SHA-256 for each nonempty raw hash input and twelve zeros for an empty input.</summary>
	public static string Ja4(ClientHello hello)
	{
		return Ja4Parts(hello).Fingerprint;
	}

	/// <summary>The raw JA4, JA4_r, whose b and c are the lists that <see cref="Ja4" /> hashes.</summary>
	public static string Ja4Raw(ClientHello hello)
	{
		return Ja4Parts(hello).Raw;
	}

	private readonly record struct Ja4Components(string A, string B, string C)
	{
		public string Fingerprint => $"{A}_{Truncated(B)}_{Truncated(C)}";

		public string Raw => $"{A}_{B}_{C}";
	}

	/// <summary>Returns extension types in wire order.</summary>
	public static List<ushort> ExtensionTypes(ClientHello hello)
	{
		return hello.Extensions.ConvertAll(static extension => extension.Type);
	}

	private static IEnumerable<ushort> NonGreaseExtensions(ClientHello hello)
	{
		return hello.Extensions.Where(static extension => !Grease.IsReserved(extension.Type)).Select(static extension => extension.Type);
	}

	/// <summary>The order of the extensions as names, GREASE ones included as GREASE, for comparing orders across handshakes.</summary>
	public static string Order(ClientHello hello)
	{
		return string.Join(",", hello.Extensions.Select(static extension => Name(extension.Type)));
	}

	/// <summary>
	/// One line for each field and extension of <paramref name="hello" />, then the length of the message and its fingerprints.
	/// <paramref name="realEch" /> tells whether encrypted_client_hello is real ECH, whose config_id and cipher suite the shape shows, rather than GREASE ECH.
	/// </summary>
	public static string Shape(ClientHello hello, bool realEch = false)
	{
		StringBuilder text = new();
		text.Append(CultureInfo.InvariantCulture, $"legacy_version {Hex(hello.LegacyVersion)}\n");
		text.Append(CultureInfo.InvariantCulture, $"random {hello.Random.Length} bytes\n");
		text.Append(CultureInfo.InvariantCulture, $"legacy_session_id {hello.SessionId.Length} bytes\n");
		if (!hello.IsStream)
		{
			text.Append(CultureInfo.InvariantCulture, $"cookie {hello.Cookie.Length} bytes\n");
		}

		text.Append(CultureInfo.InvariantCulture, $"cipher_suites {List(hello.CipherSuites)}\n");
		text.Append(CultureInfo.InvariantCulture, $"compression_methods {Convert.ToHexStringLower(hello.CompressionMethods)}\n");
		text.Append("extensions\n");
		foreach (Extension extension in hello.Extensions)
		{
			text.Append(CultureInfo.InvariantCulture, $"  {Name(extension.Type)} {Detail(extension, realEch)}\n");
		}

		string ja3 = Ja3String(hello);
		Ja4Components ja4 = Ja4Parts(hello);
		text.Append(CultureInfo.InvariantCulture, $"length {MessageLength(hello)}\n");
		text.Append($"ja3 {ja3}\n");
		text.Append($"ja3_hash {Ja3Hash(ja3)}\n");
		text.Append($"ja4 {ja4.Fingerprint}\n");
		text.Append($"ja4_r {ja4.Raw}\n");
		return text.ToString();
	}

	/// <summary>The length of the ClientHello handshake message, its header included: 4 bytes in TLS, 12 in DTLS.</summary>
	public static int MessageLength(ClientHello hello)
	{
		return (hello.IsStream ? 4 : 12) + hello.Encode().Length;
	}

	/// <summary>The name of an extension type: that of <see cref="ExtensionType" />, GREASE for a reserved value, or the number.</summary>
	private static string Name(ushort type)
	{
		return Grease.IsReserved(type) ? "GREASE" : Enum.IsDefined((ExtensionType)type) ? ((ExtensionType)type).ToString() : type.ToString(CultureInfo.InvariantCulture);
	}

	private static string Detail(Extension extension, bool realEch)
	{
		ReadOnlySpan<byte> data = extension.Data;
		if (Grease.IsReserved(extension.Type))
		{
			return $"{data.Length} bytes";
		}

		return (ExtensionType)extension.Type switch
		{
			ExtensionType.SupportedVersions or ExtensionType.CompressCertificate => List(ExtensionCodec.ParseUInt16List(data, 1)),
			ExtensionType.SupportedGroups or ExtensionType.SignatureAlgorithms or ExtensionType.SignatureAlgorithmsCert => List(ExtensionCodec.ParseUInt16List(data)),
			ExtensionType.KeyShare => string.Join(" ", ExtensionCodec.ParseClientKeyShares(extension.Data).Select(static share => $"{Field(share.Group)}:{share.KeyExchange.Length}")),
			ExtensionType.ServerName => ExtensionCodec.ParseServerName(data) ?? "(none)",
			ExtensionType.ApplicationLayerProtocolNegotiation => string.Join(" ", ExtensionCodec.ParseApplicationProtocols(data).Select(static protocol => Grease.IsReserved(protocol.Protocol.Span) ? "GREASE" : Encoding.ASCII.GetString(protocol.Protocol.Span))),
			ExtensionType.RecordSizeLimit => ExtensionCodec.ParseUInt16(data).ToString(CultureInfo.InvariantCulture),
			ExtensionType.PskKeyExchangeModes => string.Join(" ", ExtensionCodec.ParseByteList(data).Select(static mode => mode is 0 or 1 ? Convert.ToHexStringLower([mode]) : "GREASE")),
			ExtensionType.EcPointFormats or ExtensionType.ClientCertificateType or ExtensionType.ServerCertificateType => string.Join(" ", ExtensionCodec.ParseByteList(data).Select(static value => Convert.ToHexStringLower([value]))),
			ExtensionType.SessionTicket or ExtensionType.Cookie => $"{data.Length} bytes",
			ExtensionType.ConnectionId => $"cid {data.Length - 1} bytes",
			ExtensionType.Padding => data.ContainsAnyExcept((byte)0) ? $"{data.Length} bytes, not all zero" : $"{data.Length} zero bytes",
			ExtensionType.EncryptedClientHello => EncryptedClientHello(data, realEch),
			ExtensionType.PreSharedKey => PreSharedKey(data),
			_ => data.Length is 0 ? "empty" : Convert.ToHexStringLower(data)
		};
	}

	private static string EncryptedClientHello(ReadOnlySpan<byte> data, bool realEch)
	{
		if (data is [1])
		{
			return "inner";
		}

		EchClientHello ech = EchClientHello.Parse(data);
		string offer = realEch ? string.Create(CultureInfo.InvariantCulture, $"config_id {ech.ConfigId}, kdf {Hex(ech.CipherSuite.Kdf)}, aead {Hex(ech.CipherSuite.Aead)}, ") : "";
		return $"outer, {offer}enc {ech.Enc.Length} bytes, payload {ech.Payload.Length} bytes";
	}

	private static string PreSharedKey(ReadOnlySpan<byte> data)
	{
		(List<PskIdentity> identities, List<byte[]> binders, _) = ExtensionCodec.ParseClientPreSharedKey(data);
		return $"identities {string.Join(" ", identities.Select(static identity => identity.Identity.Length))}, binders {string.Join(" ", binders.Select(static binder => binder.Length))}";
	}

	private static Ja4Components Ja4Parts(ClientHello hello)
	{
		List<ushort> suites = hello.CipherSuites.FindAll(static suite => !Grease.IsReserved(suite));
		List<ushort> extensions = [.. NonGreaseExtensions(hello)];
		suites.Sort();
		extensions.Sort();
		ushort highest = hello.FindExtension(ExtensionType.SupportedVersions) is { } versions
			? ExtensionCodec.ParseUInt16List(versions, 1).Where(static version => !Grease.IsReserved(version)).MaxBy(Rank)
			: hello.LegacyVersion;
		string version = highest switch
		{
			0x0304 => "13",
			0x0303 => "12",
			0x0302 => "11",
			0x0301 => "10",
			0xfefc => "d3",
			0xfefd => "d2",
			0xfeff => "d1",
			_ => "00"
		};
		string sni = hello.FindExtension(ExtensionType.ServerName) is not null ? "d" : "i";
		string a = string.Create(CultureInfo.InvariantCulture, $"{(hello.IsStream ? 't' : 'd')}{version}{sni}{Math.Min(suites.Count, 99):d2}{Math.Min(extensions.Count, 99):d2}{Alpn(hello)}");
		string b = string.Join(",", suites.Select(Hex));
		string c = string.Join(",", extensions.Where(static type => type is not ((ushort)ExtensionType.ServerName or (ushort)ExtensionType.ApplicationLayerProtocolNegotiation)).Select(Hex));
		if (hello.FindExtension(ExtensionType.SignatureAlgorithms) is { } schemes)
		{
			c += "_" + string.Join(",", ExtensionCodec.ParseUInt16List(schemes).Where(static scheme => !Grease.IsReserved(scheme)).Select(Hex));
		}

		return new Ja4Components(a, b, c);
	}

	/// <summary>
	/// The first and last characters of the first non-GREASE ALPN protocol, or of its hexadecimal form when either is not alphanumeric; 00 without one.
	/// </summary>
	private static string Alpn(ClientHello hello)
	{
		if (hello.FindExtension(ExtensionType.ApplicationLayerProtocolNegotiation) is not { } data
			|| ExtensionCodec.ParseApplicationProtocols(data).Find(static protocol => !Grease.IsReserved(protocol.Protocol.Span)).Protocol.Span is not { IsEmpty: false } name)
		{
			return "00";
		}

		char first = (char)name[0];
		char last = (char)name[^1];
		if (char.IsAsciiLetterOrDigit(first) && char.IsAsciiLetterOrDigit(last))
		{
			return $"{first}{last}";
		}

		string hex = Convert.ToHexStringLower(name);
		return $"{hex[0]}{hex[^1]}";
	}

	/// <summary>Orders versions so that the highest is the greatest, as DTLS counts its versions down from 0xfeff.</summary>
	private static int Rank(ushort version)
	{
		return version >= 0xfe00 ? 0x10000 - version : version << 8;
	}

	private static string Truncated(string value)
	{
		if (value.Length is 0)
		{
			return "000000000000";
		}

		Span<byte> hash = stackalloc byte[SHA256.HashSizeInBytes];
		SHA256.HashData(Encoding.ASCII.GetBytes(value), hash);
		return Convert.ToHexStringLower(hash.Slice(0, 6));
	}

	private static string List(IEnumerable<ushort> values)
	{
		return string.Join(" ", values.Select(Field));
	}

	private static string Field(ushort value)
	{
		return Grease.IsReserved(value) ? "GREASE" : Hex(value);
	}

	private static string Hex(ushort value)
	{
		return value.ToString("x4", CultureInfo.InvariantCulture);
	}
}
