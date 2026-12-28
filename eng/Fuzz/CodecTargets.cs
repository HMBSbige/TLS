using CryptoBase.Signatures.MLDsa;
using CryptoBase.X509;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Tls;
using Tls.Engine;
using Tls.Protocol;

namespace Fuzz;

/// <summary>
/// Codec targets record <see cref="AlertException" /> outcomes and report other exceptions as findings.
/// </summary>
internal static class Codecs
{
	/// <summary>Returns null on success or the normalized alert outcome.</summary>
	public static string? Try(Action parse)
	{
		try
		{
			parse();
			return null;
		}
		catch (AlertException exception)
		{
			return FuzzTarget.Outcome(exception);
		}
	}

	/// <summary>
	/// Runs the parsers that the engine runs on the data of extension <paramref name="type" /> in a ClientHello (<paramref name="client" />) or in a server's message, and returns their outcome.
	/// </summary>
	public static string Extension(ushort type, byte[] data, bool client)
	{
		string? outcome = (ExtensionType)type switch
		{
			ExtensionType.ServerName => Try(() => ExtensionCodec.ParseServerName(data)),
			ExtensionType.StatusRequest when client => Try(() => CertificateStatus.RequestsOcsp(data)),
			ExtensionType.StatusRequest => Try(() => CertificateStatus.ReadOcspResponse(data)),
			ExtensionType.SignedCertificateTimestamp when !client => Try(() => SignedCertificateTimestampList.Read(data)),
			ExtensionType.SupportedGroups or ExtensionType.SignatureAlgorithms or ExtensionType.SignatureAlgorithmsCert => Try(() => ExtensionCodec.ParseUInt16List(data)),
			ExtensionType.EcPointFormats or ExtensionType.PskKeyExchangeModes => Try(() => ExtensionCodec.ParseByteList(data)),
			ExtensionType.UseSrtp => Try(() => ExtensionCodec.ParseUseSrtp(data)),
			ExtensionType.ApplicationLayerProtocolNegotiation => Try(() => ExtensionCodec.ParseApplicationProtocols(data)),
			ExtensionType.ClientCertificateType or ExtensionType.ServerCertificateType when client => Try(() => CertificateTypeExtension.ParseList(data)),
			ExtensionType.ClientCertificateType or ExtensionType.ServerCertificateType => Try(() => CertificateTypeExtension.Parse(data)),
			ExtensionType.CompressCertificate => Try(() => CompressedCertificateMessage.ParseAlgorithms(data)),
			ExtensionType.RecordSizeLimit => Try(() => RecordSizeExtensions.ParseRecordSizeLimit(data)),
			ExtensionType.PreSharedKey when client => Try(() => PreSharedKey(data)),
			ExtensionType.SupportedVersions when client => Try(() => ExtensionCodec.ParseUInt16List(data, lengthSize: 1)),
			ExtensionType.PreSharedKey or ExtensionType.SupportedVersions => Try(() => ExtensionCodec.ParseUInt16(data)),
			ExtensionType.Cookie => Try(() => ExtensionCodec.ParseCookie(data)),
			ExtensionType.CertificateAuthorities => Try(() => ExtensionCodec.ParseCertificateAuthorities(data)),
			ExtensionType.TrustAnchors => Try(() => TrustAnchors(data, allowEmpty: client)),
			ExtensionType.KeyShare when client => Try(() => ExtensionCodec.ParseClientKeyShares(data)),
			ExtensionType.KeyShare => Try(() => ExtensionCodec.ParseServerKeyShare(data)) is { } share ? $"{share}|{Try(() => ExtensionCodec.ParseUInt16(data))}" : null,
			ExtensionType.ConnectionId or ExtensionType.RenegotiationInfo => Try(() => BufferReader.ParseVector(data, lengthSize: 1)),
			ExtensionType.EchOuterExtensions => Try(() => EchClientHello.ParseOuterExtensions(data)),
			ExtensionType.EncryptedClientHello when client => Try(() => EchClientHello.Parse(data)),
			ExtensionType.EncryptedClientHello => Try(() => EchClientHello.ParseRetryConfigs(data)),
			_ => data.Length is 0 ? "empty" : "opaque"
		};
		return $"{type}:{outcome ?? "ok"}";
	}

	/// <summary>Checks that the trailing ClientHello PSK binders fit within the parsed input.</summary>
	private static void PreSharedKey(byte[] data)
	{
		(List<PskIdentity> identities, List<byte[]> binders, int bindersSize) = ExtensionCodec.ParseClientPreSharedKey(data);
		if (bindersSize > data.Length || identities.Count is 0 || binders.Count is 0)
		{
			throw new InvariantException($"pre_shared_key parsed into {identities.Count} identities and {binders.Count} binders of {bindersSize} bytes from {data.Length} bytes.");
		}
	}

	/// <summary>Checks that the IDs encode back to the list, as an ID has one binary representation alone.</summary>
	private static void TrustAnchors(byte[] data, bool allowEmpty)
	{
		if (!ExtensionCodec.WriteTrustAnchorIds(ExtensionCodec.ParseTrustAnchorIds(data, allowEmpty)).AsSpan().SequenceEqual(data))
		{
			throw new InvariantException("A parsed trust_anchors does not encode back to its bytes.");
		}
	}
}

internal sealed class ClientHelloTarget : FuzzTarget
{
	public override string Name => "codec/client-hello";

	public override string Description => "ClientHello.Parse (DTLS or TLS by the selector's low bit) and every extension's parser; AlertException alone; a parsed ClientHello re-encodes to its bytes and LocateExtension finds each extension's data";

	public override InputLayout Layout => InputLayout.SelectorAndBody;

	public override Grammar[] BodyGrammars(ReadOnlySpan<byte> selector)
	{
		return Grammar.ForMessage(1, IsStream(selector));
	}

	public override bool IsStream(ReadOnlySpan<byte> prefix)
	{
		return prefix is [byte selector, ..] && (selector & 1) is not 0;
	}

	public override string Run(ReadOnlySpan<byte> input, AllocationMeter meter)
	{
		bool stream = IsStream(input);
		ReadOnlySpan<byte> body = input.IsEmpty ? [] : input.Slice(1);
		ClientHello hello;
		try
		{
			hello = ClientHello.Parse(body, stream);
		}
		catch (AlertException exception)
		{
			return Outcome(exception);
		}

		if (hello.Extensions.Count is not 0 && !hello.Encode().AsSpan().SequenceEqual(body))
		{
			throw new InvariantException("A parsed ClientHello does not encode back to its bytes.");
		}

		List<string> outcomes = [];
		foreach (Extension extension in hello.Extensions)
		{
			(int offset, int length) = ClientHello.LocateExtension(body, (ExtensionType)extension.Type, stream);
			if (offset < 0 || !body.Slice(offset, length).SequenceEqual(extension.Data))
			{
				throw new InvariantException($"LocateExtension does not find extension {extension.Type} where Parse read it.");
			}

			outcomes.Add(Codecs.Extension(extension.Type, extension.Data, client: true));
		}

		return $"ok:{string.Join(',', outcomes.Order())}";
	}

	public override IEnumerable<byte[]> Seeds(Recording recording)
	{
		foreach ((Protocol protocol, byte[] body) in recording.Messages(HandshakeType.ClientHello, fromClient: true).Concat(recording.FilledMessages(HandshakeType.ClientHello)))
		{
			yield return [(byte)(protocol.IsStream ? 1 : 0), .. body];
		}
	}
}

internal sealed class ServerHelloTarget : FuzzTarget
{
	public override string Name => "codec/server-hello";

	public override string Description => "ServerHello.Parse with its HelloRetryRequest and downgrade checks, or (odd selector) an EncryptedExtensions block, and the parser of each extension a server sends; AlertException alone; a parsed ServerHello re-encodes to its bytes";

	public override InputLayout Layout => InputLayout.SelectorAndBody;

	public override Grammar[] BodyGrammars(ReadOnlySpan<byte> selector)
	{
		return Grammar.ForMessage(selector is [byte value, ..] && (value & 1) is not 0 ? (byte)8 : (byte)2, stream: false);
	}

	public override string Run(ReadOnlySpan<byte> input, AllocationMeter meter)
	{
		bool extensionsOnly = input is [byte selector, ..] && (selector & 1) is not 0;
		ReadOnlySpan<byte> body = input.IsEmpty ? [] : input.Slice(1);
		List<Extension> extensions;
		try
		{
			if (extensionsOnly)
			{
				extensions = Extension.ParseList(BufferReader.ParseVector(body));
			}
			else
			{
				ServerHello hello = ServerHello.Parse(body);
				_ = hello.IsHelloRetryRequest;
				_ = hello.HasDowngradeSentinel;
				if (hello.Extensions.Count is not 0 && !hello.Encode().AsSpan().SequenceEqual(body))
				{
					throw new InvariantException("A parsed ServerHello does not encode back to its bytes.");
				}

				extensions = hello.Extensions;
			}
		}
		catch (AlertException exception)
		{
			return Outcome(exception);
		}

		return $"ok:{string.Join(',', extensions.Select(static extension => Codecs.Extension(extension.Type, extension.Data, client: false)).Order())}";
	}

	public override IEnumerable<byte[]> Seeds(Recording recording)
	{
		foreach ((_, byte[] body) in recording.Messages(HandshakeType.ServerHello, fromClient: false))
		{
			yield return [0, .. body];
		}

		foreach ((_, byte[] body) in recording.Messages(HandshakeType.EncryptedExtensions, fromClient: false).Concat(recording.FilledMessages(HandshakeType.EncryptedExtensions)))
		{
			yield return [1, .. body];
		}
	}
}

internal sealed class ExtensionTarget : FuzzTarget
{
	public override string Name => "codec/extensions";

	public override string Description => "The data of the extension that the 2-byte selector names through the ClientHello and the server's parser of that type (key_share, pre_shared_key, ECH, certificate_authorities, trust_anchors, server_name, ALPN, ...), and Extension.ParseList; AlertException alone";

	public override InputLayout Layout => InputLayout.SelectorAndBody;

	/// <summary>Covers the second of the two parsers, each of which takes 40 bytes of memory for a byte of a list of one-byte names or IDs.</summary>
	public override long AllocationAllowance => 2 * 1024 * 1024;

	public override int SelectorLength => 2;

	public override Grammar[] BodyGrammars(ReadOnlySpan<byte> selector)
	{
		return selector.Length is 2 ? Grammar.ForExtension((ushort)(selector[0] << 8 | selector[1])) : [];
	}

	public override string Run(ReadOnlySpan<byte> input, AllocationMeter meter)
	{
		FuzzInput reader = new(input);
		ushort type = reader.ReadUInt16();
		byte[] data = reader.Rest.ToArray();
		string block = Codecs.Try(() => Extension.ParseList(data)) ?? "ok";
		return $"{Codecs.Extension(type, data, client: true)}|{Codecs.Extension(type, data, client: false)}|{block}";
	}

	public override IEnumerable<byte[]> Seeds(Recording recording)
	{
		HashSet<string> seen = [];
		foreach ((byte[] body, bool stream, byte type) in recording.AllMessages())
		{
			if (Grammar.ParseAny(Grammar.ForMessage(type, stream), body) is not { } tree)
			{
				continue;
			}

			foreach ((ushort extension, Node data) in tree.Extensions())
			{
				if (seen.Add($"{extension}:{Convert.ToHexString(data.Bytes)}"))
				{
					yield return Input(extension, data.Bytes);
				}
			}
		}

		yield return Input((ushort)ExtensionType.TrustAnchors, Material.LongTrustAnchors(Mutator.MaxInputLength - SelectorLength));

		static byte[] Input(ushort extension, byte[] data)
		{
			return [(byte)(extension >> 8), (byte)extension, .. data];
		}
	}
}

internal sealed class CertificateTarget : FuzzTarget
{
	private const int Kinds = 6;

	private static readonly int MessageLimit = new DtlsEngineOptions().MaxHandshakeMessageSize;

	private static readonly TlsCertificateCompressionAlgorithm[] Offered = Enum.GetValues<TlsCertificateCompressionAlgorithm>();

	/// <summary>The status_request, signed_certificate_timestamp and trust_anchors of a ClientHello, which permit all that a CertificateEntry can hold.</summary>
	private static readonly Extension[] Requested = [new(ExtensionType.StatusRequest, CertificateStatus.EncodeOcspRequest()), new(ExtensionType.SignedCertificateTimestamp, []), new(ExtensionType.TrustAnchors, ExtensionCodec.WriteTrustAnchorIds([]))];

	public override string Name => "codec/certificate";

	public override string Description => "By selector: Certificate of 1.2, of 1.3 with ML-DSA-44 peer key usage checks, CompressedCertificate through CertificateCompression.Decompress (brotli, zlib, zstd) into a 1.3 Certificate, a 1.2 raw public key, a 1.3 Certificate after a ClientHello with status_request, signed_certificate_timestamp and trust_anchors, a 1.2 CertificateStatus; AlertException alone; decompression allocates no more than the 64 KiB message limit allows";

	public override InputLayout Layout => InputLayout.SelectorAndBody;

	/// <summary>Covers the bounded decompression output and decoder windows.</summary>
	public override long AllocationAllowance => 1024 * 1024;

	public override Grammar[] BodyGrammars(ReadOnlySpan<byte> selector)
	{
		return (selector is [byte value, ..] ? value % Kinds : 0) switch
		{
			0 => [Grammar.Of("L3(V3)")],
			1 or 4 => [Grammar.Of("V1 L3(V3 X)")],
			2 => Grammar.ForMessage(25, stream: false),
			3 => [Grammar.Of("V3")],
			_ => Grammar.ForMessage(22, stream: false)
		};
	}

	public override string Run(ReadOnlySpan<byte> input, AllocationMeter meter)
	{
		int kind = input.IsEmpty ? 0 : input[0] % Kinds;
		ReadOnlySpan<byte> body = input.IsEmpty ? [] : input[1..];
		string outcome = "ok";
		try
		{
			switch (kind)
			{
				case 0:
					CertificateMessage.Parse12(body);
					break;
				case 1:
					outcome = ParsePeer13(body);
					break;
				case 2:
					CertificateMessage.Parse13(CertificateCompression.Decompress(body.ToArray(), Offered, MessageLimit), []);
					break;
				case 3:
					CertificateTypeExtension.ParseRawPublicKey12(body);
					break;
				case 4:
					LeafExtensions leaf = CertificateMessage.Parse13(body, Requested).Leaf;
					outcome = $"{(leaf.OcspResponse is null ? "ok" : "stapled")}{(leaf.MatchesTrustAnchors ? ":matched" : "")}";
					break;
				default:
					CertificateStatus.ReadOcspResponse(body);
					break;
			}
		}
		catch (AlertException exception)
		{
			outcome = Outcome(exception);
		}

		return $"{kind}:{outcome}";
	}

	private static string ParsePeer13(ReadOnlySpan<byte> body)
	{
		if (CertificateMessage.Parse13(body, []).Chain is not [byte[] der] || der.Length < MLDsa44.PublicKeyLength)
		{
			return "ok";
		}

		Certificate leaf;
		try
		{
			leaf = Certificate.Decode(der);
		}
		catch (ArgumentException)
		{
			return "not-der";
		}

		// Isolate key usage from other reasons a mutated leaf can be rejected.
		if (leaf is not { Version: 3, KeyUsage: { } usage, PublicKeyInfo.KeyAlgorithm: PublicKeyAlgorithm.MLDsa44 } ||
			leaf.PublicKeyInfo.PublicKey.Length != MLDsa44.PublicKeyLength ||
			CertificateAlgorithmPolicy.GetSignatureStrength(leaf.SignatureAlgorithm) is not CertificateSignatureStrength.Acceptable)
		{
			return "ok";
		}

		// RFC 9881, Section 5: even a signing key must not allow key establishment or encryption.
		const X509KeyUsageFlags forbidden = X509KeyUsageFlags.KeyAgreement | X509KeyUsageFlags.KeyEncipherment | X509KeyUsageFlags.DataEncipherment | X509KeyUsageFlags.EncipherOnly | X509KeyUsageFlags.DecipherOnly;
		bool signing = usage.HasFlag(X509KeyUsageFlags.DigitalSignature);
		TlsAlertDescription? expected = signing && (usage & forbidden) is 0 ? null : TlsAlertDescription.UnsupportedCertificate;
		TlsAlertDescription? actual = null;
		try
		{
			HandshakeContext.LoadDecodedChain([leaf]).Key.Dispose();
		}
		catch (AlertException exception)
		{
			actual = exception.Alert;
		}

		if (actual != expected)
		{
			throw new InvariantException($"ML-DSA-44 key usage {usage}: expected {expected?.ToString() ?? "acceptance"}, got {actual?.ToString() ?? "acceptance"}.");
		}

		// Keep both widths of the keyUsage BIT STRING without growing the corpus for every combination.
		return (usage & forbidden) switch
		{
			_ when !signing => "no-signing",
			0 => "signing",
			X509KeyUsageFlags.DecipherOnly => "decipher-only",
			_ => "forbidden-usage"
		};
	}

	public override IEnumerable<byte[]> Seeds(Recording recording)
	{
		foreach ((Protocol protocol, byte[] body) in recording.Messages(HandshakeType.Certificate, fromClient: null))
		{
			yield return [(byte)(protocol is Protocol.Tls12 or Protocol.Dtls12 ? 0 : 1), .. body];
			yield return [(byte)(protocol is Protocol.Tls12 or Protocol.Dtls12 ? 1 : 0), .. body];
			yield return [4, .. body];
		}

		foreach ((_, byte[] body) in recording.Messages(HandshakeType.CertificateStatus, fromClient: false))
		{
			yield return [5, .. body];
		}

		foreach ((_, byte[] body) in recording.Messages(HandshakeType.CompressedCertificate, fromClient: null))
		{
			yield return [2, .. body];
		}

		foreach (TlsCertificateCompressionAlgorithm algorithm in Offered)
		{
			byte[] certificate = CertificateMessage13();
			byte[] compressed = CertificateCompression.Compress(algorithm, certificate);
			yield return [2, .. new CompressedCertificateMessage((ushort)algorithm, certificate.Length, compressed).Encode()];
		}

		yield return [3, 0, 0, 3, 1, 2, 3];

		const X509KeyUsageFlags signing = X509KeyUsageFlags.DigitalSignature;
		foreach (X509KeyUsageFlags usage in new[] { signing | X509KeyUsageFlags.NonRepudiation, signing | X509KeyUsageFlags.KeyAgreement, signing | X509KeyUsageFlags.DecipherOnly, X509KeyUsageFlags.NonRepudiation })
		{
			Certificate leaf = Material.CreatePostQuantumCertificate(usage);
			yield return [1, .. CertificateMessage.Encode13([], [leaf.Encoded.ToArray()])];
		}

		// Recorded chains contain only the leaf, so this seed also exercises discarding a staple on another entry.
		byte[] status = CertificateStatus.Encode(Material.StaplingContexts[0].OcspResponse.Span);
		yield return [4, .. CertificateMessage13(2, new Extension(ExtensionType.StatusRequest, status))];
		yield return [5, .. status];
	}

	private static byte[] CertificateMessage13(int entries = 1, params Extension[] extensions)
	{
		byte[] der = Material.Certificate.Encoded.ToArray();
		BufferWriter writer = new(der.Length + 16);
		writer.WriteVector8([]);
		int list = writer.BeginVector(3);
		for (int entry = 0; entry < entries; ++entry)
		{
			writer.WriteVector24(der);
			Extension.WriteList(writer, extensions);
		}

		writer.EndVector(list, 3);
		return writer.ToArray();
	}
}

internal sealed class MessageTarget : FuzzTarget
{
	private const int Kinds = 13;

	public override string Name => "codec/messages";

	public override string Description => "By selector: CertificateRequest 1.2 and 1.3, NewSessionTicket 1.2 and 1.3, HelloVerifyRequest, ServerKeyExchange and ClientKeyExchange with and without PSK, the PSK identity, a signature, a CertificatePropertyList, all with AlertException alone; the text of a PEM credential list with ArgumentException alone";

	public override InputLayout Layout => InputLayout.SelectorAndBody;

	public override Grammar[] BodyGrammars(ReadOnlySpan<byte> selector)
	{
		return (selector is [byte value, ..] ? value % Kinds : 0) switch
		{
			0 => [Grammar.Of("V1 V2 L2(V2)")],
			1 => [Grammar.Of("V1 X")],
			2 => [Grammar.Of("F4 V2")],
			3 => [Grammar.Of("F4 F4 V1 V2 X")],
			4 => Grammar.ForMessage(3, stream: false),
			5 => [Grammar.Of("F1 F2 V1 F2 V2")],
			6 => [Grammar.Of("V2 F1 F2 V1")],
			7 => [Grammar.Of("V1")],
			8 => [Grammar.Of("V2 V1")],
			9 => [Grammar.Of("V2")],
			10 => [Grammar.Of("F2 V2")],
			11 => [Grammar.Of("L2(F2 V2)")],
			_ => []
		};
	}

	public override string Run(ReadOnlySpan<byte> input, AllocationMeter meter)
	{
		int kind = input.IsEmpty ? 0 : input[0] % Kinds;
		byte[] body = input.IsEmpty ? [] : input.Slice(1).ToArray();
		string? outcome = kind switch
		{
			0 => Codecs.Try(() => CertificateRequestMessage.Parse12(body)),
			1 => Codecs.Try(() => CertificateRequestMessage.Parse13(body)),
			2 => Codecs.Try(() => NewSessionTicketMessage.Parse12(body)),
			3 => Codecs.Try(() => NewSessionTicketMessage.Parse13(body)),
			4 => Codecs.Try(() => HelloVerifyRequest.ParseCookie(body)),
			5 => Codecs.Try(() => KeyExchangeMessages.ParseServerKeyExchange(body, psk: false)),
			6 => Codecs.Try(() => KeyExchangeMessages.ParseServerKeyExchange(body, psk: true)),
			7 => Codecs.Try(() => KeyExchangeMessages.ParseClientKeyExchange(body, psk: false)),
			8 => Codecs.Try(() => KeyExchangeMessages.ParseClientKeyExchange(body, psk: true)),
			9 => Codecs.Try(() => KeyExchangeMessages.ParsePskIdentity(body)),
			10 => Codecs.Try(() => SignedData.Parse(body)),
			11 => Codecs.Try(() => CertificatePropertyList.Parse(body)),
			_ => ReadPem(body)
		};
		return $"{kind}:{outcome ?? "ok"}";
	}

	/// <summary>Reads text of one character per byte, and tells a plain certificate chain from paths with properties.</summary>
	private static string ReadPem(byte[] text)
	{
		try
		{
			return PemCredentialList.Read(Encoding.Latin1.GetString(text)) is [(null, _)] ? "chain" : "paths";
		}
		catch (ArgumentException exception)
		{
			return Outcome(exception);
		}
	}

	public override IEnumerable<byte[]> Seeds(Recording recording)
	{
		foreach ((Protocol protocol, byte[] body) in recording.Messages(HandshakeType.CertificateRequest, fromClient: false).Concat(recording.FilledMessages(HandshakeType.CertificateRequest)))
		{
			yield return [(byte)(protocol is Protocol.Tls12 or Protocol.Dtls12 ? 0 : 1), .. body];
		}

		foreach ((Protocol protocol, byte[] body) in recording.Messages(HandshakeType.NewSessionTicket, fromClient: false))
		{
			yield return [(byte)(protocol is Protocol.Tls12 or Protocol.Dtls12 ? 2 : 3), .. body];
		}

		foreach ((_, byte[] body) in recording.Messages(HandshakeType.HelloVerifyRequest, fromClient: false))
		{
			yield return [4, .. body];
		}

		foreach ((_, byte[] body) in recording.Messages(HandshakeType.ServerKeyExchange, fromClient: false))
		{
			yield return [5, .. body];
			yield return [6, .. body];
		}

		foreach ((_, byte[] body) in recording.Messages(HandshakeType.ClientKeyExchange, fromClient: true))
		{
			yield return [7, .. body];
			yield return [8, .. body];
			yield return [9, .. body];
		}

		foreach ((_, byte[] body) in recording.Messages(HandshakeType.CertificateVerify, fromClient: null))
		{
			yield return [10, .. body];
		}

		byte[] properties = Properties();
		string certificate = PemEncoding.WriteString("CERTIFICATE", Material.Certificate.Encoded.Span);
		string path = $"{PemEncoding.WriteString(CertificatePropertyList.PemLabel, properties)}\n{certificate}\n";
		yield return [11, .. properties];
		yield return [12, .. Encoding.ASCII.GetBytes(path + path)];
		yield return [12, .. Encoding.ASCII.GetBytes(certificate)];
	}

	/// <summary>A CertificatePropertyList of the properties that the library reads and one that it does not know, framed as an extension block is.</summary>
	private static byte[] Properties()
	{
		BufferWriter writer = new();
		Extension.WriteList(writer,
		[
			new Extension((ushort)0, Material.TrustAnchorId.Encoded.ToArray()),
			new Extension(1, BufferWriter.EncodeVector(BufferWriter.EncodeVector(Material.TrustAnchorGroups.Encoded.Span, lengthSize: 1))),
			new Extension(2, [1, 2, 3])
		]);
		return writer.ToArray();
	}
}

internal sealed class EchConfigTarget : FuzzTarget
{
	private static readonly byte[] PrivateKey = new byte[32];

	public override string Name => "codec/ech-config";

	public override string Description => "By selector: an ECHConfigList through EchConfig.ParseList and a TLS client configuration (ArgumentException, as documented, for one it refuses), an ECHConfig through EchConfig.Parse and a server key ring (ArgumentException), retry_configs; AlertException otherwise";

	public override InputLayout Layout => InputLayout.SelectorAndBody;

	public override long AllocationAllowance => 1024 * 1024;

	public override Grammar[] BodyGrammars(ReadOnlySpan<byte> selector)
	{
		return (selector is [byte value, ..] ? value % 3 : 0) switch
		{
			1 => [Grammar.Of("F2 V2")],
			_ => [Grammar.Of("V2")]
		};
	}

	public override string Run(ReadOnlySpan<byte> input, AllocationMeter meter)
	{
		int kind = input.IsEmpty ? 0 : input[0] % 3;
		byte[] data = input.IsEmpty ? [] : input.Slice(1).ToArray();
		switch (kind)
		{
			case 0:
				string parsed = Codecs.Try(() => EchConfig.ParseList(data, out _)) ?? "ok";
				try
				{
					using TlsConfiguration configuration = TlsConfiguration.CreateClient(new TlsClientOptions { TargetHost = Material.ServerName, CertificateValidator = Material.AcceptAny, EncryptedClientHelloConfigList = data });
					return $"list:{parsed}:accepted";
				}
				catch (ArgumentException exception)
				{
					return $"list:{parsed}:{Outcome(exception)}";
				}
			case 1:
				string config = Codecs.Try(() => EchConfig.Parse(data)) ?? "ok";
				string whole = Codecs.Try(() => EchConfig.CheckWhole(data)) ?? "ok";
				try
				{
					using TlsEncryptedClientHelloKeyRing ring = new([new TlsEncryptedClientHelloKey(data, PrivateKey)], FixedClock.Frozen);
					return $"config:{config}:{whole}:accepted";
				}
				catch (ArgumentException exception)
				{
					return $"config:{config}:{whole}:{Outcome(exception)}";
				}
			default:
				return $"retry:{Codecs.Try(() => EchClientHello.ParseRetryConfigs(data)) ?? "ok"}";
		}
	}

	public override IEnumerable<byte[]> Seeds(Recording recording)
	{
		yield return [0, .. Material.EchConfigList];
		yield return [1, .. Material.EchKey.Config.Span];
		yield return [2, .. Material.EchConfigList];
		yield return [0, .. TlsEncryptedClientHelloKey.CreateConfigList([TlsEncryptedClientHelloKey.Generate("example.com", 3, 16, kem: TlsHpkeKem.DhKemP256), Material.EchKey])];
	}
}

/// <summary>The server's rebuilding of a ClientHelloInner from its EncodedClientHelloInner and ClientHelloOuter, which forged input never reaches in the engine targets, as it fails ECH decryption.</summary>
internal sealed class EchInnerTarget : FuzzTarget
{
	public override string Name => "codec/ech-inner";

	public override string Description => "EncryptedClientHello.DecodeInner: [flags, low bit TLS][u16 length][ClientHelloOuter][EncodedClientHelloInner with padding], with ech_outer_extensions expanded from the outer; AlertException alone";

	public override InputLayout Layout => InputLayout.Raw;

	public override string Run(ReadOnlySpan<byte> input, AllocationMeter meter)
	{
		FuzzInput reader = new(input);
		bool stream = (reader.ReadByte() & 1) is not 0;
		ReadOnlySpan<byte> outerBody = reader.Read(reader.ReadUInt16());
		ReadOnlySpan<byte> encoded = reader.Rest;
		ClientHello outer;
		try
		{
			outer = ClientHello.Parse(outerBody, stream);
		}
		catch (AlertException exception)
		{
			return $"outer:{Outcome(exception)}";
		}

		try
		{
			(ClientHello inner, byte[] body) = EncryptedClientHello.DecodeInner(encoded, outer);
			return $"inner:{inner.Extensions.Count}:{(body.Length > encoded.Length + outerBody.Length ? "grown" : "ok")}";
		}
		catch (AlertException exception)
		{
			return $"inner:{Outcome(exception)}";
		}
	}

	public override IEnumerable<byte[]> Seeds(Recording recording)
	{
		foreach ((Protocol protocol, byte[] body) in recording.Messages(HandshakeType.ClientHello, fromClient: true).Where(static message => message.Protocol.Has13))
		{
			ClientHello outer = ClientHello.Parse(body, protocol.IsStream);
			List<Extension> extensions = [.. outer.Extensions.Where(static extension => extension.Type is not (ushort)ExtensionType.EncryptedClientHello)];
			int versions = extensions.FindIndex(static extension => extension.Type is (ushort)ExtensionType.SupportedVersions);
			if (versions >= 0)
			{
				extensions[versions] = new Extension(ExtensionType.SupportedVersions, protocol.IsStream ? [2, 0x03, 0x04] : [2, 0xFE, 0xFC]);
			}

			extensions.Add(new Extension(ExtensionType.EncryptedClientHello, EchClientHello.InnerExtension));
			ClientHello inner = new() { LegacyVersion = outer.LegacyVersion, Random = outer.Random, Cookie = outer.Cookie, CipherSuites = outer.CipherSuites, CompressionMethods = outer.CompressionMethods, Extensions = extensions, IsStream = outer.IsStream };
			for (int count = 0; count <= Math.Min(4, extensions.Count - 1); count += 2)
			{
				byte[] encoded = EncryptedClientHello.CompressInner(inner, 0, count).Encode();
				yield return [(byte)(protocol.IsStream ? 1 : 0), (byte)(body.Length >> 8), (byte)body.Length, .. body, .. encoded, .. new byte[7]];
			}
		}
	}
}
