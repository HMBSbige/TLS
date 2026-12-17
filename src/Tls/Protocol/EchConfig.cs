using System.Text;
using Tls.Crypto;

namespace Tls.Protocol;

/// <summary>An HPKE KDF and AEAD that an ECHConfig lists (HpkeSymmetricCipherSuite, RFC 9849, Section 4).</summary>
internal readonly record struct EchCipherSuite(ushort Kdf, ushort Aead)
{
	public bool IsSupported => Hpke.IsSupportedKdf(Kdf) && Hpke.IsSupportedAead(Aead);
}

/// <summary>An ECHConfig of the version this implementation knows (RFC 9849, Section 4).</summary>
internal sealed class EchConfig
{
	/// <summary>The ECHConfig version, equal to the encrypted_client_hello code point (RFC 9849, Section 4).</summary>
	public const ushort CurrentVersion = 0xfe0d;

	public const int MaxPublicNameLength = 255;

	/// <summary>The whole encoded ECHConfig, version and length included, as the HPKE info takes it (RFC 9849, Section 6.1).</summary>
	public required byte[] Raw { get; init; }

	public required byte ConfigId { get; init; }

	public required ushort KemId { get; init; }

	public required byte[] PublicKey { get; init; }

	public required List<EchCipherSuite> CipherSuites { get; init; }

	public required byte MaximumNameLength { get; init; }

	/// <summary>The name the client authenticates the server for when the server rejects ECH (RFC 9849, Section 6.1.7).</summary>
	public required string PublicName { get; init; }

	/// <summary>Whether the public_name is a valid host name and not an IPv4 address (RFC 9849, Section 6.1.7).</summary>
	public required bool HasValidPublicName { get; init; }

	public required List<ushort> ExtensionTypes { get; init; }

	//= 9849-4.2-2
	public bool HasUniqueExtensions => ExtensionTypes.Distinct().Count() == ExtensionTypes.Count;

	/// <summary>Whether any extension type has its high-order bit set, which makes it mandatory; this client supports none, so it cannot use the config (RFC 9849, Section 4.2).</summary>
	//= 9849-4.2-3
	public bool HasMandatoryExtension => ExtensionTypes.Exists(static type => (type & 0x8000) is not 0);

	/// <summary>The DHKEM of kem_id (RFC 9180, Section 7.1), or null for an unsupported KEM.</summary>
	public HpkeKem? Kem => HpkeKem.Find(KemId);

	/// <summary>
	/// Whether a client can offer ECH with this config (RFC 9849, Sections 4.2, 6.1 and 6.1.7).
	/// The public key's value is validated separately by <see cref="HpkeKem.IsValidPublicKey" />, since that costs a KEM operation.
	/// </summary>
	//= 9849-4-2 9849-4.2-2 9849-4.2-4 9849-6.1.7-8 9849-6.1.7-9
	public bool IsUsable => Kem is { } kem && PublicKey.Length == kem.PublicKeyLength && HasValidPublicName && HasUniqueExtensions && !HasMandatoryExtension
		&& CipherSuites.Exists(static suite => suite.IsSupported);

	/// <summary>
	/// The first supported cipher suite, in the server's order, whose KDF hash is at least as long as the KEM's (RFC 9180, Section 9.3); failing that, the first supported one.
	/// Null when the KEM or every suite is unsupported.
	/// </summary>
	//= 9180-9.3-1 9180-9.3-2
	public EchCipherSuite? PreferredCipherSuite
	{
		get
		{
			if (Kem is not { } kem)
			{
				return null;
			}

			int index = CipherSuites.FindIndex(suite => suite.IsSupported && kem.Fits(suite.Kdf));
			if (index < 0)
			{
				index = CipherSuites.FindIndex(static suite => suite.IsSupported);
			}

			return index < 0 ? null : CipherSuites[index];
		}
	}

	/// <summary>The info of HPKE: "tls ech" || 0x00 || ECHConfig (RFC 9849, Sections 6.1 and 7.1).</summary>
	public byte[] HpkeInfo => [.. "tls ech"u8, 0x00, .. Raw];

	/// <summary>Reads an ECHConfigList: returns the configs of version 0xfe0d and counts all configs, including skipped ones.</summary>
	/// <remarks>Clients must ignore configs of other versions (RFC 9849, Section 4).
	/// ECHConfigList&lt;4..2^16-1&gt; may not be empty.</remarks>
	/// <exception cref="AlertException">decode_error: the list does not decode.</exception>
	//= 9849-4-1 9849-4.2-1 9849-4.2-3
	public static List<EchConfig> ParseList(ReadOnlySpan<byte> data, out int count)
	{
		BufferReader list = new(BufferReader.ParseVector(data));
		if (list.Remaining < 4)
		{
			throw AlertException.Decode("Empty ECHConfigList.");
		}

		List<EchConfig> configs = [];
		count = 0;
		while (!list.IsEmpty)
		{
			int start = list.Position;
			ushort version = list.ReadUInt16();
			ReadOnlySpan<byte> contents = list.ReadVector16();
			++count;
			if (version is CurrentVersion)
			{
				configs.Add(ParseContents(data.Slice(2 + start, list.Position - start), contents));
			}
		}

		return configs;
	}

	/// <summary>Reads the single ECHConfig of a server key.</summary>
	/// <exception cref="AlertException">decode_error: it does not decode, is of another version, or has trailing bytes.</exception>
	public static EchConfig Parse(ReadOnlySpan<byte> data)
	{
		BufferReader reader = new(data);
		ushort version = reader.ReadUInt16();
		ReadOnlySpan<byte> contents = reader.ReadVector16();
		reader.EnsureEmpty();
		return version is CurrentVersion ? ParseContents(data, contents) : throw AlertException.Decode($"ECHConfig version {version:X4} is not {CurrentVersion:X4}.");
	}

	/// <summary>Checks that <paramref name="data" /> is exactly one ECHConfig of any version, and that a 0xfe0d config decodes.</summary>
	/// <exception cref="AlertException">decode_error: it is not.</exception>
	public static void CheckWhole(ReadOnlySpan<byte> data)
	{
		BufferReader reader = new(data);
		ushort version = reader.ReadUInt16();
		ReadOnlySpan<byte> contents = reader.ReadVector16();
		reader.EnsureEmpty();
		if (version is CurrentVersion)
		{
			_ = ParseContents(data, contents);
		}
	}

	/// <summary>Encodes an ECHConfig of version 0xfe0d, with an empty extension of each of <paramref name="extensionTypes" />.</summary>
	public static byte[] Encode(byte configId, ushort kemId, ReadOnlySpan<byte> publicKey, IReadOnlyList<EchCipherSuite> cipherSuites, byte maximumNameLength, string publicName, IReadOnlyList<ushort>? extensionTypes = null)
	{
		BufferWriter writer = new(64 + publicKey.Length + publicName.Length);
		writer.WriteUInt16(CurrentVersion);
		int contents = writer.BeginVector(2);
		writer.WriteUInt8(configId);
		writer.WriteUInt16(kemId);
		writer.WriteVector16(publicKey);
		int suites = writer.BeginVector(2);
		foreach (EchCipherSuite suite in cipherSuites)
		{
			writer.WriteUInt16(suite.Kdf);
			writer.WriteUInt16(suite.Aead);
		}

		writer.EndVector(suites, 2);
		writer.WriteUInt8(maximumNameLength);
		writer.WriteVector8(Encoding.ASCII.GetBytes(publicName));
		int extensions = writer.BeginVector(2);
		foreach (ushort type in extensionTypes ?? [])
		{
			writer.WriteUInt16(type);
			writer.WriteUInt16(0);
		}

		writer.EndVector(extensions, 2);
		writer.EndVector(contents, 2);
		return writer.ToArray();
	}

	/// <summary>Encodes an ECHConfigList from already encoded configs.</summary>
	public static byte[] EncodeList(IEnumerable<byte[]> configs)
	{
		BufferWriter writer = new();
		int list = writer.BeginVector(2);
		foreach (byte[] config in configs)
		{
			writer.WriteBytes(config);
		}

		writer.EndVector(list, 2);
		return writer.ToArray();
	}

	/// <summary>
	/// Whether a public_name is an LDH host name that cannot parse as an IPv4 address (RFC 9849, Section 6.1.7).
	/// </summary>
	//= 9849-6.1.7-4 9849-6.1.7-5 9849-6.1.7-8 9849-6.1.7-9 9849-6.1.7-10
	public static bool IsValidPublicName(ReadOnlySpan<byte> name)
	{
		return HostNames.IsDnsName(name, MaxPublicNameLength, underscores: false);
	}

	private static EchConfig ParseContents(ReadOnlySpan<byte> raw, ReadOnlySpan<byte> contents)
	{
		BufferReader reader = new(contents);
		byte configId = reader.ReadUInt8();
		ushort kemId = reader.ReadUInt16();
		// HpkePublicKey<1..2^16-1>, HpkeSymmetricCipherSuite cipher_suites<4..2^16-4> and opaque public_name<1..255>.
		byte[] publicKey = reader.ReadVector16().ToArray();
		ReadOnlySpan<byte> suites = reader.ReadVector16();
		byte maximumNameLength = reader.ReadUInt8();
		ReadOnlySpan<byte> publicName = reader.ReadVector8();
		BufferReader extensions = new(reader.ReadVector16());
		reader.EnsureEmpty();
		if (publicKey.Length is 0 || suites.Length is 0 || suites.Length % 4 is not 0 || publicName.IsEmpty)
		{
			throw AlertException.Decode("Invalid ECHConfig.");
		}

		List<EchCipherSuite> cipherSuites = [with(capacity: suites.Length / 4)];
		BufferReader suiteReader = new(suites);
		while (!suiteReader.IsEmpty)
		{
			cipherSuites.Add(new EchCipherSuite(suiteReader.ReadUInt16(), suiteReader.ReadUInt16()));
		}

		List<ushort> extensionTypes = [];
		while (!extensions.IsEmpty)
		{
			extensionTypes.Add(extensions.ReadUInt16());
			_ = extensions.ReadVector16();
		}

		return new EchConfig
		{
			Raw = raw.ToArray(),
			ConfigId = configId,
			KemId = kemId,
			PublicKey = publicKey,
			CipherSuites = cipherSuites,
			MaximumNameLength = maximumNameLength,
			PublicName = Encoding.ASCII.GetString(publicName),
			HasValidPublicName = IsValidPublicName(publicName),
			ExtensionTypes = extensionTypes
		};
	}
}
