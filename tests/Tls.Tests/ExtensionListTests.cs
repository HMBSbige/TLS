using System.Buffers.Binary;
using Tls.Crypto;
using Tls.Engine;
using Tls.Protocol;
using TUnit.Assertions.Enums;

namespace Tls.Tests;

/// <summary>
/// The lists of a peer that refuse duplicates, extensions and the groups of key_share, which the receiver checks in time linear in their length, as a ClientHello that no cookie has checked yet can hold 16,000 distinct items.
/// TLS and DTLS parse them alike.
/// </summary>
[RunsTls]
[RunsDtls]
public class ExtensionListTests
{
	/// <summary>
	/// A list nearly as long as a key_share of 64 KiB holds, with the values at the ends of the 16-bit range and on either side of a 64-bit word first.
	/// </summary>
	private static readonly ushort[] LongList = [0, 63, 64, 65535, .. Enumerable.Range(0x4000, 12000).Select(static value => (ushort)value)];

	/// <summary>The length that stands for all of <see cref="LongList" />.</summary>
	private const int Longest = -1;

	/// <summary>The lists that refuse duplicates: the types of an extension block, and the groups of a client's key_share.</summary>
	public enum ListKind
	{
		Extensions,
		KeyShares
	}

	[Test]
	[Covers("9846-4.3-10")]
	[Covers("9846-4.3.8-11")]
	[MatrixDataSource]
	public async Task List_OfDistinctItems_Parses([Matrix] ListKind kind, [Matrix(0, 1, 8, 9, Longest)] int length)
	{
		// The raw extension parser takes a block without its length prefix, so this case can exercise all 65,536 types.
		ushort[] values = length is Longest && kind is ListKind.Extensions ? [.. Enumerable.Range(0, ushort.MaxValue + 1).Select(static value => (ushort)value)] : Take(length);

		ushort[] parsed = Parse(kind, values);

		await Assert.That(parsed).IsEquivalentTo(values, EqualityComparer<ushort>.Default, CollectionOrdering.Matching);
	}

	[Test]
	[Covers("9846-4.3-10")]
	[Covers("9846-4.3.8-11")]
	[MethodDataSource(nameof(Duplicates))]
	public async Task List_WithADuplicate_IsRefusedWithIllegalParameter(ListKind kind, int length, int repeated, int position)
	{
		ushort[] values = Take(length);
		values[position < 0 ? values.Length + position : position] = values[repeated < 0 ? values.Length + repeated : repeated];

		AlertException? failure = await Assert.That(() => Parse(kind, values)).Throws<AlertException>();

		// RFC 9846, Section 4.3: "There MUST NOT be more than one extension of the same type in a given extension block"; Section 4.3.8: "Clients MUST NOT offer multiple KeyShareEntry values for the same group", which servers may check.
		await Assert.That(failure?.Alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	/// <summary>
	/// The item at index repeated (from the end when negative) again at index position: in the long list the second item repeating the first, or the last repeating the first, 65535, or the one before it; and in lists short enough for their items to be compared with each other, and a little longer, where the second, or both, are past those compared.
	/// </summary>
	public static IEnumerable<(ListKind Kind, int Length, int Repeated, int Position)> Duplicates()
	{
		(int Length, int Repeated, int Position)[] cases = [(Longest, 0, 1), (Longest, 0, -1), (Longest, 3, -1), (Longest, -2, -1), (2, 0, 1), (8, 0, 7), (8, 6, 7), (9, 0, 8), (9, 7, 8), (12, 9, 11)];
		return from kind in Enum.GetValues<ListKind>() from duplicate in cases select (kind, duplicate.Length, duplicate.Repeated, duplicate.Position);
	}

	[Test]
	[Covers("9846-4.3.8-11")]
	[MatrixDataSource]
	public async Task KeyShares_AreCheckedAgainstALongListOfSupportedGroups([Matrix(2, 8, 9)] int count, [Matrix] bool listed)
	{
		// Shares of the first groups of the long list and of its last, against supported_groups that lists them all, or all but the last: a few shares, whose groups are looked up in the list one by one, and more, whose groups are marked in a set.
		ushort[] groups = listed ? LongList : LongList.AsSpan(0, LongList.Length - 1).ToArray();
		ushort[] shares = [.. LongList.Take(count - 1), LongList[^1]];
		ClientHello hello = new()
		{
			Random = new byte[ClientHello.RandomLength],
			CipherSuites = [0x1301],
			Extensions =
			[
				new Extension(ExtensionType.SupportedGroups, ExtensionCodec.WriteUInt16List(groups)),
				new Extension(ExtensionType.SignatureAlgorithms, ExtensionCodec.WriteUInt16List([0x0403])),
				new Extension(ExtensionType.KeyShare, KeyShares(shares))
			]
		};

		AlertException? failure = null;
		try
		{
			ClientHelloVerifier.CheckExtensions13(hello);
		}
		catch (AlertException exception)
		{
			failure = exception;
		}

		// RFC 9846, Section 4.3.8: each KeyShareEntry "MUST correspond to a group offered in the "supported_groups" extension".
		await Assert.That(failure?.Alert).IsEqualTo(listed ? null : TlsAlertDescription.IllegalParameter);
	}

	[Test]
	public async Task GroupOfAClientHello_IsChosenWithoutCopyingItsKeyShares()
	{
		// Shares of 8000 bytes for seven groups that the server does not take, which fill most of what key_share holds, and one for X25519, which it takes.
		ushort[] groups = [0x0100, 0x0101, 0x0102, 0x0103, 0x0104, 0x0105, 0x0106, (ushort)TlsKeyExchangeGroup.X25519];
		ClientHello hello = new()
		{
			Random = new byte[ClientHello.RandomLength],
			CipherSuites = [0x1301],
			Extensions =
			[
				new Extension(ExtensionType.SupportedGroups, ExtensionCodec.WriteUInt16List(groups)),
				new Extension(ExtensionType.SignatureAlgorithms, ExtensionCodec.WriteUInt16List([0x0403])),
				new Extension(ExtensionType.KeyShare, ExtensionCodec.WriteClientKeyShares(groups.Select(static group => new KeyShareEntry(group, new byte[group is (ushort)TlsKeyExchangeGroup.X25519 ? 32 : 8000]))))
			]
		};
		using TlsConfiguration configuration = TlsConfiguration.CreateServer(new TlsServerOptions { ServerConfigurationSelector = static (_, _) => ValueTask.FromResult<TlsConfiguration?>(null) });
		ContextSettings settings = configuration.AcquireSettings();
		CipherSuiteInfo suite = CipherSuiteInfo.Find(0x1301) ?? throw new InvalidOperationException();
		long allocated;
		KeyShareEntry? share;
		try
		{
			// A warm-up run excludes type loading and JIT allocations from the measurement.
			_ = ClientHelloVerifier.SelectGroup13(settings, ClientHelloVerifier.CheckExtensions13(hello), suite);
			long before = GC.GetAllocatedBytesForCurrentThread();
			ClientHelloVerifier.KeyExchangeOffer13 offer = ClientHelloVerifier.CheckExtensions13(hello);
			(share, _) = ClientHelloVerifier.SelectGroup13(settings, offer, suite);
			allocated = GC.GetAllocatedBytesForCurrentThread() - before;
		}
		finally
		{
			settings.Release();
		}

		// A server reads the key shares of every ClientHello, where a hybrid share takes more than a kilobyte: the check of the extensions and the choice of the group read them once between them, and leave the keys where the ClientHello holds them, the one taken included, so that they allocate less than one of the shares of 8000 bytes would take.
		await Assert.That(share?.Group).IsEqualTo((ushort)TlsKeyExchangeGroup.X25519);
		await Assert.That(share?.KeyExchange.Length).IsEqualTo(32);
		await Assert.That(allocated).IsLessThan(8000 + AllocationMeasurement.CollectionSlack);
	}

	/// <summary>The first <paramref name="length" /> items of the long list in an array of their own.</summary>
	private static ushort[] Take(int length)
	{
		return length is Longest ? [.. LongList] : LongList.AsSpan(0, length).ToArray();
	}

	private static ushort[] Parse(ListKind kind, ushort[] values)
	{
		return kind switch
		{
			ListKind.Extensions => [.. Extension.ParseList(EmptyExtensions(values)).Select(static extension => extension.Type)],
			ListKind.KeyShares => [.. ExtensionCodec.ParseClientKeyShares(KeyShares(values)).Select(static share => share.Group)],
			_ => throw new ArgumentOutOfRangeException(nameof(kind))
		};
	}

	/// <summary>An extensions block, without its length, of an empty extension of each type.</summary>
	private static byte[] EmptyExtensions(ushort[] types)
	{
		byte[] block = new byte[types.Length * Extension.HeaderSize];
		for (int i = 0; i < types.Length; ++i)
		{
			BinaryPrimitives.WriteUInt16BigEndian(block.AsSpan(i * Extension.HeaderSize), types[i]);
		}

		return block;
	}

	/// <summary>The data of a client's key_share with a one-byte key in each group.</summary>
	private static byte[] KeyShares(ushort[] groups)
	{
		return ExtensionCodec.WriteClientKeyShares(groups.Select(static group => new KeyShareEntry(group, new byte[] { 1 })));
	}
}
