using System.Security.Cryptography;
using Tls.Protocol;

namespace Tls.Engine;

/// <summary>The validated copy of a <see cref="TlsClientHelloLayout" /> that a client context keeps.</summary>
internal sealed class ClientHelloLayout
{
	/// <summary>The longest PaddedLength whose ClientHello one record of 2^14 bytes holds whole (RFC 6347, Section 4.1).</summary>
	/// <remarks>The smallest padding is a bare extension header, which takes a ClientHello one byte short of PaddedLength three bytes past it (RFC 7685, Section 4).</remarks>
	private const int MaxPaddedLengthInOneRecord = DtlsEngine.MaxPlaintextRecordSize - (Extension.HeaderSize - 1);

	/// <summary>Random ordering excludes padding so it keeps its default position.</summary>
	private static readonly ushort[] Permutable = [.. Enum.GetValues<TlsClientHelloExtension>().Where(static extension => extension is not TlsClientHelloExtension.Padding).Select(static extension => (ushort)extension)];

	/// <summary>The rank of each type in ExtensionOrder; null without a list.</summary>
	private readonly IReadOnlyDictionary<ushort, int>? _ranks;

	private ClientHelloLayout(IReadOnlyDictionary<ushort, int>? ranks, TlsClientHelloLayout layout)
	{
		_ranks = ranks;
		Permutes = layout.PermuteExtensions;
		PaddedLength = layout.PaddedLength;
		GreaseFields = layout.GreaseFields ?? TlsGreaseFields.All;
	}

	/// <summary>Whether each handshake draws its own extension order.</summary>
	public bool Permutes { get; }

	/// <summary>Minimum ClientHello size in bytes, including its handshake header (RFC 7685), or null for no size target.</summary>
	public int? PaddedLength { get; }

	public TlsGreaseFields GreaseFields { get; }

	/// <summary>
	/// The longest PaddedLength: 65,535 bytes in TLS (RFC 9846, Section 4.2.2); in DTLS <see cref="MaxPaddedLengthInOneRecord" />, minus 255 when DTLS 1.2 is enabled.
	/// </summary>
	/// <remarks>
	/// A server takes a ClientHello before its cookie only if it fits one record whole, even when it arrives in fragments (<see cref="DtlsClientHelloAssembler.MaxMessageSize" />).
	/// The ClientHello that answers a HelloVerifyRequest keeps its padding and adds a cookie of up to 255 bytes (RFC 6347, Section 4.2.1), hence the DTLS 1.2 margin.
	/// After a HelloRetryRequest the second ClientHello is padded anew (RFC 9846, Section 4.2.2).
	/// </remarks>
	public static int MaxPaddedLength(bool stream, Versions protocols)
	{
		return stream ? ushort.MaxValue : protocols.HasFlag(Versions.V12) ? MaxPaddedLengthInOneRecord - HelloVerifyRequest.MaxCookieLength : MaxPaddedLengthInOneRecord;
	}

	/// <summary>
	/// Validates and copies <paramref name="layout" />; returns null for none or for one that changes nothing.
	/// <paramref name="maxPaddedLength" /> is the limit from <see cref="MaxPaddedLength" />.
	/// </summary>
	/// <exception cref="ArgumentException">The options conflict.</exception>
	/// <exception cref="ArgumentOutOfRangeException">A value is out of range or undefined.</exception>
	//= 8701-3.1-4 9846-4.3.8-3 9846-4.3.8-10
	public static ClientHelloLayout? Create(TlsClientHelloLayout? layout, bool useGrease, int maxPaddedLength)
	{
		if (layout is null)
		{
			return null;
		}

		if (layout is { ExtensionOrder: not null, PermuteExtensions: true })
		{
			throw new ArgumentException("PermuteExtensions draws the order that ExtensionOrder would set, so set one of them.", nameof(TlsClientHelloLayout.PermuteExtensions));
		}

		if (layout.PaddedLength is { } paddedLength && (paddedLength < 1 || paddedLength > maxPaddedLength))
		{
			string reason = maxPaddedLength switch
			{
				ushort.MaxValue => "A ClientHello is padded to 1 to 65535 bytes.",
				MaxPaddedLengthInOneRecord => $"A DTLS ClientHello is padded to 1 to {maxPaddedLength} bytes: the padding may overshoot by up to 3 bytes, and one record must still hold the ClientHello whole, which is all that a server takes before its cookie.",
				_ => $"A DTLS ClientHello is padded to 1 to {maxPaddedLength} bytes when DTLS 1.2 is enabled: the padding may overshoot by up to 3 bytes, the ClientHello that answers a HelloVerifyRequest adds a cookie of up to 255 bytes, and one record must still hold it whole, which is all that a server takes before its cookie."
			};
			throw new ArgumentOutOfRangeException(nameof(TlsClientHelloLayout.PaddedLength), paddedLength, reason);
		}

		if (layout.GreaseFields is { } fields)
		{
			if ((fields & ~TlsGreaseFields.All) is not TlsGreaseFields.None)
			{
				throw new ArgumentOutOfRangeException(nameof(TlsClientHelloLayout.GreaseFields), fields, "Not fields that the library sends GREASE values in.");
			}

			if (!useGrease)
			{
				throw new ArgumentException("GreaseFields chooses where UseGrease sends GREASE values, so it needs UseGrease.", nameof(TlsClientHelloLayout.GreaseFields));
			}

			if (fields.HasFlag(TlsGreaseFields.KeyShare) && !fields.HasFlag(TlsGreaseFields.SupportedGroups))
			{
				throw new ArgumentException("A GREASE key share is of the GREASE group of supported_groups (RFC 8701, Section 3.1; RFC 9846, Section 4.3.8), so KeyShare needs SupportedGroups.", nameof(TlsClientHelloLayout.GreaseFields));
			}
		}

		Dictionary<ushort, int>? ranks = null;
		if (layout.ExtensionOrder is { Count: not 0 } order)
		{
			ranks = [];
			for (int i = 0; i < order.Count; ++i)
			{
				TlsClientHelloExtension extension = order[i];
				if (!Enum.IsDefined(extension))
				{
					throw new ArgumentOutOfRangeException(nameof(TlsClientHelloLayout.ExtensionOrder), extension, "Not an extension that the library sends.");
				}

				if (!ranks.TryAdd((ushort)extension, i))
				{
					throw new ArgumentException($"{extension} is listed twice; a ClientHello carries one extension of each type (RFC 9846, Section 4.3).", nameof(TlsClientHelloLayout.ExtensionOrder));
				}
			}
		}

		bool changesNothing = ranks is null && !layout.PermuteExtensions && layout.PaddedLength is null && layout.GreaseFields is null or TlsGreaseFields.All;
		return changesNothing ? null : new ClientHelloLayout(ranks, layout);
	}

	/// <summary>The extension ranks for one handshake, kept by all its ClientHellos; null keeps the library's order.</summary>
	//= 9846-4.2.2-2
	public IReadOnlyDictionary<ushort, int>? DrawRanks()
	{
		if (!Permutes)
		{
			return _ranks;
		}

		Span<ushort> order = stackalloc ushort[Permutable.Length];
		Permutable.CopyTo(order);
		RandomNumberGenerator.Shuffle(order);
		Dictionary<ushort, int> drawn = new(order.Length);
		for (int i = 0; i < order.Length; ++i)
		{
			drawn.Add(order[i], i);
		}

		return drawn;
	}
}
