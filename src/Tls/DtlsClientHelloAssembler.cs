using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using System.Diagnostics.CodeAnalysis;
using System.Net;
using Tls.Engine;
using Tls.Protocol;
using Tls.Records;

namespace Tls;

/// <summary>
/// Reassembles ClientHellos that span datagrams from addresses without an engine, for the stateless cookie exchange of <see cref="DtlsConfiguration.VerifyClientHello(ReadOnlySpan{byte}, SocketAddress, Span{byte}, out int)" />, which requires a complete ClientHello in the first record of a datagram.
/// </summary>
/// <remarks>
/// <para>
/// A server managing its own I/O keeps one assembler per socket and submits datagrams from unassociated addresses when VerifyClientHello returns <see cref="DtlsClientHelloStatus.Invalid" />.
/// Verify the complete record returned by <see cref="TryAssemble" />, then pass it to <see cref="DtlsEngine.Handshake(ReadOnlySpan{byte}, out int)" /> if the cookie is accepted.
/// <see cref="DtlsListener" /> and server-side <see cref="DtlsTransport" /> use this procedure.
/// This library's client fragments its second ClientHello by default, for its hybrid key share.
/// </para>
/// <para>
/// Before a cookie verifies the source address, the assembler retains only fragment bytes, no session or cryptographic state (RFC 9147, Section 11), within bounds that spoofed sources cannot raise:
/// </para>
/// <list type="bullet">
/// <item><description>
/// Each address can buffer one ClientHello body of up to 16,372 bytes, which fits with its handshake header in a 2^14-byte record (RFC 6347, Section 4.1).
/// This limit applies regardless of <see cref="DtlsEngineOptions.MaxHandshakeMessageSize" />.
/// VerifyClientHello answers the first fragment of a larger ClientHello with illegal_parameter so the peer can fail promptly.
/// </description></item>
/// <item><description>
/// At most 256 addresses use about 19 KiB each, or about 5 MB total.
/// When full, the assembler evicts the oldest entry so spoofed sources cannot reserve every slot indefinitely.
/// </description></item>
/// <item><description>3 seconds from the first fragment of an address, after which a fragment starts its ClientHello over.</description></item>
/// </list>
/// <para>
/// Malformed or conflicting fragments are discarded, preserving the first accepted bytes.
/// A different message_seq restarts reassembly for the address.
/// Spoofed fragments from the client's address between the stateless reply and the second ClientHello can delay the handshake; withstanding that would take keeping several candidates.
/// The assembler is not thread-safe: use it from one receive loop, or serialize its calls.
/// </para>
/// </remarks>
public sealed class DtlsClientHelloAssembler
{
	private const int MaxEntries = 256;

	/// <summary>
	/// The longest ClientHello body kept, which fits with its handshake header in one 2^14-byte record (RFC 6347, Section 4.1).
	/// A new engine takes the cookie-bearing ClientHello only whole in one record (<see cref="EngineCore.ServerHandshake.FollowClientHelloSequence" />), so a longer one would never reach it.
	/// </summary>
	//= 6347-4.1-C1
	internal const int MaxMessageSize = DtlsEngine.MaxPlaintextRecordSize - HandshakeMessage.HeaderSize;

	private static readonly TimeSpan Lifetime = TimeSpan.FromSeconds(3);

	private readonly Dictionary<SocketAddress, Entry> _entries = [];
	private readonly TimeProvider _time;
	private readonly ILogger _logger;

	/// <summary>Creates an assembler that expires fragments using the system clock.</summary>
	public DtlsClientHelloAssembler()
		: this(TimeProvider.System)
	{
	}

	/// <summary>Creates an assembler that expires fragments using <paramref name="timeProvider" />.</summary>
	/// <remarks>The constructor captures the clock's <see cref="TimeProvider.TimestampFrequency" />.</remarks>
	/// <exception cref="ArgumentException">The TimestampFrequency of <paramref name="timeProvider" /> is not positive.</exception>
	public DtlsClientHelloAssembler(TimeProvider timeProvider)
		: this(timeProvider, null)
	{
	}

	/// <summary>Uses <paramref name="timeProvider" /> for expiry and <paramref name="logger" /> for capacity evictions.</summary>
	internal DtlsClientHelloAssembler(TimeProvider timeProvider, ILogger? logger)
	{
		ArgumentNullException.ThrowIfNull(timeProvider);
		_time = ApplicationClock.Of(timeProvider, nameof(timeProvider));
		_logger = logger ?? NullLogger.Instance;
	}

	/// <summary>
	/// Processes fragments from an unassociated address and returns the complete ClientHello when reassembly finishes.
	/// </summary>
	/// <remarks>A datagram whose first record holds no ClientHello fragment, or a whole ClientHello, is ignored.</remarks>
	/// <param name="datagram">The datagram, which VerifyClientHello found <see cref="DtlsClientHelloStatus.Invalid" />.</param>
	/// <param name="remoteAddress">The address it came from.</param>
	/// <param name="clientHello">
	/// On success, the complete ClientHello in a plaintext record with the highest record sequence number seen for its fragments, for VerifyClientHello and the engine.
	/// The caller owns it.
	/// </param>
	/// <returns>Whether the datagram completed a ClientHello.</returns>
	public bool TryAssemble(ReadOnlySpan<byte> datagram, SocketAddress remoteAddress, [NotNullWhen(true)] out byte[]? clientHello)
	{
		ArgumentNullException.ThrowIfNull(remoteAddress);
		clientHello = Add(datagram, remoteAddress, candidate: false);
		return clientHello is not null;
	}

	/// <summary>Adds the ClientHello fragments of <paramref name="datagram" />, from <paramref name="address" />, whose first record holds part of a ClientHello.</summary>
	/// <remarks>
	/// A candidate is a fragment without a random from an established connection's address.
	/// It can continue a replacement ClientHello whose first fragment was too short to contain the random.
	/// A candidate entry stays out of <see cref="Contains" />, adds nothing to a non-candidate entry, and gives way to non-candidate fragments.
	/// </remarks>
	/// <returns>A datagram holding the whole ClientHello as one record within the limit of 2^14 bytes once all fragments arrived; otherwise null.</returns>
	internal byte[]? Add(ReadOnlySpan<byte> datagram, SocketAddress address, bool candidate = false)
	{
		if (!ClientHelloVerifier.TryReadFragment(datagram, out _, out bool partial) || !partial)
		{
			return null;
		}

		long now = _time.GetTimestamp();
		if (_entries.TryGetValue(address, out Entry? entry) && (entry.Expires <= now || entry.IsCandidate && !candidate))
		{
			_entries.Remove(address);
			entry = null;
		}

		if (entry is { IsCandidate: false } && candidate)
		{
			return null;
		}

		while (RecordFramer.TryRead(datagram, 0, out RawRecord record))
		{
			datagram = datagram.Slice(record.Length);
			ReadOnlySpan<byte> payload = record.Payload;
			// Only records the engine accepts can contribute to the assembled ClientHello.
			if (!ClientHelloVerifier.IsPlaintextHandshake(record) || !HandshakeMessage.TryPeekClientHelloSequence(payload, out ushort sequence) || !HoldsOnly(payload, sequence))
			{
				continue;
			}

			if (entry is null || entry.Reassembler.NextSequence != sequence)
			{
				if (entry is null)
				{
					MakeRoom(now);
				}

				entry = new Entry(new Reassembler(MaxMessageSize), now + Timestamps.ToTicks(_time, Lifetime)) { IsCandidate = candidate };
				entry.Reassembler.Reset(sequence);
				_entries[SocketAddresses.Clone(address)] = entry;
			}

			// An unverified sender cannot abort a handshake with malformed or conflicting fragments.
			entry.Reassembler.AddRecord(payload, 0, Reassembler.Origin.PeerStartingOver);

			entry.RecordSequence = Math.Max(entry.RecordSequence, record.Sequence);
			if (entry.Reassembler.TryDequeue(out HandshakeMessage? message))
			{
				_entries.Remove(address);
				return ClientHelloVerifier.EncodePlaintextRecord(HandshakeType.ClientHello, message.Sequence, message.Body, entry.RecordSequence);
			}
		}

		return null;
	}

	/// <summary>Whether the address has an unexpired non-candidate entry (see <see cref="Add" />).</summary>
	internal bool Contains(SocketAddress address)
	{
		return _entries.TryGetValue(address, out Entry? entry) && entry is { IsCandidate: false } && entry.Expires > _time.GetTimestamp();
	}

	/// <summary>
	/// Whether every fragment of the record belongs to the ClientHello at <paramref name="sequence" /> of at most <see cref="MaxMessageSize" /> bytes.
	/// Other records are skipped and make no room.
	/// </summary>
	private static bool HoldsOnly(ReadOnlySpan<byte> record, ushort sequence)
	{
		BufferReader reader = new(record);
		try
		{
			while (!reader.IsEmpty)
			{
				HandshakeFragmentHeader header = HandshakeMessage.ReadHeader(ref reader);
				reader.ReadBytes(header.FragmentLength);
				if (header.Type is not HandshakeType.ClientHello || header.Sequence != sequence || header.Length > MaxMessageSize)
				{
					return false;
				}
			}
		}
		catch (AlertException)
		{
			return false;
		}

		return true;
	}

	/// <summary>When the table is full, removes expired entries or evicts the oldest if none have expired.</summary>
	private void MakeRoom(long now)
	{
		if (_entries.Count < MaxEntries)
		{
			return;
		}

		SocketAddress? oldest = null;
		long oldestExpiry = long.MaxValue;
		foreach (KeyValuePair<SocketAddress, Entry> pair in _entries)
		{
			if (pair.Value.Expires <= now)
			{
				_entries.Remove(pair.Key);
			}
			else if (pair.Value.Expires < oldestExpiry)
			{
				oldest = pair.Key;
				oldestExpiry = pair.Value.Expires;
			}
		}

		if (_entries.Count >= MaxEntries && oldest is not null)
		{
			_entries.Remove(oldest);
			// Debug level, as spoofed senders can trigger evictions at will.
			if (_logger.IsEnabled(LogLevel.Debug))
			{
				_logger.ClientHelloFragmentsEvicted(SocketAddresses.ToEndPoint(oldest));
			}
		}
	}

	/// <summary>Reassembly state valid until <paramref name="expires" />, in ticks of the assembler's clock.</summary>
	private sealed class Entry(Reassembler reassembler, long expires)
	{
		public Reassembler Reassembler { get; } = reassembler;

		public long Expires { get; } = expires;

		public ulong RecordSequence { get; set; }

		public bool IsCandidate { get; init; }
	}
}
