using Microsoft.Extensions.Logging;
using System.Security.Cryptography;
using Tls.Engine;
using Tls.Protocol;
using Tls.Records;

namespace Tls;

/// <remarks>
/// TLS over a stream: a call consumes whole records and leaves a partial one to the caller.
/// Records carry no epoch and are never lost, so read keys change at message boundaries, nothing is retransmitted or acknowledged, and a record that fails to open ends the connection, except early data that a server skips.
/// </remarks>
internal sealed partial class EngineCore
{
	/// <summary>TLS read side; null in DTLS.</summary>
	private readonly StreamRecords? _stream;

	/// <summary>TLS write side; null in DTLS, whose flights go out through <see cref="_output" />.</summary>
	private readonly StreamRecordWriter? _streamWriter;

	/// <summary>Empty records and ChangeCipherSpecs since the last nonempty handshake or application data record.</summary>
	private int _emptyRecords;

	private int _warningAlerts;

	private const int MaxEmptyRecords = 32;

	private const int MaxWarningAlerts = 4;

	/// <summary>KeyUpdates of the peer with no application data between them; each costs a derivation and possibly an answer.</summary>
	private int _keyUpdatesInARow;

	/// <summary>The most KeyUpdates that a peer sends in a row beyond the answers to our requests.</summary>
	private const int MaxKeyUpdatesInARow = 32;

	/// <summary>TLS 1.2: queue offset where the last no_renegotiation warning ends; 0 before the first.</summary>
	private long _renegotiationRefusalEnd;

	/// <summary>
	/// The most output queued when a post-handshake flight goes out: four times the default largest handshake message, enough for the answers to a few certificate requests with large chains.
	/// </summary>
	private const int MaxPendingOutput = 4 * 64 * 1024;

	public bool IsStream => _stream is not null;

	/// <summary>The longest 1.3 plaintext opened, content type and padding included, as record_size_limit counts it (RFC 8449, Section 4).</summary>
	private int LongestProtectedPlaintext => _stream?.LongestProtectedPlaintext ?? _readEpochs.LongestProtectedPlaintext;

	internal int GetStreamOpenedLength(int recordLength, out int maxContentLength)
	{
		StreamRecords stream = _stream ?? throw new InvalidOperationException();
		return stream.GetOpenedLength(recordLength, out maxContentLength);
	}

	/// <summary>Tests: capacity of the TLS output buffer; 0 when none is held.</summary>
	internal int StreamOutputBufferCapacity => _streamWriter?.BufferCapacity ?? 0;

	/// <summary>Tests: capacity of the TLS handshake reassembly buffer; 0 when none is held.</summary>
	internal int StreamHandshakeBufferCapacity => _stream?.HandshakeBufferCapacity ?? 0;

	public TlsEngineStatus StreamHandshake(ReadOnlySpan<byte> source, out int bytesConsumed)
	{
		using CallEntry entry = EnterCall();
		bytesConsumed = 0;
		ThrowIfUnavailable();
		try
		{
			using EngineCall.Scope call = EngineCall.Begin();
			if (!_started)
			{
				Start();
			}

			if (IsHandshakeComplete)
			{
				return TlsEngineStatus.Complete;
			}

			if (ContinueAfterResolution() is { } pending)
			{
				return pending;
			}

			while (!IsHandshakeComplete && _suspension is null)
			{
				int length = ProcessStreamRecord(source.Slice(bytesConsumed), default, out _);
				if (length is 0)
				{
					break;
				}

				bytesConsumed += length;
			}

			return _suspension ?? (IsHandshakeComplete ? TlsEngineStatus.Complete : TlsEngineStatus.NeedMoreData);
		}
		catch (Exception exception)
		{
			throw Halt(exception);
		}
	}

	//= 5246-7.2.1-C1 9846-6.1-1 9846-6.1-9
	public TlsEngineStatus StreamRead(ReadOnlySpan<byte> source, Span<byte> destination, out int bytesConsumed, out int bytesWritten)
	{
		using CallEntry entry = EnterCall();
		bytesConsumed = 0;
		bytesWritten = 0;
		ThrowIfUnavailable();
		EnsureHandshakeComplete();
		TlsEngineStatus status = TlsEngineStatus.NeedMoreData;
		try
		{
			using EngineCall.Scope call = EngineCall.Begin();
			if (ContinueAfterResolution() is { } pending)
			{
				return pending;
			}

			while (!_peerClosed)
			{
				int length = ProcessStreamRecord(source.Slice(bytesConsumed), destination, out RecordOutcome outcome);
				if (outcome.Kind is RecordOutcomeKind.DestinationTooSmall)
				{
					status = TlsEngineStatus.DestinationTooSmall;
					break;
				}

				if (length is 0)
				{
					break;
				}

				bytesConsumed += length;
				if (_suspension is { } suspension)
				{
					status = suspension;
					break;
				}

				if (outcome.Kind is RecordOutcomeKind.ApplicationData)
				{
					bytesWritten = outcome.Length;
					status = TlsEngineStatus.Complete;
					break;
				}
			}
		}
		catch (Exception exception)
		{
			throw Halt(exception);
		}

		return status is TlsEngineStatus.NeedMoreData && _peerClosed ? TlsEngineStatus.Closed : status;
	}

	public TlsEngineStatus StreamDrainPendingOutput(Span<byte> destination, out int bytesWritten)
	{
		using CallEntry entry = EnterCall();
		ObjectDisposedException.ThrowIf(_disposed, Owner);
		bytesWritten = DrainStreamOutput(destination);
		return TlsEngineStatus.Complete;
	}

	/// <summary>Queued stream bytes, which must go out before the alerts that <see cref="Shutdown" /> writes; always 0 in DTLS.</summary>
	internal int PendingStreamOutput => (int)(_streamWriter?.PendingLength ?? 0);

	/// <summary>
	/// Drains queued stream records, as many bytes as <paramref name="destination" /> holds; 0 in DTLS.
	/// Ahead of the closing alerts it takes all of them, including the rest of a partly drained record, so that records go out in the order they were protected (RFC 5246, Section 6.2.1).
	/// </summary>
	//= 5246-6.2.1-6
	private int DrainStreamOutput(Span<byte> destination)
	{
		if (_streamWriter is not { } writer)
		{
			return 0;
		}

		int written = writer.Drain(destination);
		_handedOut |= written is not 0;
		return written;
	}

	/// <summary>Opens the record at the start of <paramref name="source" /> and handles what it carries; returns its length, or 0 when it has not arrived whole or the application destination is too small.</summary>
	//= 5246-6-2 5246-6.2.1-3 5246-6.2.1-5 5246-6.2.1-7 9846-4.3.2-4 9846-5-1 9846-5-2 9846-5-3 9846-5-4 9846-5-6 9846-5.1-3 9846-5.1-4 9846-5.4-4
	private int ProcessStreamRecord(ReadOnlySpan<byte> source, Span<byte> applicationDestination, out RecordOutcome outcome)
	{
		StreamRecords stream = _stream ?? throw new InvalidOperationException();
		outcome = default;
		int length = stream.GetRecordLength(source);
		if (length is 0)
		{
			return 0;
		}

		ReadOnlySpan<byte> record = source.Slice(0, length);
		// Application data must fit the caller's buffer, because a record cannot be opened twice.
		// It opens directly there when the buffer also holds the TLS 1.3 content type and padding.
		bool protectedRecord = IsHandshakeComplete && stream.MayCarryApplicationData(record);
		int openedLength = stream.GetOpenedLength(length, out int maxContent);
		// TLS 1.3 content is at most 2^14 bytes (RFC 9846, Section 5.4), so a destination that large takes any record that opens.
		if (protectedRecord && applicationDestination.Length < Math.Min(maxContent, StreamRecords.MaxPlaintextLength))
		{
			outcome = new RecordOutcome(RecordOutcomeKind.DestinationTooSmall, 0);
			return 0;
		}

		bool direct = protectedRecord && applicationDestination.Length >= openedLength;
		byte[]? rented = direct ? null : RecordPool.Rent(length);
		try
		{
			Span<byte> plaintext = direct ? applicationDestination : rented;
			ulong epoch = stream.ReadEpoch;
			ulong sequence = stream.ReadSequence;
			ContentType type = stream.Open(record, plaintext, _readEpochs.Limit, out int written);
			if (type is 0)
			{
				// Early data that the server skips.
				return length;
			}

			ReadOnlySpan<byte> content = plaintext.Slice(0, written);
			// TLS 1.3 handshake fragments must be consecutive (RFC 9846, Section 5.1).
			// In 1.2 content types may interleave (RFC 5246, Section 6.2.1), but a ChangeCipherSpec switches keys, so it only comes between whole messages (Section 7.4.9) and whole alerts.
			if (stream.HasPartialHandshake && type is not ContentType.Handshake && (type is ContentType.ChangeCipherSpec || !UsesRecordRules12))
			{
				throw AlertException.Unexpected($"A {type} record interrupts a handshake message.");
			}

			if (stream.HasPartialAlert && type is ContentType.ChangeCipherSpec)
			{
				throw AlertException.Unexpected("A ChangeCipherSpec record interrupts an alert.");
			}

			CountIdleRecords(type, content);

			switch (type)
			{
				// RFC 9846, Section 5.4: an empty handshake or alert record is unexpected, not malformed.
				case ContentType.Handshake or ContentType.Alert when content.IsEmpty:
					throw AlertException.Unexpected($"Empty {type} record.");
				case ContentType.Handshake:
					stream.AddHandshake(content);
					ProcessStreamMessages();
					break;
				case ContentType.Alert:
					if (epoch is not 0 && record[0] is (byte)ContentType.Alert && _protocol is Versions.V13 && _logger.IsEnabled(LogLevel.Debug))
					{
						// TLS 1.3 protected records go as application_data (RFC 9846, Section 5.2), so this alert came in the clear and proves nothing.
						_logger.UnprotectedAlertRead(written, PeerEndPoint);
					}

					HandleAlert(content, epoch, sequence, ref outcome);
					break;
				case ContentType.ChangeCipherSpec when content is [1] && stream.AwaitsChangeCipherSpec:
					// RFC 5246, Section 7.1: the peer's records are protected from here on.
					stream.ActivateAtChangeCipherSpec();
					break;
				case ContentType.ChangeCipherSpec when !IsHandshakeComplete && content is [1] && record[0] is (byte)ContentType.ChangeCipherSpec && _protocol is not Versions.V12
					&& !(_settings.IsServer && Server.ClientHelloBody.Length is 0):
					// RFC 9846, Section 5: drop the unprotected ChangeCipherSpec that middlebox compatibility mode sends between the first ClientHello and Finished.
					break;
				case ContentType.ApplicationData when IsHandshakeComplete:
					if (!content.IsEmpty)
					{
						_keyUpdatesInARow = 0;
					}

					if (!direct)
					{
						content.CopyTo(applicationDestination);
					}

					outcome = new RecordOutcome(RecordOutcomeKind.ApplicationData, written);
					break;
				default:
					throw AlertException.Unexpected($"Unexpected {type} record.");
			}
		}
		finally
		{
			if (rented is not null)
			{
				CryptographicOperations.ZeroMemory(rented.AsSpan(0, length));
				RecordPool.Return(rented);
			}
		}

		return length;
	}

	/// <summary>
	/// Fails the connection after more than <see cref="MaxEmptyRecords" /> empty records or ChangeCipherSpecs with no handshake or application content between them: a stream of them would stall the connection.
	/// </summary>
	//= 9846-5-1
	private void CountIdleRecords(ContentType type, ReadOnlySpan<byte> content)
	{
		// Only nonempty handshake or application data resets both counters, so alternating warnings and empty records still count.
		if (type is ContentType.Handshake or ContentType.ApplicationData && !content.IsEmpty)
		{
			_emptyRecords = 0;
			_warningAlerts = 0;
			return;
		}

		_emptyRecords += content.IsEmpty || type is ContentType.ChangeCipherSpec ? 1 : 0;
		if (_emptyRecords > MaxEmptyRecords)
		{
			throw AlertException.Unexpected("Too many records in a row without content.");
		}
	}

	/// <summary>
	/// Stream only: fails the connection after more than <see cref="MaxWarningAlerts" /> alerts that end nothing, with no handshake or application content between them: 1.2 warnings, and 1.3 user_canceled of any level.
	/// Counted per alert, since a 1.2 record may carry several (RFC 5246, Section 6.2.1).
	/// </summary>
	//= 9846-5-1
	private void CountWarningAlert()
	{
		if (_stream is not null && ++_warningAlerts > MaxWarningAlerts)
		{
			throw AlertException.Unexpected("Too many warning alerts in a row.");
		}
	}

	//= 5246-7.2.2-C3 5246-7.2.2-C4 5246-7.4-2 5246-7.4.1.1-3 5246-7.4.1.1-5 5246-7.4.1.1-C2 5746-4.2-1 5746-4.2-2 5746-4.4-1 5746-5-1 7925-17-1
	//= 7925-17-2 9846-4-2 9846-4.2.2-4 9846-4.2.2-5
	private void ProcessStreamMessages()
	{
		StreamRecords stream = _stream ?? throw new InvalidOperationException();
		while (_suspension is null && _failure is null && stream.TryTakeMessage(_options.MaxHandshakeMessageSize, out HandshakeMessage? message))
		{
			if (message.Type is HandshakeType.HelloRequest && IgnoresHelloRequest)
			{
				// RFC 5246, Section 7.4.1.1, as in DTLS (HandleHandshakeRecord).
				// The handshake is not complete, so no deferred read keys wait.
				continue;
			}

			if (_protocol is Versions.V12 && IsHandshakeComplete && message.Type == RenegotiationRequest)
			{
				// Renegotiation is unsupported: refuse it with a no_renegotiation warning and keep the connection open (RFC 5746, Section 4.2; RFC 7925, Section 17).
				// A request that arrives while the last refusal is still queued gets none of its own, so a peer that never reads cannot grow the queue.
				StreamRecordWriter writer = _streamWriter ?? throw new InvalidOperationException();
				if (!writer.IsWaiting(_renegotiationRefusalEnd))
				{
					SendAlert(1, TlsAlertDescription.NoRenegotiation);
					_renegotiationRefusalEnd = writer.Queued;
				}
			}
			else if (IsHandshakeComplete)
			{
				if (message.Type is HandshakeType.KeyUpdate && ++_keyUpdatesInARow > MaxKeyUpdatesInARow && !_keyUpdates.TryExcuse())
				{
					throw AlertException.Unexpected("Too many KeyUpdates in a row.");
				}

				HandlePostHandshake(message);
			}
			else if (_settings.IsServer)
			{
				Server.HandleMessage(message);
			}
			else
			{
				Client.HandleMessage(message);
			}

			if (IsHandshakeComplete)
			{
				stream.ActivateDeferredRead();
			}
		}
	}

	/// <summary>Writes a flight as TLS records, packing each epoch's messages into as few records as possible, and queues them.</summary>
	/// <remarks>
	/// Nothing is kept for retransmission or timed, so no clock is read: a clock exception after sealing would leave records queued while the operation throws.
	/// After the handshake, more than <see cref="MaxPendingOutput" /> still queued means the peer keeps asking while reading nothing, so the connection fails with unexpected_message instead of queuing without bound.
	/// </remarks>
	private void SendStreamFlight(OutgoingFlight flight)
	{
		StreamRecordWriter writer = _streamWriter ?? throw new InvalidOperationException();
		if (IsHandshakeComplete && writer.PendingLength > MaxPendingOutput)
		{
			throw AlertException.Unexpected("The peer asks for more while it reads none of what waits to go out.");
		}

		writer.WriteFlight(flight, _protocol is Versions.V12);
	}
}
