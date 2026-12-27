using CryptoBase.Abstractions.Signatures;
using CryptoBase.X509;
using Microsoft.Extensions.Logging;
using System.Diagnostics;
using System.Diagnostics.CodeAnalysis;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.ExceptionServices;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text;
using Tls.Engine;
using Tls.Protocol;
using Tls.Records;

namespace Tls;

/// <summary>
/// Handshake and record-layer state for one connection.
/// The public engines forward to its public members and document them.
/// </summary>
internal sealed partial class EngineCore : IDisposable
{
	public const int MaxPlaintextRecordSize = 16384;

	/// <summary>The epoch of the 1.3 handshake keys in DTLS records (RFC 9147, Section 6.1); TLS numbers its keys the same way.</summary>
	private const ulong HandshakeEpoch = 2;

	private readonly DtlsEngineOptions _options;
	private readonly Reassembler _reassembler;
	private ContextSettings _settings;

	/// <summary>The original context once SetConfiguration replaced it.
	/// Tickets and session caches stay with it.</summary>
	private ContextSettings? _routingSettings;

	private Versions _protocol;

	private ExceptionDispatchInfo? _failure;

	private bool _inCall;
	private int _queries;

	/// <summary>Whether any output was handed out: drained, or delivered with <see cref="ConfirmsDelivery" /> (see <see cref="MaySendAlert" />).</summary>
	private bool _handedOut;

	/// <summary>Alerts sent and received that <see cref="TryDequeueAlert" /> has not returned; only the latest <see cref="MaxQueuedAlerts" /> stay.</summary>
	private readonly Queue<TlsAlert> _alerts = new();

	private const int MaxQueuedAlerts = 16;

	/// <summary>Failure timestamp used to bound alert retransmissions (<see cref="AlertResendDeadline" />).</summary>
	private long _failedAt;

	/// <summary>The cap on how long an ended session keeps reading (<see cref="ReadingAfterTheEnd" />).</summary>
	private static readonly TimeSpan MaxReadingAfterTheEnd = TimeSpan.FromSeconds(60);

	private TlsEngineStatus? _suspension;

	private Action? _resume;
	private bool _resolved;
	private bool _started;
	private long _startedAt;
	private bool _disposed;
	private bool _peerClosed;
	private bool _localClosed;

	/// <summary>Whether <see cref="FailOutsideSession" /> logged the session's end, so that a later end logs nothing.</summary>
	private bool _failedOutside;

	private readonly HandshakeContext _context;

	private readonly ClientHandshake? _client;

	private readonly ServerHandshake? _server;

	private readonly SessionTickets _tickets;
	private readonly KeyUpdates _keyUpdates;
	private readonly ClientAuthentication _clientAuthentication;
	private readonly ConnectionIds _connectionIds;
	private readonly ReturnRoutability _returnRoutability;

	/// <summary>Ignores what the application's logger throws (<see cref="BestEffortLogger" />), so that logging never interrupts the session, such as before keys are erased.</summary>
	private readonly ILogger _logger;

	/// <summary>The public engine, which an ObjectDisposedException names.</summary>
	public object Owner { get; init; }

	/// <param name="options">Validated by the caller (<see cref="ValidateOptions" />) and owned by the core.</param>
	/// <param name="settings">Acquired by the caller; the core releases them.</param>
	/// <param name="logger">The configuration's <see cref="BestEffortLogger" />.</param>
	//= 6347-4.2.4.1-1 7925-11-1 9147-5.8.2-1 9147-5.8.2-5
	internal EngineCore(DtlsEngineOptions options, ContextSettings settings, ILogger logger)
	{
		_options = options;
		TimeProvider = ApplicationClock.Of(options.TimeProvider, nameof(DtlsEngineOptions.TimeProvider));
		_reassembler = new Reassembler(options.MaxHandshakeMessageSize);
		_readEpochs = new ReadEpochs(options.ReplayWindowSize);
		_settings = settings;
		_logger = logger;
		_writeEpochs = new WriteEpochs(settings.IsStream);
		_stream = settings.IsStream ? new StreamRecords() : null;
		_streamWriter = settings.IsStream ? new StreamRecordWriter(_writeEpochs, settings.IsServer) : null;
		// With SRTP profiles configured, the default initial timeout is 400 ms (RFC 9147, Section 5.8.2).
		_timer = new RetransmissionTimer(TimeProvider, options.InitialRetransmissionTimeout ?? (_settings.SrtpProfiles.Length is not 0 ? TimeSpan.FromMilliseconds(400) : TimeSpan.FromSeconds(1)));
		_context = new HandshakeContext(_settings.IsServer)
		{
			TargetHostName = _settings.IsServer ? null : options.TargetHostName ?? _settings.TargetHost,
			IsStream = _settings.IsStream
		};
		_client = _settings.IsServer ? null : new ClientHandshake(this);
		_server = _settings.IsServer ? new ServerHandshake(this) : null;
		_tickets = new SessionTickets(this);
		_keyUpdates = new KeyUpdates(this);
		_writeEpochs.KeyUpdateDue = _keyUpdates.AfterKeysHalfUsed;
		_clientAuthentication = new ClientAuthentication(this);
		_connectionIds = new ConnectionIds(this, options);
		_returnRoutability = new ReturnRoutability(this);
		_datagramMtu = options.DatagramMtu;
		Owner = this;
	}

	/// <remarks>
	/// The MTU must fit a handshake fragment with every current or eligible peer connection ID (<see cref="ConnectionIds.Fits" />).
	/// </remarks>
	//= 6347-4.1.1.1-7 9146-3-2 9147-4.4-9
	public int DatagramMtu
	{
		get => _datagramMtu;
		set
		{
			using CallEntry entry = EnterCall();
			ArgumentOutOfRangeException.ThrowIfLessThan(value, MinDatagramMtu);
			ArgumentOutOfRangeException.ThrowIfGreaterThan(value, MaxDatagramMtu);
			int connectionId = Math.Max(_connectionIds.LongestWritable, _returnRoutability.LongestConnectionId);
			if (!ConnectionIds.Fits(connectionId, value))
			{
				throw new ArgumentOutOfRangeException(nameof(value), value, $"{value}-byte datagrams leave no room for a handshake fragment beside the {connectionId}-byte connection ID of the peer.");
			}

			_datagramMtu = value;
		}
	}

	//= 9846-F.5-5
	public bool IsHandshakeComplete { get; private set; }

	public bool HasPendingOutput => _output.Count is not 0 || _streamWriter is { HasPendingOutput: true };

	/// <summary>Changes whenever the contents of a <see cref="TlsConnectionInfoBase" /> change, from the handshake's completion on.</summary>
	internal int ConnectionInfoVersion { get; private set; }

	/// <summary>
	/// Whether a transport that published <paramref name="published" />, or none, is to publish a new snapshot: once the handshake completed, but not while a post-handshake authentication waits for the validation of its credential, nor once the session failed or is disposed.
	/// </summary>
	internal bool IsConnectionInfoStale(TlsConnectionInfoBase? published)
	{
		return IsHandshakeComplete && (_suspension is null || _resolved) && _failure is null && !_disposed && published?.Version != ConnectionInfoVersion;
	}

	//= 9846-9.2-18
	public string? TargetHostName
	{
		get => _context.TargetHostName;
		set
		{
			using CallEntry entry = EnterCall();
			if (_settings.IsServer || _started)
			{
				throw new InvalidOperationException("TargetHostName can be set only on a client before the handshake starts.");
			}

			_context.TargetHostName = value is null ? null : ContextSettings.NormalizeHostName(value, nameof(value));
		}
	}

	public bool IsEncryptedClientHelloAccepted => _client?.EncryptedClientHelloAccepted ?? _server?.EncryptedClientHelloAccepted ?? false;

	public string? EncryptedClientHelloPublicName => _client?.EncryptedClientHelloPublicName;

	/// <summary>The name the peer's certificate is validated for: TargetHostName, or the ECH public name once the server rejected ECH.</summary>
	//= 9849-6.1.6-1 9849-6.1.7-1
	private string? CertificateHostName => _client?.CertificateHostName ?? _context.TargetHostName;

	public Versions NegotiatedProtocol => IsHandshakeComplete ? _protocol : Versions.None;

	public TlsCipherSuite NegotiatedCipherSuite => IsHandshakeComplete && _context.NegotiatedSuite is { } suite ? suite.Id : default;

	public TlsKeyExchangeGroup? NegotiatedKeyExchangeGroup => IsHandshakeComplete ? _context.KeyExchangeGroup : null;

	public SslApplicationProtocol NegotiatedApplicationProtocol => IsHandshakeComplete ? _context.ApplicationProtocol : default;

	public DtlsSrtpProfile? NegotiatedSrtpProfile => IsHandshakeComplete ? _context.SrtpProfile : null;

	public bool IsResumed => IsHandshakeComplete && _context.Resumed;

	/// <summary>Tests: the sessions this one kept for resumption, excluding a 1.2 session that a session ID resumption puts back unchanged.</summary>
	internal int NewSessions => _tickets.NewSessions;

	/// <summary>
	/// The BoGo shim and tests: <see cref="NewSessions" /> plus the 1.3 tickets of lifetime 0 that a client discards at once (RFC 9846, Section 4.7.1) but BoringSSL's new-session callback still reports.
	/// </summary>
	internal int NewSessionNotifications => _tickets.NewSessions + _tickets.ZeroLifetimeTickets;

	//= 9846-E-6
	public bool UsesExtendedMainSecret => IsHandshakeComplete && !_context.LegacyMasterSecret;

	//= 6347-4.1.1-1 6347-4.1.1-2 6347-4.1.1.1-5 8449-4-1 9147-4.3-2 9147-4.3-3 9147-4.4-4 9147-4.4-5 9147-4.4-6 9846-5.2-1
	//= 9846-5.4-7
	public int MaxApplicationDataSize => IsHandshakeComplete && _writeEpochs.Application is { } keys
		? _stream is null ? Math.Min(_writeEpochs.Limit.GetMaxContentLength(keys), _datagramMtu - keys.Overhead) : _writeEpochs.Limit.GetMaxContentLength(keys)
		: 0;

	internal int ApplicationRecordOverhead => IsHandshakeComplete && _writeEpochs.Application is { } keys ? keys.Overhead : 0;

	public int? RemoteRecordSizeLimit => IsHandshakeComplete ? _writeEpochs.Limit.Value : null;

	public Certificate? LocalCertificate => (_context.SentCredential?.Credential as LocalIdentity)?.Certificate;

	public SubjectPublicKeyInfo? LocalRawPublicKey => (_context.SentCredential?.Credential as LocalRawPublicKey)?.PublicKey;

	public TlsSignatureScheme? LocalSignatureScheme => _context.SentCredential?.Scheme;

	/// <summary>Whether this endpoint signed with the supplied key instance, even when other credentials have the same public key.</summary>
	internal bool SignedWith(ISignatureKey key)
	{
		return _context.SentCredential is { } signing && ReferenceEquals(signing.Credential.Key.Key, key);
	}

	public TlsSignatureScheme? RemoteSignatureScheme => _context.Peer?.Scheme;

	/// <remarks>The nullable type is explicit, as null would otherwise convert to empty memory.</remarks>
	public ReadOnlyMemory<byte>? PskIdentity => IsHandshakeComplete && _context.PskIdentity is { } identity ? new ReadOnlyMemory<byte>?(identity) : null;

	public ReadOnlyMemory<byte> OfferedPskIdentity => _suspension is TlsEngineStatus.NeedsPreSharedKey && _server is { } server ? server.OfferedPskIdentity : ReadOnlyMemory<byte>.Empty;

	internal TlsPskKeyResolver? PskResolver => _settings.PskResolver;

	internal DtlsServerConfigurationSelector? ConfigurationSelector => RoutingSettings.ConfigurationSelector;

	/// <summary>The 1.2 session store that DtlsTransport and the TLS connections query at NeedsStoredSession; null for none.</summary>
	internal ITlsSessionStore? SessionStore => RoutingSettings.SessionStore;

	internal TimeSpan SessionStoreTimeout => RoutingSettings.SessionStoreTimeout;

	public ReadOnlyMemory<byte> StoredSessionKey => _suspension is TlsEngineStatus.NeedsStoredSession && _server is { } server ? server.StoredSessionKey : ReadOnlyMemory<byte>.Empty;

	/// <summary>The options' clock, with the frequency read at creation (<see cref="ApplicationClock" />).</summary>
	internal ApplicationClock TimeProvider { get; }

	internal EndPoint? PeerEndPoint
	{
		get => field ??= _options.RemoteAddress is { Family: AddressFamily.InterNetwork or AddressFamily.InterNetworkV6 } address ? SocketAddresses.ToEndPoint(address) : null;
		set;
	}

	private string Role => _settings.IsServer ? "server" : "client";

	/// <summary>Null for a 1.2 plain PSK suite or 1.3 psk_ke.</summary>
	internal TlsKeyExchangeGroup? KeyExchangeGroup => _context.KeyExchangeGroup;

	/// <summary>Whether a HelloRetryRequest fixed the suite for this handshake.</summary>
	internal bool UsedHelloRetryRequest { get; private set; }

	internal ReadOnlySpan<byte> ServerRandom => _context.ServerRandom;

	/// <summary>Tests: whether the session still holds a PSK, which goes once nothing more derives from it.</summary>
	internal bool HoldsPreSharedKey => _server is { HoldsPreSharedKey: true };

	/// <summary>Tests: whether the session still holds an ephemeral private key, which goes once the shared secret exists.</summary>
	internal bool HoldsEphemeralKey => _context.KeyShares.Count is not 0;

	/// <summary>Tests: whether the client still holds the HPKE context of the ECH it offered, which goes when the handshake fails.</summary>
	internal bool HoldsEncryptedClientHelloContext => _client is { HoldsEncryptedClientHelloContext: true };

	/// <summary>Tests: whether the client still holds its ClientHello state, which goes once the handshake ends or is disposed.</summary>
	internal bool HoldsClientHelloState => _client is { HoldsHelloState: true };

	/// <summary>Tests: whether the server still holds its ClientHello state, a paused continuation included, which goes once the handshake ends or is disposed.</summary>
	internal bool HoldsServerHelloState => _server is { } server && (server.HoldsHelloState || _resume is not null);

	private ContextSettings RoutingSettings => _routingSettings ?? _settings;

	private ClientHandshake Client => _client ?? throw new InvalidOperationException("Only a client engine has a client handshake.");

	private ServerHandshake Server => _server ?? throw new InvalidOperationException("Only a server engine has a server handshake.");

	//= 9147-4.3-4 9846-F.5-5
	public TlsEngineStatus Handshake(ReadOnlySpan<byte> source, out int bytesConsumed)
	{
		using CallEntry entry = EnterCall();
		bytesConsumed = 0;
		ThrowIfUnavailableForInput(source);
		CanUpdatePeerAddress = false;
		AuthenticatedBytes = 0;
		try
		{
			using EngineCall.Scope call = EngineCall.Begin();
			RemoveRetiredReadEpochs();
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

			while (bytesConsumed < source.Length && !IsHandshakeComplete && _suspension is null)
			{
				bytesConsumed += ProcessDatagramRecord(source.Slice(bytesConsumed), default, out _);
			}

			EndInput();
			return _suspension ?? (IsHandshakeComplete ? TlsEngineStatus.Complete : TlsEngineStatus.NeedMoreData);
		}
		catch (Exception exception)
		{
			throw Halt(exception);
		}
	}

	//= 5246-7.2.1-C1 9147-4.3-4 9846-6-1 9846-6.1-9
	public TlsEngineStatus Read(ReadOnlySpan<byte> source, Span<byte> destination, out int bytesConsumed, out int bytesWritten)
	{
		using CallEntry entry = EnterCall();
		bytesConsumed = 0;
		bytesWritten = 0;
		ThrowIfUnavailableForInput(source);
		EnsureHandshakeComplete();
		CanUpdatePeerAddress = false;
		AuthenticatedBytes = 0;
		PathResponded = false;
		PathDropped = false;
		PathAnswerForNewPath = false;
		PathChallenged = false;
		_pathAnswers.Clear();
		int consumed = 0;
		int written = 0;
		TlsEngineStatus status = TlsEngineStatus.NeedMoreData;
		try
		{
			using EngineCall.Scope call = EngineCall.Begin();
			RemoveRetiredReadEpochs();
			if (ContinueAfterResolution() is { } pending)
			{
				EndInput();
				return pending;
			}

			while (consumed < source.Length)
			{
				int length = ProcessDatagramRecord(source.Slice(consumed), destination, out RecordOutcome outcome);
				if (outcome.Kind is RecordOutcomeKind.DestinationTooSmall)
				{
					status = TlsEngineStatus.DestinationTooSmall;
					break;
				}

				consumed += length;
				if (_suspension is { } suspension)
				{
					status = suspension;
					break;
				}

				if (outcome.Kind is RecordOutcomeKind.ApplicationData)
				{
					written = outcome.Length;
					status = TlsEngineStatus.Complete;
					break;
				}

				if (outcome.Kind is RecordOutcomeKind.Closed)
				{
					status = TlsEngineStatus.Closed;
					break;
				}
			}

			EndInput();
		}
		catch (Exception exception)
		{
			throw Halt(exception);
		}

		bytesConsumed = consumed;
		bytesWritten = written;
		if (status is TlsEngineStatus.NeedMoreData && _peerClosed)
		{
			return TlsEngineStatus.Closed;
		}

		return status;
	}

	//= 5246-6.2.1-2 5246-6.2.1-4 5246-7.3-3 6347-4.1-C1 6347-4.1.1-2 6347-4.1.1.1-4 7925-21-1 9147-4.3-2 9147-4.3-3 9147-4.4-4 9147-4.5.3-2 9846-2-2
	//= 9846-4.5.3-3 9846-4.7.3-5 9846-5.1-13 9846-5.1-14 9846-5.1-22 9846-5.2-1 9846-5.5-1 9846-6.1-8
	public TlsEngineStatus Write(ReadOnlySpan<byte> source, Span<byte> destination, out int bytesWritten)
	{
		using CallEntry entry = EnterCall();
		bytesWritten = 0;
		ThrowIfUnavailable();
		EnsureHandshakeComplete();
		if (IsWriteSideClosed || _writeEpochs.Application is not { } keys)
		{
			return TlsEngineStatus.Closed;
		}

		ArgumentOutOfRangeException.ThrowIfGreaterThan(source.Length, MaxApplicationDataSize, nameof(source));
		if (destination.Length < keys.Overhead + source.Length)
		{
			return TlsEngineStatus.DestinationTooSmall;
		}

		if (IsWriteBlocked)
		{
			return TlsEngineStatus.NeedMoreData;
		}

		try
		{
			using EngineCall.Scope call = EngineCall.Begin();
			// Used-up keys refuse the record before anything changes.
			// Only a KeyUpdate, due at half the record limit, reads the clock, after the record is sealed.
			bytesWritten = _writeEpochs.SealApplication(ContentType.ApplicationData, source, destination);
			_keyUpdates.EndSend(accepted: true);
		}
		catch (Exception exception)
		{
			throw Halt(exception);
		}

		return TlsEngineStatus.Complete;
	}

	/// <summary>Whether <see cref="Write" /> must wait for a KeyUpdate answer to go out.</summary>
	internal bool IsWriteBlocked => _stream is null && _keyUpdates.HasUnsentAnswer;

	/// <summary>
	/// Whether <see cref="Write" /> would return Closed.
	/// In (D)TLS 1.2 the peer's close_notify closes our side too, as the engine answers it (RFC 5246, Section 7.2.1); in 1.3 it does not (RFC 9846, Section 6.1).
	/// </summary>
	internal bool IsClosedForWriting()
	{
		ThrowIfUnavailable();
		return IsWriteSideClosed || _writeEpochs.Application is null;
	}

	private bool IsWriteSideClosed => _localClosed || (_peerClosed && _protocol is Versions.V12);

	//= 9846-5.1-10 9846-6.1-2 9846-6.1-6 9846-6.1-7
	public TlsEngineStatus Shutdown(Span<byte> destination, out int bytesWritten)
	{
		using CallEntry entry = EnterCall();
		bytesWritten = 0;
		if (_localClosed && !IsHandshakeComplete)
		{
			ObjectDisposedException.ThrowIf(_disposed, Owner);
			return TlsEngineStatus.Closed;
		}

		ThrowIfUnavailable();
		if (!IsHandshakeComplete)
		{
			return CancelHandshake(destination, out bytesWritten);
		}

		if (_localClosed || _writeEpochs.Application is not { } keys)
		{
			return TlsEngineStatus.Closed;
		}

		int pending = PendingStreamOutput;
		if (destination.Length < pending + keys.Overhead + 2)
		{
			return TlsEngineStatus.DestinationTooSmall;
		}

		try
		{
			using EngineCall.Scope call = EngineCall.Begin();
			// Over a stream, close_notify follows the queued output.
			// It is sealed first, so nothing is drained for a close_notify that failed to seal.
			int sealedLength = _writeEpochs.SealApplication(ContentType.Alert, [1, (byte)TlsAlertDescription.CloseNotify], destination.Slice(pending));
			bytesWritten = DrainStreamOutput(destination.Slice(0, pending)) + sealedLength;
			QueueAlert(TlsAlertLevel.Warning, TlsAlertDescription.CloseNotify, received: false);
			CloseWriteSide();
			// The handshake keys serve only ACKs and retransmissions, which end with our close_notify.
			if (_protocol is Versions.V13)
			{
				_readEpochs.Remove(HandshakeEpoch);
			}
		}
		catch (Exception exception)
		{
			throw Halt(exception);
		}

		return TlsEngineStatus.Complete;
	}

	/// <summary>Abandons the handshake with user_canceled followed by close_notify (RFC 9846, Section 6.1).</summary>
	//= 5246-7.2.2-4 5246-7.2.2-C2 9846-6.1-2 9846-6.1-3 9846-6.1-6 9846-6.1-7
	private TlsEngineStatus CancelHandshake(Span<byte> destination, out int bytesWritten)
	{
		bytesWritten = 0;
		if (MaySendAlert && (!_settings.IsServer || Server.ClientHelloBody.Length is not 0))
		{
			ulong epoch = AlertEpoch;
			// Over a stream, the alerts follow all queued output, so that no partly sent record is cut and the peer reads the queued records first.
			int pending = PendingStreamOutput;
			if (destination.Length < pending + 2 * (_writeEpochs.GetOverhead(epoch) + 2))
			{
				return TlsEngineStatus.DestinationTooSmall;
			}

			try
			{
				using EngineCall.Scope call = EngineCall.Begin();
				Span<byte> alerts = destination.Slice(pending);
				int first = _writeEpochs.Write(epoch, ContentType.Alert, [1, (byte)TlsAlertDescription.UserCanceled], alerts, out _);
				int second = _writeEpochs.Write(epoch, ContentType.Alert, [1, (byte)TlsAlertDescription.CloseNotify], alerts.Slice(first), out _);
				bytesWritten = DrainStreamOutput(destination.Slice(0, pending)) + first + second;
				QueueAlert(TlsAlertLevel.Warning, TlsAlertDescription.UserCanceled, received: false);
				QueueAlert(TlsAlertLevel.Warning, TlsAlertDescription.CloseNotify, received: false);
			}
			catch (Exception exception)
			{
				throw Halt(exception);
			}
		}

		EndAbandonedHandshake(new InvalidOperationException("Shutdown abandoned the handshake."));
		return TlsEngineStatus.Complete;
	}

	/// <summary>
	/// Ends the handshake, without alerts, for a transport that gave it up and could not tell the peer.
	/// It logs the abandonment once and drops queued output except the remainder of a partially sent stream record (<see cref="StreamRecordWriter.Clear" />).
	/// </summary>
	internal void AbandonHandshake()
	{
		if (IsHandshakeComplete || _failure is not null || _disposed)
		{
			return;
		}

		EndAbandonedHandshake(new InvalidOperationException("The handshake was abandoned before user_canceled and close_notify could go out."));
	}

	/// <summary>Fails the session as abandoned rather than failed (<see cref="LogFailure" />).</summary>
	private void EndAbandonedHandshake(Exception error)
	{
		// Nothing follows close_notify, not even the flights queued before it.
		// Only the rest of a partly sent stream record goes out, without which the peer could parse nothing after it.
		CloseWriteSide();
		_output.Clear();
		_streamWriter?.Clear();
		FailWith(error, description: null, Ending.Abandoned);
	}

	/// <summary>
	/// After our close_notify (RFC 9846, Section 6.1) the record layer refuses every record (<see cref="WriteEpochs.Close" />), so no ACK, alert or path answer follows.
	/// </summary>
	//= 9846-6.1-6 9846-6.1-7
	private void CloseWriteSide()
	{
		_localClosed = true;
		_writeEpochs.Close();
		EndFlights();
		_acknowledgements.Cancel();
	}

	public TlsEngineStatus DrainPendingOutput(Span<byte> destination, out int bytesWritten)
	{
		using CallEntry entry = EnterCall();
		ObjectDisposedException.ThrowIf(_disposed, Owner);
		bytesWritten = 0;
		if (_output.Count is 0)
		{
			return TlsEngineStatus.Complete;
		}

		byte[] datagram = _output.Peek().Datagram;
		if (datagram.Length > destination.Length)
		{
			return TlsEngineStatus.DestinationTooSmall;
		}

		datagram.CopyTo(destination);
		bytesWritten = datagram.Length;
		NoteOutputTaken(_output.Dequeue());
		return TlsEngineStatus.Complete;
	}

	public TlsEngineStatus DrainPendingOutput(Span<byte> destination, Span<int> datagramLengths, out int datagramCount, out int bytesWritten)
	{
		using CallEntry entry = EnterCall();
		ObjectDisposedException.ThrowIf(_disposed, Owner);
		datagramCount = 0;
		bytesWritten = 0;
		while (datagramCount < datagramLengths.Length && _output.TryPeek(out QueuedDatagram queued) && queued.Datagram.Length <= destination.Length - bytesWritten)
		{
			queued.Datagram.CopyTo(destination.Slice(bytesWritten));
			datagramLengths[datagramCount++] = queued.Datagram.Length;
			bytesWritten += queued.Datagram.Length;
			NoteOutputTaken(_output.Dequeue(), first: datagramCount is 1);
		}

		return datagramCount is 0 && _output.Count is not 0 ? TlsEngineStatus.DestinationTooSmall : TlsEngineStatus.Complete;
	}

	//= 9846-6.1-5 9846-6.2-6
	public bool TryDequeueAlert(out TlsAlert alert)
	{
		using CallEntry entry = EnterCall();
		return _alerts.TryDequeue(out alert);
	}

	public TimeSpan? GetNextTimeout()
	{
		using QueryEntry query = EnterQuery();
		return GetNextDeadline() is { } due ? Timestamps.Until(TimeProvider, due) : null;
	}

	/// <summary>The next timer's due timestamp.
	/// DtlsTransport compares it exactly with the deadline its wait was armed for.</summary>
	//= 9147-4.2.1-2 9147-7.1-3
	internal long? GetNextDeadline()
	{
		ObjectDisposedException.ThrowIf(_disposed, Owner);
		if (_failure is not null || !_started)
		{
			return null;
		}

		long? deadline = Timestamps.Earliest(Timestamps.Earliest(_flights.NextRetransmission, _acknowledgements.Due), _readEpochs.NextRetirement);
		// The handshake, and after it each flight waiting for its acknowledgement, gets HandshakeTimeout.
		if ((IsHandshakeComplete ? UnacknowledgedSince() : _startedAt) is { } since)
		{
			deadline = Timestamps.Earliest(deadline, HandshakeTimeoutAt(since));
		}

		return deadline;
	}

	/// <summary>
	/// When a wait that began at <paramref name="since" />, the handshake's or a flight's for its acknowledgement, runs out of HandshakeTimeout: the deadline that the timer is armed for and that <see cref="HandleTimeout" /> checks, so a timer that fires there finds it passed.
	/// Null for a timeout too long for the clock, which never runs out, and which no <c>now &gt;= deadline</c> then reaches.
	/// </summary>
	private long? HandshakeTimeoutAt(long since)
	{
		return since + Timestamps.TimeoutTicks(TimeProvider, _options.HandshakeTimeout);
	}

	/// <summary>
	/// When the handshake runs out of HandshakeTimeout, as <see cref="HandshakeTimeoutAt" /> gives it; null before it started.
	/// A transport holds its wait for the handshake's last flight to go out to it, which the engine, done with the handshake, no longer times.
	/// </summary>
	internal long? HandshakeDeadline => _started ? HandshakeTimeoutAt(_startedAt) : null;

	//= 6347-4.2.7-2 9147-4.2.1-2 9147-5.8.1-2 9147-5.10-3 9147-7-3 9147-7.1-3 9147-7.1-7 9846-4.7.2-7
	public void HandleTimeout()
	{
		using CallEntry entry = EnterCall();
		ThrowIfUnavailable();
		if (!_started)
		{
			return;
		}

		try
		{
			using EngineCall.Scope call = EngineCall.Begin();
			long now = TimeProvider.GetTimestamp();
			if (!IsHandshakeComplete && now >= HandshakeTimeoutAt(_startedAt))
			{
				throw TimeOutHandshake();
			}

			// Retransmissions end once a post-handshake flight has made no progress for the handshake timeout, as the peer is gone (RFC 9147, Section 7.3).
			// A peer that sent close_notify acknowledges nothing more, so its flights end quietly.
			if (IsHandshakeComplete && UnacknowledgedSince() is { } since && now >= HandshakeTimeoutAt(since))
			{
				if (!_peerClosed)
				{
					throw FailWith(new TlsException(TlsError.AcknowledgementTimeout, message: "The peer acknowledged no post-handshake message in time."), description: null);
				}

				EndUnacknowledgeableFlights(now);
			}

			if (_acknowledgements.Due is { } ackDue && now >= ackDue)
			{
				SendAck();
			}

			RetransmitDue(now);
			_readEpochs.RemoveRetired(now);
		}
		catch (Exception exception)
		{
			throw Halt(exception);
		}
	}

	/// <summary>
	/// Fails an expired handshake without sending an alert.
	/// </summary>
	/// <returns>The failure to throw: an earlier one if the session had failed already.</returns>
	internal Exception TimeOutHandshake()
	{
		ObjectDisposedException.ThrowIf(_disposed, Owner);
		TlsException timeout = new(TlsError.HandshakeTimeout, message: "The DTLS handshake timed out.");
		Exception failure = FailWith(timeout, description: null);
		if (ReferenceEquals(failure, timeout))
		{
			HandshakeTimeoutFailure = timeout;
		}

		return failure;
	}

	/// <summary>The failure that <see cref="TimeOutHandshake" /> made, if the session failed with it; a transport adds network details to this one only.</summary>
	internal TlsException? HandshakeTimeoutFailure { get; private set; }

	/// <summary>Continues at NeedsConfiguration with another configuration of the same protocol.</summary>
	/// <param name="configuration">The core acquires its settings and releases them.</param>
	internal void SetConfiguration(TlsConfigurationBase configuration)
	{
		using CallEntry entry = EnterCall();
		ArgumentNullException.ThrowIfNull(configuration);
		EnsureSuspended(TlsEngineStatus.NeedsConfiguration);
		UseSettings(AcquireServerSettings(configuration));
	}

	/// <summary>
	/// Resolves NeedsConfiguration with what ServerConfigurationSelector returned.
	/// A configuration that <see cref="SetConfiguration" /> refuses aborts the handshake with internal_error, so that the peer does not wait, and the session fails with a TlsException wrapping the refusal, which could otherwise pass for the caller's own error, such as a disposed transport's ObjectDisposedException.
	/// </summary>
	//= 9846-6.2-2
	internal void ResolveConfiguration(TlsConfigurationBase configuration)
	{
		using CallEntry entry = EnterCall();
		EnsureSuspended(TlsEngineStatus.NeedsConfiguration);
		ContextSettings settings;
		try
		{
			settings = AcquireServerSettings(configuration);
		}
		catch (Exception exception) when (exception is ArgumentException or ObjectDisposedException)
		{
			FailWith(new TlsException(TlsError.InternalError, TlsAlertDescription.InternalError, $"ServerConfigurationSelector returned an unusable configuration: {exception.Message}", exception), TlsAlertDescription.InternalError);
			return;
		}

		UseSettings(settings);
	}

	/// <summary>Acquires the settings of <paramref name="configuration" />; the core then holds the reference.</summary>
	/// <exception cref="ObjectDisposedException">The configuration was disposed.</exception>
	/// <exception cref="ArgumentException">It is not a server configuration of the session's protocol with a certificate or raw public key.</exception>
	private ContextSettings AcquireServerSettings(TlsConfigurationBase configuration)
	{
		ContextSettings settings = configuration.AcquireSettings();
		if (!settings.IsServer || settings.RoutesByServerName || settings.IsStream != _settings.IsStream)
		{
			settings.Release();
			throw new ArgumentException("The configuration must be a server configuration of the same protocol, with a certificate or raw public key.", nameof(configuration));
		}

		return settings;
	}

	/// <remarks>Runs at most once: only a routing context without a credential waits at NeedsConfiguration, and the settings it takes have one.</remarks>
	private void UseSettings(ContextSettings settings)
	{
		if (_routingSettings is not null)
		{
			throw new UnreachableException();
		}

		// Keep the creating context: it holds the ticket key.
		_routingSettings = _settings;
		_settings = settings;
		_resolved = true;
	}

	//= 6066-3-4 6066-3-5 6066-9-1 9325-3.7-2 9325-3.7-3 9325-3.7-4 9846-4.5.1.2-7 9846-9.2-19 9846-9.2-20
	public void RejectConfiguration()
	{
		using CallEntry entry = EnterCall();
		EnsureSuspended(TlsEngineStatus.NeedsConfiguration);
		Fail(_context.TargetHostName is null
			? new AlertException(Uses13Alerts ? TlsAlertDescription.MissingExtension : TlsAlertDescription.HandshakeFailure, "No configuration serves a client without server_name.")
			: new AlertException(TlsAlertDescription.UnrecognizedName, "No configuration serves the server name that the client sent."));
	}

	//= 9846-4.2.1-4
	public void RejectCertificateHandshake()
	{
		using CallEntry entry = EnterCall();
		EnsureSuspended(TlsEngineStatus.NeedsConfiguration);
		Fail(AlertException.HandshakeFailure("The client needs certificate authentication, and the server has no certificate."));
	}

	//= 9846-4.5.1-3
	public void SetClientCertificateContext(TlsCertificateContext? context)
	{
		using CallEntry entry = EnterCall();
		EnsureSuspended(TlsEngineStatus.CertificateRequested);
		if (context is not null)
		{
			Client.UseIdentity(context.Identity);
		}

		_resolved = true;
	}

	//= 9846-4.3.4-1 9846-4.5.1.2-5
	public IReadOnlyList<ReadOnlyMemory<byte>>? GetAcceptableIssuers()
	{
		ObjectDisposedException.ThrowIf(_disposed, Owner);
		return _settings.IsServer ? Server.ClientCertificateAuthorities : Client.AcceptableIssuers;
	}

	public IReadOnlyList<TrustAnchorId>? GetPeerAdvertisedTrustAnchorIds()
	{
		ObjectDisposedException.ThrowIf(_disposed, Owner);
		return _settings.IsServer ? Server.GetRequestedTrustAnchorIds() : Client.LatestCertificateRequest?.GetTrustAnchorIds();
	}

	public IReadOnlyList<TlsSignatureScheme>? PeerAdvertisedSignatureAlgorithms => _settings.IsServer ? Server.Algorithms?.SignatureAlgorithms : Client.LatestCertificateRequest?.SignatureSchemes;

	public IReadOnlyList<TlsSignatureScheme>? PeerAdvertisedCertificateSignatureAlgorithms => _settings.IsServer ? Server.Algorithms?.CertificateSignatureAlgorithms : Client.LatestCertificateRequest?.CertificateSignatureSchemes;

	//= 6066-3-9 9846-4.3.4-1 9846-9.2-18 9846-9.2-19
	public TlsClientHelloInfo GetClientHelloInfo()
	{
		ObjectDisposedException.ThrowIf(_disposed, Owner);
		return _server?.Algorithms is { } algorithms ? new TlsClientHelloInfo(this, algorithms) : throw new InvalidOperationException("The engine is a client's, no ClientHello has arrived, or the last one was refused before its contents were read.");
	}

	//= 5246-7.4.6-3 5246-D.2-C2 5246-F.1.1-C1 5246-F.1.1-C2 9325-7.5-1 9846-4.5.1.2-14 9846-C.5-1
	public CertificateValidationResult AcceptWithDefaultValidation()
	{
		using CallEntry entry = EnterCall();
		CertificateValidation.Request request = PrepareCertificateValidation();
		CertificateValidation.Verdict verdict;
		try
		{
			// A validator exception fails the session and alerts the peer.
			// FailCertificateValidation classifies exceptions from the validator, which runs outside the engine call scope.
			verdict = request.Run();
		}
		catch (Exception exception)
		{
			_ = FailCertificateValidation(exception);
			_failure?.Throw();
			throw;
		}

		return CompleteCertificateValidation(verdict);
	}

	public CertificateValidationContext CreateCertificateValidationContext()
	{
		using QueryEntry query = EnterQuery();
		EnsureSuspended(TlsEngineStatus.NeedsCertificateValidation);
		if (_context.PeerCertificates is not { } certificates)
		{
			throw new InvalidOperationException("The peer sent no certificate to validate.");
		}

		return CreateValidationContext(certificates, TimeProvider.Application);
	}

	/// <summary><paramref name="time" /> is the application's TimeProvider, or for the library's own validator <see cref="ApplicationClock.Validation" />.</summary>
	private CertificateValidationContext CreateValidationContext(IReadOnlyList<Certificate> certificates, TimeProvider time)
	{
		return CertificateValidation.CreateContext(_settings.IsServer, certificates, CertificateHostName, StapledOcspResponse, ValidationDeadline(), time);
	}

	/// <summary>The OCSP response that the server stapled for its certificate, which a client asked for (RFC 6066, Section 8); empty for none, and on a server.</summary>
	private byte[] StapledOcspResponse => _client?.StapledOcspResponse ?? [];

	/// <summary>
	/// The check of the signed certificate timestamps (RFC 6962) of the server's certificate by SignedCertificateTimestampValidationCallback, by the engine's clock now; null without a certificate or without the callback.
	/// A client makes it as the handshake suspends to validate the certificate, so that both ways to resolve NeedsCertificateValidation judge the timestamps by the same time.
	/// Call it inside <see cref="EngineCall" />, which wraps the clock's exceptions.
	/// </summary>
	//= 6962-3.3-4
	private SignedCertificateTimestampCheck? CreateTimestampCheck(byte[] extensionTimestampList)
	{
		return _context.PeerCertificates is { } certificates && _settings.SignedCertificateTimestampValidationCallback is { } callback
			? new SignedCertificateTimestampCheck(callback, certificates, CertificateHostName, extensionTimestampList.Length is 0 ? [] : SignedCertificateTimestampList.Read(extensionTimestampList), StapledOcspResponse, TimeProvider.GetUtcNow())
			: null;
	}

	/// <summary>The library's rules on the peer's credential, with the check of the timestamps of a server's certificate, read under the session's lock.</summary>
	private CertificateValidation.Rules CreateRules()
	{
		TlsAlertDescription refusal = _context.Peer?.Type is TlsCertificateType.RawPublicKey
			? TlsAlertDescription.CertificateUnknown
			: Uses13Alerts ? TlsAlertDescription.CertificateRequired : TlsAlertDescription.HandshakeFailure;
		return new CertificateValidation.Rules(_context.PeerCertificates, _settings.IsServer, CertificateHostName, StapledOcspResponse.Length is not 0, refusal, _settings.Signatures.RequiredOfCertificates, _protocol, _client?.TimestampCheck);
	}

	/// <summary>Tests: the SignedCertificateTimestampList that the server sent with its certificate, for the BoGo shim to compare; empty for none.</summary>
	internal byte[] ReceivedTimestampList => _client?.ExtensionTimestampList ?? [];

	/// <summary>Tests: the trust anchors of the server's EncryptedExtensions, for the BoGo shim to compare; null for none.</summary>
	internal IReadOnlyList<TrustAnchorId>? AvailableTrustAnchorIds => _client?.GetAvailableTrustAnchorIds();

	/// <summary>Tests: whether the server said that its certificate matches the trust anchors asked for, for the BoGo shim to compare.</summary>
	internal bool MatchesTrustAnchors => _client?.MatchesTrustAnchors is true;

	/// <summary>Tests: the certificate_types of the server's 1.2 CertificateRequest, for the BoGo shim to compare; empty for none.</summary>
	internal byte[] RequestedCertificateTypes => _client?.LatestCertificateRequest?.CertificateTypes ?? [];

	/// <summary>Prepares the validation, so that a transport runs it outside its lock while NeedsCertificateValidation is pending.</summary>
	//= 5246-7.4.6-3 9846-4.5.1.2-14
	internal CertificateValidation.Request CreateCertificateValidation()
	{
		using CallEntry entry = EnterCall();
		return PrepareCertificateValidation();
	}

	private CertificateValidation.Request PrepareCertificateValidation()
	{
		EnsureSuspended(TlsEngineStatus.NeedsCertificateValidation);
		try
		{
			using EngineCall.Scope call = EngineCall.Begin();
			CertificateValidation.Rules rules = CreateRules();
			ICertificateValidator validator = _settings.CertificateValidator;
			return _context.Peer?.Identity switch
			{
				SubjectPublicKeyInfo raw => new CertificateValidation.Request.RawPublicKey(
					_settings.RawPublicKeyValidationCallback, raw, _settings.IsServer ? null : CertificateHostName, rules),
				IReadOnlyList<Certificate> certificates => new CertificateValidation.Request.Certificates(
					validator,
					CreateValidationContext(certificates, validator == CertificateValidation.DefaultValidator ? TimeProvider.Validation : TimeProvider.Application),
					rules),
				null => new CertificateValidation.Request.NoCredential(rules)
			};
		}
		catch (Exception exception)
		{
			throw Halt(exception);
		}
	}

	/// <summary>
	/// Fails the session with internal_error for what the prepared validation threw (RFC 9846, Section 6.2).
	/// A CryptographicException, which the peer's certificate may cause, becomes a TlsException; anything else, unwrapped from ApplicationFailure, fails the session as it is.
	/// </summary>
	/// <returns>The failure to throw: an earlier one if the session had failed already.</returns>
	//= 5246-7.4.6-3 9846-4.5.1.2-14 9846-6.2-2
	internal Exception FailCertificateValidation(Exception exception)
	{
		ObjectDisposedException.ThrowIf(_disposed, Owner);
		return exception is CryptographicException or ApplicationFailure ? Fail(exception) : FailCallback(exception);
	}

	/// <summary>
	/// Fails the session with internal_error and the exception as it is, for application code that threw outside an engine call, such as a callback at a pause point, so that the peer hears an alert rather than waits (RFC 9846, Section 6.2).
	/// </summary>
	/// <returns>The failure to throw: an earlier one if the session had failed already.</returns>
	//= 9846-6.2-2
	internal Exception FailCallback(Exception exception)
	{
		ObjectDisposedException.ThrowIf(_disposed, Owner);
		return FailWith(exception, TlsAlertDescription.InternalError, Ending.ApplicationThrew);
	}

	/// <summary>
	/// <see cref="FailCallback" />, then throws the session's failure, for a clock that threw in a transport outside an engine call, so that the operation ends with the session's failure and its alert rather than a local failure or a cancellation the clock caused.
	/// Call it under the transport's lock.
	/// </summary>
	/// <returns>Nothing: it always throws; write <c>throw core.HaltCallback(exception)</c>.</returns>
	//= 9846-6.2-2
	internal Exception HaltCallback(Exception exception)
	{
		_ = FailCallback(exception);
		_failure?.Throw();
		return exception;
	}

	/// <summary>
	/// When validation stops waiting for the network: at the deadline of a DTLS handshake (<see cref="HandshakeTimeoutAt" />), or a whole timeout after the handshake and in TLS.
	/// A timeout that never runs out, or one near TimeSpan.MaxValue, saturates at DateTimeOffset.MaxValue.
	/// </summary>
	//= 5246-7.4.6-3 9325-7.5-1
	private DateTimeOffset ValidationDeadline()
	{
		TimeSpan limit = IsHandshakeComplete || IsStream ? _options.HandshakeTimeout : HandshakeTimeoutAt(_startedAt) is { } deadline ? Timestamps.Until(TimeProvider, deadline) : TimeSpan.MaxValue;
		DateTimeOffset now = TimeProvider.GetUtcNow();
		return limit <= TimeSpan.Zero ? now : limit < DateTimeOffset.MaxValue - now ? now + limit : DateTimeOffset.MaxValue;
	}

	/// <remarks>
	/// The application validated the certificates itself, but the library's rules still apply, and the timestamps of what they accept still go to SignedCertificateTimestampValidationCallback, as a client that asked for them must check them (RFC 6962, Section 3.3).
	/// A transport, which applied both with the validator, calls <see cref="ResolveCertificateValidation" /> instead.
	/// </remarks>
	//= 5246-7.4.6-3 9846-4.5.1.2-14 9846-4.5.1.3-3
	public void SetRemoteCertificateValidationResult(CertificateValidationResult result)
	{
		using CallEntry entry = EnterCall();
		EnsureSuspended(TlsEngineStatus.NeedsCertificateValidation);
		CertificateValidation.Verdict verdict;
		try
		{
			verdict = CreateRules().Apply(result);
		}
		catch (Exception exception)
		{
			_ = FailCertificateValidation(exception);
			_failure?.Throw();
			throw;
		}

		_ = CompleteCertificateValidation(verdict);
	}

	/// <summary><see cref="SetRemoteCertificateValidationResult" /> for a transport, with the verdict of a prepared validation, which applied the rules and checked the timestamps already.</summary>
	internal void ResolveCertificateValidation(CertificateValidation.Verdict verdict)
	{
		using CallEntry entry = EnterCall();
		_ = CompleteCertificateValidation(verdict);
	}

	/// <summary>Resolves the validation with the <paramref name="verdict" /> of the library's rules, which may refuse the peer with an alert.</summary>
	/// <remarks>
	/// Only the application binds a raw public key to the peer (RFC 7250, Section 6).
	/// When validation rejects an empty client Certificate, TLS 1.3 uses certificate_required (RFC 9846, Section 4.5.1.3).
	/// </remarks>
	/// <returns>The result with the errors that the rules add.</returns>
	//= 5246-7.4.6-3 7925-6-2 9325-3.7-5 9846-4.5.1.2-14 9846-4.5.1.3-2 9846-4.5.1.3-3 9849-6.1.6-1 9849-6.1.7-2
	private CertificateValidationResult CompleteCertificateValidation(CertificateValidation.Verdict verdict)
	{
		EnsureSuspended(TlsEngineStatus.NeedsCertificateValidation);
		try
		{
			using EngineCall.Scope call = EngineCall.Begin();
			if (verdict.Alert is { } description)
			{
				_client?.Refusal = verdict.Result;
				Fail(new AlertException(description, $"Remote certificate rejected: {CertificateValidation.Describe(verdict.Result, verdict.Reason)}") { IsAuthentication = true });
			}
			else
			{
				_resolved = true;
				if (IsHandshakeComplete)
				{
					// The credential a post-handshake authentication received is now validated, which the connection info shows.
					ConnectionInfoVersion++;
				}
			}

			return verdict.Result;
		}
		catch (Exception exception)
		{
			throw Halt(exception);
		}
	}

	//= 4279-5.3-2 4279-5.3-3 7925-4.2-2 9257-6-2
	public void SetPreSharedKey(ReadOnlySpan<byte> key)
	{
		using CallEntry entry = EnterCall();
		EnsureSuspended(TlsEngineStatus.NeedsPreSharedKey);
		CheckPreSharedKey(key.Length, nameof(key));
		TakePreSharedKey(key);
	}

	/// <summary>
	/// <see cref="SetPreSharedKey" /> for a transport, with the key that PskKeyResolver returned.
	/// The key is application memory, so it is read only after the length checks, under <see cref="EngineCall" />.
	/// Invalid key lengths abort the handshake with internal_error and a TlsException wrapping the validation error (RFC 9846, Section 6.2).
	/// </summary>
	//= 9846-6.2-2
	internal void ResolvePreSharedKey(ReadOnlyMemory<byte> key)
	{
		using CallEntry entry = EnterCall();
		EnsureSuspended(TlsEngineStatus.NeedsPreSharedKey);
		try
		{
			CheckPreSharedKey(key.Length, nameof(key));
		}
		catch (ArgumentException exception)
		{
			FailWith(new TlsException(TlsError.InternalError, TlsAlertDescription.InternalError, $"PskKeyResolver returned an unusable key: {exception.Message}", exception), TlsAlertDescription.InternalError);
			return;
		}

		try
		{
			using EngineCall.Scope call = EngineCall.Begin();
			TakePreSharedKey(EngineCall.CallApplication(key, static memory => memory.Span));
		}
		catch (Exception exception)
		{
			throw Halt(exception);
		}
	}

	/// <exception cref="ArgumentException">The key is empty, shorter than the options allow, or too long for its length prefix.</exception>
	private void CheckPreSharedKey(int length, string paramName)
	{
		if (length is 0)
		{
			throw new ArgumentException("The key must not be empty; call RejectPreSharedKey for an unknown identity.", paramName);
		}

		ContextSettings.ValidatePskKeyLength(length, _settings.AllowShortPskKey, paramName);
		ArgumentOutOfRangeException.ThrowIfGreaterThan(length, ushort.MaxValue, paramName);
	}

	private void TakePreSharedKey(ReadOnlySpan<byte> key)
	{
		// TLS 1.3 treats an undersized PSK as an unknown identity.
		byte[]? copy = null;
		if (key.Length >= ContextSettings.MinPskKeyLength || _protocol is not Versions.V13)
		{
			copy = GC.AllocateArray<byte>(key.Length, pinned: true);
			key.CopyTo(copy);
		}

		Server.ResolvePreSharedKey(copy);
		_resolved = true;
	}

	public void RejectPreSharedKey()
	{
		using CallEntry entry = EnterCall();
		EnsureSuspended(TlsEngineStatus.NeedsPreSharedKey);
		Server.ResolvePreSharedKey(null);
		_resolved = true;
	}

	public void SetStoredSession(ReadOnlySpan<byte> record)
	{
		using CallEntry entry = EnterCall();
		EnsureSuspended(TlsEngineStatus.NeedsStoredSession);
		try
		{
			using EngineCall.Scope call = EngineCall.Begin();
			// Opening the record reads the application's clock through a TlsResumptionKeyRing.
			Server.ResolveStoredSession(record);
		}
		catch (Exception exception)
		{
			throw Halt(exception);
		}

		_resolved = true;
	}

	public void RejectStoredSession()
	{
		SetStoredSession([]);
	}

	public bool TryTakeSessionStoreRequest([NotNullWhen(true)] out TlsSessionStoreRequest? request)
	{
		using CallEntry entry = EnterCall();
		request = _tickets.TakeStoreRequest();
		return request is not null;
	}

	/// <summary>Server: the last ClientHello received, the ClientHelloInner when ECH is accepted; empty before one arrives and on a client.</summary>
	/// <remarks>The array is never written once received, and a later ClientHello replaces it, so what a caller keeps stays valid.</remarks>
	public ReadOnlyMemory<byte> ClientHelloBody => _server?.ClientHelloBody ?? [];

	public int GetClientHelloLength()
	{
		ObjectDisposedException.ThrowIf(_disposed, Owner);
		return ClientHelloBody.Length;
	}

	public bool TryGetClientHelloBytes(Span<byte> destination, out int bytesWritten)
	{
		ObjectDisposedException.ThrowIf(_disposed, Owner);
		return TryCopyClientHello(ClientHelloBody.Span, destination, out bytesWritten);
	}

	/// <summary>Server: the ClientHelloOuter as sent when ECH is accepted; empty otherwise.
	/// Its array is never written, as for <see cref="ClientHelloBody" />.</summary>
	public ReadOnlyMemory<byte> ClientHelloOuterBody => _server?.ClientHelloOuterBody ?? [];

	/// <summary>Server: the client's trust_anchors, which decodes, for <see cref="TlsClientHelloInfo" />; null without it and in 1.2.</summary>
	internal ReadOnlyMemory<byte>? ClientHelloTrustAnchors => _server?.TrustAnchors;

	public int GetClientHelloOuterLength()
	{
		ObjectDisposedException.ThrowIf(_disposed, Owner);
		return ClientHelloOuterBody.Length;
	}

	public bool TryGetClientHelloOuterBytes(Span<byte> destination, out int bytesWritten)
	{
		ObjectDisposedException.ThrowIf(_disposed, Owner);
		return TryCopyClientHello(ClientHelloOuterBody.Span, destination, out bytesWritten);
	}

	private static bool TryCopyClientHello(ReadOnlySpan<byte> body, Span<byte> destination, out int bytesWritten)
	{
		bytesWritten = !body.IsEmpty && body.TryCopyTo(destination) ? body.Length : 0;
		return bytesWritten is not 0;
	}

	/// <summary>Server: the random of the last ClientHello as sent, the ClientHelloOuter's when ECH is accepted; empty before one arrives and on a client.</summary>
	/// <remarks>
	/// DtlsTransport uses it to tell a repeated ClientHello from one that starts a new association (RFC 9147, Section 5.11); a datagram shows only the random sent.
	/// </remarks>
	internal ReadOnlySpan<byte> ReceivedClientRandom
	{
		get
		{
			ObjectDisposedException.ThrowIf(_disposed, Owner);
			return _server is { } server ? server.ReceivedRandom : [];
		}
	}

	public SubjectPublicKeyInfo? GetRemoteRawPublicKey()
	{
		ObjectDisposedException.ThrowIf(_disposed, Owner);
		return _context.Peer?.Identity is SubjectPublicKeyInfo raw ? raw : null;
	}

	public Certificate? GetRemoteCertificate()
	{
		ObjectDisposedException.ThrowIf(_disposed, Owner);
		return _context.PeerCertificates?[0];
	}

	public IReadOnlyList<Certificate>? GetRemoteCertificates()
	{
		ObjectDisposedException.ThrowIf(_disposed, Owner);
		return _context.PeerCertificates;
	}

	/// <summary>
	/// The longest exporter label: the HkdfLabel holds "tls13 " or "dtls13" (6 bytes) and the label in 255 bytes (RFC 9846, Section 7.1; RFC 9147, Section 5.9).
	/// 1.2 keeps the same limit, so that a label works in either version.
	/// </summary>
	internal const int MaxExporterLabelLength = 249;

	//= 9846-F.1.4-1
	public bool IsKeyingMaterialExportComplete { get; private set; }

	/// <summary>Tests: whether the session still holds a secret that the exporter derives from, which goes once the export is complete.</summary>
	internal bool HoldsExporterSecret => _context.HoldsExporterSecret;

	//= 5705-1-C1 5705-4-4 5764-4.2-1 5764-4.2-2 9846-7.5-4
	public void ExportKeyingMaterial(ReadOnlySpan<byte> label, Span<byte> destination)
	{
		ExportKeyingMaterialCore(label, null, destination);
	}

	//= 5705-1-C1 5705-4-4 5764-4.2-1 5764-4.2-2 9846-7.5-4
	public void ExportKeyingMaterial(ReadOnlySpan<byte> label, ReadOnlySpan<byte> context, Span<byte> destination)
	{
		ExportKeyingMaterialCore(label, context.ToArray(), destination);
	}

	//= 9846-F.1.4-1 9846-F.1.4-2
	public void CompleteKeyingMaterialExport()
	{
		using CallEntry entry = EnterCall();
		ObjectDisposedException.ThrowIf(_disposed, Owner);
		EnsureHandshakeComplete();
		// A failed session has erased every secret already.
		_context.EraseExporterSecrets();
		IsKeyingMaterialExportComplete = true;
	}

	//= 5705-4-1 5705-6-1 5764-5.1-1 7627-5.4-1 7627-5.4-2 9846-7.5-1 9846-F.1.4-1 9846-F.1.4-2
	private void ExportKeyingMaterialCore(ReadOnlySpan<byte> label, byte[]? context, Span<byte> destination)
	{
		using CallEntry entry = EnterCall();
		ThrowIfUnavailable();
		EnsureHandshakeComplete();
		if (_context.LegacyMasterSecret)
		{
			throw new InvalidOperationException("A session without the extended master secret exports no keying material (RFC 7627, Section 5.4).");
		}

		if (IsKeyingMaterialExportComplete)
		{
			throw new InvalidOperationException("The keying material export is complete; the secrets it derives from are erased.");
		}

		// RFC 5705, Section 4: labels are ASCII, so no two map to the same bytes.
		// 1.2 takes an empty label too; in 1.3 the label must be non-empty and fit label<7..255> after its 6-byte prefix.
		int minimum = _protocol is Versions.V13 ? 1 : 0;
		if (label.Length < minimum || label.Length > MaxExporterLabelLength || !Ascii.IsValid(label))
		{
			throw new ArgumentException($"The label must be {minimum} to {MaxExporterLabelLength} ASCII bytes.", nameof(label));
		}

		if (IsReservedExporterLabel(label))
		{
			throw new ArgumentException("The label is one that TLS gives its own PRF (RFC 5705, Sections 4 and 6).", nameof(label));
		}

		// RFC 5705, Section 4: the context length is a uint16.
		ArgumentOutOfRangeException.ThrowIfGreaterThan(context?.Length ?? 0, ushort.MaxValue, nameof(context));
		if (_protocol is Versions.V13)
		{
			// HKDF-Expand yields at most 255 hash lengths (RFC 5869, Section 2.3).
			ArgumentOutOfRangeException.ThrowIfGreaterThan(destination.Length, 255 * _context.Schedule.HashLength, nameof(destination));
			_context.Export13(label, context, destination);
			return;
		}

		_context.Export12(label, context, destination);
	}

	/// <summary>
	/// Whether TLS 1.2 uses the label for its own PRF, which an exporter label must not collide with (RFC 5705, Section 4): the four labels of Section 6, and "extended master secret" of RFC 7627, Section 4.
	/// </summary>
	//= 5705-6-1
	private static bool IsReservedExporterLabel(ReadOnlySpan<byte> label)
	{
		return label.SequenceEqual("client finished"u8) || label.SequenceEqual("server finished"u8) || label.SequenceEqual("master secret"u8)
			|| label.SequenceEqual("key expansion"u8) || label.SequenceEqual("extended master secret"u8);
	}

	public void Dispose()
	{
		if (_disposed)
		{
			return;
		}

		using CallEntry entry = EnterCall();
		_disposed = true;
		_resume = null;
		ReleaseKeys();
		_output.Clear();
		_flights.End();
		_streamWriter?.Dispose();
		// Both settings are released even if the application's clock throws as a cache stops its timer.
		// The failure is thrown once everything is released.
		ExceptionDispatchInfo? failure = DisposingSteps.Run(_settings.Release, null);
		failure = DisposingSteps.Run(() => _routingSettings?.Release(), failure);
		_client?.Dispose();
		_context.Dispose();
		failure?.Throw();
	}

	/// <summary>Checks a copy of the options that an engine, transport or listener took, and wraps its clock once (<see cref="ApplicationClock.Of" />).</summary>
	//= 6347-4.1.2.6-5 8879-5-6 9147-4.5.1-5
	internal static void ValidateOptions(DtlsEngineOptions options)
	{
		ArgumentNullException.ThrowIfNull(options.TimeProvider, nameof(DtlsEngineOptions.TimeProvider));
		options.TimeProvider = ApplicationClock.Of(options.TimeProvider, nameof(DtlsEngineOptions.TimeProvider));
		options.TargetHostName = options.TargetHostName is { } host ? ContextSettings.NormalizeHostName(host, nameof(DtlsEngineOptions.TargetHostName)) : null;
		ArgumentOutOfRangeException.ThrowIfLessThan(options.DatagramMtu, MinDatagramMtu, nameof(DtlsEngineOptions.DatagramMtu));
		ArgumentOutOfRangeException.ThrowIfGreaterThan(options.DatagramMtu, MaxDatagramMtu, nameof(DtlsEngineOptions.DatagramMtu));
		ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(options.HandshakeTimeout, TimeSpan.Zero, nameof(DtlsEngineOptions.HandshakeTimeout));
		ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(options.InitialRetransmissionTimeout ?? TimeSpan.MaxValue, TimeSpan.Zero, nameof(DtlsEngineOptions.InitialRetransmissionTimeout));
		ArgumentOutOfRangeException.ThrowIfLessThan(options.MaxHandshakeMessageSize, 1024, nameof(DtlsEngineOptions.MaxHandshakeMessageSize));
		ArgumentOutOfRangeException.ThrowIfGreaterThan(options.MaxHandshakeMessageSize, 0xffffff, nameof(DtlsEngineOptions.MaxHandshakeMessageSize));
		ArgumentOutOfRangeException.ThrowIfGreaterThan(options.ConnectionId.Length, byte.MaxValue, nameof(DtlsEngineOptions.ConnectionId));
		ArgumentOutOfRangeException.ThrowIfNegative(options.SpareConnectionIdCount, nameof(DtlsEngineOptions.SpareConnectionIdCount));
		ArgumentOutOfRangeException.ThrowIfGreaterThan(options.SpareConnectionIdCount, DtlsEngineOptions.MaxSpareConnectionIdCount, nameof(DtlsEngineOptions.SpareConnectionIdCount));
		if ((options.ConnectionIdProtocols & ~(DtlsProtocols.Dtls12 | DtlsProtocols.Dtls13)) is not 0)
		{
			throw new ArgumentOutOfRangeException(nameof(DtlsEngineOptions.ConnectionIdProtocols), options.ConnectionIdProtocols, "Unknown protocol versions.");
		}

		ArgumentOutOfRangeException.ThrowIfLessThan(options.ReplayWindowSize ?? DtlsEngineOptions.MinReplayWindowSize, DtlsEngineOptions.MinReplayWindowSize, nameof(DtlsEngineOptions.ReplayWindowSize));
		ArgumentOutOfRangeException.ThrowIfGreaterThan(options.ReplayWindowSize ?? DtlsEngineOptions.MaxReplayWindowSize, DtlsEngineOptions.MaxReplayWindowSize, nameof(DtlsEngineOptions.ReplayWindowSize));
	}

	private void Start()
	{
		_started = true;
		_startedAt = TimeProvider.GetTimestamp();
		_logger.HandshakeStarted(Role, PeerEndPoint);
		if (_settings.IsServer)
		{
			Server.Start();
		}
		else
		{
			Client.Start();
		}
	}

	//= 6347-4.1-2 9147-4.2.1-1 9147-5.8.1-2 9846-2-2 9846-5.1-22 9846-7.2-1
	private void CompleteHandshake()
	{
		IsHandshakeComplete = true;
		ConnectionInfoVersion++;
		// Only a post-handshake authentication extends the handshake transcript, through copies.
		_context.CompleteHandshake(TimeProvider, keepTranscript: _protocol is Versions.V13 && _clientAuthentication.IsOffered);
		// The peer has changed keys, so handshake records of lower epochs, unprotected ones included, can only be repeats, forgeries or stale.
		_reassembler.RaiseMinimumEpoch(_protocol is Versions.V13 ? 2UL : 1UL);
		_writeEpochs.Application = _writeEpochs[_protocol is Versions.V13 ? 3UL : 1UL];
		// The peer may have acknowledged our flight before the application keys were in place (RFC 9147, Section 7.2), as the client's Finished does the server's.
		// Write keys that no unacknowledged flight uses go now rather than at the next acknowledgement.
		ReleaseUnusedWriteKeys();
		// A DTLS 1.3 server retains handshake read keys for twice the maximum segment lifetime to acknowledge the client's retransmitted final flight (RFC 9147, Sections 5.8.1 and 4.2.1).
		if (_protocol is Versions.V13 && _settings.IsServer && _stream is null)
		{
			_readEpochs.Retire(HandshakeEpoch, Timestamps.After(TimeProvider, 2 * MaximumSegmentLifetime));
		}

		// TLS: once empty, the record buffers go back to the pool and each post-handshake message rents them again, so an idle connection holds none.
		_streamWriter?.CompleteHandshake();
		_stream?.CompleteHandshake();
		if (_logger.IsEnabled(LogLevel.Information))
		{
			Enum protocol = _settings.IsStream ? (TlsProtocols)_protocol : (DtlsProtocols)_protocol;
			_logger.HandshakeCompleted(Role, protocol, _context.Suite.Name, _context.Suite.Id, _context.KeyExchangeGroup?.ToString() ?? "none", _context.Resumed, PeerEndPoint);
		}
	}

	/// <summary>
	/// Whether a client ignores a HelloRequest because it is negotiating (RFC 5246, Section 7.4.1.1) and the handshake may still select 1.2.
	/// 1.3 has no HelloRequest (RFC 9846, Section 4): once 1.3 is selected, or the client offers nothing else, the message goes to the handshake as any other.
	/// </summary>
	//= 5246-7.4-2 5246-7.4.1.1-C2 9846-4-2
	private bool IgnoresHelloRequest => _client is { Expects13: false } && !IsHandshakeComplete && _protocol is not Versions.V13;

	/// <summary>The peer's renegotiation request, which no_renegotiation answers (RFC 5246, Section 7.2.2).</summary>
	//= 5246-7.2.2-C3
	private HandshakeType RenegotiationRequest => _settings.IsServer ? HandshakeType.ClientHello : HandshakeType.HelloRequest;

	//= 9147-9-16 9846-4.2.2-3 9846-4.6-4 9846-4.7.2-6 9846-5.1-6 9846-5.1-7
	private void HandlePostHandshake(HandshakeMessage message)
	{
		if (_protocol is Versions.V12)
		{
			// Renegotiation requests are answered before this (HandleHandshakeRecord, ProcessStreamMessages); 1.2 has no other post-handshake messages.
			throw AlertException.Unexpected($"Unexpected {message.Type} after the handshake.");
		}

		if (message.Epoch < 3)
		{
			throw AlertException.Unexpected("Post-handshake message under handshake keys.");
		}

		if (_settings.IsServer && _clientAuthentication.HandleAnswer(message))
		{
			return;
		}

		switch (message.Type)
		{
			case HandshakeType.CertificateRequest when !_settings.IsServer && _clientAuthentication.IsOffered:
				_clientAuthentication.HandleRequest(message);
				break;
			case HandshakeType.NewSessionTicket when !_settings.IsServer:
				_tickets.HandleNewSessionTicket13(message);
				break;
			case HandshakeType.KeyUpdate:
				_keyUpdates.Handle(message);
				break;
			case HandshakeType.NewConnectionId:
				_connectionIds.HandleNewConnectionId(message);
				break;
			case HandshakeType.RequestConnectionId:
				_connectionIds.HandleRequestConnectionId(message);
				break;
			default:
				throw AlertException.Unexpected($"Unexpected {message.Type} after the handshake.");
		}
	}

	//= 9146-3-3 9146-3-4 9147-4-8 9846-E.4-1
	private void InstallWriteKeys(RecordProtection keys)
	{
		_connectionIds.Apply(keys);
		_writeEpochs.Install(keys);
		_streamWriter?.OnWriteKeys(keys);
	}

	//= 9846-A.1-1
	private void InstallKeys((RecordProtection Write, RecordProtection Read) keys)
	{
		InstallWriteKeys(keys.Write);
		InstallReadKeys(keys.Read);
	}

	/// <summary>DTLS keeps earlier read epochs for late records; TLS switches at the next record.</summary>
	private void InstallReadKeys(RecordProtection keys)
	{
		if (_stream is { } stream)
		{
			stream.InstallRead(keys, untilHandshakeCompletes: false);
			return;
		}

		_readEpochs.Add(keys);
	}

	/// <summary>The server stages client application read keys until it processes the client's Finished under handshake keys.</summary>
	private void StageReadKeys(RecordProtection keys)
	{
		if (_stream is { } stream)
		{
			stream.InstallRead(keys, untilHandshakeCompletes: true);
			return;
		}

		_readEpochs.Stage(keys);
	}

	private void InstallStagedReadKeys()
	{
		if (_stream is { } stream)
		{
			stream.ActivateDeferredRead();
			return;
		}

		_readEpochs.AddStaged();
	}

	private TlsEngineStatus? ContinueAfterResolution()
	{
		if (_suspension is not { } suspension)
		{
			return null;
		}

		if (!_resolved)
		{
			return suspension;
		}

		Action? resume = _resume;
		_suspension = null;
		_resume = null;
		_resolved = false;
		resume?.Invoke();
		ProcessQueuedMessages();
		return _suspension;
	}

	/// <summary><paramref name="resume" /> continues the handshake once the caller resolved the suspension; null when the answer alone suffices.</summary>
	private void Suspend(TlsEngineStatus status, Action? resume = null)
	{
		_suspension = status;
		_resume = resume;
		_resolved = false;
	}

	/// <summary>
	/// Begins an engine call.
	/// A call made meanwhile, such as from application code that the call runs (clock, ConnectionIdGenerator, validator, logger), throws before it reads or changes anything, as the running call goes on from what it read before.
	/// Queries may nest.
	/// The exporter is a call because it takes the session's secrets.
	/// </summary>
	/// <remarks>
	/// The owners also refuse calls from code that runs under their lock between engine calls (StepGate).
	/// </remarks>
	private CallEntry EnterCall()
	{
		if (_inCall || _queries is not 0)
		{
			throw new InvalidOperationException("The engine was called while one of its calls or queries runs, as from the application's code that it runs, such as its clock; it takes the next call once that one returns.");
		}

		_inCall = true;
		return new CallEntry(this);
	}

	/// <summary>Begins a query that runs application code; queries may nest.
	/// No call, disposal included, may begin meanwhile, as the query goes on from what it read before.</summary>
	private QueryEntry EnterQuery()
	{
		++_queries;
		return new QueryEntry(this);
	}

	private readonly ref struct QueryEntry(EngineCore core)
	{
		public void Dispose()
		{
			--core._queries;
		}
	}

	private readonly ref struct CallEntry(EngineCore core)
	{
		public void Dispose()
		{
			core._inCall = false;
		}
	}

	private void EnsureSuspended(TlsEngineStatus status)
	{
		ThrowIfUnavailable();
		if (_suspension != status || _resolved)
		{
			throw new InvalidOperationException($"The engine is not waiting for {status}.");
		}
	}

	//= 5764-5.1-1
	private void EnsureHandshakeComplete()
	{
		if (!IsHandshakeComplete)
		{
			throw new InvalidOperationException("The handshake is not complete.");
		}
	}

	/// <summary>Whether the session has failed; any alert it queued is still in the pending output.</summary>
	internal bool IsFaulted => _failure is not null;

	internal Exception? Failure => _failure?.SourceException;

	/// <summary>Until when a failed session resends its alert for a repeated offending record (RFC 9147, Section 5.10); null with no failure or no alert.</summary>
	//= 6347-4.2.7-1 9147-5.10-1
	internal long? AlertResendDeadline => _failure is not null && _failureAlert is not null ? _failedAt + Timestamps.ToTicks(TimeProvider, ReadingAfterTheEnd) : null;

	/// <summary>
	/// Three retransmission timeouts, at most a minute: the peer resends on its own timer, and a reordered datagram comes within a round trip.
	/// </summary>
	private TimeSpan ReadingAfterTheEnd => _timer.Value * 3 < MaxReadingAfterTheEnd ? _timer.Value * 3 : MaxReadingAfterTheEnd;

	/// <summary>
	/// After the peer's close_notify, until when records it numbered before it are still read (RFC 9147, Section 5.10), so that a CertificateRequest among them is answered (RFC 9846, Section 4.7.2).
	/// Null before that, in TLS, and once this side can answer nothing.
	/// </summary>
	//= 9147-5.10-4 9846-4.7.2-2
	internal long? ClosureReadDeadline
	{
		get => _failure is null && !_disposed && !IsWriteSideClosed ? field : null;
		private set;
	}

	/// <summary>After the peer's close_notify, whether timers still have work: an answer to a CertificateRequest (<see cref="EndFlightsAtPeerClosure" />) or a due ACK.</summary>
	internal bool HasTimersAfterPeerClosure => _flights.HasUnacknowledged || _acknowledgements.Due is not null;

	/// <summary>The alert a failed session repeats, for a transport that takes over the answering once it releases the session.</summary>
	internal FailureAlert? FailureAlert => _failure is not null ? _failureAlert : null;

	//= 9846-6-3 9846-6.2-3
	private void ThrowIfUnavailable()
	{
		ObjectDisposedException.ThrowIf(_disposed, Owner);
		_failure?.Throw();
	}

	/// <summary>Like <see cref="ThrowIfUnavailable" />, but a failed session first queues its alert again, as the peer did not get it.</summary>
	/// <remarks>
	/// Any nonempty input can trigger a resend, rate-limited by <see cref="FailureAlert.ResendInterval" /> (RFC 9147, Section 5.10).
	/// The resend is best effort: if the clock throws, no alert goes (<see cref="TryGetTimestamp" />), so that the call still throws the session's failure.
	/// </remarks>
	//= 6347-4.2.7-1 9147-5.10-1 9846-6.2-3
	private void ThrowIfUnavailableForInput(ReadOnlySpan<byte> source)
	{
		if (!_disposed && _failure is not null && _failureAlert is { } alert && !source.IsEmpty && TryGetTimestamp() is { } now && alert.TryResend(TimeProvider, now))
		{
			_output.Enqueue(new QueuedDatagram(alert.Datagram, OfFlight: false));
			QueueAlert(alert.Level, alert.Description, received: false);
		}

		ThrowIfUnavailable();
	}

	/// <summary>Whether sending an alert met an exception that it may ignore: the alert is best effort, as the session ends anyway.</summary>
	private static bool IsAlertSendFailure(Exception exception)
	{
		return exception is AlertException or CryptographicException or KeyUsageLimitException or InvalidOperationException;
	}

	/// <summary>
	/// Maps an exception raised after argument validation to a session failure, preserving the first failure.
	/// </summary>
	/// <remarks>
	/// <para>
	/// An alert exception sends its alert, used-up write keys send close_notify with the record they keep for it (RFC 9325, Section 4.4), and a cryptographic failure or a field too long for its encoding sends internal_error (public arguments are checked before encoding, so they cannot cause it).
	/// Application code fails the session with what it threw, unwrapped from <see cref="ApplicationFailure" />, and anything else as it is, both with internal_error, so that the peer hears why rather than waits (RFC 9846, Section 6.2).
	/// </para>
	/// <para>
	/// A TlsException wrapping a CryptographicException carries the library's own message, as the Message getter of what the application's key or validator throws might throw before the session fails.
	/// </para>
	/// </remarks>
	//= 5246-7.2.2-3 9147-4.2.1-8 9846-6.2-2 9846-6.2-4 9846-6.2-5
	private Exception Fail(Exception exception)
	{
		if (_failure is not null)
		{
			return _failure.SourceException;
		}

		return exception switch
		{
			ApplicationFailure application => FailWith(application.Thrown, TlsAlertDescription.InternalError, Ending.ApplicationThrew),
			AlertException { EncryptedClientHelloRetryConfigs: { } retryConfigs } alert => FailWith(new TlsException(TlsError.EncryptedClientHelloRejected, alert.Alert, alert.Message, exception) { EncryptedClientHelloRetryConfigList = retryConfigs }, alert.Alert),
			AlertException alert when alert.IsAuthentication || IsAuthenticationAlert(alert.Alert) => FailWith(new AuthenticationException(alert.Message, new TlsException(TlsError.ProtocolError, alert.Alert, alert.Message)), alert.Alert),
			AlertException alert => FailWith(new TlsException(TlsError.ProtocolError, alert.Alert, alert.Message, exception), alert.Alert),
			KeyUsageLimitException => FailWith(new TlsException(TlsError.KeyUsageLimitReached, message: exception.Message, innerException: exception), TlsAlertDescription.CloseNotify),
			EncodingLimitException => FailWith(new TlsException(TlsError.InternalError, TlsAlertDescription.InternalError, exception.Message, exception), TlsAlertDescription.InternalError),
			CryptographicException => FailWith(new TlsException(TlsError.InternalError, TlsAlertDescription.InternalError, "A cryptographic operation failed.", exception), TlsAlertDescription.InternalError),
			_ => FailWith(exception, TlsAlertDescription.InternalError)
		};
	}

	/// <summary>Records the first failure through <see cref="Fail" /> and rethrows it to stop a partially applied operation.</summary>
	/// <remarks>Deferring the clock read preserves errors from earlier checks such as the key usage limit.</remarks>
	/// <returns>Nothing: it throws the captured failure; write <c>throw Halt(exception)</c>.</returns>
	//= 9846-6.2-2
	private Exception Halt(Exception exception)
	{
		_ = Fail(exception);
		_failure?.Throw();
		return exception;
	}

	/// <summary>
	/// Fails the session with <paramref name="error" /> and the alert given, for a failure whose alert the caller knows: an adapter's, a timeout's or the peer's alert.
	/// After our close_notify no alert follows (<see cref="CloseWriteSide" />), and the failure says so (<see cref="WithoutAlert" />).
	/// </summary>
	/// <remarks>
	/// <para>
	/// Alert retransmission reads the clock after ending flights and erasing keys so a clock exception only disables retransmission.
	/// </para>
	/// <para>
	/// Once the peer holds the alert's keys (<see cref="PeerHoldsTheAlertKeys" />), a DTLS fatal alert goes out alone and the queued datagrams are dropped.
	/// They could hold it back, packed for a size the path refuses, or take it with them, as a transport that loses one drops those behind it.
	/// Before that, they stay ahead of it, as they may carry what the peer needs to read it, such as a ServerHello or ChangeCipherSpec.
	/// Output queued ahead of close_notify for used-up keys stays too, so that the peer takes no truncation for the end.
	/// </para>
	/// <para>
	/// Cached tickets and sessions go only when a fatal alert ends the session (<see cref="SessionTickets.ForgetCachedSessions" />): ours, one we would send but for our earlier close_notify, or the peer's (RFC 5246, Sections 7.2 and 7.2.2; RFC 9846, Section 6).
	/// Any other end, such as an abandoned handshake, a closure, a timeout or the DTLS forgery limit, leaves them to resume, as for a connection not closed properly (RFC 5246, Section 7.2.1).
	/// </para>
	/// <para>
	/// <paramref name="description" /> is a fatal alert, or close_notify for used-up write keys, which leaves the session resumable (RFC 5246, Section 7.2.2); null for none, as at a timeout.
	/// </para>
	/// </remarks>
	/// <returns>The failure to throw: <paramref name="error" />, without the alert that did not go out, or an earlier failure.</returns>
	//= 5246-7.2-1 5246-7.2.2-1 5246-7.2.2-2 5246-7.2.2-4 5246-7.2.2-5 5246-7.2.2-C1 6347-4.1.2.7-3 9147-4.2.1-8 9147-4.5.2-3 9846-4.3.7-4 9846-6-3 9846-6-4
	//= 9846-6-5 9846-6-6 9846-6.2-1 9846-6.2-2 9846-6.2-5
	internal Exception FailWith(Exception error, TlsAlertDescription? description, Ending ending = Ending.Failure)
	{
		if (_failure is not null)
		{
			return _failure.SourceException;
		}

		// Before ReleaseKeys drops what the server sent, and only for the session's own failure: a TlsException that the application or the transport threw is that of another connection.
		if (_client is { } client && ending is Ending.Failure or Ending.FatalAlertReceived && (error as TlsException ?? error.InnerException as TlsException) is { } failure)
		{
			failure.RetryTrustAnchors = client.GetRetryTrustAnchors();
		}

		bool closure = description is TlsAlertDescription.CloseNotify;
		TlsAlertLevel level = closure ? TlsAlertLevel.Warning : TlsAlertLevel.Fatal;
		(byte[] Datagram, TlsAlertDescription Description)? sent = null;
		if (description is { } value && MaySendAlert)
		{
			try
			{
				if (SendAlert((byte)level, value) is { } datagram)
				{
					sent = (datagram, value);
					if (!closure && _streamWriter is null && PeerHoldsTheAlertKeys)
					{
						_output.Clear();
						_output.Enqueue(new QueuedDatagram(datagram, OfFlight: false));
						DroppedPendingOutput = true;
					}
				}
			}
			catch (Exception sendFailure) when (IsAlertSendFailure(sendFailure))
			{
				// The alert is best effort.
			}
		}

		if (sent is null && description is { } unsent && ending is not Ending.ApplicationThrew)
		{
			error = WithoutAlert(error, unsent);
		}

		if (!_settings.IsServer && !_handedOut && ending is not Ending.OutsideSession)
		{
			// The first ClientHello still waits: the server has not heard of the client, and hears nothing of it from now on.
			_output.Clear();
			_streamWriter?.Clear();
		}
		else if (ending is Ending.FatalAlertReceived)
		{
			// After a peer fatal alert, drop queued output except the remainder of a partially drained stream record (RFC 9846, Section 6).
			_output.Clear();
			_streamWriter?.Clear();
			DroppedPendingOutput = true;
		}

		LogFailure(error, sent?.Description, ending is Ending.Abandoned);

		_failure = ExceptionDispatchInfo.Capture(error);
		// The pause's continuation goes too, such as the ClientHello a server holds at NeedsConfiguration.
		_suspension = null;
		_resume = null;
		// Nothing but the alert goes out from now on: the flights end, and what they held, such as answers to certificate requests, goes now.
		_flights.End();
		_acknowledgements.Cancel();
		ReleaseKeys();
		if (ending is Ending.FatalAlertReceived || description is not (null or TlsAlertDescription.CloseNotify))
		{
			_tickets.ForgetCachedSessions();
		}

		// A handshake that the application shut down failed for no fault of the server, and one whose transport failed tells nothing of the server's groups.
		if (!_localClosed && ending is not Ending.OutsideSession)
		{
			_client?.HandleFailure();
		}

		if (sent is { } alert && TryGetTimestamp() is { } now)
		{
			_failedAt = now;
			_failureAlert = new FailureAlert(alert.Datagram, level, alert.Description, now);
		}

		return error;
	}

	/// <summary>
	/// Whether the owner reports delivery (<see cref="NoteOutputDelivered" />) instead of the engine counting a drain, so that a client whose first ClientHello the path refused as too big sends no alert as its first datagram (<see cref="MaySendAlert" />).
	/// </summary>
	//= 9846-4.2.2-1
	internal bool ConfirmsDelivery { get; set; }

	/// <summary>The caller took this datagram to send, either alone or as part of a batch.</summary>
	//= 9846-4.7.3-5
	internal void NoteOutputTaken(QueuedDatagram datagram, bool first = true)
	{
		_handedOut |= !ConfirmsDelivery;
		_keyUpdates.HandOut(datagram, first);
	}

	internal void NoteOutputDelivered()
	{
		_handedOut = true;
		_keyUpdates.EndSend(accepted: true);
	}

	/// <summary>
	/// Whether the failure dropped the queued output: the fatal alert went out alone, or the peer's fatal alert came (RFC 9846, Section 6).
	/// A transport drops the datagrams it took out ahead of the failure too (<see cref="TakeOutputThroughPathAnswers" />).
	/// </summary>
	//= 9846-6-3 9846-6.2-3
	internal bool DroppedPendingOutput { get; private set; }

	/// <summary>
	/// Whether an alert of ours may go out.
	/// A client's first message must be its ClientHello (RFC 9846, Section 4.2.2), so a client that fails before handing it out sends nothing.
	/// A server's first record may be an alert, as it answers the client.
	/// </summary>
	//= 9846-4.2.2-1
	private bool MaySendAlert => _started && (_settings.IsServer || _handedOut);

	/// <summary>
	/// Whether the peer holds the keys of any alert of ours (<see cref="AlertEpoch" />): the handshake is complete and our last handshake flight is acknowledged.
	/// Before that, a queued datagram may carry the records that the alert's keys depend on, such as a ServerHello or ChangeCipherSpec.
	/// A DTLS 1.2 flight that the peer answers with nothing stays unacknowledged.
	/// </summary>
	//= 9846-6.2-3
	private bool PeerHoldsTheAlertKeys => IsHandshakeComplete && _flights[FlightCategory.Handshake] is not { IsAcknowledged: false };

	internal enum Ending
	{
		/// <summary>A failure of this end or of the connection, such as a timeout or the forgery limit.</summary>
		Failure,

		/// <summary>The application gave the handshake up, which is no failure to report (<see cref="LogFailure" />).</summary>
		Abandoned,

		/// <summary>The peer's fatal alert, after which this end sends none.</summary>
		FatalAlertReceived,

		/// <summary>Application code threw; the session fails with that exception as it is (<see cref="WithoutAlert" /> rewrites only the engine's own).</summary>
		ApplicationThrew,

		/// <summary>
		/// A failure that the session did not see, such as the end of its transport, which <see cref="FailOutsideSession" /> logged.
		/// The session forgets its secrets and leaves the rest to the transport, which sends what the session queued as far as it still can.
		/// </summary>
		OutsideSession
	}

	/// <summary>
	/// A reading of the application's clock, or null when it throws, for readers that run once the outcome is settled and must not throw, such as <see cref="FailWith" /> and the hand-off of a failed session's alert when its connection is released.
	/// </summary>
	internal long? TryGetTimestamp()
	{
		try
		{
			return TimeProvider.GetTimestamp();
		}
		catch (Exception)
		{
			return null;
		}
	}

	/// <summary>
	/// The failure without the alert that did not go out, as <see cref="TlsException.Alert" /> names the alert sent, also inside an AuthenticationException.
	/// </summary>
	private static Exception WithoutAlert(Exception error, TlsAlertDescription unsent)
	{
		return error switch
		{
			TlsException { Alert: { } alert } tls when alert == unsent => tls.WithoutAlert(),
			AuthenticationException { InnerException: TlsException { Alert: { } alert } tls } authentication when alert == unsent => new AuthenticationException(authentication.Message, tls.WithoutAlert()),
			_ => error
		};
	}

	/// <summary>Erases every secret, the ephemeral private key included, and the ClientHello state.</summary>
	//= 5246-7.2.2-1 9180-9.7.1-5 9846-6-4
	private void ClearSecrets()
	{
		_context.ClearSecrets();
		_server?.ClearSecrets();
		_server?.ReleaseHelloState();
		_client?.ReleaseHelloState();
	}

	/// <remarks>Alerts are logged at Debug, as anyone can forge an unprotected one; a fatal one shows again in the failure it causes.</remarks>
	//= 9846-6.2-6
	private void QueueAlert(TlsAlertLevel level, TlsAlertDescription description, bool received)
	{
		if (_alerts.Count is MaxQueuedAlerts)
		{
			_alerts.Dequeue();
		}

		_alerts.Enqueue(new TlsAlert(level, description, received));
		if (received)
		{
			_logger.AlertReceived(level, description, PeerEndPoint);
		}
		else
		{
			_logger.AlertSent(level, description, PeerEndPoint);
		}
	}

	/// <remarks>
	/// A failed handshake is a Warning on a client, which chose its server, and Information on a server, as any client can fail one.
	/// A connection that fails after its handshake is a Warning either way.
	/// </remarks>
	private void LogFailure(Exception error, TlsAlertDescription? alert, bool canceled)
	{
		if (_failedOutside)
		{
			return;
		}

		if (canceled)
		{
			// After the handshake, only a client authentication that the application canceled ends a session this way, whose close_notify is logged.
			if (!IsHandshakeComplete)
			{
				_logger.HandshakeCanceled(PeerEndPoint);
			}

			return;
		}

		LogLevel level = IsHandshakeComplete || !_settings.IsServer ? LogLevel.Warning : LogLevel.Information;
		if (!_logger.IsEnabled(level))
		{
			return;
		}

		string sent = alert?.ToString() ?? "none";
		if (IsHandshakeComplete)
		{
			_logger.ConnectionFailed(error, PeerEndPoint, FailureReason(error), sent);
		}
		else
		{
			_logger.HandshakeFailed(level, error, Role, PeerEndPoint, FailureReason(error), sent);
		}
	}

	/// <summary>
	/// Logs a failure that the session did not see, such as the end of its transport or a send error, through <see cref="LogFailure" /> without an alert.
	/// Sets <see cref="_failedOutside" />, so that a later end of the session logs nothing.
	/// A handshake under way fails with it (<see cref="Ending.OutsideSession" />), which forgets the handshake's secrets and a client's HPKE context at once rather than when the transport disposes of the session.
	/// </summary>
	/// <remarks>
	/// After the handshake the session keeps its keys until it is disposed, as the exporter still serves the application.
	/// Transports report I/O failures and truncation here and route cancellation and disposal through <see cref="AbandonHandshake" />.
	/// </remarks>
	//= 9180-9.7.1-5 9846-6-4
	internal void FailOutsideSession(Exception error)
	{
		if (_failure is not null || _disposed || _failedOutside)
		{
			return;
		}

		LogFailure(error, alert: null, canceled: false);
		_failedOutside = true;
		if (!IsHandshakeComplete)
		{
			// The session's failure is what the exporter throws until disposal, which for a handshake that is not complete says so.
			_ = FailWith(new InvalidOperationException("The handshake is not complete.", error), description: null, Ending.OutsideSession);
		}
	}

	/// <summary>The TlsError, which tells timeouts and alerts apart (inside an AuthenticationException too), or else the exception's type.</summary>
	private static string FailureReason(Exception error)
	{
		return (error as TlsException ?? error.InnerException as TlsException)?.Error.ToString() ?? error.GetType().Name;
	}

	internal static bool IsAuthenticationAlert(TlsAlertDescription alert)
	{
		return alert is TlsAlertDescription.BadCertificate or TlsAlertDescription.UnsupportedCertificate or TlsAlertDescription.CertificateRevoked
			or TlsAlertDescription.CertificateExpired or TlsAlertDescription.CertificateUnknown or TlsAlertDescription.UnknownCa
			or TlsAlertDescription.AccessDenied or TlsAlertDescription.DecryptError or TlsAlertDescription.UnknownPskIdentity
			or TlsAlertDescription.CertificateRequired or TlsAlertDescription.BadCertificateStatusResponse;
	}
}
