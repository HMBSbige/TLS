using Microsoft.Extensions.Logging;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;

namespace Tls;

/// <summary>
/// The log events of the library.
/// Their EventIds are stable: engines take 1 to 99, transports, streams and pipes 100 to 199, and listeners 200 to 299.
/// </summary>
/// <remarks>
/// <para>
/// Whatever anyone can cause with a datagram, without a key or a reachable address, is logged at Debug or Trace, which providers leave off by default, so that it cannot flood a log: records discarded as invalid (RFC 9147, Section 4.5.2; RFC 6347, Sections 4.1.2.1 and 4.1.2.7), the cookie exchange, alerts, which an unprotected record can forge, and ICMP reports.
/// Information marks what a peer achieves only through a handshake.
/// Warning marks what calls for attention on this side.
/// </para>
/// <para>
/// No event carries a secret, or anything that identifies the peer beyond its address: no PSK identity, certificate, trust anchor ID or server name (which ECH hides).
/// The messages of the library's own exceptions name none of them either.
/// What the application's callbacks throw is logged as is.
/// </para>
/// </remarks>
internal static partial class TlsLog
{
	[LoggerMessage(EventId = 1, Level = LogLevel.Debug, Message = "Starting a handshake as the {Role} with {RemoteEndPoint}")]
	public static partial void HandshakeStarted(this ILogger logger, string role, EndPoint? remoteEndPoint);

	/// <remarks><paramref name="protocol" /> is the negotiated version: a TlsProtocols in TLS and a DtlsProtocols in DTLS.</remarks>
	[LoggerMessage(EventId = 2, Level = LogLevel.Information, Message = "Handshake as the {Role} completed: {Protocol}, {CipherSuiteName} (0x{CipherSuite:X}), key exchange {KeyExchangeGroup}, resumed {IsResumed}, peer '{RemoteEndPoint}'", SkipEnabledCheck = true)]
	public static partial void HandshakeCompleted(this ILogger logger, string role, Enum protocol, string cipherSuiteName, TlsCipherSuite cipherSuite, string keyExchangeGroup, bool isResumed, EndPoint? remoteEndPoint);

	/// <remarks>
	/// <paramref name="level" /> is Warning on a client, which chose its server, and Information on a server, whose clients may be anyone.
	/// <paramref name="alert" /> is the alert queued for the peer as the session failed, or none.
	/// The transport sends it after the event, best effort, so it may not reach the peer.
	/// </remarks>
	[LoggerMessage(EventId = 3, Message = "Handshake as the {Role} with {RemoteEndPoint} failed: {Reason}; alert queued: {Alert}", SkipEnabledCheck = true)]
	public static partial void HandshakeFailed(this ILogger logger, LogLevel level, Exception exception, string role, EndPoint? remoteEndPoint, string reason, string alert);

	[LoggerMessage(EventId = 4, Level = LogLevel.Debug, Message = "The application abandoned the handshake with {RemoteEndPoint}")]
	public static partial void HandshakeCanceled(this ILogger logger, EndPoint? remoteEndPoint);

	/// <remarks><paramref name="alert" /> is the alert of the failure, as for <see cref="HandshakeFailed" />.</remarks>
	[LoggerMessage(EventId = 5, Level = LogLevel.Warning, Message = "The connection with {RemoteEndPoint} failed: {Reason}; alert queued: {Alert}", SkipEnabledCheck = true)]
	public static partial void ConnectionFailed(this ILogger logger, Exception exception, EndPoint? remoteEndPoint, string reason, string alert);

	/// <remarks>Logged as the engine queues the alert, which goes out as its output is drained.</remarks>
	//= 9846-6.2-6
	[LoggerMessage(EventId = 6, Level = LogLevel.Debug, Message = "Queued a {AlertLevel} {AlertDescription} alert for {RemoteEndPoint}")]
	public static partial void AlertSent(this ILogger logger, TlsAlertLevel alertLevel, TlsAlertDescription alertDescription, EndPoint? remoteEndPoint);

	//= 9846-6.1-5 9846-6.2-6
	[LoggerMessage(EventId = 7, Level = LogLevel.Debug, Message = "Received a {AlertLevel} {AlertDescription} alert from {RemoteEndPoint}")]
	public static partial void AlertReceived(this ILogger logger, TlsAlertLevel alertLevel, TlsAlertDescription alertDescription, EndPoint? remoteEndPoint);

	//= 6347-4.1.2.1-3 6347-4.1.2.7-2 9147-4.5.2-2
	[LoggerMessage(EventId = 8, Level = LogLevel.Debug, Message = "Discarded an invalid record of {Length} bytes from {RemoteEndPoint}: {Reason}")]
	public static partial void RecordDiscarded(this ILogger logger, int length, EndPoint? remoteEndPoint, RecordDiscardReason reason);

	[LoggerMessage(EventId = 9, Level = LogLevel.Trace, Message = "Ignored a record of {Length} bytes from {RemoteEndPoint}: {Reason}")]
	public static partial void RecordIgnored(this ILogger logger, int length, EndPoint? remoteEndPoint, RecordDiscardReason reason);

	[LoggerMessage(EventId = 10, Level = LogLevel.Debug, Message = "Retransmitting {FlightCount} unacknowledged flights to {RemoteEndPoint}; the retransmission timer is now {Timeout}")]
	public static partial void FlightsRetransmitted(this ILogger logger, int flightCount, EndPoint? remoteEndPoint, TimeSpan timeout);

	[LoggerMessage(EventId = 11, Level = LogLevel.Debug, Message = "Resending the last flight to {RemoteEndPoint}, as the peer's input showed it lost")]
	public static partial void FlightResent(this ILogger logger, EndPoint? remoteEndPoint);

	[LoggerMessage(EventId = 12, Level = LogLevel.Debug, Message = "Handshake records to {RemoteEndPoint} shrink to {Mtu} bytes after {Cause}")]
	public static partial void HandshakeRecordsShrunk(this ILogger logger, EndPoint? remoteEndPoint, int mtu, string cause);

	/// <remarks>Logged once until a key seals again, so that it cannot flood the log.</remarks>
	[LoggerMessage(EventId = 13, Level = LogLevel.Warning, Message = "No key of the resumption key ring seals now, so the server issues no tickets and stores no sessions, starting with the handshake with {RemoteEndPoint}; give the ring a key whose EncryptFrom has passed")]
	public static partial void NoResumptionKeySeals(this ILogger logger, EndPoint? remoteEndPoint);

	// RFC 9846, Appendix A.1: a TLS 1.3 client may send alerts in the clear after the ServerHello, so an alert in the clear is read under the handshake keys too, and anyone on the path can forge one.
	[LoggerMessage(EventId = 14, Level = LogLevel.Debug, Message = "Read an unprotected alert record of {Length} bytes from {RemoteEndPoint} under the handshake keys, which do not authenticate it")]
	public static partial void UnprotectedAlertRead(this ILogger logger, int length, EndPoint? remoteEndPoint);

	[LoggerMessage(EventId = 100, Level = LogLevel.Debug, Message = "The peer at {RemoteEndPoint} sent a newer authenticated record from {Candidate}; checking the new address with {Validation}", SkipEnabledCheck = true)]
	public static partial void PeerAddressCheckStarted(this ILogger logger, EndPoint? remoteEndPoint, EndPoint candidate, DtlsPeerAddressValidation validation);

	[LoggerMessage(EventId = 101, Level = LogLevel.Information, Message = "Following the peer from {RemoteEndPoint} to {NewEndPoint}, which passed the return routability check", SkipEnabledCheck = true)]
	public static partial void PeerAddressChanged(this ILogger logger, EndPoint? remoteEndPoint, EndPoint newEndPoint);

	[LoggerMessage(EventId = 102, Level = LogLevel.Debug, Message = "The peer stays at {RemoteEndPoint} rather than {Candidate}: {Reason}", SkipEnabledCheck = true)]
	public static partial void PeerAddressKept(this ILogger logger, EndPoint? remoteEndPoint, EndPoint candidate, string reason);

	[LoggerMessage(EventId = 103, Level = LogLevel.Debug, Message = "The network reported {SocketError} on the path to {RemoteEndPoint}")]
	public static partial void NetworkErrorReported(this ILogger logger, SocketError socketError, EndPoint? remoteEndPoint);

	[LoggerMessage(EventId = 104, Level = LogLevel.Information, Message = "The client at {RemoteEndPoint} started a new association, which replaces the current one")]
	public static partial void TransportAssociationReplaced(this ILogger logger, EndPoint? remoteEndPoint);

	[LoggerMessage(EventId = 105, Level = LogLevel.Debug, Message = "Answered the new ClientHello of the client at {RemoteEndPoint}: {Status}")]
	public static partial void NewClientHelloAnswered(this ILogger logger, EndPoint? remoteEndPoint, DtlsClientHelloStatus status);

	/// <remarks>
	/// Not logged for a configuration that the application disposed.
	/// <paramref name="level" /> is Warning the first time for each failing application component (such as the clock), then Debug, as for event 209: anyone on the path can send such a datagram, so a persistent failure would otherwise write a warning per datagram.
	/// </remarks>
	[LoggerMessage(EventId = 114, Message = "The check of a datagram from {RemoteEndPoint} that may start a new association failed; the current association goes on", SkipEnabledCheck = true)]
	public static partial void NewClientHelloCheckFailed(this ILogger logger, LogLevel level, Exception exception, EndPoint? remoteEndPoint);

	[LoggerMessage(EventId = 106, Level = LogLevel.Debug, Message = "Dropped an application message from {RemoteEndPoint}, as {Capacity} wait for ReceiveAsync")]
	public static partial void ApplicationDataDropped(this ILogger logger, EndPoint? remoteEndPoint, int capacity);

	/// <remarks>At Debug, as reordering may deliver data after the peer's close_notify, and DTLS does not promise delivery.</remarks>
	[LoggerMessage(EventId = 113, Level = LogLevel.Debug, Message = "Dropped an application message from {RemoteEndPoint} that came after its close_notify, which ended the data")]
	public static partial void ApplicationDataAfterCloseNotifyDropped(this ILogger logger, EndPoint? remoteEndPoint);

	/// <remarks>Only for an end that is not the session's own failure, and not once disposing ended the receives.</remarks>
	[LoggerMessage(EventId = 107, Level = LogLevel.Debug, Message = "The DTLS connection with {RemoteEndPoint} ended")]
	public static partial void ConnectionEnded(this ILogger logger, Exception exception, EndPoint? remoteEndPoint);

	/// <remarks>Not once disposing ended the receives, as for event 107.</remarks>
	[LoggerMessage(EventId = 108, Level = LogLevel.Debug, Message = "The inner transport of the connection with {RemoteEndPoint} ended before the peer's close_notify")]
	public static partial void InnerTransportEnded(this ILogger logger, EndPoint? remoteEndPoint);

	/// <remarks>At Debug, as every such send fails once the peer is gone or the connection ended.</remarks>
	[LoggerMessage(EventId = 112, Level = LogLevel.Debug, Message = "A datagram that the connection with {RemoteEndPoint} sent of its own accord did not go out, and is lost like any other")]
	public static partial void SendOfOwnAccordFailed(this ILogger logger, Exception exception, EndPoint? remoteEndPoint);

	[LoggerMessage(EventId = 109, Level = LogLevel.Warning, Message = "The session store did not answer the lookup for {RemoteEndPoint} within {Timeout}; the handshake goes on in full")]
	public static partial void SessionStoreLookupTimedOut(this ILogger logger, EndPoint? remoteEndPoint, TimeSpan timeout);

	[LoggerMessage(EventId = 110, Level = LogLevel.Warning, Message = "The session store failed the lookup for {RemoteEndPoint}; the handshake goes on in full")]
	public static partial void SessionStoreLookupFailed(this ILogger logger, Exception exception, EndPoint? remoteEndPoint);

	/// <remarks><paramref name="level" /> is Error for an invalidation, which leaves a session that must not resume, and Warning for a creation, which costs a full handshake later.</remarks>
	[LoggerMessage(EventId = 111, Message = "The session store failed the {Operation} of the session of {RemoteEndPoint}", SkipEnabledCheck = true)]
	public static partial void SessionStoreWriteFailed(this ILogger logger, LogLevel level, Exception exception, TlsSessionStoreOperation operation, EndPoint? remoteEndPoint);

	[LoggerMessage(EventId = 200, Level = LogLevel.Information, Message = "Listening for DTLS on {LocalEndPoint}")]
	public static partial void Listening(this ILogger logger, EndPoint localEndPoint);

	[LoggerMessage(EventId = 201, Level = LogLevel.Debug, Message = "Answered the ClientHello of {RemoteEndPoint} without an engine: {Status}", SkipEnabledCheck = true)]
	public static partial void ClientHelloAnswered(this ILogger logger, EndPoint remoteEndPoint, DtlsClientHelloStatus status);

	[LoggerMessage(EventId = 202, Level = LogLevel.Debug, Message = "Discarded a datagram of {Length} bytes from {RemoteEndPoint}, which has no connection, and the datagram no initial ClientHello", SkipEnabledCheck = true)]
	public static partial void DatagramDiscarded(this ILogger logger, int length, EndPoint remoteEndPoint);

	[LoggerMessage(EventId = 203, Level = LogLevel.Warning, Message = "{MaxPendingHandshakes} DTLS handshakes are in progress, the most MaxPendingHandshakes allows; new clients are turned away until one ends")]
	public static partial void HandshakeLimitReached(this ILogger logger, int maxPendingHandshakes);

	[LoggerMessage(EventId = 204, Level = LogLevel.Debug, Message = "Dropped the ClientHello of {RemoteEndPoint}: {MaxPendingHandshakes} handshakes are in progress", SkipEnabledCheck = true)]
	public static partial void ClientHelloDroppedAtLimit(this ILogger logger, EndPoint remoteEndPoint, int maxPendingHandshakes);

	[LoggerMessage(EventId = 205, Level = LogLevel.Information, Message = "The client at {RemoteEndPoint} started a new association, which replaces its connection", SkipEnabledCheck = true)]
	public static partial void ListenerAssociationReplaced(this ILogger logger, EndPoint remoteEndPoint);

	[LoggerMessage(EventId = 206, Level = LogLevel.Debug, Message = "Dropped the partial ClientHello of {RemoteEndPoint} to make room for another address", SkipEnabledCheck = true)]
	public static partial void ClientHelloFragmentsEvicted(this ILogger logger, EndPoint remoteEndPoint);

	[LoggerMessage(EventId = 207, Level = LogLevel.Debug, Message = "Dropped a datagram from {RemoteEndPoint}, as {Capacity} wait for its connection", SkipEnabledCheck = true)]
	public static partial void ConnectionQueueFull(this ILogger logger, EndPoint remoteEndPoint, int capacity);

	[LoggerMessage(EventId = 208, Level = LogLevel.Error, Message = "The DTLS listener on {LocalEndPoint} stopped receiving")]
	public static partial void ListenerStopped(this ILogger logger, Exception exception, EndPoint localEndPoint);

	/// <remarks>
	/// <paramref name="level" /> is Warning the first time for each failing application component (the clock, EncryptedClientHelloDecryptionLimiter, others), then Debug: anyone can send a datagram, so a persistent failure would otherwise write a warning per datagram.
	/// </remarks>
	[LoggerMessage(EventId = 209, Message = "A datagram from {RemoteEndPoint} could not be routed", SkipEnabledCheck = true)]
	public static partial void RoutingFailed(this ILogger logger, LogLevel level, Exception exception, EndPoint remoteEndPoint);

	[LoggerMessage(EventId = 210, Level = LogLevel.Debug, Message = "The ClientHello of {RemoteEndPoint} carries a valid cookie; starting a handshake", SkipEnabledCheck = true)]
	public static partial void ClientHelloAccepted(this ILogger logger, EndPoint remoteEndPoint);

	[LoggerMessage(EventId = 211, Level = LogLevel.Debug, Message = "Dropped the ClientHello of {RemoteEndPoint}: EncryptedClientHelloDecryptionLimiter granted no permit to decrypt it", SkipEnabledCheck = true)]
	public static partial void EncryptedClientHelloDecryptionLimited(this ILogger logger, EndPoint remoteEndPoint);

	/// <remarks><paramref name="consequence" /> is what the failure cost: the handshake, or a spare connection ID.</remarks>
	[LoggerMessage(EventId = 212, Level = LogLevel.Error, Message = "The ConnectionIdGenerator of the DTLS listener on {LocalEndPoint} failed for {RemoteEndPoint}, so {Consequence}")]
	public static partial void ConnectionIdGeneratorFailed(this ILogger logger, Exception exception, EndPoint localEndPoint, EndPoint remoteEndPoint, string consequence);

	[LoggerMessage(EventId = 213, Level = LogLevel.Debug, Message = "Dropped a datagram from {RemoteEndPoint}, which has no connection: the listener stopped accepting connections", SkipEnabledCheck = true)]
	public static partial void DatagramDroppedWhileNotAccepting(this ILogger logger, EndPoint remoteEndPoint);

	[LoggerMessage(EventId = 214, Level = LogLevel.Debug, Message = "Released the failed connection with {RemoteEndPoint} without answering with its alert again: {MaxPendingHandshakes} failed connections answer with theirs", SkipEnabledCheck = true)]
	public static partial void FailedConnectionReleased(this ILogger logger, EndPoint remoteEndPoint, int maxPendingHandshakes);

	[LoggerMessage(EventId = 215, Level = LogLevel.Debug, Message = "Dropped a datagram from {RemoteEndPoint}, as its connection ended", SkipEnabledCheck = true)]
	public static partial void DatagramForEndedConnectionDropped(this ILogger logger, EndPoint remoteEndPoint);

	[LoggerMessage(EventId = 216, Level = LogLevel.Warning, Message = "The TimeProvider of the DTLS listener on {LocalEndPoint} failed to stop the timer of the failed connection with {RemoteEndPoint}, which the listener forgot all the same")]
	public static partial void LingerTimerFailed(this ILogger logger, Exception exception, EndPoint localEndPoint, EndPoint remoteEndPoint);

	/// <remarks>
	/// <paramref name="level" /> is Warning the first time for the connection, then Debug: anyone who sends from the client's address makes the connection read the clock.
	/// </remarks>
	[LoggerMessage(EventId = 218, Message = "The TimeProvider of the DTLS listener on {LocalEndPoint} failed as the failed connection with {RemoteEndPoint} read it to answer a datagram with its alert, which the datagram did not get", SkipEnabledCheck = true)]
	public static partial void LingerAnswerFailed(this ILogger logger, LogLevel level, Exception exception, EndPoint localEndPoint, EndPoint remoteEndPoint);

	[LoggerMessage(EventId = 219, Level = LogLevel.Debug, Message = "Dropped a datagram from {RemoteEndPoint}, as the datagrams that wait for its connection take up to {Bytes} bytes", SkipEnabledCheck = true)]
	public static partial void ConnectionQueueBytesFull(this ILogger logger, EndPoint remoteEndPoint, int bytes);
}

/// <summary>Why a record, or a message that the RFC says to discard silently, was dropped, as logged.</summary>
internal enum RecordDiscardReason
{
	/// <summary>A record header cannot frame the next record, so the remaining datagram bytes are discarded.</summary>
	Unframed,

	/// <summary>The record carries a connection ID of another association, and the rest of the datagram is dropped (RFC 9147, Section 4).</summary>
	ForeignConnectionId,

	/// <summary>A protected DTLS 1.2 record lacks the connection ID that was negotiated (RFC 9146, Section 3).</summary>
	MissingConnectionId,

	/// <summary>No read keys exist for the record's epoch.</summary>
	UnknownEpoch,

	/// <summary>The record is longer than the protocol or the negotiated limit allows.</summary>
	TooLong,

	/// <summary>The record is too short to hold its authentication tag.</summary>
	TooShort,

	/// <summary>
	/// An unprotected record of a type that the current state takes only protected, such as application data, an alert once the peer protects, or an ACK outside a DTLS 1.3 handshake.
	/// </summary>
	Unprotected,

	AuthenticationFailed,

	/// <summary>An unprotected handshake record without content, once the peer protects its records; before, it ends the handshake.</summary>
	Empty,

	/// <summary>An unprotected ChangeCipherSpec that is not the single byte 1 (RFC 5246, Section 7.1), once the peer protects its records; before, it ends the handshake.</summary>
	MalformedChangeCipherSpec,

	/// <summary>A path_response or path_drop of the wrong length (RFC 9853, Section 5.4).</summary>
	MalformedPathAnswer,

	/// <summary>A path_response or path_drop that answers no challenge awaiting an answer.</summary>
	UnmatchedPathAnswer,

	/// <summary>The sequence number is below the replay window or has already been accepted (RFC 9147, Section 4.5.1).</summary>
	Replayed,

	/// <summary>The record comes after the peer's close_notify (RFC 9147, Section 5.10).</summary>
	AfterCloseNotify,

	/// <summary>The record arrived under new keys ahead of the peer's Finished, which reordering or loss explains (RFC 9147, Section 5.8.1).</summary>
	BeforeFinished
}
