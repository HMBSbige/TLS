using CryptoBase.X509;
using System.Net;
using Tls.Engine;

namespace Tls;

/// <summary>Per-path settings.</summary>
/// <remarks>
/// An engine, transport or listener copies the options, including the bytes of <see cref="ConnectionId" /> and <see cref="RemoteAddress" />, when it is created, so one object may serve many connections and change between them.
/// To change a running connection, use its own members, such as <see cref="DtlsEngine.DatagramMtu" />.
/// </remarks>
public sealed class DtlsEngineOptions
{
	/// <summary>Largest UDP payload the engine emits, from 256 to 65507 bytes.
	/// 1200 bytes fit the IPv6 minimum MTU without fragmentation.</summary>
	public int DatagramMtu { get; set; } = 1200;

	/// <summary>
	/// The server DNS name or IP address for certificate validation on this connection, or null to use <see cref="TlsClientOptionsBase.TargetHost" />.
	/// The client sends only DNS names in SNI.
	/// A server ignores it.
	/// </summary>
	/// <remarks>
	/// It takes a name as <see cref="TlsEngineBase.TargetHostName" /> describes; the engine, transport or listener that the options are given to throws an <see cref="ArgumentException" /> for another.
	/// <see cref="TlsConnectionInfoBase.ServerName" /> reports the effective name.
	/// </remarks>
	public string? TargetHostName { get; set; }

	/// <summary>
	/// Client: the one trust anchor ID to ask for on this connection, in place of what the configuration asks for: what <see cref="TlsException.SelectRetryTrustAnchorId" /> gives for the failed connection that this one retries (draft-ietf-tls-trust-anchor-ids-08, Section 5.6).
	/// Null, the default, leaves it to the configuration.
	/// A server ignores it.
	/// </summary>
	/// <remarks>
	/// The failure of such a connection gives no other ID, so that a client retries once.
	/// Set it on options of that connection alone: others would ask for this one CA too, which links them to this one (Section 10.1), and could not recover.
	/// </remarks>
	//= draft-ietf-tls-trust-anchor-ids-08-10.1-4
	public TrustAnchorId? RetryTrustAnchorId { get; set; }

	/// <summary>The clock of the engine's timers, certificate validation and handshake timestamps; a DtlsTransport or DtlsListener runs its timers by it too.</summary>
	/// <remarks>
	/// <para>
	/// The <see cref="TimeProvider.TimestampFrequency" /> is read once, when the engine, transport or listener is created; one that is not positive throws an <see cref="ArgumentException" /> there.
	/// The engine adds its delays to the clock's timestamps, which therefore stay below 2^62, as those of a clock that counts from the system's start or an epoch do.
	/// </para>
	/// <para>
	/// An exception from the clock propagates unchanged from the engine call that read it, and is never taken for a protocol error.
	/// Since it may leave the session halfway, a call that changes the session fails it with internal_error, as described on <see cref="TlsEngineBase" />; a query leaves the session as it was.
	/// A client whose clock throws before its ClientHello went out fails without an alert.
	/// </para>
	/// </remarks>
	public TimeProvider TimeProvider { get; set; } = TimeProvider.System;

	/// <summary>Positive timeout for the entire handshake, including time spent at a Needs* status, with a default of 40 seconds.</summary>
	/// <remarks>
	/// <para>
	/// DtlsTransport and DtlsListener count every wait of the handshake against it, including callbacks such as PskKeyResolver; at the deadline the handshake fails with <see cref="TlsError.HandshakeTimeout" />.
	/// </para>
	/// <para>
	/// After the handshake it bounds how long the peer may go without acknowledging new parts of a message that needs an ACK, such as a KeyUpdate or NewSessionTicket, before the engine fails with <see cref="TlsError.AcknowledgementTimeout" />.
	/// Each ACK that makes progress restarts it, so a large message gets through a slow path.
	/// </para>
	/// </remarks>
	//= 9147-5.10-3
	public TimeSpan HandshakeTimeout { get; set; } = TimeSpan.FromSeconds(40);

	/// <summary>
	/// The initial retransmission interval must be positive and is capped at 60 seconds.
	/// Retransmission doubles the interval up to that cap.
	/// A flight acknowledged without retransmission sets it to 1.5 times the measured round trip, with the same cap and a floor of 100 ms or the initial interval, whichever is shorter.
	/// The time of a flight that takes several transmissions, or of a key update, a ticket or a connection ID, whose ACK the peer may delay, only lowers it.
	/// Null takes 1 second, or 400 ms when the configuration offers DTLS-SRTP (RFC 9147, Section 5.8.2).
	/// </summary>
	/// <remarks>
	/// For an external round-trip measurement such as one from ICE, pass 1.5 times the measurement (RFC 9147, Section 5.8.2).
	/// When it is null, a client that resumes from a ticket starts at 1.5 times the round trip that the connection which received the ticket measured.
	/// </remarks>
	//= 9147-5.8.2-2 9147-5.8.2-3 9147-5.8.2-4 9147-5.8.2-6
	public TimeSpan? InitialRetransmissionTimeout { get; set; }

	/// <summary>The connection ID to ask the peer to write into records sent here (RFC 9146); empty asks for none.</summary>
	/// <remarks>A server that demultiplexes by connection ID gives each connection a unique value of one fixed length.</remarks>
	public ReadOnlyMemory<byte> ConnectionId { get; set; }

	/// <summary>
	/// Makes the further connection IDs that a DTLS 1.3 engine hands out with NewConnectionId, for the peer to use on new paths (RFC 9147, Section 9); null hands out none beyond <see cref="ConnectionId" />.
	/// </summary>
	/// <remarks>
	/// A demultiplexer must know every connection ID before the peer writes it, so the engine makes none of its own.
	/// A <see cref="DtlsListener" /> supplies its own generator for connections with IDs.
	/// <see cref="DtlsTransport.ConnectAsync" /> supplies a random generator when ConnectionId is nonempty and no generator is configured.
	/// </remarks>
	public DtlsConnectionIdGenerator? ConnectionIdGenerator { get; set; }

	/// <summary>
	/// The target number of spare peer connection IDs a DTLS 1.3 engine requests for new paths, from 0 to 8; 2 by default.
	/// The engine requests the shortfall with RequestConnectionId after the handshake and whenever a new path takes one (RFC 9147, Section 9; RFC 9853, Section 9).
	/// </summary>
	/// <remarks>
	/// Applies once the engine writes a non-empty connection ID.
	/// Spares beyond 8 are discarded.
	/// With a <see cref="ConnectionIdGenerator" />, the engine hands out at most 8 connection IDs per request and 16 over its lifetime, as DTLS 1.3 connection IDs stay valid for the whole connection.
	/// </remarks>
	//= 9147-9-10
	public int SpareConnectionIdCount { get; set; } = 2;

	internal const int MaxSpareConnectionIdCount = 8;

	/// <summary>
	/// The versions under which the engine negotiates connection IDs; both by default.
	/// <see cref="DtlsProtocols.Dtls13" /> refuses them in DTLS 1.2, which cannot change them, and <see cref="DtlsProtocols.None" /> refuses them altogether (RFC 9146, Section 8).
	/// </summary>
	/// <remarks>
	/// A client cannot tell which version the server picks, so it offers connection_id only when every version it offers is in the set.
	/// Without connection_id, the return routability check is not offered either.
	/// </remarks>
	//= 9146-8-1 9146-8-2 9853-9-2
	public DtlsProtocols ConnectionIdProtocols { get; set; } = DtlsProtocols.Dtls12 | DtlsProtocols.Dtls13;

	/// <summary>
	/// The number of sequence numbers in each protected epoch's replay window, including the newest, from 64 to 65536.
	/// Null takes 64 under DTLS 1.2 (RFC 6347, Section 4.1.2.6) and 1024 under DTLS 1.3.
	/// </summary>
	/// <remarks>
	/// A record behind the window is discarded as a replay, so size it for the reordering the data rate allows (RFC 9147, Section 4.5.1).
	/// Each epoch's window takes about a quarter of a byte per record.
	/// Unprotected epoch 0 instead remembers that many recent record numbers (64 when null), up to about 60 bytes each.
	/// </remarks>
	//= 6347-4.1.2.6-7 9147-4.5.1-5
	public int? ReplayWindowSize { get; set; }

	//= 6347-4.1.2.6-7 9147-4.5.1-5
	internal const int MinReplayWindowSize = 64;

	//= 6347-4.1.2.6-7 9147-4.5.1-5
	internal const int MaxReplayWindowSize = 65536;

	/// <summary>The maximum accepted handshake message body length, from 1024 to 16777215 bytes.</summary>
	/// <remarks>
	/// Incomplete messages together hold at most about 2.4 times this in reassembly memory: 155,744 bytes at the default of 65,536.
	/// </remarks>
	//= 8879-5-6
	public int MaxHandshakeMessageSize { get; set; } = 64 * 1024;

	/// <summary>Server: the client's address, as passed to <see cref="DtlsConfiguration.VerifyClientHello(ReadOnlySpan{byte}, System.Net.SocketAddress, Span{byte}, out int)" />, which cookies are bound to (RFC 9147, Section 11).</summary>
	/// <remarks>
	/// Without it, an engine binds its cookies to itself, which ties them to the client address only while the engine serves a single address, and it cannot check a cookie from VerifyClientHello.
	/// </remarks>
	public SocketAddress? RemoteAddress { get; set; }

	/// <summary>
	/// Sets the Don't Fragment bit on IPv4, and prohibits local fragmentation on IPv6, on the UDP sockets that <see cref="DtlsTransport.ConnectAsync" /> and <see cref="DtlsListener" /> create (RFC 9147, Section 4.4; RFC 6347, Section 4.1.1.1).
	/// Engines and other transports ignore it.
	/// </summary>
	/// <remarks>
	/// A datagram larger than the path MTU is then dropped rather than fragmented, so that raising <see cref="DatagramMtu" /> probes the path.
	/// Off by default, as the default DatagramMtu of 1200 bytes almost always gets through.
	/// IPv4 sockets set the IPv4 option on every platform.
	/// Windows, Linux and macOS set the IPv6 option on IPv6 sockets, and Windows and Linux also set the IPv4 option on dual-mode sockets.
	/// A DtlsListener applies the value of its EngineOptions to its shared socket.
	/// </remarks>
	//= 6347-4.1.1.1-8 9147-4.4-10
	public bool DontFragment { get; set; }

	/// <summary>A copy that later changes to this object, or to the bytes of its connection ID and remote address, do not reach.</summary>
	/// <remarks>Taken before the options are checked, so that what was checked is what the connection uses.
	/// The clock and generator are shared.</remarks>
	internal DtlsEngineOptions Snapshot()
	{
		DtlsEngineOptions copy = (DtlsEngineOptions)MemberwiseClone();
		copy.ConnectionId = ConnectionId.ToArray();
		copy.RemoteAddress = RemoteAddress is { } address ? SocketAddresses.Clone(address) : null;
		return copy;
	}

	internal DtlsEngineOptions WithPeer(ReadOnlyMemory<byte> connectionId, SocketAddress remoteAddress)
	{
		DtlsEngineOptions copy = (DtlsEngineOptions)MemberwiseClone();
		copy.ConnectionId = connectionId;
		copy.RemoteAddress = remoteAddress;
		return copy;
	}

	internal DtlsEngineOptions WithConnectionIdGenerator(DtlsConnectionIdGenerator? generator)
	{
		DtlsEngineOptions copy = (DtlsEngineOptions)MemberwiseClone();
		copy.ConnectionIdGenerator = generator;
		return copy;
	}
}
