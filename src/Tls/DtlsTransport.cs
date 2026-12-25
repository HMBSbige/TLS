using System.Buffers;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Threading.Channels;
using Tls.Connections;
using Tls.Engine;

namespace Tls;

/// <summary>DTLS over a datagram transport, such as a connected UDP socket.
/// After the handshake, each application message is one record.</summary>
/// <remarks>
/// <para>
/// Call <see cref="HandshakeAsync" /> first.
/// After the handshake, the transport continues reading to service retransmissions, ACKs and KeyUpdates even when the application only sends.
/// The receive queue holds up to 256 messages and drops later arrivals while full, as the network itself may drop datagrams.
/// Any number of receives and sends may overlap, as each message is whole, and each kind is served in call order.
/// One timer on the engine's clock drives retransmissions and other connection deadlines.
/// </para>
/// <para>
/// Configuration callbacks for certificate validation, PSK resolution, server configuration selection and session storage run on the thread pool; those that take a token get one of their own, canceled when the handshake stops waiting, or for a call of the session store at SessionStoreTimeout, while RawPublicKeyValidationCallback and SignedCertificateTimestampValidationCallback, which take none, run to their end.
/// Connection timers and the handshake deadline continue while a callback is pending.
/// </para>
/// <para>
/// A pre-canceled token cancels an otherwise valid call without changing connection state.
/// Canceling a receive consumes no message, and canceling a send leaves delivery uncertain.
/// Both leave the connection usable.
/// Canceling an active <see cref="HandshakeAsync" /> abandons the handshake and attempts to send user_canceled and close_notify (RFC 9846, Section 6.1); once the handshake is complete but for the sending of its last flight, canceling completes the call, and the connection is open.
/// Canceling <see cref="NegotiateClientCertificateAsync" /> closes the connection.
/// </para>
/// <para>
/// A failure ends the connection.
/// Pending calls and later receives, sends, key updates, shutdowns and negotiations throw it, except that receives first return the messages that came before, and -1 once the peer's close_notify arrived.
/// The failure is one of these:
/// </para>
/// <list type="bullet">
/// <item><description>a <see cref="TlsException" /> or <see cref="System.Security.Authentication.AuthenticationException" /> of the protocol;</description></item>
/// <item><description>an <see cref="IOException" /> once the inner transport failed, with its exception inside, or ended before the peer's close_notify;</description></item>
/// <item><description>the exception from an application callback but the session store, whose failures are logged, with a CryptographicException of the certificate validator, RawPublicKeyValidationCallback or SignedCertificateTimestampValidationCallback wrapped in a <see cref="TlsException" />.</description></item>
/// </list>
/// <para>
/// The engine's fatal alert goes out as best effort and surfaces as <see cref="TlsException.Alert" />.
/// For a while after it, the transport answers the peer's repeated records with the alert again (RFC 9147, Section 5.10).
/// The engine logs each alert that it queues or receives.
/// </para>
/// <para>
/// Disposing sends close_notify, or user_canceled and close_notify during the handshake, as best effort within a second.
/// It fails what is pending with an <see cref="ObjectDisposedException" />.
/// The caller retains ownership of its inner transport after disposal.
/// An I/O operation that does not end within a second of its cancellation can remain in flight after disposal returns.
/// </para>
/// <para>
/// Code that the transport runs within its own steps, such as its engine's logger, clock and connection ID generator and the memory of a buffer given to it, must not call it to change anything.
/// Such a call throws an <see cref="InvalidOperationException" />.
/// The query properties can be read from anywhere.
/// </para>
/// </remarks>
public sealed class DtlsTransport : IDatagramTransport, IAsyncDisposable
{
	private readonly DatagramConnection _connection;

	/// <exception cref="ArgumentOutOfRangeException">
	/// The server's <see cref="DtlsEngineOptions.DatagramMtu" /> is too small for the largest stateless answer to a client that starts over.
	/// The required MTU can be as high as 331 bytes with <see cref="TlsServerOptionsBase.EncryptedClientHelloKeys" />.
	/// </exception>
	/// <param name="innerTransport">The caller-owned datagram transport.</param>
	/// <param name="configuration">The client or server configuration, whose settings the engine keeps alive until the transport is disposed, even after the configuration is disposed.</param>
	/// <param name="options">Path options to copy, or null for the defaults.</param>
	public DtlsTransport(IDatagramTransport innerTransport, DtlsConfiguration configuration, DtlsEngineOptions? options = null)
		: this(DatagramPath.ForTransport(innerTransport ?? throw new ArgumentNullException(nameof(innerTransport))), configuration, options)
	{
	}

	/// <summary>A transport over <paramref name="path" />, which it releases once disposed.</summary>
	internal DtlsTransport(DatagramPath path, DtlsConfiguration configuration, DtlsEngineOptions? options)
	{
		ArgumentNullException.ThrowIfNull(configuration);
		_connection = new DatagramConnection(this, path, configuration, options);
	}

	/// <summary>The negotiated parameters and authenticated identity described by <see cref="TlsConnectionInfoBase" />, or null until the handshake completes.</summary>
	public DtlsConnectionInfo? ConnectionInfo => (DtlsConnectionInfo?)_connection.Info;

	/// <summary>The peer's address: for a DtlsListener connection the client's last validated address, for ConnectAsync the server's; null for a caller-supplied transport.</summary>
	public EndPoint? RemoteEndPoint => _connection.Path.RemoteEndPoint;

	/// <summary>The largest datagram sent.
	/// Lower it when path MTU discovery finds a smaller path, or raise it to probe (RFC 9147, Section 4.4).</summary>
	/// <remarks>
	/// When the path refuses a datagram as too big, the handshake fragments its datagrams again, while SendAsync throws the path's error for a message.
	/// A server answers a client that starts over with a stateless answer in one datagram over this path, so a value too small for the longest answer is refused.
	/// </remarks>
	/// <exception cref="ArgumentOutOfRangeException">
	/// The value is outside the range of <see cref="DtlsEngine.DatagramMtu" /> or too small for the server's largest stateless answer.
	/// The required MTU can be as high as 331 bytes with <see cref="TlsServerOptionsBase.EncryptedClientHelloKeys" />.
	/// The MTU stays as it was.
	/// </exception>
	//= 9147-4.4-9
	public int DatagramMtu
	{
		get => _connection.DatagramMtu;
		set => _connection.DatagramMtu = value;
	}

	/// <summary>
	/// The longest message that one <see cref="SendAsync" /> takes, given the negotiated cipher, the record size limit and <see cref="DatagramMtu" /> (<see cref="TlsEngineBase.MaxApplicationDataSize" />).
	/// Zero before the handshake completes.
	/// </summary>
	//= 9147-4.4-6
	public int MaxApplicationDataSize => _connection.MaxApplicationDataSize;

	/// <summary>
	/// The errors that lost a datagram without ending the connection, on the UDP sockets that ConnectAsync and DtlsListener create.
	/// They are ICMP reports such as port or host unreachable, routes that fail, and sends that the system refuses (RFC 6347, Section 4.1.1.1).
	/// </summary>
	/// <remarks>
	/// <para>
	/// DTLS goes on, as datagrams may be lost (RFC 8085, Section 5.2).
	/// ICMP can be spoofed, so the application decides what the errors mean.
	/// A datagram too big for the path is not among them: SendAsync throws for one, and the handshake fragments again.
	/// </para>
	/// <para>
	/// The channel keeps the latest 16 errors, dropping the oldest, and takes no more once DisposeAsync began, so it completes once those it holds were read.
	/// Each error is also logged at Debug.
	/// A handshake that times out holds the last error as its inner exception.
	/// The shared socket of a DtlsListener reports only the errors of sends, as an ICMP report there names no connection.
	/// </para>
	/// </remarks>
	//= 6347-4.1.1.1-6
	public ChannelReader<SocketException> NetworkErrors => _connection.NetworkErrors;

	/// <summary>
	/// Whether <see cref="CompleteKeyingMaterialExport" /> has erased the secrets required by <see cref="ExportKeyingMaterial(ReadOnlySpan{byte}, Span{byte})" /> and disabled further exports.
	/// </summary>
	//= 9846-F.1.4-1
	public bool IsKeyingMaterialExportComplete => _connection.IsKeyingMaterialExportComplete;

	/// <summary>Observes alerts as the transport drains the engine's queue.</summary>
	internal Action<TlsAlert>? AlertObserved
	{
		get => _connection.AlertObserved;
		set => _connection.AlertObserved = value;
	}

	/// <inheritdoc cref="Connection.ClosingClock" />
	internal TimeProvider ClosingClock
	{
		get => _connection.ClosingClock;
		set => _connection.ClosingClock = value;
	}

	/// <summary>Observes the engine under the connection lock after record processing.</summary>
	internal Action<DtlsEngine>? RecordRead
	{
		get => _connection.RecordRead;
		set => _connection.RecordRead = value;
	}

	/// <summary>Pool for received plaintext messages, which are cleared on return.</summary>
	internal ArrayPool<byte> PlaintextPool
	{
		get => _connection.Messages.Pool;
		init => _connection.Messages.Pool = value;
	}

	internal DatagramPath Path => _connection.Path;

	internal bool IsCheckingPeerAddress => _connection.IsCheckingPeerAddress;

	internal int QueuedMessageCount => _connection.QueuedMessageCount;

	/// <summary>Whether reading stopped after the peer's close_notify.</summary>
	internal bool IsReadingStopped => _connection.IsReadingStopped;

	/// <summary>Connects a UDP socket to a server and completes the handshake.
	/// The transport owns the socket and closes it when disposed.</summary>
	/// <remarks>
	/// A handshake that fails releases the transport and throws its failure.
	/// After a failure with an alert, the socket answers the server's repeated records with the alert for a while in the background (RFC 9147, Section 5.10).
	/// </remarks>
	/// <param name="remoteEndPoint">An IPEndPoint, or a DnsEndPoint resolved by the socket.</param>
	/// <param name="configuration">The configuration, whose settings the engine keeps alive until the transport is disposed, even after the configuration is disposed.</param>
	/// <param name="options">Path options to copy, or null for the defaults.</param>
	/// <param name="cancellationToken">Cancels the connect, including the resolution of a DnsEndPoint, and the handshake.</param>
	/// <exception cref="OperationCanceledException">The token was canceled; one canceled during the handshake gives it up, as <see cref="HandshakeAsync" /> does.</exception>
	//= 9147-4.4-10 9147-9-11 9846-E.1-4
	public static async ValueTask<DtlsTransport> ConnectAsync(EndPoint remoteEndPoint, DtlsConfiguration configuration, DtlsEngineOptions? options = null, CancellationToken cancellationToken = default)
	{
		ArgumentNullException.ThrowIfNull(remoteEndPoint);
		ArgumentNullException.ThrowIfNull(configuration);
		// One snapshot, taken before the connect, serves both the socket and the transport.
		options = options?.Snapshot();
		cancellationToken.ThrowIfCancellationRequested();
		Socket socket = remoteEndPoint.AddressFamily is AddressFamily.Unspecified ? new Socket(SocketType.Dgram, ProtocolType.Udp) : new Socket(remoteEndPoint.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
		DtlsTransport? transport = null;
		try
		{
			if (options?.DontFragment is true)
			{
				UdpSocketOptions.SetDontFragment(socket);
			}

			// The connected socket keeps the ICMP reports of its one peer, which NetworkErrors passes on.
			await socket.ConnectAsync(remoteEndPoint, cancellationToken).ConfigureAwait(false);
			// The socket has one peer, so any connection ID reaches this transport, and spares only need to be unpredictable (RFC 9147, Section 9).
			if (options is { ConnectionId.IsEmpty: false, ConnectionIdGenerator: null })
			{
				options = options.WithConnectionIdGenerator(RandomConnectionId);
			}

			transport = new DtlsTransport(DatagramPath.ForSocket(socket), configuration, options);
			await transport.HandshakeAsync(cancellationToken).ConfigureAwait(false);
			return transport;
		}
		catch
		{
			if (transport is null)
			{
				socket.Dispose();
			}
			else
			{
				try
				{
					await transport.DisposeAsync().ConfigureAwait(false);
				}
				catch (Exception)
				{
					// The handshake's failure, not the cleanup's, is what the caller acts on.
				}
			}

			throw;
		}
	}

	/// <summary>Completes the handshake, once.
	/// Canceling or disposing during the handshake sends user_canceled and close_notify as best effort, if the peer has heard from this endpoint.</summary>
	/// <remarks>
	/// <see cref="DtlsEngineOptions.HandshakeTimeout" /> counts the whole handshake, including the time the configuration's callbacks take and the time the inner transport takes to send, the last flight included.
	/// Server: a client that lost its state and starts over with a new ClientHello gets the stateless cookie exchange, whatever <see cref="DtlsServerOptions.CookieRequired" /> says, as a ClientHello can be injected on a verified path.
	/// Once the cookie shows it reachable, the connection ends with <see cref="TlsError.AssociationReplaced" /> (RFC 9147, Section 5.11).
	/// It runs no second handshake: operations under way belong to the original association, and the inner transport has a single reader.
	/// Use a new DtlsTransport or a DtlsListener for the replacement association.
	/// </remarks>
	/// <exception cref="TlsException">The handshake failed, timed out, or the peer refused it.</exception>
	/// <exception cref="System.Security.Authentication.AuthenticationException">The peer's certificate was refused.</exception>
	/// <exception cref="IOException">The inner transport failed or ended.</exception>
	/// <exception cref="OperationCanceledException">The token was canceled.</exception>
	/// <exception cref="ObjectDisposedException">The transport was disposed.</exception>
	/// <exception cref="InvalidOperationException">The handshake ran before.</exception>
	//= 9147-5.10-1 9846-F.5-5
	public ValueTask HandshakeAsync(CancellationToken cancellationToken = default)
	{
		return _connection.HandshakeAsync(cancellationToken);
	}

	/// <summary>Returns one message's length, or -1 after the peer's close_notify.</summary>
	/// <remarks>
	/// Only close_notify ends the data with -1 (RFC 9846, Section 6.1).
	/// An inner transport that ends first fails the connection with an <see cref="IOException" />.
	/// After the peer's close_notify, the transport still reads records that the peer numbered before it and that reordering delivers late (RFC 9147, Section 5.10).
	/// It drops any message among them, as the end of the data came first.
	/// If the memory of <paramref name="buffer" /> throws, the call throws that exception and takes no message.
	/// </remarks>
	/// <exception cref="ArgumentException"><paramref name="buffer" /> is shorter than the next message, which stays for the next call.</exception>
	/// <exception cref="InvalidOperationException">The handshake has not completed.</exception>
	/// <exception cref="OperationCanceledException">The token was canceled; the call takes no message, and the connection goes on.</exception>
	//= 5246-7.2.1-C1 9846-6.1-9
	public ValueTask<int> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
	{
		return _connection.ReceiveAsync(buffer, cancellationToken);
	}

	/// <summary>Sends <paramref name="datagram" /> as one record in one datagram, after what the engine queued before it, and completes once the inner transport took it.</summary>
	/// <remarks>
	/// In DTLS 1.3 a pending KeyUpdate answer goes out first. The send need not wait for the answer's ACK.
	/// If the memory of <paramref name="datagram" /> throws, the call throws that exception, and the connection goes on.
	/// </remarks>
	/// <exception cref="ArgumentException">The message is longer than <see cref="MaxApplicationDataSize" />.</exception>
	/// <exception cref="SocketException">The path refused the datagram as too big (<see cref="SocketError.MessageSize" />); the connection goes on.</exception>
	/// <exception cref="InvalidOperationException">
	/// The handshake has not completed, or the write side is closed: this end sent close_notify (<see cref="ShutdownAsync" />), or, in DTLS 1.2, the peer did.
	/// </exception>
	/// <exception cref="OperationCanceledException">The token was canceled; the datagram may have gone out or not, and the connection goes on.</exception>
	//= 5246-6.2.1-6 5764-4.1-C1 9147-4.4-8
	public ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken = default)
	{
		return _connection.SendAsync(datagram, cancellationToken);
	}

	/// <summary>
	/// Sends close_notify after the messages sent before it, and completes once the inner transport took it.
	/// Receiving goes on until the peer's close_notify.
	/// Canceling before close_notify is sealed leaves the write side open; a call after a later cancellation waits for the close_notify that is on its way.
	/// Once the write side closed, a call completes at once.
	/// </summary>
	/// <exception cref="SocketException">The path refused the datagram as too big (<see cref="SocketError.MessageSize" />), which loses close_notify; the write side stays closed.</exception>
	/// <exception cref="NotSupportedException">A shutdown is already in progress.</exception>
	//= 9147-4.4-8 9846-6.1-6
	public ValueTask ShutdownAsync(CancellationToken cancellationToken = default)
	{
		return _connection.ShutdownAsync(cancellationToken);
	}

	/// <summary>
	/// Server, DTLS 1.3: requests a client certificate after the handshake, and completes once it is validated.
	/// A new <see cref="ConnectionInfo" /> then holds it.
	/// Receives go on meanwhile.
	/// Canceling, or the end of the data before the client's answer, closes the connection with close_notify, as the request is in the session (RFC 9846, Section 6.1).
	/// </summary>
	/// <exception cref="InvalidOperationException">
	/// The connection is not an established DTLS 1.3 server, the client did not offer post-handshake authentication, an external PSK authenticated the session, the configuration accepts raw public keys alone and the handshake asked for none, or either endpoint closed the connection.
	/// </exception>
	/// <exception cref="NotSupportedException">A negotiation is in progress.</exception>
	/// <exception cref="System.Security.Authentication.AuthenticationException">The client sent no certificate, or validation refused it.</exception>
	/// <exception cref="IOException">The connection ended before the client answered.</exception>
	public ValueTask NegotiateClientCertificateAsync(CancellationToken cancellationToken = default)
	{
		return _connection.NegotiateClientCertificateAsync(cancellationToken);
	}

	/// <summary>
	/// Starts writing a connection ID of the peer's that no record carried before, as when the inner transport moved to a new local address (RFC 9147, Section 11).
	/// When the spares run short, it asks the peer for more, in a flight of its own that its timer resends.
	/// See <see cref="DtlsEngine.UseNewPeerConnectionId" />.
	/// </summary>
	/// <remarks>
	/// A client cannot see its own path change, such as a NAT rebinding, so the application calls this.
	/// A DtlsListener connection takes a new connection ID on its own when it follows the client to a new address.
	/// </remarks>
	/// <returns>False, and the current connection ID stays, under DTLS 1.2 or when the peer gave no spare.</returns>
	/// <exception cref="InvalidOperationException">The handshake has not completed.</exception>
	//= 9147-11-8
	public bool UseNewPeerConnectionId()
	{
		return _connection.UseNewPeerConnectionId();
	}

	/// <summary>Reads the IP layer's estimate of the path MTU to the peer, for the UDP sockets that ConnectAsync and DtlsListener create (RFC 9147, Section 4.4).</summary>
	/// <param name="pathMtu">The estimated maximum IP packet size in bytes, including headers.
	/// With standard IP and UDP headers, subtract 28 bytes for IPv4 or 48 for IPv6 to obtain the datagram payload limit.</param>
	/// <returns>True if the socket supplies an estimate, which it can on Windows and Linux.
	/// Returns false for other platforms, caller-supplied transports, or an unavailable estimate.</returns>
	/// <remarks>
	/// The estimate starts at the MTU of the route and drops as ICMP reports a smaller path.
	/// It does not grow when <see cref="DatagramMtu" /> probes.
	/// A DtlsListener connection reads it through a short-lived socket connected to the peer, as the shared socket is not connected.
	/// </remarks>
	//= 6347-4.1.1.1-2 6347-4.1.1.1-C1 9147-4.4-2
	public bool TryGetPathMtu(out int pathMtu)
	{
		return _connection.TryGetPathMtu(out pathMtu);
	}

	/// <summary>RFC 5705 / RFC 9846 exporter without a context.
	/// DTLS-SRTP uses the label "EXTRACTOR-dtls_srtp".</summary>
	/// <inheritdoc cref="ExportKeyingMaterial(ReadOnlySpan{byte}, ReadOnlySpan{byte}, Span{byte})" />
	public void ExportKeyingMaterial(ReadOnlySpan<byte> label, Span<byte> destination)
	{
		_connection.ExportKeyingMaterial(label, destination);
	}

	/// <summary>RFC 5705 / RFC 9846 exporter with a context of at most 65535 bytes.</summary>
	/// <param name="label">
	/// Up to 249 ASCII bytes, and in DTLS 1.3 at least one.
	/// The labels TLS gives its own PRF are refused: "client finished", "server finished", "master secret", "key expansion" (RFC 5705, Section 6) and "extended master secret" (RFC 7627).
	/// </param>
	/// <param name="context">The context, which may be empty; in DTLS 1.2 an empty one differs from none (RFC 5705, Section 4).</param>
	/// <param name="destination">The buffer that the keying material fills.</param>
	/// <exception cref="ArgumentException">The label is too long, empty in DTLS 1.3, contains non-ASCII bytes, or is reserved by TLS.</exception>
	/// <exception cref="ArgumentOutOfRangeException">The context exceeds 65535 bytes, or in DTLS 1.3 the destination exceeds 255 times the negotiated hash length.</exception>
	/// <exception cref="InvalidOperationException">
	/// The handshake is not complete, the session lacks the extended master secret (<see cref="TlsClientOptionsBase.AllowLegacyMainSecret" />), <see cref="CompleteKeyingMaterialExport" /> was called, or the call comes from code that the transport runs within its own steps.
	/// The exporter reads the session's secrets, so it is not a query.
	/// </exception>
	/// <exception cref="ObjectDisposedException">The transport is disposed.</exception>
	public void ExportKeyingMaterial(ReadOnlySpan<byte> label, ReadOnlySpan<byte> context, Span<byte> destination)
	{
		_connection.ExportKeyingMaterial(label, context, destination);
	}

	/// <summary>
	/// Declares keying material export complete and immediately erases the exporter secrets (RFC 9846, Appendix F.1.4).
	/// <see cref="ExportKeyingMaterial(ReadOnlySpan{byte}, Span{byte})" /> throws from then on.
	/// A DTLS-SRTP application calls it once it has exported its SRTP keys.
	/// The connection goes on sending and receiving.
	/// </summary>
	/// <exception cref="InvalidOperationException">The handshake is not complete.</exception>
	/// <exception cref="ObjectDisposedException">The transport is disposed.</exception>
	//= 9846-F.1.4-1
	public void CompleteKeyingMaterialExport()
	{
		_connection.CompleteKeyingMaterialExport();
	}

	/// <summary>DTLS 1.3: replaces the keys this side writes with, as <see cref="TlsEngineBase.UpdateKeys" /> describes.</summary>
	/// <remarks>
	/// It may be called while reads and writes are in progress, and the KeyUpdate goes out without another send.
	/// The transport resends it until the peer acknowledges it, and the connection fails without an acknowledgement within <see cref="DtlsEngineOptions.HandshakeTimeout" />.
	/// </remarks>
	/// <exception cref="IOException">The connection failed; an exception of another type that ended it is thrown as it is.</exception>
	/// <exception cref="ObjectDisposedException">The transport was disposed.</exception>
	/// <inheritdoc cref="TlsEngineBase.UpdateKeys" />
	public bool UpdateKeys(bool requestPeerUpdate = false)
	{
		return _connection.UpdateKeys(requestPeerUpdate);
	}

	/// <summary>
	/// Closes the connection and releases the engine.
	/// Calling it again, or concurrently, waits for the first call.
	/// </summary>
	/// <remarks>
	/// After disposal, only a path of the library's still answers the peer's repeated records with the alert of a failed session (RFC 9147, Section 5.10).
	/// The socket of ConnectAsync goes on with the alert alone in the background.
	/// A DtlsListener does so for at most <see cref="DtlsListenerOptions.MaxPendingHandshakes" /> such connections.
	/// </remarks>
	//= 9147-5.10-1
	public ValueTask DisposeAsync()
	{
		return _connection.DisposeAsync();
	}

	/// <summary>Runs <paramref name="action" /> inside a connection step and sends any resulting output.</summary>
	internal void WithSession(Action<DtlsEngine> action)
	{
		_connection.WithSession(action);
	}

	/// <inheritdoc cref="Connection.WakePump" />
	internal void WakePump(bool outbound)
	{
		_connection.WakePump(outbound);
	}

	private static bool RandomConnectionId(Span<byte> connectionId)
	{
		RandomNumberGenerator.Fill(connectionId);
		return true;
	}
}
