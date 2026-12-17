using Microsoft.Extensions.Logging;
using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Threading.RateLimiting;
using Tls.Connections;
using Tls.Engine;

namespace Tls;

public sealed partial class DtlsListener
{
	/// <summary>
	/// Which application components failed routing, so the receive loop, its only user, warns of each once (<see cref="LogRoutingFailure" />).
	/// </summary>
	private readonly RoutingFailures _routingFailures = new();

	/// <summary>
	/// The fragments of ClientHellos that span datagrams, held before their cookie check and aged by the clock the routing observes (<see cref="RoutingFailures.Observe(TimeProvider)" />); only the receive loop uses them.
	/// </summary>
	private readonly DtlsClientHelloAssembler _helloFragments;

	/// <summary>
	/// The EncryptedClientHelloDecryptionLimiter as the cookie exchange asks it for permits, as the routing observes it (<see cref="RoutingFailures.Observe(RateLimiter)" />); null without one.
	/// </summary>
	private readonly RateLimiter? _echDecryptionLimiter;

	/// <summary>When the receive loop last warned that it turns clients away, by Environment.TickCount64; null before the first warning.</summary>
	private long? _handshakeLimitWarnedAt;

	/// <summary>
	/// Routes datagrams as the socket's sole receiver until disposal or socket failure (<see cref="Stop" />).
	/// </summary>
	private async Task ReceiveLoopAsync()
	{
		CancellationToken stopping = _stopping.Token;
		byte[] buffer = new byte[DatagramPath.MaxDatagramSize];
		byte[] response = new byte[_options.EngineOptions.DatagramMtu];
		SocketAddress address = new(Socket.AddressFamily);
		while (!stopping.IsCancellationRequested)
		{
			int length;
			try
			{
				Receiving?.Invoke();
				length = await Socket.ReceiveFromAsync(buffer, SocketFlags.None, address, stopping).ConfigureAwait(false);
			}
			catch (SocketException exception) when (UdpSocketErrors.IsIcmpReport(exception) || exception.SocketErrorCode is SocketError.MessageSize)
			{
				// ICMP errors reported to the socket and oversized datagrams end no association (RFC 8085, Section 5.2).
				continue;
			}
			catch (Exception exception) when (exception is OperationCanceledException or ObjectDisposedException || stopping.IsCancellationRequested)
			{
				return;
			}
			catch (Exception exception)
			{
				_logger.ListenerStopped(exception, LocalEndPoint);
				Stop(exception);
				return;
			}

			try
			{
				Route(buffer.AsSpan(0, length), address, response);
			}
			catch (Exception exception)
			{
				// Routing failures, including exceptions from disposed application components, drop only the current datagram.
				// Verify distinguishes disposal of the listener's configuration.
				LogRoutingFailure(exception, address);
			}
			finally
			{
				_routingFailures.EndRouting();
			}
		}
	}

	/// <summary>
	/// Logs what the routing of a datagram threw: at Warning the first time for the application component that threw it, and at Debug after that.
	/// The listener's own flags track the components, since asking the component is what may fail (<see cref="RoutingFailures" />).
	/// </summary>
	private void LogRoutingFailure(Exception exception, SocketAddress address)
	{
		LogLevel level = _routingFailures.Classify(exception);
		if (_logger.IsEnabled(level))
		{
			_logger.RoutingFailed(level, exception, SocketAddresses.ToEndPoint(address));
		}
	}

	/// <summary>
	/// Ends what waits for datagrams once the socket fails.
	/// The connections, handshakes in progress included, then throw an IOException, and AcceptAsync throws the socket's exception.
	/// </summary>
	private void Stop(Exception error)
	{
		ForgetAll(new IOException("The DtlsListener stopped receiving.", error));
		_accepted.Writer.TryComplete(error);
	}

	/// <summary>
	/// Routes by connection ID, then by address, and verifies the cookie before creating or replacing an association.
	/// </summary>
	//= 6347-4.1.1-C1 6347-4.2.1-14 6347-4.2.8-1 6347-4.2.8-2 6347-4.2.8-3 9146-3-5 9147-5.1-6 9147-5.11-1 9147-5.11-2 9147-5.11-3 9846-6.1-9
	private void Route(ReadOnlySpan<byte> datagram, SocketAddress address, byte[] response)
	{
		ClientPath? path = FindByConnectionId(datagram);
		ClientPath? replaced = null;
		if (path is null && FindByAddress(address) is { } atAddress)
		{
			path = atAddress;
			if (ClientHelloVerifier.TryReadFragment(datagram, out ReadOnlySpan<byte> random, out bool fragmented))
			{
				if (StartsOver(random, fragmented, address, path))
				{
					// The client lost its state and starts over from the same address.
					// The old association stays until a cookie shows the client reachable there (RFC 9147, Section 5.11).
					replaced = path;
					path = null;
				}
				else if (IsCandidate(random, fragmented, path))
				{
					if (CompletesAnotherClientHello(datagram, address, path) is not { } whole)
					{
						return;
					}

					// The candidate completed a ClientHello that starts over, which goes through the cookie exchange.
					replaced = path;
					path = null;
					datagram = whole;
				}
			}
		}

		if (path is not null)
		{
			path.Post(datagram, address);
			return;
		}

		// A server that stopped accepting answers no ClientHello, so the client tries another server, and an association whose client seems to start over stays.
		if (_acceptingStopped)
		{
			if (_logger.IsEnabled(LogLevel.Debug))
			{
				_logger.DatagramDroppedWhileNotAccepting(SocketAddresses.ToEndPoint(address));
			}

			return;
		}

		if (Verify(datagram, address, response, out int written, out bool throttled) is not { } status)
		{
			return;
		}

		if (status is DtlsClientHelloStatus.Invalid && _helloFragments.TryAssemble(datagram, address, out byte[]? assembled))
		{
			datagram = assembled;
			if (Verify(datagram, address, response, out written, out throttled) is not { } whole)
			{
				return;
			}

			status = whole;
		}

		// Debug level, as unverified sources can trigger these events as fast as the network carries datagrams.
		switch (status)
		{
			case DtlsClientHelloStatus.CookieRequested or DtlsClientHelloStatus.Rejected:
				if (_logger.IsEnabled(LogLevel.Debug))
				{
					_logger.ClientHelloAnswered(SocketAddresses.ToEndPoint(address), status);
				}

				SendTo(response.AsSpan(0, written), address);
				break;
			case DtlsClientHelloStatus.Accepted:
				StartConnection(datagram, address, replaced);
				break;
			case DtlsClientHelloStatus.Invalid when throttled:
				// No answer: the client resends the ClientHello when its retransmission timer fires.
				if (_logger.IsEnabled(LogLevel.Debug))
				{
					_logger.EncryptedClientHelloDecryptionLimited(SocketAddresses.ToEndPoint(address));
				}

				break;
			case DtlsClientHelloStatus.Invalid:
				// Fragments that the assembler holds wait there, so they are not logged as discarded.
				if (_logger.IsEnabled(LogLevel.Debug) && !_helloFragments.Contains(address))
				{
					_logger.DatagramDiscarded(datagram.Length, SocketAddresses.ToEndPoint(address));
				}

				break;
		}
	}

	private ClientPath? FindByConnectionId(ReadOnlySpan<byte> datagram)
	{
		int length = _options.ConnectionIdLength;
		if (length is 0 || !DtlsEngine.TryGetConnectionId(datagram, length, out ReadOnlySpan<byte> connectionId))
		{
			return null;
		}

		UInt128 key = ToKey(connectionId);
		lock (_lock)
		{
			return _byConnectionId.GetValueOrDefault(key);
		}
	}

	private ClientPath? FindByAddress(SocketAddress address)
	{
		lock (_lock)
		{
			return _byAddress.GetValueOrDefault(address);
		}
	}

	/// <summary>
	/// Verifies the datagram's cookie or builds a stateless response.
	/// Returns null when both the listener and configuration are disposed.
	/// </summary>
	/// <remarks>
	/// A disposed configuration is a routing failure while the listener is active.
	/// Verification propagates component exceptions, including disposal of the application's ECH decryption limiter.
	/// </remarks>
	private DtlsClientHelloStatus? Verify(ReadOnlySpan<byte> datagram, SocketAddress address, Span<byte> response, out int written, out bool throttled)
	{
		DtlsClientHelloStatus? status = _context.TryVerifyClientHello(datagram, address, response, out written, _echDecryptionLimiter, out throttled);
		return status is null && !_disposed ? throw new ObjectDisposedException(typeof(DtlsConfiguration).FullName) : status;
	}

	/// <summary>
	/// Whether a fragment of an unprotected ClientHello, with <paramref name="random" /> when it carries one, starts or continues a ClientHello with another random than the one its connection began with.
	/// </summary>
	//= 9147-5.11-1
	private bool StartsOver(ReadOnlySpan<byte> random, bool partial, SocketAddress address, ClientPath path)
	{
		// The later fragments of such a ClientHello carry no random; they follow the first one into reassembly.
		return random.IsEmpty ? partial && _helloFragments.Contains(address) : !random.SequenceEqual(path.ClientRandom);
	}

	/// <summary>
	/// Whether a ClientHello fragment without a random, from the address of a connection whose handshake completed, may belong to a ClientHello that starts over.
	/// </summary>
	/// <remarks>
	/// Such a connection has no use for a ClientHello fragment, which only repeats one of its own.
	/// A DTLS 1.2 session would answer it with its last flight, whose ChangeCipherSpec a client starting over would take for its new server's, so a candidate goes to reassembly alone.
	/// A connection whose handshake goes on takes such fragments itself, as a repeat of its ClientHello may need an answer.
	/// </remarks>
	private static bool IsCandidate(ReadOnlySpan<byte> random, bool partial, ClientPath path)
	{
		return random.IsEmpty && partial && path.IsEstablished;
	}

	/// <summary>
	/// Takes a candidate (<see cref="IsCandidate" />) into reassembly.
	/// Returns the whole ClientHello once its fragments came and its random is not the one the connection began with; null otherwise.
	/// The assembled random distinguishes a restart from a retransmission even when the first fragment was too short to carry it.
	/// </summary>
	/// <remarks>The candidates take the entries of the reassembly, within its bounds of count, size and age, and give way to a ClientHello that starts over.</remarks>
	//= 9147-5.11-1
	private byte[]? CompletesAnotherClientHello(ReadOnlySpan<byte> datagram, SocketAddress address, ClientPath path)
	{
		if (_acceptingStopped || _helloFragments.Add(datagram, address, candidate: true) is not { } whole)
		{
			return null;
		}

		return ClientHelloVerifier.TryReadFragment(whole, out ReadOnlySpan<byte> wholeRandom, out _) && !wholeRandom.IsEmpty && !wholeRandom.SequenceEqual(path.ClientRandom) ? whole : null;
	}

	/// <summary>
	/// Starts a connection for an accepted ClientHello in a MaxPendingHandshakes slot, held until the connection enters the backlog or its handshake fails (<see cref="HandshakeAsync" />).
	/// It replaces <paramref name="replaced" />, the connection of a client that started over from the address, when that is still there (<see cref="ClientPath.TryReplace" />).
	/// </summary>
	/// <remarks>
	/// Whatever stops the start, the slot goes back, the new path leaves the tables, and a created transport is released in the background, sending nothing, as its handshake never started.
	/// Kept routes would send the client's repeated ClientHello to a connection that reads nothing, and each kept slot would turn one more client away.
	/// </remarks>
	private void StartConnection(ReadOnlySpan<byte> datagram, SocketAddress address, ClientPath? replaced)
	{
		if (!TryTakeHandshakeSlot(address))
		{
			return;
		}

		ClientPath? path = null;
		DtlsTransport? transport = null;
		bool started = false;
		try
		{
			if (_logger.IsEnabled(LogLevel.Debug))
			{
				_logger.ClientHelloAccepted(SocketAddresses.ToEndPoint(address));
			}

			// The old association ends only now that the cookie shows the client reachable, and only while it is still at the address (RFC 9147, Section 5.11).
			// One that moved since keeps its routes, and the ClientHello gets a connection of its own.
			//= 9147-5.11-2 9147-5.11-3
			_ = replaced?.TryReplace(address);

			_ = ClientHelloVerifier.TryReadFragment(datagram, out ReadOnlySpan<byte> random, out _);
			path = new ClientPath(this, SocketAddresses.Clone(address), random.ToArray());
			transport = CreateTransport(path);
			if (transport is null)
			{
				return;
			}

			path.Post(datagram, path.Peer);
			started = TryStartHandshake();
			if (started)
			{
				_ = HandshakeAsync(transport, path);
			}
		}
		finally
		{
			if (!started)
			{
				path?.Forget();
				if (transport is not null)
				{
					_ = transport.DisposeAsync().AsTask();
				}

				EndHandshake(started: false);
			}
		}
	}

	/// <summary>
	/// Routes <paramref name="path" /> by its address and, with a ConnectionIdLength, by a connection ID of its own, and creates its transport.
	/// Null when the connection cannot start: another connection holds the address, DisposeAsync began, the generator failed, or the application disposed the configuration as the listener ends.
	/// </summary>
	//= 9147-9-11
	private DtlsTransport? CreateTransport(ClientPath path)
	{
		if (!path.TryRoute())
		{
			return null;
		}

		ReadOnlyMemory<byte> connectionId = ReadOnlyMemory<byte>.Empty;
		if (_options.ConnectionIdLength is not 0)
		{
			byte[] id = new byte[_options.ConnectionIdLength];
			try
			{
				// A generator that gives none leaves the connection without a connection ID, served by address.
				connectionId = path.AddConnectionId(id) ? id : ReadOnlyMemory<byte>.Empty;
			}
			catch (Exception exception)
			{
				// A connection ID that the router would not take is worse than none; the client tries again.
				_logger.ConnectionIdGeneratorFailed(exception, LocalEndPoint, SocketAddresses.ToEndPoint(path.Peer), "the handshake was dropped");
				return null;
			}
		}

		try
		{
			// The spares that the session hands out come from the path too, so every connection ID routes to it (RFC 9147, Section 9).
			DtlsEngineOptions options = _options.EngineOptions.WithPeer(connectionId, path.Peer).WithConnectionIdGenerator(connectionId.IsEmpty ? null : path.TryAddConnectionId);
			return new DtlsTransport(path, _context, options);
		}
		catch (ObjectDisposedException) when (_disposed && _context.IsDisposed)
		{
			// The application disposes the configuration as the listener ends.
			// Disposal while the listener runs is logged as a routing failure, as is anything else that creating the transport throws.
			return null;
		}
	}

	private void SendTo(ReadOnlySpan<byte> datagram, SocketAddress address)
	{
		try
		{
			Socket.SendTo(datagram, SocketFlags.None, address);
		}
		catch (Exception exception) when (exception is SocketException or ObjectDisposedException)
		{
			// Datagrams may be lost; the peer retransmits.
		}
	}

	/// <summary>Fills a connection ID with the application's generator, or at random without one; false when the generator gives none.</summary>
	private bool GenerateConnectionId(Span<byte> connectionId)
	{
		if (_options.ConnectionIdGenerator is { } generate)
		{
			return generate(connectionId);
		}

		RandomNumberGenerator.Fill(connectionId);
		return true;
	}

	private static UInt128 ToKey(ReadOnlySpan<byte> connectionId)
	{
		// localsinit zeroes the padding, so equal IDs give equal keys.
		Span<byte> padded = stackalloc byte[MaxConnectionIdLength];
		connectionId.CopyTo(padded);
		return BinaryPrimitives.ReadUInt128BigEndian(padded);
	}
}
