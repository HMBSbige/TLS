namespace Tls;

/// <summary>
/// Fills <paramref name="connectionId" /> with a new connection ID for the peer to put in records sent here; returns false when there is none to give.
/// The span has the length of <see cref="DtlsEngineOptions.ConnectionId" /> when an engine calls it and of <see cref="DtlsListenerOptions.ConnectionIdLength" /> when a listener does, as all connection IDs of a connection share one length.
/// </summary>
/// <remarks>
/// The engine calls it while building a NewConnectionId (RFC 9147, Section 9), before the peer can use the ID, so a demultiplexer registers the ID here.
/// The ID should be unpredictable and unique among the connections on the same socket.
/// </remarks>
public delegate bool DtlsConnectionIdGenerator(Span<byte> connectionId);
