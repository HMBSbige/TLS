namespace Tls;

/// <summary>
/// A transport of whole datagrams, such as a connected UDP socket, that a <see cref="DtlsTransport" /> runs over.
/// DtlsTransport also implements it for application data.
/// </summary>
public interface IDatagramTransport
{
	/// <summary>Returns one complete datagram's length, or -1 when closed.
	/// Datagrams must not be truncated.</summary>
	ValueTask<int> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken = default);

	/// <summary>Sends <paramref name="datagram" /> as one datagram, never split.
	/// The memory is the caller's again once the returned task completes.</summary>
	ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken = default);
}
