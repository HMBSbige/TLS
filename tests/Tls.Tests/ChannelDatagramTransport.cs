using System.Threading.Channels;
using Tls.Engine;

namespace Tls.Tests;

internal sealed class ChannelDatagramTransport(ChannelReader<byte[]> reader, ChannelWriter<byte[]> writer) : IDatagramTransport
{
	public static (IDatagramTransport Client, IDatagramTransport Server) CreatePair()
	{
		Channel<byte[]> clientToServer = Channel.CreateUnbounded<byte[]>();
		Channel<byte[]> serverToClient = Channel.CreateUnbounded<byte[]>();
		return
		(
			new ChannelDatagramTransport(serverToClient.Reader, clientToServer.Writer),
			new ChannelDatagramTransport(clientToServer.Reader, serverToClient.Writer)
		);
	}

	public async ValueTask<int> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
	{
		// A transport deadline can race token registration in a .NET 10 channel read.
		byte[] data = await ChannelCalls.ReadAsync(reader, cancellationToken);
		data.CopyTo(buffer);
		return data.Length;
	}

	public async ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken = default)
	{
		await writer.WriteAsync(datagram.ToArray(), cancellationToken);
	}
}
