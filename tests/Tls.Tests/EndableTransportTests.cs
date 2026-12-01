using System.Threading.Channels;

namespace Tls.Tests;

/// <summary>
/// A receive that races with the end of <see cref="EndableTransport" /> must discard what the peer sends afterwards, as a network that went away does.
/// Tests that end it under a handshake rely on the handshake never getting the peer's answer.
/// </summary>
public class EndableTransportTests
{
	[Test]
	[Arguments(false)]
	[Arguments(true)]
	public async Task ReceiveUnderWayAsTheTransportEnds_EndsAndLosesWhatThePeerSentAfterwards(bool fails)
	{
		Channel<byte[]> incoming = Channel.CreateUnbounded<byte[]>();
		HeldUpReceives inner = new(incoming.Reader);
		EndableTransport transport = new(inner);
		IOException failure = new("The inner transport failed.");
		// The inner receive is held up after checking its token, as a busy thread pool can hold up a channel read, while the transport ends and the peer then sends.
		// The inner receive then takes what the peer sent.
		inner.HeldUp = () =>
		{
			transport.End(fails ? failure : null);
			_ = incoming.Writer.TryWrite([1, 2, 3]);
		};

		Exception? thrown = null;
		int received = 0;
		try
		{
			received = await transport.ReceiveAsync(new byte[16]);
		}
		catch (IOException exception)
		{
			thrown = exception;
		}

		await Assert.That(inner.Taken).IsEqualTo(1);
		await Assert.That(thrown).IsSameReferenceAs(fails ? failure : null);
		await Assert.That(received).IsEqualTo(fails ? 0 : -1);
	}

	/// <summary>
	/// An inner transport whose receive, once it checked its token, runs <see cref="HeldUp" /> before it takes the datagram that waits, as the read of a channel does when its thread is held up between the two.
	/// </summary>
	private sealed class HeldUpReceives(ChannelReader<byte[]> incoming) : IDatagramTransport
	{
		public Action? HeldUp { get; set; }

		/// <summary>How many datagrams the receives took.</summary>
		public int Taken { get; private set; }

		public ValueTask<int> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
		{
			cancellationToken.ThrowIfCancellationRequested();
			HeldUp?.Invoke();
			if (!incoming.TryRead(out byte[]? datagram))
			{
				throw new InvalidOperationException("No datagram came.");
			}

			++Taken;
			datagram.CopyTo(buffer);
			return ValueTask.FromResult(datagram.Length);
		}

		public ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken = default)
		{
			return ValueTask.CompletedTask;
		}
	}
}
