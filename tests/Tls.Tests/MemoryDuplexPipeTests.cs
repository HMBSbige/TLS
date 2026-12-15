using System.Buffers;
using System.IO.Pipelines;
using System.Text;

namespace Tls.Tests;

[RunsTls]
[Timeout(10_000)]
public class MemoryDuplexPipeTests
{
	[Test]
	[Arguments(false)]
	[Arguments(true)]
	public async Task Complete_DeliversAlreadyFlushedBytesButNotBlockedOrFailedWrites(bool fails, CancellationToken cancellationToken)
	{
		(MemoryDuplexPipe client, MemoryDuplexPipe server) = MemoryDuplexPipe.CreatePair();
		await using (client)
		await using (server)
		{
			// Split the write so the pump stalls before reading "b" without blocking the client.
			int limit = checked((int)PipeOptions.Default.PauseWriterThreshold);
			client.Output.GetSpan(limit - 1).Slice(0, limit - 1).Clear();
			client.Output.Advance(limit - 1);
			await client.Output.FlushAsync(cancellationToken);
			ReadResult prefix = await server.Input.ReadAsync(cancellationToken);
			server.Input.AdvanceTo(prefix.Buffer.Start);
			client.Output.Write("a"u8);
			await client.Output.FlushAsync(cancellationToken);
			ReadResult full = await server.Input.ReadAtLeastAsync(limit, cancellationToken);

			client.Output.Write("b"u8);
			await client.Output.FlushAsync(cancellationToken);
			client.Output.Write("c"u8);
			IOException? failure = null;
			if (fails)
			{
				client.FailWrites();
				failure = await Assert.That(async () => await client.Output.FlushAsync(cancellationToken)).Throws<IOException>();
			}
			else
			{
				client.HangWrites();
				ValueTask<FlushResult> held = client.Output.FlushAsync(cancellationToken);
				client.Output.CancelPendingFlush();
				await Assert.That((await held).IsCanceled).IsTrue();
			}

			await client.Output.CompleteAsync(failure);
			server.Input.AdvanceTo(full.Buffer.End);
			await AssertRemainingAsync(server.Input, "b", cancellationToken);
		}
	}

	[Test]
	public async Task CancelPendingFlush_OnlyCancelsTheHeldFlushAndLetsARetrySendItsBytesOnce(CancellationToken cancellationToken)
	{
		(MemoryDuplexPipe client, MemoryDuplexPipe server) = MemoryDuplexPipe.CreatePair();
		await using (client)
		await using (server)
		{
			client.HangWrites();
			client.Output.Write("a"u8);
			ValueTask<FlushResult> held = client.Output.FlushAsync(cancellationToken);
			client.Output.CancelPendingFlush();
			FlushResult canceled = await held;
			client.ReleaseWrites();
			FlushResult retried = await client.Output.FlushAsync(cancellationToken);
			await client.Output.CompleteAsync();

			await Assert.That(canceled.IsCanceled).IsTrue();
			await Assert.That(retried.IsCanceled).IsFalse();
			await Assert.That(client.Written).HasSingleItem();
			await AssertRemainingAsync(server.Input, "a", cancellationToken);
		}
	}

	private static async Task AssertRemainingAsync(PipeReader reader, string expected, CancellationToken cancellationToken)
	{
		ReadResult rest = await reader.ReadAtLeastAsync(expected.Length + 1, cancellationToken);
		string received = Encoding.ASCII.GetString(rest.Buffer);
		reader.AdvanceTo(rest.Buffer.End);
		await Assert.That(received).IsEqualTo(expected);
		await Assert.That(rest.IsCompleted).IsTrue();
	}
}
