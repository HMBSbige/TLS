namespace Tls.Tests;

/// <summary>A read of <see cref="MemoryDuplexStream" /> whose token is already canceled is canceled and takes nothing, as on a NetworkStream, whatever the stream holds.</summary>
public class MemoryDuplexStreamTests
{
	public enum Held
	{
		RestOfAWrite,

		WholeWrite,

		Nothing
	}

	[Test]
	[MatrixDataSource]
	public async Task ReadWithACanceledToken_IsCanceledAndTakesNothing([Matrix] Held held, [Matrix(0, 4)] int length, [Matrix] bool zeroByteReadsWait)
	{
		(MemoryDuplexStream client, MemoryDuplexStream server) = MemoryDuplexStream.CreatePair();
		await using (client)
		await using (server)
		{
			server.ZeroByteReadsWait = zeroByteReadsWait;
			byte[] expected = [];
			if (held is not Held.Nothing)
			{
				await client.WriteAsync(new byte[] { 1, 2, 3, 4, 5, 6 });
				expected = [1, 2, 3, 4, 5, 6];
			}

			if (held is Held.RestOfAWrite)
			{
				await server.ReadExactlyAsync(new byte[2]);
				expected = [3, 4, 5, 6];
			}

			ValueTask<int> read = server.ReadAsync(new byte[length], new CancellationToken(canceled: true));

			await Assert.That(read.IsCanceled).IsTrue();
			await Assert.That(async () => await read).Throws<OperationCanceledException>();
			await client.DisposeAsync();
			byte[] rest = new byte[16];
			int taken = await server.ReadAtLeastAsync(rest, rest.Length, throwOnEndOfStream: false);
			await Assert.That(Convert.ToHexString(rest, 0, taken)).IsEqualTo(Convert.ToHexString(expected));
		}
	}
}
