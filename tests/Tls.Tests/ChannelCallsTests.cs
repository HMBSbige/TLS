using System.Threading.Channels;
using Tls.Engine;

namespace Tls.Tests;

public class ChannelCallsTests
{
	/// <summary>
	/// The calls that a test makes while another thread cancels their tokens.
	/// On .NET 10 some are canceled between the channel's check of its token and its registration of it, where a channel loses track of the call.
	/// </summary>
	private const int Calls = 10_000;

	/// <summary>The most that each thread spins before its part of a call, so that the cancellations fall all over the start of the calls.</summary>
	private const int Spread = 64;

	[Test]
	public async Task ReadWhoseTokenIsCanceledAsItStarts_LeavesTheItemWrittenAfterItToTheNextRead()
	{
		// The bounded channel models a listener backlog read with the application's token.
		Channel<int> channel = Channel.CreateBounded<int>(new BoundedChannelOptions(1) { FullMode = BoundedChannelFullMode.Wait });
		using Canceler canceler = new(nameof(ChannelCalls.ReadAsync));
		Random random = new(1);
		int canceled = 0;
		int? lost = null;
		for (int call = 0; call < Calls && lost is null; ++call)
		{
			using CancellationTokenSource source = new();
			canceler.Cancel(source, random.Next(Spread), call);
			Thread.SpinWait(random.Next(Spread));
			ValueTask<int> read = ChannelCalls.ReadAsync(channel.Reader, source.Token);
			canceler.WaitUntilCanceled();
			// Once cancellation completes, the next reader must receive the item.
			_ = channel.Writer.TryWrite(call);
			if (!channel.Reader.TryRead(out _))
			{
				lost = call;
			}

			try
			{
				_ = await read;
			}
			catch (OperationCanceledException)
			{
				++canceled;
			}
		}

		await Assert.That(canceler.Failure).IsNull();
		await Assert.That(lost).IsNull();
		await Assert.That(canceled).IsEqualTo(Calls);
	}

	[Test]
	public async Task WriteWhoseTokenIsCanceledAsItStarts_PutsNothingOfItsItemInTheChannel()
	{
		// The bounded channel models the backlog through which DtlsListener hands connections to AcceptAsync, whose writes waiting for room disposing cancels.
		Channel<int> channel = Channel.CreateBounded<int>(new BoundedChannelOptions(1) { FullMode = BoundedChannelFullMode.Wait });
		using Canceler canceler = new(nameof(ChannelCalls.WriteAsync));
		Random random = new(1);
		int canceled = 0;
		int? delivered = null;
		for (int call = 0; call < Calls && delivered is null; ++call)
		{
			// Filling the channel forces the next write to wait.
			_ = channel.Writer.TryWrite(-1);
			using CancellationTokenSource source = new();
			canceler.Cancel(source, random.Next(Spread), call);
			Thread.SpinWait(random.Next(Spread));
			ValueTask write = ChannelCalls.WriteAsync(channel.Writer, call, source.Token);
			canceler.WaitUntilCanceled();
			// Taking the item that filled the channel makes room, which goes to a write still waiting for it and to none that was canceled.
			_ = channel.Reader.TryRead(out _);
			if (channel.Reader.TryRead(out _))
			{
				delivered = call;
			}

			try
			{
				await write;
			}
			catch (OperationCanceledException)
			{
				++canceled;
			}
		}

		await Assert.That(canceler.Failure).IsNull();
		await Assert.That(delivered).IsNull();
		await Assert.That(canceled).IsEqualTo(Calls);
	}

	[Test]
	public async Task ReadCanceledWhileItWaits_ThrowsTheCancellationOfItsToken_AndLeavesTheNextItemToTheNextRead(CancellationToken cancellationToken)
	{
		Channel<int> channel = Channel.CreateBounded<int>(1);
		using CancellationTokenSource source = new();
		ValueTask<int> read = ChannelCalls.ReadAsync(channel.Reader, source.Token);

		await source.CancelAsync();

		// As a read of the channel with the token throws, which AcceptAsync throws as it is.
		OperationCanceledException? cancellation = await Assert.That(async () => await read).Throws<OperationCanceledException>();
		await Assert.That(cancellation?.CancellationToken).IsEqualTo(source.Token);
		await Assert.That(channel.Writer.TryWrite(1)).IsTrue();
		await Assert.That(await ChannelCalls.ReadAsync(channel.Reader, cancellationToken)).IsEqualTo(1);
	}
}
