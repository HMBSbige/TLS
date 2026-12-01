using System.Diagnostics;

namespace Tls.Tests;

public class CancelerTests
{
	private static readonly TimeSpan Patience = TimeSpan.FromMilliseconds(200);

	[Test]
	[Timeout(30_000)]
	public async Task WaitForACancellationThatAHandlerHoldsUp_FailsNamingTheCall_AndDisposingWaitsNoLonger(CancellationToken cancellationToken)
	{
		using ManualResetEventSlim entered = new();
		using ManualResetEventSlim release = new();
		using CancellationTokenSource source = new();
		// A handler that blocks, as a deadlocked one of the code under test does, until the test releases it.
		using CancellationTokenRegistration handler = source.Token.Register(() =>
		{
			entered.Set();
			release.Wait(cancellationToken);
		});
		Canceler canceler = new("WaitToReadAsync", Patience);
		bool held;
		TimeoutException? timeout = null;
		TimeSpan disposing;
		bool stopped = false;
		try
		{
			canceler.Cancel(source, spin: 0, call: 7);
			// The thread is in the handler before the wait starts, so the short patience times the handler rather than the scheduling of the thread, which the wait's message tells apart.
			held = entered.Wait(TimeSpan.FromSeconds(10), cancellationToken);
			try
			{
				canceler.WaitUntilCanceled();
			}
			catch (TimeoutException exception)
			{
				timeout = exception;
			}

			long start = Stopwatch.GetTimestamp();
			canceler.Dispose();
			disposing = Stopwatch.GetElapsedTime(start);
			stopped = true;
		}
		finally
		{
			release.Set();
			if (!stopped)
			{
				StopAfterFailure(canceler);
			}
		}

		// The wait gave up and named the call, and disposing then gave up on the thread within the patience, with no exception of its own to replace the wait's.
		await Assert.That(held).IsTrue();
		await Assert.That(timeout?.Message).IsEqualTo("The cancellation of call 7, which came as WaitToReadAsync started, did not end within 200 ms: a handler on the token holds the thread that cancels it.");
		await Assert.That(disposing).IsLessThan(TimeSpan.FromSeconds(10));
	}

	[Test]
	[Timeout(30_000)]
	public async Task ThreadHeldInACancellationThatNoWaitGaveUpOn_FailsDisposing(CancellationToken cancellationToken)
	{
		using ManualResetEventSlim entered = new();
		using ManualResetEventSlim release = new();
		using CancellationTokenSource source = new();
		using CancellationTokenRegistration handler = source.Token.Register(() =>
		{
			entered.Set();
			release.Wait(cancellationToken);
		});
		Canceler canceler = new("WaitToReadAsync", Patience);
		TimeoutException? timeout = null;
		bool stopped = false;
		try
		{
			// If the test fails before waiting, disposal still needs a timeout.
			canceler.Cancel(source, spin: 0, call: 3);
			entered.Wait(cancellationToken);
			try
			{
				canceler.Dispose();
			}
			catch (TimeoutException exception)
			{
				timeout = exception;
			}

			stopped = true;
		}
		finally
		{
			release.Set();
			if (!stopped)
			{
				StopAfterFailure(canceler);
			}
		}

		await Assert.That(timeout?.Message).IsEqualTo("The thread that cancels did not end within 200 ms, held in the cancellation of call 3, which came as WaitToReadAsync started.");
	}

	/// <summary>
	/// Stops the thread of a test that ended before stopping it itself, once the test has released the handler that holds the thread, which then ends rather than spin for the rest of the run.
	/// </summary>
	private static void StopAfterFailure(Canceler canceler)
	{
		try
		{
			canceler.Dispose();
		}
		catch (TimeoutException)
		{
			// The thread was told to stop and ends once its cancellation returns; what the stop throws would replace what ended the test.
		}
	}
}
