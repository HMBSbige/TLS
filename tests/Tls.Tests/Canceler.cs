using System.Diagnostics;

namespace Tls.Tests;

/// <summary>A thread that cancels each source it is handed after a spin of its own, so that the cancellation lands as the test thread's call starts.</summary>
/// <remarks>
/// Waits for the thread are bounded, as a cancellation handler of the code under test that deadlocks would otherwise leave the test thread spinning, which the test timeout does not stop.
/// </remarks>
internal sealed class Canceler : IDisposable
{
	/// <summary>A cancellation takes microseconds, and even a loaded machine leaves a thread unscheduled for far less.</summary>
	private static readonly TimeSpan DefaultPatience = TimeSpan.FromSeconds(10);

	private readonly Thread _thread;
	private readonly string _operation;
	private readonly TimeSpan _patience;
	private CancellationTokenSource? _source;
	private int _spin;
	private int _call;
	private volatile bool _canceling;
	private volatile bool _stopped;

	/// <summary>Whether a wait gave up, which already failed the test.</summary>
	private bool _gaveUp;

	/// <param name="operation">The call that the cancellation races, named in timeout messages.</param>
	/// <param name="patience">How long each wait waits; null for ten seconds.</param>
	public Canceler(string operation, TimeSpan? patience = null)
	{
		_operation = operation;
		_patience = patience ?? DefaultPatience;
		_thread = new Thread(Run) { IsBackground = true, Name = nameof(Canceler) };
		_thread.Start();
	}

	/// <summary>
	/// The first exception that a cancellation threw, from a handler on the token or from canceling a source that a failed test disposed, for the test to fail with rather than the process.
	/// </summary>
	public Exception? Failure { get; private set; }

	/// <summary>Cancels <paramref name="source" /> after <paramref name="spin" /> spins, for the test's call numbered <paramref name="call" />.</summary>
	public void Cancel(CancellationTokenSource source, int spin, int call)
	{
		_spin = spin;
		_call = call;
		Volatile.Write(ref _source, source);
	}

	/// <summary>Returns once the cancellation and its handlers ran.</summary>
	/// <exception cref="TimeoutException">Cancellation exceeded the configured wait.</exception>
	public void WaitUntilCanceled()
	{
		long start = Stopwatch.GetTimestamp();
		SpinWait wait = default;
		while (Volatile.Read(ref _source) is not null)
		{
			if (Stopwatch.GetElapsedTime(start) > _patience)
			{
				_gaveUp = true;
				string held = _canceling ? "a handler on the token holds the thread that cancels it" : "the thread that cancels it did not take it up";
				throw new TimeoutException($"The cancellation of call {_call}, which came as {_operation} started, did not end within {_patience.TotalMilliseconds:0} ms: {held}.");
			}

			wait.SpinOnce(sleep1Threshold: -1);
		}
	}

	/// <exception cref="TimeoutException">
	/// The thread did not end, held in a cancellation that no wait gave up on.
	/// A thread that a wait gave up on is left behind as a background thread, as that wait already failed the test.
	/// </exception>
	public void Dispose()
	{
		_stopped = true;
		if (!_thread.Join(_patience) && !_gaveUp)
		{
			throw new TimeoutException($"The thread that cancels did not end within {_patience.TotalMilliseconds:0} ms, held in the cancellation of call {_call}, which came as {_operation} started.");
		}
	}

	private void Run()
	{
		while (!_stopped)
		{
			if (Volatile.Read(ref _source) is { } source)
			{
				Thread.SpinWait(_spin);
				_canceling = true;
				try
				{
					source.Cancel();
				}
				catch (Exception exception)
				{
					// Unhandled on this thread, it would end the process.
					Failure ??= exception;
				}

				_canceling = false;
				Volatile.Write(ref _source, null);
			}
		}
	}
}
