using System.Diagnostics.CodeAnalysis;

namespace Tls.Engine;

/// <summary>
/// An application call the library waits for, such as PskKeyResolver, the certificate validator or a session store lookup.
/// It starts on the thread pool, so a callback that blocks before returning its task holds up neither the connection's timers nor its deadlines.
/// </summary>
/// <remarks>
/// Each call has its own token, linked to no library or caller token, so a deadline, caller cancellation or disposal never runs application handlers on the library's thread, and releasing the source waits for no handler.
/// Only <see cref="Abandon" /> cancels the token, never <see cref="Complete" />, so state tied to it, such as a key erased on cancellation, stays intact while the library uses the result.
/// An abandoned call's result is dropped and its exception observed.
/// </remarks>
internal sealed class ApplicationCall
{
	private readonly CancellationTokenSource _source;

	private int _ended;

	private ApplicationCall(CancellationTokenSource source, Task task)
	{
		_source = source;
		Task = task;
	}

	/// <summary>The call's outcome; it also faults with what the callback throws before returning its task.</summary>
	public Task Task { get; }

	/// <summary>
	/// Completes when the call ends and never faults or cancels.
	/// Waiters await this, so a wait that throws was ended by something else; the call's own outcome is read from <see cref="Task" />.
	/// </summary>
	/// <remarks>
	/// <para>
	/// Waiting on completion separately distinguishes callback cancellation from cancellation of the wait.
	/// </para>
	/// <para>
	/// The continuation is allocated only for callers that wait on this signal.
	/// </para>
	/// </remarks>
	[field: MaybeNull]
	public Task Ended => field ??= Task.ContinueWith(static _ => { }, CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);

	public static ApplicationCall Start<T>(Func<CancellationToken, ValueTask<T>> call, out Task<T> result)
	{
		CancellationTokenSource source = new();
		CancellationToken token = source.Token;
		result = Task.Run(() => call(token).AsTask(), CancellationToken.None);
		return new ApplicationCall(source, result);
	}

	public static ApplicationCall Start(Func<CancellationToken, ValueTask> call, out Task result)
	{
		CancellationTokenSource source = new();
		CancellationToken token = source.Token;
		result = Task.Run(() => call(token).AsTask(), CancellationToken.None);
		return new ApplicationCall(source, result);
	}

	/// <summary>Observes the exception of a task that nobody awaits any more.</summary>
	public static void Observe(Task task)
	{
		if (task.IsCompleted)
		{
			_ = task.Exception;
		}
		else
		{
			_ = task.ContinueWith(static task => task.Exception, CancellationToken.None, TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
		}
	}

	/// <summary>Ends the call after the library took its result, disposing the source without canceling it.</summary>
	public void Complete()
	{
		if (Interlocked.Exchange(ref _ended, 1) is 0)
		{
			_source.Dispose();
		}
	}

	/// <summary>
	/// Cancels the token asynchronously, so application handlers neither throw into nor block the caller, disposes the source after they ran, and observes the exceptions of the call and of cancellation.
	/// </summary>
	public void Abandon()
	{
		if (Interlocked.Exchange(ref _ended, 1) is not 0)
		{
			return;
		}

		Observe(Task);
		CancellationTokenSource source = _source;
		Task cancellation = source.CancelAsync();
		if (cancellation.IsCompleted)
		{
			_ = cancellation.Exception;
			source.Dispose();
		}
		else
		{
			_ = cancellation.ContinueWith(task =>
			{
				_ = task.Exception;
				source.Dispose();
			}, CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
		}
	}
}
