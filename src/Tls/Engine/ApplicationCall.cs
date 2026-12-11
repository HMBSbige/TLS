using System.Diagnostics.CodeAnalysis;
using System.Runtime.CompilerServices;

namespace Tls.Engine;

/// <summary>
/// An application call the library waits for, such as PskKeyResolver, the certificate validator or a session store lookup.
/// It starts on the thread pool, so a callback that blocks before returning its task holds up neither the connection's timers nor its deadlines.
/// </summary>
/// <remarks>
/// Each call has its own token, linked to no library or caller token, so a deadline, caller cancellation or disposal never runs application handlers on the library's thread.
/// Only <see cref="Abandon" /> cancels the token, never <see cref="Complete" />, so state tied to it, such as a key erased on cancellation, stays intact while the library uses the result.
/// An abandoned call's result is dropped and its exception observed, and a call abandoned before it starts does not start.
/// The source of an abandoned call is never disposed, as the application may still use its token, whose WaitHandle a disposed source no longer gives; it has no timer and no link, so the collector frees all that it holds.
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
	public Task Ended => field ??= ExecutionFlow.Suppressed(static task => task.ContinueWith(static _ => { }, CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default), Task);

	public static ApplicationCall Start<T>(Func<CancellationToken, ValueTask<T>> call, out Task<T> result)
	{
		CancellationTokenSource source = new();
		CancellationToken token = source.Token;
		result = Task.Run(() => token.IsCancellationRequested ? Task.FromCanceled<T>(token) : call(token).AsTask(), CancellationToken.None);
		return new ApplicationCall(source, result);
	}

	public static ApplicationCall Start(Func<CancellationToken, ValueTask> call, out Task result)
	{
		CancellationTokenSource source = new();
		CancellationToken token = source.Token;
		result = Task.Run(() => token.IsCancellationRequested ? Task.FromCanceled(token) : call(token).AsTask(), CancellationToken.None);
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
			_ = ExecutionFlow.Suppressed(static task => task.ContinueWith(static task => task.Exception, CancellationToken.None, TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default), task);
		}
	}

	/// <summary>
	/// Waits for <paramref name="task" />, which an application's code returned, until <paramref name="cancellationToken" /> gives the wait up.
	/// The wait then leaves the task, which keeps nothing of the waiter, and observes its late exception.
	/// </summary>
	public static async Task<T> WaitAsync<T>(Task<T> task, CancellationToken cancellationToken)
	{
		try
		{
			return await task.WaitAsync(cancellationToken).ConfigureAwait(false);
		}
		catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
		{
			Observe(task);
			throw;
		}
	}

	/// <summary>For what follows an application's task that ended later to await first: it goes on from the thread pool.</summary>
	/// <remarks>
	/// The application ends its task on a thread of its choosing, which may hold a lock of the application's or run a step of a connection, where code of the application's, such as a store's memory or the timestamp callback, is not to run next.
	/// Unconditional, as this layer knows no steps, and one more turn of the thread pool is nothing next to a call that ends later.
	/// ForceYielding on the application's own task would not move a continuation that the task's end runs, and Task.Run would take a task and a closure for what the awaiting method does itself.
	/// </remarks>
	public static ConfiguredTaskAwaitable LeaveEndingThread()
	{
		return Task.CompletedTask.ConfigureAwait(ConfigureAwaitOptions.ForceYielding);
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
	/// Cancels the token asynchronously, so application handlers neither throw into nor block the caller, and observes the exceptions of the call and of cancellation.
	/// </summary>
	public void Abandon()
	{
		if (Interlocked.Exchange(ref _ended, 1) is not 0)
		{
			return;
		}

		Observe(Task);
		// Handlers registered without an ExecutionContext of their own run in none of the caller's.
		Observe(ExecutionFlow.Suppressed(static source => source.CancelAsync(), _source));
	}
}
