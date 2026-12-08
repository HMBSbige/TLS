using Microsoft.Extensions.Logging;
using System.Net;

namespace Tls.Engine;

/// <summary>Calls to a server's <see cref="ITlsSessionStore" />, bounded in time so that a store that is down holds up no handshake.</summary>
/// <remarks>
/// <para>
/// Each call runs on the thread pool with its own token (<see cref="ApplicationCall" />), so the timeout also covers a store that blocks before returning its task.
/// The timer ends the wait directly rather than by canceling the call's token, whose handlers run on the canceling thread and could block the timer.
/// A call that times out is abandoned: its token is canceled in the background, its exceptions are observed, and its result is dropped.
/// </para>
/// <para>
/// <see cref="WaitAsync" /> makes and stops its timer in its own flow.
/// Task.WaitAsync would stop it in a timer callback or on the store's completing thread, where an exception from the application's clock would crash the process or surface in store code.
/// A timeout is reported as a result, not an exception, so a TimeoutException from the clock is not mistaken for the store being slow.
/// </para>
/// </remarks>
internal static class SessionStoreCalls
{
	/// <summary>A copy of the stored record, or null when the store has none, fails or times out; the handshake then goes on in full.</summary>
	public static async ValueTask<ReadOnlyMemory<byte>?> LookUpAsync(ITlsSessionStore store, ReadOnlyMemory<byte> key, TimeSpan timeout, TimeProvider time, ILogger logger, EndPoint? peer, CancellationToken cancellationToken)
	{
		ApplicationCall call = ApplicationCall.Start(token => GetCopyAsync(store, key, token), out Task<byte[]?> lookup);
		bool ended;
		try
		{
			// call.Ended never faults, so what this throws, the caller's cancellation or the clock's exception, is no store failure.
			ended = await WaitAsync(call.Ended, timeout, time, cancellationToken).ConfigureAwait(false);
		}
		catch (Exception)
		{
			call.Abandon();
			throw;
		}

		if (!ended)
		{
			call.Abandon();
			logger.SessionStoreLookupTimedOut(peer, timeout);
			return null;
		}

		byte[]? record;
		try
		{
			record = lookup.GetAwaiter().GetResult();
		}
		catch (Exception exception)
		{
			call.Abandon();
			logger.SessionStoreLookupFailed(exception, peer);
			return null;
		}

		call.Complete();
		// A null array would convert to an empty memory, not to null.
		return record is null ? null : (ReadOnlyMemory<byte>?)record;
	}

	/// <summary>Copies the record inside the call, since reading the store's memory may run store code (a MemoryManager) and must stay within the timeout.</summary>
	/// <remarks>
	/// The record is sealed by the resumption keys, so the copy holds no secret.
	/// A lookup that the caller gave up stops the wait, so that a store task that never ends keeps neither this call, the store and the key, nor its token, and a record that comes later, also from a store that blocked before it returned its task, is not read; its late exception is observed.
	/// Internal for tests.
	/// </remarks>
	internal static async ValueTask<byte[]?> GetCopyAsync(ITlsSessionStore store, ReadOnlyMemory<byte> key, CancellationToken cancellationToken)
	{
		ValueTask<ReadOnlyMemory<byte>?> lookup = store.GetAsync(key, cancellationToken);
		ReadOnlyMemory<byte>? record = lookup.IsCompleted ? lookup.GetAwaiter().GetResult() : await ApplicationCall.WaitAsync(lookup.AsTask(), cancellationToken).ConfigureAwait(false);
		cancellationToken.ThrowIfCancellationRequested();
		return record is { IsEmpty: false } copied ? copied.ToArray() : null;
	}

	/// <summary>
	/// Starts the engine's pending store writes after <paramref name="previous" />: creations after a full handshake, and invalidations after a fatal alert (RFC 5246, Section 7.2).
	/// The caller holds the engine's lock.
	/// </summary>
	//= 5246-7.2-1
	public static Task StartWrites(TlsEngineBase engine, Task previous, ILogger logger)
	{
		List<TlsSessionStoreRequest>? requests = null;
		while (engine.TryTakeSessionStoreRequest(out TlsSessionStoreRequest? request))
		{
			(requests ??= []).Add(request);
		}

		if (requests is null || engine.Core.SessionStore is not { } store)
		{
			return previous;
		}

		return RunWrites(previous, store, requests, engine.Core.SessionStoreTimeout, engine.Core.TimeProvider, logger, engine.Core.PeerEndPoint);
	}

	/// <summary>Runs the writes on the thread pool, so store code never runs under the lock.</summary>
	/// <remarks>Separate so that <see cref="StartWrites" />, which usually has nothing to write, allocates no closure.</remarks>
	private static Task RunWrites(Task previous, ITlsSessionStore store, List<TlsSessionStoreRequest> requests, TimeSpan timeout, TimeProvider time, ILogger logger, EndPoint? peer)
	{
		return Task.Run(() => WriteAsync(previous, store, requests, timeout, time, logger, peer), CancellationToken.None);
	}

	/// <summary>
	/// Runs the writes in order, each attempt bounded by <paramref name="timeout" />; a failed invalidation gets two retries.
	/// Transport disposal waits for this, so the attempts bound how long a blocking store delays it.
	/// Never throws; the last failed attempt of a write is logged.
	/// Internal for tests.
	/// </summary>
	internal static async Task WriteAsync(Task previous, ITlsSessionStore store, List<TlsSessionStoreRequest> requests, TimeSpan timeout, TimeProvider time, ILogger logger, EndPoint? peer)
	{
		await previous.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
		foreach (TlsSessionStoreRequest request in requests)
		{
			int attempts = request.Operation is TlsSessionStoreOperation.Invalidate ? 3 : 1;
			for (int attempt = 1; ; ++attempt)
			{
				ApplicationCall call = ApplicationCall.Start(token => request.ExecuteAsync(store, token), out Task write);
				Exception failure;
				try
				{
					if (await WaitAsync(write, timeout, time, CancellationToken.None).ConfigureAwait(false))
					{
						call.Complete();
						break;
					}

					failure = new TimeoutException($"The session store did not complete the call within {timeout}.");
				}
				catch (Exception exception)
				{
					failure = exception;
				}

				call.Abandon();
				if (attempt < attempts)
				{
					continue;
				}

				logger.SessionStoreWriteFailed(request.Operation is TlsSessionStoreOperation.Invalidate ? LogLevel.Error : LogLevel.Warning, failure, request.Operation, peer);
				break;
			}
		}
	}

	/// <summary>
	/// Waits for the call or the application timer, propagating clock exceptions on the waiting flow.
	/// The timer callback only completes the timeout task.
	/// </summary>
	/// <returns>False when the timeout passed.</returns>
	/// <exception cref="Exception">What <paramref name="call" /> threw.</exception>
	private static async Task<bool> WaitAsync(Task call, TimeSpan timeout, TimeProvider time, CancellationToken cancellationToken)
	{
		TaskCompletionSource expired = new(TaskCreationOptions.RunContinuationsAsynchronously);
		using ITimer timer = Timers.Create(time, static state => ((TaskCompletionSource)state!).TrySetResult(), expired, Timers.DueTime(timeout), Timeout.InfiniteTimeSpan);
		if (await Task.WhenAny(call, expired.Task).WaitAsync(cancellationToken).ConfigureAwait(false) != call)
		{
			return false;
		}

		await call.ConfigureAwait(false);
		return true;
	}
}
