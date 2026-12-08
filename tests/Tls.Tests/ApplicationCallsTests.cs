using Tls.Engine;

namespace Tls.Tests;

/// <summary>
/// Tests callback failure propagation through <see cref="PausePoints.Pause.Resolve" /> and cancellation through <see cref="PausePoints.Pause.Abandon" />.
/// </summary>
public class ApplicationCallsTests : DtlsTestBase
{
	/// <summary>Ways a callback can report cancellation independently of the caller.</summary>
	public enum OwnCancellation
	{
		/// <summary>Throws an OperationCanceledException after awaiting, which cancels the task with that exception.</summary>
		Thrown,

		/// <summary>Returns ValueTask.FromException with an OperationCanceledException, which faults the task with it.</summary>
		Faulted,

		/// <summary>Returns ValueTask.FromCanceled, a task canceled with no exception, from which each wait makes an exception of its own.</summary>
		CanceledValueTask,

		/// <summary>Returns a task of Task.FromCanceled, canceled with no exception as well.</summary>
		CanceledTask,

		/// <summary>Returns the task of a TaskCompletionSource that TrySetCanceled canceled, with no exception as well.</summary>
		CanceledCompletionSource
	}

	[Test]
	[Arguments(OwnCancellation.Thrown)]
	[Arguments(OwnCancellation.Faulted)]
	[Arguments(OwnCancellation.CanceledValueTask)]
	[Arguments(OwnCancellation.CanceledTask)]
	[Arguments(OwnCancellation.CanceledCompletionSource)]
	public async Task CallThatEndsAsCanceledOfItsOwn_FailsTheEngineWithWhatTheCallEndedWith(OwnCancellation end, CancellationToken cancellationToken)
	{
		using DtlsEngine engine = ClientEngine();
		using CancellationTokenSource own = new();
		await own.CancelAsync();
		OperationCanceledException thrown = new("The callback's own request timed out.", null, own.Token);
		PausePoints.Pause<int> pause = Start(_ => EndAsCanceled(end, thrown, own.Token));
		await pause.Ended.WaitAsync(cancellationToken);

		OperationCanceledException? failure = await Assert.That(() => pause.Resolve(engine)).Throws<OperationCanceledException>();

		// The callback's own cancellation is a callback failure, so the engine retains its exception.
		await Assert.That(engine.Core.Failure).IsSameReferenceAs(failure);
		if (end is OwnCancellation.Thrown or OwnCancellation.Faulted)
		{
			await Assert.That(failure).IsSameReferenceAs(thrown);
		}
	}

	[Test]
	public async Task PauseGivenUpBeforeTheCallEnds_CancelsTheCallsToken_WhichTheCallStillUses_AndFailsNothing(CancellationToken cancellationToken)
	{
		using DtlsEngine engine = ClientEngine();
		TaskCompletionSource<CancellationToken> started = new(TaskCreationOptions.RunContinuationsAsynchronously);
		TaskCompletionSource<int> unanswered = new();
		PausePoints.Pause<int> pause = Start(token =>
		{
			started.TrySetResult(token);
			return new ValueTask<int>(unanswered.Task);
		});
		CancellationToken callToken = await started.Task.WaitAsync(cancellationToken);

		pause.Abandon();
		bool canceled = await WaitForAsync(() => callToken.IsCancellationRequested, cancellationToken);

		// The call goes on with its token, such as to wait on its handle while it ends its own work.
		await Assert.That(canceled).IsTrue();
		await Assert.That(callToken.WaitHandle.WaitOne(0)).IsTrue();
		await Assert.That(engine.Core.IsFaulted).IsFalse();
		unanswered.SetResult(0);
	}

	[Test]
	public async Task CallThatEnds_KeepsItsTokenUsable_WhileTheEngineTakesWhatItReturned(CancellationToken cancellationToken)
	{
		using DtlsEngine engine = ClientEngine();
		CancellationToken callToken = default;
		bool? set = null;
		// The engine takes the result as a key that the application's memory gives, which reads the call's token, such as to tell whether the call was given up.
		PausePoints.Pause<int> pause = PausePoints.Pause<int>.Start(token =>
		{
			callToken = token;
			return ValueTask.FromResult(1);
		}, static (core, exception) => core.FailCallback(exception), (_, _) => set = callToken.WaitHandle.WaitOne(0));
		await pause.Ended.WaitAsync(cancellationToken);

		pause.Resolve(engine);

		await Assert.That(set).IsFalse();
		await Assert.That(engine.Core.IsFaulted).IsFalse();
	}

	private static PausePoints.Pause<int> Start(Func<CancellationToken, ValueTask<int>> callback)
	{
		return PausePoints.Pause<int>.Start(callback, static (core, exception) => core.FailCallback(exception), static (_, _) => { });
	}

	private static ValueTask<int> EndAsCanceled(OwnCancellation end, OperationCanceledException thrown, CancellationToken own)
	{
		return end switch
		{
			OwnCancellation.Thrown => ThrowAfterAwaitingAsync(thrown),
			OwnCancellation.Faulted => ValueTask.FromException<int>(thrown),
			OwnCancellation.CanceledValueTask => ValueTask.FromCanceled<int>(own),
			OwnCancellation.CanceledTask => new ValueTask<int>(Task.FromCanceled<int>(own)),
			OwnCancellation.CanceledCompletionSource => new ValueTask<int>(CanceledSource().Task),
			_ => throw new ArgumentOutOfRangeException(nameof(end), end, null)
		};

		static TaskCompletionSource<int> CanceledSource()
		{
			TaskCompletionSource<int> source = new();
			source.TrySetCanceled();
			return source;
		}
	}

	private static async ValueTask<int> ThrowAfterAwaitingAsync(Exception exception)
	{
		await Task.Yield();
		throw exception;
	}
}
