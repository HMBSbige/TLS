using Tls.Connections;

namespace Tls.Tests;

/// <summary>
/// A <see cref="StepGate" /> rejects reentry, defers cancellation and timer changes until the step ends, and dispatches completions and wake-ups after releasing the lock.
/// Wake-ups run on the releasing thread unless another gate encloses the step, while completion continuations are dispatched asynchronously.
/// </summary>
[RunsTls]
public class StepGateTests
{
	/// <summary>How long a test waits for what it expects to happen at once.</summary>
	private static readonly TimeSpan Patience = TimeSpan.FromSeconds(10);

	[Test]
	public async Task Enter_WithinAStepOfTheSameGate_IsRefused_WhileAStepOfAnotherNests()
	{
		StepGate gate = new();
		StepGate other = new();
		(Exception? reentered, Exception? throwIfCurrent, bool nested, Exception? reenteredThroughNested, Exception? throwIfCurrentThroughNested, bool inStep) = Run(gate, other);
		bool inStepAfter = StepGate.InAnyStep;

		await Assert.That(reentered).IsTypeOf<InvalidOperationException>();
		await Assert.That(throwIfCurrent).IsTypeOf<InvalidOperationException>();
		await Assert.That(nested).IsTrue();
		await Assert.That(reenteredThroughNested).IsTypeOf<InvalidOperationException>();
		await Assert.That(throwIfCurrentThroughNested).IsTypeOf<InvalidOperationException>();
		await Assert.That(inStep).IsTrue();
		await Assert.That(inStepAfter).IsFalse();

		static (Exception?, Exception?, bool, Exception?, Exception?, bool) Run(StepGate gate, StepGate other)
		{
			Step step = gate.Enter();
			Exception? reentered = ProtocolTransports.Capture(() => gate.Enter().Dispose());
			Exception? throwIfCurrent = ProtocolTransports.Capture(gate.ThrowIfCurrent);
			Step inner = other.Enter();
			bool nested = other.IsCurrent && !gate.IsCurrent && gate.IsHeld;
			// As code that the inner step runs would call back into the outer gate's connection.
			Exception? reenteredThroughNested = ProtocolTransports.Capture(() => gate.Enter().Dispose());
			Exception? throwIfCurrentThroughNested = ProtocolTransports.Capture(gate.ThrowIfCurrent);
			inner.Dispose();
			bool inStep = gate.IsCurrent && StepGate.InAnyStep;
			step.Dispose();
			return (reentered, throwIfCurrent, nested, reenteredThroughNested, throwIfCurrentThroughNested, inStep);
		}
	}

	[Test]
	public async Task CancellationWithinAStepOfItsGate_RunsAtTheEndOfThatStep_StillWithinIt()
	{
		Owner owner = new();
		using CancellationTokenSource caller = new();
		(bool canceledMidStep, int canceledByItsEnd) = Run(owner, caller);
		Exception? error = await ProtocolTransports.CaptureAsync(owner.Operation.Task.AsTask().WaitAsync(Patience));

		await Assert.That(canceledMidStep).IsFalse();
		await Assert.That(canceledByItsEnd).IsEqualTo(1);
		await Assert.That(owner.CanceledWithinAStep).IsTrue();
		await Assert.That(error is OperationCanceledException { CancellationToken: var token } && token == caller.Token).IsTrue();

		static (bool, int) Run(Owner owner, CancellationTokenSource caller)
		{
			Step step = owner.Park(caller.Token);
			// Cancel invokes its callback synchronously inside the step.
			caller.Cancel();
			bool canceledMidStep = owner.Canceled is not 0;
			step.Dispose();
			return (canceledMidStep, owner.Canceled);
		}
	}

	[Test]
	public async Task TimerThatFiresWithinAStepOfItsGate_CancelsAtTheEndOfThatStep()
	{
		Owner owner = new();
		ManualTimeProvider time = new();
		using CancellationTokenSource deadline = new(TimeSpan.FromSeconds(1), time);
		(bool canceledMidStep, int canceledByItsEnd) = Run(owner, deadline.Token, time);
		Exception? error = await ProtocolTransports.CaptureAsync(owner.Operation.Task.AsTask().WaitAsync(Patience));

		await Assert.That(canceledMidStep).IsFalse();
		await Assert.That(canceledByItsEnd).IsEqualTo(1);
		await Assert.That(error).IsAssignableTo<OperationCanceledException>();

		static (bool, int) Run(Owner owner, CancellationToken token, ManualTimeProvider time)
		{
			Step step = owner.Park(token);
			// Advancing the clock fires the timer on this thread.
			time.Advance(TimeSpan.FromSeconds(2));
			bool canceledMidStep = owner.Canceled is not 0;
			step.Dispose();
			return (canceledMidStep, owner.Canceled);
		}
	}

	[Test]
	public async Task CancellationWithinAStepOfAnotherGate_RunsOnTheThreadPool_RatherThanTakeItsGateThere()
	{
		Owner owner = new();
		StepGate other = new();
		using CancellationTokenSource caller = new();
		owner.Park(caller.Token).Dispose();
		int stepThread = RunOnThreadOfItsOwn(() =>
		{
			Step step = other.Enter();
			caller.Cancel();
			step.Dispose();
		});
		Exception? error = await ProtocolTransports.CaptureAsync(owner.Operation.Task.AsTask().WaitAsync(Patience));

		await Assert.That(error).IsAssignableTo<OperationCanceledException>();
		await Assert.That(owner.CancelThread).IsNotEqualTo(stepThread);
		await Assert.That(owner.CanceledWithinAStep).IsTrue();
	}

	[Test]
	[Arguments(false)]
	[Arguments(true)]
	public async Task Completion_RunsItsContinuationOffTheCompletingThread_WhetherOrNotAnotherStepEnclosesIt(bool nested)
	{
		Owner owner = new();
		StepGate other = new();
		owner.Park(CancellationToken.None).Dispose();
		Task<(int Thread, int Order)> continuation = ContinueAsync(owner.Operation.Task);
		int completingThread = RunOnThreadOfItsOwn(() =>
		{
			Step outer = nested ? other.Enter() : default;
			Step step = owner.Gate.Enter();
			owner.Operation.Complete(step, 42);
			step.Dispose();
			if (nested)
			{
				outer.Dispose();
			}
		});
		(int continuationThread, _) = await continuation.WaitAsync(Patience);

		// The completing thread may be a pump's, which a continuation that blocks there, as on the next read, would hold forever.
		await Assert.That(continuationThread).IsNotEqualTo(completingThread);
	}

	[Test]
	[Arguments(false)]
	[Arguments(true)]
	public async Task WakeUp_RunsTheWaitingPumpOnceTheLockIsReleased_BeforeTheCompletionsOfItsStep_AndOnTheThreadPoolWhenAnotherStepEnclosesIt(bool nested)
	{
		Owner owner = new();
		StepGate other = new();
		AsyncSignal signal = new();
		owner.Park(CancellationToken.None).Dispose();
		int sequence = 0;
		Task<(int Thread, int Order)> completion = ContinueAsync(owner.Operation.Task, () => Interlocked.Increment(ref sequence));
		Task<(int Thread, int Order, bool GateFree)> pump = PumpAsync(signal, owner.Gate, () => Interlocked.Increment(ref sequence));
		int wakingThread = RunOnThreadOfItsOwn(() =>
		{
			Step outer = nested ? other.Enter() : default;
			Step step = owner.Gate.Enter();
			step.Wake(signal);
			owner.Operation.Complete(step, 1);
			step.Dispose();
			if (nested)
			{
				outer.Dispose();
			}
		});
		(int pumpThread, int pumpOrder, bool gateFree) = await pump.WaitAsync(Patience);
		(_, int completionOrder) = await completion.WaitAsync(Patience);

		// A pump that waits runs, as for a failure's alert, before the operations that its step completed are notified.
		await Assert.That(pumpThread == wakingThread).IsEqualTo(!nested);
		await Assert.That(gateFree).IsTrue();
		if (!nested)
		{
			await Assert.That(pumpOrder).IsLessThan(completionOrder);
		}
	}

	[Test]
	public async Task Operation_TakesOneCallerAtATime_AndTheTokenOfAnEarlierCallCancelsNoLaterOne()
	{
		Owner owner = new();
		using CancellationTokenSource earlier = new();
		Step step = owner.Park(earlier.Token);
		owner.Operation.Complete(step, 7);
		step.Dispose();
		bool secondRent = owner.Operation.TryRent();
		int result = await owner.Operation.Task;
		owner.Park(CancellationToken.None).Dispose();
		await earlier.CancelAsync();
		bool stillPending = IsPending(owner);

		await Assert.That(secondRent).IsFalse();
		await Assert.That(result).IsEqualTo(7);
		await Assert.That(stillPending).IsTrue();
		await Assert.That(owner.Canceled).IsEqualTo(0);

		static bool IsPending(Owner owner)
		{
			using Step step = owner.Gate.Enter();
			return owner.Operation.IsPending;
		}
	}

	private static async Task<(int Thread, int Order)> ContinueAsync(ValueTask<int> operation, Func<int>? order = null)
	{
		await operation.ConfigureAwait(false);
		return (Environment.CurrentManagedThreadId, order?.Invoke() ?? 0);
	}

	private static async Task<(int Thread, int Order, bool GateFree)> PumpAsync(AsyncSignal signal, StepGate gate, Func<int> order)
	{
		await signal.WaitAsync().ConfigureAwait(false);
		int ordered = order();
		return (Environment.CurrentManagedThreadId, ordered, TryEnter(gate));

		static bool TryEnter(StepGate gate)
		{
			try
			{
				gate.Enter().Dispose();
				return true;
			}
			catch (InvalidOperationException)
			{
				return false;
			}
		}
	}

	/// <summary>Runs <paramref name="action" /> on a dedicated thread and returns its ID, which no thread-pool work shares.</summary>
	private static int RunOnThreadOfItsOwn(Action action)
	{
		int id = 0;
		Exception? failure = null;
		Thread thread = new(() =>
		{
			id = Environment.CurrentManagedThreadId;
			try
			{
				action();
			}
			catch (Exception exception)
			{
				failure = exception;
			}
		});
		thread.Start();
		thread.Join();
		return failure is null ? id : throw new InvalidOperationException("The action failed.", failure);
	}

	/// <summary>The owner of one operation, which fails it with the caller's cancellation and tells where that ran.</summary>
	private sealed class Owner : IOperationOwner
	{
		private int _canceled;

		public Owner()
		{
			Operation = new Operation<int>(this);
		}

		public StepGate Gate { get; } = new();

		public Operation<int> Operation { get; }

		public int Canceled => Volatile.Read(ref _canceled);

		public bool CanceledWithinAStep { get; private set; }

		public int CancelThread { get; private set; }

		/// <summary>Rents the operation and parks it in a step, which the caller ends.</summary>
		public Step Park(CancellationToken token)
		{
			if (!Operation.TryRent())
			{
				throw new InvalidOperationException("The operation is in use.");
			}

			Step step = Gate.Enter();
			Operation.Park(token);
			Operation.RegisterCancellation();
			return step;
		}

		public void Cancel(in Step step, Operation operation)
		{
			CanceledWithinAStep = Gate.IsCurrent;
			CancelThread = Environment.CurrentManagedThreadId;
			Interlocked.Increment(ref _canceled);
			Operation.Fail(step, new OperationCanceledException(operation.Token));
		}
	}
}
