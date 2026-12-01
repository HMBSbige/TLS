namespace Testing;

/// <summary>The settings of every test project, which each compiles in, so that they hold however the tests are run.</summary>
public static class TestRunSettings
{
	/// <summary>
	/// Fails the run for each task that faulted with no one to observe it, as <c>--fail-on-unobserved-task-exceptions</c> does: such an exception is one that the code or its test lost.
	/// The finalizer thread reports it once the task is collected, so the failure names no test; <see cref="UnobservedTaskExceptions" /> names the tests that may have left it.
	/// </summary>
	[Before(HookType.TestDiscovery)]
	public static void FailOnUnobservedTaskExceptions(BeforeTestDiscoveryContext context)
	{
		context.Settings.Execution.FailOnUnobservedTaskExceptions = true;
	}

	/// <summary>
	/// Fails a test that runs for five minutes per attempt as hung, unless the test has its own <c>[Timeout]</c>, rather than leave the run, and the tests that run alone after it, waiting until CI cancels the job.
	/// TUnit allows one second for cancellation before reporting a hung task with task and thread pool diagnostics.
	/// </summary>
	/// <remarks>
	/// The slowest tests pace retransmissions in real time and take longer when other test runs share the processors.
	/// Five minutes leaves them a wide margin on a slower runner and still fails a hang within minutes.
	/// </remarks>
	[Before(HookType.TestDiscovery)]
	public static void FailHangingTests(BeforeTestDiscoveryContext context)
	{
		context.Settings.Timeouts.DefaultTestTimeout = TimeSpan.FromMinutes(5);
	}
}
