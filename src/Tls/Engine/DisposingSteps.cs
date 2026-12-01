using System.Runtime.ExceptionServices;

namespace Tls.Engine;

/// <summary>Runs each disposal step even when an earlier one threw, and keeps the first failure for the caller to rethrow.</summary>
/// <remarks>
/// Disposal runs only once, so a skipped step is never retried: a clock that fails to stop a timer must not skip the erasure of a secret after it.
/// </remarks>
internal static class DisposingSteps
{
	/// <summary>Runs <paramref name="step" /> and returns the first failure so far.</summary>
	public static async ValueTask<ExceptionDispatchInfo?> RunAsync(Func<ValueTask> step, ExceptionDispatchInfo? failure)
	{
		try
		{
			await step().ConfigureAwait(false);
		}
		catch (Exception exception)
		{
			failure ??= ExceptionDispatchInfo.Capture(exception);
		}

		return failure;
	}

	/// <inheritdoc cref="RunAsync" />
	public static ExceptionDispatchInfo? Run(Action step, ExceptionDispatchInfo? failure)
	{
		try
		{
			step();
		}
		catch (Exception exception)
		{
			failure ??= ExceptionDispatchInfo.Capture(exception);
		}

		return failure;
	}
}
