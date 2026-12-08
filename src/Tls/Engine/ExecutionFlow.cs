namespace Tls.Engine;

/// <summary>Registers the library's own callbacks, such as its timers and the continuations on an application's tasks, without capturing an ExecutionContext.</summary>
/// <remarks>
/// A captured ExecutionContext retains its AsyncLocal values as long as what holds the callback, such as a timer, or an application's task that never ends.
/// It may outlive the request, logging scope or Activity that registered the callback, and keep what their values reach, such as a transport that was given up.
/// </remarks>
internal static class ExecutionFlow
{
	/// <summary>Runs <paramref name="register" /> on <paramref name="state" /> with the flow of the ExecutionContext suppressed.</summary>
	public static TResult Suppressed<TState, TResult>(Func<TState, TResult> register, TState state)
	{
		if (ExecutionContext.IsFlowSuppressed())
		{
			return register(state);
		}

		using (ExecutionContext.SuppressFlow())
		{
			return register(state);
		}
	}
}
