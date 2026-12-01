namespace Tls.Engine;

/// <summary>
/// Marks the thread while an engine call that changes the session runs.
/// Inside such a call, exceptions from application code are wrapped in <see cref="ApplicationFailure" /> so that <see cref="EngineCore.Halt" /> can tell them from the engine's own.
/// </summary>
/// <remarks>
/// The mark is thread-local because an engine runs on its caller's thread.
/// It is cleared while application code runs, so library calls from that code (such as another engine's) throw their normal exceptions, not the wrapper.
/// </remarks>
internal static class EngineCall
{
	[ThreadStatic]
	private static bool _running;

	public static Scope Begin()
	{
		bool outer = _running;
		_running = true;
		return new Scope(outer);
	}

	/// <param name="withinCall">Whether an engine call is running, so exceptions from the code must be wrapped.</param>
	public static Scope EnterApplicationCode(out bool withinCall)
	{
		withinCall = _running;
		_running = false;
		return new Scope(withinCall);
	}

	/// <summary>
	/// Calls application code, wrapping its exceptions inside an engine call or always when <paramref name="wrapsAlways" />.
	/// The result may be a span, since reading application memory can run a MemoryManager.
	/// </summary>
	public static TResult CallApplication<TState, TResult>(TState state, Func<TState, TResult> code, bool wrapsAlways = false) where TResult : allows ref struct
	{
		using Scope application = EnterApplicationCode(out bool withinCall);
		try
		{
			return code(state);
		}
		catch (Exception exception) when (withinCall || wrapsAlways)
		{
			throw new ApplicationFailure(exception);
		}
	}

	/// <summary>Restores the previous mark.</summary>
	public readonly ref struct Scope(bool outer)
	{
		public void Dispose()
		{
			_running = outer;
		}
	}
}
