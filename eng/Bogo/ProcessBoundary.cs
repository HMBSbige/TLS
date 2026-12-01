using System.Diagnostics;

namespace Bogo;

/// <summary>
/// Where a program runs with every process that it starts, so that they end together however the program ends: a <see cref="WindowsJob" /> on Windows, a <see cref="ProcessGroup" /> elsewhere.
/// </summary>
/// <remarks>
/// Once a runner exits, crashes or is canceled, the shims that it left running are no longer descendants that <see cref="Process.Kill(bool)" /> finds, and they hold its output and, on Windows, the shim's executable, so that the next build cannot replace it; disposing the boundary ends them.
/// </remarks>
internal abstract class ProcessBoundary : IDisposable
{
	/// <summary>A boundary for one program, or null when Windows refuses a job, which only loses the cleanup.</summary>
	public static ProcessBoundary? TryCreate()
	{
		return OperatingSystem.IsWindows() ? WindowsJob.TryCreateJob() : new ProcessGroup();
	}

	/// <summary>
	/// Starts the process and attempts boundary assignment before it can launch descendants.
	/// Tests use <paramref name="beforeAssignment" /> to pause startup before Windows job assignment or after Unix process group creation.
	/// </summary>
	/// <returns>Whether the process is in the boundary; one that the system refuses runs outside it, which only loses the cleanup.</returns>
	/// <exception cref="InvalidOperationException">The process did not start.</exception>
	public abstract bool Start(Process process, Action? beforeAssignment = null);

	/// <summary>Ends every process of the boundary that still runs.</summary>
	public abstract void Dispose();
}
