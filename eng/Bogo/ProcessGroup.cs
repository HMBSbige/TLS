using System.Diagnostics;
using System.Runtime.InteropServices;

namespace Bogo;

/// <summary>A process group that a program leads on Linux and macOS, with the processes that it starts, which disposing ends with SIGKILL.</summary>
/// <remarks>
/// <para>
/// In .NET 11, <see cref="ProcessStartInfo.StartDetached" /> calls setsid before exec, making the child's PID its process group ID.
/// Descendants inherit the group, so kill(-group) reaches them after the leader exits, when they are orphans that no process tree of it lists.
/// Detached processes use /dev/null for unredirected streams and have no controlling terminal, so a terminal's Ctrl+C reaches the program only through the cancellation of this process, which disposes the group.
/// .NET 11 has no API that signals a group: <see cref="ProcessStartInfo.CreateNewProcessGroup" /> is for Windows only, and <see cref="Process.Kill(bool)" /> follows only the descendants that are still children.
/// </para>
/// <para>
/// The group does not reach a process that leaves it for a group or session of its own, which the runner and the shim do not do, and it outlives this process if this process dies before disposing it, whereas a job on Windows does not.
/// </para>
/// </remarks>
internal sealed partial class ProcessGroup : ProcessBoundary
{
	/// <summary>SIGKILL, the same on Linux and macOS.</summary>
	private const int KillSignal = 9;

	/// <summary>The group leader's PID, or zero before Start and after Dispose.</summary>
	private int _id;

	/// <inheritdoc />
	/// <remarks><paramref name="beforeAssignment" /> runs after the group exists.</remarks>
	public override bool Start(Process process, Action? beforeAssignment = null)
	{
		process.StartInfo.StartDetached = true;
		if (!process.Start())
		{
			throw new InvalidOperationException($"{process.StartInfo.FileName} did not start.");
		}

		_id = process.Id;
		beforeAssignment?.Invoke();
		return true;
	}

	public override void Dispose()
	{
		if (_id is not 0)
		{
			// ESRCH, when no process of the group runs any more, is what disposing is for.
			_ = Kill(-_id, KillSignal);
			_id = 0;
		}
	}

	[LibraryImport("libc", EntryPoint = "kill", SetLastError = true)]
	private static partial int Kill(int processOrGroup, int signal);
}
