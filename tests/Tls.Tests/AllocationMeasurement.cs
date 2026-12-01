using System.Diagnostics;

namespace Tls.Tests;

/// <summary>Noise allowances and checks for bounds on allocated bytes.</summary>
internal static class AllocationMeasurement
{
	/// <summary>
	/// Each collection during a measured run can count the unused end of the thread's allocation context, up to an 8 KiB quantum, as allocated.
	/// Room for two still catches a second copy of a message.
	/// </summary>
	public const long CollectionSlack = 16 * 1024;

	private static readonly TimeSpan Pause = TimeSpan.FromMilliseconds(100);

	/// <summary>The most a quiet process allocates in a <see cref="Pause" />: the delay's own timer takes a few hundred bytes, while the test platform's reports take several KiB.</summary>
	private const long QuietBytes = 1024;

	/// <summary>The longest <see cref="QuietAsync" /> waits; whatever keeps allocating beyond it, such as a loop a timed-out test left behind, is for <see cref="IdleNoteAsync" /> to report.</summary>
	private static readonly TimeSpan QuietPatience = TimeSpan.FromMinutes(1);

	/// <summary>
	/// Waits until the process allocates almost nothing in a <see cref="Pause" />, so that <see cref="GC.GetTotalAllocatedBytes" /> next counts only the measured code.
	/// The test platform can keep reporting the results of parallel tests for tens of seconds after they end.
	/// </summary>
	public static async Task QuietAsync(CancellationToken cancellationToken)
	{
		long started = Stopwatch.GetTimestamp();
		while (Stopwatch.GetElapsedTime(started) < QuietPatience)
		{
			long before = GC.GetTotalAllocatedBytes(precise: true);
			await Task.Delay(Pause, cancellationToken);
			if (GC.GetTotalAllocatedBytes(precise: true) - before < QuietBytes)
			{
				return;
			}
		}
	}

	/// <summary>
	/// The assertion note for a process-wide bound: once <paramref name="allocated" /> reaches <paramref name="bound" />, what the process allocates while the measured code is idle.
	/// That tells the measured code's allocations from those of whatever else runs, as TUnit leaves the loops of timed-out tests running.
	/// </summary>
	public static async Task<string> IdleNoteAsync(long allocated, long bound, CancellationToken cancellationToken)
	{
		if (allocated < bound)
		{
			return "the measured code allocated within the bound";
		}

		long before = GC.GetTotalAllocatedBytes(precise: true);
		await Task.Delay(Pause, cancellationToken);
		long idle = GC.GetTotalAllocatedBytes(precise: true) - before;
		return $"the count is the process's, which allocated {idle} bytes in a pause of {Pause.TotalMilliseconds} ms of the measured code";
	}
}
