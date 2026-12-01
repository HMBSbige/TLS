using System.Runtime.CompilerServices;
using Tls.Engine;

namespace Tls.Tests;

/// <summary>
/// Long-lived cache expiry and key rotation timers must not retain the scheduling request's ExecutionContext or AsyncLocal state.
/// </summary>
[RunsTls]
[RunsDtls]
public class LongLivedTimerTests
{
	[Test]
	public async Task ExpiryTimer_KeepsNothingOfTheAmbientStateOfWhatScheduledIt()
	{
		(ExpiryTimer<object> timer, WeakReference<byte[]> request) = ScheduleWithinARequest();
		using (timer)
		{
			Collect();

			// The first handshake schedules a timer that can outlive its request and must not capture that request's AsyncLocal state.
			await Assert.That(request.TryGetTarget(out _)).IsFalse();
		}
	}

	[Test]
	public async Task RotatingKeys_KeepNothingOfTheAmbientStateOfWhatCreatedThem()
	{
		(RotatingKeys<object> keys, WeakReference<byte[]> request) = CreateWithinARequest();
		using (keys)
		{
			Collect();

			// The keys of a ring or a configuration rotate on a timer that lives as long as they do.
			await Assert.That(request.TryGetTarget(out _)).IsFalse();
		}
	}

	/// <summary>Schedules the timer with request state in an AsyncLocal.</summary>
	/// <remarks>Returning from this method releases the request's stack reference before collection.</remarks>
	[MethodImpl(MethodImplOptions.NoInlining)]
	private static (ExpiryTimer<object> Timer, WeakReference<byte[]> Request) ScheduleWithinARequest()
	{
		AsyncLocal<byte[]?> ambient = new();
		byte[] request = new byte[1024 * 1024];
		ambient.Value = request;
		ExpiryTimer<object> timer = new(new object(), new Lock(), static (_, _, _) => { });
		timer.Schedule(TimeProvider.System, TimeSpan.FromHours(1));
		ambient.Value = null;
		return (timer, new WeakReference<byte[]>(request));
	}

	/// <inheritdoc cref="ScheduleWithinARequest" />
	[MethodImpl(MethodImplOptions.NoInlining)]
	private static (RotatingKeys<object> Keys, WeakReference<byte[]> Request) CreateWithinARequest()
	{
		AsyncLocal<byte[]?> ambient = new();
		byte[] request = new byte[1024 * 1024];
		ambient.Value = request;
		RotatingKeys<object> keys = new((long)TimeSpan.FromHours(1).TotalMilliseconds, static () => new object(), static _ => { }, new Lock());
		ambient.Value = null;
		return (keys, new WeakReference<byte[]>(request));
	}

	private static void Collect()
	{
		GC.Collect();
		GC.WaitForPendingFinalizers();
		GC.Collect();
	}
}
