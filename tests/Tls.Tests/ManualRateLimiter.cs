using System.Threading.RateLimiting;

namespace Tls.Tests;

/// <summary>A rate limiter that grants the permits a test gives it and counts the attempts to take one.</summary>
/// <remarks>Thread-safe, as listeners acquire from their own loops.</remarks>
internal sealed class ManualRateLimiter : RateLimiter
{
	private static readonly Lease Granted = new(true);

	private static readonly Lease Refused = new(false);

	private readonly Lock _sync = new();
	private int _permits;
	private int _attempts;

	/// <summary>The permits left to grant; zero at first.</summary>
	public int Permits
	{
		get
		{
			lock (_sync)
			{
				return _permits;
			}
		}
		set
		{
			lock (_sync)
			{
				_permits = value;
			}
		}
	}

	/// <summary>How many times a permit was requested, granted or not.</summary>
	public int Attempts
	{
		get
		{
			lock (_sync)
			{
				return _attempts;
			}
		}
	}

	public override TimeSpan? IdleDuration => null;

	public override RateLimiterStatistics GetStatistics()
	{
		return new RateLimiterStatistics { CurrentAvailablePermits = Permits };
	}

	/// <summary>Runs as a permit is requested, before it is granted or refused, so a test can change what the caller finds in between.</summary>
	public Action? Acquiring { get; set; }

	protected override RateLimitLease AttemptAcquireCore(int permitCount)
	{
		Acquiring?.Invoke();
		lock (_sync)
		{
			++_attempts;
			if (_permits < permitCount)
			{
				return Refused;
			}

			_permits -= permitCount;
			return Granted;
		}
	}

	protected override ValueTask<RateLimitLease> AcquireAsyncCore(int permitCount, CancellationToken cancellationToken)
	{
		return ValueTask.FromResult(AttemptAcquireCore(permitCount));
	}

	private sealed class Lease(bool acquired) : RateLimitLease
	{
		public override bool IsAcquired => acquired;

		public override IEnumerable<string> MetadataNames => [];

		public override bool TryGetMetadata(string metadataName, out object? metadata)
		{
			metadata = null;
			return false;
		}
	}
}
