using Microsoft.Extensions.Logging;
using System.Threading.RateLimiting;

namespace Tls.Engine;

/// <summary>
/// Rate-limits the logging of application failures while routing datagrams that may start a connection (in a <see cref="DtlsListener" /> or a server <see cref="DtlsTransport" />): the first failure of each component logs at Warning, later ones at Debug (<see cref="Classify" />).
/// </summary>
/// <remarks>
/// <para>
/// Anyone can send datagrams, and routing runs application code such as the clock, so a persistent failure would let a sender flood the log with warnings.
/// Each component therefore warns once per router lifetime, not once per datagram.
/// </para>
/// <para>
/// Failures are keyed by a fixed set of components, not by address or message, which a sender could vary.
/// The wrappers of <see cref="Observe(TimeProvider)" /> and <see cref="Observe(RateLimiter)" /> record which component threw during the current datagram.
/// <see cref="EndRouting" /> forgets it, so a shared exception object is not misattributed later and no exception is retained.
/// </para>
/// <para>Not thread-safe: one receive loop routes at a time and alone runs the observed components.</para>
/// </remarks>
internal sealed class RoutingFailures
{
	private RoutingComponents _warned;

	/// <summary>The last exception an observed component threw during the current routing.</summary>
	private Exception? _thrown;

	private RoutingComponents _thrower;

	[Flags]
	private enum RoutingComponents
	{
		None = 0,

		/// <summary>The clock read by ClientHello reassembly.</summary>
		Clock = 1,

		/// <summary>The EncryptedClientHelloDecryptionLimiter and its leases.</summary>
		EchDecryptionLimiter = 2,

		/// <summary>Anything else, such as a configuration disposed while a listener runs.</summary>
		Other = 4
	}

	public TimeProvider Observe(TimeProvider time)
	{
		return new ObservedClock(this, time);
	}

	/// <remarks>The application retains ownership of the wrapped limiter.</remarks>
	public RateLimiter Observe(RateLimiter limiter)
	{
		return new ObservedRateLimiter(this, limiter);
	}

	/// <summary>Warning for the first failure of the component that threw <paramref name="exception" />, Debug afterwards.</summary>
	public LogLevel Classify(Exception exception)
	{
		RoutingComponents component = _thrown is not null && ReferenceEquals(exception, _thrown) ? _thrower : RoutingComponents.Other;
		LogLevel level = (_warned & component) is not RoutingComponents.None ? LogLevel.Debug : LogLevel.Warning;
		_warned |= component;
		return level;
	}

	/// <summary>Called when each datagram's routing ends, whether it failed or not.</summary>
	public void EndRouting()
	{
		_thrown = null;
		_thrower = RoutingComponents.None;
	}

	private void Note(Exception exception, RoutingComponents component)
	{
		_thrown = exception;
		_thrower = component;
	}

	private sealed class ObservedClock(RoutingFailures failures, TimeProvider time) : TimeProvider
	{
		public override long TimestampFrequency
		{
			get
			{
				try
				{
					return time.TimestampFrequency;
				}
				catch (Exception exception)
				{
					failures.Note(exception, RoutingComponents.Clock);
					throw;
				}
			}
		}

		public override TimeZoneInfo LocalTimeZone => time.LocalTimeZone;

		public override long GetTimestamp()
		{
			try
			{
				return time.GetTimestamp();
			}
			catch (Exception exception)
			{
				failures.Note(exception, RoutingComponents.Clock);
				throw;
			}
		}

		public override DateTimeOffset GetUtcNow()
		{
			try
			{
				return time.GetUtcNow();
			}
			catch (Exception exception)
			{
				failures.Note(exception, RoutingComponents.Clock);
				throw;
			}
		}

		public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
		{
			return time.CreateTimer(callback, state, dueTime, period);
		}
	}

	private sealed class ObservedRateLimiter(RoutingFailures failures, RateLimiter limiter) : RateLimiter
	{
		public override TimeSpan? IdleDuration => limiter.IdleDuration;

		public override RateLimiterStatistics? GetStatistics()
		{
			return limiter.GetStatistics();
		}

		protected override RateLimitLease AttemptAcquireCore(int permitCount)
		{
			try
			{
				return new Lease(failures, limiter.AttemptAcquire(permitCount));
			}
			catch (Exception exception)
			{
				failures.Note(exception, RoutingComponents.EchDecryptionLimiter);
				throw;
			}
		}

		protected override async ValueTask<RateLimitLease> AcquireAsyncCore(int permitCount, CancellationToken cancellationToken)
		{
			return new Lease(failures, await limiter.AcquireAsync(permitCount, cancellationToken).ConfigureAwait(false));
		}

		private sealed class Lease(RoutingFailures failures, RateLimitLease lease) : RateLimitLease
		{
			public override bool IsAcquired
			{
				get
				{
					try
					{
						return lease.IsAcquired;
					}
					catch (Exception exception)
					{
						failures.Note(exception, RoutingComponents.EchDecryptionLimiter);
						throw;
					}
				}
			}

			public override IEnumerable<string> MetadataNames => lease.MetadataNames;

			public override bool TryGetMetadata(string metadataName, out object? metadata)
			{
				return lease.TryGetMetadata(metadataName, out metadata);
			}

			protected override void Dispose(bool disposing)
			{
				if (!disposing)
				{
					return;
				}

				try
				{
					lease.Dispose();
				}
				catch (Exception exception)
				{
					failures.Note(exception, RoutingComponents.EchDecryptionLimiter);
					throw;
				}
			}
		}
	}
}
