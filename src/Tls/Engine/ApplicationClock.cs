namespace Tls.Engine;

/// <summary>
/// Wraps the application's TimeProvider.
/// Readings and timers are application code: inside an engine call their exceptions are wrapped (<see cref="EngineCall" />).
/// <see cref="Of" /> validates and caches the timestamp frequency when wrapping a provider.
/// </summary>
/// <remarks>
/// <para>
/// A TimeProvider's frequency never changes.
/// Reading it at each deadline would let an application exception surface at an arbitrary point of the handshake.
/// </para>
/// <para>
/// A transport or listener hands its clock to the sessions and ClientHello assembler it creates, so one connection runs on one frequency reading.
/// Shared caches tell clocks apart by the application's TimeProvider (<see cref="ExpiryTimer{TCache}" />).
/// </para>
/// </remarks>
internal sealed class ApplicationClock : TimeProvider
{
	private readonly long _frequency;

	/// <summary>Whether exceptions are wrapped even outside an engine call, as for <see cref="Validation" />.</summary>
	private readonly bool _wrapsAlways;

	private ApplicationClock(TimeProvider application, long frequency, bool wrapsAlways = false)
	{
		Application = application;
		_frequency = frequency;
		_wrapsAlways = wrapsAlways;
	}

	/// <summary>The application's own TimeProvider, handed on wherever the application sees it, such as to a certificate validator.</summary>
	public TimeProvider Application { get; }

	/// <summary>
	/// The clock for the library's own validator (<see cref="CertificateValidation.DefaultValidator" />).
	/// It always wraps exceptions, including on the thread pool, so the session fails with the application's exception rather than a validation failure (<see cref="EngineCore.FailCertificateValidation" />).
	/// </summary>
	public ApplicationClock Validation => field ??= new ApplicationClock(Application, _frequency, wrapsAlways: true);

	public override long TimestampFrequency => _frequency;

	public override TimeZoneInfo LocalTimeZone => EngineCall.CallApplication(Application, static time => time.LocalTimeZone, _wrapsAlways);

	/// <summary>Reuses an existing ApplicationClock or creates one with the current timestamp frequency.</summary>
	/// <exception cref="ArgumentException">The frequency is not positive.</exception>
	public static ApplicationClock Of(TimeProvider time, string parameterName)
	{
		if (time is ApplicationClock clock)
		{
			return clock;
		}

		long frequency = time.TimestampFrequency;
		if (frequency <= 0)
		{
			throw new ArgumentException($"The TimestampFrequency of the TimeProvider is {frequency}; it must be positive.", parameterName);
		}

		return new ApplicationClock(time, frequency);
	}

	/// <summary>Whether both clocks refer to the same provider after unwrapping any ApplicationClock.</summary>
	public static bool AreOne(TimeProvider first, TimeProvider second)
	{
		return (first is ApplicationClock { Application: var application } ? application : first) == (second is ApplicationClock { Application: var other } ? other : second);
	}

	public override long GetTimestamp()
	{
		return EngineCall.CallApplication(Application, static time => time.GetTimestamp(), _wrapsAlways);
	}

	public override DateTimeOffset GetUtcNow()
	{
		return EngineCall.CallApplication(Application, static time => time.GetUtcNow(), _wrapsAlways);
	}

	public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
	{
		ITimer timer = EngineCall.CallApplication((Application, callback, state, dueTime, period), static call => call.Application.CreateTimer(call.callback, call.state, call.dueTime, call.period), _wrapsAlways);
		return new Timer(timer, _wrapsAlways);
	}

	/// <summary>Treats the application timer's Change and Dispose as application code, like the readings.</summary>
	private sealed class Timer(ITimer application, bool wrapsAlways) : ITimer
	{
		public bool Change(TimeSpan dueTime, TimeSpan period)
		{
			return EngineCall.CallApplication((application, dueTime, period), static call => call.application.Change(call.dueTime, call.period), wrapsAlways);
		}

		public void Dispose()
		{
			_ = EngineCall.CallApplication(application, static timer =>
			{
				timer.Dispose();
				return true;
			}, wrapsAlways);
		}

		/// <remarks>No engine call disposes a timer asynchronously, so nothing is wrapped here.</remarks>
		public ValueTask DisposeAsync()
		{
			return application.DisposeAsync();
		}
	}
}
