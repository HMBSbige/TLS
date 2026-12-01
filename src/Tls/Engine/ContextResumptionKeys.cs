namespace Tls.Engine;

/// <summary>
/// The resumption keys of a context without shared keys: a random key that rotates every ticket lifetime, kept with the previous one so every unexpired ticket still opens (RFC 5077, Section 5.5; RFC 9325, Section 3.4).
/// </summary>
/// <remarks>In memory only, so their tickets resume with this context alone.</remarks>
//= 5077-5.5-1 9325-3.4-3 9325-3.4-4
internal sealed class ContextResumptionKeys : IResumptionKeys, IDisposable
{
	private readonly RotatingKeys<ResumptionCipher> _keys;
	private bool _disposed;

	public ContextResumptionKeys(TimeSpan period)
	{
		_keys = new RotatingKeys<ResumptionCipher>((long)period.TotalMilliseconds, ResumptionCipher.Generate, static key => key.Dispose(), Sync);
	}

	public Lock Sync { get; } = new();

	/// <summary>Unused: the keys rotate on the system clock, which <see cref="RotatingKeys{T}" /> may read under the lock because it is not application code.</summary>
	public DateTimeOffset ReadClock()
	{
		return default;
	}

	public ResumptionCipher? GetSealingKey(DateTimeOffset now, out bool firstMiss)
	{
		firstMiss = false;
		ObjectDisposedException.ThrowIf(_disposed, this);
		return _keys.GetCurrent(out _);
	}

	public ResumptionCipher? FindKey(ReadOnlySpan<byte> name, DateTimeOffset now)
	{
		if (_disposed)
		{
			return null;
		}

		_keys.GetKeys(out ResumptionCipher current, out ResumptionCipher previous);
		return name.SequenceEqual(current.Name) ? current : name.SequenceEqual(previous.Name) ? previous : null;
	}

	public void Dispose()
	{
		lock (Sync)
		{
			if (_disposed)
			{
				return;
			}

			_disposed = true;
			_keys.Dispose();
		}
	}
}
