using System.Diagnostics;
using System.Globalization;

namespace Tls.Benchmarks;

/// <summary>
/// Stores microsecond timings in 64 buckets per power of two from 1/16 to 2^27 microseconds (about 134 seconds), using 15.5 KiB of counters.
/// For values in this range, each bucket is at most 1/64 of its lower bound wide, so a percentile is off by at most 1.6% of itself.
/// Per-connection histograms merge without losing samples or contending on counters.
/// </summary>
internal sealed class LatencyHistogram
{
	private const int SubBucketBits = 6;

	/// <summary>
	/// Retains the exponent and high mantissa bits to index positive values in increasing order.
	/// </summary>
	private const int Shift = 52 - SubBucketBits;

	/// <summary>The most relative error of a percentile within the histogram range: a bucket's width over its lower bound.</summary>
	public const double MaxRelativeError = 1.0 / (1 << SubBucketBits);

	private static readonly long First = BitConverter.DoubleToInt64Bits(1.0 / 16) >> Shift;

	private static readonly long End = BitConverter.DoubleToInt64Bits(1 << 27) >> Shift;

	private readonly long[] _counts = new long[End - First];

	public long Count { get; private set; }

	/// <summary>Clamps values below 1/16 microsecond and at or above 2^27 microseconds to the first and last buckets.</summary>
	public void Add(double microseconds)
	{
		_counts[Index(microseconds)]++;
		Count++;
	}

	public void Add(LatencyHistogram other)
	{
		for (int index = 0; index < _counts.Length; index++)
		{
			_counts[index] += other._counts[index];
		}

		Count += other.Count;
	}

	/// <summary>
	/// Returns the time at the same zero-based rank as <see cref="Stats.Percentile" />, interpolated within its bucket assuming uniformly spaced samples.
	/// Returns zero for an empty histogram.
	/// </summary>
	public double Percentile(double fraction)
	{
		if (Count is 0)
		{
			return 0;
		}

		long rank = Math.Min(Count - 1, (long)(fraction * Count));
		long before = 0;
		for (int index = 0; index < _counts.Length; index++)
		{
			long count = _counts[index];
			if (rank < before + count)
			{
				double lower = Lower(index);
				return lower + ((Lower(index + 1) - lower) * ((rank - before + 0.5) / count));
			}

			before += count;
		}

		throw new UnreachableException();
	}

	/// <summary>
	/// Checks percentile accuracy against sorted samples, merging across connections, and inclusion of late round trips.
	/// </summary>
	/// <exception cref="InvalidOperationException">A check failed.</exception>
	public static void SelfCheck()
	{
		Random random = new(1);
		// Late stalls test whether the tail percentile includes samples beyond the first 10,000 round trips per connection.
		List<double> all = [];
		LatencyHistogram sum = new();
		LatencyHistogram whole = new();
		for (int connection = 0; connection < 300; connection++)
		{
			LatencyHistogram own = new();
			int roundTrips = 2_000 + random.Next(12_000);
			for (int roundTrip = 0; roundTrip < roundTrips; roundTrip++)
			{
				double time = roundTrip >= 10_000 ? 15_000 + (random.NextDouble() * 10_000) : random.Next(10) is 0 ? 1_000 + (random.NextDouble() * 4_000) : 50 + (random.NextDouble() * 100);
				own.Add(time);
				whole.Add(time);
				all.Add(time);
			}

			sum.Add(own);
		}

		double[] sorted = [.. all.Order()];
		Check(sum.Count == sorted.Length, $"The sum of the histograms counts {sum.Count} times of {sorted.Length}.");
		Check(sum._counts.AsSpan().SequenceEqual(whole._counts), "The sum of the histograms differs from the histogram of all the times.");
		foreach (double fraction in (double[])[0, 0.5, 0.9, 0.99, 0.999, 1])
		{
			double exact = Stats.Percentile(sorted, fraction);
			double estimate = sum.Percentile(fraction);
			Check(Math.Abs(estimate - exact) <= exact * MaxRelativeError, string.Create(CultureInfo.InvariantCulture, $"The percentile {fraction} is {estimate}, more than {MaxRelativeError:P1} from {exact}."));
		}

		Check(sum.Percentile(0.99) > 15_000, "The p99 leaves out the round trips that come after the first ten thousand of a connection.");
		LatencyHistogram edges = new();
		Check(edges.Percentile(0.5) is 0, "An empty histogram has a percentile other than 0.");
		edges.Add(0);
		edges.Add(-1);
		edges.Add(double.MaxValue);
		Check(edges.Count is 3 && edges.Percentile(0) < 1.0 / 16 * 1.1 && edges.Percentile(1) > 1 << 26, "Times outside the bounds do not count in the first and the last bucket.");
	}

	private static void Check(bool condition, string message)
	{
		if (!condition)
		{
			throw new InvalidOperationException($"LatencyHistogram: {message}");
		}
	}

	private static int Index(double microseconds)
	{
		// Signed bit ordering maps negative values and negative NaNs to the first bucket and positive NaNs to the last.
		return (int)(Math.Clamp(BitConverter.DoubleToInt64Bits(microseconds) >> Shift, First, End - 1) - First);
	}

	private static double Lower(int index)
	{
		return BitConverter.Int64BitsToDouble((index + First) << Shift);
	}
}
