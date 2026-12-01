using Tls.Records;

namespace Tls.Tests;

public class RecentRecordNumbersTests
{
	[Test]
	[Covers("6347-4.1.2.6-3")]
	[Covers("9147-4.5.1-3")]
	public async Task NumbersBelowOneFarAhead_AreNew_AndTheirRepeatsDuplicates()
	{
		RecentRecordNumbers numbers = new(64);

		// A forged record far ahead, then the peer's genuine records from 0: no highest number leaves the genuine ones behind.
		await Assert.That(numbers.TryAdd((1UL << 48) - 1)).IsTrue();
		await Assert.That(numbers.TryAdd(0)).IsTrue();
		await Assert.That(numbers.TryAdd(1)).IsTrue();
		await Assert.That(numbers.TryAdd(5000)).IsTrue();
		await Assert.That(numbers.TryAdd(2)).IsTrue();

		// RFC 9147, Section 4.5.1: a number received already is a duplicate, whether it is above the others or below.
		await Assert.That(numbers.TryAdd(0)).IsFalse();
		await Assert.That(numbers.TryAdd(2)).IsFalse();
		await Assert.That(numbers.TryAdd(5000)).IsFalse();
		await Assert.That(numbers.TryAdd((1UL << 48) - 1)).IsFalse();
	}

	[Test]
	[Covers("6347-4.1.2.6-3")]
	[Covers("9147-4.5.1-3")]
	public async Task OldestNumber_GoesWhenANewOneComes_HoweverOftenItWasRepeated()
	{
		RecentRecordNumbers numbers = new(3);
		numbers.TryAdd(10);
		numbers.TryAdd(11);
		numbers.TryAdd(12);

		// A duplicate does not refresh the oldest entry, so the next new number still evicts it.
		bool repeat = numbers.TryAdd(10);
		bool fourth = numbers.TryAdd(13);
		bool oldestAgain = numbers.TryAdd(10);
		bool nextOldest = numbers.TryAdd(12);

		await Assert.That(repeat).IsFalse();
		await Assert.That(fourth).IsTrue();
		await Assert.That(oldestAgain).IsTrue();
		// Reinserting 10 evicts 11 and leaves 12 and 13 in the cache.
		await Assert.That(nextOldest).IsFalse();
		await Assert.That(numbers.TryAdd(11)).IsTrue();
	}

	[Test]
	[Covers("6347-4.1.2.6-3")]
	[Covers("9147-4.5.1-3")]
	[Arguments(1)]
	[Arguments(64)]
	[Arguments(100)]
	public async Task Numbers_AgreeWithTheLatestOnesTheyWereGiven(int capacity)
	{
		RecentRecordNumbers numbers = new(capacity);
		Queue<ulong> latest = new();
		Random random = new(capacity);
		int disagreements = 0;
		for (int step = 0; step < 20000; ++step)
		{
			// Most samples come from a small range to exercise duplicates, with occasional samples from the full 48-bit range.
			ulong sequence = random.Next(8) is 0 ? (ulong)random.NextInt64(1L << 48) : (ulong)random.Next(3 * capacity);
			bool duplicate = latest.Contains(sequence);
			if (numbers.TryAdd(sequence) == duplicate)
			{
				++disagreements;
			}

			if (!duplicate)
			{
				if (latest.Count == capacity)
				{
					latest.Dequeue();
				}

				latest.Enqueue(sequence);
			}
		}

		// A number among the last distinct ones received is a duplicate, whatever its value; any other is new.
		await Assert.That(disagreements).IsEqualTo(0);
	}
}
