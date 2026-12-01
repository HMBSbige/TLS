using Tls.Records;

namespace Tls.Tests;

public class ReplayWindowTests
{
	[Test]
	[Covers("6347-4.1.2.6-1")]
	[Covers("6347-4.1.2.6-2")]
	[Covers("6347-4.1.2.6-6")]
	[Covers("6347-4.1.2.6-C1")]
	[Covers("9147-4.5.1-1")]
	public async Task Window_RejectsDuplicatesAndRecordsLeftOfWindow()
	{
		ReplayWindow window = new();
		window.Accept(100);
		window.Accept(98);

		await Assert.That(window.IsReplay(100)).IsTrue();
		await Assert.That(window.IsReplay(98)).IsTrue();
		await Assert.That(window.IsReplay(99)).IsFalse();
		await Assert.That(window.IsReplay(101)).IsFalse();
		await Assert.That(window.IsReplay(100 - 64)).IsTrue();
		await Assert.That(window.IsReplay(100 - 63)).IsFalse();
	}

	[Test]
	[Covers("6347-4.1.2.6-5")]
	[Covers("9147-4.5.1-1")]
	public async Task Window_ShiftDropsHistory()
	{
		ReplayWindow window = new();
		window.Accept(1);
		window.Accept(1000);

		await Assert.That(window.Highest).IsEqualTo(1000UL);
		await Assert.That(window.IsReplay(1)).IsTrue();
		await Assert.That(window.IsReplay(999)).IsFalse();
	}

	[Test]
	[Covers("6347-4.1.2.6-1")]
	[Covers("9147-4.5.1-1")]
	[Arguments(64)]
	[Arguments(100)]
	[Arguments(1024)]
	public async Task Window_AgreesWithTheRecordNumbersItWasGiven(int size)
	{
		ReplayWindow window = new(size);
		HashSet<ulong> accepted = [];
		ulong highest = 0;
		Random random = new(size);
		int disagreements = 0;
		for (int step = 0; step < 20000; ++step)
		{
			// Most samples fall within the window or up to 64 records beyond either edge, with occasional jumps past the whole window.
			long offset = random.Next(16) is 0 ? random.Next(3 * size) : random.Next(-size - 64, 64);
			ulong sequence = (ulong)Math.Max(0, (long)highest + offset);
			bool replay = accepted.Count is not 0 && sequence <= highest && (highest - sequence >= (ulong)size || accepted.Contains(sequence));
			if (window.IsReplay(sequence) != replay)
			{
				++disagreements;
			}

			if (!replay)
			{
				window.Accept(sequence);
				accepted.Add(sequence);
				highest = Math.Max(highest, sequence);
			}
		}

		// RFC 9147, Section 4.5.1: a record left of the window, or one within it that was received, is a replay; any other is new.
		await Assert.That(disagreements).IsEqualTo(0);
	}

	[Test]
	[Covers("9147-4.2.2-1")]
	[Covers("9147-4.2.2-2")]
	[Covers("9147-4.2.2-3")]
	[Covers("9147-4-4")]
	[Arguments(0x00FFUL, 0x0100UL, 8, 0x00FFUL)]
	[Arguments(0x00FEUL, 0x01FFUL, 8, 0x01FEUL)]
	[Arguments(0x0005UL, 0x01FEUL, 8, 0x0205UL)]
	[Arguments(0x0000UL, 0x0000UL, 16, 0x0000UL)]
	public async Task ReconstructSequence_PicksClosestToNextExpected(ulong partial, ulong highest, int bits, ulong expected)
	{
		ReplayWindow window = new();
		window.Accept(highest);

		await Assert.That(RecordFramer.ReconstructSequence(partial, bits, window)).IsEqualTo(expected);
	}
}
