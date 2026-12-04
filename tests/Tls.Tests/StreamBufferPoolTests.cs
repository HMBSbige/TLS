using System.Numerics;
using Tls.Connections;
using Tls.Records;

namespace Tls.Tests;

public class StreamBufferPoolTests
{
	/// <summary>A full record of TLS 1.3, and the four of them that a chunk of a large write comes to.</summary>
	private const int RecordLength = RecordProtection.TlsHeaderSize + TlsEngine.MaxPlaintextRecordSize + 1 + 16;
	private const int BatchLength = StreamConnection.ChunkLength + (4 * (RecordLength - TlsEngine.MaxPlaintextRecordSize));

	[Test]
	[Arguments(RecordLength)]
	[Arguments(BatchLength)]
	public async Task Rent_JustOverAPowerOfTwo_GivesAnArrayThatTheSharedPoolWouldDouble(int length)
	{
		StreamBufferPool pool = new(trims: false);

		byte[] array = pool.Rent(length);
		int doubled = (int)BitOperations.RoundUpToPowerOf2((uint)length);
		pool.Return(array);

		await Assert.That(array.Length).IsGreaterThanOrEqualTo(length);
		await Assert.That(array.Length).IsLessThan(doubled);
	}

	[Test]
	public async Task Trim_LetsGoOfTheArraysThatNoRentalNeededSinceTheLastOne_AndKeepsTheRest()
	{
		StreamBufferPool pool = new(trims: false);
		byte[][] burst = [pool.Rent(RecordLength), pool.Rent(RecordLength), pool.Rent(RecordLength)];
		foreach (byte[] array in burst)
		{
			pool.Return(array);
		}

		// All three were out since the pool began, so none counts as unused yet.
		pool.Trim();
		// One rental at a time from here: two of the three stay where they are.
		byte[] used = pool.Rent(RecordLength);
		pool.Return(used);
		pool.Trim();
		byte[] kept = pool.Rent(RecordLength);
		byte[] fresh = pool.Rent(RecordLength);

		await Assert.That(kept).IsSameReferenceAs(used);
		await Assert.That(burst).DoesNotContain(fresh);
	}
}
