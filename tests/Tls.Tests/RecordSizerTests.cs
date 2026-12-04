using Tls.Connections;

namespace Tls.Tests;

public class RecordSizerTests
{
	/// <remarks>
	/// With the 29 bytes of TLS 1.2 AES-GCM a record grows by 1179 bytes of plaintext: ten records take 64,845, the eleventh the 155 left of 65,000, and eleven overheads make 65,319.
	/// With the 22 of TLS 1.3 it grows by 1186: ten records and their overheads come to 65,450, short of the chunk, so an eleventh of 13,046 follows, 78,518 in all.
	/// Unsized, four full records end the chunk: 65,536 and four overheads.
	/// After five records of TLS 1.3 the sixth takes 7116 bytes: the sixth to the eleventh and their overheads come to 60,618, short of the chunk, so a twelfth of 14,232 follows, 74,872 in all.
	/// </remarks>
	[Test]
	[Arguments(0, 65_000, 29, true, 65_319)]
	[Arguments(0, 1 << 20, 22, true, 78_518)]
	[Arguments(0, 1 << 20, 22, false, 65_624)]
	[Arguments(5, 1 << 20, 22, true, 74_872)]
	public async Task Measure_GivesTheLengthOfTheChunkThatFollowsTheRecordsSealed(int sealedBefore, int plaintext, int overhead, bool sized, int expected)
	{
		RecordSizer sizer = new();
		long now = TimeProvider.System.GetTimestamp();
		for (int index = 0; index < sealedBefore; index++)
		{
			sizer.Sealed(sizer.Next(TimeProvider.System, now, overhead) + overhead, now);
		}

		await Assert.That(sizer.Measure(plaintext, TlsEngine.MaxPlaintextRecordSize, overhead, StreamConnection.ChunkLength, sized)).IsEqualTo(expected);
	}
}
