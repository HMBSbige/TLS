using RfcTrace.Changes;

namespace RfcTrace.Tests.Changes;

public class TextDiffTests
{
	private static string Lines(int count)
	{
		return string.Join('\n', Enumerable.Range(1, count).Select(line => $"line {line}"));
	}

	[Test]
	public async Task Unified_ShowsChangesWithThreeLinesOfContext()
	{
		string before = Lines(12);
		string after = before.Replace("line 6", "line six", StringComparison.Ordinal);

		List<string> diff = TextDiff.Unified(before, after, 40);

		await Assert.That(string.Join('\n', diff)).IsEqualTo("""
			@@
			 line 3
			 line 4
			 line 5
			-line 6
			+line six
			 line 7
			 line 8
			 line 9
			@@
			""");
	}

	[Test]
	public async Task Unified_SeparatesDistantHunks()
	{
		string before = Lines(20);
		string after = before.Replace("line 2\n", "", StringComparison.Ordinal).Replace("line 18", "line 18\nnew", StringComparison.Ordinal);

		List<string> diff = TextDiff.Unified(before, after, 40);

		await Assert.That(string.Join('\n', diff)).IsEqualTo("""
			 line 1
			-line 2
			 line 3
			 line 4
			 line 5
			@@
			 line 16
			 line 17
			 line 18
			+new
			 line 19
			 line 20
			""");
	}

	[Test]
	public async Task Unified_IsCapped()
	{
		List<string> diff = TextDiff.Unified("", Lines(10), 4);

		await Assert.That(string.Join('\n', diff)).IsEqualTo("""
			+line 1
			+line 2
			+line 3
			+line 4
			… 6 more lines
			""");
	}
}
