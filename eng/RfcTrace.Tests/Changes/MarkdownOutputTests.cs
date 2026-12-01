using RfcTrace.Changes;
using System.Text;

namespace RfcTrace.Tests.Changes;

public class MarkdownOutputTests
{
	[Test]
	public async Task Truncate_KeepsShortMarkdown()
	{
		await Assert.That(MarkdownOutput.Truncate("# Title\n", 100)).IsEqualTo("# Title\n");
	}

	[Test]
	public async Task Truncate_CutsAtALineAndClosesTheFence()
	{
		string markdown = "# Title\n\n```diff\n" + string.Concat(Enumerable.Repeat("+line\n", 100)) + "```\n";

		string cut = MarkdownOutput.Truncate(markdown, 200);

		await Assert.That(cut).StartsWith("# Title\n\n```diff\n+line\n");
		await Assert.That(cut).Contains("+line\n```\n\n\n**Cut here");
		await Assert.That(Encoding.UTF8.GetByteCount(cut)).IsLessThanOrEqualTo(200);
	}
}
