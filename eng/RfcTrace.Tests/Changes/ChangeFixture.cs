using RfcTrace.Model;

namespace RfcTrace.Tests.Changes;

/// <summary>RFC 9999 requirements, source and tests shared by impact and diff.</summary>
internal static class ChangeFixture
{
	public const string SourcePath = "src/Tls/Session.cs";

	public const string TestsPath = "tests/Tls.Tests/SessionTests.cs";

	/// <summary>
	/// Send anchors 9999-1-1, which has direct coverage.
	/// Pad anchors 9999-4-1, which has only indirect coverage.
	/// The partial requirement 9999-4.2.1-1 has direct coverage and references Session.Helper in its note.
	/// </summary>
	public const string Source = """
		namespace Tls;

		internal sealed class Session
		{
			/// <summary>Sends.</summary>
			//= 9999-1-1
			public void Send(int count)
			{
				// Writes the count.
				Write(count);
			}

			//= 9999-4-1
			public void Pad()
			{
				Write(0);
			}

			public void Helper()
			{
				Write(1);
			}

			private static void Write(int value) { }
		}
		""";

	/// <summary>The tests run both protocols, as the requirements concern both.</summary>
	public const string Tests = """
		namespace Tls.Tests;

		[RunsTls]
		[RunsDtls]
		public class SessionTests
		{
			[Test]
			[Covers("9999-1-1")]
			public async Task Sends() { }

			[Test]
			[Covers("9999-4.2.1-1")]
			[CoversIndirectly("9999-4-1")]
			public async Task Buffers() { }
		}
		""";

	public static string DtlsTests => Replace(Tests, "[RunsTls]\n", "");

	public static Requirement Sending()
	{
		Requirement requirement = TestRepository.Valid();
		requirement.Basis = null;
		return requirement;
	}

	public static Requirement Padding()
	{
		return new Requirement { Id = "9999-4-1", Sections = ["4"], Quote = "Records MAY be padded.", Level = "MAY" };
	}

	public static Requirement Buffering()
	{
		return new Requirement
		{
			Id = "9999-4.2.1-1",
			Sections = ["4.2.1"],
			Quote = "they SHOULD be buffered and processed once the handshake completes.",
			Level = "SHOULD",
			Status = RequirementStatus.Partial,
			Reason = ["Only some."],
			Severity = Severity.Low,
			Fix = ["Buffer all."],
			Note = ["See `Session.Helper`."]
		};
	}

	public static RequirementFile File()
	{
		return TestRepository.File9999(Sending(), Padding(), Buffering());
	}

	public static TestRepository Repository(string? find = null, string? replace = null)
	{
		string source = find is null ? Source : Replace(Source, find, replace ?? "");
		return new TestRepository().Write(File()).Write(SourcePath, source).Write(TestsPath, Tests);
	}

	/// <summary>Replaces text that must occur in the source; throws when it does not.</summary>
	public static string Replace(string source, string find, string replace)
	{
		string normalized = source.ReplaceLineEndings("\n");
		string pattern = find.ReplaceLineEndings("\n");
		if (!normalized.Contains(pattern, StringComparison.Ordinal))
		{
			throw new ArgumentException($"The source has no {find}.", nameof(find));
		}

		return normalized.Replace(pattern, replace.ReplaceLineEndings("\n"), StringComparison.Ordinal);
	}
}
