using System.Runtime.CompilerServices;

namespace Tls.Tests;

/// <summary>Compares rendered output with golden files embedded from tests/Tls.Tests/Golden.</summary>
/// <remarks>
/// For an intended change, <c>TLS_UPDATE_GOLDEN=1 dotnet test --project tests/Tls.Tests</c> writes what each golden test renders to the source directory, where the diff shows what changed; the next build embeds it.
/// Otherwise a missing file fails the test, as a differing one does.
/// </remarks>
internal static class GoldenFiles
{
	public const string UpdateVariable = "TLS_UPDATE_GOLDEN";

	/// <summary>
	/// Compares <paramref name="actual" /> with the golden file <paramref name="name" />.txt, or writes the file when <see cref="UpdateVariable" /> is 1.
	/// The files are written in the Golden directory beside <paramref name="source" />, the calling source file.
	/// </summary>
	public static async Task AssertMatchesAsync(string name, string actual, [CallerFilePath] string source = "")
	{
		string text = Normalize(actual);
		if (Environment.GetEnvironmentVariable(UpdateVariable) is "1")
		{
			string directory = Path.Combine(Path.GetDirectoryName(source) ?? throw new InvalidOperationException("The caller has no source path."), "Golden");
			Directory.CreateDirectory(directory);
			await File.WriteAllTextAsync(Path.Combine(directory, name + ".txt"), text);
			return;
		}

		await using Stream? stream = typeof(GoldenFiles).Assembly.GetManifestResourceStream($"Golden/{name}.txt");
		if (stream is null)
		{
			Assert.Fail($"No golden file {name}.txt; run the tests with {UpdateVariable}=1 to write it.");
			return;
		}

		using StreamReader reader = new(stream);
		string expected = Normalize(await reader.ReadToEndAsync());
		await Assert.That(text).IsEqualTo(expected);
	}

	/// <summary>Normalizes line endings to LF with exactly one trailing LF.</summary>
	private static string Normalize(string text)
	{
		return text.ReplaceLineEndings("\n").TrimEnd('\n') + "\n";
	}
}
