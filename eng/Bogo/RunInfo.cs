using System.Text.Json;

namespace Bogo;

/// <summary>Run metadata read by check and report from the selected protocol's run.json.</summary>
/// <param name="Commit">The BoringSSL commit that the runner was built from, pinned when it ran.</param>
/// <param name="Subject">Commit subject displayed in the report.</param>
/// <param name="GoVersion">Go toolchain version reported by go env GOVERSION in the runner checkout.</param>
/// <param name="DotnetVersion">The SDK that built the shim, as dotnet --version reports it.</param>
/// <param name="Os">The operating system, as <see cref="System.Runtime.InteropServices.RuntimeInformation.OSDescription" /> describes it.</param>
/// <param name="Started">When the -bogo-explain pass started, in UTC.</param>
/// <param name="Seconds">The seconds from <paramref name="Started" /> to the end of the run.</param>
/// <param name="Selection">The -test patterns.</param>
/// <param name="ShimExtraFlags">Extra shim flags for a diagnostic run, or an empty string.</param>
/// <param name="LocalChanges">
/// The git status --porcelain lines of the BoringSSL checkout that the runner was built from (<see cref="BogoRun.ReadLocalChangesAsync" />); empty when it was built from the commit as it is.
/// </param>
/// <param name="Protocol">The name of the <see cref="BogoProtocol" /> whose tests the run selected.</param>
internal sealed record RunInfo(string Commit, string Subject, string GoVersion, string DotnetVersion, string Os, DateTimeOffset Started, double Seconds, string Selection, string ShimExtraFlags, IReadOnlyList<string> LocalChanges, string Protocol = "dtls")
{
	/// <summary>Whether the run used the protocol's default selection, required to identify unmatched expectations as stale.</summary>
	public bool IsFull => Selection == BogoProtocol.Parse(Protocol).DefaultSelection;

	/// <summary>
	/// Whether the run changed the shim with flags, or ran a runner built with local changes of BoringSSL, so that its results can differ from what the expectations describe.
	/// </summary>
	public bool IsDiagnostic => ShimExtraFlags.Length > 0 || LocalChanges.Count > 0;

	public void Write(string path)
	{
		using FileStream stream = File.Create(path);
		using Utf8JsonWriter writer = new(stream, new JsonWriterOptions { Indented = true });
		writer.WriteStartObject();
		writer.WriteString("commit", Commit);
		writer.WriteString("subject", Subject);
		writer.WriteString("go", GoVersion);
		writer.WriteString("dotnet", DotnetVersion);
		writer.WriteString("os", Os);
		writer.WriteString("started", Started);
		writer.WriteNumber("seconds", Math.Round(Seconds, 1));
		writer.WriteString("selection", Selection);
		writer.WriteString("shimExtraFlags", ShimExtraFlags);
		writer.WriteStartArray("localChanges");
		foreach (string change in LocalChanges)
		{
			writer.WriteStringValue(change);
		}

		writer.WriteEndArray();
		writer.WriteString("protocol", Protocol);
		writer.WriteEndObject();
	}

	/// <exception cref="InvalidDataException">A required field is missing, has the wrong type or contains an invalid value.</exception>
	public static RunInfo Read(string path)
	{
		using JsonDocument document = JsonDocument.Parse(File.ReadAllText(path));
		JsonElement root = document.RootElement;
		try
		{
			List<string> changes = root.TryGetProperty("localChanges", out JsonElement list) ? [.. list.EnumerateArray().Select(static item => item.GetString() ?? "")] : [];
			return new RunInfo(Text(root, "commit"), Text(root, "subject"), Text(root, "go"), Text(root, "dotnet"), Text(root, "os"), root.GetProperty("started").GetDateTimeOffset(), root.GetProperty("seconds").GetDouble(), Text(root, "selection"), Text(root, "shimExtraFlags"), changes,
				(root.TryGetProperty("protocol", out JsonElement protocol) ? protocol.GetString() : null) ?? BogoProtocol.Dtls.Name);
		}
		catch (Exception exception) when (exception is KeyNotFoundException or InvalidOperationException or FormatException)
		{
			throw new InvalidDataException($"{path} does not read: {exception.Message}", exception);
		}
	}

	private static string Text(JsonElement root, string name)
	{
		return root.GetProperty(name).GetString() ?? "";
	}
}
