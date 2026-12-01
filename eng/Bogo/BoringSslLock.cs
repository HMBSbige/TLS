using System.Text.Json;

namespace Bogo;

/// <summary>BoringSSL revision pinned for the runner in tests/Tls.BogoShim/boringssl.lock.json and updated by Renovate.</summary>
internal sealed record BoringSslLock(string Repository, string Branch, string Commit)
{
	/// <exception cref="InvalidDataException">A required string is missing or empty, or the commit is not 40 lowercase hexadecimal digits.</exception>
	public static BoringSslLock Load(string path)
	{
		using JsonDocument document = JsonDocument.Parse(File.ReadAllText(path));
		JsonElement root = document.RootElement;
		BoringSslLock value = new(Read(root, "repository", path), Read(root, "branch", path), Read(root, "commit", path));
		if (value.Commit is not { Length: 40 } commit || !commit.All(char.IsAsciiHexDigitLower))
		{
			throw new InvalidDataException($"{path}: commit {value.Commit} is not 40 lowercase hexadecimal digits.");
		}

		return value;
	}

	private static string Read(JsonElement root, string name, string path)
	{
		return root.ValueKind is JsonValueKind.Object && root.TryGetProperty(name, out JsonElement value) && value.ValueKind is JsonValueKind.String && value.GetString() is { Length: > 0 } text
			? text
			: throw new InvalidDataException($"{path} has no {name}.");
	}
}
