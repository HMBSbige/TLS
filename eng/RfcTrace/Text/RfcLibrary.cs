using RfcTrace.Anchors;
using RfcTrace.Checking;
using RfcTrace.Model;
using System.Security.Cryptography;
using System.Text;

namespace RfcTrace.Text;

/// <summary>Downloads a file from upstream: the text of an RFC, the RFC index, the errata or an IANA registry.</summary>
internal delegate Task<byte[]> RfcDownloader(Uri url, CancellationToken cancellationToken);

/// <summary>The source texts that the lock file lists, cached in artifacts/rfc.</summary>
/// <remarks>
/// A text missing from the cache is downloaded from the URL of the lock file.
/// A failed download or hash mismatch is reported and excludes the text from quote and section-reference checks.
/// Only verified downloads enter the cache; existing files with mismatched hashes remain available for inspection.
/// </remarks>
internal sealed class RfcLibrary
{
	public const string CacheDirectory = "artifacts/rfc";

	private readonly Dictionary<DocumentId, RfcText> _texts;

	private RfcLibrary(UpstreamLock? upstreamLock, Dictionary<DocumentId, RfcText> texts)
	{
		Lock = upstreamLock;
		this._texts = texts;
	}

	public UpstreamLock? Lock { get; }

	public IReadOnlyCollection<DocumentId> Loaded => _texts.Keys;

	public bool IsLocked(DocumentId rfc)
	{
		return Lock?.Hash(rfc) is not null;
	}

	public RfcText? Get(DocumentId rfc)
	{
		return _texts.GetValueOrDefault(rfc);
	}

	public static RfcLibrary Empty { get; } = new(null, []);

	public static async Task<RfcLibrary> LoadAsync(string root, UpstreamLock upstreamLock, RfcDownloader download, Problems problems, CancellationToken cancellationToken = default)
	{
		string cache = Path.Combine(root, CacheDirectory);
		Dictionary<DocumentId, RfcText> texts = [];
		foreach (DocumentId document in upstreamLock.Documents())
		{
			string name = $"{document.FileStem}.txt";
			string path = Path.Combine(cache, name);
			string where = $"{CacheDirectory}/{name}";
			byte[] bytes;
			bool downloaded = false;
			if (File.Exists(path))
			{
				bytes = await File.ReadAllBytesAsync(path, cancellationToken);
			}
			else
			{
				Uri url = new(upstreamLock.GetTextUrl(document));
				try
				{
					bytes = await download(url, cancellationToken);
				}
				catch (Exception exception) when (exception is HttpRequestException or TaskCanceledException or IOException)
				{
					problems.Add(ProblemCategory.RfcText, where, null, $"Not in {CacheDirectory}, and downloading {url} failed: {exception.Message}");
					continue;
				}

				downloaded = true;
			}

			string? expected = upstreamLock.Hash(document);
			string hash = Convert.ToHexStringLower(SHA256.HashData(bytes));
			if (!string.Equals(hash, expected, StringComparison.OrdinalIgnoreCase))
			{
				string advice = downloaded ? " The download was not kept." : " Delete the cached file to download it again.";
				problems.Add(ProblemCategory.RfcText, where, null, $"The SHA-256 is {hash}; rfc/{RfcJson.LockFileName} has {expected}.{advice}");
				continue;
			}

			if (downloaded)
			{
				Directory.CreateDirectory(cache);
				await File.WriteAllBytesAsync(path, bytes, cancellationToken);
			}

			texts.Add(document, RfcText.Parse(document, Encoding.UTF8.GetString(bytes)));
		}

		return new RfcLibrary(upstreamLock, texts);
	}

	/// <summary>Downloads with a new HttpClient, a User-Agent and a timeout of two minutes.</summary>
	public static async Task<byte[]> DownloadAsync(Uri url, CancellationToken cancellationToken)
	{
		using HttpClient client = new();
		client.Timeout = TimeSpan.FromMinutes(2);
		client.DefaultRequestHeaders.UserAgent.ParseAdd("DTLS-RfcTrace/1.0");
		return await client.GetByteArrayAsync(url, cancellationToken);
	}
}
