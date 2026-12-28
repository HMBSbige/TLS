using RfcTrace;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Text.Json;

namespace Interop;

internal static class Program
{
	private const string Usage = """
		Usage: dotnet run --project eng/Interop -- [command] [options] [--root <path>]

		Runs the library against independent implementations through their command-line tools, OpenSSL's s_server and s_client and
		GnuTLS's gnutls-serv and gnutls-cli, with the library as the client and as the server, over TLS 1.2, TLS 1.3, DTLS 1.2 and DTLS 1.3,
		and holds the results against eng/Interop/interop_config.json: every failure must be an ExpectedFailures entry, with its reason, and
		every such entry must still fail where its cases run. What a peer's tools lack, as the tool detects it from them, is skipped with the reason.
		In each handshake, the group and the signature schemes that the library reports must be those that the peer's tool itself logs, with
		OpenSSL's -trace or GnuTLS's --debug. The trust-anchors cases need a build of OpenSSL's branch feature/merkle-tree-certificates, as
		4.1 has neither trust_anchors nor Merkle Tree certificates.

		Commands:
		  run           Detects the peers, runs the cases, writes the report and checks it (the default).
		  check         Checks the results of the last run against the config again, and rewrites the report.
		  list          Lists the cases, with the reason each detected peer skips them.
		  capabilities  Prints what the detected peers support.

		Options:
		  --peer <names>        Comma-separated peers to run: openssl, gnutls; every one found by default.
		  --openssl <path>      OpenSSL with list -tls-groups and -tls-signature-algorithms; the one on the PATH by default.
		  --gnutls-cli <path>   The gnutls-cli program; the one on the PATH by default; gnutls-serv is taken from its directory.
		  --case <patterns>     Semicolon-separated globs of case ids, such as tls13/*/group/*;dtls12/lib-server/*; all by default.
		  --parallel <n>        How many cases run at once; 8 or the number of processors, whichever is less, by default.

		run writes artifacts/interop/results.json, report.md and a log per case, with OpenSSL's traces, under artifacts/interop/cases/, with
		the credentials it makes under artifacts/interop/credentials/. In GitHub Actions, the report also goes to the job summary. run and
		check exit with 1 when there are problems, and with 2 when they cannot run.

		--root defaults to the nearest directory up from the current one that has .git.
		""";

	private static async Task<int> Main(string[] args)
	{
		CommandLine.UseUtf8WhenRedirected();
		List<string> arguments = [.. args];
		if (arguments is ["-h" or "--help" or "help", ..])
		{
			Console.WriteLine(Usage);
			return 0;
		}

		string? root = CommandLine.TakeOption(arguments, "--root") ?? CommandLine.FindRoot(Environment.CurrentDirectory);
		if (root is null)
		{
			await Console.Error.WriteLineAsync("No directory with .git found up from the current one; pass --root.");
			return 2;
		}

		string command = CommandLine.TakeCommand(arguments, "run");
		using CancellationTokenSource cancellation = new();
		Console.CancelKeyPress += (_, e) =>
		{
			e.Cancel = true;
			cancellation.Cancel();
		};

		InteropPaths paths = new(Path.GetFullPath(root));
		try
		{
			return command switch
			{
				"run" => await RunAsync(paths, arguments, cancellation.Token),
				"check" => Check(paths, arguments),
				"list" => await ListAsync(arguments, cancellation.Token),
				"capabilities" => await CapabilitiesAsync(arguments, cancellation.Token),
				_ => Unknown(command)
			};
		}
		catch (OperationCanceledException)
		{
			await Console.Error.WriteLineAsync("Canceled.");
			return 2;
		}
		catch (Exception exception) when (exception is InteropException or InvalidOperationException or InvalidDataException or IOException or JsonException or FormatException)
		{
			await Console.Error.WriteLineAsync(exception.Message);
			return 2;
		}
	}

	private static async Task<int> RunAsync(InteropPaths paths, List<string> arguments, CancellationToken cancellationToken)
	{
		string? filter = CommandLine.TakeOption(arguments, "--case");
		int parallel = CommandLine.TakeOption(arguments, "--parallel") is { } count ? int.Parse(count, CultureInfo.InvariantCulture) : Math.Min(8, Environment.ProcessorCount);
		List<Peer> peers = await DetectAsync(arguments, cancellationToken);
		if (arguments.Count > 0)
		{
			return Unknown(string.Join(' ', arguments));
		}

		InteropConfig config = InteropConfig.Load(paths.Config);
		Directory.CreateDirectory(paths.Output);
		if (Directory.Exists(paths.Cases))
		{
			Directory.Delete(paths.Cases, recursive: true);
		}

		Credentials credentials = Credentials.Create(paths.Credentials);
		List<(Peer Peer, InteropCase Case)> work = [.. peers.SelectMany(static peer => Matrix.All.Select(@case => (peer, @case))).Where(item => filter is null || Glob.MatchesAny(filter, item.@case.Id))];
		CaseResult[] results = new CaseResult[work.Count];
		DateTimeOffset started = DateTimeOffset.UtcNow;
		int done = 0;
		Console.WriteLine($"Running {work.Count} cases against {string.Join(", ", peers.Select(static peer => peer.Id))}, {parallel} at a time.");
		await Parallel.ForEachAsync(Enumerable.Range(0, work.Count), new ParallelOptions { MaxDegreeOfParallelism = parallel, CancellationToken = cancellationToken }, async (index, token) =>
		{
			(Peer peer, InteropCase @case) = work[index];
			string? skip = peer.Limitation(@case);
			CaseResult result = skip is not null
				? new CaseResult(peer.Id, @case.Id, Outcome.Skip, skip, 0, null)
				: await new CaseRunner(peer, credentials, paths.Root, paths.Cases).RunAsync(@case, token);
			results[index] = result;
			int finished = Interlocked.Increment(ref done);
			if (result.Outcome is Outcome.Fail)
			{
				bool expected = config.ExpectedFailures.Any(entry => entry.Matches(result));
				Console.WriteLine($"[{finished}/{work.Count}] {(expected ? "xfail" : "FAIL")} {peer.Id} {@case.Id}: {result.Message}");
			}
			else if (finished % 50 is 0)
			{
				Console.WriteLine($"[{finished}/{work.Count}]");
			}
		});

		RunRecord run = new(started, $"{RuntimeInformation.OSDescription} ({RuntimeInformation.OSArchitecture})", filter, filter is null, [.. peers.Select(static peer => new PeerInfo(peer.Id, peer.Name, peer.Version, peer.Location, peer.Capabilities))], results);
		run.Save(paths.Results);
		return Finish(paths, Analysis.Create(run, config));
	}

	private static int Check(InteropPaths paths, List<string> arguments)
	{
		if (arguments.Count > 0)
		{
			return Unknown(string.Join(' ', arguments));
		}

		if (!File.Exists(paths.Results))
		{
			throw new InvalidOperationException($"No {paths.Relative(paths.Results)}: run first (dotnet run --project eng/Interop -- run).");
		}

		return Finish(paths, Analysis.Create(RunRecord.Load(paths.Results), InteropConfig.Load(paths.Config)));
	}

	private static async Task<int> ListAsync(List<string> arguments, CancellationToken cancellationToken)
	{
		string? filter = CommandLine.TakeOption(arguments, "--case");
		List<Peer> peers = await DetectAsync(arguments, cancellationToken);
		foreach (InteropCase @case in Matrix.All.Where(@case => filter is null || Glob.MatchesAny(filter, @case.Id)))
		{
			IEnumerable<string> skips = peers.Select(peer => (peer, reason: peer.Limitation(@case))).Where(static item => item.reason is not null).Select(static item => $"{item.peer.Id}: {item.reason}");
			Console.WriteLine($"{@case.Id}{string.Concat(skips.Select(static skip => $"  [skip {skip}]"))}");
		}

		return 0;
	}

	private static async Task<int> CapabilitiesAsync(List<string> arguments, CancellationToken cancellationToken)
	{
		List<Peer> peers = await DetectAsync(arguments, cancellationToken);
		Console.WriteLine(JsonSerializer.Serialize([.. peers.Select(static peer => new PeerInfo(peer.Id, peer.Name, peer.Version, peer.Location, peer.Capabilities))], InteropJson.Default.ListPeerInfo));
		return 0;
	}

	/// <exception cref="InteropException">No peer is available, a requested peer is missing, or its name is unknown.</exception>
	private static async Task<List<Peer>> DetectAsync(List<string> arguments, CancellationToken cancellationToken)
	{
		string? named = CommandLine.TakeOption(arguments, "--peer");
		string[] names = named?.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries) ?? ["openssl", "gnutls"];
		string? openssl = CommandLine.TakeOption(arguments, "--openssl");
		string? gnutls = CommandLine.TakeOption(arguments, "--gnutls-cli");
		List<Peer> peers = [];
		foreach (string name in names)
		{
			Peer? peer = name switch
			{
				"openssl" => await OpenSslPeer.DetectAsync(openssl, cancellationToken),
				"gnutls" => await GnuTlsPeer.DetectAsync(gnutls, null, cancellationToken),
				_ => throw new InteropException($"Unknown peer {name}: openssl or gnutls.")
			};
			if (peer is null)
			{
				if (named is not null)
				{
					throw new InteropException($"No {name} found.");
				}

				await Console.Error.WriteLineAsync($"No {name} found; its cases do not run.");
				continue;
			}

			if (peer.Capabilities.Protocols.Count is 0 || peer.Capabilities.Suites.Count is 0)
			{
				throw new InteropException($"{peer.Id} reported no usable protocols or cipher suites for the test matrix.");
			}

			peers.Add(peer);
		}

		return peers.Count > 0 ? peers : throw new InteropException("No peer found: install OpenSSL or GnuTLS, or pass --openssl or --gnutls-cli.");
	}

	private static int Finish(InteropPaths paths, Analysis analysis)
	{
		string report = analysis.Markdown();
		File.WriteAllText(paths.Report, report);
		if (Environment.GetEnvironmentVariable("GITHUB_STEP_SUMMARY") is { Length: > 0 } summary)
		{
			File.AppendAllText(summary, report);
		}

		foreach (string problem in analysis.Problems)
		{
			Console.WriteLine(problem);
		}

		foreach (PeerInfo peer in analysis.Run.Peers)
		{
			Console.WriteLine($"{peer.Id}: {analysis.Summary(peer.Id)}.");
		}

		Console.WriteLine($"Report: {paths.Relative(paths.Report)}. {(analysis.Problems.Count is 0 ? "No problems." : $"{analysis.Problems.Count} problems.")}");
		return analysis.Problems.Count is 0 ? 0 : 1;
	}

	private static int Unknown(string command)
	{
		Console.Error.WriteLine($"Unknown command or option {command}.");
		Console.Error.WriteLine(Usage);
		return 2;
	}
}

internal sealed class InteropPaths(string root)
{
	public string Root { get; } = root;

	public string Config => Path.Combine(Root, "eng", "Interop", "interop_config.json");

	public string Output => Path.Combine(Root, "artifacts", "interop");

	public string Results => Path.Combine(Output, "results.json");

	public string Report => Path.Combine(Output, "report.md");

	public string Cases => Path.Combine(Output, "cases");

	public string Credentials => Path.Combine(Output, "credentials");

	public string Relative(string path)
	{
		return Path.GetRelativePath(Root, path).Replace('\\', '/');
	}
}
