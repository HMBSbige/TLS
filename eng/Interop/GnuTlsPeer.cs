using System.Globalization;
using System.Net.Security;
using System.Text.RegularExpressions;
using Tls;

namespace Interop;

internal sealed partial class GnuTlsPeer : Peer
{
	private const string Ccm = "+AES-128-CCM:+AES-256-CCM:+AES-128-CCM-8:+AES-256-CCM-8";

	/// <summary>What gnutls-serv takes from a connection as a command to request a client certificate, and what it answers once it has one.</summary>
	private const string Reauthenticate = "**REAUTH**\n";

	private const string Reauthenticated = "Successfully executed command\n";

	private static readonly (WireProtocol Protocol, string Name)[] VersionNames =
	[
		(WireProtocol.Tls12, "VERS-TLS1.2"),
		(WireProtocol.Tls13, "VERS-TLS1.3"),
		(WireProtocol.Dtls12, "VERS-DTLS1.2"),
		(WireProtocol.Dtls13, "VERS-DTLS1.3")
	];

	/// <remarks>GnuTLS lists GROUP-MLKEM768 and GROUP-MLKEM1024 too, but as parts of its hybrids, which TLS cannot negotiate alone.</remarks>
	private static readonly (TlsKeyExchangeGroup Group, string Name)[] GroupNames =
	[
		(TlsKeyExchangeGroup.Secp256r1, "GROUP-SECP256R1"),
		(TlsKeyExchangeGroup.Secp384r1, "GROUP-SECP384R1"),
		(TlsKeyExchangeGroup.Secp521r1, "GROUP-SECP521R1"),
		(TlsKeyExchangeGroup.X25519, "GROUP-X25519"),
		(TlsKeyExchangeGroup.X448, "GROUP-X448"),
		(TlsKeyExchangeGroup.X25519MLKEM768, "GROUP-X25519-MLKEM768"),
		(TlsKeyExchangeGroup.SecP256r1MLKEM768, "GROUP-SECP256R1-MLKEM768"),
		(TlsKeyExchangeGroup.SecP384r1MLKEM1024, "GROUP-SECP384R1-MLKEM1024")
	];

	private static readonly (TlsSignatureScheme Scheme, string PublicKey, string[] Names)[] SchemeNames =
	[
		(TlsSignatureScheme.RsaPssRsaeSha256, "RSA", ["RSA-PSS-RSAE-SHA256"]),
		(TlsSignatureScheme.RsaPkcs1Sha256, "RSA", ["RSA-SHA256"]),
		// The 1.2 ECDSA priority names specify only the hash, while the 1.3 names include the curve.
		(TlsSignatureScheme.EcdsaSecp256r1Sha256, "EC/ECDSA", ["ECDSA-SHA256", "ECDSA-SECP256R1-SHA256"]),
		(TlsSignatureScheme.EcdsaSecp384r1Sha384, "EC/ECDSA", ["ECDSA-SHA384", "ECDSA-SECP384R1-SHA384"]),
		(TlsSignatureScheme.Ed25519, "EdDSA (Ed25519)", ["EdDSA-Ed25519"]),
		(TlsSignatureScheme.Ed448, "EdDSA (Ed448)", ["EdDSA-Ed448"]),
		(TlsSignatureScheme.MLDsa44, "ML-DSA-44", ["ML-DSA-44"]),
		(TlsSignatureScheme.MLDsa65, "ML-DSA-65", ["ML-DSA-65"]),
		(TlsSignatureScheme.MLDsa87, "ML-DSA-87", ["ML-DSA-87"])
	];

	private readonly string _server;

	private GnuTlsPeer(string client, string server, string version, PeerCapabilities capabilities)
	{
		Location = client;
		_server = server;
		Version = version;
		Capabilities = capabilities;
	}

	public override string Name => "gnutls";

	public override string Version { get; }

	public override string Location { get; }

	public override PeerCapabilities Capabilities { get; }

	public override string ClientCertificateRequest => Reauthenticate;

	public override Func<string, string>? ServerEcho(InteropCase @case)
	{
		return static text => text is Reauthenticate ? Reauthenticated : text;
	}

	/// <summary>gnutls-serv reads MAX_BUFFER bytes less the terminating zero over UDP.</summary>
	public override int EchoPiece => 254;

	public override ServerStatus GetServerStatus(string output, string errors)
	{
		// The prefix precedes bind(). IPv6 can succeed even when the IPv4 port we need is taken.
		foreach (ReadOnlySpan<char> line in errors.AsSpan().EnumerateLines())
		{
			if (line.Contains("listening on IPv4 ", StringComparison.Ordinal))
			{
				if (line.Contains("Address already in use", StringComparison.Ordinal))
				{
					return ServerStatus.PortInUse;
				}

				return line.EndsWith("...done", StringComparison.Ordinal) ? ServerStatus.Listening : ServerStatus.Starting;
			}
		}

		return ServerStatus.Starting;
	}

	// gnutls-cli drops the tail of a stdin read larger than the negotiated record size.
	public override int? StdinPiece(InteropCase @case)
	{
		return @case.Feature is Feature.RecordSizeLimit ? 256 : base.StdinPiece(@case);
	}

	public override ResumptionStyle ClientResumption => ResumptionStyle.SingleProcess;

	public static async Task<GnuTlsPeer?> DetectAsync(string? client, string? server, CancellationToken cancellationToken)
	{
		client ??= FindOnPath("gnutls-cli");
		server ??= client is null ? null : Path.Join(Path.GetDirectoryName(client), "gnutls-serv" + Path.GetExtension(client));
		if (client is null || !File.Exists(server))
		{
			return null;
		}

		string version = VersionLine().Match(await RunToolAsync(client, ["--version"], cancellationToken)) switch
		{
			{ Success: true } match => match.Groups[1].Value,
			_ => throw new InteropException($"{client} --version printed no version.")
		};
		string list = await RunToolAsync(client, ["-l"], cancellationToken);
		string prioritized = await RunToolAsync(client, ["-l", "--priority", $"NORMAL:{Ccm}:+VERS-DTLS1.2"], cancellationToken);
		string clientHelp = await ReadHelpAsync(client, cancellationToken);
		string serverHelp = await ReadHelpAsync(server, cancellationToken);

		string[] protocols = ReadNames(list, "Protocols:");
		string[] groups = ReadNames(list, "Groups:");
		string[] compression = clientHelp.Contains("--compress-cert=", StringComparison.Ordinal) && serverHelp.Contains("--compress-cert=", StringComparison.Ordinal)
			? ReadNames(list, "Compression:")
			: [];
		string[] publicKeys = ReadNames(list, "Public Key Systems:");
		string[] signatures = ReadNames(prioritized, "PK-signatures:");

		// Priorities can name schemes whose public key backend is absent, notably ML-DSA.
		bool Listed(string name)
		{
			return signatures.Contains("SIGN-" + name);
		}

		PeerCapabilities capabilities = new()
		{
			Protocols = [.. VersionNames.Where(entry => protocols.Contains(entry.Name)).Select(static entry => entry.Protocol)],
			Suites = ReadSuites(prioritized),
			Groups = [.. GroupNames.Where(entry => groups.Contains(entry.Name)).Select(static entry => entry.Group)],
			Schemes = [.. SchemeNames.Where(entry => publicKeys.Contains(entry.PublicKey) && entry.Names.All(Listed)).Select(static entry => entry.Scheme)],
			CertificateCompression = [.. Enum.GetValues<TlsCertificateCompressionAlgorithm>().Where(algorithm => compression.Contains("COMP-" + algorithm.ToString().ToUpperInvariant()))],
			Ech = false,
			OcspStapling = clientHelp.Contains("--save-ocsp=", StringComparison.Ordinal) && serverHelp.Contains("--ocsp-response=", StringComparison.Ordinal),
			TrustAnchors = false,
			HandshakeLog = true
		};
		return new GnuTlsPeer(client, server, version, capabilities);
	}

	private static async Task<string> ReadHelpAsync(string program, CancellationToken cancellationToken)
	{
		string help = await RunToolAsync(program, ["--help"], cancellationToken);
		if (!help.Contains("--debug=", StringComparison.Ordinal))
		{
			throw new InteropException($"{program} --help lists no --debug option for handshake logging.");
		}

		return help;
	}

	private static string[] ReadNames(string list, string heading)
	{
		foreach (ReadOnlySpan<char> line in list.AsSpan().EnumerateLines())
		{
			if (line.StartsWith(heading, StringComparison.Ordinal))
			{
				return line[heading.Length..].ToString().Split(',', StringSplitOptions.TrimEntries);
			}
		}

		throw new InteropException($"gnutls-cli did not list '{heading}'.");
	}

	private static List<TlsCipherSuite> ReadSuites(string prioritized)
	{
		List<TlsCipherSuite> suites = [];
		foreach (Match match in SuiteCode().Matches(prioritized))
		{
			int high = int.Parse(match.Groups[1].ValueSpan, NumberStyles.HexNumber, CultureInfo.InvariantCulture);
			int low = int.Parse(match.Groups[2].ValueSpan, NumberStyles.HexNumber, CultureInfo.InvariantCulture);
			TlsCipherSuite suite = (TlsCipherSuite)(high << 8 | low);
			if (Matrix.Suites.Contains(suite))
			{
				suites.Add(suite);
			}
		}

		return suites;
	}

	public override string? Limitation(InteropCase @case)
	{
		return base.Limitation(@case) ?? @case switch
		{
			{ Feature: Feature.PeerCloses, Side: LibrarySide.Client } or { Feature: Feature.KeyUpdate, Side: LibrarySide.Client, Parameter: not "by-library" } => "gnutls-serv has no command that closes a connection or sends a KeyUpdate",
			{ Feature: Feature.LibraryCloses, Side: LibrarySide.Client, IsDatagram: true } => "gnutls-serv over UDP neither reports a close_notify nor answers one",
			_ => null
		};
	}

	public override PeerLaunch Server(CaseContext context)
	{
		InteropCase @case = context.Case;
		List<string> arguments = ["--port", context.Port.ToString(CultureInfo.InvariantCulture), "--echo", "--priority", Priority(@case, client: false)];
		AddCredential(arguments, context.ServerCredential, context.Directory);
		AddCommon(arguments, context);
		switch (@case.Feature)
		{
			case Feature.Alpn:
				arguments.AddRange("--alpn", "http/1.1");
				break;
			case Feature.Sni:
				arguments.AddRange("--sni-hostname", Credentials.ServerName, "--sni-hostname-fatal");
				break;
			case Feature.SessionIdResumption:
				arguments.Add("--noticket");
				break;
			case Feature.Psk:
				string passwords = Path.Combine(context.Directory, "psk.txt");
				File.WriteAllText(passwords, $"{CaseContext.PskIdentity}:{context.PskKeyHex}\n");
				arguments.AddRange("--pskpasswd", passwords);
				break;
			case Feature.OcspStapling:
				arguments.AddRange("--ocsp-response", context.StapledResponse.File);
				if (@case.StaplesRevocation)
				{
					// gnutls-serv refuses to load a response that revokes its certificate.
					arguments.Add("--ignore-ocsp-response-errors");
				}

				break;
		}

		if (@case.ClientCredential is not null)
		{
			arguments.AddRange("--verify-client-cert", "--x509cafile", context.Root.File);
		}

		// This option is about the handshake; the command requires a certificate all the same.
		arguments.Add(@case.ClientCredential is null || @case.Feature is Feature.PostHandshakeAuthentication ? "--disable-client-cert" : "--require-client-cert");

		return new PeerLaunch(_server, arguments, context.Directory);
	}

	public override PeerLaunch Client(CaseContext context, int connection)
	{
		InteropCase @case = context.Case;
		string host = @case.Feature is Feature.Sni ? Credentials.ServerName : "localhost";
		List<string> arguments = ["127.0.0.1", "--port", context.Port.ToString(CultureInfo.InvariantCulture), "--x509cafile", context.Root.File, "--verify-hostname", host, "--sni-hostname", host, "--priority", Priority(@case, client: true)];
		AddCommon(arguments, context);
		if (context.ClientCredential is { } client)
		{
			AddCredential(arguments, client, context.Directory);
		}

		switch (@case.Feature)
		{
			case Feature.HelloRetryRequest:
				arguments.Add("--single-key-share");
				break;
			case Feature.Alpn:
				arguments.AddRange("--alpn", "x-interop", "--alpn", "http/1.1");
				break;
			case Feature.TicketResumption:
				arguments.AddRange("--resume", "--waitresumption");
				break;
			case Feature.SessionIdResumption:
				arguments.AddRange("--resume", "--noticket");
				break;
			case Feature.PostHandshakeAuthentication:
				arguments.Add("--post-handshake-auth");
				break;
			case Feature.KeyUpdate:
				arguments.Add("--inline-commands");
				break;
			case Feature.Psk:
				arguments.AddRange("--pskusername", CaseContext.PskIdentity, "--pskkey", context.PskKeyHex);
				break;
			case Feature.OcspStapling:
				arguments.AddRange("--save-ocsp", StapledResponseFile(context));
				break;
		}

		return new PeerLaunch(Location, arguments, context.Directory);
	}

	public override (string Command, string? Done)? KeyUpdate(LibrarySide librarySide, bool requested)
	{
		return librarySide is LibrarySide.Server ? (requested ? "^rekey^\n" : "^rekey1^\n", "- Rekey was completed") : null;
	}

	public override bool SawCloseNotify(PeerProcess process, LibrarySide librarySide)
	{
		// gnutls-serv says nothing of a close_notify; the library sees its answer instead.
		return process.Output.Contains("- Peer has closed the GnuTLS connection", StringComparison.Ordinal);
	}

	/// <summary>
	/// gnutls-cli asks for a stapled response by default and saves the one that it received; it checks the response with the certificate, and fails the handshake for one that says that the certificate is revoked.
	/// </summary>
	public override bool AcceptedStapledResponse(PeerProcess process, CaseContext context)
	{
		string file = StapledResponseFile(context);
		return File.Exists(file) && File.ReadAllBytes(file).AsSpan().SequenceEqual(context.StapledResponse.Encoded);
	}

	/// <remarks>The tools log to stderr, which is not buffered, so killing them loses nothing.</remarks>
	public override async Task<IReadOnlyList<PeerHandshake>> EndAsync(PeerProcess process, CancellationToken cancellationToken)
	{
		await process.KillAsync();
		return ReadHandshakes(process.Errors, LogEvent(), static group => GroupNames.Single(entry => entry.Name == "GROUP-" + group).Group, static scheme => SchemeNames.Single(entry => entry.Names.Contains(scheme)).Scheme);
	}

	private static string StapledResponseFile(CaseContext context)
	{
		return Path.Combine(context.Directory, "ocsp.der");
	}

	private static string Priority(InteropCase @case, bool client)
	{
		string priority = $"NORMAL:-VERS-ALL:+{VersionNames.Single(entry => entry.Protocol == @case.Protocol).Name}";
		priority += @case switch
		{
			{ Suite: { } suite } => SuitePriority(suite),
			{ Group: { } group } => $":-GROUP-ALL{(client && @case.Feature is Feature.HelloRetryRequest ? ":+GROUP-X25519" : "")}:+{GroupNames.Single(entry => entry.Group == group).Name}",
			{ Feature: Feature.Signature, Scheme: { } scheme } when client => SignaturePriority(scheme, @case.ChainScheme12),
			// GnuTLS prefers certificates to a PSK in 1.2.
			{ Feature: Feature.Psk } => @case.Is13 ? ":+ECDHE-PSK" : ":-KX-ALL:+ECDHE-PSK",
			_ => ""
		};
		return priority;
	}

	private static string SignaturePriority(TlsSignatureScheme scheme, TlsSignatureScheme? chainScheme)
	{
		IEnumerable<string> names = SchemeNames.Where(entry => entry.Scheme == scheme || entry.Scheme == chainScheme).SelectMany(static entry => entry.Names);
		return ":-SIGN-ALL:+SIGN-" + string.Join(":+SIGN-", names);
	}

	private static string SuitePriority(TlsCipherSuite suite)
	{
		string name = suite.ToString();
		string cipher = name switch
		{
			_ when name.Contains("CHACHA20", StringComparison.Ordinal) => "CHACHA20-POLY1305",
			_ when name.Contains("AES_128_GCM", StringComparison.Ordinal) => "AES-128-GCM",
			_ when name.Contains("AES_256_GCM", StringComparison.Ordinal) => "AES-256-GCM",
			_ when name.Contains("AES_128_CCM_8", StringComparison.Ordinal) => "AES-128-CCM-8",
			_ when name.Contains("AES_256_CCM_8", StringComparison.Ordinal) => "AES-256-CCM-8",
			_ when name.Contains("AES_128_CCM", StringComparison.Ordinal) => "AES-128-CCM",
			_ when name.Contains("AES_256_CCM", StringComparison.Ordinal) => "AES-256-CCM",
			_ => throw new ArgumentException($"No GnuTLS cipher for {name}.", nameof(suite))
		};
		string exchange = name switch
		{
			_ when name.StartsWith("TLS_ECDHE_ECDSA_", StringComparison.Ordinal) => ":-KX-ALL:+ECDHE-ECDSA",
			_ when name.StartsWith("TLS_ECDHE_RSA_", StringComparison.Ordinal) => ":-KX-ALL:+ECDHE-RSA",
			_ => ""
		};
		return $":-CIPHER-ALL:+{cipher}{exchange}";
	}

	private static void AddCredential(List<string> arguments, Credential credential, string directory)
	{
		string file = credential.CertificateFile;
		if (credential.Intermediate is { } intermediate)
		{
			// GnuTLS takes the whole chain, leaf first, in a single PEM file.
			file = Path.Combine(directory, "chain.pem");
			File.WriteAllText(file, File.ReadAllText(credential.CertificateFile) + "\n" + File.ReadAllText(intermediate.File));
		}

		arguments.AddRange("--x509certfile", file, "--x509keyfile", credential.KeyFile);
	}

	private static void AddCommon(List<string> arguments, CaseContext context)
	{
		InteropCase @case = context.Case;
		arguments.AddRange("--debug", "4");
		if (@case.IsDatagram)
		{
			arguments.Add("--udp");
		}

		switch (@case)
		{
			case { Feature: Feature.RecordSizeLimit }:
				arguments.AddRange("--recordsize", "1024");
				break;
			case { Compression: { } compression }:
				arguments.AddRange("--compress-cert", compression.ToString().ToLowerInvariant());
				break;
		}
	}

	[GeneratedRegex(@"gnutls-cli (\d+\.\d+\.\d+)")]
	private static partial Regex VersionLine();

	/// <summary>Of the --debug 4 log, the ClientHello and Finished messages, the group that a HelloRetryRequest asks for, the one selected in the end, the request_update of a KeyUpdate, and the scheme of each signature made or verified.</summary>
	[GeneratedRegex(@"HSK\[\w+\]: (?:(?<hello>CLIENT HELLO)|(?<finished>FINISHED)|Selected group (?<group>[\w-]+)) |(?:requesting retry with group|HRR key share with) (?<retry>[\w-]+)|key update \((?<update>\d)\)|(?:handshake data|cert vrfy):? (?:using|picked) (?<scheme>[\w-]+)")]
	private static partial Regex LogEvent();

	[GeneratedRegex(@"\t0x([0-9a-fA-F]{2}), 0x([0-9a-fA-F]{2})\t")]
	private static partial Regex SuiteCode();
}
