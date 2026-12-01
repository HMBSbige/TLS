using System.Globalization;
using System.Net.Security;
using System.Text.RegularExpressions;
using Tls;

namespace Interop;

internal sealed partial class OpenSslPeer : Peer
{
	private const string AllTls13Suites = "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_CCM_SHA256:TLS_AES_128_CCM_8_SHA256";

	private const string PskSuite12 = "ECDHE-PSK-CHACHA20-POLY1305";

	/// <summary>OpenSSL 3 puts the CCM_8 suites, whose tags are 64 bits, below its default security level.</summary>
	private const string LowestSecurityLevel = "@SECLEVEL=0";

	private static readonly (TlsKeyExchangeGroup Group, string Name)[] GroupNames =
	[
		(TlsKeyExchangeGroup.Secp256r1, "secp256r1"),
		(TlsKeyExchangeGroup.Secp384r1, "secp384r1"),
		(TlsKeyExchangeGroup.Secp521r1, "secp521r1"),
		(TlsKeyExchangeGroup.X25519, "x25519"),
		(TlsKeyExchangeGroup.X448, "x448"),
		(TlsKeyExchangeGroup.X25519MLKEM768, "X25519MLKEM768"),
		(TlsKeyExchangeGroup.SecP256r1MLKEM768, "SecP256r1MLKEM768"),
		(TlsKeyExchangeGroup.SecP384r1MLKEM1024, "SecP384r1MLKEM1024")
	];

	private static readonly (TlsSignatureScheme Scheme, string Name)[] SchemeNames =
	[
		(TlsSignatureScheme.RsaPssRsaeSha256, "rsa_pss_rsae_sha256"),
		(TlsSignatureScheme.RsaPkcs1Sha256, "rsa_pkcs1_sha256"),
		(TlsSignatureScheme.EcdsaSecp256r1Sha256, "ecdsa_secp256r1_sha256"),
		(TlsSignatureScheme.EcdsaSecp384r1Sha384, "ecdsa_secp384r1_sha384"),
		(TlsSignatureScheme.Ed25519, "ed25519"),
		(TlsSignatureScheme.Ed448, "ed448")
	];

	/// <summary>OpenSSL suite names for the TLS and DTLS 1.2 -cipher option.</summary>
	private readonly Dictionary<TlsCipherSuite, string> _suiteNames;

	/// <summary>Whether s_client takes -ocsp_check_leaf (OpenSSL 3.6 and later), which fails the handshake unless a stapled response says that the leaf is good.</summary>
	private readonly bool _checksStapledResponse;

	private OpenSslPeer(string program, string version, PeerCapabilities capabilities, Dictionary<TlsCipherSuite, string> suiteNames, bool checksStapledResponse)
	{
		Location = program;
		Version = version;
		Capabilities = capabilities;
		_suiteNames = suiteNames;
		_checksStapledResponse = checksStapledResponse;
	}

	public override string Name => "openssl";

	public override string Version { get; }

	public override string Location { get; }

	public override PeerCapabilities Capabilities { get; }

	/// <summary>s_server -rev, which sends each line back reversed: it reads no stdin, which s_server on Windows reads before its socket.</summary>
	public override Func<string, string>? ServerEcho(InteropCase @case)
	{
		return RelaysStdio(@case) ? null : static text => string.Concat(text.Split('\n').Select(static line => line.Length is 0 ? "" : string.Concat(line.Reverse()) + "\n"));
	}

	public override string? CloseRequest => "CLOSE\n";

	/// <summary>On Windows, the tools wait a second on their socket before each read of a piped stdin.</summary>
	public override int MaxStdinBulk => OperatingSystem.IsWindows() ? 32 * 1024 : int.MaxValue;

	/// <summary>
	/// s_server and s_client of OpenSSL 4.1 read the datagrams of a burst off their socket, which then holds none, but print the last few only when the next datagram wakes them.
	/// </summary>
	public override bool HoldsLastDatagrams => true;

	/// <summary>On Windows, the tools take a piped stdin as always ready once select on their socket times out after a second, and block reading it.</summary>
	public override bool WaitsOnStdin => OperatingSystem.IsWindows();

	public override string ServerReadyMarker => "ACCEPT";

	public override ResumptionStyle ClientResumption => ResumptionStyle.SeparateProcesses;

	public static async Task<OpenSslPeer?> DetectAsync(string? program, CancellationToken cancellationToken)
	{
		program ??= FindOnPath("openssl");
		if (program is null)
		{
			return null;
		}

		string version = (await RunToolAsync(program, ["version"], cancellationToken)).Split(' ', StringSplitOptions.RemoveEmptyEntries) switch
		{
			["OpenSSL", { } number, ..] => number,
			_ => throw new InteropException($"{program} version printed no OpenSSL version.")
		};
		string help = await RunToolAsync(program, ["s_client", "-help"], cancellationToken);
		string serverHelp = await RunToolAsync(program, ["s_server", "-help"], cancellationToken);
		List<WireProtocol> protocols = [];
		foreach (WireProtocol protocol in Enum.GetValues<WireProtocol>())
		{
			if (HasOption(help, VersionOption(protocol)))
			{
				protocols.Add(protocol);
			}
		}

		string groups = await RunToolAsync(program, ["list", "-tls-groups"], cancellationToken);
		HashSet<string> groupList = new(groups.Split([':', '\n', ' '], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries), StringComparer.OrdinalIgnoreCase);

		List<TlsCipherSuite> suites = [];
		foreach (Match match in SuiteLine().Matches(await RunToolAsync(program, ["ciphers", "-stdname", "-s", "-tls1_3", "-ciphersuites", AllTls13Suites, "DEFAULT:" + LowestSecurityLevel], cancellationToken)))
		{
			if (Enum.TryParse(match.Groups["standard"].Value, out TlsCipherSuite suite) && Matrix.Suites.Contains(suite))
			{
				suites.Add(suite);
			}
		}

		Dictionary<TlsCipherSuite, string> suiteNames = [];
		foreach (Match match in SuiteLine().Matches(await RunToolAsync(program, ["ciphers", "-stdname", "-s", "-tls1_2", "ALL:COMPLEMENTOFALL:" + LowestSecurityLevel], cancellationToken)))
		{
			if (Enum.TryParse(match.Groups["standard"].Value, out TlsCipherSuite suite) && Matrix.Suites.Contains(suite))
			{
				suites.Add(suite);
				suiteNames[suite] = match.Groups["openssl"].Value;
			}
		}

		HashSet<string> disabled = new((await RunToolAsync(program, ["list", "-disabled"], cancellationToken)).Split('\n', StringSplitOptions.TrimEntries).Select(static line => line.TrimStart('-', ' ')), StringComparer.OrdinalIgnoreCase);
		PeerCapabilities capabilities = new()
		{
			Protocols = protocols,
			Suites = suites,
			Groups = [.. GroupNames.Where(entry => groupList.Contains(entry.Name)).Select(static entry => entry.Group)],
			Schemes = [.. SchemeNames.Select(static entry => entry.Scheme)],
			CertificateCompression = [.. Enum.GetValues<TlsCertificateCompressionAlgorithm>().Where(algorithm => !disabled.Contains(algorithm.ToString()))],
			Ech = help.Contains("-ech_config_list", StringComparison.Ordinal),
			OcspStapling = HasOption(help, "-status") && HasOption(serverHelp, "-status_file")
		};
		return new OpenSslPeer(program, version, capabilities, suiteNames, HasOption(help, "-ocsp_check_leaf"));
	}

	public override string? Limitation(InteropCase @case)
	{
		return base.Limitation(@case) ?? @case switch
		{
			{ Feature: Feature.RecordSizeLimit } => "OpenSSL implements no record_size_limit (RFC 8449)",
			{ Protocol: WireProtocol.Dtls13, Suite: TlsCipherSuite.TLS_AES_128_CCM_8_SHA256 } => "OpenSSL enables no TLS_AES_128_CCM_8_SHA256 in DTLS 1.3, where RFC 9147, Section 4.5.3 allows it only with safeguards against forgery",
			{ Side: LibrarySide.Client } when OperatingSystem.IsWindows() && RelaysStdio(@case) => "s_server on Windows blocks on a piped stdin before it serves its socket, and the case needs its stdin or DTLSv1_listen",
			{ Feature: Feature.Cookie, Side: LibrarySide.Client, Is13: true } => "s_server has no DTLS 1.3 cookie exchange: DTLSv1_listen, which -listen runs, takes DTLS 1.2 alone, and -stateless takes TLS alone",
			{ Feature: Feature.PeerCloses, Side: LibrarySide.Client } when RelaysStdio(@case) => "s_server closes its socket before its close_notify when its stdin ends, and -rev, which closes properly on request, takes no DTLS",
			{ Feature: Feature.LibraryCloses, Side: LibrarySide.Server } when OperatingSystem.IsWindows() => "s_client on Windows blocks on a piped stdin once its socket is quiet for a second, so a close_notify waits for input",
			{ Feature: Feature.PacketLoss, Side: LibrarySide.Server, Protocol: WireProtocol.Dtls13 } when OperatingSystem.IsWindows() => "s_client on Windows blocks on a piped stdin once its socket is quiet for a second, as the lost datagrams leave it, so the handshake waits for input",
			_ => null
		};
	}

	public override PeerLaunch Server(CaseContext context)
	{
		InteropCase @case = context.Case;
		Credential credential = context.ServerCredential;
		List<string> arguments = ["s_server", "-accept", $"127.0.0.1:{context.Port}", "-naccept", @case.Connections.ToString(CultureInfo.InvariantCulture), VersionOption(@case.Protocol), "-cert", credential.CertificateFile, "-key", credential.KeyFile];
		if (!RelaysStdio(@case))
		{
			arguments.Add("-rev");
		}

		AddCommon(arguments, context);
		switch (@case.Feature)
		{
			case Feature.HelloRetryRequest:
				arguments.AddRange("-groups", "secp256r1");
				break;
			case Feature.Alpn:
				arguments.AddRange("-alpn", "http/1.1");
				break;
			case Feature.Sni:
				arguments.AddRange("-servername", Credentials.ServerName, "-servername_fatal", "-cert2", credential.CertificateFile, "-key2", credential.KeyFile);
				break;
			case Feature.SessionIdResumption:
				arguments.Add("-no_ticket");
				break;
			case Feature.MutualAuthentication:
				arguments.AddRange("-Verify", "1", "-verify_return_error", "-CAfile", context.Credentials.RootFile);
				break;
			case Feature.Cookie:
				arguments.Add("-listen");
				break;
			case Feature.CertificateCompression:
				arguments.Add("-cert_comp");
				break;
			case Feature.Ech:
				arguments.AddRange("-ech_key", context.PeerEchKeyFile ?? throw new InvalidOperationException("The case made no ECH key for the peer's server."));
				break;
			case Feature.OcspStapling:
				arguments.AddRange("-status_file", context.StapledResponse.File);
				break;
		}

		return new PeerLaunch(Location, arguments, context.Directory);
	}

	public override PeerLaunch Client(CaseContext context, int connection)
	{
		InteropCase @case = context.Case;
		string host = @case.Feature is Feature.Sni or Feature.Ech ? Credentials.ServerName : "localhost";
		List<string> arguments = ["s_client", "-connect", $"127.0.0.1:{context.Port}", VersionOption(@case.Protocol), "-CAfile", context.Credentials.RootFile, "-verify_return_error", "-verify_hostname", host, "-servername", host];
		AddCommon(arguments, context);
		string session = Path.Combine(context.Directory, "session.pem");
		switch (@case.Feature)
		{
			case Feature.Signature:
				arguments.AddRange("-sigalgs", string.Join(':', SchemeNames.Where(entry => entry.Scheme == @case.Scheme || entry.Scheme == @case.ChainScheme12).Select(static entry => entry.Name)));
				break;
			case Feature.HelloRetryRequest:
				// Only the first group gets a key share, forcing the secp256r1-only server to request a retry.
				arguments.AddRange("-groups", "x25519:secp256r1");
				break;
			case Feature.Alpn:
				arguments.AddRange("-alpn", "x-interop,http/1.1");
				break;
			case Feature.TicketResumption or Feature.SessionIdResumption:
				arguments.AddRange(connection is 0 ? "-sess_out" : "-sess_in", session);
				if (@case.Feature is Feature.SessionIdResumption)
				{
					arguments.Add("-no_ticket");
				}

				break;
			case Feature.MutualAuthentication:
				arguments.AddRange("-cert", context.ClientCredential.CertificateFile, "-key", context.ClientCredential.KeyFile);
				break;
			case Feature.MaxFragmentLength:
				arguments.AddRange("-maxfraglen", "1024");
				break;
			case Feature.Ech:
				arguments.AddRange("-ech_config_list", Convert.ToBase64String(context.LibraryEchConfigList ?? throw new InvalidOperationException("The case made no ECHConfigList for the peer's client.")));
				break;
			case Feature.OcspStapling:
				arguments.Add("-status");
				// OpenSSL 4.1.0 checks the leaf's status as the Certificate arrives, so in (D)TLS 1.2, whose CertificateStatus follows it, -ocsp_check_leaf finds no response and fails the handshake, also against s_server.
				if (_checksStapledResponse && @case.Is13)
				{
					arguments.Add("-ocsp_check_leaf");
				}

				break;
		}

		return new PeerLaunch(Location, arguments, context.Directory);
	}

	public override (string Command, string? Done)? KeyUpdate(LibrarySide librarySide, bool requested)
	{
		// s_client reports the command on stderr; s_server reports it with printf, whose buffer reaches a pipe only at its exit.
		return (requested ? "K\n" : "k\n", librarySide is LibrarySide.Server ? "KEYUPDATE" : null);
	}

	public override bool SawCloseNotify(PeerProcess process, LibrarySide librarySide)
	{
		return librarySide is LibrarySide.Server
			? process.Output.Contains("closed\n", StringComparison.Ordinal)
			: process.Output.Contains("DONE\n", StringComparison.Ordinal) || process.Errors.Contains("CONNECTION CLOSED", StringComparison.Ordinal);
	}

	/// <summary>
	/// s_client prints the response that it received, and the serial number of each SingleResponse in it with its status on the next line.
	/// With -ocsp_check_leaf, in (D)TLS 1.3, the handshake also failed unless the response was good and the root's.
	/// </summary>
	public override bool AcceptedStapledResponse(PeerProcess process, CaseContext context)
	{
		string serial = Convert.ToHexString(context.ServerCredential.Certificate.SerialNumber.Span.TrimStart((byte)0));
		return Regex.IsMatch(process.Output, $@"^\s*Serial Number: {serial}\r?\n\s*Cert Status: good\r?$", RegexOptions.Multiline);
	}

	public override bool SavedSession(CaseContext context)
	{
		FileInfo session = new(Path.Combine(context.Directory, "session.pem"));
		return session is { Exists: true, Length: > 0 };
	}

	public override async Task<byte[]> CreateEchKeyAsync(CaseContext context, CancellationToken cancellationToken)
	{
		string file = Path.Combine(context.Directory, "ech.pem");
		_ = await RunToolAsync(Location, ["ech", "-public_name", Credentials.EchPublicName, "-out", file], cancellationToken);
		context.PeerEchKeyFile = file;
		Match block = EchConfigBlock().Match(await File.ReadAllTextAsync(file, cancellationToken));
		return block.Success ? Convert.FromBase64String(block.Groups["body"].Value) : throw new InteropException($"{file} holds no ECHCONFIG.");
	}

	private static bool HasOption(string help, string option)
	{
		return Regex.IsMatch(help, $@"^\s*{option}\s", RegexOptions.Multiline);
	}

	/// <summary>Whether the server relays stdin rather than run -rev: for the KeyUpdate it sends on command, and in DTLS, which -rev does not take.</summary>
	private static bool RelaysStdio(InteropCase @case)
	{
		return @case.IsDatagram || @case.Feature is Feature.KeyUpdate;
	}

	private static string VersionOption(WireProtocol protocol)
	{
		return protocol switch
		{
			WireProtocol.Tls12 => "-tls1_2",
			WireProtocol.Tls13 => "-tls1_3",
			WireProtocol.Dtls12 => "-dtls1_2",
			WireProtocol.Dtls13 => "-dtls1_3"
		};
	}

	private void AddCommon(List<string> arguments, CaseContext context)
	{
		InteropCase @case = context.Case;
		switch (@case)
		{
			case { Suite: { } suite } when @case.Is13:
				arguments.AddRange("-ciphersuites", suite.ToString(), "-cipher", "DEFAULT:" + LowestSecurityLevel);
				break;
			case { Suite: { } suite }:
				arguments.AddRange("-cipher", $"{_suiteNames[suite]}:{LowestSecurityLevel}");
				break;
			case { Group: { } group }:
				arguments.AddRange("-groups", GroupNames.Single(entry => entry.Group == group).Name);
				break;
			case { Feature: Feature.Psk }:
				arguments.AddRange("-psk", context.PskKeyHex, "-psk_identity", CaseContext.PskIdentity);
				if (!@case.Is13)
				{
					arguments.AddRange("-cipher", PskSuite12);
				}

				break;
		}
	}

	[GeneratedRegex(@"^(?<standard>TLS_\w+)\s+-\s+(?<openssl>\S+)", RegexOptions.Multiline)]
	private static partial Regex SuiteLine();

	[GeneratedRegex(@"-----BEGIN ECHCONFIG-----(?<body>[^-]+)-----END ECHCONFIG-----")]
	private static partial Regex EchConfigBlock();
}
