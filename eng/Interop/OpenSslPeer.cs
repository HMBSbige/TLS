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
		(TlsKeyExchangeGroup.SecP384r1MLKEM1024, "SecP384r1MLKEM1024"),
		(TlsKeyExchangeGroup.MLKEM512, "MLKEM512"),
		(TlsKeyExchangeGroup.MLKEM768, "MLKEM768"),
		(TlsKeyExchangeGroup.MLKEM1024, "MLKEM1024")
	];

	private static readonly (TlsSignatureScheme Scheme, string Name)[] SchemeNames =
	[
		(TlsSignatureScheme.RsaPssRsaeSha256, "rsa_pss_rsae_sha256"),
		(TlsSignatureScheme.RsaPkcs1Sha256, "rsa_pkcs1_sha256"),
		(TlsSignatureScheme.EcdsaSecp256r1Sha256, "ecdsa_secp256r1_sha256"),
		(TlsSignatureScheme.EcdsaSecp384r1Sha384, "ecdsa_secp384r1_sha384"),
		(TlsSignatureScheme.Ed25519, "ed25519"),
		(TlsSignatureScheme.Ed448, "ed448"),
		(TlsSignatureScheme.MLDsa44, "mldsa44"),
		(TlsSignatureScheme.MLDsa65, "mldsa65"),
		(TlsSignatureScheme.MLDsa87, "mldsa87")
	];

	/// <summary>OpenSSL suite names for the TLS and DTLS 1.2 -cipher option.</summary>
	private readonly Dictionary<TlsCipherSuite, string> _suiteNames;

	/// <summary>Whether s_client takes -ocsp_check_leaf (OpenSSL 3.6 and later), which fails the handshake unless a stapled response says that the leaf is good.</summary>
	private readonly bool _checksStapledResponse;

	/// <summary>Whether a trace shows a DTLS message as it was sent: before OpenSSL 3.5.1, the header of each fragment after the first overwrites a part of the message before the trace shows it.</summary>
	private readonly bool _tracesFragments;

	private OpenSslPeer(string program, string version, PeerCapabilities capabilities, Dictionary<TlsCipherSuite, string> suiteNames, bool checksStapledResponse)
	{
		Location = program;
		Version = version;
		Capabilities = capabilities;
		_suiteNames = suiteNames;
		_checksStapledResponse = checksStapledResponse;
		_tracesFragments = System.Version.TryParse(version.Split('-')[0], out Version? number) && number >= new Version(3, 5, 1);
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

	public override string ClientCertificateRequest => "c\n";

	/// <summary>On Windows, the tools wait a second on their socket before each read of a piped stdin.</summary>
	public override int MaxStdinBulk => OperatingSystem.IsWindows() ? 32 * 1024 : int.MaxValue;

	/// <summary>When a handshake message arrives again, s_server and s_client read on from their blocking socket until another datagram comes, and take no stdin meanwhile.</summary>
	public override bool GetsExtraDatagrams => true;

	/// <summary>On Windows, the tools take a piped stdin as always ready and block reading it: s_client once its socket is quiet for a second, and s_server before each read of its socket.</summary>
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

		// OpenSSL lists its groups since 3.5, which brought ML-KEM, and its schemes since 3.4, before ML-DSA; an older one has every other name of the tables.
		HashSet<string>? groups = await ListAsync(program, "-tls-groups", cancellationToken);
		HashSet<string>? schemes = await ListAsync(program, "-tls-signature-algorithms", cancellationToken);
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
			Groups = [.. GroupNames.Where(entry => groups?.Contains(entry.Name) ?? !entry.Name.Contains("MLKEM", StringComparison.Ordinal)).Select(static entry => entry.Group)],
			Schemes = [.. SchemeNames.Where(entry => schemes?.Contains(entry.Name) ?? !entry.Name.StartsWith("mldsa", StringComparison.Ordinal)).Select(static entry => entry.Scheme)],
			CertificateCompression = HasOption(serverHelp, "-cert_comp") ? [.. Enum.GetValues<TlsCertificateCompressionAlgorithm>().Where(algorithm => !disabled.Contains(algorithm.ToString()))] : [],
			Ech = help.Contains("-ech_config_list", StringComparison.Ordinal),
			OcspStapling = HasOption(help, "-status") && HasOption(serverHelp, "-status_file"),
			HandshakeLog = HasOption(help, "-trace") && HasOption(serverHelp, "-trace")
		};
		return new OpenSslPeer(program, version, capabilities, suiteNames, HasOption(help, "-ocsp_check_leaf"));
	}

	public override string? Limitation(InteropCase @case)
	{
		return base.Limitation(@case) ?? @case switch
		{
			{ Feature: Feature.RecordSizeLimit } => "OpenSSL implements no record_size_limit (RFC 8449)",
			{ Protocol: WireProtocol.Dtls13, Suite: TlsCipherSuite.TLS_AES_128_CCM_8_SHA256 } => "OpenSSL enables no TLS_AES_128_CCM_8_SHA256 in DTLS 1.3, where RFC 9147, Section 4.5.3 allows it only with safeguards against forgery",
			{ Feature: Feature.PeerCloses, Side: LibrarySide.Client } when RelaysStdio(@case) => "s_server closes its socket before its close_notify when its stdin ends, and -rev, which closes properly on request, takes no DTLS",
			{ Feature: Feature.BulkData, Side: LibrarySide.Client } when OperatingSystem.IsWindows() && RelaysStdio(@case) => "s_server on Windows blocks on a piped stdin before each read of its socket, which takes one record, too slowly for bulk data",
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
		if (@case.ClientCredential is not null)
		{
			arguments.AddRange("-CAfile", context.Credentials.RootFile);
			// -verify_return_error alone already has s_server 4 request a certificate in the handshake.
			if (@case.Feature is not Feature.PostHandshakeAuthentication)
			{
				arguments.AddRange("-Verify", "1", "-verify_return_error");
			}
		}

		switch (@case.Feature)
		{
			case Feature.Alpn:
				arguments.AddRange("-alpn", "http/1.1");
				break;
			case Feature.Sni:
				arguments.AddRange("-servername", Credentials.ServerName, "-servername_fatal", "-cert2", credential.CertificateFile, "-key2", credential.KeyFile);
				break;
			case Feature.SessionIdResumption:
				arguments.Add("-no_ticket");
				break;
			// DTLSv1_listen, which -listen runs, takes DTLS 1.2 alone; in DTLS 1.3 s_server always sends a cookie.
			case Feature.Cookie when !@case.Is13:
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

		return Launch(arguments, context, "trace.txt");
	}

	public override PeerLaunch Client(CaseContext context, int connection)
	{
		InteropCase @case = context.Case;
		string host = @case.Feature is Feature.Sni or Feature.Ech ? Credentials.ServerName : "localhost";
		List<string> arguments = ["s_client", "-connect", $"127.0.0.1:{context.Port}", VersionOption(@case.Protocol), "-CAfile", context.Credentials.RootFile, "-verify_return_error", "-verify_hostname", host, "-servername", host];
		AddCommon(arguments, context);
		if (context.ClientCredential is { } client)
		{
			arguments.AddRange("-cert", client.CertificateFile, "-key", client.KeyFile);
		}

		string session = Path.Combine(context.Directory, "session.pem");
		switch (@case.Feature)
		{
			case Feature.Signature:
				arguments.AddRange("-sigalgs", string.Join(':', SchemeNames.Where(entry => entry.Scheme == @case.Scheme || entry.Scheme == @case.ChainScheme12).Select(static entry => entry.Name)));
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
			case Feature.PostHandshakeAuthentication:
				arguments.Add("-enable_pha");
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

		return Launch(arguments, context, $"trace-{connection}.txt");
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

	/// <remarks>The tools write the end of a trace only as they exit, which the end of their stdin or of the last connection has them do.</remarks>
	public override async Task<IReadOnlyList<PeerHandshake>> EndAsync(PeerProcess process, CancellationToken cancellationToken)
	{
		string file = process.Launch.LogFile ?? throw new InvalidOperationException("The tool traces to no file.");
		process.CloseInput();
		if (await process.WaitForExitAsync(ToolTimeout, cancellationToken) is null)
		{
			throw new InteropException($"The peer did not exit within {ToolTimeout.TotalSeconds:0} s of the last connection, so its trace is incomplete.");
		}

		// Without -verify_return_error, s_server keeps a client that it cannot verify.
		if (process.Errors.Contains("verify error:", StringComparison.Ordinal))
		{
			throw new InteropException("The peer did not verify the library's certificate.");
		}

		string trace = (await File.ReadAllTextAsync(file, cancellationToken)).ReplaceLineEndings("\n");
		return ReadHandshakes(trace, TraceEvent(), static group => (TlsKeyExchangeGroup)ushort.Parse(group, CultureInfo.InvariantCulture), static scheme => (TlsSignatureScheme)ushort.Parse(scheme, NumberStyles.HexNumber, CultureInfo.InvariantCulture));
	}

	public override async Task<byte[]> CreateEchKeyAsync(CaseContext context, CancellationToken cancellationToken)
	{
		string file = Path.Combine(context.Directory, "ech.pem");
		_ = await RunToolAsync(Location, ["ech", "-public_name", Credentials.EchPublicName, "-out", file], cancellationToken);
		context.PeerEchKeyFile = file;
		Match block = EchConfigBlock().Match(await File.ReadAllTextAsync(file, cancellationToken));
		return block.Success ? Convert.FromBase64String(block.Groups["body"].Value) : throw new InteropException($"{file} holds no ECHCONFIG.");
	}

	/// <summary>The names that an option of openssl list prints, or null when this version lacks the option.</summary>
	private static async Task<HashSet<string>?> ListAsync(string program, string option, CancellationToken cancellationToken)
	{
		return HasOption(await RunToolAsync(program, ["list", "-help"], cancellationToken), option)
			? new((await RunToolAsync(program, ["list", option], cancellationToken)).Split([':', '\n', ' '], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries), StringComparer.OrdinalIgnoreCase)
			: null;
	}

	private static bool HasOption(string help, string option)
	{
		return Regex.IsMatch(help, $@"^\s*{option}\s", RegexOptions.Multiline);
	}

	/// <summary>Whether the server relays stdin rather than run -rev: for the KeyUpdate or CertificateRequest it sends on command, and in DTLS, which -rev does not take.</summary>
	private static bool RelaysStdio(InteropCase @case)
	{
		return @case.IsDatagram || @case.Feature is Feature.KeyUpdate or Feature.PostHandshakeAuthentication;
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

	/// <summary>Has the tool trace its handshakes to a file of its own, apart from the data that it prints.</summary>
	private PeerLaunch Launch(List<string> arguments, CaseContext context, string trace)
	{
		if (!Capabilities.HandshakeLog)
		{
			return new PeerLaunch(Location, arguments, context.Directory);
		}

		if (context.Case.IsDatagram && !_tracesFragments)
		{
			// Room for every message in one fragment.
			arguments.AddRange("-mtu", "16384");
		}

		string file = Path.Combine(context.Directory, trace);
		arguments.AddRange("-trace", "-msgfile", file);
		return new PeerLaunch(Location, arguments, context.Directory, file);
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
				string name = GroupNames.Single(entry => entry.Group == group).Name;
				// s_client sends a key share of its first group alone.
				arguments.AddRange("-groups", @case is { Feature: Feature.HelloRetryRequest, Side: LibrarySide.Server } ? $"x25519:{name}" : name);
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

	/// <summary>
	/// Of a -trace, the ClientHello and Finished messages, the group in a ServerHello or ServerKeyExchange, the request_update of a KeyUpdate, and the handshake signatures.
	/// A HelloRetryRequest is a ServerHello whose key_share, if any, is the two bytes of the group that it asks for.
	/// Groups and schemes are read by their code points; the signature algorithm of a certificate has none there.
	/// </summary>
	[GeneratedRegex(@"^ +(?:(?:(?<hello>ClientHello)|(?<finished>Finished)), Length=|Server(?:Hello|KeyExchange), Length=.*\n(?:(?! +\w+, Length=) .*\n)*? +(?:extension_type=key_share\(51\), length=2\n +NamedGroup: .*\((?<retry>\d+)\)|(?:NamedGroup|named_curve): .*\((?<group>\d+)\))|update_(?:not_)?requested \((?<update>\d)\)|Signature Algorithm: .*\(0x(?<scheme>[0-9a-f]{4})\)\n +Signature \(len=\d+\): (?<signature>\w+))", RegexOptions.Multiline)]
	private static partial Regex TraceEvent();

	[GeneratedRegex(@"-----BEGIN ECHCONFIG-----(?<body>[^-]+)-----END ECHCONFIG-----")]
	private static partial Regex EchConfigBlock();
}
