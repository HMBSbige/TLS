using CryptoBase.X509;
using System.Globalization;
using System.Net.Security;
using System.Security.Cryptography;
using System.Text.RegularExpressions;
using Tls;

namespace Interop;

internal sealed partial class OpenSslPeer : Peer
{
	private const string PskSuite12 = "ECDHE-PSK-CHACHA20-POLY1305";

	/// <summary>OpenSSL puts the CCM_8 suites, whose tags are 64 bits, below its default security level.</summary>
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

	/// <summary>OpenSSL suite names for -cipher (1.2) and -ciphersuites (1.3).</summary>
	private readonly Dictionary<TlsCipherSuite, string> _suiteNames;

	/// <summary>Whether s_client takes -ocsp_check_leaf, which fails the handshake unless a stapled response says that the leaf is good.</summary>
	private readonly bool _checksStapledResponse;

	private readonly bool _sendsChain;

	private OpenSslPeer(string program, string version, PeerCapabilities capabilities, Dictionary<TlsCipherSuite, string> suiteNames, bool checksStapledResponse, bool sendsChain)
	{
		Location = program;
		Version = version;
		Capabilities = capabilities;
		_suiteNames = suiteNames;
		_checksStapledResponse = checksStapledResponse;
		_sendsChain = sendsChain;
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

	public override ServerStatus GetServerStatus(string output, string errors)
	{
		if (errors.Contains("Address already in use", StringComparison.Ordinal))
		{
			return ServerStatus.PortInUse;
		}

		return output.Contains("ACCEPT", StringComparison.Ordinal) || errors.Contains("ACCEPT", StringComparison.Ordinal)
			? ServerStatus.Listening : ServerStatus.Starting;
	}

	public override int? StdinPiece(InteropCase @case)
	{
		return WaitsOnStdin ? null : base.StdinPiece(@case);
	}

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
		HashSet<string> client = await OptionsAsync("s_client");
		HashSet<string> server = await OptionsAsync("s_server");
		HashSet<string> groups = await ListAsync("-tls-groups");
		HashSet<string> schemes = await ListAsync("-tls-signature-algorithms");

		// The cipher list alone does not include the non-default TLS 1.3 suites.
		string ciphers = await RunToolAsync(program, ["ciphers", "-stdname", "-s", "-ciphersuites", string.Join(':', Matrix.Suites13), "ALL:COMPLEMENTOFALL:" + LowestSecurityLevel], cancellationToken);
		Dictionary<TlsCipherSuite, string> suiteNames = [];
		foreach (Match match in SuiteLine().Matches(ciphers))
		{
			if (Enum.TryParse(match.Groups["standard"].Value, out TlsCipherSuite suite) && Matrix.Suites.Contains(suite))
			{
				suiteNames[suite] = match.Groups["openssl"].Value;
			}
		}

		HashSet<string>? disabled = server.Contains("-cert_comp") ? await ListAsync("-disabled") : null;
		PeerCapabilities capabilities = new()
		{
			Protocols = [.. Enum.GetValues<WireProtocol>().Where(protocol => Both(VersionOption(protocol)))],
			Suites = [.. suiteNames.Keys],
			Groups = [.. GroupNames.Where(entry => groups.Contains(entry.Name)).Select(static entry => entry.Group)],
			Schemes = [.. SchemeNames.Where(entry => schemes.Contains(entry.Name)).Select(static entry => entry.Scheme)],
			CertificateCompression = disabled is null ? [] : [.. Enum.GetValues<TlsCertificateCompressionAlgorithm>().Where(algorithm => !disabled.Contains(algorithm.ToString()))],
			Ech = client.Contains("-ech_config_list") && server.Contains("-ech_key"),
			OcspStapling = client.Contains("-status") && server.Contains("-status_file"),
			TrustAnchors = client.Contains("-request-tais") && server.Contains("-tai_chains"),
			HandshakeLog = Both("-trace") && Both("-msgfile")
		};
		return new OpenSslPeer(program, version, capabilities, suiteNames, client.Contains("-ocsp_check_leaf"), Both("-cert_chain"));

		bool Both(string option)
		{
			return client.Contains(option) && server.Contains(option);
		}

		async Task<HashSet<string>> OptionsAsync(string command)
		{
			string help = await RunToolAsync(program, [command, "-help"], cancellationToken);
			return new(OptionLine().Matches(help).Select(static match => match.Groups[1].Value), StringComparer.Ordinal);
		}

		async Task<HashSet<string>> ListAsync(string option)
		{
			string names = await RunToolAsync(program, ["list", option], cancellationToken);
			return new(names.Split([':', '\n', ' ', '\t'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries), StringComparer.OrdinalIgnoreCase);
		}
	}

	public override string? Limitation(InteropCase @case)
	{
		return base.Limitation(@case) ?? @case switch
		{
			{ Feature: Feature.RecordSizeLimit } => "OpenSSL implements no record_size_limit (RFC 8449)",
			{ HasMLDsaIntermediate: true } when !_sendsChain && (@case.Side is LibrarySide.Client || @case.ClientCredential is not null) => "OpenSSL lacks -cert_chain",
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
		List<string> arguments = ["s_server", "-accept", $"127.0.0.1:{context.Port}", "-naccept", @case.Connections.ToString(CultureInfo.InvariantCulture), VersionOption(@case.Protocol)];
		AddCredential(arguments, credential);
		if (!RelaysStdio(@case))
		{
			arguments.Add("-rev");
		}

		AddCommon(arguments, context);
		if (@case.ClientCredential is not null)
		{
			arguments.AddRange(TrustArguments(context));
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
			case Feature.TrustAnchors:
				arguments.AddRange(PathArguments(context.Credentials.TrustAnchors.Server));
				break;
		}

		return Launch(arguments, context, "trace.txt");
	}

	public override PeerLaunch Client(CaseContext context, int connection)
	{
		InteropCase @case = context.Case;
		string host = @case.Feature is Feature.Sni or Feature.Ech ? Credentials.ServerName : "localhost";
		List<string> arguments = ["s_client", "-connect", $"127.0.0.1:{context.Port}", VersionOption(@case.Protocol), .. TrustArguments(context), "-verify_return_error", "-verify_hostname", host, "-servername", host];
		AddCommon(arguments, context);
		if (context.ClientCredential is { } client)
		{
			AddCredential(arguments, client);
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
			case Feature.Ech:
				arguments.AddRange("-ech_config_list", Convert.ToBase64String(context.LibraryEchConfigList ?? throw new InvalidOperationException("The case made no ECHConfigList for the peer's client.")));
				break;
			case Feature.OcspStapling:
				arguments.Add("-status");
				// In (D)TLS 1.2 the stapled response arrives in CertificateStatus, after -ocsp_check_leaf runs.
				if (_checksStapledResponse && @case.Is13)
				{
					arguments.Add("-ocsp_check_leaf");
				}

				break;
			case Feature.TrustAnchors when @case.ClientCredential is not null:
				arguments.AddRange(PathArguments(context.Credentials.TrustAnchors.Client));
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

		return ReadHandshakes(await ReadTraceAsync(process, cancellationToken), TraceEvent(), static group => (TlsKeyExchangeGroup)ushort.Parse(group, CultureInfo.InvariantCulture), static scheme => (TlsSignatureScheme)ushort.Parse(scheme, NumberStyles.HexNumber, CultureInfo.InvariantCulture));
	}

	public override async Task<IReadOnlyList<TrustAnchorMessage>> ReadTrustAnchorsAsync(PeerProcess process, CancellationToken cancellationToken)
	{
		List<TrustAnchorMessage> messages = [];
		foreach (Match message in TraceMessage().Matches(await ReadTraceAsync(process, cancellationToken)))
		{
			string body = message.Groups["body"].Value;
			Match extension = TrustAnchorsExtension().Match(body);
			string? ids = extension.Success ? string.Join(' ', extension.Groups["id"].Captures.Select(static id => TrustAnchorId.Decode(Convert.FromHexString(id.ValueSpan)))) : null;
			string? leaf = PemEncoding.TryFind(body, out PemFields certificate) ? body[certificate.Base64Data].ReplaceLineEndings("") : null;
			TrustAnchorMessage read = new(message.Groups["name"].Value, ids, leaf);
			// DTLS sends messages again, and a ClientHello after a HelloRetryRequest differs in nothing that is read here.
			if (!messages.Contains(read))
			{
				messages.Add(read);
			}
		}

		return messages;
	}

	public override async Task<byte[]> CreateEchKeyAsync(CaseContext context, CancellationToken cancellationToken)
	{
		string file = Path.Combine(context.Directory, "ech.pem");
		_ = await RunToolAsync(Location, ["ech", "-public_name", Credentials.EchPublicName, "-out", file], cancellationToken);
		context.PeerEchKeyFile = file;
		Match block = EchConfigBlock().Match(await File.ReadAllTextAsync(file, cancellationToken));
		return block.Success ? Convert.FromBase64String(block.Groups["body"].Value) : throw new InteropException($"{file} holds no ECHCONFIG.");
	}

	private static async Task<string> ReadTraceAsync(PeerProcess process, CancellationToken cancellationToken)
	{
		string file = process.Launch.LogFile ?? throw new InvalidOperationException("The tool traces to no file.");
		return (await File.ReadAllTextAsync(file, cancellationToken)).ReplaceLineEndings("\n");
	}

	private static void AddCredential(List<string> arguments, Credential credential)
	{
		arguments.AddRange("-cert", credential.CertificateFile, "-key", credential.KeyFile);
		if (credential.Intermediate is { } intermediate)
		{
			arguments.AddRange("-cert_chain", intermediate.File);
		}
	}

	/// <summary>Has a tool trust the library's certificate and, in a trust anchor case, ask for it, which the options of a Merkle Tree CA do too.</summary>
	private static IEnumerable<string> TrustArguments(CaseContext context)
	{
		if (context.Case.TrustAnchorPath is not { } path)
		{
			return ["-CAfile", context.Root.File];
		}

		TrustAnchorCredentials anchors = context.Credentials.TrustAnchors;
		return path switch
		{
			TrustAnchorPath.Landmark => ["-mtc_cas", anchors.AuthorityFile, "-mtc_landmarks", anchors.Landmarks, "-mtc_subtrees", anchors.SubtreesFile],
			TrustAnchorPath.Standalone => ["-mtc_cas", anchors.AuthorityFile],
			TrustAnchorPath.Plain => ["-CAfile", anchors.RootFile, "-request-tais", anchors.RequestedId(path)],
			TrustAnchorPath.Fallback => ["-CAfile", context.Root.File, "-request-tais", anchors.RequestedId(path)]
		};
	}

	/// <summary>Gives a tool the paths that go only to a peer that asks for them, beside the certificate of -cert for any other.</summary>
	private static IEnumerable<string> PathArguments(TrustAnchorIdentity identity)
	{
		return ["-tai_chains", identity.ListFile, "-tai_keys", identity.Plain.KeyFile];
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
				arguments.AddRange("-ciphersuites", _suiteNames[suite], "-cipher", "DEFAULT:" + LowestSecurityLevel);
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

	[GeneratedRegex(@"^[ \t]*(-\S+)", RegexOptions.Multiline)]
	private static partial Regex OptionLine();

	[GeneratedRegex(@"^(?<standard>TLS_\w+)\s+-\s+(?<openssl>\S+)", RegexOptions.Multiline)]
	private static partial Regex SuiteLine();

	/// <summary>
	/// Of a -trace, the ClientHello and Finished messages, the group in a ServerHello or ServerKeyExchange, the request_update of a KeyUpdate, and the handshake signatures.
	/// A HelloRetryRequest is a ServerHello whose key_share, if any, is the two bytes of the group that it asks for.
	/// Groups and schemes are read by their code points; the signature algorithm of a certificate has none there.
	/// </summary>
	[GeneratedRegex(@"^ +(?:(?:(?<hello>ClientHello)|(?<finished>Finished)), Length=|Server(?:Hello|KeyExchange), Length=.*\n(?:(?! +\w+, Length=) .*\n)*? +(?:extension_type=key_share\(51\), length=2\n +NamedGroup: .*\((?<retry>\d+)\)|(?:NamedGroup|named_curve): .*\((?<group>\d+)\))|update_(?:not_)?requested \((?<update>\d)\)|Signature Algorithm: .*\(0x(?<scheme>[0-9a-f]{4})\)\n +Signature \(len=\d+\): (?<signature>\w+))", RegexOptions.Multiline)]
	private static partial Regex TraceEvent();

	/// <summary>Of a -trace, each message that may have trust_anchors, with what follows until the next message.</summary>
	[GeneratedRegex(@"^ {4}(?<name>ClientHello|EncryptedExtensions|CertificateRequest|Certificate), Length=.*\n(?<body>(?:(?! {4}\w+, Length=).*\n)*)", RegexOptions.Multiline)]
	private static partial Regex TraceMessage();

	/// <summary>The trust_anchors of a message with its IDs, of which the mark of a certificate has none.</summary>
	[GeneratedRegex(@"extension_type=trust_anchors\(51764\), length=\d+\n(?: +trust_anchor_id \(len=\d+\): (?<id>[0-9A-F]+)\n)*")]
	private static partial Regex TrustAnchorsExtension();

	[GeneratedRegex(@"-----BEGIN ECHCONFIG-----(?<body>[^-]+)-----END ECHCONFIG-----")]
	private static partial Regex EchConfigBlock();
}
