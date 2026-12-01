using System.Globalization;
using System.Net.Security;
using System.Text.RegularExpressions;
using Tls;

namespace Interop;

internal sealed partial class GnuTlsPeer : Peer
{
	private const string Ccm = "+AES-128-CCM:+AES-256-CCM:+AES-128-CCM-8:+AES-256-CCM-8";

	private static readonly (WireProtocol Protocol, string Name)[] VersionNames =
	[
		(WireProtocol.Tls12, "VERS-TLS1.2"),
		(WireProtocol.Tls13, "VERS-TLS1.3"),
		(WireProtocol.Dtls12, "VERS-DTLS1.2"),
		(WireProtocol.Dtls13, "VERS-DTLS1.3")
	];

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

	private static readonly (TlsSignatureScheme Scheme, string Names)[] SchemeNames =
	[
		(TlsSignatureScheme.RsaPssRsaeSha256, "SIGN-RSA-PSS-RSAE-SHA256"),
		(TlsSignatureScheme.RsaPkcs1Sha256, "SIGN-RSA-SHA256"),
		// The 1.2 ECDSA priority names specify only the hash, while the 1.3 names include the curve.
		(TlsSignatureScheme.EcdsaSecp256r1Sha256, "SIGN-ECDSA-SHA256:+SIGN-ECDSA-SECP256R1-SHA256"),
		(TlsSignatureScheme.EcdsaSecp384r1Sha384, "SIGN-ECDSA-SHA384:+SIGN-ECDSA-SECP384R1-SHA384"),
		(TlsSignatureScheme.Ed25519, "SIGN-EdDSA-Ed25519"),
		(TlsSignatureScheme.Ed448, "SIGN-EdDSA-Ed448")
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

	public override Func<string, string>? ServerEcho(InteropCase @case)
	{
		return static text => text;
	}

	/// <summary>gnutls-serv 3.8.10 reads 254 bytes at a time over UDP: MAX_BUFFER (255) of its src/udp-serv.c, less the terminating zero.</summary>
	public override int EchoPiece => 254;

	public override string ServerReadyMarker => "listening on";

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
		string clientHelp = await RunToolAsync(client, ["--help"], cancellationToken);
		string serverHelp = await RunToolAsync(server, ["--help"], cancellationToken);
		HashSet<string> names = new(NameList().Matches(list).Select(static match => match.Value), StringComparer.Ordinal);
		List<TlsCipherSuite> suites = [];
		foreach (Match match in SuiteCode().Matches(await RunToolAsync(client, ["-l", "--priority", $"NORMAL:{Ccm}:+VERS-DTLS1.2"], cancellationToken)))
		{
			TlsCipherSuite suite = (TlsCipherSuite)(ushort)(int.Parse(match.Groups[1].Value, NumberStyles.HexNumber, CultureInfo.InvariantCulture) << 8 | int.Parse(match.Groups[2].Value, NumberStyles.HexNumber, CultureInfo.InvariantCulture));
			if (Matrix.Suites.Contains(suite))
			{
				suites.Add(suite);
			}
		}

		PeerCapabilities capabilities = new()
		{
			Protocols = [.. VersionNames.Where(entry => names.Contains(entry.Name)).Select(static entry => entry.Protocol)],
			Suites = suites,
			Groups = [.. GroupNames.Where(entry => names.Contains(entry.Name)).Select(static entry => entry.Group)],
			Schemes = [.. SchemeNames.Where(entry => names.Contains(entry.Names.Split(":+")[^1])).Select(static entry => entry.Scheme)],
			CertificateCompression = [.. Enum.GetValues<TlsCertificateCompressionAlgorithm>().Where(algorithm => names.Contains("COMP-" + algorithm.ToString().ToUpperInvariant()))],
			Ech = false,
			OcspStapling = clientHelp.Contains("--save-ocsp=", StringComparison.Ordinal) && serverHelp.Contains("--ocsp-response=", StringComparison.Ordinal)
		};
		return new GnuTlsPeer(client, server, version, capabilities);
	}

	public override string? Limitation(InteropCase @case)
	{
		return base.Limitation(@case) ?? @case switch
		{
			{ Feature: Feature.PeerCloses or Feature.KeyUpdate, Side: LibrarySide.Client } => "gnutls-serv takes no commands: it cannot close a connection or send a KeyUpdate when told to",
			{ Feature: Feature.MaxFragmentLength, Side: LibrarySide.Server } => "gnutls-cli has no option that requests max_fragment_length",
			{ Feature: Feature.LibraryCloses, Side: LibrarySide.Client, IsDatagram: true } => "gnutls-serv over UDP neither reports a close_notify nor answers one",
			_ => null
		};
	}

	public override PeerLaunch Server(CaseContext context)
	{
		InteropCase @case = context.Case;
		Credential credential = context.ServerCredential;
		List<string> arguments = ["--port", context.Port.ToString(CultureInfo.InvariantCulture), "--echo", "--x509certfile", credential.CertificateFile, "--x509keyfile", credential.KeyFile, "--priority", Priority(@case, client: false)];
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
			case Feature.MutualAuthentication:
				arguments.AddRange("--require-client-cert", "--verify-client-cert", "--x509cafile", context.Credentials.RootFile);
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

		if (@case.Feature is not Feature.MutualAuthentication)
		{
			arguments.Add("--disable-client-cert");
		}

		return new PeerLaunch(_server, arguments, context.Directory);
	}

	public override PeerLaunch Client(CaseContext context, int connection)
	{
		InteropCase @case = context.Case;
		string host = @case.Feature is Feature.Sni ? Credentials.ServerName : "localhost";
		List<string> arguments = ["127.0.0.1", "--port", context.Port.ToString(CultureInfo.InvariantCulture), "--x509cafile", context.Credentials.RootFile, "--verify-hostname", host, "--sni-hostname", host, "--priority", Priority(@case, client: true)];
		AddCommon(arguments, context);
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
			case Feature.MutualAuthentication:
				arguments.AddRange("--x509certfile", context.ClientCredential.CertificateFile, "--x509keyfile", context.ClientCredential.KeyFile);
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
		return librarySide is LibrarySide.Server ? (requested ? "^rekey1^\n" : "^rekey^\n", "- Rekey was completed") : null;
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
			{ Group: { } group } => $":-GROUP-ALL:+{GroupNames.Single(entry => entry.Group == group).Name}",
			{ Scheme: { } scheme } when client => ":-SIGN-ALL" + string.Concat(SchemeNames.Where(entry => entry.Scheme == scheme || entry.Scheme == @case.ChainScheme12).Select(static entry => $":+{entry.Names}")),
			{ Feature: Feature.HelloRetryRequest } => client ? ":-GROUP-ALL:+GROUP-X25519:+GROUP-SECP256R1" : ":-GROUP-ALL:+GROUP-SECP256R1",
			// GnuTLS prefers certificates to a PSK in 1.2.
			{ Feature: Feature.Psk } => @case.Is13 ? ":+ECDHE-PSK" : ":-KX-ALL:+ECDHE-PSK",
			_ => ""
		};
		return priority;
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

	private static void AddCommon(List<string> arguments, CaseContext context)
	{
		InteropCase @case = context.Case;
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

	[GeneratedRegex(@"\b(?:VERS|GROUP|SIGN|COMP)-[\w.-]+")]
	private static partial Regex NameList();

	[GeneratedRegex(@"\t0x([0-9a-fA-F]{2}), 0x([0-9a-fA-F]{2})\t")]
	private static partial Regex SuiteCode();
}
