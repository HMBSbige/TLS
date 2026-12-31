using System.Net.Security;
using System.Text.RegularExpressions;
using Tls;

namespace Interop;

/// <summary>Capabilities detected from the peer's command-line tools.</summary>
internal sealed record PeerCapabilities
{
	public required IReadOnlyList<WireProtocol> Protocols { get; init; }

	public required IReadOnlyList<TlsCipherSuite> Suites { get; init; }

	public required IReadOnlyList<TlsKeyExchangeGroup> Groups { get; init; }

	public required IReadOnlyList<TlsSignatureScheme> Schemes { get; init; }

	public required IReadOnlyList<TlsCertificateCompressionAlgorithm> CertificateCompression { get; init; }

	public required bool Ech { get; init; }

	/// <summary>Whether the server staples an OCSP response from a file, and the client asks for one and shows what it received.</summary>
	public required bool OcspStapling { get; init; }

	/// <summary>Whether both tools choose their certificates by trust anchor ID, and take Merkle Tree certificates.</summary>
	public required bool TrustAnchors { get; init; }

	/// <summary>Whether the tools show which groups and signature schemes their handshakes use.</summary>
	public required bool HandshakeLog { get; init; }
}

/// <summary>What the peer's tool itself logs of one handshake and of the authentication after it.</summary>
internal sealed record PeerHandshake
{
	/// <summary>The group whose key share a HelloRetryRequest asked for, or null when none asked for one.</summary>
	public TlsKeyExchangeGroup? RetryGroup { get; set; }

	/// <summary>The group of the ServerHello or ServerKeyExchange, or null when the handshake exchanged no keys.</summary>
	public TlsKeyExchangeGroup? Group { get; set; }

	/// <summary>The scheme of each signature: the server's, then the client's.</summary>
	public List<TlsSignatureScheme> Schemes { get; } = [];

	/// <summary>Whether the KeyUpdates after the handshake, from either side, ask for one in return.</summary>
	public HashSet<bool> KeyUpdates { get; } = [];
}

/// <summary>What the peer's tool logs of a handshake message that may have trust_anchors (draft-ietf-tls-trust-anchor-ids-08, Section 5).</summary>
/// <param name="Name">ClientHello, EncryptedExtensions, CertificateRequest or Certificate.</param>
/// <param name="TrustAnchorIds">The IDs in trust_anchors, which has none in a Certificate; null without the extension.</param>
/// <param name="Leaf">The first certificate of a Certificate, DER in base64.</param>
internal sealed record TrustAnchorMessage(string Name, string? TrustAnchorIds, string? Leaf = null);

internal sealed class CaseContext(InteropCase @case, Credentials credentials, string directory)
{
	public const string PskIdentity = "interop-psk";

	public InteropCase Case { get; } = @case;

	public Credentials Credentials { get; } = credentials;

	public string Directory { get; } = directory;

	public int Port { get; set; }

	public byte[] PskKey { get; } = System.Security.Cryptography.RandomNumberGenerator.GetBytes(32);

	public string PskKeyHex => Convert.ToHexStringLower(PskKey);

	/// <summary>ECHConfigList published by the library server for the peer client.</summary>
	public byte[]? LibraryEchConfigList { get; set; }

	public string? PeerEchKeyFile { get; set; }

	private (Authority Root, Credential Server, Credential? Client) Identity { get; } = credentials.For(@case);

	public Authority Root => Identity.Root;

	public Credential ServerCredential => Identity.Server;

	public Credential? ClientCredential => Identity.Client;

	public OcspResponseFile StapledResponse => Case.StaplesRevocation ? Credentials.RevokedOcspResponse : Credentials.GoodOcspResponse;

	/// <summary>The library client's validator in the OCSP stapling cases, which records the peer server's staple.</summary>
	public StapleRecorder? StapleRecorder { get; set; }
}

/// <summary>How a peer's client resumes: in two processes that share a session file, or by reconnecting in one.</summary>
internal enum ResumptionStyle
{
	SeparateProcesses,
	SingleProcess
}

internal enum ServerStatus
{
	Starting,
	Listening,
	PortInUse
}

internal abstract class Peer
{
	public abstract string Name { get; }

	public abstract string Version { get; }

	/// <summary>Name and version matched by configuration globs, for example openssl-3.5.9.</summary>
	public string Id => $"{Name}-{Version}";

	public abstract string Location { get; }

	public abstract PeerCapabilities Capabilities { get; }

	/// <summary>
	/// Maps what the peer's server receives to what it sends back, or null when it relays its stdin to the connection and the connection to its stdout.
	/// </summary>
	public abstract Func<string, string>? ServerEcho(InteropCase @case);

	/// <summary>Request that prompts an echo server to send close_notify, or null if unsupported.</summary>
	public virtual string? CloseRequest => null;

	/// <summary>The line that has the peer's server request a client certificate after the handshake: an echo server reads it from the connection, and any other from its stdin.</summary>
	public abstract string ClientCertificateRequest { get; }

	public abstract ServerStatus GetServerStatus(string output, string errors);

	/// <summary>Wait for each piece to arrive before sending more when a tool cannot split a stdin read across records.</summary>
	public virtual int? StdinPiece(InteropCase @case)
	{
		return @case is { IsDatagram: true, Feature: Feature.BulkData } ? 512 : null;
	}

	public abstract ResumptionStyle ClientResumption { get; }

	/// <summary>The most bulk data, in bytes, that the peer's tool takes on its stdin within a case's timeout.</summary>
	public virtual int MaxStdinBulk => int.MaxValue;

	/// <summary>Whether the runner sends the peer's tool extra datagrams while the data of a DTLS conversation, either way, has yet to arrive.</summary>
	public virtual bool GetsExtraDatagrams => false;

	/// <summary>Whether the peer's tool, once its socket is quiet for a second, waits for a line on its stdin before it reads the socket again.</summary>
	public virtual bool WaitsOnStdin => false;

	/// <summary>
	/// The most bytes that the peer's echoing DTLS server reads at once, each read of which it sends back as one record, so that messages that fit come back whole and the lines of those that pass each other still match.
	/// </summary>
	public virtual int EchoPiece => int.MaxValue;

	public static TimeSpan ToolTimeout { get; } = TimeSpan.FromSeconds(20);

	public abstract PeerLaunch Server(CaseContext context);

	/// <summary>How to start the peer's client for one connection; with <see cref="ResumptionStyle.SingleProcess" />, the first makes both connections.</summary>
	public abstract PeerLaunch Client(CaseContext context, int connection);

	/// <summary>Returns the reason for skipping an unsupported case, or null if supported.</summary>
	public virtual string? Limitation(InteropCase @case)
	{
		PeerCapabilities capabilities = Capabilities;
		return @case switch
		{
			_ when !capabilities.Protocols.Contains(@case.Protocol) => $"{Name} {Version} lacks {@case.ProtocolName}",
			{ Suite: { } suite } when !capabilities.Suites.Contains(suite) => $"{Name} {Version} lacks {suite}",
			{ Group: { } group } when !capabilities.Groups.Contains(group) => $"{Name} {Version} lacks {group}",
			{ Scheme: { } scheme } when !capabilities.Schemes.Contains(scheme) => $"{Name} {Version} lacks {scheme}",
			{ Feature: Feature.TrustAnchors } when !capabilities.TrustAnchors => $"{Name} {Version} lacks trust_anchors and Merkle Tree certificates",
			{ Group: not null } or { Scheme: not null } or { Feature: Feature.TrustAnchors } when !capabilities.HandshakeLog => $"{Name} {Version} does not show which groups, signature schemes and trust anchors its handshakes use",
			{ Compression: { } compression } when !capabilities.CertificateCompression.Contains(compression) => $"{Name} {Version} lacks certificate compression with {compression}",
			{ Feature: Feature.Ech } when !capabilities.Ech => $"{Name} {Version} lacks ECH",
			{ Feature: Feature.OcspStapling } when !capabilities.OcspStapling => $"{Name} {Version} lacks OCSP stapling",
			_ => null
		};
	}

	/// <summary>
	/// Returns the stdin command and optional completion marker, or null if the peer cannot send a KeyUpdate.
	/// </summary>
	public abstract (string Command, string? Done)? KeyUpdate(LibrarySide librarySide, bool requested);

	public abstract bool SawCloseNotify(PeerProcess process, LibrarySide librarySide);

	/// <summary>Whether the peer's client shows that it received the stapled OCSP response of <paramref name="context" /> and accepted it.</summary>
	public abstract bool AcceptedStapledResponse(PeerProcess process, CaseContext context);

	/// <summary>Whether the first client of <see cref="ResumptionStyle.SeparateProcesses" /> saved what the second resumes from.</summary>
	public virtual bool SavedSession(CaseContext context)
	{
		return true;
	}

	/// <summary>
	/// Ends the peer's tool and returns what it logged of its handshakes, in their order.
	/// Needs <see cref="PeerCapabilities.HandshakeLog" />.
	/// </summary>
	public abstract Task<IReadOnlyList<PeerHandshake>> EndAsync(PeerProcess process, CancellationToken cancellationToken);

	/// <summary>Reads each message of <see cref="TrustAnchorMessage" /> once, in order, from the log of a tool that <see cref="EndAsync" /> ended after one handshake.</summary>
	public virtual Task<IReadOnlyList<TrustAnchorMessage>> ReadTrustAnchorsAsync(PeerProcess process, CancellationToken cancellationToken)
	{
		throw new NotSupportedException($"{Name} has no trust_anchors.");
	}

	/// <summary>Generates an ECH key for the peer server and returns its ECHConfigList to the library client.</summary>
	public virtual Task<byte[]> CreateEchKeyAsync(CaseContext context, CancellationToken cancellationToken)
	{
		throw new NotSupportedException($"{Name} has no ECH.");
	}

	/// <summary>Splits a log into handshakes, each of which starts with the first ClientHello after a Finished.</summary>
	/// <param name="log">The log.</param>
	/// <param name="events">
	/// Matches what counts in the log, by its named groups: hello, a ClientHello; finished, a Finished; retry, the group that a HelloRetryRequest asks for; group, that of the key exchange; update, the request_update of a KeyUpdate; scheme, that of a signature; and signature, which tells one sent again over DTLS from another where the log shows both.
	/// </param>
	/// <param name="group">Reads a group that the log names.</param>
	/// <param name="scheme">Reads the scheme that the log names.</param>
	protected static IReadOnlyList<PeerHandshake> ReadHandshakes(string log, Regex events, Func<string, TlsKeyExchangeGroup> group, Func<string, TlsSignatureScheme> scheme)
	{
		List<PeerHandshake> handshakes = [];
		HashSet<string> signatures = [];
		bool finished = true;
		foreach (Match match in events.Matches(log))
		{
			if (match.Groups["hello"].Success)
			{
				if (finished)
				{
					handshakes.Add(new PeerHandshake());
				}

				finished = false;
			}
			else if (match.Groups["finished"].Success)
			{
				finished = true;
			}
			else if (handshakes.Count is 0)
			{
				throw new InteropException($"The peer logged '{match.Value}' before a recognizable ClientHello.");
			}
			else if (match.Groups["retry"] is { Success: true, Value: { } retry })
			{
				handshakes[^1].RetryGroup = group(retry);
			}
			else if (match.Groups["group"] is { Success: true, Value: { } name })
			{
				handshakes[^1].Group = group(name);
			}
			else if (match.Groups["update"] is { Success: true, Value: { } update })
			{
				_ = handshakes[^1].KeyUpdates.Add(update is "1");
			}
			else if (match.Groups["signature"] is not { Success: true, Value: { } signature } || signatures.Add(signature))
			{
				handshakes[^1].Schemes.Add(scheme(match.Groups["scheme"].Value));
			}
		}

		return handshakes;
	}

	/// <summary>Returns combined stdout and stderr from a capability probe.</summary>
	protected static async Task<string> RunToolAsync(string program, IEnumerable<string> arguments, CancellationToken cancellationToken)
	{
		await using PeerProcess process = PeerProcess.Start(new PeerLaunch(program, [.. arguments], Environment.CurrentDirectory));
		process.CloseInput();
		if (await process.WaitForExitAsync(ToolTimeout, cancellationToken) is not { } exitCode)
		{
			throw new InteropException($"{process.CommandLine} did not exit within {ToolTimeout.TotalSeconds:0} s.");
		}

		if (exitCode != 0)
		{
			throw new InteropException($"{process.CommandLine} exited with {exitCode}: {process.Errors.Trim()}");
		}

		return process.Output + process.Errors;
	}

	/// <summary>Returns the first matching file on PATH, or null.</summary>
	protected static string? FindOnPath(string name)
	{
		string[] extensions = OperatingSystem.IsWindows() ? [".exe", ""] : [""];
		foreach (string directory in (Environment.GetEnvironmentVariable("PATH") ?? "").Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries))
		{
			foreach (string extension in extensions)
			{
				string candidate = Path.Combine(directory, name + extension);
				if (File.Exists(candidate))
				{
					return candidate;
				}
			}
		}

		return null;
	}
}
