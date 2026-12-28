using Tls.Protocol;

namespace Fuzz;

internal sealed record Scenario(string Name, Protocol Protocol, ClientKind Client, ServerKind Server, bool Resumes = false)
{
	/// <summary>Maps the name prefixes of the golden files in tests/Tls.Tests/Golden to the scenarios whose handshakes ClientHelloGoldenTests pins, so that the seeds start from the same handshakes.</summary>
	public static readonly Dictionary<string, (ClientKind Client, ServerKind Server, bool Resumes)> Golden = new()
	{
		["defaults"] = (ClientKind.Default, ServerKind.Default, false),
		["grease-alpn"] = (ClientKind.Grease, ServerKind.Default, false),
		["hrr"] = (ClientKind.Default, ServerKind.Retry, false),
		["hvr"] = (ClientKind.Default, ServerKind.Cookie, false),
		["resumption"] = (ClientKind.Resuming, ServerKind.Default, true),
		["ech-outer"] = (ClientKind.Ech, ServerKind.Rich, false)
	};

	/// <summary>Scenarios that the golden files leave out: for each protocol the rich configurations, PSKs, client certificates, selection by name and rich resumption, for each with version 1.3 the rich configurations without ECH, and for each with that version alone post-quantum algorithms alone.</summary>
	public static readonly Scenario[] Extra =
	[
		.. Protocols.All.SelectMany(static protocol => (Scenario[])
		[
			new($"rich-{protocol}", protocol, ClientKind.Rich, ServerKind.Rich),
			new($"psk-{protocol}", protocol, ClientKind.Psk, ServerKind.Rich),
			new($"client-auth-{protocol}", protocol, ClientKind.Rich, ServerKind.ClientAuth),
			new($"selector-{protocol}", protocol, ClientKind.Rich, ServerKind.Selector),
			new($"cookie-{protocol}", protocol, ClientKind.Rich, ServerKind.Cookie),
			new($"resumption-rich-{protocol}", protocol, ClientKind.RichResuming, ServerKind.Rich, Resumes: true)
		]),
		.. Protocols.All.Where(static protocol => protocol.Has13).Select(static protocol => new Scenario($"rich-without-ech-{protocol}", protocol, ClientKind.RichWithoutEch, ServerKind.Rich)),
		new("post-quantum-Tls13", Protocol.Tls13, ClientKind.PostQuantum, ServerKind.PostQuantum),
		new("post-quantum-Dtls13", Protocol.Dtls13, ClientKind.PostQuantum, ServerKind.PostQuantum)
	];

	/// <summary>
	/// Lists golden scenarios from tests/Tls.Tests/Golden under <paramref name="root" />, followed by <see cref="Extra" />.
	/// Adds unrecognized golden filenames to <paramref name="warnings" />.
	/// </summary>
	public static List<Scenario> All(string root, List<string> warnings)
	{
		List<Scenario> scenarios = [];
		string golden = Path.Combine(root, "tests", "Tls.Tests", "Golden");
		IEnumerable<string> names = Directory.Exists(golden) ? Directory.EnumerateFiles(golden, "*.txt").Select(Path.GetFileNameWithoutExtension).OfType<string>().Order(StringComparer.Ordinal) : [];
		foreach (string name in names)
		{
			int dash = name.LastIndexOf('-');
			if (dash < 0 || !Enum.TryParse(name.AsSpan(dash + 1), out Protocol protocol) || !Golden.TryGetValue(name[..dash], out (ClientKind Client, ServerKind Server, bool Resumes) kind))
			{
				warnings.Add($"The golden file {name}.txt names no scenario the recorder knows; its handshake is not among the seeds.");
				continue;
			}

			scenarios.Add(new Scenario(name, protocol, kind.Client, kind.Server, kind.Resumes));
		}

		scenarios.AddRange(Extra);
		return scenarios;
	}
}

internal sealed record RecordedMessage(bool FromClient, byte Type, byte[] Body)
{
	/// <summary>The length of <see cref="FillTrustAnchors" />, which leaves an input of <see cref="Mutator.MaxInputLength" /> room to frame the message in DTLS datagrams.</summary>
	private const int FilledLength = 62 * 1024;

	/// <summary>The body with <see cref="Material.LongTrustAnchors" /> in place of the list in its trust_anchors; null without one, as in a Certificate, whose trust_anchors holds nothing.</summary>
	public byte[]? FillTrustAnchors(bool stream)
	{
		if (Grammar.ParseAny(Grammar.ForMessage(Type, stream), Body) is not { } message || message.Extensions().FirstOrDefault(static extension => extension.Type is (ushort)ExtensionType.TrustAnchors).Data is not { Bytes: not [] } trustAnchors)
		{
			return null;
		}

		trustAnchors.Bytes = Material.LongTrustAnchors(FilledLength - (Body.Length - trustAnchors.Bytes.Length));
		return message.Encode();
	}
}

internal sealed record RecordedHandshake(Scenario Scenario, List<(bool FromClient, byte[] Chunk)> Wire, List<RecordedMessage> Messages, bool Completed);

/// <summary>Records handshake traffic and messages for use as corpus seeds.</summary>
internal sealed class Recording(List<RecordedHandshake> handshakes, List<string> warnings)
{
	public List<RecordedHandshake> Handshakes { get; } = handshakes;

	public List<string> Warnings { get; } = warnings;

	public static Recording Record(string root)
	{
		List<string> warnings = [];
		List<RecordedHandshake> handshakes = [];
		foreach (Scenario scenario in Scenario.All(root, warnings))
		{
			try
			{
				RecordedHandshake handshake = Run(scenario);
				handshakes.Add(handshake);
				if (!handshake.Completed)
				{
					warnings.Add($"The honest handshake {scenario.Name} did not complete.");
				}
			}
			catch (Exception exception) when (exception is not InvariantException)
			{
				warnings.Add($"The honest handshake {scenario.Name} failed: {exception.GetType().Name}: {exception.Message}");
			}
		}

		return new Recording(handshakes, warnings);
	}

	/// <summary>Runs the scenario's handshake, after a first one whose session it resumes when the scenario resumes.</summary>
	private static RecordedHandshake Run(Scenario scenario)
	{
		Tls.TlsConfigurationBase client = Configurations.Client(scenario.Protocol, scenario.Client);
		try
		{
			if (scenario.Resumes)
			{
				using Pair first = new(scenario, client);
				first.Client.Start();
				Exchange.Run(first.Client, first.Server);
			}

			List<(bool, byte[])> wire = [];
			List<RecordedMessage> messages = [];
			using Pair pair = new(scenario, client);
			pair.Client.Engine.Core.OutgoingMessageFilter = (type, body) => Observe(true, type, body);
			pair.Server.Engine.Core.OutgoingMessageFilter = (type, body) => Observe(false, type, body);
			pair.Client.Start();
			bool completed = Exchange.Run(pair.Client, pair.Server, (fromClient, chunk) => wire.Add((fromClient, chunk)));
			return new RecordedHandshake(scenario, wire, messages, completed);

			byte[] Observe(bool fromClient, HandshakeType type, byte[] body)
			{
				messages.Add(new RecordedMessage(fromClient, (byte)type, body));
				return body;
			}
		}
		finally
		{
			if (scenario.Client is ClientKind.Resuming or ClientKind.RichResuming)
			{
				client.Dispose();
			}
		}
	}

	/// <summary>Filters recorded message bodies by handshake type and sender, with null selecting either sender.</summary>
	public IEnumerable<(Protocol Protocol, byte[] Body)> Messages(HandshakeType type, bool? fromClient)
	{
		return Handshakes.SelectMany(handshake => handshake.Messages.Where(message => message.Type == (byte)type && (fromClient is not { } client || message.FromClient == client)).Select(message => (handshake.Scenario.Protocol, message.Body)));
	}

	/// <summary>For each protocol, the first recorded message of <paramref name="type" /> with trust_anchors, as <see cref="RecordedMessage.FillTrustAnchors" /> gives it.</summary>
	public IEnumerable<(Protocol Protocol, byte[] Body)> FilledMessages(HandshakeType type)
	{
		foreach (IGrouping<Protocol, RecordedHandshake> handshakes in Handshakes.GroupBy(static handshake => handshake.Scenario.Protocol))
		{
			IEnumerable<RecordedMessage> messages = handshakes.SelectMany(static handshake => handshake.Messages).Where(message => message.Type == (byte)type);
			if (messages.Select(message => message.FillTrustAnchors(handshakes.Key.IsStream)).FirstOrDefault(static body => body is not null) is { } body)
			{
				yield return (handshakes.Key, body);
			}
		}
	}

	public IEnumerable<(byte[] Body, bool Stream, byte Type)> AllMessages()
	{
		return Handshakes.SelectMany(static handshake => handshake.Messages.Select(message => (message.Body, handshake.Scenario.Protocol.IsStream, message.Type)));
	}
}

internal sealed class Pair : IDisposable
{
	public Pair(Scenario scenario, Tls.TlsConfigurationBase clientConfiguration)
	{
		Client = new Endpoint(clientConfiguration, isClient: true, Configurations.ClientCertificate(scenario.Client));
		Tls.TlsConfigurationBase? selected = scenario.Server is ServerKind.Selector ? Configurations.Server(scenario.Protocol, ServerKind.Rich) : null;
		Server = new Endpoint(Configurations.Server(scenario.Protocol, scenario.Server), isClient: false, selectedConfiguration: selected);
	}

	public Endpoint Client { get; }

	public Endpoint Server { get; }

	public void Dispose()
	{
		Client.Dispose();
		Server.Dispose();
	}
}
