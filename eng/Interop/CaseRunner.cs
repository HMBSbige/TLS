using CryptoBase.X509;
using System.Diagnostics;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text;
using Tls;

namespace Interop;

internal enum Outcome
{
	Pass,
	Fail,
	Skip
}

internal sealed record CaseResult(string Peer, string Case, Outcome Outcome, string? Message, double Seconds, string? Log);

internal sealed class CaseRunner(Peer peer, Credentials credentials, string root, string workDirectory)
{
	// External tools cannot inherit our bound socket. Serialize only the gap from port selection to bind.
	private static readonly SemaphoreSlim ServerStartup = new(1, 1);

	private const int SmallSize = 64;

	private static readonly TimeSpan StepTimeout = TimeSpan.FromSeconds(15);

	private static readonly TimeSpan DatagramRetry = TimeSpan.FromSeconds(2);

	private static readonly TimeSpan BulkTimeout = TimeSpan.FromSeconds(45);

	public static TimeSpan Timeout(InteropCase @case)
	{
		return @case.Feature is Feature.PacketLoss or Feature.BulkData or Feature.RecordSizeLimit ? TimeSpan.FromSeconds(60) : TimeSpan.FromSeconds(30);
	}

	public async Task<CaseResult> RunAsync(InteropCase @case, CancellationToken cancellationToken)
	{
		string directory = Path.Combine(workDirectory, peer.Id, @case.Id.Replace('/', '_'));
		if (Directory.Exists(directory))
		{
			Directory.Delete(directory, recursive: true);
		}

		Directory.CreateDirectory(directory);
		CaseContext context = new(@case, credentials, directory);
		CaseLog log = new();
		List<PeerProcess> processes = [];
		long start = Stopwatch.GetTimestamp();
		string? failure = null;
		using CancellationTokenSource timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
		timeout.CancelAfter(Timeout(@case));
		try
		{
			if (@case.Side is LibrarySide.Client)
			{
				await RunLibraryClientAsync(context, log, processes, timeout.Token);
			}
			else
			{
				await RunLibraryServerAsync(context, log, processes, timeout.Token);
			}
		}
		catch (Exception exception) when (!cancellationToken.IsCancellationRequested)
		{
			failure = exception is OperationCanceledException ? $"Timed out after {Timeout(@case).TotalSeconds:0} s." : Describe(exception);
			log.Write($"FAILED: {exception}");
		}
		finally
		{
			foreach (PeerProcess process in processes)
			{
				await process.DisposeAsync();
				// The peer's diagnostic can identify the cause of a generic alert or timeout.
				if (failure is not null && process.Errors.Split('\n').LastOrDefault(static line => line.Contains(":error:", StringComparison.Ordinal) || (line.StartsWith("*** ", StringComparison.Ordinal) && line.Contains("rror", StringComparison.Ordinal))) is { } error)
				{
					failure += $" Peer: {error.Trim()}";
				}

				log.Write($"peer {process.CommandLine}{Environment.NewLine}exit: {process.ExitCode?.ToString() ?? "killed"}{Environment.NewLine}--- stdout ---{Environment.NewLine}{Shorten(process.Output)}{Environment.NewLine}--- stderr ---{Environment.NewLine}{Shorten(process.Errors)}");
			}
		}

		string logFile = Path.Combine(directory, "case.log");
		await File.WriteAllTextAsync(logFile, log.ToString(), CancellationToken.None);
		return new CaseResult(peer.Id, @case.Id, failure is null ? Outcome.Pass : Outcome.Fail, failure, Stopwatch.GetElapsedTime(start).TotalSeconds, Path.GetRelativePath(root, logFile).Replace('\\', '/'));
	}

	private async Task RunLibraryClientAsync(CaseContext context, CaseLog log, List<PeerProcess> processes, CancellationToken cancellationToken)
	{
		InteropCase @case = context.Case;
		byte[]? echConfigList = @case.Feature is Feature.Ech ? await peer.CreateEchKeyAsync(context, cancellationToken) : null;
		PeerProcess server = await StartServerAsync(context, log, processes, cancellationToken);
		await using UdpProxy? proxy = @case.IsDatagram ? CreateProxy(new IPEndPoint(IPAddress.Loopback, context.Port), @case) : null;
		using TlsConfigurationBase configuration = CreateClientConfiguration(context, echConfigList, log);
		if (@case.StaplesRevocation || @case.Parameter is InteropCase.CrossSignedStrict)
		{
			await ExpectCertificateRejectionAsync(context, configuration, proxy, server, log, cancellationToken);
			return;
		}

		List<TlsConnectionInfoBase> connections = [];
		for (int connection = 0; connection < @case.Connections; connection++)
		{
			log.Write($"connection {connection}: connecting");
			await using LibraryConnection library = await ConnectAsync(context, configuration, proxy, server, cancellationToken);
			proxy?.StopDropping();
			LogHandshake(log, library, proxy);
			Verify(context, library, proxy, connection);
			if (connection < @case.Connections - 1)
			{
				await ConverseAsync(library, server, peer.ServerEcho(@case), SmallSize, @case.IsDatagram, log, cancellationToken);
				await library.ShutdownAsync(cancellationToken);
			}
			else
			{
				await RunFeatureAsync(context, library, server, peer.ServerEcho(@case), log, cancellationToken);
			}

			connections.Add(library.Info);
		}

		await VerifyWithPeerAsync(context, connections, [server], log, cancellationToken);
	}

	private async Task RunLibraryServerAsync(CaseContext context, CaseLog log, List<PeerProcess> processes, CancellationToken cancellationToken)
	{
		InteropCase @case = context.Case;
		using TlsEncryptedClientHelloKeyRing? echKeys = @case.Feature is Feature.Ech ? CreateEchKeys(context) : null;
		using TlsConfigurationBase configuration = CreateServerConfiguration(context, echKeys, log);
		Server server = @case.IsDatagram ? DatagramServer.Start((DtlsConfiguration)configuration, context) : StreamServer.Start((TlsConfiguration)configuration, context);
		List<TlsConnectionInfoBase> connections = [];
		await using (server)
		{
			PeerProcess? client = null;
			for (int connection = 0; connection < @case.Connections; connection++)
			{
				if (client is null || peer.ClientResumption is ResumptionStyle.SeparateProcesses)
				{
					PeerLaunch launch = peer.Client(context, connection);
					client = PeerProcess.Start(launch);
					processes.Add(client);
					log.Write($"connection {connection}: started {client.CommandLine}");
				}

				await using LibraryConnection library = await NudgeUntilAsync(client, AcceptAsync(server, client, cancellationToken), cancellationToken);
				server.Proxy?.StopDropping();
				LogHandshake(log, library, server.Proxy);
				Verify(context, library, server.Proxy, connection);
				if (connection < @case.Connections - 1)
				{
					if (peer.ClientResumption is ResumptionStyle.SeparateProcesses)
					{
						await ConverseAsync(library, client, echo: null, SmallSize, @case.IsDatagram, log, cancellationToken);
						await WaitUntilAsync(() => peer.SavedSession(context), "the peer's client to save its session", cancellationToken);
						client.CloseInput();
						_ = await client.WaitForExitAsync(StepTimeout, cancellationToken);
					}

					await DrainAsync(library, log, cancellationToken);
				}
				else
				{
					await RunFeatureAsync(context, library, client, echo: null, log, cancellationToken);
					if (@case.Feature is Feature.OcspStapling)
					{
						await WaitUntilAsync(() => peer.AcceptedStapledResponse(client, context), "the peer's client to accept the library's stapled OCSP response", cancellationToken);
					}
				}

				connections.Add(library.Info);
			}
		}

		await VerifyWithPeerAsync(context, connections, processes, log, cancellationToken);
	}

	/// <summary>Only a local refusal for the expected reason counts, never a fatal alert from the peer.</summary>
	private async Task ExpectCertificateRejectionAsync(CaseContext context, TlsConfigurationBase configuration, UdpProxy? proxy, PeerProcess server, CaseLog log, CancellationToken cancellationToken)
	{
		try
		{
			await using LibraryConnection library = await ConnectAsync(context, configuration, proxy, server, cancellationToken);
		}
		catch (AuthenticationException exception) when (exception.InnerException is TlsException { Error: TlsError.ProtocolError } tls)
		{
			string reason = Describe(exception);
			log.Write($"the library refused the peer's certificate: {reason}");
			if (context.Case.StaplesRevocation)
			{
				Expect(tls.Alert is TlsAlertDescription.CertificateRevoked, $"expected certificate_revoked, got {reason}");
				ExpectStapled(context);
			}
			else
			{
				Expect(tls.Alert is TlsAlertDescription.UnsupportedCertificate
					&& tls.Message.Contains(nameof(CertificateValidationError.UnsupportedAlgorithm), StringComparison.Ordinal)
					&& tls.Message.Contains(nameof(TlsOptionsBase.AcceptedCertificateSignatureAlgorithms), StringComparison.Ordinal),
					$"expected rejection of the intermediate's ECDSA signature, got {reason}");
			}

			return;
		}

		throw new InteropException("The handshake completed, although the library should have refused the peer's certificate.");
	}

	private async Task HaveThePeerUpdateKeysAsync(InteropCase @case, PeerProcess process, CancellationToken cancellationToken)
	{
		(string command, string? done) = peer.KeyUpdate(@case.Side, @case.Parameter is "requested") ?? throw new InteropException("The peer sends no KeyUpdate.");
		await process.WriteAsync(command, StepTimeout, cancellationToken);
		if (done is null)
		{
			// The peer must read the KeyUpdate command separately from application data.
			await Task.Delay(TimeSpan.FromSeconds(1), cancellationToken);
		}
		else
		{
			await process.WaitForAsync((output, errors) => output.Contains(done, StringComparison.Ordinal) || errors.Contains(done, StringComparison.Ordinal), "the peer to send its KeyUpdate", StepTimeout, cancellationToken);
		}
	}

	private async Task RunFeatureAsync(CaseContext context, LibraryConnection library, PeerProcess process, Func<string, string>? echo, CaseLog log, CancellationToken cancellationToken)
	{
		InteropCase @case = context.Case;
		if (@case is { IsDatagram: true, Feature: Feature.BulkData or Feature.RecordSizeLimit })
		{
			// Small messages, resent until they arrive, show that the peer has the last handshake flight before data that is sent only once.
			await ConverseAsync(library, process, echo, SmallSize, @case.IsDatagram, log, cancellationToken);
		}

		switch (@case.Feature)
		{
			case Feature.BulkData:
				int bulk = @case.IsDatagram ? 64 * 1024 : 1024 * 1024;
				await ConverseAsync(library, process, echo, bulk, Math.Min(bulk, peer.MaxStdinBulk), @case.IsDatagram, log, cancellationToken, peer.StdinPiece(@case));
				break;
			case Feature.RecordSizeLimit:
				// 16 KiB each way makes records that the limit splits.
				// Over DTLS the peers send each read of their stdin as one record, which their limit does not split, so they send less.
				await ConverseAsync(library, process, echo, 16 * 1024, @case.IsDatagram ? 512 : 16 * 1024, @case.IsDatagram, log, cancellationToken, peer.StdinPiece(@case));
				break;
			case Feature.KeyUpdate:
				await ConverseAsync(library, process, echo, SmallSize, @case.IsDatagram, log, cancellationToken);
				if (@case.Parameter is "by-library")
				{
					Expect(library.UpdateKeys(), "the library sent no KeyUpdate");
					log.Write("the library sent a KeyUpdate");
				}
				else
				{
					await HaveThePeerUpdateKeysAsync(@case, process, cancellationToken);
					log.Write("the peer sent a KeyUpdate");
				}

				await ConverseAsync(library, process, echo, SmallSize, @case.IsDatagram, log, cancellationToken);
				await ConverseAsync(library, process, echo, SmallSize, @case.IsDatagram, log, cancellationToken);
				break;
			case Feature.PostHandshakeAuthentication:
				await ConverseAsync(library, process, echo, SmallSize, @case.IsDatagram, log, cancellationToken);
				Expect(Schemes(@case, library.Info).Client is null, "the client authenticated in the handshake");
				if (@case.Side is LibrarySide.Server)
				{
					await NudgeUntilAsync(process, library.NegotiateClientCertificateAsync(cancellationToken).AsTask(), cancellationToken);
				}
				else if (echo is null)
				{
					// The library answers the request when it reads the data that the peer sends after it.
					await process.WriteAsync(peer.ClientCertificateRequest, StepTimeout, cancellationToken);
					await ConverseAsync(library, process, echo, SmallSize, @case.IsDatagram, log, cancellationToken);
				}
				else
				{
					await library.SendAsync(peer.ClientCertificateRequest, cancellationToken);
					await ReceiveUntilAsync(library, new StringBuilder(), echo(peer.ClientCertificateRequest), @case.IsDatagram, StepTimeout, cancellationToken);
				}

				// The peer has the client's answer once it has data that the library sends after it.
				await ConverseAsync(library, process, echo, SmallSize, @case.IsDatagram, log, cancellationToken);
				break;
			case Feature.LibraryCloses:
				await ConverseAsync(library, process, echo, SmallSize, @case.IsDatagram, log, cancellationToken);
				await library.ShutdownAsync(cancellationToken);
				log.Write("the library sent close_notify");
				Task<bool> answered = ReadsCloseNotifyAsync(library, log, cancellationToken);
				await NudgeUntilAsync(process, WaitUntilAsync(() => peer.SawCloseNotify(process, @case.Side) || answered is { IsCompletedSuccessfully: true, Result: true }, "the peer to take the library's close_notify", cancellationToken), cancellationToken);
				return;
			case Feature.PeerCloses:
				await ConverseAsync(library, process, echo, SmallSize, @case.IsDatagram, log, cancellationToken);
				if (echo is null)
				{
					process.CloseInput();
				}
				else
				{
					await library.SendAsync(peer.CloseRequest ?? throw new InteropException("The peer's server closes on no request."), cancellationToken);
				}

				if (!await ReadsCloseNotifyAsync(library, log, cancellationToken))
				{
					throw new InteropException("The connection ended without the peer's close_notify.");
				}

				return;
			default:
				await ConverseAsync(library, process, echo, SmallSize, @case.IsDatagram, log, cancellationToken);
				break;
		}

		try
		{
			await library.ShutdownAsync(cancellationToken);
		}
		catch (Exception exception) when (exception is IOException or TlsException)
		{
			// The case passed; the peer may already have gone.
			log.Write($"shutdown: {exception.Message}");
		}
	}

	private Task ConverseAsync(LibraryConnection library, PeerProcess process, Func<string, string>? echo, int size, bool datagram, CaseLog log, CancellationToken cancellationToken)
	{
		return ConverseAsync(library, process, echo, size, size, datagram, log, cancellationToken);
	}

	/// <summary>
	/// Sends <paramref name="toPeer" /> bytes to the peer and, unless its server echoes them, <paramref name="fromPeer" /> bytes back through its stdin, reading as it writes so that neither side's buffers fill.
	/// If <paramref name="inputPiece" /> is set, each piece must arrive before the next is written so that a single stdin read cannot combine them.
	/// </summary>
	private async Task ConverseAsync(LibraryConnection library, PeerProcess process, Func<string, string>? echo, int toPeer, int fromPeer, bool datagram, CaseLog log, CancellationToken cancellationToken, int? inputPiece = null)
	{
		// The handshake's last flight may still be in transit, so small DTLS messages are sent again until they arrive.
		int attempts = datagram && toPeer <= SmallSize ? 5 : 1;
		TimeSpan wait = attempts > 1 ? DatagramRetry : toPeer > SmallSize ? BulkTimeout : StepTimeout;
		string outgoing = Payload(toPeer);
		StringBuilder received = new();
		for (int attempt = 1; ; attempt++)
		{
			try
			{
				Task arrived = echo is not null
					? ReceiveUntilAsync(library, received, echo(outgoing), datagram, wait, cancellationToken)
					: process.WaitForAsync((output, _) => Holds(output, outgoing, datagram), $"the peer to print the library's {toPeer} bytes", wait, cancellationToken);
				Task sent = library.SendAsync(outgoing, echo is null ? int.MaxValue : peer.EchoPiece, cancellationToken).AsTask();
				bool nudgeLibrary = echo is null && datagram && peer.GetsExtraDatagrams;
				bool nudgeInput = echo is null && peer.WaitsOnStdin;
				// While the tool waits on its stdin, it takes nothing of a long TLS send, which completes only after the nudge.
				await Task.WhenAll(sent, nudgeLibrary || nudgeInput ? RepeatUntilAsync(nudgeLibrary ? sent : Task.CompletedTask, arrived, NudgeAsync, TimeSpan.FromSeconds(1), cancellationToken) : arrived);

				async Task NudgeAsync()
				{
					if (nudgeLibrary)
					{
						await library.SendAsync("\n", cancellationToken);
					}

					if (nudgeInput)
					{
						await process.WriteAsync("\n", StepTimeout, cancellationToken);
					}
				}
				break;
			}
			catch (InteropException) when (attempt < attempts)
			{
				log.Write($"the library's data did not arrive; sending it again ({attempt})");
			}
			catch (InteropException exception) when (echo is null)
			{
				string output = process.Output;
				throw new InteropException(datagram ? $"{exception.Message} {DescribeMissing(output, outgoing)}." : $"{exception.Message} It printed their first {PrintedPrefix(output, outgoing)}.");
			}
		}

		log.Write($"the peer received the library's {toPeer} bytes");
		if (echo is not null)
		{
			return;
		}

		// s_server drops the rest of a read that starts with a command, so small DTLS messages are sent again this way too.
		// Each time they are new ones: once these arrive, the peer's stdin is empty, and a command written next starts a read.
		int tries = datagram && fromPeer <= SmallSize ? 3 : 1;
		TimeSpan limit = fromPeer > SmallSize ? BulkTimeout : StepTimeout / tries;
		for (int attempt = 1; ; attempt++)
		{
			string incoming = Payload(fromPeer);
			Task taken = ReceiveUntilAsync(library, new StringBuilder(), incoming, datagram, limit, cancellationToken, inputPiece is { } size ? (process, size) : null);
			Task written = inputPiece is null ? process.WriteAsync(incoming, limit, cancellationToken) : Task.CompletedTask;
			// s_client on Windows reads its stdin only once its socket is quiet for a second, so the extra datagrams are further apart.
			Task nudged = datagram && peer.GetsExtraDatagrams ? RepeatUntilAsync(written, taken, () => library.SendAsync("\n", cancellationToken).AsTask(), TimeSpan.FromSeconds(2), cancellationToken) : Task.CompletedTask;
			try
			{
				await Task.WhenAll(written, taken, nudged);
				break;
			}
			catch (InteropException) when (attempt < tries)
			{
				log.Write($"the peer's data did not arrive; sending other data ({attempt})");
			}
		}

		log.Write($"the library received the peer's {fromPeer} bytes");
	}

	/// <summary>
	/// Once <paramref name="sent" /> completes, calls <paramref name="nudge" /> every <paramref name="interval" /> until <paramref name="arrived" /> completes.
	/// A DTLS conversation with a peer whose <see cref="Peer.GetsExtraDatagrams" /> is set nudges with an extra datagram, a line, and one with a peer that <see cref="Peer.WaitsOnStdin" /> with a line on its stdin.
	/// The nudges send empty lines, which the checks of the data ignore.
	/// </summary>
	private static async Task RepeatUntilAsync(Task sent, Task arrived, Func<Task> nudge, TimeSpan interval, CancellationToken cancellationToken)
	{
		await sent;
		while (await Task.WhenAny(arrived, Task.Delay(interval, cancellationToken)) != arrived)
		{
			cancellationToken.ThrowIfCancellationRequested();
			await nudge();
		}

		await arrived;
	}

	/// <summary>Completes <paramref name="step" />, for which the peer has to read its socket, with a line every second on the stdin of a peer that <see cref="Peer.WaitsOnStdin" />.</summary>
	private Task NudgeUntilAsync(PeerProcess process, Task step, CancellationToken cancellationToken)
	{
		return peer.WaitsOnStdin ? RepeatUntilAsync(Task.CompletedTask, step, () => process.HasExited ? Task.CompletedTask : process.WriteAsync("\n", StepTimeout, cancellationToken), TimeSpan.FromSeconds(1), cancellationToken) : step;
	}

	private async Task<T> NudgeUntilAsync<T>(PeerProcess process, Task<T> step, CancellationToken cancellationToken)
	{
		await NudgeUntilAsync(process, (Task)step, cancellationToken);
		return await step;
	}

	private static async Task ReceiveUntilAsync(LibraryConnection library, StringBuilder received, string expected, bool datagram, TimeSpan timeout, CancellationToken cancellationToken, (PeerProcess Process, int Size)? input = null)
	{
		using CancellationTokenSource deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
		deadline.CancelAfter(timeout);
		try
		{
			int written = 0;
			while (received.Length < expected.Length || !Holds(received.ToString(), expected, datagram))
			{
				if (input is { } stdin && received.Length >= written && written < expected.Length)
				{
					int size = Math.Min(stdin.Size, expected.Length - written);
					await stdin.Process.WriteAsync(expected.Substring(written, size), timeout, deadline.Token);
					written += size;
				}

				string text = await library.ReceiveAsync(deadline.Token) ?? throw new InteropException($"The peer closed the connection after {received.Length} of {expected.Length} bytes.");
				received.Append(text);
			}
		}
		catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
		{
			string text = received.ToString();
			int same = 0;
			while (same < text.Length && same < expected.Length && text[same] == expected[same])
			{
				++same;
			}

			string lines = datagram ? $"; {DescribeMissing(text, expected)}" : "";
			throw new InteropException($"The library received {received.Length} bytes in {timeout.TotalSeconds:0} s, without the {expected.Length} bytes that the peer sent; the first {same} agree{lines}.");
		}
	}

	/// <summary>
	/// Whether <paramref name="text" /> holds <paramref name="expected" />: in order over TLS, and over DTLS line by line in any order, as datagrams may pass each other and each carries whole lines.
	/// </summary>
	private static bool Holds(string text, string expected, bool datagram)
	{
		return datagram ? Missing(text, expected) is [] : text.Contains(expected, StringComparison.Ordinal);
	}

	/// <summary>The indexes of the lines of <paramref name="expected" /> that <paramref name="text" /> lacks.</summary>
	private static List<int> Missing(string text, string expected)
	{
		Dictionary<string, int> lines = [];
		foreach (string line in text.Split('\n'))
		{
			lines[line] = lines.GetValueOrDefault(line) + 1;
		}

		List<int> missing = [];
		string[] wanted = expected.Split('\n', StringSplitOptions.RemoveEmptyEntries);
		for (int i = 0; i < wanted.Length; i++)
		{
			if (lines.GetValueOrDefault(wanted[i]) is 0)
			{
				missing.Add(i);
			}
			else
			{
				lines[wanted[i]]--;
			}
		}

		return missing;
	}

	/// <summary>The length of the longest prefix of <paramref name="expected" /> that <paramref name="text" /> holds.</summary>
	private static int PrintedPrefix(string text, string expected)
	{
		int low = 0;
		int high = expected.Length;
		while (low < high)
		{
			int middle = low + ((high - low + 1) / 2);
			if (text.Contains(expected.AsSpan(0, middle), StringComparison.Ordinal))
			{
				low = middle;
			}
			else
			{
				high = middle - 1;
			}
		}

		return low;
	}

	/// <summary>Groups missing line indexes into ranges to distinguish lost datagrams from truncated output.</summary>
	private static string DescribeMissing(string text, string expected)
	{
		List<int> missing = Missing(text, expected);
		List<string> ranges = [];
		for (int start = 0, end; start < missing.Count; start = end)
		{
			end = start + 1;
			while (end < missing.Count && missing[end] == missing[end - 1] + 1)
			{
				++end;
			}

			ranges.Add(end - start is 1 ? $"{missing[start]}" : $"{missing[start]}-{missing[end - 1]}");
		}

		return $"{missing.Count} of its {expected.Count('\n')} lines are missing ({string.Join(", ", ranges.Take(10))})";
	}

	/// <summary>Drains application data and reports whether the peer closed with close_notify.</summary>
	private static async Task<bool> ReadsCloseNotifyAsync(LibraryConnection library, CaseLog log, CancellationToken cancellationToken)
	{
		using CancellationTokenSource deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
		deadline.CancelAfter(StepTimeout);
		try
		{
			while (await library.ReceiveAsync(deadline.Token) is not null)
			{
			}

			log.Write("the library received the peer's close_notify");
			return true;
		}
		catch (Exception exception) when (exception is IOException or TlsException or OperationCanceledException or ObjectDisposedException)
		{
			log.Write($"reading to the end: {exception.GetType().Name}: {exception.Message}");
			return false;
		}
	}

	/// <summary>Reads until the peer closes a connection that only gives it a session to resume.</summary>
	private static async Task DrainAsync(LibraryConnection library, CaseLog log, CancellationToken cancellationToken)
	{
		_ = await ReadsCloseNotifyAsync(library, log, cancellationToken);
	}

	private static async Task WaitUntilAsync(Func<bool> condition, string what, CancellationToken cancellationToken)
	{
		long start = Stopwatch.GetTimestamp();
		while (!condition())
		{
			if (Stopwatch.GetElapsedTime(start) > StepTimeout)
			{
				throw new InteropException($"Timed out after {StepTimeout.TotalSeconds:0} s waiting for {what}.");
			}

			await Task.Delay(50, cancellationToken);
		}
	}

	private async Task<PeerProcess> StartServerAsync(CaseContext context, CaseLog log, List<PeerProcess> processes, CancellationToken cancellationToken)
	{
		await ServerStartup.WaitAsync(cancellationToken);
		try
		{
			for (int attempt = 0; attempt < 3; attempt++)
			{
				context.Port = FreePort(context.Case.IsDatagram);
				PeerProcess server = PeerProcess.Start(peer.Server(context));
				processes.Add(server);
				log.Write($"started {server.CommandLine}");
				ServerStatus status = ServerStatus.Starting;
				await server.WaitForAsync((output, errors) => (status = peer.GetServerStatus(output, errors)) != ServerStatus.Starting, "the peer's server to listen", StepTimeout, cancellationToken);
				if (status is ServerStatus.Listening)
				{
					return server;
				}

				log.Write($"port {context.Port} was taken");
				await server.KillAsync();
			}

			throw new InteropException("The peer's server could not bind after three attempts.");
		}
		finally
		{
			ServerStartup.Release();
		}
	}

	private Task<LibraryConnection> ConnectAsync(CaseContext context, TlsConfigurationBase configuration, UdpProxy? proxy, PeerProcess server, CancellationToken cancellationToken)
	{
		return NudgeUntilAsync(server, HandshakeAsync(context, configuration, proxy, cancellationToken), cancellationToken);
	}

	private static async Task<LibraryConnection> HandshakeAsync(CaseContext context, TlsConfigurationBase configuration, UdpProxy? proxy, CancellationToken cancellationToken)
	{
		if (proxy is not null)
		{
			DtlsTransport transport = await DtlsTransport.ConnectAsync(new IPEndPoint(IPAddress.Loopback, proxy.Port), (DtlsConfiguration)configuration, EngineOptions(), cancellationToken);
			return new DtlsLibraryConnection(transport);
		}

		TcpClient tcp = new(AddressFamily.InterNetwork);
		try
		{
			await tcp.ConnectAsync(IPAddress.Loopback, context.Port, cancellationToken);
			CountingStream counter = new(tcp.GetStream());
			TlsStream stream = new(counter, (TlsConfiguration)configuration);
			try
			{
				await stream.HandshakeAsync(cancellationToken);
			}
			catch
			{
				await stream.DisposeAsync();
				throw;
			}

			return new TlsLibraryConnection(stream, counter);
		}
		catch
		{
			tcp.Dispose();
			throw;
		}
	}

	private static async Task<LibraryConnection> AcceptAsync(Server server, PeerProcess client, CancellationToken cancellationToken)
	{
		using CancellationTokenSource accepting = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
		Task<LibraryConnection> accept = server.AcceptAsync(accepting.Token);
		Task exited = client.WaitForExitAsync(System.Threading.Timeout.InfiniteTimeSpan, accepting.Token);
		if (await Task.WhenAny(accept, exited) == accept)
		{
			await accepting.CancelAsync();
			return await accept;
		}

		await accepting.CancelAsync();
		// The timeout of the case also ends the wait for the exit, which is then no exit, and the cancellation goes on to the caller.
		await exited;
		try
		{
			// A handshake may have completed as the client exited.
			return await accept.WaitAsync(TimeSpan.FromSeconds(1), cancellationToken);
		}
		catch (Exception exception) when (exception is OperationCanceledException or TimeoutException)
		{
			throw new InteropException($"The peer's client exited with {client.ExitCode} before a handshake with the library completed: {Tail(client.Errors + client.Output)}");
		}
	}

	private static DtlsEngineOptions EngineOptions()
	{
		return new DtlsEngineOptions { HandshakeTimeout = TimeSpan.FromSeconds(25) };
	}

	private static UdpProxy CreateProxy(IPEndPoint server, InteropCase @case)
	{
		int[] drops = @case.Feature is Feature.PacketLoss ? [0, 2] : [];
		return new UdpProxy(server, drops, drops);
	}

	private static TlsConfigurationBase CreateClientConfiguration(CaseContext context, byte[]? echConfigList, CaseLog log)
	{
		InteropCase @case = context.Case;
		if (@case.IsDatagram)
		{
			DtlsClientOptions options = new() { EnabledProtocols = @case.Protocol is WireProtocol.Dtls12 ? DtlsProtocols.Dtls12 : DtlsProtocols.Dtls13 };
			LibraryOptions.ConfigureClient(options, context, echConfigList, log);
			return DtlsConfiguration.CreateClient(options);
		}

		TlsClientOptions tls = new() { EnabledProtocols = @case.Protocol is WireProtocol.Tls12 ? TlsProtocols.Tls12 : TlsProtocols.Tls13 };
		LibraryOptions.ConfigureClient(tls, context, echConfigList, log);
		return TlsConfiguration.CreateClient(tls);
	}

	private static TlsConfigurationBase CreateServerConfiguration(CaseContext context, TlsEncryptedClientHelloKeyRing? echKeys, CaseLog log)
	{
		InteropCase @case = context.Case;
		if (@case.IsDatagram)
		{
			DtlsServerOptions options = new() { EnabledProtocols = @case.Protocol is WireProtocol.Dtls12 ? DtlsProtocols.Dtls12 : DtlsProtocols.Dtls13 };
			LibraryOptions.ConfigureServer(options, context, echKeys, log);
			return DtlsConfiguration.CreateServer(options);
		}

		TlsServerOptions tls = new() { EnabledProtocols = @case.Protocol is WireProtocol.Tls12 ? TlsProtocols.Tls12 : TlsProtocols.Tls13 };
		LibraryOptions.ConfigureServer(tls, context, echKeys, log);
		return TlsConfiguration.CreateServer(tls);
	}

	private static TlsEncryptedClientHelloKeyRing CreateEchKeys(CaseContext context)
	{
		TlsEncryptedClientHelloKey key = TlsEncryptedClientHelloKey.Generate(Credentials.EchPublicName, configId: 1);
		context.LibraryEchConfigList = TlsEncryptedClientHelloKey.CreateConfigList([key]);
		return new TlsEncryptedClientHelloKeyRing([key]);
	}

	/// <summary>Checks what the handshake negotiated against what the case asks for.</summary>
	private static void Verify(CaseContext context, LibraryConnection library, UdpProxy? proxy, int connection)
	{
		InteropCase @case = context.Case;
		TlsConnectionInfoBase info = library.Info;
		Expect(library.Protocol == @case.Protocol, $"negotiated {library.Protocol}, not {@case.Protocol}");
		Expect(info.IsResumed == (connection != 0), connection is 0 ? "the first connection resumed a session" : "the second connection did not resume the session of the first");
		if (@case.Group is { } group)
		{
			Expect(info.KeyExchangeGroup == group, $"negotiated {info.KeyExchangeGroup}, not {group}");
		}

		bool server = @case.Side is LibrarySide.Server;
		switch (@case)
		{
			case { Suite: { } suite }:
				Expect(info.CipherSuite == suite, $"negotiated {info.CipherSuite}, not {suite}");
				break;
			case { Feature: Feature.Alpn }:
				Expect(info.ApplicationProtocol == SslApplicationProtocol.Http11, $"negotiated ALPN '{info.ApplicationProtocol}', not http/1.1");
				break;
			case { Feature: Feature.Sni } when server:
				Expect(info.ServerName == Credentials.ServerName, $"the server name is '{info.ServerName}', not {Credentials.ServerName}");
				break;
			case { Feature: Feature.MutualAuthentication }:
				Expect(server ? info.RemoteCertificate is not null : info.LocalCertificate is not null, "no client certificate was used");
				break;
			case { Feature: Feature.ExtendedMainSecret }:
				Expect(info.UsesExtendedMainSecret, "no extended master secret");
				break;
			case { Feature: Feature.Cookie }:
				Expect(proxy is { ClientHellos: >= 2 }, $"the client sent {proxy?.ClientHellos} ClientHellos, so no cookie exchange took place");
				break;
			case { Feature: Feature.PacketLoss }:
				Expect(proxy is { Dropped: > 0 }, "no datagram was dropped");
				break;
			case { Feature: Feature.RecordSizeLimit }:
				Expect(info.RemoteRecordSizeLimit is not null, "the peer advertised no record_size_limit");
				break;
			case { Feature: Feature.CertificateCompression }:
				long bytes = proxy?.BytesFromServer ?? (server ? library.BytesSent : library.BytesReceived);
				// The server's certificate is over 16 KiB uncompressed, and a few hundred bytes compressed.
				Expect(bytes < 8 * 1024, $"the server sent {bytes} bytes, so its certificate was not compressed");
				break;
			case { Feature: Feature.Ech }:
				Expect(info.IsEncryptedClientHelloAccepted, "ECH was not accepted");
				Expect(!server || info.ServerName == Credentials.ServerName, $"the inner server name is '{info.ServerName}'");
				break;
			case { Feature: Feature.Psk }:
				Expect(info.PskIdentity is { } identity && identity.Span.SequenceEqual(LibraryOptions.PskIdentity), "the handshake did not use the PSK");
				break;
			case { Feature: Feature.OcspStapling } when !server:
				ExpectStapled(context);
				break;
		}
	}

	/// <summary>
	/// Checks the group and the signature schemes that the library reports for each connection against what the peer's tool itself logged, and that log against the case.
	/// A resumed handshake has no signatures: the library then reports the peer's scheme of the original handshake, and none of its own.
	/// </summary>
	private async Task VerifyWithPeerAsync(CaseContext context, List<TlsConnectionInfoBase> connections, List<PeerProcess> processes, CaseLog log, CancellationToken cancellationToken)
	{
		InteropCase @case = context.Case;
		if (!peer.Capabilities.HandshakeLog)
		{
			log.Write("the peer does not log its handshakes, so nothing confirms the group and the signature schemes");
			return;
		}

		List<PeerHandshake> handshakes = [];
		foreach (PeerProcess process in processes)
		{
			handshakes.AddRange(await peer.EndAsync(process, cancellationToken));
		}

		Expect(handshakes.Count == connections.Count, $"the peer logged {handshakes.Count} handshakes, not {connections.Count}");
		foreach ((TlsConnectionInfoBase info, PeerHandshake handshake) in connections.Zip(handshakes))
		{
			string logged = $"the peer logged group {Name(handshake.Group)}, retry group {Name(handshake.RetryGroup)} and signature schemes [{string.Join(", ", handshake.Schemes)}]";
			string reported = $"the library reports group {Name(info.KeyExchangeGroup)}, local scheme {Name(info.LocalSignatureScheme)} and remote scheme {Name(info.RemoteSignatureScheme)}";
			log.Write($"{logged}; {reported}");
			Expect(info.KeyExchangeGroup == handshake.Group, $"{reported}, but {logged}");
			// A client that offers one group alone sends its key share in the first ClientHello, so only the HelloRetryRequest cases have a retry for it.
			TlsKeyExchangeGroup? retryGroup = @case.Feature is Feature.HelloRetryRequest ? @case.Group : null;
			Expect(@case.Group is null || handshake.RetryGroup == retryGroup, $"{logged}, not retry group {Name(retryGroup)}");
			// The keys see too few records here for an update that nobody asks for.
			bool[] updates = @case switch
			{
				{ Feature: Feature.KeyUpdate, Parameter: "requested" or "by-library" } => [true, false],
				{ Feature: Feature.KeyUpdate } => [false],
				_ => []
			};
			Expect(handshake.KeyUpdates.SetEquals(updates), $"the request_update of the KeyUpdates that the peer logged is [{string.Join(", ", handshake.KeyUpdates)}], not [{string.Join(", ", updates)}]");
			if (@case.HasMLDsaIntermediate)
			{
				VerifyCertificates(context, info);
			}

			if (info.IsResumed)
			{
				Expect(handshake.Schemes is [], $"a resumed handshake has signatures: {logged}");
				Expect(info.LocalSignatureScheme is null && info.RemoteSignatureScheme == connections[0].RemoteSignatureScheme, $"{reported} for a resumed connection, whose original has the remote scheme {Name(connections[0].RemoteSignatureScheme)}");
				continue;
			}

			(TlsSignatureScheme? server, TlsSignatureScheme? client) = Schemes(@case, info);
			Expect((server is null) == (@case.Feature is Feature.Psk), $"{reported}, so the server signed with {Name(server)}");
			Expect((client is null) == (@case.ClientCredential is null), $"{reported}, so the client signed with {Name(client)}");
			Expect(handshake.Schemes.SequenceEqual(((TlsSignatureScheme?[])[server, client]).OfType<TlsSignatureScheme>()), $"{reported}, but {logged}");
			Expect(@case.Scheme is not { } scheme || handshake.Schemes.TrueForAll(item => item == scheme), $"not {Name(@case.Scheme)}: {logged}");
		}

		if (@case.TrustAnchorPath is { } path)
		{
			VerifyTrustAnchors(context, path, connections[0], await peer.ReadTrustAnchorsAsync(processes[0], cancellationToken), log);
		}

		static string Name<T>(T? value) where T : struct
		{
			return value?.ToString() ?? "none";
		}
	}

	/// <summary>A client restores the server's whole chain, but a server ticket keeps just the client's leaf.</summary>
	private static void VerifyCertificates(CaseContext context, TlsConnectionInfoBase info)
	{
		bool server = context.Case.Side is LibrarySide.Server;
		Credential? local = server ? context.ServerCredential : context.ClientCredential;
		Credential? remote = server ? context.ClientCredential : context.ServerCredential;
		if (!info.IsResumed && local is not null)
		{
			Expect(info.LocalCertificate is { } certificate && certificate.Encoded.Span.SequenceEqual(local.Certificate.Encoded.Span), "the library did not authenticate with its expected leaf");
		}

		if (remote is null)
		{
			return;
		}

		Expect(info.RemoteCertificate is { } leaf && leaf.Encoded.Span.SequenceEqual(remote.Certificate.Encoded.Span), "the peer's leaf is missing or differs from the expected one");
		if (server && info.IsResumed)
		{
			Expect(info.RemoteCertificates is [_], "the server did not restore just the client's leaf");
		}
		else
		{
			Expect(info.RemoteCertificates is [_, var issuer] && remote.Intermediate is { } expected && issuer.Encoded.Span.SequenceEqual(expected.Certificate.Encoded.Span), "the peer's chain is not the expected leaf and intermediate");
		}
	}

	/// <summary>
	/// Checks the trust anchors that the messages name, their certificates, and the mark of a certificate that the other side asked for, as the peer's tool itself logged them, against the case, and the certificates that the library reports against that log.
	/// </summary>
	private static void VerifyTrustAnchors(CaseContext context, TrustAnchorPath path, TlsConnectionInfoBase info, IReadOnlyList<TrustAnchorMessage> messages, CaseLog log)
	{
		TrustAnchorCredentials anchors = context.Credentials.TrustAnchors;
		string request = anchors.RequestedId(path);
		string mark = path is TrustAnchorPath.Fallback ? "" : ", marked";
		string[] expected = context.ClientCredential is null
			? [$"ClientHello {request}", $"EncryptedExtensions {anchors.Server.TrustAnchorIds}", $"Certificate server {path}{mark}"]
			: [$"ClientHello {request}", $"EncryptedExtensions {anchors.Server.TrustAnchorIds}", $"CertificateRequest {request}", $"Certificate server {path}{mark}", $"Certificate client {path}{mark}"];
		string[] actual = [.. messages.Select(message => message.Leaf is { } leaf
			? $"{message.Name} {anchors.Name(leaf)}{(message.TrustAnchorIds is null ? "" : ", marked")}"
			: $"{message.Name} {message.TrustAnchorIds ?? "without trust_anchors"}")];
		Certificate?[] certificates = context.Case.Side is LibrarySide.Server ? [info.LocalCertificate, info.RemoteCertificate] : [info.RemoteCertificate, info.LocalCertificate];
		string[] names = [.. certificates.OfType<Certificate>().Select(certificate => anchors.Name(Convert.ToBase64String(certificate.Encoded.Span)))];
		string logged = $"the peer logged [{string.Join("; ", actual)}]";
		string reported = $"the library reports the certificates [{string.Join("; ", names)}]";
		log.Write($"{logged}; {reported}");
		Expect(actual.SequenceEqual(expected), $"{logged}, not [{string.Join("; ", expected)}]");
		Expect(names.SequenceEqual(messages.Select(static message => message.Leaf).OfType<string>().Select(anchors.Name)), $"{reported}, but {logged}");
	}

	/// <summary>The schemes of the server's and the client's signatures, which the library reports as its own and its peer's.</summary>
	private static (TlsSignatureScheme? Server, TlsSignatureScheme? Client) Schemes(InteropCase @case, TlsConnectionInfoBase info)
	{
		return @case.Side is LibrarySide.Server ? (info.LocalSignatureScheme, info.RemoteSignatureScheme) : (info.RemoteSignatureScheme, info.LocalSignatureScheme);
	}

	/// <summary>Checks that the library's validator, which has no other source of revocation status, got exactly the response that the peer staples.</summary>
	private static void ExpectStapled(CaseContext context)
	{
		byte[] expected = context.StapledResponse.Encoded;
		byte[]? stapled = context.StapleRecorder?.StapledOcspResponse;
		Expect(stapled.AsSpan().SequenceEqual(expected), $"the library's validator got {stapled?.Length ?? 0} bytes of stapled OCSP response, not the {expected.Length} that the peer staples");
	}

	private static void Expect(bool condition, string failure)
	{
		if (!condition)
		{
			throw new InteropException(char.ToUpperInvariant(failure[0]) + failure.Substring(1) + ".");
		}
	}

	private static void LogHandshake(CaseLog log, LibraryConnection library, UdpProxy? proxy)
	{
		TlsConnectionInfoBase info = library.Info;
		log.Write($"handshake: {library.Protocol} {info.CipherSuite} {info.KeyExchangeGroup} alpn='{info.ApplicationProtocol}' sni={info.ServerName} resumed={info.IsResumed} ems={info.UsesExtendedMainSecret} rsl={info.RemoteRecordSizeLimit} ech={info.IsEncryptedClientHelloAccepted} sent={library.BytesSent} received={library.BytesReceived}"
			+ (proxy is null ? "" : $" proxy: clientHellos={proxy.ClientHellos} dropped={proxy.Dropped} fromServer={proxy.BytesFromServer} fromClient={proxy.BytesFromClient}"));
	}

	/// <summary>Lines of 63 random digits keep test data distinct from peer commands and status messages.</summary>
	private static string Payload(int size)
	{
		StringBuilder text = new(size);
		while (text.Length < size)
		{
			for (int i = 0; i < 63; i++)
			{
				text.Append((char)('0' + RandomNumberGenerator.GetInt32(10)));
			}

			text.Append('\n');
		}

		return text.ToString();
	}

	private static int FreePort(bool datagram)
	{
		using Socket socket = datagram ? new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp) : new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
		socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
		return socket.LocalEndPoint is IPEndPoint endPoint ? endPoint.Port : throw new InvalidOperationException("The socket has no local address.");
	}

	private static string Describe(Exception exception)
	{
		StringBuilder text = new();
		for (Exception? current = exception; current is not null; current = current.InnerException)
		{
			text.Append(text.Length is 0 ? "" : " <- ").Append(current switch
			{
				InteropException => current.Message,
				TlsException tls => $"TlsException ({tls.Error}{(tls.Alert is { } alert ? $", {alert}" : "")}): {tls.Message}",
				AuthenticationException => $"AuthenticationException: {current.Message}",
				_ => $"{current.GetType().Name}: {current.Message}"
			});
		}

		return text.ToString();
	}

	private static string Tail(string text)
	{
		string[] lines = text.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
		return string.Join(" | ", lines.AsSpan(Math.Max(0, lines.Length - 4)));
	}

	private static string Shorten(string text)
	{
		return text.Length <= 16 * 1024 ? text : $"{text.AsSpan(0, 8 * 1024)}{Environment.NewLine}... {text.Length - 16 * 1024} characters ...{Environment.NewLine}{text.AsSpan(text.Length - 8 * 1024)}";
	}

	private abstract class Server : IAsyncDisposable
	{
		public UdpProxy? Proxy { get; protected init; }

		public abstract Task<LibraryConnection> AcceptAsync(CancellationToken cancellationToken);

		public abstract ValueTask DisposeAsync();
	}

	private sealed class StreamServer : Server
	{
		private readonly TcpListener _listener;

		private readonly TlsConfiguration _configuration;

		private StreamServer(TlsConfiguration configuration, CaseContext context)
		{
			_configuration = configuration;
			_listener = new TcpListener(IPAddress.Loopback, 0);
			_listener.Start();
			context.Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
		}

		public static StreamServer Start(TlsConfiguration configuration, CaseContext context)
		{
			return new StreamServer(configuration, context);
		}

		public override async Task<LibraryConnection> AcceptAsync(CancellationToken cancellationToken)
		{
			TcpClient tcp = await _listener.AcceptTcpClientAsync(cancellationToken);
			CountingStream counter = new(tcp.GetStream());
			TlsStream stream = new(counter, _configuration);
			try
			{
				await stream.HandshakeAsync(cancellationToken);
			}
			catch
			{
				await stream.DisposeAsync();
				throw;
			}

			return new TlsLibraryConnection(stream, counter);
		}

		public override ValueTask DisposeAsync()
		{
			_listener.Dispose();
			return ValueTask.CompletedTask;
		}
	}

	private sealed class DatagramServer : Server
	{
		private readonly DtlsListener _listener;

		private readonly UdpProxy _proxy;

		private DatagramServer(DtlsListener listener, UdpProxy proxy)
		{
			_listener = listener;
			_proxy = proxy;
			Proxy = proxy;
		}

		public static DatagramServer Start(DtlsConfiguration configuration, CaseContext context)
		{
			DtlsListener listener = DtlsListener.Listen(new IPEndPoint(IPAddress.Loopback, 0), configuration, new DtlsListenerOptions { EngineOptions = EngineOptions() });
			UdpProxy proxy = CreateProxy(listener.LocalEndPoint, context.Case);
			context.Port = proxy.Port;
			return new DatagramServer(listener, proxy);
		}

		public override async Task<LibraryConnection> AcceptAsync(CancellationToken cancellationToken)
		{
			return new DtlsLibraryConnection(await _listener.AcceptAsync(cancellationToken));
		}

		public override async ValueTask DisposeAsync()
		{
			await _proxy.DisposeAsync();
			await _listener.DisposeAsync();
		}
	}
}
