using System.Buffers;

namespace Tls.Tests;

/// <summary>Exchanges datagrams between two DTLS engines, resolves handshake suspensions, and records both directions.</summary>
internal sealed class SessionPump(DtlsEngine client, DtlsEngine server) : HandshakeResolver
{
	/// <summary>The rounds after which <see cref="Handshake" /> and <see cref="Exchange" /> report an exchange that does not end.</summary>
	private const int MaxRounds = 64;

	private readonly Queue<byte[]> _toServer = new();
	private readonly Queue<byte[]> _toClient = new();

	public List<byte[]> ClientDatagrams { get; } = [];

	public List<byte[]> ServerDatagrams { get; } = [];

	/// <summary>The clock of both engines; when set, <see cref="Exchange" /> advances it to the delayed ACK deadlines (RFC 9147, Section 7.1), so held ACKs go out too.</summary>
	public ManualTimeProvider? Time { get; init; }

	/// <exception cref="InvalidOperationException">The handshake did not complete, or the exchange did not end.</exception>
	public void Handshake()
	{
		client.Handshake([], out _);
		Drain(client, _toServer, ClientDatagrams);
		for (int round = 0; round < MaxRounds && !(client.IsHandshakeComplete && server.IsHandshakeComplete && _toServer.Count is 0 && _toClient.Count is 0); ++round)
		{
			DeliverQueued();
		}

		if (!client.IsHandshakeComplete || !server.IsHandshakeComplete)
		{
			throw new InvalidOperationException("The handshake did not complete.");
		}

		if (_toServer.Count is not 0 || _toClient.Count is not 0)
		{
			throw Unsettled("handshake");
		}

		if (Time is not null)
		{
			Exchange();
		}
	}

	/// <summary>Delivers queued datagrams until both engines are idle.</summary>
	/// <exception cref="InvalidOperationException">The exchange did not end.</exception>
	public void Exchange()
	{
		Drain(client, _toServer, ClientDatagrams);
		Drain(server, _toClient, ServerDatagrams);
		for (int round = 0; _toServer.Count is not 0 || _toClient.Count is not 0 || FireAckTimer(); ++round)
		{
			if (round == MaxRounds)
			{
				throw Unsettled("exchange");
			}

			DeliverQueued();
		}
	}

	private InvalidOperationException Unsettled(string exchange)
	{
		return new InvalidOperationException($"The {exchange} did not end within {MaxRounds} rounds: {_toServer.Count} datagrams wait for the server and {_toClient.Count} for the client; the client {Describe(client)}; the server {Describe(server)}.");
	}

	private static string Describe(DtlsEngine session)
	{
		string ackTimer = session.Core.AckTimeout is { } ack ? $"an ACK due in {ack}" : "no ACK due";
		string timeout = session.GetNextTimeout() is { } next ? $"its next timeout in {next}" : "no timeout";
		return $"{(session.IsHandshakeComplete ? "completed its handshake" : "is in its handshake")}, {(session.HasPendingOutput ? "has output pending" : "has no output pending")}, {ackTimer} and {timeout}";
	}

	/// <summary>Advances <see cref="Time" /> to the earliest pending ACK deadline and processes both engines' timeouts; false when no ACK waits or no clock is set.</summary>
	private bool FireAckTimer()
	{
		if (Time is not { } time || Earliest(client.Core.AckTimeout, server.Core.AckTimeout) is not { } delay)
		{
			return false;
		}

		time.Advance(delay);
		client.HandleTimeout();
		server.HandleTimeout();
		Drain(client, _toServer, ClientDatagrams);
		Drain(server, _toClient, ServerDatagrams);
		return true;
	}

	private static TimeSpan? Earliest(TimeSpan? first, TimeSpan? second)
	{
		return first is { } a && second is { } b ? (a < b ? a : b) : first ?? second;
	}

	private void DeliverQueued()
	{
		while (_toServer.TryDequeue(out byte[]? datagram))
		{
			Deliver(server, datagram, _toClient, ServerDatagrams);
		}

		while (_toClient.TryDequeue(out byte[]? datagram))
		{
			Deliver(client, datagram, _toServer, ClientDatagrams);
		}
	}

	/// <summary>Hands datagrams to one engine, resolving suspensions as <see cref="Handshake" /> does, and returns its response, logged but not queued for its peer.</summary>
	public List<byte[]> DeliverTo(DtlsEngine session, IEnumerable<byte[]> datagrams)
	{
		List<byte[]> log = session == server ? ServerDatagrams : ClientDatagrams;
		int start = log.Count;
		foreach (byte[] datagram in datagrams)
		{
			Deliver(session, datagram, null, log);
		}

		return log[start..];
	}

	public static List<byte[]> Drain(DtlsEngine session)
	{
		List<byte[]> datagrams = [];
		Drain(session, null, datagrams);
		return datagrams;
	}

	private static void Drain(DtlsEngine session, Queue<byte[]>? output, List<byte[]> log)
	{
		if (!session.HasPendingOutput)
		{
			return;
		}

		using IMemoryOwner<byte> owner = MemoryPool<byte>.Shared.Rent(EngineCore.MaxDatagramMtu);
		Span<byte> buffer = owner.Memory.Span;
		while (session.HasPendingOutput)
		{
			if (session.DrainPendingOutput(buffer, out int written) is not TlsEngineStatus.Complete)
			{
				throw new InvalidOperationException("The queued datagram exceeds the maximum MTU.");
			}

			byte[] datagram = buffer.Slice(0, written).ToArray();
			output?.Enqueue(datagram);
			log.Add(datagram);
		}
	}

	/// <summary>Hands datagrams to an engine, resolving certificate validation with the defaults.</summary>
	public static void Receive(DtlsEngine session, IEnumerable<byte[]> datagrams)
	{
		using IMemoryOwner<byte> owner = MemoryPool<byte>.Shared.Rent(DtlsEngine.MaxPlaintextRecordSize);
		Span<byte> message = owner.Memory.Span;
		foreach (byte[] datagram in datagrams)
		{
			ReadOnlySpan<byte> rest = datagram;
			while (!rest.IsEmpty)
			{
				TlsEngineStatus status = Process(session, rest, message, out int consumed);
				while (status is TlsEngineStatus.NeedsCertificateValidation)
				{
					session.AcceptWithDefaultValidation();
					status = Process(session, [], message, out _);
				}

				rest = rest.Slice(consumed);
			}
		}
	}

	public static byte[] Read(DtlsEngine session, ReadOnlySpan<byte> datagram)
	{
		(TlsEngineStatus status, byte[] data) = session.ReadRecord(datagram, out _);
		return status is TlsEngineStatus.Complete ? data : throw new InvalidOperationException($"Read returned {status}.");
	}

	private void Deliver(DtlsEngine session, ReadOnlySpan<byte> datagram, Queue<byte[]>? output, List<byte[]> log)
	{
		using IMemoryOwner<byte> owner = MemoryPool<byte>.Shared.Rent(DtlsEngine.MaxPlaintextRecordSize);
		Span<byte> message = owner.Memory.Span;
		while (!datagram.IsEmpty)
		{
			TlsEngineStatus status = Process(session, datagram, message, out int consumed);
			while (Resolve(session, status))
			{
				status = Process(session, [], message, out _);
			}

			datagram = datagram.Slice(consumed);
		}

		Drain(session, output, log);
		RunStoreRequests(session);
	}

	private static TlsEngineStatus Process(DtlsEngine session, ReadOnlySpan<byte> datagram, Span<byte> message, out int consumed)
	{
		return session.IsHandshakeComplete ? session.Read(datagram, message, out consumed, out _) : session.Handshake(datagram, out consumed);
	}
}
