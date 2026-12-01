namespace Tls.Tests;

/// <summary>The bytes one engine has sent and the other has not consumed yet, as a stream would hold them.</summary>
internal sealed class TlsWire
{
	private readonly List<byte> _bytes = [];

	public int Length => _bytes.Count;

	/// <summary>What each <see cref="Take" /> took, in order.</summary>
	public List<byte[]> Taken { get; } = [];

	public void Take(TlsEngine sender)
	{
		if (Drain(sender) is { Length: not 0 } bytes)
		{
			Taken.Add(bytes);
			_bytes.AddRange(bytes);
		}
	}

	public static byte[] Drain(TlsEngine sender)
	{
		List<byte> bytes = [];
		byte[] buffer = new byte[4096];
		while (sender.HasPendingOutput)
		{
			sender.DrainPendingOutput(buffer, out int written);
			bytes.AddRange(buffer.AsSpan(0, written));
		}

		return [.. bytes];
	}

	public void Add(ReadOnlySpan<byte> bytes)
	{
		_bytes.AddRange(bytes);
	}

	public byte[] Peek()
	{
		return [.. _bytes];
	}

	public void Consume(int count)
	{
		_bytes.RemoveRange(0, count);
	}
}

/// <summary>Drives a TLS client and server engine against each other over <see cref="TlsWire" />s.</summary>
internal static class TlsPeers
{
	/// <summary>Resolves a status that suspends the handshake; false leaves it to <see cref="Step" />.</summary>
	public delegate bool Resolver(TlsEngine engine, TlsEngineStatus status);

	public static void Connect(TlsEngine client, TlsEngine server, TlsWire toServer, TlsWire toClient, Resolver? resolve = null)
	{
		for (int round = 0; round < 32 && !(client.IsHandshakeComplete && server.IsHandshakeComplete); ++round)
		{
			Step(client, toClient, resolve);
			toServer.Take(client);
			Step(server, toServer, resolve);
			toClient.Take(server);
		}

		if (!client.IsHandshakeComplete || !server.IsHandshakeComplete)
		{
			throw new InvalidOperationException("The handshake did not complete.");
		}
	}

	public static void Step(TlsEngine engine, TlsWire input, Resolver? resolve = null)
	{
		while (!engine.IsHandshakeComplete)
		{
			TlsEngineStatus status = engine.Handshake(input.Peek(), out int consumed);
			input.Consume(consumed);
			switch (status)
			{
				case TlsEngineStatus.Complete:
				case TlsEngineStatus.NeedMoreData:
					return;
				case var other when resolve?.Invoke(engine, other) is true:
					continue;
				case TlsEngineStatus.NeedsCertificateValidation:
					engine.AcceptWithDefaultValidation();
					continue;
				case TlsEngineStatus.CertificateRequested:
					engine.SetClientCertificateContext(null);
					continue;
				case TlsEngineStatus.NeedsStoredSession:
					engine.RejectStoredSession();
					continue;
				default:
					throw new InvalidOperationException($"Unexpected {status}.");
			}
		}
	}

	public static byte[] Send(TlsEngine sender, ReadOnlySpan<byte> data)
	{
		byte[] record = new byte[data.Length + 256];
		TlsEngineStatus status = sender.Write(data, record, out int written);
		if (status is not TlsEngineStatus.Complete)
		{
			throw new InvalidOperationException($"Write returned {status}.");
		}

		return record.AsSpan(0, written).ToArray();
	}

	public static (TlsEngineStatus Status, byte[] Data) Receive(TlsEngine receiver, TlsWire input)
	{
		byte[] destination = new byte[TlsEngine.MaxPlaintextRecordSize];
		TlsEngineStatus status = receiver.Read(input.Peek(), destination, out int consumed, out int written);
		input.Consume(consumed);
		return (status, destination.AsSpan(0, written).ToArray());
	}

	/// <summary>Sends <paramref name="data" /> each way and returns what arrived, past post-handshake messages such as tickets.</summary>
	public static (byte[] AtServer, byte[] AtClient) Exchange(TlsEngine client, TlsEngine server, TlsWire toServer, TlsWire toClient, ReadOnlySpan<byte> data)
	{
		toServer.Add(Send(client, data));
		byte[] atServer = ReceiveData(server, toServer);
		toClient.Take(server);
		toClient.Add(Send(server, data));
		byte[] atClient = ReceiveData(client, toClient);
		toServer.Take(client);
		return (atServer, atClient);
	}

	/// <summary>Reads a record of application data, past post-handshake messages before it.</summary>
	public static byte[] ReceiveData(TlsEngine receiver, TlsWire input)
	{
		(TlsEngineStatus status, byte[] data) = Receive(receiver, input);
		return status is TlsEngineStatus.Complete ? data : throw new InvalidOperationException($"Read returned {status}.");
	}
}
