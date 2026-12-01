using System.Buffers;
using System.IO.Pipelines;
using System.Net.Security;
using System.Security.Authentication;

namespace Tls.Benchmarks;

/// <summary>What a server application reads and writes through: TlsPipe, or a TLS stream behind the pipe adapters of Kestrel's HttpsConnectionMiddleware.</summary>
public enum Variant
{
	TlsPipe,

	/// <summary>Exposes TlsStream through PipeReader.Create and PipeWriter.Create.</summary>
	TlsStreamAdapters,

	/// <summary>Exposes platform TLS through SslStream, PipeReader.Create and PipeWriter.Create.</summary>
	SslStreamAdapters
}

/// <summary>The plaintext duplex pipe at one end of a TLS connection.</summary>
public sealed class Connection(IDuplexPipe application, Func<ValueTask> dispose, Func<long> transportSends, string cipherSuite, Func<int>? blocksHeld = null) : IAsyncDisposable
{
	public string CipherSuite => cipherSuite;

	/// <summary>The plaintext buffers that TlsPipe holds, none on an idle connection; -1 for the stream variants.</summary>
	public int BlocksHeld => blocksHeld?.Invoke() ?? -1;

	public PipeReader Input => application.Input;

	public PipeWriter Output => application.Output;

	/// <summary>Counts transport flush calls for TlsPipe and transport writes for stream variants.</summary>
	public long TransportSends => transportSends();

	public ValueTask DisposeAsync()
	{
		return dispose();
	}
}

public static class Variants
{
	/// <summary>Creates the plaintext buffer pool for each new TlsPipe connection, defaulting to the shared pool.</summary>
	internal static Func<ArrayPool<byte>>? BlockPool { get; set; }

	/// <summary>Runs the handshake of one end of <paramref name="variant" /> over <paramref name="transport" /> and returns its plaintext pipe.</summary>
	public static async Task<Connection> ConnectAsync(Variant variant, IDuplexPipe transport, bool isServer, Credentials credentials)
	{
		switch (variant)
		{
			case Variant.TlsPipe:
			{
				CountingPipe counted = new(transport);
				TlsPipe pipe = new(counted, isServer ? credentials.Server : credentials.Client, leaveTransportOpen: true);
				if (BlockPool?.Invoke() is { } pool)
				{
					TlsPipeInternals.SetBlockPool(pipe, pool);
				}

				await pipe.HandshakeAsync();
				return new Connection(pipe, pipe.DisposeAsync, () => counted.Flushes, pipe.ConnectionInfo?.CipherSuite.ToString() ?? "", () => TlsPipeInternals.BlocksHeld(pipe));
			}
			case Variant.TlsStreamAdapters:
			{
				DuplexPipeStream inner = new(transport);
				TlsStream stream = new(inner, isServer ? credentials.Server : credentials.Client, leaveInnerStreamOpen: true);
				await stream.HandshakeAsync();
				return Adapt(stream, inner, stream.ConnectionInfo?.CipherSuite.ToString() ?? "");
			}
			case Variant.SslStreamAdapters:
			{
				DuplexPipeStream inner = new(transport);
				SslStream stream = new(inner, leaveInnerStreamOpen: true);
				if (isServer)
				{
					await stream.AuthenticateAsServerAsync(new SslServerAuthenticationOptions { ServerCertificate = credentials.Platform, EnabledSslProtocols = SslProtocols.Tls13 });
				}
				else
				{
					await stream.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = "localhost", EnabledSslProtocols = SslProtocols.Tls13, RemoteCertificateValidationCallback = static (_, _, _, _) => true });
				}

				return Adapt(stream, inner, stream.NegotiatedCipherSuite.ToString());
			}
			default:
				throw new ArgumentOutOfRangeException(nameof(variant), variant, null);
		}
	}

	public static async Task<(Connection Client, Connection Server, Network Network)> ConnectPairAsync(Variant variant, Credentials credentials)
	{
		Network network = new();
		Task<Connection> server = ConnectAsync(variant, network.Server, isServer: true, credentials);
		Task<Connection> client = ConnectAsync(variant, network.Client, isServer: false, credentials);
		return (await client, await server, network);
	}

	public static async Task DisposeAsync(Connection client, Connection server, Network network)
	{
		await client.DisposeAsync();
		await server.DisposeAsync();
		await network.DisposeAsync();
	}

	public static ValueTask<FlushResult> SendAsync(PipeWriter output, ReadOnlySpan<byte> message)
	{
		output.Write(message);
		return output.FlushAsync();
	}

	/// <summary>Reads exactly <paramref name="length" /> bytes.</summary>
	public static async Task ReceiveAsync(PipeReader input, long length)
	{
		while (length > 0)
		{
			ReadResult result = await input.ReadAsync();
			long take = Math.Min(length, result.Buffer.Length);
			input.AdvanceTo(result.Buffer.GetPosition(take));
			length -= take;
			if (take is 0 && result.IsCompleted)
			{
				throw new EndOfStreamException();
			}
		}
	}

	private static Connection Adapt(Stream stream, DuplexPipeStream inner, string cipherSuite)
	{
		StreamAdapters adapters = new(stream);
		return new Connection(adapters, async () =>
		{
			await adapters.CompleteAsync();
			await stream.DisposeAsync();
		}, () => inner.Writes, cipherSuite);
	}

	private sealed class CountingPipe(IDuplexPipe inner) : IDuplexPipe
	{
		private readonly CountingWriter _output = new(inner.Output);

		public long Flushes => _output.Flushes;

		public PipeReader Input => inner.Input;

		public PipeWriter Output => _output;

		private sealed class CountingWriter(PipeWriter inner) : PipeWriter
		{
			private long _flushes;

			public long Flushes => Interlocked.Read(ref _flushes);

			public override bool CanGetUnflushedBytes => inner.CanGetUnflushedBytes;

			public override long UnflushedBytes => inner.UnflushedBytes;

			public override void Advance(int bytes)
			{
				inner.Advance(bytes);
			}

			public override void CancelPendingFlush()
			{
				inner.CancelPendingFlush();
			}

			public override void Complete(Exception? exception = null)
			{
				inner.Complete(exception);
			}

			public override ValueTask CompleteAsync(Exception? exception = null)
			{
				return inner.CompleteAsync(exception);
			}

			public override ValueTask<FlushResult> FlushAsync(CancellationToken cancellationToken = default)
			{
				Interlocked.Increment(ref _flushes);
				return inner.FlushAsync(cancellationToken);
			}

			public override Memory<byte> GetMemory(int sizeHint = 0)
			{
				return inner.GetMemory(sizeHint);
			}

			public override Span<byte> GetSpan(int sizeHint = 0)
			{
				return inner.GetSpan(sizeHint);
			}
		}
	}
}
