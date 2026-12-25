using System.Text;
using Tls;

namespace Interop;

internal abstract class LibraryConnection : IAsyncDisposable
{
	/// <summary>What the handshake settled; after post-handshake authentication, a new instance with the client's certificate.</summary>
	public abstract TlsConnectionInfoBase Info { get; }

	public abstract WireProtocol? Protocol { get; }

	/// <summary>Bytes written to the TLS transport, or zero for DTLS because the proxy counts bytes on the wire.</summary>
	public abstract long BytesSent { get; }

	public abstract long BytesReceived { get; }

	public ValueTask SendAsync(string text, CancellationToken cancellationToken)
	{
		return SendAsync(text, int.MaxValue, cancellationToken);
	}

	/// <summary>Sends ASCII text, limiting each DTLS message to <paramref name="messageLimit" /> bytes and preserving whole test lines when they fit.</summary>
	public abstract ValueTask SendAsync(string text, int messageLimit, CancellationToken cancellationToken);

	/// <summary>Receives the next data as text, or null after the peer's close_notify.</summary>
	public abstract ValueTask<string?> ReceiveAsync(CancellationToken cancellationToken);

	/// <summary>Server: requests a client certificate after the handshake, and completes once it is validated.</summary>
	public abstract ValueTask NegotiateClientCertificateAsync(CancellationToken cancellationToken);

	/// <summary>Sends a KeyUpdate that asks the peer for one too; false while an earlier one is on its way.</summary>
	public abstract bool UpdateKeys();

	public abstract ValueTask ShutdownAsync(CancellationToken cancellationToken);

	public abstract ValueTask DisposeAsync();
}

internal sealed class TlsLibraryConnection(TlsStream stream, CountingStream counter) : LibraryConnection
{
	private readonly byte[] _buffer = new byte[64 * 1024];

	public override TlsConnectionInfo Info => stream.ConnectionInfo ?? throw new InteropException("The handshake completed without connection info.");

	public override WireProtocol? Protocol => Info.Protocol switch
	{
		TlsProtocols.Tls12 => WireProtocol.Tls12,
		TlsProtocols.Tls13 => WireProtocol.Tls13,
		_ => null
	};

	public override long BytesSent => counter.BytesWritten;

	public override long BytesReceived => counter.BytesRead;

	public override async ValueTask SendAsync(string text, int messageLimit, CancellationToken cancellationToken)
	{
		await stream.WriteAsync(Encoding.ASCII.GetBytes(text), cancellationToken);
		await stream.FlushAsync(cancellationToken);
	}

	public override async ValueTask<string?> ReceiveAsync(CancellationToken cancellationToken)
	{
		int read = await stream.ReadAsync(_buffer, cancellationToken);
		return read is 0 ? null : Encoding.Latin1.GetString(_buffer, 0, read);
	}

	public override ValueTask NegotiateClientCertificateAsync(CancellationToken cancellationToken)
	{
		return stream.NegotiateClientCertificateAsync(cancellationToken);
	}

	public override bool UpdateKeys()
	{
		return stream.UpdateKeys(requestPeerUpdate: true);
	}

	public override ValueTask ShutdownAsync(CancellationToken cancellationToken)
	{
		return stream.ShutdownAsync(cancellationToken);
	}

	public override ValueTask DisposeAsync()
	{
		return stream.DisposeAsync();
	}
}

internal sealed class DtlsLibraryConnection(DtlsTransport transport) : LibraryConnection
{
	private readonly byte[] _buffer = new byte[DtlsEngine.MaxPlaintextRecordSize];

	public override DtlsConnectionInfo Info => transport.ConnectionInfo ?? throw new InteropException("The handshake completed without connection info.");

	public override WireProtocol? Protocol => Info.Protocol switch
	{
		DtlsProtocols.Dtls12 => WireProtocol.Dtls12,
		DtlsProtocols.Dtls13 => WireProtocol.Dtls13,
		_ => null
	};

	public override long BytesSent => 0;

	public override long BytesReceived => 0;

	/// <summary>Caps DTLS payloads at 1000 bytes and aligns them to 64-byte test lines when the negotiated and peer limits permit.</summary>
	public override async ValueTask SendAsync(string text, int messageLimit, CancellationToken cancellationToken)
	{
		byte[] bytes = Encoding.ASCII.GetBytes(text);
		int size = Math.Min(Math.Min(1000, messageLimit), transport.MaxApplicationDataSize);
		size = size >= 64 ? size / 64 * 64 : size;
		for (int offset = 0, count = 0; offset < bytes.Length; offset += size, count++)
		{
			await transport.SendAsync(bytes.AsMemory(offset, Math.Min(size, bytes.Length - offset)), cancellationToken);
			if (count % 8 is 7)
			{
				// A burst of datagrams overflows the peer's socket buffer, and DTLS does not resend application data.
				await Task.Delay(1, cancellationToken);
			}
		}
	}

	public override async ValueTask<string?> ReceiveAsync(CancellationToken cancellationToken)
	{
		int length = await transport.ReceiveAsync(_buffer, cancellationToken);
		return length < 0 ? null : Encoding.Latin1.GetString(_buffer, 0, length);
	}

	public override ValueTask NegotiateClientCertificateAsync(CancellationToken cancellationToken)
	{
		return transport.NegotiateClientCertificateAsync(cancellationToken);
	}

	public override bool UpdateKeys()
	{
		return transport.UpdateKeys(requestPeerUpdate: true);
	}

	public override ValueTask ShutdownAsync(CancellationToken cancellationToken)
	{
		return transport.ShutdownAsync(cancellationToken);
	}

	public override ValueTask DisposeAsync()
	{
		return transport.DisposeAsync();
	}
}

/// <summary>Counts transport bytes to verify certificate compression.</summary>
internal sealed class CountingStream(Stream inner) : Stream
{
	public long BytesRead { get; private set; }

	public long BytesWritten { get; private set; }

	public override bool CanRead => true;

	public override bool CanSeek => false;

	public override bool CanWrite => true;

	public override long Length => throw new NotSupportedException();

	public override long Position
	{
		get => throw new NotSupportedException();
		set => throw new NotSupportedException();
	}

	public override void Flush()
	{
		inner.Flush();
	}

	public override Task FlushAsync(CancellationToken cancellationToken)
	{
		return inner.FlushAsync(cancellationToken);
	}

	public override int Read(byte[] buffer, int offset, int count)
	{
		int read = inner.Read(buffer, offset, count);
		BytesRead += read;
		return read;
	}

	public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
	{
		int read = await inner.ReadAsync(buffer, cancellationToken);
		BytesRead += read;
		return read;
	}

	public override void Write(byte[] buffer, int offset, int count)
	{
		inner.Write(buffer, offset, count);
		BytesWritten += count;
	}

	public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
	{
		await inner.WriteAsync(buffer, cancellationToken);
		BytesWritten += buffer.Length;
	}

	public override long Seek(long offset, SeekOrigin origin)
	{
		throw new NotSupportedException();
	}

	public override void SetLength(long value)
	{
		throw new NotSupportedException();
	}

	protected override void Dispose(bool disposing)
	{
		if (disposing)
		{
			inner.Dispose();
		}

		base.Dispose(disposing);
	}
}
