using System.Net;
using System.Net.Sockets;
using Tls;

namespace Interop;

/// <summary>
/// Handshakes of the library with itself before the cases: a cold process validates its first certificates slowly enough that a DTLS 1.3 client acknowledges the server's flight before its Finished.
/// OpenSSL 4.1.0 refuses that ACK (interop_config.json).
/// </summary>
internal static class WarmUp
{
	public static async Task RunAsync(Credentials credentials, CancellationToken cancellationToken)
	{
		using CancellationTokenSource timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
		timeout.CancelAfter(TimeSpan.FromSeconds(30));
		foreach (CredentialKind kind in (CredentialKind[])[CredentialKind.EcdsaP256, CredentialKind.Rsa, CredentialKind.MLDsa87])
		{
			await DatagramAsync(credentials, kind, timeout.Token);
			await StreamAsync(credentials, kind, timeout.Token);
		}
	}

	private static async Task DatagramAsync(Credentials credentials, CredentialKind kind, CancellationToken cancellationToken)
	{
		using DtlsConfiguration server = DtlsConfiguration.CreateServer(new DtlsServerOptions { ServerCertificateContexts = [credentials.Server(kind).Context()] });
		using DtlsConfiguration client = DtlsConfiguration.CreateClient(new DtlsClientOptions { TargetHost = "localhost", CertificateValidator = credentials.CreateValidator() });
		await using DtlsListener listener = DtlsListener.Listen(new IPEndPoint(IPAddress.Loopback, 0), server);
		Task<DtlsTransport> accepted = listener.AcceptAsync(cancellationToken).AsTask();
		await using DtlsTransport connection = await DtlsTransport.ConnectAsync(listener.LocalEndPoint, client, cancellationToken: cancellationToken);
		await using DtlsTransport serverConnection = await accepted;
	}

	private static async Task StreamAsync(Credentials credentials, CredentialKind kind, CancellationToken cancellationToken)
	{
		using TlsConfiguration server = TlsConfiguration.CreateServer(new TlsServerOptions { ServerCertificateContexts = [credentials.Server(kind).Context()] });
		using TlsConfiguration client = TlsConfiguration.CreateClient(new TlsClientOptions { TargetHost = "localhost", CertificateValidator = credentials.CreateValidator() });
		using TcpListener listener = new(IPAddress.Loopback, 0);
		listener.Start();
		Task<TcpClient> accepting = listener.AcceptTcpClientAsync(cancellationToken).AsTask();
		using TcpClient tcp = new(AddressFamily.InterNetwork);
		await tcp.ConnectAsync((IPEndPoint)listener.LocalEndpoint, cancellationToken);
		using TcpClient serverTcp = await accepting;
		await using TlsStream clientStream = new(tcp.GetStream(), client);
		await using TlsStream serverStream = new(serverTcp.GetStream(), server);
		await Task.WhenAll(clientStream.HandshakeAsync(cancellationToken).AsTask(), serverStream.HandshakeAsync(cancellationToken).AsTask());
	}
}
