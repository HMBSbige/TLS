# TLS

[![NuGet](https://img.shields.io/nuget/v/TLS.svg?logo=nuget)](https://www.nuget.org/packages/TLS)

A modern, fully managed TLS and DTLS stack for .NET.

- **Protocols:** versions 1.2 and 1.3 of TLS and DTLS, with SNI, ALPN, session resumption and [Encrypted Client Hello](#encrypted-client-hello).
- **Authentication:** X.509 and Merkle Tree certificates, mutual authentication, raw public keys and pre-shared keys.
- **Post-quantum:** hybrid and standalone ML-KEM key exchange, ML-DSA signatures.
- **DTLS:** stateless cookies, connection IDs, path MTU handling and DTLS-SRTP.

## Getting started

```sh
dotnet package add TLS
```

| I/O | API | Handshake |
| --- | --- | --- |
| TLS over `Stream` or `IDuplexPipe` | [TlsStream](src/Tls/TlsStream.cs) or [TlsPipe](src/Tls/TlsPipe.cs) | Call `HandshakeAsync` before reading or writing. |
| DTLS over UDP | [DtlsTransport.ConnectAsync](src/Tls/DtlsTransport.cs) or [DtlsListener.AcceptAsync](src/Tls/DtlsListener.cs) | Both methods complete the handshake. |
| DTLS over [IDatagramTransport](src/Tls/IDatagramTransport.cs) | `new DtlsTransport(transport, config)` | Call `HandshakeAsync`. You retain ownership of the transport. |
| Custom event loop | [TlsEngine](src/Tls/TlsEngine.cs) or [DtlsEngine](src/Tls/DtlsEngine.cs) | Drive the [Sans-IO engine](#sans-io-engines) yourself. |

Reuse immutable, thread-safe configurations across connections. On clients, set `TargetHost` to the DNS name or IP address the certificate must match. The transport does not infer it from the endpoint.

### TLS client

```csharp
using System.Net.Sockets;
using Tls;

const string host = "example.com";
using TlsConfiguration config = TlsConfiguration.CreateClient(new TlsClientOptions { TargetHost = host });
using CancellationTokenSource timeout = new(TimeSpan.FromSeconds(10));
using TcpClient tcp = new();
await tcp.ConnectAsync(host, 443, timeout.Token);

await using TlsStream tls = new(tcp.GetStream(), config);
await tls.HandshakeAsync(timeout.Token);
Console.WriteLine(tls.ConnectionInfo?.Protocol);
```

### DTLS client

The [echo server](#dtls-server) needs a certificate the client trusts for `localhost`. Here and below, `ct` is the caller's cancellation token.

```csharp
using System.Net;
using Tls;

IPEndPoint endpoint = new(IPAddress.Loopback, 4433);
using DtlsConfiguration config = DtlsConfiguration.CreateClient(new DtlsClientOptions { TargetHost = "localhost" });
await using DtlsTransport client = await DtlsTransport.ConnectAsync(endpoint, config, cancellationToken: ct);

await client.SendAsync("ping"u8.ToArray(), ct);
byte[] buffer = new byte[DtlsEngine.MaxPlaintextRecordSize];
int length = await client.ReceiveAsync(buffer, ct);
```

### Server credentials

Both servers use the following credential. Load the chain leaf first. Keep the private key alive while connections can sign with it. Shared keys must support concurrent signing.

```csharp
using CryptoBase.Abstractions.Signatures;
using CryptoBase.Signatures;
using CryptoBase.X509;
using Tls;

Certificate[] chain = Certificate.DecodePemAll(await File.ReadAllTextAsync("chain.pem", ct));
using ISignatureKey key = SignatureKey.ImportFromPem(await File.ReadAllTextAsync("key.pem", ct));
TlsCertificateContext certificate = TlsCertificateContext.Create(chain, key);
```

### TLS server

Wrap the accepted connection's `Stream`. Disposing `TlsStream` closes the underlying stream unless you set `leaveInnerStreamOpen`.

```csharp
using TlsConfiguration config = TlsConfiguration.CreateServer(new TlsServerOptions
{
    ServerCertificateContexts = [certificate],
});
await using TlsStream tls = new(stream, config);
await tls.HandshakeAsync(ct);
```

### DTLS server

Listen on a local `IPEndPoint` such as `endpoint` in the [DTLS client](#dtls-client) example. Keep the listener and configuration alive while serving clients. This server echoes one message if it fits in an outgoing datagram.

```csharp
using DtlsConfiguration config = DtlsConfiguration.CreateServer(new DtlsServerOptions
{
    ServerCertificateContexts = [certificate],
});
await using DtlsListener listener = DtlsListener.Listen(endpoint, config);
await using DtlsTransport peer = await listener.AcceptAsync(ct);

byte[] buffer = new byte[DtlsEngine.MaxPlaintextRecordSize];
int length = await peer.ReceiveAsync(buffer, ct);
if (length >= 0 && length <= peer.MaxApplicationDataSize)
{
    await peer.SendAsync(buffer.AsMemory(0, length), ct);
}
```

## Connection handling

- **TLS streams:** one read and one write may run concurrently. Canceling a read leaves the connection usable. Canceling a write after part of it has been encrypted closes the write side.
- **TLS pipes:** keep a read pending to process key updates and shutdown. After the handshake, `await Output.CompleteAsync()` waits for the transport to accept `close_notify`.
- **DTLS:** `ReceiveAsync` returns one message. `0` means an empty message; `-1` means the peer sent `close_notify`.
- **Shutdown:** call `ShutdownAsync` on a stream or datagram transport to send `close_notify`. Disposal is best effort.

### Sans-IO engines

Make [engine calls](src/Tls/TlsEngineBase.cs) one at a time. Start a client by calling `Handshake` with empty input. Retain unconsumed bytes, resolve [pause statuses](src/Tls/TlsEngineStatus.cs) and resume the call. Drain and send pending output after every call. Once the handshake completes, use `Read` and `Write`.

For DTLS, preserve datagram boundaries and call `HandleTimeout` when `GetNextTimeout` expires. If `Write` returns `NeedMoreData`, retry the same message after draining output or, if none is queued, after `Read` or `HandleTimeout`.

## Authentication

### Certificates

By default, clients verify `TargetHost` and build the certificate chain to a system root. Revocation checks are off. To enable them, configure the validator with `X509RevocationMode.Online` or `Offline`. The TLS layer does not enforce OCSP Must-Staple.

- **Private roots:** set `CertificateValidator` to `TrustAnchorCertificateValidator` with your own trust anchors.
- **Client authentication:** supply `ClientCertificateContexts` on the client. On the server, set `ClientCertificateRequested` for optional authentication or `ClientCertificateRequired` for mandatory authentication.
- **Merkle Tree certificates (1.3):** give `TrustAnchorCertificateValidator` a `TrustAnchor` built from the CA's `MerkleTreeAuthority`. For landmark-relative proofs, supply landmarks via `TryUpdateLandmarks`. The proof can change without changing the certified data, so compare `TbsCertificate` or `PublicKeyInfo` rather than the whole-certificate fingerprint.

### Trust anchor IDs

In TLS and DTLS 1.3, IDs guide chain selection, **not validation**. Without [ECH](#encrypted-client-hello), the client's request is visible on the network. Any client that completes the key exchange can read the server's request.

| Setting | Request |
| --- | --- |
| `RequestedTrustAnchorIds = null` | None (default) |
| `RequestedTrustAnchorIds = []` | Empty list. A client can learn the server's offers without naming a CA. |
| `RequestedTrustAnchorIds = [id]` | A specific CA or group |
| `RequestValidatorTrustAnchorIds = true` | The validator's IDs, or an empty list for the platform validator. Leave `RequestedTrustAnchorIds` null. |

To advertise a chain, pass `trustAnchorId` to [TlsCertificateContext.Create](src/Tls/TlsCertificateContext.cs) and omit the trust anchor from the chain. Put a widely trusted fallback last.

To retry after certificate rejection, call [SelectRetryTrustAnchorId](src/Tls/TlsException.cs) on the `TlsException` inside `AuthenticationException`. Pass only trusted IDs you are willing to disclose. If it returns an ID, set `RetryTrustAnchorId` in the engine options and reconnect to the same server once, without changing validation.

### Raw public keys

Set `ServerRawPublicKeys` on the server. On the client, include `TlsCertificateType.RawPublicKey` in `AcceptedCertificateTypes` and verify the key against a trusted pin in `RawPublicKeyValidationCallback`.

### Pre-shared keys

Set `PskIdentity` and `PskKey` on the client. The server's `PskKeyResolver` returns the key or `null` for an unknown identity. Choose an opaque identity: it can travel in plaintext.

Use a separate random key per client with at least 128 bits of entropy. Short or human-chosen keys are vulnerable to offline guessing. Short keys require `AllowShortPskKey` and are limited to TLS and DTLS 1.2.

## Configuration

For defaults and constraints, see the [shared](src/Tls/TlsOptionsBase.cs), [client](src/Tls/TlsClientOptionsBase.cs) and [server](src/Tls/TlsServerOptionsBase.cs) options.

### Server name selection

Set `ServerConfigurationSelector` on a configuration without certificates or raw keys. Return a configuration for the requested name or `null` to reject it. The initial configuration negotiates the version and, in 1.3, the cipher suite and group. The selected configuration defines authentication policy.

Isolate private CAs in separate configurations. A server can advertise trust anchor IDs for chains it does not send.

### Encrypted Client Hello

- **Client:** supply `EncryptedClientHelloConfigList`; the library does not fetch ECH configs from DNS. Set `EncryptedClientHelloRequired` to prevent cleartext fallback.
- **Shared-mode server:** set `EncryptedClientHelloKeys` and publish the config list in the `ech` parameter of the HTTPS or SVCB record. The public name needs a broadly trusted certificate because only the inner ClientHello carries trust anchor IDs.

### Resumption

To resume across servers, share `ResumptionKeys` and `ResumptionScope`. For 1.2 session IDs, also share a `SessionStore`. **Change the scope when client authentication policy changes:** resumed sessions skip reauthentication.

### Algorithms

Leave algorithm lists unset to follow the [library's policy](docs/design.md#algorithms). If your validator cannot verify a scheme, exclude it from `AcceptedSignatureAlgorithms` and `AcceptedCertificateSignatureAlgorithms`. Enable CCM_8 only with additional protection against forgery.

## Not supported

No 0-RTT, renegotiation, record compression, non-AEAD suites, FFDHE or DTLS over reliable transports. No client-facing proxy for split-mode ECH.

## License

[MIT](LICENSE)
