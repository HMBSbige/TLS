# TLS

[![NuGet](https://img.shields.io/nuget/v/TLS.svg?logo=nuget)](https://www.nuget.org/packages/TLS)

A modern, fully managed TLS and DTLS stack for .NET.

## Features

| Area | Support |
| --- | --- |
| Protocols | TLS 1.2, TLS 1.3, DTLS 1.2, DTLS 1.3 |
| Transports | `TlsStream` (over a `Stream`), `TlsPipe` (over an `IDuplexPipe`), `DtlsTransport` (over UDP or any `IDatagramTransport`), `DtlsListener` (many DTLS clients on one socket) |
| Sans-IO | `TlsEngine` and `DtlsEngine`: state machines that do no I/O and start no timers for the session |
| Authentication | X.509 certificates, raw public keys (RFC 7250), external PSKs (with the RFC 9258 importer), client certificates, post-handshake client authentication in 1.3, ML-DSA signatures in 1.3 |
| Key exchange | X25519, X448, P-256, P-384, P-521, the post-quantum hybrids X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, and ML-KEM alone (opt-in) |
| Resumption | Tickets, 1.2 session IDs, ticket keys shared across servers, a pluggable session store |
| Privacy | Encrypted Client Hello (client, shared-mode server, split-mode backend), GREASE, ClientHello padding and extension order |
| DTLS | Stateless cookies, connection IDs, return routability checks (RFC 9853), DTLS-SRTP, path MTU handling |
| Extensions | SNI, ALPN, OCSP stapling, signed certificate timestamps, certificate compression, record_size_limit, keying material exporters |

## Usage

### TLS client

```csharp
using System.Net.Sockets;
using Tls;

using TlsConfiguration configuration = TlsConfiguration.CreateClient(new TlsClientOptions { TargetHost = "example.com" });
using TcpClient tcp = new();
await tcp.ConnectAsync("example.com", 443, cancellationToken);
await using TlsStream stream = new(tcp.GetStream(), configuration);
await stream.HandshakeAsync(cancellationToken);
await stream.WriteAsync("GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"u8.ToArray(), cancellationToken);
```

After the handshake, `ConnectionInfo` describes what was negotiated: protocol, cipher suite, ALPN, server name, the peer's certificate and the signature schemes.

### TLS server

```csharp
using CryptoBase.Abstractions.Signatures;
using CryptoBase.Signatures;
using CryptoBase.X509;

// The leaf first, then each issuer. The key must stay alive while connections may sign.
Certificate[] chain = Certificate.DecodePemAll(File.ReadAllText("chain.pem"));
using ISignatureKey key = SignatureKey.ImportFromPem(File.ReadAllText("key.pem"));
using TlsConfiguration configuration = TlsConfiguration.CreateServer(new TlsServerOptions
{
    ServerCertificateContexts = [TlsCertificateContext.Create(chain, key)],
});

using TcpClient tcp = await tcpListener.AcceptTcpClientAsync(cancellationToken);
await using TlsStream stream = new(tcp.GetStream(), configuration);
await stream.HandshakeAsync(cancellationToken);
```

### TlsPipe

`TlsPipe` runs TLS over an `IDuplexPipe` and is an `IDuplexPipe` itself. Use it for servers built on pipes, such as Kestrel:

```csharp
// In a Kestrel connection middleware.
await using TlsPipe tls = new(context.Transport, configuration);
await tls.HandshakeAsync(context.ConnectionClosed);
IDuplexPipe transport = context.Transport;
context.Transport = tls;
try
{
    await next(context);
}
finally
{
    context.Transport = transport;
}
```

After the handshake, the pipe reads from the transport only while the application reads or a client certificate negotiation runs, so keep a read pending. Completing `Output` sends close_notify; a completion before the handshake completes sends it once the handshake completes, and its `CompleteAsync` does not wait for it.

### DTLS client

```csharp
using DtlsConfiguration configuration = DtlsConfiguration.CreateClient(new DtlsClientOptions { TargetHost = "example.com" });
await using DtlsTransport client = await DtlsTransport.ConnectAsync(new DnsEndPoint("example.com", 4433), configuration, cancellationToken: cancellationToken);

await client.SendAsync("Hello, DTLS!"u8.ToArray(), cancellationToken);

byte[] buffer = new byte[DtlsEngine.MaxPlaintextRecordSize];
int length = await client.ReceiveAsync(buffer, cancellationToken);   // -1 after the peer's close_notify

await client.ShutdownAsync(cancellationToken);
```

`ConnectAsync` owns its UDP socket. For another datagram transport, pass an `IDatagramTransport` to `new DtlsTransport(datagrams, configuration)` and call `HandshakeAsync`.

### DTLS server

```csharp
using DtlsConfiguration configuration = DtlsConfiguration.CreateServer(new DtlsServerOptions
{
    ServerCertificateContexts = [TlsCertificateContext.Create(chain, key)],
});
// Failed handshakes never reach AcceptAsync; the server's LoggerFactory logs them.
await using DtlsListener listener = DtlsListener.Listen(new IPEndPoint(IPAddress.IPv6Any, 4433), configuration);

while (true)
{
    DtlsTransport connection = await listener.AcceptAsync(cancellationToken);
    _ = Task.Run(async () =>
    {
        await using (connection)
        {
            byte[] buffer = new byte[DtlsEngine.MaxPlaintextRecordSize];
            int length;
            while ((length = await connection.ReceiveAsync(buffer, cancellationToken)) >= 0)
            {
                await connection.SendAsync(buffer.AsMemory(0, length), cancellationToken);
            }
        }
    });
}
```

### Sans-IO engines

`TlsEngine` and `DtlsEngine` do no I/O. The caller moves bytes and runs the timers:

```csharp
using DtlsEngine engine = new(configuration);
TlsEngineStatus status = engine.Handshake([], out _);   // A client queues its first flight.

// Until status is Complete:
//  - while (engine.HasPendingOutput): engine.DrainPendingOutput(buffer, out int written), then send buffer[..written] as one datagram;
//  - on each datagram: status = engine.Handshake(datagram, out int consumed), and pass the rest again until it is empty;
//  - when engine.GetNextTimeout() elapses: engine.HandleTimeout();
//  - on a Needs* status: resolve it, for example with engine.AcceptWithDefaultValidation(), then call Handshake again.
// Afterwards: engine.Read(datagram, plaintext, out consumed, out written) and engine.Write(message, record, out written).
// Keep draining and sending output. Report oversized datagrams with HandleDatagramTooBig, then drain again.
// If Write returns NeedMoreData, retry the same message after draining, or if nothing is queued, after Read or HandleTimeout.
```

## Configuration

A configuration is immutable and thread-safe. Create one and share it across connections.

### Certificate validation

- The default `PlatformCertificateValidator` builds the chain to the system roots and matches `TargetHost` against subjectAltName. It does not check revocation.
- Set `CertificateValidator` to a `TrustAnchorCertificateValidator` for a private PKI, or to a `FingerprintCertificateValidator` to pin certificates.
- To check revocation, set `X509RevocationMode.Online` or `Offline` on the validator. A `TrustAnchorCertificateValidator` then also checks a stapled OCSP response.
- For Certificate Transparency, set `SignedCertificateTimestampValidationCallback`. The client then asks for signed certificate timestamps (RFC 6962) and passes those of the certificate, the TLS extension and a stapled OCSP response to the callback, which verifies them with the keys of the logs it trusts through `TlsSignedCertificateTimestampContext.VerifyTimestamp`. The client asks for a stapled OCSP response only for a validator that checks one, such as a `TrustAnchorCertificateValidator` that checks revocation, so the default validator gets no timestamps from OCSP. A server sends the list set with `TlsCertificateContext.UpdateSignedCertificateTimestampList`.
- The platform validator verifies only what the operating system does: no SM2 chains, no Ed25519 or Ed448 chains on Windows, and no ML-DSA chains on older systems. A `TrustAnchorCertificateValidator` verifies them all everywhere.
- Both sides list Ed25519, Ed448 and ML-DSA for the peer whatever their validator. Where the validator cannot verify one, leave it out of `AcceptedSignatureAlgorithms` and `AcceptedCertificateSignatureAlgorithms`, so that a peer with several chains sends another. An explicit `AcceptedCertificateSignatureAlgorithms` also refuses a chain that relies on another signature, even when the validator takes it.

### Certificates and client authentication

- `TlsCertificateContext.Create(chain, key)` takes the chain, leaf first, and an ECDSA, Ed25519, Ed448, ML-DSA (1.3 only) or RSA (2048 bits or more) key. Keys in the certificate store, a TPM or a smart card come from CryptoBase.X509's `X509Certificate2.GetSignaturePrivateKey`, which takes ML-DSA keys only on .NET 11; those that `SignatureKey` imports also work on .NET 10.
- `ServerCertificateContexts` and `ClientCertificateContexts` list credentials in preference order. Each handshake takes the first one the peer accepts.
- `ClientCertificateRequired` and `ClientCertificateRequested` control client certificates. In TLS 1.3 and DTLS 1.3, a server can also request one after the handshake with `NegotiateClientCertificateAsync`.
- `LocalSignatureScheme` and `RemoteSignatureScheme`, on the engines and `ConnectionInfo`, give the scheme with which each side proved its certificate or raw public key. After a resumption the remote one is that of the original handshake, and the local one is null. At `NeedsCertificateValidation` an engine already gives the remote one, which does not mean that the peer is trusted.
- `LocalSignatureAlgorithms` limits and orders the schemes that this side signs with. `PeerAdvertisedSignatureAlgorithms` and `PeerAdvertisedCertificateSignatureAlgorithms`, on the engines and `ConnectionInfo`, give the lists that the peer sent, in its order and with unknown values: a server has them from the ClientHello, a client from the latest CertificateRequest. Null means that the peer sent none.

### Server name selection

A server configuration without credentials delegates to `ServerConfigurationSelector`:

```csharp
using DtlsConfiguration router = DtlsConfiguration.CreateServer(new DtlsServerOptions
{
    ServerConfigurationSelector = (clientHello, _) => ValueTask.FromResult(configurations.GetValueOrDefault(clientHello.ServerName ?? "")),
});
```

Server names arrive in lowercase. Returning null refuses the handshake. The selector also sees the signature schemes and groups that the client lists, to choose a configuration that the client can verify.

The configurations that it selects hold the lists of signature algorithms and certificate types and the options of client authentication, `CertificateValidator` included; the router refuses them. The router itself negotiates the version, and in the 1.3 versions the cipher suite and the group too, so those configurations must enable what it does.

### Raw public keys

```csharp
using DtlsConfiguration client = DtlsConfiguration.CreateClient(new DtlsClientOptions
{
    AcceptedCertificateTypes = [TlsCertificateType.RawPublicKey],
    RawPublicKeyValidationCallback = (key, _) => key.Encoded.Span.SequenceEqual(pinnedServerKey),
});
using DtlsConfiguration server = DtlsConfiguration.CreateServer(new DtlsServerOptions { ServerRawPublicKeys = [serverKey] });
```

- `LocalCertificateTypes` limits and orders the types that this side sends, by default those that it has a credential for. `AcceptedCertificateTypes` lists those that it takes from the peer, by default X.509 certificates alone.
- Each side lists types in preference order, and an explicit list of the server decides. Without a type in common the handshake fails, except that a server which only requests a client certificate goes on without one when the client listed no types or the server takes X.509 alone.

### Pre-shared keys

```csharp
using DtlsConfiguration client = DtlsConfiguration.CreateClient(new DtlsClientOptions { PskIdentity = "device-1"u8.ToArray(), PskKey = secret });
using DtlsConfiguration server = DtlsConfiguration.CreateServer(new DtlsServerOptions { PskKeyResolver = LookupKeyAsync });
```

- `PskKeyResolver` returns the key for an identity, or null for an unknown one. Keys must be at least 16 bytes.
- PSK handshakes use ECDHE by default. `UsePskWithoutForwardSecrecy` and `AllowPskWithoutForwardSecrecy` (1.3), or listing `TLS_PSK_WITH_*` suites (1.2), opt out.
- Identities travel in plaintext.
- `UsePskImporter` imports keys per RFC 9258.
- `PskIdentity`, on the engines and `ConnectionInfo`, gives the identity that authenticated the session, on both sides; null means that no external PSK did. An engine at `NeedsPreSharedKey` gives the identity to look up as `OfferedPskIdentity`.

### Resumption

Servers issue session tickets after certificate handshakes, and the 1.2 versions also resume by session ID. `AllowResumption = false` disables resumption. Servers that share a `TlsResumptionKeyRing` and a `ResumptionScope` resume each other's sessions:

```csharp
DateTimeOffset now = DateTimeOffset.UtcNow;
TlsResumptionKey key = TlsResumptionKey.Generate(now, now + TimeSpan.FromDays(1), now + TimeSpan.FromDays(2));
using TlsResumptionKeyRing keys = new([key]);
using DtlsConfiguration server = DtlsConfiguration.CreateServer(new DtlsServerOptions
{
    ServerCertificateContexts = [certificate],
    ResumptionKeys = keys,
    ResumptionScope = "telemetry-v1"u8.ToArray(),
});

// Later, on every server: add the next key before its EncryptFrom.
keys.Update([key, next]);
```

- The format of tickets and stored sessions can change between versions of the package. Servers with different formats, as during a rolling upgrade, do full handshakes instead of resuming each other's sessions.
- A ticket holds the client's leaf certificate. A DTLS client does not offer a ticket that would take its ClientHello past one record, so a client with a large certificate, such as an ML-DSA-87 one, may do a full handshake each time.

### Encrypted Client Hello

```csharp
// Server: publish configList in the ech parameter of the HTTPS or SVCB DNS record.
TlsEncryptedClientHelloKey key = TlsEncryptedClientHelloKey.Generate("public.example", configId: 1, maximumNameLength: 32);
byte[] configList = TlsEncryptedClientHelloKey.CreateConfigList([key]);
using TlsEncryptedClientHelloKeyRing echKeys = new([key]);
using DtlsConfiguration server = DtlsConfiguration.CreateServer(new DtlsServerOptions { ServerConfigurationSelector = SelectAsync, EncryptedClientHelloKeys = echKeys });

// Client: the library does not query DNS.
using DtlsConfiguration client = DtlsConfiguration.CreateClient(new DtlsClientOptions { TargetHost = "secret.example", EncryptedClientHelloConfigList = configList });
```

- ECH works in TLS 1.3 and DTLS 1.3. The server also needs a certificate for the public name.
- A client with a stale config fails with `TlsError.EncryptedClientHelloRejected`. `TlsException.EncryptedClientHelloRetryConfigList` holds configs to retry with.
- Rotate keys with `echKeys.Update`.

### ClientHello layout

```csharp
TlsClientOptions options = new()
{
    TargetHost = "example.com",
    ClientHelloLayout = new TlsClientHelloLayout { PermuteExtensions = true, PaddedLength = 512 },
};
```

`ClientHelloLayout` changes the extension order, padding and GREASE of the ClientHello, not what it negotiates.

### Other options

- **Keying material**: `ExportKeyingMaterial` derives exporter output (RFC 5705, RFC 9846).
- **Logging**: set `LoggerFactory` in the options. The library's own events and exception messages carry no keys, PSK identities, certificates or server names; what an application callback throws is logged as it is.
- **Timeouts**: a DTLS handshake fails after `DtlsEngineOptions.HandshakeTimeout`. TLS has no handshake timeout: use the cancellation token.
- **Key updates**: the 1.3 versions update their keys on their own as the usage limit nears. `UpdateKeys` replaces this side's sending keys sooner, and can ask the peer to replace its own. It returns false while the last update is still on its way.
- **Load balancers**: a connection stays on the server that created it. `DtlsListenerOptions.ConnectionIdGenerator` encodes routing data into connection IDs.

## Behavior

- **Closing**: `ShutdownAsync` sends close_notify. Disposing sends it too if it was not sent, unless the write side ended without it: after a failure, a TLS write canceled partway, or a pipe's `Output` completed with an exception.
- **Failures**: a failure ends the connection. Pending calls and later reads, writes and shutdowns throw it, except that reads first return what arrived before it. A transport failure surfaces as an `IOException` with the transport's exception inside.
- **Cancellation**: canceling a TLS read leaves the connection as it is. Canceling a TLS write once part of it was sealed ends the write side.
- **Callbacks**: the transports run the validator, with `RawPublicKeyValidationCallback` and `SignedCertificateTimestampValidationCallback`, the selector, the PSK resolver and the session store on the thread pool. An exception from the validator, those callbacks, the selector or the PSK resolver fails the handshake and is rethrown, a `CryptographicException` of the validator or those callbacks as a `TlsException`. A session store that fails or times out is logged instead: a lookup falls back to a full handshake, and a write is given up, an invalidation after two retries, though a write that timed out may still take effect in the store.
- **Reentrancy**: code that the library runs inside a call (clock, logger, transport) must not call methods of the same object that change state, or make a blocking call on any connection.

## Algorithms

| Kind | Default | Only when listed |
| --- | --- | --- |
| TLS 1.3 / DTLS 1.3 suites | `TLS_AES_128_GCM_SHA256`, `TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256`, `TLS_AES_128_CCM_SHA256` | `TLS_AES_128_CCM_8_SHA256`; in TLS 1.3 only, `TLS_SM4_GCM_SM3`, `TLS_SM4_CCM_SM3` |
| TLS 1.2 / DTLS 1.2 suites | ECDHE_ECDSA and ECDHE_RSA with AES-GCM, ChaCha20-Poly1305 and (ECDSA) AES-CCM; ECDHE_PSK with AES-GCM, ChaCha20-Poly1305 and AES-CCM | CCM_8 suites; pure `TLS_PSK_WITH_*` suites |
| Key exchange | X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024 (1.3 only), x25519, secp256r1, x448, secp384r1, secp521r1 | MLKEM512, MLKEM768, MLKEM1024 (1.3 only), `curveSM2` (TLS 1.3) |
| Signatures | ECDSA P-256/384/521, Ed25519, Ed448, RSASSA-PSS, RSASSA-PKCS1-v1_5 (1.2 handshakes and certificates), ML-DSA-44/65/87 (1.3 only) | `sm2sig_sm3` (TLS 1.3) |
| Certificate compression | brotli, zlib | zstd (.NET 11) |

- `CipherSuites`, `KeyExchangeGroups`, the three lists of signature algorithms and those of compression algorithms override the defaults.
- ML-DSA signs in the 1.3 versions for the certificates and raw public keys of both sides, post-handshake client authentication included. Both sides list it by default, after the classical schemes. In the 1.2 versions, the library sends no chain with an ML-DSA signature for the peer to verify, even for an ECDSA leaf.
- MLKEM512, MLKEM768 and MLKEM1024 have no ECDHE part. The default hybrids stay secure while either part does, so list these only where a policy asks for ML-KEM alone.
- At the AEAD usage limit the 1.3 versions update keys, and the 1.2 versions close the connection with `TlsError.KeyUsageLimitReached`. Prefer 1.3 for long-lived, high-volume connections.
- CCM_8 suites need deployment safeguards against forgery, such as a closed network.
- The ShangMi suites (RFC 8998) need an SM2 certificate whose key is `SM2Key`.
- For TPM and smart card client keys that cannot sign RSASSA-PSS, set `AllowLegacyRsaPkcs1ClientSignatures` on both sides, or list the legacy schemes in the server's `AcceptedSignatureAlgorithms` and the client's `LocalSignatureAlgorithms` (RFC 9963).

## Standards

| Area | RFCs |
| --- | --- |
| Protocols | DTLS 1.3 (RFC 9147), DTLS 1.2 (RFC 6347), TLS 1.3 (RFC 9846), TLS 1.2 (RFC 5246) |
| Connection IDs | RFC 9146, RFC 9147 Section 9, return routability check (RFC 9853) |
| Key exchange | RFC 7748, RFC 8422, ECDHE-MLKEM hybrids (RFC 10024, RFC 9954), ML-KEM alone (draft-ietf-tls-mlkem) |
| Signatures | RFC 8422, RFC 8032, RFC 8410, RFC 8017, RFC 4055, RFC 5756, RFC 9963, ML-DSA (RFC 9881, draft-ietf-tls-mldsa) |
| 1.2 cipher suites | RFC 5289, RFC 7251, RFC 7905, RFC 4279, RFC 5487, RFC 5489, RFC 6655, RFC 8442 |
| ShangMi | RFC 8998 (TLS 1.3, opt-in) |
| External PSKs | RFC 9257, importer (RFC 9258) |
| Extensions | RFC 6066 (server_name, status_request), RFC 6962 (signed_certificate_timestamp), RFC 7301, RFC 7250, RFC 5764, RFC 7714, RFC 7627, RFC 5746, RFC 5077, RFC 7507 (servers), RFC 8449, RFC 8879, RFC 7685 (clients) |
| Exporters | RFC 5705, RFC 9846 Section 7.5 |
| Certificates | RFC 5280 path validation, RFC 9525 name matching |
| Encrypted Client Hello | RFC 9849, HPKE (RFC 9180) |
| Guidance | BCP 195 (RFC 9325, RFC 8996, RFC 9852 for TLS), RFC 10015, RFC 9155, RFC 9847, GREASE (RFC 8701) |

## Not supported

- 0-RTT.
- TLS 1.0, TLS 1.1, DTLS 1.0, CBC and other non-AEAD suites.
- Renegotiation in TLS 1.2 and DTLS 1.2.
- Certificates combined with external PSKs (RFC 9973).
- Delegated credentials (RFC 9345), ticket requests (RFC 9149), False Start, key logging (RFC 9850).
- tls-unique channel binding and `TransportContext.GetChannelBinding`.
- DTLS over reliable transports (RFC 6083).
- The client-facing server of split-mode ECH.

[docs/design.md](docs/design.md#what-is-left-out) explains why.

## API

| Type | Purpose |
| --- | --- |
| [TlsConfiguration](src/Tls/TlsConfiguration.cs) | Shared TLS credentials and policy, from [TlsClientOptions](src/Tls/TlsClientOptions.cs) or [TlsServerOptions](src/Tls/TlsServerOptions.cs). |
| [TlsStream](src/Tls/TlsStream.cs) | TLS over a `Stream`. |
| [TlsPipe](src/Tls/TlsPipe.cs) | TLS over an `IDuplexPipe`. |
| [TlsEngine](src/Tls/TlsEngine.cs) | Sans-IO TLS; [TlsEngineOptions](src/Tls/TlsEngineOptions.cs) set its clock and handshake message limit. |
| [DtlsConfiguration](src/Tls/DtlsConfiguration.cs) | Shared DTLS credentials and policy, from [DtlsClientOptions](src/Tls/DtlsClientOptions.cs) or [DtlsServerOptions](src/Tls/DtlsServerOptions.cs), and the stateless cookie exchange. |
| [DtlsListener](src/Tls/DtlsListener.cs) | Accepts DTLS connections on one UDP socket; [DtlsListenerOptions](src/Tls/DtlsListenerOptions.cs) set its limits. |
| [DtlsTransport](src/Tls/DtlsTransport.cs) | One DTLS connection over an [IDatagramTransport](src/Tls/IDatagramTransport.cs). |
| [DtlsEngine](src/Tls/DtlsEngine.cs) | Sans-IO DTLS; [DtlsEngineOptions](src/Tls/DtlsEngineOptions.cs) set its MTU, clock, timeouts and connection ID. |
| [TlsEngineBase](src/Tls/TlsEngineBase.cs), [TlsConfigurationBase](src/Tls/TlsConfigurationBase.cs), [TlsConnectionInfoBase](src/Tls/TlsConnectionInfoBase.cs) | Common TLS and DTLS engine operations, configuration and connection information. |
| [TlsOptionsBase](src/Tls/TlsOptionsBase.cs), [TlsClientOptionsBase](src/Tls/TlsClientOptionsBase.cs), [TlsServerOptionsBase](src/Tls/TlsServerOptionsBase.cs) | Policy shared by all endpoints and the options specific to each role. |
| [TlsEncryptedClientHelloKeyRing](src/Tls/TlsEncryptedClientHelloKeyRing.cs) | Rotating ECH keys of a server. |
| [TlsResumptionKeyRing](src/Tls/TlsResumptionKeyRing.cs) | Rotating ticket keys shared by servers. |
| [ITlsSessionStore](src/Tls/ITlsSessionStore.cs) | Shared store of 1.2 sessions; [TlsMemorySessionStore](src/Tls/TlsMemorySessionStore.cs) keeps them in memory. |

## License

[MIT](LICENSE)
