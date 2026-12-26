# Design notes

This document gives the decisions that span the library: its shape, and what it leaves out and why. The reasons behind one type or option are in that type's XML documentation, usage is in [README.md](../README.md), and conformance, requirement by requirement, is in the report of `eng/RfcTrace` ([rfc-tooling.md](rfc-tooling.md)).

## Principles

1. **Sans-IO core.** An engine (`TlsEngine`, `DtlsEngine`) is a state machine that the caller drives: it does no I/O and starts no timers for the session. Where the application must decide something, the engine returns a pause status and waits, rather than call back. The transports (`TlsStream`, `TlsPipe`, `DtlsTransport`, `DtlsListener`) drive it.
2. **Datagrams are first-class, not adapted from TLS.** Input is consumed at record boundaries, application data is encrypted and decrypted in the caller's buffers, and only handshake flights are kept, for retransmission.
3. **Secure by default; weaker choices are explicit.** CCM_8, PSK without forward secrecy, short PSKs, the ShangMi suites and legacy RSA client signatures each need an option, and raw public keys need a validation callback.
4. **Advertise only what is implemented.** RFC 9846, Section 9.3 requires a client to support everything it advertises, so lists take enums of what the library implements, and a ClientHello carries no raw extension and cannot imitate a browser's.
5. **Fail-stop.** A call that changes the session fails the session for anything it meets after its argument checks, so callers never repair a half-changed session.
6. **Callbacks see only their inputs.** The certificate validator, `RawPublicKeyValidationCallback`, `SignedCertificateTimestampValidationCallback`, `PskKeyResolver` and `ServerConfigurationSelector` get no sender, as a transport runs them on the thread pool, beside the engine that it drives; per-connection decisions use the engine directly.
7. **Rotating keys live in rings, not in configurations.** A `DtlsListener` keeps its configuration for life, so a new configuration per rotation would need a new listener and lose the session cache and cookie key. `TlsResumptionKeyRing` and `TlsEncryptedClientHelloKeyRing` take updates in place.
8. **No interfaces for testability.** Tests drive an engine through internal members.

## Architecture

From the top down:

```
DtlsListener           one UDP socket, many clients; routes datagrams to DtlsTransports
DtlsTransport          facade over the datagram connection of the kernel
TlsStream, TlsPipe     facades over the stream connection of the kernel
Tls.Connections        the kernel: one serialized state, parked operations, an inbound and an outbound pump
TlsEngine, DtlsEngine  the public sans-IO API
EngineCore             the shared core
  ClientHandshake, ServerHandshake
  SessionTickets, KeyUpdates, ClientAuthentication, ConnectionIds, ReturnRoutability, RecordSizeLimits
Tls.Engine             handshake state, flights, reassembly, timers, tickets, ECH, pause points, session store calls
Tls.Records            read and write epochs, replay window, DTLS framing, TLS stream records
Tls.Protocol           message codecs
Tls.Crypto             key schedule, key shares, record ciphers, HPKE
```

- **One core for both protocols.** Cryptography, message codecs, certificates, ECH, PSKs and tickets do not depend on the transport, so `EngineCore` runs TLS and DTLS alike; two libraries would keep two copies.
- **One assembly for now.** The boundary between the core and the record layers is still moving, and two assemblies would need `InternalsVisibleTo` or a public boundary.

## DTLS follows the revision of RFC 9147

draft-ietf-tls-rfc9147bis adopts the errata of RFC 9147, and the library follows it where it changes behavior; `rfc/rfc9147.json` lists each case.

- **Why**: the working group adopted the errata. All but erratum 8067 are stricter for senders, so what the library sends meets RFC 9147 except the session ID of a ClientHello that resumes a DTLS 1.2 ticket session (9147-5.3-3).
- **The cost**: a post-handshake message that arises during a KeyUpdate waits until the KeyUpdate takes effect, once it is acknowledged. A peer that sends a post-handshake message after its own KeyUpdate in the same epoch loses the connection with unexpected_message, which can happen only while its KeyUpdate is unacknowledged.

## Algorithms

**Selection**: DTLS-OK = Y and AEAD only. Everything with Recommended = Y in the IANA registries, plus IETF specifications with Recommended = N that use modern algorithms. Nothing with Recommended = D. The exception is ShangMi, which is TLS-only and opt-in.

**Before RFC publication**: require IESG approval, entry into the RFC Editor queue and assigned IANA code points. Recheck against the final RFC. ML-DSA signatures (draft-ietf-tls-mldsa-06) and ML-KEM alone (draft-ietf-tls-mlkem-11) came in on these terms.

**Post-quantum defaults**: the library's own choice, as neither draft sets one and IANA marks the code points of both Recommended = N.

- **ML-DSA is offered by default**, after the classical schemes. Only a peer with an ML-DSA key signs with it, and a client that left it out could not connect to a server with no other key. The cost is that a server that prefers its ML-DSA chain also sends it to a client whose platform validator cannot verify it, unless that client's lists leave ML-DSA out.
- **ML-KEM alone is used only when listed**. The default hybrids give the same protection against quantum computers, and stay secure while either ML-KEM or ECDHE does.

**Left out**: DTLS 1.0, CBC and other non-AEAD suites, integrity-only suites, ARIA, Camellia, brainpool, ffdhe, binary and explicit curves, secp256k1, GOST.

## Names

- **Package `TLS`, namespace `Tls`**: DTLS is part of the TLS family. The package replaces the deprecated `DTLS` package.
- **Async wrappers are named by shape**: `TlsStream`, `TlsPipe`, `DtlsTransport`, like `SslStream` and `QuicConnection`. TLS has no listener because the application accepts TCP connections.
- **Not `TlsContext` and `TlsSession`**: .NET 11 adds those names to System.Net.Security, which callers already import.
- **Connection info, not session info**: in this library a session is the resumable state of tickets and the session store.
- **`Local`, `Accepted`, `PeerAdvertised` and `Remote`**: what this side authenticates itself with, what it takes from the peer, what the peer advertised, and what the peer used. An option then means the same on a client and a server, where a plain `SignatureAlgorithms` would read as what the server signs with.

## What is left out

- **TLS 1.0 and 1.1**: deprecated by RFC 8996.
- **0-RTT**: early data can be replayed, and only the application protocol knows when that is safe (RFC 9325, Section 3.10). Preventing replay needs shared single-use state across servers. A `Stream` cannot express which writes the server may reject. In DTLS, the default cookie exchange forces a HelloRetryRequest, which rejects early data anyway.
- **Renegotiation**: TLS 1.3 forbids it, and it has a history of attacks. In DTLS it would interleave with application data across epochs. Its uses have other answers: post-handshake authentication and KeyUpdate in 1.3, and reconnecting with resumption in 1.2. A peer's request gets a no_renegotiation warning.
- **tls-unique and `GetChannelBinding`**: tls-unique is undefined for TLS 1.3. tls-exporter is `ExportKeyingMaterial`, and tls-server-end-point is a hash of the certificate the application already has.
- **Asynchronous signing**: `ISignatureKey.Sign` is synchronous. A remote key can be wrapped but blocks while signing. An async API could be added later without breaking changes.
- **A DTLS pipe**: datagram boundaries do not survive a byte stream.
- **Supplying a raw public key during the handshake**: a client may list RawPublicKey only when it has the key (RFC 7250, Section 4.1), so the key belongs in `ClientRawPublicKeys`. An X.509 certificate can wait until `CertificateRequested`, because a client that lists no types offers X.509.
- **Signature preferences per credential**: `ISignatureKey.Supports` already says what one key may sign with, for certificates and raw public keys alike.
- **OCSP and Certificate Transparency**: the client requests stapled OCSP only with a validator that checks it, and SCTs only with a `SignedCertificateTimestampValidationCallback`. The application chooses trusted logs and its SCT policy. The callback receives SCTs from the certificate, TLS extension and stapled response, plus the validated path.
- **OCSP beyond the server's leaf**: responses for intermediates (RFC 9325 calls them impractical), status_request_v2, OCSP for client certificates, and the TLS feature extension of RFC 7633 (must-staple), so a certificate that demands a response passes without one wherever the validator takes an unknown status.
- **Omitting record_size_limit from the ClientHello**: RFC 8449 asks endpoints to send it. It waits for a server that fails on it.
- **DTLS over reliable transports (RFC 6083)**: records of a newer epoch that arrive early are dropped, not buffered.
- **ECH**: the client-facing server of split mode; post-quantum HPKE KEMs until they meet the [algorithm criteria](#algorithms); per-connection config lists; the optional check that the outer server_name equals public_name.
