# Design notes

[Usage](../README.md) · [Protocol requirements and test coverage](rfc-tooling.md)

## Architecture

TLS and DTLS share handshake logic, codecs and cryptography. A single assembly keeps the record layer internal while preserving separate stream and datagram APIs.

The engines own protocol state but leave I/O and timers to the caller (Sans-IO). Built-in transports drive the engines through a connection layer that serializes state changes and coordinates reads and writes.

- **Failure handling:** Engines validate arguments before changing state. A failure during a state change ends the connection so callers never have to repair partial state.
- **Application decisions:** Engines pause while transports run certificate validation, PSK lookup or configuration selection on the thread pool. Callbacks receive only their inputs, not the live connection, to avoid reentrancy.
- **ClientHello:** Typed options prevent clients from advertising capabilities the engine does not implement.

## Configuration and trust

Connections share immutable configurations. Separate key rings let servers rotate session ticket and ECH keys without replacing the configuration.

Trust anchor IDs guide certificate selection but never relax validation. Requests are opt-in because CA preferences can identify users. An unauthenticated server could probe a client's trust store, so the application decides which IDs to disclose on retry. Servers limit offers to the requested service to avoid exposing other services' CAs.

For Certificate Transparency, the application chooses which logs to trust and which timestamps to require.

## Algorithms

All cipher suites use AEAD. We require IANA `DTLS-OK = Y` except for TLS-only ShangMi suites. We support algorithms marked `Recommended = Y` and selected modern IETF algorithms marked `N`, never `D`.

We normally implement an Internet-Draft only after IESG approval, entry into the RFC Editor queue and assignment of IANA code points. Trust anchor IDs and Merkle Tree certificates were exceptions.

- **Signatures:** Offering ML-DSA after classical schemes lets peers with only ML-DSA keys connect. A server may then choose a chain the client's platform cannot validate.
- **Key exchange:** Hybrid groups retain protection if either ML-KEM or ECDHE remains secure. Standalone ML-KEM requires explicit configuration.

## Naming

- A *connection* carries traffic. A *session* holds state that a later connection can resume.
- `Local` refers to this endpoint. `PeerAdvertised` records what the peer offered; `Remote` records what it used.
- `Accepted` sets a constraint. `Requested` expresses a preference.
