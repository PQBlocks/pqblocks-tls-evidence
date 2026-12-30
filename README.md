# PQBlocks TLS Evidence

[![crates.io](https://img.shields.io/crates/v/pqblocks-tls-evidence.svg)](https://crates.io/crates/pqblocks-tls-evidence)
[![API docs](https://docs.rs/pqblocks-tls-evidence/badge.svg)](https://docs.rs/pqblocks-tls-evidence/)
[![Rust checks](https://github.com/PQBlocks/pqblocks-tls-evidence/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/PQBlocks/pqblocks-tls-evidence/actions/workflows/ci.yml)
[![License](https://img.shields.io/crates/l/pqblocks-tls-evidence.svg)](https://github.com/PQBlocks/pqblocks-tls-evidence/blob/main/LICENSE)
[![Developer preview](https://img.shields.io/badge/status-developer%20preview-475569)](https://github.com/PQBlocks/pqblocks-tls-evidence/blob/main/VERIFICATION_REPORT.md)

**Version 0.1.0 · Developer preview** by [PQBlocks](https://pqblocks.org/).

A service can enable hybrid key exchange and still negotiate X25519. This Rust library records the group rustls observed on one completed local connection. It preserves unavailable observations, distinguishes session resumption and exports five fields through Serde.

[Crate](https://crates.io/crates/pqblocks-tls-evidence) · [API documentation](https://docs.rs/pqblocks-tls-evidence) · [Source](https://github.com/PQBlocks/pqblocks-tls-evidence)

## Try the examples

From the unpacked crate, run two in-memory connections with disposable certificates. Dependencies must be available locally or downloadable by Cargo.

```sh
cargo run --locked --example fallback
cargo run --locked --example resumption
```

The first example configures the client with groups 4588 and 29. Its server selects 29. One observed result was:

```json
{"protocol":772,"cipher_suite":4866,"handshake":"full","negotiated_group":29,"family":"classical"}
```

Cipher suite choice can vary. The second example resumes TLS 1.2 and reports `"negotiated_group":null` with `"family":"unavailable"`.

## Integrate into a service

Keep your application's existing rustls provider and TLS features. The adapter itself selects no provider.

```toml
[dependencies]
pqblocks-tls-evidence = "0.1.0"
rustls = { version = "0.23.49", default-features = false, features = ["std"] }
serde_json = "1"
```

```rust
use pqblocks_tls_evidence::Evidence;

pub fn record(state: &rustls::CommonState) -> serde_json::Result<Option<String>> {
    Evidence::capture(state)
        .map(|value| serde_json::to_string(&value))
        .transpose()
}
```

Call after successful packet processing. Emit at most once per connection, from one side. If rustls reports an error, track the failure separately and skip capture. Local completion can precede the peer receiving the final flight.

## API

| Entry point | Result |
| --- | --- |
| `configured_groups(&CryptoProvider)` | Iterator over group codes in provider preference order. An actual ClientHello can offer a subset. |
| `Evidence::capture(&CommonState)` | Optional record. Pending negotiation or incomplete required metadata gives `None`. |
| `protocol()`, `cipher_suite()` | Numeric wire identifiers, e.g. 772 for TLS 1.3. |
| `handshake()` | `Full`, `FullWithHelloRetryRequest` or `Resumed`. |
| `negotiated_group()` | Optional raw group code, including unrecognized values. |
| `family()`, `classify(Option<u16>)` | Classical, hybrid, standalone ML-KEM, unclassified or unavailable. |

## Observing the connection

```mermaid
sequenceDiagram
    participant C as Client
    participant S as Server
    participant O as Local observer
    C->>S: Offers hybrid and classical groups
    S->>C: Selects X25519
    C->>S: Finishes handshake
    C->>O: Local state after successful processing
    O->>O: Record group 29 once
```

```mermaid
flowchart TD
    A[Local rustls state] --> B{Completed with required metadata?}
    B -->|No| C[No record]
    B -->|Yes| D{Group available?}
    D -->|No| E[Unavailable]
    D -->|Yes| F{Reviewed identifier?}
    F -->|No| G[Preserve code as unclassified]
    F -->|Yes| H[Classical, hybrid or ML-KEM]
```

The classification table is intentionally limited. Never translate an unknown or unavailable observation into a positive or negative claim about a peer. An observation cannot establish certificate trust or application security.

[Usage](USE_CASES.md) · [Registry and provider sources](SOURCES.md) · [Tests](TESTING.md) · [Verification report](VERIFICATION_REPORT.md) · [Measurements](BENCHMARKS.md) · [Security notes](SECURITY_NOTES.md) · [Disclosure](SECURITY.md)
