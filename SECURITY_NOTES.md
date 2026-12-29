# Trust boundaries

## Inputs and interpretation

The library consumes local rustls state and trusts the configured provider to report its actual group. It processes no network input directly. A custom provider could report an incorrect code. Neither a record nor its JSON representation authenticates the peer or proves the server received the client's last flight. Treat records as telemetry. No signing, remote attestation or access-control mechanism is included.

Use successful packet processing as a prerequisite. A later failure or disconnect cannot be inferred from the metadata. Repeated captures can double-count one session. Record completion once and record transport failures separately. In TLS 1.2 resumption a group may be unavailable. Treat that as a separate observation. Never inherit the prior session's group.

## Memory, timing and privacy

The library forbids unsafe Rust in its source. Provider internals and serializers have separate memory and security properties. The capture path accesses only public metadata and constructs a fixed-size value without copying traffic. No constant-time guarantee is made. Classification and serialization can vary with the public output. The adapter cannot erase buffers or secrets owned by your application or provider.

Export only the five documented fields. Raw group codes can increase metric cardinality or reveal rare configurations. Aggregate by family and avoid joining with user identifiers. Keep transport details and private keys out of logs. The examples generate transient local certificates and use AWS-LC via development dependencies.

There is no external audit or validation claim.
