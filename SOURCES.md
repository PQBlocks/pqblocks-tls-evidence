# Sources and registry scope

Reviewed 30 December 2026. The [IANA TLS Supported Groups registry](https://www.iana.org/assignments/tls-parameters/tls-parameters-8.csv) supplies the group codes below. The family labels are local classifications. Registry assignment does not imply suitability or local provider support.

| Decimal codes | Family | Groups |
| --- | --- | --- |
| 23–25, 29–30, 256–260 | classical | Named NIST curves P-256 through P-521, X25519, X448, FFDHE 2048 through 8192 |
| 512–514 | ml_kem | ML-KEM-512, ML-KEM-768, ML-KEM-1024 |
| 4587–4589 | hybrid | SecP256r1MLKEM768, X25519MLKEM768, SecP384r1MLKEM1024 |
| Other reported code | unclassified | Preserve the identifier. This includes groups outside this limited review. |
| No code | unavailable | Includes TLS 1.2 resumption on the tested provider |

- [RFC 8446 §§4.2.7 and 4.2.8](https://www.rfc-editor.org/rfc/rfc8446.html#section-4.2.7) defines supported groups and key shares. [§4.4.4](https://www.rfc-editor.org/rfc/rfc8446.html#section-4.4.4) describes Finished.
- [rustls CommonState](https://docs.rs/rustls/0.23.49/rustls/struct.CommonState.html) supplies negotiation state, protocol, cipher suite, handshake kind and group. The inspected rustls 0.23.49 source is licensed Apache-2.0 OR ISC OR MIT.
- [Serde](https://serde.rs/) provides serialization under MIT OR Apache-2.0. [rcgen](https://docs.rs/rcgen/0.14.12/rcgen/) supplies temporary test certificates under MIT OR Apache-2.0. Development builds enable rustls AWS-LC. See Cargo.lock for resolved versions.

All test handshakes use local disposable inputs. No capture files or external endpoint data are included.
