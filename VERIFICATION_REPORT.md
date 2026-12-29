# Local developer preview verification

30 December 2026 IST. Linux x86-64, Rust 1.97.1, rustls 0.23.49 with AWS-LC development provider and rcgen 0.14.12. See [reproduction steps](TESTING.md).

| Check | Observed result |
| --- | --- |
| Debug twice, optimized once | 22/22 integration tests and 2/2 doctests per run. Zero ignored tests. |
| Locally completed group selection | Client and server agreed on 4587, 4588 and 4589 for the corresponding hybrid cases and 513 for ML-KEM-768. |
| Fallback | Client enabled 4588 and 29. A server limited to 29 yielded a classical record on both sides. |
| Pending and aborted sessions | No completed observation on the tested incomplete or rejected endpoints. Local completion was distinguishable from peer completion. |
| Retry and resumption | TLS 1.3 retry selected 24. Resumed TLS 1.3 selected 29. Resumed TLS 1.2 returned no group. |
| Data minimization | Expected five JSON fields matched. Application data exchange left the observation unchanged. |
| LLVM coverage | 44/44 instrumented library lines, 10/10 functions and 63/66 regions. Branch coverage unavailable. |
| Other local checks | Both examples, formatting, Clippy, rustdoc and cargo-deny succeeded. |

The tests compare two endpoints using the same provider and fixed expected identifiers. They do not establish interoperability with other TLS implementations. No real traffic was collected. Custom providers, unavailable required metadata on an otherwise completed session, other platforms and every possible group were outside the measured scope. Dependency advisories change over time. No audit, production certification or external CI result is claimed.
