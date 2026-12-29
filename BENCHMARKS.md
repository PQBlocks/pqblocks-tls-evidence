# Measuring capture alongside local handshakes

30 December 2026 IST, Linux x86-64, Intel Core Ultra 7 258V, Rust 1.97.1, optimized rustls 0.23.49 using AWS-LC.

The [harness](benches/capture.rs) compares batches of full TLS 1.3 handshakes with and without one client-side observation. Resumption is disabled. Certificate generation and configuration occur before timing. Both variants use paired in-memory connections and retain them until the batch finishes. After timing, both peers must report hybrid group 4588 and agree on the record. Serializing JSON is outside the workload.

Each cell shows median / nearest-rank p95 in **microseconds per batch**, including the handshakes. One warmup per method and size is excluded. Twenty timed rounds alternate method order. Two runs yielded 400 recorded batch timings in total.

| Pairs | Baseline | Capture | Repeat baseline | Repeat capture |
| ---: | ---: | ---: | ---: | ---: |
| 1 | 711.7 / 1580.7 | 713.9 / 1533.1 | 655.8 / 1521.1 | 649.5 / 1480.7 |
| 4 | 3092.3 / 3254.4 | 3208.2 / 3415.0 | 2933.8 / 3092.5 | 2994.1 / 3047.8 |
| 8 | 6152.1 / 6393.1 | 6084.6 / 6255.9 | 5994.1 / 6143.0 | 6016.9 / 6175.9 |
| 16 | 12611.5 / 13491.5 | 12833.7 / 13552.7 | 12196.0 / 12538.4 | 12206.9 / 12464.1 |
| 32 | 25073.7 / 25736.2 | 24854.6 / 25924.7 | 24281.4 / 26190.7 | 24672.5 / 26106.9 |

Differences changed direction across sizes and runs. Handshake costs and scheduler variability prevent a reliable per-capture latency estimate. These data provide no speed guarantee. Reproduce with `cargo bench --locked --bench capture > timings.csv` and repeat with a second filename.

## Process memory

Three Linux wait4 observations per optimized example yielded 5,076–5,280 KiB peak RSS for fallback and 4,944–5,012 KiB for resumption. These include the executable, disposable credentials, TLS provider, both endpoints and JSON output. They do not isolate the size of an observation. Build with `cargo build --locked --release --examples` and measure each executable separately using a process resource monitor.
