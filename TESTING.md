# Reproduce the TLS evidence checks

Use Rust 1.97.1 with rustfmt and Clippy, a C compiler and CMake for the AWS-LC development provider. Fetch the lockfile dependencies first. Handshakes use only in-memory buffers, disposable keys and a locally trusted certificate for localhost. No listener, DNS lookup or public trust store is required by the examples.

```sh
cargo fetch --locked
cargo fmt --all -- --check
cargo clippy --all-targets --all-features --locked -- -D warnings
cargo test --locked --all-features
cargo test --locked --all-features
cargo test --locked --all-features --release
RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps
cargo run --locked --example fallback
cargo run --locked --example resumption
cargo bench --locked --bench capture > timings.csv
cargo deny --locked check
cargo package --locked
```

Packaging expects a clean checkout. The dependency policy command uses cargo-deny and an up-to-date advisory database. It may need the network. Use `--offline` for Cargo test commands after fetching.

## Matrix

The [integration suite](tests/evidence.rs) uses [paired rustls connections](tests/support/mod.rs) for both positive and negative cases. It checks pre-completion state, incompatible groups and untrusted certificates, fallback, three hybrid groups, standalone ML-KEM, retries, full and resumed TLS 1.2 and 1.3 sessions, configuration order, registry boundaries, JSON shape and application data independence. The client and server must agree when the test expects completed observations. Classifier boundary tests use literal IANA codes separately from provider constants.

## Instrumented coverage

Install matching LLVM tools with `rustup component add llvm-tools-preview`. Run these commands in a new Bash shell at the crate root.

```bash
tools="$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin"
work=$(mktemp -d)
export CARGO_TARGET_DIR="$work/build" LLVM_PROFILE_FILE="$work/%m-%p.profraw"
RUSTFLAGS="-C instrument-coverage" cargo test --locked --test evidence
"$tools/llvm-profdata" merge -sparse "$work"/*.profraw -o "$work/merged"
exe=$(find "$work/build/debug/deps" -type f -executable -name 'evidence-*' | head -1)
"$tools/llvm-cov" report "$exe" -instr-profile="$work/merged" "$PWD/src/lib.rs"
```

Review [observed results](VERIFICATION_REPORT.md) and [measurement scope](BENCHMARKS.md). Re-run tests and examples from a cleanly unpacked archive before distributing it.
