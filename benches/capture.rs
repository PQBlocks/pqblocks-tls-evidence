//! Compare paired handshakes with and without one client-side observation.
#[path = "../tests/support/mod.rs"]
mod support;
use pqblocks_tls_evidence::{Evidence, Family, Handshake};
use rustls::{crypto::aws_lc_rs::kx_group::X25519MLKEM768, version::TLS13};
use std::{hint::black_box, sync::Arc, time::Instant};

fn measure(pair: &support::Pair, n: usize, enabled: bool) -> u128 {
    let mut sessions = Vec::with_capacity(n);
    let start = Instant::now();
    for _ in 0..n {
        let (client, server) = pair.connect();
        let record = enabled.then(|| black_box(Evidence::capture(&client).unwrap()));
        sessions.push((client, server, record));
    }
    let ns = start.elapsed().as_nanos();
    for (client, server, record) in sessions {
        let expected = Evidence::capture(&server).unwrap();
        assert_eq!(expected.handshake(), Handshake::Full);
        assert_eq!(expected.family(), Family::Hybrid);
        assert_eq!(expected.negotiated_group(), Some(4588));
        assert_eq!(Evidence::capture(&client), Some(expected));
        assert_eq!(record, enabled.then_some(expected));
    }
    ns
}

fn main() {
    let mut pair = support::Pair::new(vec![X25519MLKEM768], vec![X25519MLKEM768], &TLS13);
    Arc::get_mut(&mut pair.0).unwrap().resumption = rustls::client::Resumption::disabled();
    println!("pairs,round,position,capture,elapsed_ns");
    for n in [1, 4, 8, 16, 32] {
        for enabled in [true, false] {
            measure(&pair, n, enabled);
        }
        for round in 0..20 {
            for position in 0..2 {
                let enabled = (round + position) % 2 == 0;
                println!(
                    "{n},{round},{position},{enabled},{}",
                    measure(&pair, n, enabled)
                );
            }
        }
    }
}
