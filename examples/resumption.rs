//! A resumed TLS 1.2 connection can have no fresh key exchange.
#[path = "../tests/support/mod.rs"]
mod support;
use pqblocks_tls_evidence::{Evidence, Family, Handshake};
use rustls::{crypto::aws_lc_rs::kx_group::X25519, version::TLS12};

fn main() {
    let pair = support::Pair::new(vec![X25519], vec![X25519], &TLS12);
    for (kind, family) in [
        (Handshake::Full, Family::Classical),
        (Handshake::Resumed, Family::Unavailable),
    ] {
        let (client, server) = pair.connect();
        let result = Evidence::capture(&server).unwrap();
        assert_eq!(Some(result), Evidence::capture(&client));
        assert_eq!(result.handshake(), kind);
        assert_eq!(result.family(), family);
        println!("{}", serde_json::to_string(&result).unwrap());
    }
}
