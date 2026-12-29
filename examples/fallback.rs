//! Enabling hybrid support does not force its selection.
#[path = "../tests/support/mod.rs"]
mod support;
use pqblocks_tls_evidence::{configured_groups, Evidence, Family};
use rustls::{
    crypto::aws_lc_rs::kx_group::{X25519, X25519MLKEM768},
    version::TLS13,
};

fn main() {
    let pair = support::Pair::new(vec![X25519MLKEM768, X25519], vec![X25519], &TLS13);
    let groups: Vec<_> = configured_groups(pair.0.crypto_provider()).collect();
    let (client, server) = pair.connect();
    let result = Evidence::capture(&client).unwrap();
    assert_eq!(Some(result), Evidence::capture(&server));
    assert_eq!(result.family(), Family::Classical);
    println!("Client provider groups: {groups:?}");
    println!("{}", serde_json::to_string(&result).unwrap());
}
