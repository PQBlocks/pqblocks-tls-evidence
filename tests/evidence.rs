mod support;
use pqblocks_tls_evidence::{classify, configured_groups, Evidence, Family, Handshake};
use rustls::{
    crypto::aws_lc_rs::kx_group::*,
    version::{TLS12, TLS13},
};
use support::{transfer, Pair};

fn common() -> Pair {
    Pair::new(vec![X25519MLKEM768, X25519], vec![X25519], &TLS13)
}
fn observe(p: &Pair) -> Evidence {
    let (c, s) = p.connect();
    let record = Evidence::capture(&c).unwrap();
    assert_eq!(Evidence::capture(&s), Some(record));
    assert_eq!(record.protocol(), u16::from(c.protocol_version().unwrap()));
    assert_eq!(
        record.cipher_suite(),
        u16::from(c.negotiated_cipher_suite().unwrap().suite())
    );
    assert_eq!(
        record.negotiated_group(),
        c.negotiated_key_exchange_group().map(|k| k.name().into())
    );
    record
}
#[test]
fn pending_client() {
    let (c, _) = common().open();
    assert_eq!(Evidence::capture(&c), None);
}
#[test]
fn pending_server() {
    let (_, s) = common().open();
    assert_eq!(Evidence::capture(&s), None);
}
#[test]
fn client_hello_is_insufficient() {
    let (mut c, mut s) = common().open();
    transfer(&mut c, &mut s).unwrap();
    assert!(s.protocol_version().is_some());
    assert_eq!(Evidence::capture(&s), None);
}
#[test]
fn local_completion_is_distinct_from_remote_completion() {
    let (mut c, mut s) = common().open();
    transfer(&mut c, &mut s).unwrap();
    transfer(&mut s, &mut c).unwrap();
    assert!(Evidence::capture(&c).is_some());
    assert_eq!(Evidence::capture(&s), None);
}
#[test]
fn no_shared_group_is_not_an_observation() {
    let (mut c, mut s) = Pair::new(vec![X25519], vec![SECP384R1], &TLS13).open();
    assert!(matches!(
        transfer(&mut c, &mut s),
        Err(rustls::Error::PeerIncompatible(_))
    ));
    assert!(matches!(
        transfer(&mut s, &mut c),
        Err(rustls::Error::AlertReceived(_))
    ));
    assert_eq!(Evidence::capture(&s), None);
    assert_eq!(Evidence::capture(&c), None);
}
#[test]
fn untrusted_certificate_does_not_complete() {
    let (mut c, _) = common().open();
    let (_, mut s) = common().open();
    transfer(&mut c, &mut s).unwrap();
    assert!(matches!(
        transfer(&mut s, &mut c),
        Err(rustls::Error::InvalidCertificate(_))
    ));
    assert_eq!(Evidence::capture(&c), None);
}
#[test]
fn configured_order_is_not_selection() {
    let p = common();
    let configured = configured_groups(p.0.crypto_provider());
    assert_eq!(configured.len(), 2);
    assert_eq!(configured.collect::<Vec<_>>(), [4588, 29]);
    assert_eq!(
        configured_groups(p.1.crypto_provider()).collect::<Vec<_>>(),
        [29]
    );
    let e = observe(&p);
    assert_eq!(e.negotiated_group(), Some(29));
    assert_eq!(e.family(), Family::Classical);
}
#[test]
fn empty_provider_never_implies_use() {
    let mut p = rustls::crypto::aws_lc_rs::default_provider();
    p.kx_groups.clear();
    assert_eq!(configured_groups(&p).next(), None);
}
#[test]
fn hybrid_x25519() {
    let e = observe(&Pair::new(
        vec![X25519MLKEM768],
        vec![X25519MLKEM768],
        &TLS13,
    ));
    assert_eq!(e.handshake(), Handshake::Full);
    assert_eq!(e.protocol(), 0x0304);
    assert_eq!(e.negotiated_group(), Some(4588));
    assert_eq!(e.family(), Family::Hybrid);
}
#[test]
fn hybrid_p256() {
    let e = observe(&Pair::new(
        vec![SECP256R1MLKEM768],
        vec![SECP256R1MLKEM768],
        &TLS13,
    ));
    assert_eq!(e.negotiated_group(), Some(4587));
    assert_eq!(e.family(), Family::Hybrid);
}
#[test]
fn hybrid_p384() {
    let e = observe(&Pair::new(
        vec![SECP384R1MLKEM1024],
        vec![SECP384R1MLKEM1024],
        &TLS13,
    ));
    assert_eq!(e.negotiated_group(), Some(4589));
    assert_eq!(e.family(), Family::Hybrid);
}
#[test]
fn standalone_mlkem() {
    let e = observe(&Pair::new(vec![MLKEM768], vec![MLKEM768], &TLS13));
    assert_eq!(e.negotiated_group(), Some(513));
    assert_eq!(e.family(), Family::MlKem);
}
#[test]
fn tls13_retry_preserves_selected_group() {
    let e = observe(&Pair::new(vec![X25519, SECP384R1], vec![SECP384R1], &TLS13));
    assert_eq!(e.handshake(), Handshake::FullWithHelloRetryRequest);
    assert_eq!(e.negotiated_group(), Some(24));
}
#[test]
fn tls13_resumed_handshake() {
    let p = common();
    observe(&p);
    let e = observe(&p);
    assert_eq!(e.handshake(), Handshake::Resumed);
    assert_eq!(e.negotiated_group(), Some(29));
}
#[test]
fn tls12_full() {
    let e = observe(&Pair::new(vec![X25519], vec![X25519], &TLS12));
    assert_eq!(e.protocol(), 0x0303);
    assert_eq!(e.handshake(), Handshake::Full);
    assert_eq!(e.negotiated_group(), Some(29));
}
#[test]
fn tls12_resumption_has_no_fresh_group() {
    let p = Pair::new(vec![X25519], vec![X25519], &TLS12);
    observe(&p);
    let e = observe(&p);
    assert_eq!(e.handshake(), Handshake::Resumed);
    assert_eq!(e.negotiated_group(), None);
    assert_eq!(e.family(), Family::Unavailable);
    let json = serde_json::to_value(e).unwrap();
    assert_eq!(json["family"], "unavailable");
    assert!(json["negotiated_group"].is_null());
}
#[test]
fn exact_json_allowlist() {
    let e = observe(&common());
    assert_eq!(
        serde_json::to_value(e).unwrap(),
        serde_json::json!({
         "protocol":772, "cipher_suite":e.cipher_suite(),"handshake":"full","negotiated_group":29,"family":"classical"
        })
    );
}
#[test]
fn application_bytes_never_change_observation() {
    use std::io::{Read, Write};
    let (mut c, mut s) = common().connect();
    let initial = Evidence::capture(&c).unwrap();
    c.writer().write_all(b"private").unwrap();
    transfer(&mut c, &mut s).unwrap();
    let mut buf = [0u8; 7];
    s.reader().read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"private");
    assert_eq!(Evidence::capture(&s), Some(initial));
    assert_eq!(Evidence::capture(&c), Some(initial));
}
#[test]
fn registry_classical() {
    for n in [23, 24, 25, 29, 30, 256, 257, 258, 259, 260] {
        assert_eq!(classify(Some(n)), Family::Classical);
    }
}
#[test]
fn registry_hybrids() {
    for n in [4587, 4588, 4589] {
        assert_eq!(classify(Some(n)), Family::Hybrid);
    }
}
#[test]
fn registry_kem() {
    for n in [512, 513, 514] {
        assert_eq!(classify(Some(n)), Family::MlKem);
    }
}
#[test]
fn unknown_not_missing() {
    for n in [0, 4586, 4590, 25497, 0xfe01, u16::MAX] {
        assert_eq!(classify(Some(n)), Family::Unclassified);
    }
    assert_eq!(classify(None), Family::Unavailable);
}
