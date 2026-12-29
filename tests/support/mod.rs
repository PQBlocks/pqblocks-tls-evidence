use rustls::{
    crypto::{aws_lc_rs::default_provider, SupportedKxGroup},
    pki_types::PrivatePkcs8KeyDer,
    ClientConfig, ClientConnection, Connection, RootCertStore, ServerConfig, ServerConnection,
    SupportedProtocolVersion,
};
use std::sync::Arc;

pub type Groups = Vec<&'static dyn SupportedKxGroup>;
pub struct Pair(pub Arc<ClientConfig>, pub Arc<ServerConfig>);

impl Pair {
    pub fn new(client: Groups, server: Groups, version: &'static SupportedProtocolVersion) -> Self {
        let mut cp = default_provider();
        cp.kx_groups = client;
        let mut sp = default_provider();
        sp.kx_groups = server;
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(cert.cert.der().clone()).unwrap();
        let client = ClientConfig::builder_with_provider(cp.into())
            .with_protocol_versions(&[version])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let server = ServerConfig::builder_with_provider(sp.into())
            .with_protocol_versions(&[version])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.cert.der().clone()],
                PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
            )
            .unwrap();
        Pair(client.into(), server.into())
    }

    pub fn open(&self) -> (Connection, Connection) {
        let c = ClientConnection::new(self.0.clone(), "localhost".try_into().unwrap()).unwrap();
        let s = ServerConnection::new(self.1.clone()).unwrap();
        (c.into(), s.into())
    }

    pub fn connect(&self) -> (Connection, Connection) {
        let (mut c, mut s) = self.open();
        for _ in 0..12 {
            transfer(&mut c, &mut s).unwrap();
            transfer(&mut s, &mut c).unwrap();
            if !c.is_handshaking() && !s.is_handshaking() && !s.wants_write() && !c.wants_write() {
                return (c, s);
            }
        }
        panic!("connection did not finish");
    }
}

pub fn transfer(from: &mut Connection, to: &mut Connection) -> Result<(), rustls::Error> {
    while from.wants_write() {
        let mut buf = vec![];
        assert_ne!(from.write_tls(&mut buf).unwrap(), 0);
        let mut data = &buf[..];
        while !data.is_empty() {
            assert_ne!(to.read_tls(&mut data).unwrap(), 0);
            to.process_new_packets()?;
        }
    }
    Ok(())
}
