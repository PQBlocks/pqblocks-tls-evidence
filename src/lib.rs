//! Observe a locally completed rustls handshake without accessing session secrets.
//!
//! ```
//! use pqblocks_tls_evidence::{Evidence, Family};
//!
//! fn observe(connection: &rustls::CommonState) -> Option<Family> {
//!     Evidence::capture(connection).map(|e| e.family())
//! }
//! ```
//!
//! Call once after successful packet processing. Repeated calls describe the same
//! handshake. A record cannot attest to the remote endpoint's state or identity.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

use rustls::{crypto::CryptoProvider, CommonState, HandshakeKind};
use serde::Serialize;

/// Enumerate the provider's configured group identifiers in preference order.
/// Protocol and connection settings can restrict what actually gets offered.
pub fn configured_groups(provider: &CryptoProvider) -> impl ExactSizeIterator<Item = u16> + '_ {
    provider.kx_groups.iter().map(|group| group.name().into())
}

/// Classification of an observed group under this crate's limited registry.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Family {
    /// Reviewed elliptic-curve or finite-field Diffie-Hellman group.
    Classical,
    /// Reviewed ECDHE + ML-KEM combination.
    Hybrid,
    /// Standalone ML-KEM.
    MlKem,
    /// A group was reported but is outside the reviewed list.
    Unclassified,
    /// No group identifier was reported.
    Unavailable,
}

/// Classify an optional IANA Supported Groups code. This is a closed allowlist.
///
/// ```
/// use pqblocks_tls_evidence::{classify, Family};
/// assert_eq!(classify(Some(4588)), Family::Hybrid);
/// assert_eq!(classify(Some(0xfe01)), Family::Unclassified);
/// assert_eq!(classify(None), Family::Unavailable);
/// ```
pub fn classify(group: Option<u16>) -> Family {
    match group {
        Some(23..=25 | 29..=30 | 256..=260) => Family::Classical,
        Some(4587..=4589) => Family::Hybrid,
        Some(512..=514) => Family::MlKem,
        Some(_) => Family::Unclassified,
        None => Family::Unavailable,
    }
}

/// How rustls completed the handshake.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Handshake {
    /// A fresh handshake without retry.
    Full,
    /// A fresh TLS 1.3 handshake with HelloRetryRequest.
    FullWithHelloRetryRequest,
    /// The endpoints resumed a previous session.
    Resumed,
}

/// Compact, serializable observation of one local handshake.
///
/// Fields contain numeric protocol, suite and group codes plus two enums.
/// Store counts on one side of a connection to avoid double counting.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Serialize)]
pub struct Evidence {
    protocol: u16,
    cipher_suite: u16,
    handshake: Handshake,
    negotiated_group: Option<u16>,
    family: Family,
}

impl Evidence {
    /// Read an established connection. Returns `None` while the handshake is in
    /// progress or required version, suite or handshake metadata is unavailable.
    /// Only call after successful packet processing. This cannot detect later I/O failures.
    pub fn capture(state: &CommonState) -> Option<Self> {
        if state.is_handshaking() {
            return None;
        }
        let negotiated_group = state
            .negotiated_key_exchange_group()
            .map(|kx| kx.name().into());
        Some(Self {
            protocol: state.protocol_version()?.into(),
            cipher_suite: state.negotiated_cipher_suite()?.suite().into(),
            handshake: match state.handshake_kind()? {
                HandshakeKind::Full => Handshake::Full,
                HandshakeKind::FullWithHelloRetryRequest => Handshake::FullWithHelloRetryRequest,
                HandshakeKind::Resumed => Handshake::Resumed,
            },
            negotiated_group,
            family: classify(negotiated_group),
        })
    }

    /// Wire protocol identifier, e.g. 0x0304 for TLS 1.3.
    pub fn protocol(&self) -> u16 {
        self.protocol
    }
    /// IANA cipher suite identifier. The TLS 1.3 suite alone cannot identify the group.
    pub fn cipher_suite(&self) -> u16 {
        self.cipher_suite
    }
    /// Fresh, retried or resumed handshake.
    pub fn handshake(&self) -> Handshake {
        self.handshake
    }
    /// Exact group code when reported, including codes this library cannot classify.
    pub fn negotiated_group(&self) -> Option<u16> {
        self.negotiated_group
    }
    /// Reviewed family for the observed identifier.
    pub fn family(&self) -> Family {
        self.family
    }
}
