//! TLS 1.3 for [rustls] between endpoints that already know each other's public keys.
//!
//! There are no certificates and no certificate authorities: peers authenticate with
//! [RFC 7250] raw public keys, and a peer's identity *is* its public key.
//!
//! * Authentication: raw public keys, signing with post-quantum ML-DSA (87, 65 or 44), Ed25519, or
//!   ECDSA (P-384/SHA-384, P-521/SHA-512)
//! * Key exchange, in preference order: SecP384r1MLKEM1024 (hybrid), ML-KEM-1024,
//!   X25519MLKEM768 (hybrid), SecP256r1MLKEM768 (hybrid), ML-KEM-768, P-521, P-384, X25519,
//!   P-256
//! * Cipher suites, in preference order: `TLS13_CHACHA20_POLY1305_BLAKE3`,
//!   `TLS13_AES_256_GCM_SHA512`, `TLS13_CHACHA20_POLY1305_SHA512` (these three are
//!   non-standard), `TLS13_CHACHA20_POLY1305_SHA256`, `TLS13_AES_256_GCM_SHA384`,
//!   `TLS13_AES_128_GCM_SHA256`
//!
//! All of these are used by default. Choose the ones you trust with a [`Policy`].
//!
//! See [`server_config_with_time`] and [`client_config_with_time`] for portable
//! configuration. With the default `std` feature, the convenience functions
//! `server_config` and `client_config` use the system clock:
//!
//! ```
//! # #[cfg(feature = "std")]
//! # fn main() -> Result<(), alt_tls::Error> {
//! use alt_tls::{RawPublicKeyVerifier, SignatureAlgorithm, SigningKey};
//!
//! // Each side has an identity
//! let server_key = SigningKey::generate(SignatureAlgorithm::Ed25519)?;
//! let client_key = SigningKey::generate(SignatureAlgorithm::Ed25519)?;
//!
//! // The server accepts only this client (client auth becomes mandatory)
//! let server_config = alt_tls::server_config(
//!     &server_key,
//!     RawPublicKeyVerifier::only([client_key.verifying_key()]),
//! )?;
//!
//! // The client accepts only this server
//! let client_config = alt_tls::client_config(
//!     Some(&client_key),
//!     RawPublicKeyVerifier::only([server_key.verifying_key()]),
//! )?;
//! # Ok(())
//! # }
//! # #[cfg(not(feature = "std"))]
//! # fn main() {}
//! ```
//!
//! [rustls]: https://crates.io/crates/rustls
//! [RFC 7250]: https://www.rfc-editor.org/rfc/rfc7250

#![cfg_attr(not(test), no_std)]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

use alloc::sync::Arc;
use alloc::vec;

mod aead;
mod ecdsa;
pub use ecdsa::{EcdsaP384Signer, EcdsaP384Verifier, EcdsaP521Signer, EcdsaP521Verifier};
mod ed25519;
pub use ed25519::{Ed25519Signer, Ed25519Verifier};
mod error;
pub use error::Error;
mod hash;
mod hmac;
pub mod hpke;
mod keys;
mod mldsa;
pub use keys::{SignatureAlgorithm, SigningKey, VerifyingKey};
pub use mldsa::{
    MlDsa44Signer, MlDsa44Verifier, MlDsa65Signer, MlDsa65Verifier, MlDsa87Signer, MlDsa87Verifier,
};
pub mod kx;
mod policy;
pub use policy::Policy;
mod quic;
mod rpk;
pub mod sync;
pub use rpk::PeerKeys;
pub use rpk::RawPublicKeyVerifier;
mod ticketer;
pub use ticketer::Ticketer;
mod tls13;
pub use tls13::*;
mod x25519;

#[cfg(all(test, feature = "std"))]
mod quic_test;
#[cfg(all(test, feature = "std"))]
mod test;

use rustls::SignatureScheme;
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::sign::CertifiedKey;
pub use zeroize::Zeroizing;

/// A rustls `CertifiedKey` presenting `key` as an RFC 7250 raw public key
pub fn certified_key(key: &SigningKey) -> Arc<CertifiedKey> {
    let spki = key.verifying_key().to_spki();
    Arc::new(CertifiedKey::new(
        vec![CertificateDer::from(spki.as_ref().to_vec())],
        key.signer(),
    ))
}

/// After the handshake, the public key the peer authenticated with (if any)
pub fn peer_public_key(conn: &rustls::CommonState) -> Option<VerifyingKey> {
    let spki = conn.peer_certificates()?.first()?;
    VerifyingKey::from_spki(spki.as_ref()).ok()
}

#[cfg(feature = "std")]
/// A TLS 1.3 server config that authenticates with `identity` and verifies
/// clients with `clients` (use [`RawPublicKeyVerifier::any`] to make client auth optional).
///
/// This uses [`Policy::all`]; see [`Policy::server_config`] to choose algorithms.
pub fn server_config(
    identity: &SigningKey,
    clients: RawPublicKeyVerifier,
) -> Result<rustls::ServerConfig, Error> {
    Policy::all().server_config(identity, clients)
}

/// Like [`Policy::server_config_with_time`], using [`Policy::all`].
pub fn server_config_with_time(
    identity: &SigningKey,
    clients: RawPublicKeyVerifier,
    time: Arc<dyn rustls::time_provider::TimeProvider>,
) -> Result<rustls::ServerConfig, Error> {
    Policy::all().server_config_with_time(identity, clients, time)
}

#[cfg(feature = "std")]
/// A TLS 1.3 client config that verifies the server with `server` (normally
/// `RawPublicKeyVerifier::only([server_key])`) and optionally authenticates as `identity`.
///
/// Pin only the keys of the one peer this config is for: see [`RawPublicKeyVerifier::only`].
///
/// This uses [`Policy::all`]; see [`Policy::client_config`] to choose algorithms.
pub fn client_config(
    identity: Option<&SigningKey>,
    server: RawPublicKeyVerifier,
) -> Result<rustls::ClientConfig, Error> {
    Policy::all().client_config(identity, server)
}

/// Like [`Policy::client_config_with_time`], using [`Policy::all`].
pub fn client_config_with_time(
    identity: Option<&SigningKey>,
    server: RawPublicKeyVerifier,
    time: Arc<dyn rustls::time_provider::TimeProvider>,
) -> Result<rustls::ClientConfig, Error> {
    Policy::all().client_config_with_time(identity, server, time)
}

/// A rustls `CryptoProvider` with everything alt-tls supports ([`Policy::all`]):
///
/// * TLS is 1.3 only
/// * Key exchange is SecP384r1MLKEM1024, ML-KEM-1024, X25519MLKEM768, SecP256r1MLKEM768,
///   ML-KEM-768, P-521, P-384, X25519 or P-256 (see [`kx`])
/// * Signature algorithms/schemes are Ed25519, ML-DSA-87/65/44, ECDSA P-384/SHA-384 and
///   ECDSA P-521/SHA-512
/// * Cipher suites supported include
///     * TLS13_CHACHA20_POLY1305_BLAKE3 (non standard)
///     * TLS13_AES_256_GCM_SHA512 (non standard)
///     * TLS13_CHACHA20_POLY1305_SHA512 (non standard)
///     * TLS13_CHACHA20_POLY1305_SHA256
///     * TLS13_AES_256_GCM_SHA384
///     * TLS13_AES_128_GCM_SHA256
///
/// See [`Policy::provider`] to choose algorithms.
pub fn provider() -> CryptoProvider {
    Policy::all().provider()
}

pub const SUPPORTED_ALGORITHMS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[
        &Ed25519Verifier,
        &MlDsa87Verifier,
        &MlDsa65Verifier,
        &MlDsa44Verifier,
        &EcdsaP384Verifier,
        &EcdsaP521Verifier,
    ],
    mapping: &[
        (SignatureScheme::ED25519, &[&Ed25519Verifier]),
        (SignatureScheme::ML_DSA_87, &[&MlDsa87Verifier]),
        (SignatureScheme::ML_DSA_65, &[&MlDsa65Verifier]),
        (SignatureScheme::ML_DSA_44, &[&MlDsa44Verifier]),
        (
            SignatureScheme::ECDSA_NISTP384_SHA384,
            &[&EcdsaP384Verifier],
        ),
        (
            SignatureScheme::ECDSA_NISTP521_SHA512,
            &[&EcdsaP521Verifier],
        ),
    ],
};

#[derive(Debug)]
pub(crate) struct Provider;

pub static ALL_CIPHER_SUITES: &[rustls::SupportedCipherSuite] = &[
    tls13::TLS13_CHACHA20_POLY1305_BLAKE3,
    tls13::TLS13_AES_256_GCM_SHA512,
    tls13::TLS13_CHACHA20_POLY1305_SHA512,
    tls13::TLS13_CHACHA20_POLY1305_SHA256,
    tls13::TLS13_AES_256_GCM_SHA384,
    tls13::TLS13_AES_128_GCM_SHA256,
];

fn fill_random(bytes: &mut [u8]) -> Result<(), Error> {
    use rand_core::TryRng;
    getrandom::SysRng
        .try_fill_bytes(bytes)
        .map_err(|_| Error::Random)
}

impl rustls::crypto::SecureRandom for Provider {
    fn fill(&self, bytes: &mut [u8]) -> Result<(), rustls::crypto::GetRandomFailed> {
        fill_random(bytes).map_err(|_| rustls::crypto::GetRandomFailed)
    }
}

impl rustls::crypto::KeyProvider for Provider {
    fn load_private_key(
        &self,
        key_der: PrivateKeyDer<'static>,
    ) -> Result<Arc<dyn rustls::sign::SigningKey>, rustls::Error> {
        let key = match &key_der {
            PrivateKeyDer::Pkcs8(der) => SigningKey::from_pkcs8_der(der.secret_pkcs8_der()),
            _ => Err(Error::UnsupportedAlgorithm),
        }
        .map_err(|err| {
            #[cfg(feature = "std")]
            let err = rustls::Error::Other(rustls::OtherError(Arc::new(err)));
            #[cfg(not(feature = "std"))]
            let err = rustls::Error::General(alloc::format!("{}", err));
            err
        })?;
        Ok(key.signer())
    }
}
