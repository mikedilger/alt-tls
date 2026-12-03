//! TLS 1.3 for [rustls] between endpoints that already know each other's public keys.
//!
//! There are no certificates and no certificate authorities: peers authenticate with
//! [RFC 7250] raw public keys, and a peer's identity *is* its public key.
//!
//! * Authentication: raw public keys, signing with post-quantum ML-DSA-87, Ed25519, or
//!   ECDSA (P-384/SHA-384, P-521/SHA-512)
//! * Key exchange, in preference order: ML-KEM-1024, SecP384r1MLKEM1024 (hybrid), P-521,
//!   P-384, X25519
//! * Cipher suites, in preference order: `TLS13_CHACHA20_POLY1305_BLAKE3`,
//!   `TLS13_AES_256_GCM_SHA512`, `TLS13_CHACHA20_POLY1305_SHA512` (these three are
//!   non-standard), `TLS13_CHACHA20_POLY1305_SHA256`, `TLS13_AES_256_GCM_SHA384`,
//!   `TLS13_AES_128_GCM_SHA256`
//!
//! See [`server_config`] and [`client_config`] for the quickest way to get going:
//!
//! ```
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
//! # Ok::<(), alt_tls::Error>(())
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
pub use mldsa::{MlDsa87Signer, MlDsa87Verifier};
pub mod kx;
mod quic;
mod rpk;
pub use rpk::RawPublicKeyVerifier;
mod tls13;
pub use tls13::*;
mod x25519;

#[cfg(test)]
mod test;

use rustls::SignatureScheme;
#[cfg(feature = "std")]
use rustls::client::AlwaysResolvesClientRawPublicKeys;
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
#[cfg(feature = "std")]
use rustls::server::AlwaysResolvesServerRawPublicKeys;
use rustls::sign::CertifiedKey;
#[cfg(feature = "std")]
use rustls::{ClientConfig, ServerConfig};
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
pub fn server_config(
    identity: &SigningKey,
    clients: RawPublicKeyVerifier,
) -> Result<ServerConfig, Error> {
    server_config_with_provider(provider(), identity, clients)
}

#[cfg(feature = "std")]
/// Like [`server_config`], with a custom provider (e.g. from [`configured_provider`])
pub fn server_config_with_provider(
    provider: CryptoProvider,
    identity: &SigningKey,
    clients: RawPublicKeyVerifier,
) -> Result<ServerConfig, Error> {
    Ok(ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(clients.into_arc())
        .with_cert_resolver(Arc::new(AlwaysResolvesServerRawPublicKeys::new(
            certified_key(identity),
        ))))
}

#[cfg(feature = "std")]
/// A TLS 1.3 client config that verifies the server with `server` (normally
/// `RawPublicKeyVerifier::only([server_key])`) and optionally authenticates as `identity`.
pub fn client_config(
    identity: Option<&SigningKey>,
    server: RawPublicKeyVerifier,
) -> Result<ClientConfig, Error> {
    client_config_with_provider(provider(), identity, server)
}

#[cfg(feature = "std")]
/// Like [`client_config`], with a custom provider (e.g. from [`configured_provider`])
pub fn client_config_with_provider(
    provider: CryptoProvider,
    identity: Option<&SigningKey>,
    server: RawPublicKeyVerifier,
) -> Result<ClientConfig, Error> {
    let builder = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(server.into_arc());
    Ok(match identity {
        Some(key) => builder.with_client_cert_resolver(Arc::new(
            AlwaysResolvesClientRawPublicKeys::new(certified_key(key)),
        )),
        // Not `with_no_client_auth()`: we must still advertise RFC 7250 support,
        // or a raw-public-key-only server rejects the ClientHello
        None => builder.with_client_cert_resolver(Arc::new(NoClientRawPublicKey)),
    })
}

/// Advertises raw public key client authentication but has no key to present
#[cfg(feature = "std")]
#[derive(Debug)]
struct NoClientRawPublicKey;

#[cfg(feature = "std")]
impl rustls::client::ResolvesClientCert for NoClientRawPublicKey {
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        _sigschemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        None
    }

    fn only_raw_public_keys(&self) -> bool {
        true
    }

    fn has_certs(&self) -> bool {
        false
    }
}

/// This supplies a rustls `CryptoProvider` that works with a very restricted
/// configuration:
///
/// * TLS is 1.3 only
/// * Key exchange is ML-KEM-1024, SecP384r1MLKEM1024, P-521, P-384 or X25519 (see [`kx`])
/// * Signature algorithms/schemes are Ed25519, ML-DSA-87, ECDSA P-384/SHA-384 and
///   ECDSA P-521/SHA-512
/// * Cipher suites supported include
///     * TLS13_CHACHA20_POLY1305_BLAKE3 (non standard)
///     * TLS13_AES_256_GCM_SHA512 (non standard)
///     * TLS13_CHACHA20_POLY1305_SHA512 (non standard)
///     * TLS13_CHACHA20_POLY1305_SHA256
///     * TLS13_AES_256_GCM_SHA384
///     * TLS13_AES_128_GCM_SHA256
pub fn provider() -> CryptoProvider {
    CryptoProvider {
        cipher_suites: ALL_CIPHER_SUITES.to_vec(),
        kx_groups: kx::ALL_KX_GROUPS.to_vec(),
        signature_verification_algorithms: SUPPORTED_ALGORITHMS,
        secure_random: &Provider,
        key_provider: &Provider,
    }
}

/// This supplies a rustls `CryptoProvider` that works with a very restricted
/// configuration, and lets you specify your preferred cipher suites:
///
/// * TLS is 1.3 only
/// * Signature algorithms/schemes are Ed25519, ML-DSA-87, ECDSA P-384/SHA-384 and
///   ECDSA P-521/SHA-512
pub fn configured_provider(
    cipher_suites: vec::Vec<rustls::SupportedCipherSuite>,
) -> CryptoProvider {
    CryptoProvider {
        cipher_suites,
        kx_groups: kx::ALL_KX_GROUPS.to_vec(),
        signature_verification_algorithms: SUPPORTED_ALGORITHMS,
        secure_random: &Provider,
        key_provider: &Provider,
    }
}

pub const SUPPORTED_ALGORITHMS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[
        &Ed25519Verifier,
        &MlDsa87Verifier,
        &EcdsaP384Verifier,
        &EcdsaP521Verifier,
    ],
    mapping: &[
        (SignatureScheme::ED25519, &[&Ed25519Verifier]),
        (SignatureScheme::ML_DSA_87, &[&MlDsa87Verifier]),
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
struct Provider;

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
