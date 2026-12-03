#![cfg_attr(not(test), no_std)]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

use alloc::sync::Arc;
use alloc::vec;

mod aead;
mod ed25519;
pub use ed25519::{Ed25519Signer, Ed25519Verifier};
mod error;
pub use error::Error;
mod hash;
mod hmac;
pub mod hpke;
mod quic;
mod rpk;
pub use rpk::RawPublicKeyVerifier;
mod tls13;
pub use tls13::*;
mod x25519;

#[cfg(test)]
mod test;

use ed25519_dalek::pkcs8::DecodePublicKey;
pub use ed25519_dalek::pkcs8::spki::der::zeroize::Zeroizing;
pub use ed25519_dalek::{SigningKey, VerifyingKey};
use rustls::SignatureScheme;
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, SubjectPublicKeyInfoDer, alg_id};
use rustls::sign::CertifiedKey;

/// The SubjectPublicKeyInfo DER of a public key. This is exactly what is sent on the
/// wire as an RFC 7250 raw public key.
pub fn public_key_spki(key: &VerifyingKey) -> SubjectPublicKeyInfoDer<'static> {
    rustls::sign::public_key_to_spki(&alg_id::ED25519, key.as_bytes())
}

/// Parse an Ed25519 public key from SubjectPublicKeyInfo DER
pub fn public_key_from_spki(spki: &[u8]) -> Result<VerifyingKey, Error> {
    Ok(VerifyingKey::from_public_key_der(spki)?)
}

/// A rustls `CertifiedKey` presenting `key` as an RFC 7250 raw public key
pub fn certified_key(key: &SigningKey) -> Arc<CertifiedKey> {
    let spki = public_key_spki(&key.verifying_key());
    Arc::new(CertifiedKey::new(
        vec![CertificateDer::from(spki.as_ref().to_vec())],
        Arc::new(Ed25519Signer::new(key.clone())),
    ))
}

/// This supplies a rustls `CryptoProvider` that works with a very restricted
/// configuration:
///
/// * TLS is 1.3 only
/// * Signature algorithm/scheme is ED25519 only
/// * Cipher suites supported include
///     * TLS13_CHACHA20_POLY1305_BLAKE3 (non standard)
///     * TLS13_CHACHA20_POLY1305_SHA256
///     * TLS13_AES_256_GCM_SHA384
///     * TLS13_AES_128_GCM_SHA256
pub fn provider() -> CryptoProvider {
    CryptoProvider {
        cipher_suites: ALL_CIPHER_SUITES.to_vec(),
        kx_groups: x25519::ALL_KX_GROUPS.to_vec(),
        signature_verification_algorithms: SUPPORTED_ALGORITHMS,
        secure_random: &Provider,
        key_provider: &Provider,
    }
}

/// This supplies a rustls `CryptoProvider` that works with a very restricted
/// configuration, and lets you specify your preferred cipher suites:
///
/// * TLS is 1.3 only
/// * Signature algorithm/scheme is ED25519 only
pub fn configured_provider(
    cipher_suites: vec::Vec<rustls::SupportedCipherSuite>,
) -> CryptoProvider {
    CryptoProvider {
        cipher_suites,
        kx_groups: x25519::ALL_KX_GROUPS.to_vec(),
        signature_verification_algorithms: SUPPORTED_ALGORITHMS,
        secure_random: &Provider,
        key_provider: &Provider,
    }
}

pub const SUPPORTED_ALGORITHMS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[&Ed25519Verifier],
    mapping: &[(SignatureScheme::ED25519, &[&Ed25519Verifier])],
};

#[derive(Debug)]
struct Provider;

pub static ALL_CIPHER_SUITES: &[rustls::SupportedCipherSuite] = &[
    tls13::TLS13_CHACHA20_POLY1305_BLAKE3,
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
        Ok(Arc::new(Ed25519Signer::try_from(&key_der).map_err(
            |err| {
                #[cfg(feature = "std")]
                let err = rustls::OtherError(Arc::new(err));
                #[cfg(not(feature = "std"))]
                let err = rustls::Error::General(alloc::format!("{}", err));
                err
            },
        )?))
    }
}
