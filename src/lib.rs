//! TLS 1.3 for [rustls] between endpoints that already know each other's public keys.
//!
//! There are no certificates and no certificate authorities: peers authenticate with
//! [RFC 7250] raw public keys, and a peer's identity *is* its public key.
//!
//! * Authentication: Ed25519 raw public keys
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
//! use alt_tls::RawPublicKeyVerifier;
//!
//! // Each side has an identity
//! let server_key = alt_tls::generate_signing_key()?;
//! let client_key = alt_tls::generate_signing_key()?;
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

use alloc::string::String;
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
pub mod kx;
mod quic;
mod rpk;
pub use rpk::RawPublicKeyVerifier;
mod tls13;
pub use tls13::*;
mod x25519;

#[cfg(test)]
mod test;

use ed25519_dalek::pkcs8::spki::der::pem::LineEnding;
pub use ed25519_dalek::pkcs8::spki::der::zeroize::Zeroizing;
use ed25519_dalek::pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey};
pub use ed25519_dalek::{SigningKey, VerifyingKey};
use rustls::SignatureScheme;
#[cfg(feature = "std")]
use rustls::client::AlwaysResolvesClientRawPublicKeys;
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, SubjectPublicKeyInfoDer, alg_id};
#[cfg(feature = "std")]
use rustls::server::AlwaysResolvesServerRawPublicKeys;
use rustls::sign::CertifiedKey;
#[cfg(feature = "std")]
use rustls::{ClientConfig, ServerConfig};

/// Generate a new random Ed25519 identity
pub fn generate_signing_key() -> Result<SigningKey, Error> {
    let mut seed = Zeroizing::new([0u8; 32]);
    fill_random(seed.as_mut_slice())?;
    Ok(signing_key_from_seed(&seed))
}

/// Derive an Ed25519 signing key from its 32-byte seed (the RFC 8032 private key)
pub fn signing_key_from_seed(seed: &[u8; 32]) -> SigningKey {
    SigningKey::from_bytes(seed)
}

/// The 32-byte seed from which this signing key is derived. Keep it secret.
pub fn signing_key_seed(key: &SigningKey) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(key.to_bytes())
}

/// Encode a signing key as PKCS#8 PEM
pub fn signing_key_to_pem(key: &SigningKey) -> Result<Zeroizing<String>, Error> {
    Ok(key.to_pkcs8_pem(LineEnding::LF)?)
}

/// Decode a signing key from PKCS#8 PEM
pub fn signing_key_from_pem(pem: &str) -> Result<SigningKey, Error> {
    Ok(SigningKey::from_pkcs8_pem(pem)?)
}

/// Encode a signing key as PKCS#8 DER, as rustls uses
pub fn signing_key_to_der(key: &SigningKey) -> Result<PrivateKeyDer<'static>, Error> {
    let doc = key.to_pkcs8_der()?;
    Ok(PrivateKeyDer::Pkcs8(doc.as_bytes().to_vec().into()))
}

/// The SubjectPublicKeyInfo DER of a public key. This is exactly what is sent on the
/// wire as an RFC 7250 raw public key.
pub fn public_key_spki(key: &VerifyingKey) -> SubjectPublicKeyInfoDer<'static> {
    rustls::sign::public_key_to_spki(&alg_id::ED25519, key.as_bytes())
}

/// Parse an Ed25519 public key from SubjectPublicKeyInfo DER
pub fn public_key_from_spki(spki: &[u8]) -> Result<VerifyingKey, Error> {
    Ok(VerifyingKey::from_public_key_der(spki)?)
}

/// Encode a public key as SubjectPublicKeyInfo PEM ("PUBLIC KEY")
pub fn public_key_to_pem(key: &VerifyingKey) -> Result<String, Error> {
    Ok(key.to_public_key_pem(LineEnding::LF)?)
}

/// Decode a public key from SubjectPublicKeyInfo PEM ("PUBLIC KEY")
pub fn public_key_from_pem(pem: &str) -> Result<VerifyingKey, Error> {
    Ok(VerifyingKey::from_public_key_pem(pem)?)
}

/// A rustls `CertifiedKey` presenting `key` as an RFC 7250 raw public key
pub fn certified_key(key: &SigningKey) -> Arc<CertifiedKey> {
    let spki = public_key_spki(&key.verifying_key());
    Arc::new(CertifiedKey::new(
        vec![CertificateDer::from(spki.as_ref().to_vec())],
        Arc::new(Ed25519Signer::new(key.clone())),
    ))
}

/// After the handshake, the public key the peer authenticated with (if any)
pub fn peer_public_key(conn: &rustls::CommonState) -> Option<VerifyingKey> {
    let spki = conn.peer_certificates()?.first()?;
    public_key_from_spki(spki.as_ref()).ok()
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
/// * Signature algorithm/scheme is ED25519 only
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
/// * Signature algorithm/scheme is ED25519 only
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
    all: &[&Ed25519Verifier],
    mapping: &[(SignatureScheme::ED25519, &[&Ed25519Verifier])],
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
