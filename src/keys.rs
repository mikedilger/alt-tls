//! Signing (private) and verifying (public) keys.
//!
//! [`SigningKey`] and [`VerifyingKey`] hold a key for any supported
//! [`SignatureAlgorithm`]. Encoded keys (PKCS#8, SubjectPublicKeyInfo, PEM) carry their
//! algorithm, so decoding detects it.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;

use pkcs8::der::pem::LineEnding;
use pkcs8::{
    DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey, ObjectIdentifier,
    PrivateKeyInfoRef, SubjectPublicKeyInfoRef,
};
use rustls::SignatureScheme;
use rustls::pki_types::{PrivateKeyDer, SubjectPublicKeyInfoDer, alg_id};
use zeroize::Zeroizing;

use crate::Error;
use crate::ed25519::Ed25519Signer;

const ED25519_OID: ObjectIdentifier = ed25519_dalek::pkcs8::ALGORITHM_OID;

/// A signature algorithm
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SignatureAlgorithm {
    /// Ed25519 (RFC 8032)
    Ed25519,
}

impl SignatureAlgorithm {
    /// All supported signature algorithms
    pub const ALL: &[SignatureAlgorithm] = &[SignatureAlgorithm::Ed25519];

    /// The TLS 1.3 signature scheme for this algorithm
    pub fn scheme(self) -> SignatureScheme {
        match self {
            SignatureAlgorithm::Ed25519 => SignatureScheme::ED25519,
        }
    }

    /// The length of this algorithm's seed, in bytes
    pub fn seed_len(self) -> usize {
        match self {
            SignatureAlgorithm::Ed25519 => 32,
        }
    }
}

/// A signing (private) key: your identity
#[non_exhaustive]
#[derive(Clone)]
pub enum SigningKey {
    /// An Ed25519 signing key
    Ed25519(ed25519_dalek::SigningKey),
}

impl fmt::Debug for SigningKey {
    // Never print the secret
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningKey")
            .field("algorithm", &self.algorithm())
            .field("verifying_key", &self.verifying_key())
            .finish_non_exhaustive()
    }
}

impl SigningKey {
    /// Generate a new random signing key
    pub fn generate(algorithm: SignatureAlgorithm) -> Result<SigningKey, Error> {
        let mut seed = Zeroizing::new(alloc::vec![0u8; algorithm.seed_len()]);
        crate::fill_random(&mut seed)?;
        SigningKey::from_seed(algorithm, &seed)
    }

    /// Derive a signing key from its seed. For Ed25519 the seed is the 32-byte
    /// RFC 8032 private key.
    pub fn from_seed(algorithm: SignatureAlgorithm, seed: &[u8]) -> Result<SigningKey, Error> {
        match algorithm {
            SignatureAlgorithm::Ed25519 => {
                let seed: &[u8; 32] = seed.try_into().map_err(|_| Error::InvalidKey)?;
                Ok(SigningKey::Ed25519(ed25519_dalek::SigningKey::from_bytes(
                    seed,
                )))
            }
        }
    }

    /// The seed from which this signing key is derived. Keep it secret.
    pub fn seed(&self) -> Zeroizing<Vec<u8>> {
        match self {
            SigningKey::Ed25519(k) => Zeroizing::new(k.to_bytes().to_vec()),
        }
    }

    /// The signature algorithm of this key
    pub fn algorithm(&self) -> SignatureAlgorithm {
        match self {
            SigningKey::Ed25519(_) => SignatureAlgorithm::Ed25519,
        }
    }

    /// The corresponding verifying (public) key
    pub fn verifying_key(&self) -> VerifyingKey {
        match self {
            SigningKey::Ed25519(k) => VerifyingKey::Ed25519(k.verifying_key()),
        }
    }

    /// Encode as PKCS#8 DER, as rustls uses
    pub fn to_pkcs8_der(&self) -> Result<PrivateKeyDer<'static>, Error> {
        let doc = match self {
            SigningKey::Ed25519(k) => k.to_pkcs8_der()?,
        };
        Ok(PrivateKeyDer::Pkcs8(doc.as_bytes().to_vec().into()))
    }

    /// Decode from PKCS#8 DER, detecting the algorithm
    pub fn from_pkcs8_der(der: &[u8]) -> Result<SigningKey, Error> {
        let info = PrivateKeyInfoRef::try_from(der)?;
        match info.algorithm.oid {
            ED25519_OID => Ok(SigningKey::Ed25519(
                ed25519_dalek::SigningKey::from_pkcs8_der(der)?,
            )),
            _ => Err(Error::UnsupportedAlgorithm),
        }
    }

    /// Encode as PKCS#8 PEM ("PRIVATE KEY")
    pub fn to_pem(&self) -> Result<Zeroizing<String>, Error> {
        match self {
            SigningKey::Ed25519(k) => Ok(k.to_pkcs8_pem(LineEnding::LF)?),
        }
    }

    /// Decode from PKCS#8 PEM ("PRIVATE KEY"), detecting the algorithm
    pub fn from_pem(pem: &str) -> Result<SigningKey, Error> {
        let (label, doc) = pkcs8::SecretDocument::from_pem(pem)?;
        if label != "PRIVATE KEY" {
            return Err(Error::InvalidKey);
        }
        SigningKey::from_pkcs8_der(doc.as_bytes())
    }

    /// A rustls signer for this key
    pub(crate) fn signer(&self) -> Arc<dyn rustls::sign::SigningKey> {
        match self {
            SigningKey::Ed25519(k) => Arc::new(Ed25519Signer::new(k.clone())),
        }
    }
}

/// A verifying (public) key: a peer's identity
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum VerifyingKey {
    /// An Ed25519 verifying key
    Ed25519(ed25519_dalek::VerifyingKey),
}

impl VerifyingKey {
    /// The signature algorithm of this key
    pub fn algorithm(&self) -> SignatureAlgorithm {
        match self {
            VerifyingKey::Ed25519(_) => SignatureAlgorithm::Ed25519,
        }
    }

    /// The raw public key bytes (for Ed25519, the 32-byte RFC 8032 public key)
    pub fn to_bytes(&self) -> Vec<u8> {
        match self {
            VerifyingKey::Ed25519(k) => k.as_bytes().to_vec(),
        }
    }

    /// The SubjectPublicKeyInfo DER. This is exactly what is sent on the wire as an
    /// RFC 7250 raw public key.
    pub fn to_spki(&self) -> SubjectPublicKeyInfoDer<'static> {
        match self {
            VerifyingKey::Ed25519(k) => {
                rustls::sign::public_key_to_spki(&alg_id::ED25519, k.as_bytes())
            }
        }
    }

    /// Decode from SubjectPublicKeyInfo DER, detecting the algorithm
    pub fn from_spki(spki: &[u8]) -> Result<VerifyingKey, Error> {
        let info = SubjectPublicKeyInfoRef::try_from(spki)?;
        match info.algorithm.oid {
            ED25519_OID => Ok(VerifyingKey::Ed25519(
                ed25519_dalek::VerifyingKey::from_public_key_der(spki)?,
            )),
            _ => Err(Error::UnsupportedAlgorithm),
        }
    }

    /// Encode as SubjectPublicKeyInfo PEM ("PUBLIC KEY")
    pub fn to_pem(&self) -> Result<String, Error> {
        match self {
            VerifyingKey::Ed25519(k) => Ok(k.to_public_key_pem(LineEnding::LF)?),
        }
    }

    /// Decode from SubjectPublicKeyInfo PEM ("PUBLIC KEY"), detecting the algorithm
    pub fn from_pem(pem: &str) -> Result<VerifyingKey, Error> {
        let (label, doc) = pkcs8::Document::from_pem(pem)?;
        if label != "PUBLIC KEY" {
            return Err(Error::InvalidKey);
        }
        VerifyingKey::from_spki(doc.as_bytes())
    }
}
