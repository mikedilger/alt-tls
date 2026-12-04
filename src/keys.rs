//! Signing (private) and verifying (public) keys.
//!
//! [`SigningKey`] and [`VerifyingKey`] hold a key for any supported
//! [`SignatureAlgorithm`]. Encoded keys (PKCS#8, SubjectPublicKeyInfo, PEM) carry their
//! algorithm, so decoding detects it.

use alloc::boxed::Box;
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
use crate::ecdsa::{EcdsaP384Signer, EcdsaP521Signer};
use crate::ed25519::Ed25519Signer;
use crate::mldsa::{
    MlDsa44Signer, MlDsa44SigningKey, MlDsa44VerifyingKey, MlDsa65Signer, MlDsa65SigningKey,
    MlDsa65VerifyingKey, MlDsa87Signer, MlDsa87SigningKey, MlDsa87VerifyingKey,
};

const ED25519_OID: ObjectIdentifier = ed25519_dalek::pkcs8::ALGORITHM_OID;
const EC_PUBLIC_KEY_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const SECP384R1_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
const SECP521R1_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.35");
const MLDSA44_OID: ObjectIdentifier =
    <ml_dsa::MlDsa44 as pkcs8::spki::AssociatedAlgorithmIdentifier>::ALGORITHM_IDENTIFIER.oid;
const MLDSA65_OID: ObjectIdentifier =
    <ml_dsa::MlDsa65 as pkcs8::spki::AssociatedAlgorithmIdentifier>::ALGORITHM_IDENTIFIER.oid;
const MLDSA87_OID: ObjectIdentifier =
    <ml_dsa::MlDsa87 as pkcs8::spki::AssociatedAlgorithmIdentifier>::ALGORITHM_IDENTIFIER.oid;

/// A signature algorithm
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SignatureAlgorithm {
    /// Ed25519 (RFC 8032)
    Ed25519,
    /// ML-DSA-87 (FIPS 204), per draft-ietf-tls-mldsa (post-quantum; NIST security
    /// category 5)
    MlDsa87,
    /// ML-DSA-65 (FIPS 204), per draft-ietf-tls-mldsa (post-quantum; NIST security
    /// category 3)
    MlDsa65,
    /// ML-DSA-44 (FIPS 204), per draft-ietf-tls-mldsa (post-quantum; NIST security
    /// category 2)
    MlDsa44,
    /// ECDSA on P-384 with SHA-384 (`ecdsa_secp384r1_sha384`)
    EcdsaP384Sha384,
    /// ECDSA on P-521 with SHA-512 (`ecdsa_secp521r1_sha512`)
    EcdsaP521Sha512,
}

impl SignatureAlgorithm {
    /// All supported signature algorithms
    pub const ALL: &[SignatureAlgorithm] = &[
        SignatureAlgorithm::Ed25519,
        SignatureAlgorithm::MlDsa87,
        SignatureAlgorithm::MlDsa65,
        SignatureAlgorithm::MlDsa44,
        SignatureAlgorithm::EcdsaP384Sha384,
        SignatureAlgorithm::EcdsaP521Sha512,
    ];

    /// The TLS 1.3 signature scheme for this algorithm
    pub fn scheme(self) -> SignatureScheme {
        match self {
            SignatureAlgorithm::Ed25519 => SignatureScheme::ED25519,
            SignatureAlgorithm::MlDsa87 => SignatureScheme::ML_DSA_87,
            SignatureAlgorithm::MlDsa65 => SignatureScheme::ML_DSA_65,
            SignatureAlgorithm::MlDsa44 => SignatureScheme::ML_DSA_44,
            SignatureAlgorithm::EcdsaP384Sha384 => SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureAlgorithm::EcdsaP521Sha512 => SignatureScheme::ECDSA_NISTP521_SHA512,
        }
    }

    /// The length of this algorithm's seed, in bytes (see [`SigningKey::from_seed`])
    pub fn seed_len(self) -> usize {
        match self {
            SignatureAlgorithm::Ed25519 => 32,
            SignatureAlgorithm::MlDsa87
            | SignatureAlgorithm::MlDsa65
            | SignatureAlgorithm::MlDsa44 => 32,
            SignatureAlgorithm::EcdsaP384Sha384 => 48,
            SignatureAlgorithm::EcdsaP521Sha512 => 66,
        }
    }
}

/// A signing (private) key: your identity
#[non_exhaustive]
#[derive(Clone)]
// The Ed25519 variant is 224 bytes, which is fine; the ML-DSA keys (several KB) are boxed.
#[allow(clippy::large_enum_variant)]
pub enum SigningKey {
    /// An Ed25519 signing key
    Ed25519(ed25519_dalek::SigningKey),
    /// An ML-DSA-87 signing key (boxed: the expanded key is large)
    MlDsa87(Box<MlDsa87SigningKey>),
    /// An ML-DSA-65 signing key (boxed: the expanded key is large)
    MlDsa65(Box<MlDsa65SigningKey>),
    /// An ML-DSA-44 signing key (boxed: the expanded key is large)
    MlDsa44(Box<MlDsa44SigningKey>),
    /// An ECDSA P-384 signing key
    EcdsaP384(p384::ecdsa::SigningKey),
    /// An ECDSA P-521 signing key
    EcdsaP521(p521::ecdsa::SigningKey),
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
        // ECDSA keys are scalars below the curve order: let the curve crate pick one
        match algorithm {
            SignatureAlgorithm::EcdsaP384Sha384 => {
                use p384::elliptic_curve::Generate;
                return p384::ecdsa::SigningKey::try_generate_from_rng(&mut getrandom::SysRng)
                    .map(SigningKey::EcdsaP384)
                    .map_err(|_| Error::Random);
            }
            SignatureAlgorithm::EcdsaP521Sha512 => {
                use p521::elliptic_curve::Generate;
                return p521::ecdsa::SigningKey::try_generate_from_rng(&mut getrandom::SysRng)
                    .map(SigningKey::EcdsaP521)
                    .map_err(|_| Error::Random);
            }
            SignatureAlgorithm::Ed25519
            | SignatureAlgorithm::MlDsa87
            | SignatureAlgorithm::MlDsa65
            | SignatureAlgorithm::MlDsa44 => {}
        }
        let mut seed = Zeroizing::new(alloc::vec![0u8; algorithm.seed_len()]);
        crate::fill_random(&mut seed)?;
        SigningKey::from_seed(algorithm, &seed)
    }

    /// Derive a signing key from its seed. For Ed25519 the seed is the 32-byte
    /// RFC 8032 private key; for ML-DSA it is the 32-byte FIPS 204 seed `xi`; for ECDSA
    /// it is the private scalar (48 bytes for P-384, 66 for P-521), which must be in range.
    pub fn from_seed(algorithm: SignatureAlgorithm, seed: &[u8]) -> Result<SigningKey, Error> {
        match algorithm {
            SignatureAlgorithm::Ed25519 => {
                let seed: &[u8; 32] = seed.try_into().map_err(|_| Error::InvalidKey)?;
                Ok(SigningKey::Ed25519(ed25519_dalek::SigningKey::from_bytes(
                    seed,
                )))
            }
            SignatureAlgorithm::MlDsa87 => {
                use ml_dsa::KeyInit;
                let seed: &[u8; 32] = seed.try_into().map_err(|_| Error::InvalidKey)?;
                Ok(SigningKey::MlDsa87(Box::new(MlDsa87SigningKey::new(
                    seed.into(),
                ))))
            }
            SignatureAlgorithm::MlDsa65 => {
                use ml_dsa::KeyInit;
                let seed: &[u8; 32] = seed.try_into().map_err(|_| Error::InvalidKey)?;
                Ok(SigningKey::MlDsa65(Box::new(MlDsa65SigningKey::new(
                    seed.into(),
                ))))
            }
            SignatureAlgorithm::MlDsa44 => {
                use ml_dsa::KeyInit;
                let seed: &[u8; 32] = seed.try_into().map_err(|_| Error::InvalidKey)?;
                Ok(SigningKey::MlDsa44(Box::new(MlDsa44SigningKey::new(
                    seed.into(),
                ))))
            }
            SignatureAlgorithm::EcdsaP384Sha384 => {
                if seed.len() != algorithm.seed_len() {
                    return Err(Error::InvalidKey);
                }
                p384::ecdsa::SigningKey::from_slice(seed)
                    .map(SigningKey::EcdsaP384)
                    .map_err(|_| Error::InvalidKey)
            }
            SignatureAlgorithm::EcdsaP521Sha512 => {
                if seed.len() != algorithm.seed_len() {
                    return Err(Error::InvalidKey);
                }
                p521::ecdsa::SigningKey::from_slice(seed)
                    .map(SigningKey::EcdsaP521)
                    .map_err(|_| Error::InvalidKey)
            }
        }
    }

    /// The seed from which this signing key is derived. Keep it secret.
    pub fn seed(&self) -> Zeroizing<Vec<u8>> {
        match self {
            // `to_bytes()` returns the secret by value: wipe that copy too
            SigningKey::Ed25519(k) => Zeroizing::new(Zeroizing::new(k.to_bytes()).to_vec()),
            SigningKey::MlDsa87(k) => Zeroizing::new(k.as_seed().to_vec()),
            SigningKey::MlDsa65(k) => Zeroizing::new(k.as_seed().to_vec()),
            SigningKey::MlDsa44(k) => Zeroizing::new(k.as_seed().to_vec()),
            SigningKey::EcdsaP384(k) => Zeroizing::new(Zeroizing::new(k.to_bytes()).to_vec()),
            SigningKey::EcdsaP521(k) => Zeroizing::new(Zeroizing::new(k.to_bytes()).to_vec()),
        }
    }

    /// The signature algorithm of this key
    pub fn algorithm(&self) -> SignatureAlgorithm {
        match self {
            SigningKey::Ed25519(_) => SignatureAlgorithm::Ed25519,
            SigningKey::MlDsa87(_) => SignatureAlgorithm::MlDsa87,
            SigningKey::MlDsa65(_) => SignatureAlgorithm::MlDsa65,
            SigningKey::MlDsa44(_) => SignatureAlgorithm::MlDsa44,
            SigningKey::EcdsaP384(_) => SignatureAlgorithm::EcdsaP384Sha384,
            SigningKey::EcdsaP521(_) => SignatureAlgorithm::EcdsaP521Sha512,
        }
    }

    /// The corresponding verifying (public) key
    pub fn verifying_key(&self) -> VerifyingKey {
        match self {
            SigningKey::Ed25519(k) => VerifyingKey::Ed25519(k.verifying_key()),
            SigningKey::MlDsa87(k) => {
                use ml_dsa::Keypair;
                VerifyingKey::MlDsa87(Box::new(k.verifying_key()))
            }
            SigningKey::MlDsa65(k) => {
                use ml_dsa::Keypair;
                VerifyingKey::MlDsa65(Box::new(k.verifying_key()))
            }
            SigningKey::MlDsa44(k) => {
                use ml_dsa::Keypair;
                VerifyingKey::MlDsa44(Box::new(k.verifying_key()))
            }
            SigningKey::EcdsaP384(k) => VerifyingKey::EcdsaP384(*k.verifying_key()),
            SigningKey::EcdsaP521(k) => VerifyingKey::EcdsaP521(*k.verifying_key()),
        }
    }

    /// Encode as PKCS#8 DER, as rustls uses.
    ///
    /// The returned `PrivateKeyDer` holds the private key and is not wiped when dropped:
    /// call `zeroize()` on it (it implements `zeroize::Zeroize`) when you are done with it.
    pub fn to_pkcs8_der(&self) -> Result<PrivateKeyDer<'static>, Error> {
        let doc = match self {
            SigningKey::Ed25519(k) => k.to_pkcs8_der()?,
            SigningKey::MlDsa87(k) => k.to_pkcs8_der()?,
            SigningKey::MlDsa65(k) => k.to_pkcs8_der()?,
            SigningKey::MlDsa44(k) => k.to_pkcs8_der()?,
            SigningKey::EcdsaP384(k) => k.to_pkcs8_der()?,
            SigningKey::EcdsaP521(k) => k.to_pkcs8_der()?,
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
            MLDSA87_OID => Ok(SigningKey::MlDsa87(Box::new(
                crate::mldsa::decode_pkcs8_87(der)?,
            ))),
            MLDSA65_OID => Ok(SigningKey::MlDsa65(Box::new(
                crate::mldsa::decode_pkcs8_65(der)?,
            ))),
            MLDSA44_OID => Ok(SigningKey::MlDsa44(Box::new(
                crate::mldsa::decode_pkcs8_44(der)?,
            ))),
            EC_PUBLIC_KEY_OID => match info.algorithm.parameters_oid()? {
                SECP384R1_OID => Ok(SigningKey::EcdsaP384(
                    p384::ecdsa::SigningKey::from_pkcs8_der(der)?,
                )),
                SECP521R1_OID => Ok(SigningKey::EcdsaP521(
                    p521::ecdsa::SigningKey::from_pkcs8_der(der)?,
                )),
                _ => Err(Error::UnsupportedAlgorithm),
            },
            _ => Err(Error::UnsupportedAlgorithm),
        }
    }

    /// Encode as PKCS#8 PEM ("PRIVATE KEY")
    pub fn to_pem(&self) -> Result<Zeroizing<String>, Error> {
        match self {
            SigningKey::Ed25519(k) => Ok(k.to_pkcs8_pem(LineEnding::LF)?),
            SigningKey::MlDsa87(k) => Ok(k.to_pkcs8_pem(LineEnding::LF)?),
            SigningKey::MlDsa65(k) => Ok(k.to_pkcs8_pem(LineEnding::LF)?),
            SigningKey::MlDsa44(k) => Ok(k.to_pkcs8_pem(LineEnding::LF)?),
            SigningKey::EcdsaP384(k) => Ok(k.to_pkcs8_pem(LineEnding::LF)?),
            SigningKey::EcdsaP521(k) => Ok(k.to_pkcs8_pem(LineEnding::LF)?),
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
            SigningKey::MlDsa87(k) => Arc::new(MlDsa87Signer::new((**k).clone())),
            SigningKey::MlDsa65(k) => Arc::new(MlDsa65Signer::new((**k).clone())),
            SigningKey::MlDsa44(k) => Arc::new(MlDsa44Signer::new((**k).clone())),
            SigningKey::EcdsaP384(k) => Arc::new(EcdsaP384Signer::new(k.clone())),
            SigningKey::EcdsaP521(k) => Arc::new(EcdsaP521Signer::new(k.clone())),
        }
    }
}

/// A verifying (public) key: a peer's identity
///
/// Two keys are equal if they have the same algorithm and the same encoding.
#[non_exhaustive]
#[derive(Debug, Clone)]
pub enum VerifyingKey {
    /// An Ed25519 verifying key
    Ed25519(ed25519_dalek::VerifyingKey),
    /// An ML-DSA-87 verifying key (boxed: it is 2592 bytes)
    MlDsa87(Box<MlDsa87VerifyingKey>),
    /// An ML-DSA-65 verifying key (boxed: it is 1952 bytes)
    MlDsa65(Box<MlDsa65VerifyingKey>),
    /// An ML-DSA-44 verifying key (boxed: it is 1312 bytes)
    MlDsa44(Box<MlDsa44VerifyingKey>),
    /// An ECDSA P-384 verifying key
    EcdsaP384(p384::ecdsa::VerifyingKey),
    /// An ECDSA P-521 verifying key
    EcdsaP521(p521::ecdsa::VerifyingKey),
}

impl PartialEq for VerifyingKey {
    fn eq(&self, other: &Self) -> bool {
        // These are public keys: no need for a constant time comparison
        self.algorithm() == other.algorithm() && self.to_bytes() == other.to_bytes()
    }
}

impl Eq for VerifyingKey {}

impl core::hash::Hash for VerifyingKey {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.algorithm().hash(state);
        self.to_bytes().hash(state);
    }
}

impl VerifyingKey {
    /// The signature algorithm of this key
    pub fn algorithm(&self) -> SignatureAlgorithm {
        match self {
            VerifyingKey::Ed25519(_) => SignatureAlgorithm::Ed25519,
            VerifyingKey::MlDsa87(_) => SignatureAlgorithm::MlDsa87,
            VerifyingKey::MlDsa65(_) => SignatureAlgorithm::MlDsa65,
            VerifyingKey::MlDsa44(_) => SignatureAlgorithm::MlDsa44,
            VerifyingKey::EcdsaP384(_) => SignatureAlgorithm::EcdsaP384Sha384,
            VerifyingKey::EcdsaP521(_) => SignatureAlgorithm::EcdsaP521Sha512,
        }
    }

    /// The raw public key bytes (for Ed25519, the 32-byte RFC 8032 public key; for
    /// ML-DSA, the FIPS 204 encoded public key; for ECDSA, the uncompressed
    /// SEC1 point)
    pub fn to_bytes(&self) -> Vec<u8> {
        match self {
            VerifyingKey::Ed25519(k) => k.as_bytes().to_vec(),
            VerifyingKey::MlDsa87(k) => {
                use ml_dsa::KeyExport;
                k.to_bytes().to_vec()
            }
            VerifyingKey::MlDsa65(k) => {
                use ml_dsa::KeyExport;
                k.to_bytes().to_vec()
            }
            VerifyingKey::MlDsa44(k) => {
                use ml_dsa::KeyExport;
                k.to_bytes().to_vec()
            }
            VerifyingKey::EcdsaP384(k) => k.to_sec1_point(false).as_bytes().to_vec(),
            VerifyingKey::EcdsaP521(k) => k.to_sec1_point(false).as_bytes().to_vec(),
        }
    }

    /// The SubjectPublicKeyInfo DER. This is exactly what is sent on the wire as an
    /// RFC 7250 raw public key.
    pub fn to_spki(&self) -> SubjectPublicKeyInfoDer<'static> {
        match self {
            VerifyingKey::Ed25519(k) => {
                rustls::sign::public_key_to_spki(&alg_id::ED25519, k.as_bytes())
            }
            VerifyingKey::MlDsa87(_) => {
                rustls::sign::public_key_to_spki(&alg_id::ML_DSA_87, self.to_bytes())
            }
            VerifyingKey::MlDsa65(_) => {
                rustls::sign::public_key_to_spki(&alg_id::ML_DSA_65, self.to_bytes())
            }
            VerifyingKey::MlDsa44(_) => {
                rustls::sign::public_key_to_spki(&alg_id::ML_DSA_44, self.to_bytes())
            }
            VerifyingKey::EcdsaP384(_) => {
                rustls::sign::public_key_to_spki(&alg_id::ECDSA_P384, self.to_bytes())
            }
            VerifyingKey::EcdsaP521(_) => {
                rustls::sign::public_key_to_spki(&alg_id::ECDSA_P521, self.to_bytes())
            }
        }
    }

    /// Decode from SubjectPublicKeyInfo DER, detecting the algorithm.
    ///
    /// An ECDSA key must be an uncompressed point, as TLS requires (RFC 8422 section 5.1.2),
    /// so that a key has only one encoding.
    pub fn from_spki(spki: &[u8]) -> Result<VerifyingKey, Error> {
        let info = SubjectPublicKeyInfoRef::try_from(spki)?;
        match info.algorithm.oid {
            ED25519_OID => {
                let key = ed25519_dalek::VerifyingKey::from_public_key_der(spki)?;
                // A small-order key is nobody's identity: anyone can forge signatures
                // under it
                if key.is_weak() {
                    return Err(Error::InvalidKey);
                }
                Ok(VerifyingKey::Ed25519(key))
            }
            MLDSA87_OID => Ok(VerifyingKey::MlDsa87(Box::new(
                MlDsa87VerifyingKey::from_public_key_der(spki)?,
            ))),
            MLDSA65_OID => Ok(VerifyingKey::MlDsa65(Box::new(
                MlDsa65VerifyingKey::from_public_key_der(spki)?,
            ))),
            MLDSA44_OID => Ok(VerifyingKey::MlDsa44(Box::new(
                MlDsa44VerifyingKey::from_public_key_der(spki)?,
            ))),
            EC_PUBLIC_KEY_OID => {
                let point = info.subject_public_key.raw_bytes();
                match info.algorithm.parameters_oid()? {
                    SECP384R1_OID if crate::ecdsa::is_uncompressed_point(point, 48) => {
                        Ok(VerifyingKey::EcdsaP384(
                            p384::ecdsa::VerifyingKey::from_public_key_der(spki)?,
                        ))
                    }
                    SECP521R1_OID if crate::ecdsa::is_uncompressed_point(point, 66) => {
                        Ok(VerifyingKey::EcdsaP521(
                            p521::ecdsa::VerifyingKey::from_public_key_der(spki)?,
                        ))
                    }
                    // A compressed (or otherwise oddly encoded) point
                    SECP384R1_OID | SECP521R1_OID => Err(Error::InvalidKey),
                    _ => Err(Error::UnsupportedAlgorithm),
                }
            }
            _ => Err(Error::UnsupportedAlgorithm),
        }
    }

    /// Encode as SubjectPublicKeyInfo PEM ("PUBLIC KEY")
    pub fn to_pem(&self) -> Result<String, Error> {
        match self {
            VerifyingKey::Ed25519(k) => Ok(k.to_public_key_pem(LineEnding::LF)?),
            VerifyingKey::MlDsa87(k) => Ok(k.to_public_key_pem(LineEnding::LF)?),
            VerifyingKey::MlDsa65(k) => Ok(k.to_public_key_pem(LineEnding::LF)?),
            VerifyingKey::MlDsa44(k) => Ok(k.to_public_key_pem(LineEnding::LF)?),
            VerifyingKey::EcdsaP384(k) => Ok(k.to_public_key_pem(LineEnding::LF)?),
            VerifyingKey::EcdsaP521(k) => Ok(k.to_public_key_pem(LineEnding::LF)?),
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
