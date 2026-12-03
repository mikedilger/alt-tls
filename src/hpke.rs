use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt::Debug;

use hpke_rs_crypto::types::{AeadAlgorithm, KdfAlgorithm, KemAlgorithm};
use hpke_rs_crypto::{HpkeCrypto, HpkeDefaultPrng};
use hpke_rs_rust_crypto::HpkeRustCrypto;
use rustls::crypto::hpke::{
    EncapsulatedSecret, Hpke, HpkeOpener, HpkePrivateKey, HpkePublicKey, HpkeSealer, HpkeSuite,
};
use rustls::internal::msgs::enums::{
    HpkeAead as HpkeAeadId, HpkeKdf as HpkeKdfId, HpkeKem as HpkeKemId,
};
use rustls::internal::msgs::handshake::HpkeSymmetricCipherSuite;
use rustls::{Error, OtherError};

/// An HPKE key encapsulation mechanism (KEM) supported by alt-tls
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kem {
    /// DHKEM(P-256, HKDF-SHA256)
    DhKemP256,
    /// DHKEM(P-384, HKDF-SHA384)
    DhKemP384,
    /// DHKEM(X25519, HKDF-SHA256)
    DhKemX25519,
    /// ML-KEM-768 (FIPS 203), per draft-ietf-hpke-pq (post-quantum)
    MlKem768,
    /// ML-KEM-1024 (FIPS 203), per draft-ietf-hpke-pq (post-quantum)
    MlKem1024,
    /// X-Wing: hybrid ML-KEM-768 + X25519, per draft-connolly-cfrg-xwing-kem-06
    /// (registered as MLKEM768-X25519 in draft-ietf-hpke-pq) (post-quantum)
    XWing,
}

impl Kem {
    /// All supported KEMs
    pub const ALL: [Kem; 6] = [
        Kem::DhKemP256,
        Kem::DhKemP384,
        Kem::DhKemX25519,
        Kem::MlKem768,
        Kem::MlKem1024,
        Kem::XWing,
    ];

    const fn id(self) -> HpkeKemId {
        match self {
            Kem::DhKemP256 => HpkeKemId::DHKEM_P256_HKDF_SHA256,
            Kem::DhKemP384 => HpkeKemId::DHKEM_P384_HKDF_SHA384,
            Kem::DhKemX25519 => HpkeKemId::DHKEM_X25519_HKDF_SHA256,
            // rustls 0.23 does not name the ML-KEM KEMs
            Kem::MlKem768 => HpkeKemId::Unknown(0x0041),
            Kem::MlKem1024 => HpkeKemId::Unknown(0x0042),
            Kem::XWing => HpkeKemId::Unknown(0x647A),
        }
    }
}

/// An HPKE key derivation function (KDF) supported by alt-tls
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kdf {
    /// HKDF-SHA256
    HkdfSha256,
    /// HKDF-SHA384
    HkdfSha384,
    /// HKDF-SHA512
    HkdfSha512,
}

impl Kdf {
    /// All supported KDFs
    pub const ALL: [Kdf; 3] = [Kdf::HkdfSha256, Kdf::HkdfSha384, Kdf::HkdfSha512];

    const fn id(self) -> HpkeKdfId {
        match self {
            Kdf::HkdfSha256 => HpkeKdfId::HKDF_SHA256,
            Kdf::HkdfSha384 => HpkeKdfId::HKDF_SHA384,
            Kdf::HkdfSha512 => HpkeKdfId::HKDF_SHA512,
        }
    }
}

/// An HPKE AEAD supported by alt-tls
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Aead {
    /// AES-128-GCM
    Aes128Gcm,
    /// AES-256-GCM
    Aes256Gcm,
    /// ChaCha20-Poly1305
    ChaCha20Poly1305,
}

impl Aead {
    /// All supported AEADs
    pub const ALL: [Aead; 3] = [Aead::Aes128Gcm, Aead::Aes256Gcm, Aead::ChaCha20Poly1305];

    const fn id(self) -> HpkeAeadId {
        match self {
            Aead::Aes128Gcm => HpkeAeadId::AES_128_GCM,
            Aead::Aes256Gcm => HpkeAeadId::AES_256_GCM,
            Aead::ChaCha20Poly1305 => HpkeAeadId::CHACHA20_POLY_1305,
        }
    }
}

/// A selection of predefined HPKE suites. Any combination of [`Kem`], [`Kdf`] and
/// [`Aead`] is supported: build others with [`HpkeRs::new`].
///
/// Note: hpke-rs w/ rust-crypto does not support the P-521 or X448 DH KEMs.
pub static ALL_SUPPORTED_SUITES: &[&dyn Hpke] = &[
    DHKEM_P256_HKDF_SHA256_AES_128,
    DHKEM_P256_HKDF_SHA256_AES_256,
    DHKEM_P256_HKDF_SHA256_CHACHA20_POLY1305,
    DHKEM_X25519_HKDF_SHA256_AES_128,
    DHKEM_X25519_HKDF_SHA256_AES_256,
    DHKEM_X25519_HKDF_SHA256_CHACHA20_POLY1305,
];

pub static DHKEM_P256_HKDF_SHA256_AES_128: &HpkeRs =
    &HpkeRs::new(Kem::DhKemP256, Kdf::HkdfSha256, Aead::Aes128Gcm);

pub static DHKEM_P256_HKDF_SHA256_AES_256: &HpkeRs =
    &HpkeRs::new(Kem::DhKemP256, Kdf::HkdfSha256, Aead::Aes256Gcm);

pub static DHKEM_P256_HKDF_SHA256_CHACHA20_POLY1305: &HpkeRs =
    &HpkeRs::new(Kem::DhKemP256, Kdf::HkdfSha256, Aead::ChaCha20Poly1305);

pub static DHKEM_X25519_HKDF_SHA256_AES_128: &HpkeRs =
    &HpkeRs::new(Kem::DhKemX25519, Kdf::HkdfSha256, Aead::Aes128Gcm);

pub static DHKEM_X25519_HKDF_SHA256_AES_256: &HpkeRs =
    &HpkeRs::new(Kem::DhKemX25519, Kdf::HkdfSha256, Aead::Aes256Gcm);

pub static DHKEM_X25519_HKDF_SHA256_CHACHA20_POLY1305: &HpkeRs =
    &HpkeRs::new(Kem::DhKemX25519, Kdf::HkdfSha256, Aead::ChaCha20Poly1305);

/// A HPKE suite backed by the [hpke-rs] crate and its rust-crypto cryptography provider.
///
/// [hpke-rs]: https://github.com/franziskuskiefer/hpke-rs
///
/// Build one from any combination of [`Kem`], [`Kdf`] and [`Aead`] with [`HpkeRs::new`].
/// It is a `const fn`, so suites can also be `static`s (as rustls ECH configuration needs):
///
/// ```
/// use alt_tls::hpke::{Aead, HpkeRs, Kdf, Kem};
///
/// static MY_SUITE: HpkeRs = HpkeRs::new(Kem::MlKem1024, Kdf::HkdfSha384, Aead::Aes256Gcm);
/// ```
#[derive(Debug, Clone, Copy)]
pub struct HpkeRs(HpkeSuite);

impl HpkeRs {
    /// An HPKE suite with this KEM, KDF and AEAD
    pub const fn new(kem: Kem, kdf: Kdf, aead: Aead) -> HpkeRs {
        HpkeRs(HpkeSuite {
            kem: kem.id(),
            sym: HpkeSymmetricCipherSuite {
                kdf_id: kdf.id(),
                aead_id: aead.id(),
            },
        })
    }

    fn start(&self) -> Result<hpke_rs::Hpke<HpkeRustCrypto>, Error> {
        Ok(hpke_rs::Hpke::new(
            hpke_rs::Mode::Base,
            KemAlgorithm::try_from(u16::from(self.0.kem)).map_err(other_err)?,
            KdfAlgorithm::try_from(u16::from(self.0.sym.kdf_id)).map_err(other_err)?,
            AeadAlgorithm::try_from(u16::from(self.0.sym.aead_id)).map_err(other_err)?,
        ))
    }
}

impl Hpke for HpkeRs {
    fn seal(
        &self,
        info: &[u8],
        aad: &[u8],
        plaintext: &[u8],
        pub_key: &HpkePublicKey,
    ) -> Result<(EncapsulatedSecret, Vec<u8>), Error> {
        let pk_r = hpke_rs::HpkePublicKey::new(pub_key.0.clone());
        let (enc, ciphertext) = self
            .start()?
            .seal(&pk_r, info, aad, plaintext, None, None, None)
            .map_err(other_err)?;
        Ok((EncapsulatedSecret(enc.to_vec()), ciphertext))
    }

    fn setup_sealer(
        &self,
        info: &[u8],
        pub_key: &HpkePublicKey,
    ) -> Result<(EncapsulatedSecret, Box<dyn HpkeSealer + 'static>), Error> {
        let pk_r = hpke_rs::HpkePublicKey::new(pub_key.0.clone());
        let (enc, context) = self
            .start()?
            .setup_sender(&pk_r, info, None, None, None)
            .map_err(other_err)?;
        Ok((
            EncapsulatedSecret(enc.to_vec()),
            Box::new(HpkeRsSender { context }),
        ))
    }

    fn open(
        &self,
        enc: &EncapsulatedSecret,
        info: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
        secret_key: &HpkePrivateKey,
    ) -> Result<Vec<u8>, Error> {
        let sk_r = hpke_rs::HpkePrivateKey::new(secret_key.secret_bytes().to_vec());
        self.start()?
            .open(
                enc.0.as_slice(),
                &sk_r,
                info,
                aad,
                ciphertext,
                None,
                None,
                None,
            )
            .map_err(other_err)
    }

    fn setup_opener(
        &self,
        enc: &EncapsulatedSecret,
        info: &[u8],
        secret_key: &HpkePrivateKey,
    ) -> Result<Box<dyn HpkeOpener + 'static>, Error> {
        let sk_r = hpke_rs::HpkePrivateKey::new(secret_key.secret_bytes().to_vec());
        Ok(Box::new(HpkeRsReceiver {
            context: self
                .start()?
                .setup_receiver(enc.0.as_slice(), &sk_r, info, None, None, None)
                .map_err(other_err)?,
        }))
    }

    fn generate_key_pair(&self) -> Result<(HpkePublicKey, HpkePrivateKey), Error> {
        let kem_algorithm = KemAlgorithm::try_from(u16::from(self.0.kem)).map_err(other_err)?;

        let mut prng = HpkeRustCrypto::try_prng().map_err(other_err)?;
        let (public_key, secret_key) =
            HpkeRustCrypto::kem_key_gen(kem_algorithm, &mut prng).map_err(other_err)?;

        Ok((HpkePublicKey(public_key), HpkePrivateKey::from(secret_key)))
    }

    fn suite(&self) -> HpkeSuite {
        self.0
    }
}

#[derive(Debug)]
struct HpkeRsSender {
    context: hpke_rs::Context<HpkeRustCrypto>,
}

impl HpkeSealer for HpkeRsSender {
    fn seal(&mut self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, Error> {
        self.context.seal(aad, plaintext).map_err(other_err)
    }
}

#[derive(Debug)]
struct HpkeRsReceiver {
    context: hpke_rs::Context<HpkeRustCrypto>,
}

impl HpkeOpener for HpkeRsReceiver {
    fn open(&mut self, aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, Error> {
        self.context.open(aad, ciphertext).map_err(other_err)
    }
}

#[cfg(feature = "std")]
fn other_err(err: impl std::error::Error + Send + Sync + 'static) -> Error {
    Error::Other(OtherError(alloc::sync::Arc::new(err)))
}

#[cfg(not(feature = "std"))]
fn other_err(_err: impl core::any::Any) -> Error {
    Error::Other(OtherError())
}

#[cfg(test)]
mod tests {
    use alloc::{format, vec};

    use super::*;

    /// Every combination of supported KEM, KDF and AEAD
    fn all_suites() -> Vec<HpkeRs> {
        let mut suites = Vec::new();
        for kem in Kem::ALL {
            for kdf in Kdf::ALL {
                for aead in Aead::ALL {
                    suites.push(HpkeRs::new(kem, kdf, aead));
                }
            }
        }
        suites
    }

    #[test]
    fn test_suite_ids() {
        let suite = HpkeRs::new(Kem::MlKem1024, Kdf::HkdfSha512, Aead::ChaCha20Poly1305).suite();
        assert_eq!(u16::from(suite.kem), 0x0042);
        assert_eq!(u16::from(suite.sym.kdf_id), 0x0003);
        assert_eq!(u16::from(suite.sym.aead_id), 0x0003);

        let suite = HpkeRs::new(Kem::MlKem768, Kdf::HkdfSha256, Aead::Aes128Gcm).suite();
        assert_eq!(u16::from(suite.kem), 0x0041);

        let suite = HpkeRs::new(Kem::XWing, Kdf::HkdfSha256, Aead::Aes128Gcm).suite();
        assert_eq!(u16::from(suite.kem), 0x647A);

        // Encapsulation keys are 1184 (ML-KEM-768), 1568 (ML-KEM-1024) and
        // 1216 (X-Wing: ML-KEM-768 || X25519) bytes
        for (kem, len) in [
            (Kem::MlKem768, 1184),
            (Kem::MlKem1024, 1568),
            (Kem::XWing, 1216),
        ] {
            let (pk, _sk) = HpkeRs::new(kem, Kdf::HkdfSha384, Aead::Aes256Gcm)
                .generate_key_pair()
                .unwrap();
            assert_eq!(pk.0.len(), len);
        }
    }

    #[test]
    fn smoke_test() {
        let suites = all_suites();
        assert_eq!(suites.len(), 54);
        for suite in &suites {
            _ = format!("{suite:?}"); // HpkeRs suites should be Debug.

            // We should be able to generate a random keypair.
            let (pk, sk) = suite.generate_key_pair().unwrap();

            // Info value corresponds to the first RFC 9180 base mode test vector.
            let info = &[
                0x4f, 0x64, 0x65, 0x20, 0x6f, 0x6e, 0x20, 0x61, 0x20, 0x47, 0x72, 0x65, 0x63, 0x69,
                0x61, 0x6e, 0x20, 0x55, 0x72, 0x6e,
            ][..];

            // We should be able to set up a sealer.
            let (enc, mut sealer) = suite.setup_sealer(info, &pk).unwrap();

            _ = format!("{sealer:?}"); // Sealer should be Debug.

            // Setting up a sealer with an invalid public key should fail.
            let bad_setup_res = suite.setup_sealer(info, &HpkePublicKey(vec![]));
            assert!(matches!(bad_setup_res.unwrap_err(), Error::Other(_)));

            // We should be able to seal some plaintext.
            let aad = &[0xC0, 0xFF, 0xEE];
            let pt = &[0xF0, 0x0D];
            let ct = sealer.seal(aad, pt).unwrap();

            // We should be able to set up an opener.
            let mut opener = suite.setup_opener(&enc, info, &sk).unwrap();
            _ = format!("{opener:?}"); // Opener should be Debug.

            // Setting up an opener with an invalid private key should fail.
            let bad_key_res = suite.setup_opener(&enc, info, &HpkePrivateKey::from(vec![]));
            assert!(matches!(bad_key_res.unwrap_err(), Error::Other(_)));

            // Opening the plaintext should work with the correct opener and aad.
            let pt_prime = opener.open(aad, &ct).unwrap();
            assert_eq!(pt_prime, pt);

            // Opening the plaintext with the correct opener and wrong aad should fail.
            let open_res = opener.open(&[0x0], &ct);
            assert!(matches!(open_res.unwrap_err(), Error::Other(_)));

            // Opening the plaintext with the wrong opener should fail.
            let mut sk_rm_prime = sk.secret_bytes().to_vec();
            sk_rm_prime[10] ^= 0xFF; // Corrupt a byte of the private key.
            let mut opener_two = suite
                .setup_opener(&enc, info, &HpkePrivateKey::from(sk_rm_prime))
                .unwrap();
            let open_res = opener_two.open(aad, &ct);
            assert!(matches!(open_res.unwrap_err(), Error::Other(_)));
        }
    }

    #[test]
    fn test_fips() {
        // None of the rust-crypto backed hpke-rs suites should be considered FIPS approved.
        assert!(all_suites().iter().all(|suite| !suite.fips()));
    }
}
