//! ECDSA signing and verification for TLS 1.3:
//!
//! * `ecdsa_secp384r1_sha384`: ECDSA on P-384 with SHA-384
//! * `ecdsa_secp521r1_sha512`: ECDSA on P-521 with SHA-512
//!
//! TLS carries ECDSA signatures DER-encoded, and public keys as uncompressed SEC1 points.

use alloc::{boxed::Box, format, sync::Arc, vec::Vec};

use rustls::pki_types::{
    AlgorithmIdentifier, InvalidSignature, SignatureVerificationAlgorithm, SubjectPublicKeyInfoDer,
    alg_id,
};
use rustls::sign::{Signer, SigningKey};
use rustls::{SignatureAlgorithm, SignatureScheme};

/// Whether `point` is an uncompressed SEC1 point (0x04 || X || Y) with coordinates of
/// `field_len` bytes. TLS allows no other form (RFC 8422 section 5.1.2).
pub(crate) fn is_uncompressed_point(point: &[u8], field_len: usize) -> bool {
    point.len() == 1 + 2 * field_len && point[0] == 0x04
}

macro_rules! ecdsa_scheme {
    (
        $curve:literal, $krate:ident, $variant:ident, $field_len:literal, $scheme:expr,
        $signer:ident, $verifier:ident, $key_alg_id:expr, $sig_alg_id:expr
    ) => {
        #[doc = concat!("A rustls [`SigningKey`] / [`Signer`] for ECDSA on ", $curve)]
        #[derive(Clone)]
        pub struct $signer(Arc<$krate::ecdsa::SigningKey>);

        impl core::fmt::Debug for $signer {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.debug_struct(stringify!($signer)).finish_non_exhaustive()
            }
        }

        impl $signer {
            pub fn new(key: $krate::ecdsa::SigningKey) -> Self {
                Self(Arc::new(key))
            }
        }

        impl SigningKey for $signer {
            fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
                if offered.contains(&$scheme) {
                    Some(Box::new(self.clone()))
                } else {
                    None
                }
            }

            fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
                Some(crate::VerifyingKey::$variant(*self.0.verifying_key()).to_spki())
            }

            fn algorithm(&self) -> SignatureAlgorithm {
                SignatureAlgorithm::ECDSA
            }
        }

        impl Signer for $signer {
            fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
                use $krate::ecdsa::signature::RandomizedSigner;
                // Hedged signing: RFC 6979 deterministic nonces with added randomness.
                // A failing random number generator is an error, not a panic.
                let sig: $krate::ecdsa::DerSignature = self
                    .0
                    .try_sign_with_rng(&mut getrandom::SysRng, message)
                    .map_err(|e| rustls::Error::General(format!("ECDSA signing failed: {e}")))?;
                Ok(sig.as_bytes().to_vec())
            }

            fn scheme(&self) -> SignatureScheme {
                $scheme
            }
        }

        #[doc = concat!("A [`SignatureVerificationAlgorithm`] for ECDSA on ", $curve)]
        #[derive(Debug)]
        pub struct $verifier;

        impl SignatureVerificationAlgorithm for $verifier {
            fn public_key_alg_id(&self) -> AlgorithmIdentifier {
                $key_alg_id
            }

            fn signature_alg_id(&self) -> AlgorithmIdentifier {
                $sig_alg_id
            }

            fn verify_signature(
                &self,
                public_key: &[u8],
                message: &[u8],
                signature: &[u8],
            ) -> Result<(), InvalidSignature> {
                use $krate::ecdsa::signature::Verifier;
                if !is_uncompressed_point(public_key, $field_len) {
                    return Err(InvalidSignature);
                }
                let vk = $krate::ecdsa::VerifyingKey::from_sec1_bytes(public_key)
                    .map_err(|_| InvalidSignature)?;
                let sig =
                    $krate::ecdsa::Signature::from_der(signature).map_err(|_| InvalidSignature)?;
                vk.verify(message, &sig).map_err(|_| InvalidSignature)
            }
        }
    };
}

ecdsa_scheme!(
    "P-384 with SHA-384",
    p384,
    EcdsaP384,
    48,
    SignatureScheme::ECDSA_NISTP384_SHA384,
    EcdsaP384Signer,
    EcdsaP384Verifier,
    alg_id::ECDSA_P384,
    alg_id::ECDSA_SHA384
);

ecdsa_scheme!(
    "P-521 with SHA-512",
    p521,
    EcdsaP521,
    66,
    SignatureScheme::ECDSA_NISTP521_SHA512,
    EcdsaP521Signer,
    EcdsaP521Verifier,
    alg_id::ECDSA_P521,
    alg_id::ECDSA_SHA512
);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SignatureAlgorithm as Alg;

    fn sign_verify(alg: Alg, verifier: &dyn SignatureVerificationAlgorithm) {
        let key = crate::SigningKey::generate(alg).unwrap();
        let signer = key
            .signer()
            .choose_scheme(&[alg.scheme()])
            .expect("scheme offered");
        let msg = b"hello world";
        let sig = signer.sign(msg).unwrap();
        // DER: SEQUENCE { INTEGER r, INTEGER s }
        assert_eq!(sig[0], 0x30);

        // rustls passes the SEC1 point from the SubjectPublicKeyInfo
        let point = key.verifying_key().to_bytes();
        verifier.verify_signature(&point, msg, &sig).unwrap();
        assert!(verifier.verify_signature(&point, b"other", &sig).is_err());
        let mut bad = sig.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert!(verifier.verify_signature(&point, msg, &bad).is_err());

        // Hedged signing: two signatures of the same message differ
        assert_ne!(signer.sign(msg).unwrap(), sig);

        // The same key as a compressed point is refused: by the verifier...
        let field_len = (point.len() - 1) / 2;
        let mut compressed = vec![0x02 | (point[point.len() - 1] & 1)];
        compressed.extend_from_slice(&point[1..1 + field_len]);
        assert!(verifier.verify_signature(&compressed, msg, &sig).is_err());

        // ...and as a SubjectPublicKeyInfo
        let bad = rustls::sign::public_key_to_spki(&verifier.public_key_alg_id(), &compressed);
        let spki = key.verifying_key().to_spki();
        assert!(matches!(
            crate::VerifyingKey::from_spki(&bad),
            Err(crate::Error::InvalidKey)
        ));
        assert!(crate::VerifyingKey::from_spki(&spki).is_ok());
    }

    #[test]
    fn p384_sign_verify() {
        sign_verify(Alg::EcdsaP384Sha384, &EcdsaP384Verifier);
    }

    #[test]
    fn p521_sign_verify() {
        sign_verify(Alg::EcdsaP521Sha512, &EcdsaP521Verifier);
    }
}
