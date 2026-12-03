//! ML-DSA-87 (FIPS 204) signing and verification for TLS 1.3,
//! per draft-ietf-tls-mldsa (SignatureScheme 0x0906).
//!
//! TLS uses "pure" ML-DSA with an empty context string.

use alloc::{boxed::Box, format, string::ToString, sync::Arc, vec::Vec};

use ml_dsa::{KeyInit, Keypair, MlDsa87};
use pkcs8::DecodePrivateKey;
use rustls::pki_types::{
    AlgorithmIdentifier, InvalidSignature, PrivateKeyDer, SignatureVerificationAlgorithm,
    SubjectPublicKeyInfoDer, alg_id,
};
use rustls::sign::{Signer, SigningKey};
use rustls::{SignatureAlgorithm, SignatureScheme};

/// An ML-DSA-87 signing key (holds the 32-byte seed and the expanded key)
pub type MlDsa87SigningKey = ml_dsa::SigningKey<MlDsa87>;

/// An ML-DSA-87 verifying (public) key
pub type MlDsa87VerifyingKey = ml_dsa::VerifyingKey<MlDsa87>;

/// TLS uses an empty ML-DSA context string
const TLS_CONTEXT: &[u8] = b"";

/// Decode an ML-DSA-87 private key from PKCS#8 DER.
///
/// RFC 9881 allows three private key forms: `seed`, `expandedKey`, or `both`. We accept
/// `seed` (which we also write) and `both` (OpenSSL's default). For `both`, we check that
/// the expanded key really derives from the seed, as RFC 9881 requires. `expandedKey`
/// alone is rejected: it has no seed, and we always keep the seed.
pub(crate) fn decode_pkcs8(der: &[u8]) -> Result<MlDsa87SigningKey, crate::Error> {
    use pkcs8::der::asn1::OctetStringRef;
    use pkcs8::der::{Reader, SliceReader};

    // The seed form
    if let Ok(key) = MlDsa87SigningKey::from_pkcs8_der(der) {
        return Ok(key);
    }

    // The both form: SEQUENCE { seed OCTET STRING (SIZE (32)), expandedKey OCTET STRING }
    let info = pkcs8::PrivateKeyInfoRef::try_from(der)?;
    let mut reader = SliceReader::new(info.private_key.as_bytes())?;
    let (seed, expanded) = reader.sequence(|r| {
        let seed: &OctetStringRef = r.decode()?;
        let expanded: &OctetStringRef = r.decode()?;
        Ok::<_, pkcs8::der::Error>((seed.as_bytes(), expanded.as_bytes()))
    })?;
    reader.finish()?;

    let seed: &[u8; 32] = seed.try_into().map_err(|_| crate::Error::InvalidKey)?;
    let key = MlDsa87SigningKey::new(seed.into());
    // `to_expanded` is deprecated only to discourage storing keys in expanded form;
    // here it is just for the consistency check.
    #[allow(deprecated)]
    let derived = zeroize::Zeroizing::new(key.expanded_key().to_expanded());
    if derived.as_slice() != expanded {
        return Err(crate::Error::InvalidKey);
    }
    Ok(key)
}

/// A rustls [`SigningKey`] / [`Signer`] for ML-DSA-87
#[derive(Clone)]
pub struct MlDsa87Signer(Arc<MlDsa87SigningKey>);

impl core::fmt::Debug for MlDsa87Signer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MlDsa87Signer").finish_non_exhaustive()
    }
}

impl MlDsa87Signer {
    pub fn new(key: MlDsa87SigningKey) -> Self {
        Self(Arc::new(key))
    }
}

impl TryFrom<&PrivateKeyDer<'_>> for MlDsa87Signer {
    type Error = rustls::Error;

    fn try_from(value: &PrivateKeyDer<'_>) -> Result<Self, Self::Error> {
        match value {
            PrivateKeyDer::Pkcs8(der) => decode_pkcs8(der.secret_pkcs8_der())
                .map(Self::new)
                .map_err(|e| {
                    rustls::Error::General(format!("failed to decode ML-DSA-87 private key: {e}"))
                }),
            _ => Err(rustls::Error::General(
                "ML-DSA-87 private keys must be PKCS#8".to_string(),
            )),
        }
    }
}

impl SigningKey for MlDsa87Signer {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        if offered.contains(&SignatureScheme::ML_DSA_87) {
            Some(Box::new(self.clone()))
        } else {
            None
        }
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        Some(crate::VerifyingKey::MlDsa87(Box::new(self.0.verifying_key())).to_spki())
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        // rustls 0.23 has no SignatureAlgorithm variant for ML-DSA (this mirrors
        // its own aws-lc-rs ML-DSA signer)
        SignatureAlgorithm::Unknown(0)
    }
}

impl Signer for MlDsa87Signer {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        // Hedged (randomized) signing, the FIPS 204 default. A failing random number
        // generator is an error, not a panic.
        let sig = self
            .0
            .expanded_key()
            .sign_randomized(message, TLS_CONTEXT, &mut getrandom::SysRng)
            .map_err(|_| rustls::Error::General("ML-DSA-87 signing failed".to_string()))?;
        Ok(sig.encode().to_vec())
    }

    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ML_DSA_87
    }
}

/// A [`SignatureVerificationAlgorithm`] for ML-DSA-87
#[derive(Debug)]
pub struct MlDsa87Verifier;

impl SignatureVerificationAlgorithm for MlDsa87Verifier {
    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ML_DSA_87
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ML_DSA_87
    }

    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        let vk = MlDsa87VerifyingKey::new_from_slice(public_key).map_err(|_| InvalidSignature)?;
        let sig =
            ml_dsa::Signature::<MlDsa87>::try_from(signature).map_err(|_| InvalidSignature)?;
        if vk.verify_with_context(message, TLS_CONTEXT, &sig) {
            Ok(())
        } else {
            Err(InvalidSignature)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ml_dsa::KeyExport;

    #[test]
    fn sign_verify() {
        let crate::SigningKey::MlDsa87(sk) =
            crate::SigningKey::generate(crate::SignatureAlgorithm::MlDsa87).unwrap()
        else {
            unreachable!()
        };
        let signer = MlDsa87Signer::new((*sk).clone());
        let msg = b"hello post-quantum world";
        let sig = signer.sign(msg).unwrap();
        assert_eq!(sig.len(), 4627);
        let pk = sk.verifying_key().to_bytes().to_vec();
        assert_eq!(pk.len(), 2592);
        MlDsa87Verifier.verify_signature(&pk, msg, &sig).unwrap();
        assert!(
            MlDsa87Verifier
                .verify_signature(&pk, b"other", &sig)
                .is_err()
        );
        let mut bad = sig.clone();
        bad[100] ^= 1;
        assert!(MlDsa87Verifier.verify_signature(&pk, msg, &bad).is_err());
    }
}
