//! ML-DSA (FIPS 204) signing and verification for TLS 1.3, per draft-ietf-tls-mldsa:
//!
//! * ML-DSA-44 (SignatureScheme 0x0904; NIST security category 2)
//! * ML-DSA-65 (SignatureScheme 0x0905; NIST security category 3)
//! * ML-DSA-87 (SignatureScheme 0x0906; NIST security category 5)
//!
//! TLS uses "pure" ML-DSA with an empty context string.

use alloc::{boxed::Box, format, string::ToString, sync::Arc, vec::Vec};

use ml_dsa::{KeyInit, Keypair};
use pkcs8::DecodePrivateKey;
use rustls::pki_types::{
    AlgorithmIdentifier, InvalidSignature, PrivateKeyDer, SignatureVerificationAlgorithm,
    SubjectPublicKeyInfoDer, alg_id,
};
use rustls::sign::{Signer, SigningKey};
use rustls::{SignatureAlgorithm, SignatureScheme};

/// TLS uses an empty ML-DSA context string
const TLS_CONTEXT: &[u8] = b"";

/// The DER tag of RFC 9881's `expandedKey` private key form (an OCTET STRING). The `seed`
/// form is tagged [0] and the `both` form is a SEQUENCE.
const EXPANDED_KEY_TAG: u8 = 0x04;

macro_rules! ml_dsa_scheme {
    (
        $name:literal, $params:ident, $variant:ident, $scheme:expr, $alg_id:expr,
        $signing_key:ident, $verifying_key:ident, $decode_pkcs8:ident,
        $signer:ident, $verifier:ident
    ) => {
        #[doc = concat!("An ", $name, " signing key (holds the 32-byte seed and the expanded key)")]
        pub type $signing_key = ml_dsa::SigningKey<ml_dsa::$params>;

        #[doc = concat!("An ", $name, " verifying (public) key")]
        pub type $verifying_key = ml_dsa::VerifyingKey<ml_dsa::$params>;

        #[doc = concat!("Decode an ", $name, " private key from PKCS#8 DER.")]
        ///
        /// RFC 9881 allows three private key forms: `seed`, `expandedKey`, or `both`. We
        /// accept `seed` (which we also write) and `both` (OpenSSL's default). For `both`,
        /// we check that the expanded key really derives from the seed, as RFC 9881
        /// requires. `expandedKey` alone is rejected with
        /// [`crate::Error::MlDsaExpandedKeyOnly`]: it has no seed, and we always keep the
        /// seed.
        pub(crate) fn $decode_pkcs8(der: &[u8]) -> Result<$signing_key, crate::Error> {
            use pkcs8::der::asn1::OctetStringRef;
            use pkcs8::der::{Reader, SliceReader};

            // The seed form
            if let Ok(key) = $signing_key::from_pkcs8_der(der) {
                return Ok(key);
            }

            // The both form:
            // SEQUENCE { seed OCTET STRING (SIZE (32)), expandedKey OCTET STRING }
            let info = pkcs8::PrivateKeyInfoRef::try_from(der)?;
            // The expandedKey form is a bare OCTET STRING: say what is wrong with it,
            // rather than fail to parse it as the SEQUENCE of the both form
            if info.private_key.as_bytes().first() == Some(&EXPANDED_KEY_TAG) {
                return Err(crate::Error::MlDsaExpandedKeyOnly);
            }
            let mut reader = SliceReader::new(info.private_key.as_bytes())?;
            let (seed, expanded) = reader.sequence(|r| {
                let seed: &OctetStringRef = r.decode()?;
                let expanded: &OctetStringRef = r.decode()?;
                Ok::<_, pkcs8::der::Error>((seed.as_bytes(), expanded.as_bytes()))
            })?;
            reader.finish()?;

            let seed: &[u8; 32] = seed.try_into().map_err(|_| crate::Error::InvalidKey)?;
            let key = $signing_key::new(seed.into());
            // `to_expanded` is deprecated only to discourage storing keys in expanded form;
            // here it is just for the consistency check.
            #[allow(deprecated)]
            let derived = zeroize::Zeroizing::new(key.expanded_key().to_expanded());
            if derived.as_slice() != expanded {
                return Err(crate::Error::InvalidKey);
            }
            Ok(key)
        }

        #[doc = concat!("A rustls [`SigningKey`] / [`Signer`] for ", $name)]
        #[derive(Clone)]
        pub struct $signer(Arc<$signing_key>);

        impl core::fmt::Debug for $signer {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.debug_struct(stringify!($signer)).finish_non_exhaustive()
            }
        }

        impl $signer {
            pub fn new(key: $signing_key) -> Self {
                Self(Arc::new(key))
            }
        }

        impl TryFrom<&PrivateKeyDer<'_>> for $signer {
            type Error = rustls::Error;

            fn try_from(value: &PrivateKeyDer<'_>) -> Result<Self, Self::Error> {
                match value {
                    PrivateKeyDer::Pkcs8(der) => $decode_pkcs8(der.secret_pkcs8_der())
                        .map(Self::new)
                        .map_err(|e| {
                            rustls::Error::General(format!(
                                concat!("failed to decode ", $name, " private key: {}"),
                                e
                            ))
                        }),
                    _ => Err(rustls::Error::General(
                        concat!($name, " private keys must be PKCS#8").to_string(),
                    )),
                }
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
                Some(crate::VerifyingKey::$variant(Box::new(self.0.verifying_key())).to_spki())
            }

            fn algorithm(&self) -> SignatureAlgorithm {
                // rustls 0.23 has no SignatureAlgorithm variant for ML-DSA (this mirrors
                // its own aws-lc-rs ML-DSA signer)
                SignatureAlgorithm::Unknown(0)
            }
        }

        impl Signer for $signer {
            fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
                // Hedged (randomized) signing, the FIPS 204 default. A failing random
                // number generator is an error, not a panic.
                let sig = self
                    .0
                    .expanded_key()
                    .sign_randomized(message, TLS_CONTEXT, &mut getrandom::SysRng)
                    .map_err(|_| {
                        rustls::Error::General(concat!($name, " signing failed").to_string())
                    })?;
                Ok(sig.encode().to_vec())
            }

            fn scheme(&self) -> SignatureScheme {
                $scheme
            }
        }

        #[doc = concat!("A [`SignatureVerificationAlgorithm`] for ", $name)]
        #[derive(Debug)]
        pub struct $verifier;

        impl SignatureVerificationAlgorithm for $verifier {
            fn public_key_alg_id(&self) -> AlgorithmIdentifier {
                $alg_id
            }

            fn signature_alg_id(&self) -> AlgorithmIdentifier {
                $alg_id
            }

            fn verify_signature(
                &self,
                public_key: &[u8],
                message: &[u8],
                signature: &[u8],
            ) -> Result<(), InvalidSignature> {
                let vk =
                    $verifying_key::new_from_slice(public_key).map_err(|_| InvalidSignature)?;
                let sig = ml_dsa::Signature::<ml_dsa::$params>::try_from(signature)
                    .map_err(|_| InvalidSignature)?;
                if vk.verify_with_context(message, TLS_CONTEXT, &sig) {
                    Ok(())
                } else {
                    Err(InvalidSignature)
                }
            }
        }
    };
}

ml_dsa_scheme!(
    "ML-DSA-44",
    MlDsa44,
    MlDsa44,
    SignatureScheme::ML_DSA_44,
    alg_id::ML_DSA_44,
    MlDsa44SigningKey,
    MlDsa44VerifyingKey,
    decode_pkcs8_44,
    MlDsa44Signer,
    MlDsa44Verifier
);

ml_dsa_scheme!(
    "ML-DSA-65",
    MlDsa65,
    MlDsa65,
    SignatureScheme::ML_DSA_65,
    alg_id::ML_DSA_65,
    MlDsa65SigningKey,
    MlDsa65VerifyingKey,
    decode_pkcs8_65,
    MlDsa65Signer,
    MlDsa65Verifier
);

ml_dsa_scheme!(
    "ML-DSA-87",
    MlDsa87,
    MlDsa87,
    SignatureScheme::ML_DSA_87,
    alg_id::ML_DSA_87,
    MlDsa87SigningKey,
    MlDsa87VerifyingKey,
    decode_pkcs8_87,
    MlDsa87Signer,
    MlDsa87Verifier
);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SignatureAlgorithm as Alg;

    /// A DER element: tag, length, content
    fn der(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = alloc::vec![tag];
        match content.len() {
            n @ 0..=0x7F => out.push(n as u8),
            n @ 0x80..=0xFF => out.extend([0x81, n as u8]),
            n => out.extend([0x82, (n >> 8) as u8, n as u8]),
        }
        out.extend_from_slice(content);
        out
    }

    #[test]
    fn expanded_key_only_is_explained() {
        // Rebuild each key's PKCS#8 with RFC 9881's expandedKey form in place of the seed
        macro_rules! check {
            ($variant:ident, $alg:expr) => {{
                let key = crate::SigningKey::generate($alg).unwrap();
                let crate::SigningKey::$variant(sk) = &key else {
                    unreachable!()
                };
                #[allow(deprecated)]
                let expanded = sk.expanded_key().to_expanded();
                let pkcs8 = key.to_pkcs8_der().unwrap();
                let info = pkcs8::PrivateKeyInfoRef::try_from(pkcs8.secret_der()).unwrap();
                let oid = der(0x06, info.algorithm.oid.as_bytes());
                let mut body = der(0x02, &[0]); // version
                body.extend(der(0x30, &oid)); // algorithm
                body.extend(der(0x04, &der(EXPANDED_KEY_TAG, &expanded))); // privateKey
                let expanded_only = der(0x30, &body);

                let err = crate::SigningKey::from_pkcs8_der(&expanded_only).unwrap_err();
                assert!(matches!(err, crate::Error::MlDsaExpandedKeyOnly), "{err:?}");
                assert!(alloc::format!("{err}").contains("seed"), "{err}");

                // Loading it through the rustls `KeyProvider` explains it too
                use rustls::crypto::KeyProvider;
                let der = PrivateKeyDer::Pkcs8(expanded_only.into());
                let err = crate::Provider.load_private_key(der).unwrap_err();
                assert!(alloc::format!("{err}").contains("seed"), "{err}");
            }};
        }
        check!(MlDsa44, Alg::MlDsa44);
        check!(MlDsa65, Alg::MlDsa65);
        check!(MlDsa87, Alg::MlDsa87);
    }

    #[test]
    fn sign_verify() {
        // (algorithm, verifier, public key length, signature length), per FIPS 204
        let cases: [(Alg, &dyn SignatureVerificationAlgorithm, usize, usize); 3] = [
            (Alg::MlDsa44, &MlDsa44Verifier, 1312, 2420),
            (Alg::MlDsa65, &MlDsa65Verifier, 1952, 3309),
            (Alg::MlDsa87, &MlDsa87Verifier, 2592, 4627),
        ];
        for (alg, verifier, pk_len, sig_len) in cases {
            let key = crate::SigningKey::generate(alg).unwrap();
            let signer = key
                .signer()
                .choose_scheme(&[alg.scheme()])
                .expect("scheme offered");
            let msg = b"hello post-quantum world";
            let sig = signer.sign(msg).unwrap();
            assert_eq!(sig.len(), sig_len);
            let pk = key.verifying_key().to_bytes();
            assert_eq!(pk.len(), pk_len);
            verifier.verify_signature(&pk, msg, &sig).unwrap();
            assert!(verifier.verify_signature(&pk, b"other", &sig).is_err());
            let mut bad = sig.clone();
            bad[100] ^= 1;
            assert!(verifier.verify_signature(&pk, msg, &bad).is_err());

            // Hedged signing: two signatures of the same message differ
            assert_ne!(signer.sign(msg).unwrap(), sig);

            // A signer does not offer another parameter set's scheme, and another
            // parameter set's verifier does not accept its key or signature
            for (other, other_verifier, _, _) in cases {
                if other != alg {
                    assert!(key.signer().choose_scheme(&[other.scheme()]).is_none());
                    assert!(other_verifier.verify_signature(&pk, msg, &sig).is_err());
                }
            }
        }
    }
}
