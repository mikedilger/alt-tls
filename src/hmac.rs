use crate::hash::Algorithm as HashAlgorithm;
use alloc::boxed::Box;
use hmac::{Hmac, KeyInit, Mac};
use rustls::crypto as rc;
use sha2::Digest;
use zeroize::{Zeroize, Zeroizing};

pub(crate) struct AltHmac(pub(crate) HashAlgorithm);

impl rc::hmac::Hmac for AltHmac {
    fn with_key(&self, key: &[u8]) -> Box<dyn rc::hmac::Key> {
        match self.0 {
            crate::hash::Algorithm::Blake3 => {
                if key.len() > 32 {
                    // If the key is longer than 32 bytes, hash it first and use the hash as
                    // the key
                    let hash = Zeroizing::new(blake3::Hasher::new().update(key).finalize());
                    Box::new(AltHmacKey::Blake3(Box::new(blake3::Hasher::new_keyed(
                        hash.as_bytes(),
                    ))))
                } else {
                    // Otherwise use the key (zero-padded if less than 32 bytes)
                    let mut nkey = Zeroizing::new([0u8; 32]);
                    nkey[..key.len()].copy_from_slice(key);
                    Box::new(AltHmacKey::Blake3(Box::new(blake3::Hasher::new_keyed(
                        &nkey,
                    ))))
                }
            }
            crate::hash::Algorithm::Sha256 => Box::new(AltHmacKey::Sha256(
                Hmac::<sha2::Sha256>::new_from_slice(key).unwrap(),
            )),
            crate::hash::Algorithm::Sha384 => Box::new(AltHmacKey::Sha384(
                Hmac::<sha2::Sha384>::new_from_slice(key).unwrap(),
            )),
            crate::hash::Algorithm::Sha512 => Box::new(AltHmacKey::Sha512(
                Hmac::<sha2::Sha512>::new_from_slice(key).unwrap(),
            )),
        }
    }

    fn hash_output_len(&self) -> usize {
        match self.0 {
            crate::hash::Algorithm::Blake3 => 32,
            crate::hash::Algorithm::Sha256 => sha2::Sha256::output_size(),
            crate::hash::Algorithm::Sha384 => sha2::Sha384::output_size(),
            crate::hash::Algorithm::Sha512 => sha2::Sha512::output_size(),
        }
    }
}

pub(crate) enum AltHmacKey {
    Blake3(Box<blake3::Hasher>),
    Sha256(hmac::Hmac<sha2::Sha256>),
    Sha384(hmac::Hmac<sha2::Sha384>),
    Sha512(hmac::Hmac<sha2::Sha512>),
}

// The `hmac` crate wipes its keys on drop (its `zeroize` feature); BLAKE3's keyed hasher
// does not, so do it here
impl Drop for AltHmacKey {
    fn drop(&mut self) {
        if let AltHmacKey::Blake3(hasher) = self {
            hasher.zeroize();
        }
    }
}

impl rc::hmac::Key for AltHmacKey {
    fn sign_concat(&self, first: &[u8], middle: &[&[u8]], last: &[u8]) -> rc::hmac::Tag {
        match &self {
            AltHmacKey::Blake3(hasher) => {
                // The clone holds the key, and the tag may itself be a secret (HKDF)
                let mut ctx = Zeroizing::new((**hasher).clone());
                ctx.update(first);
                for m in middle {
                    ctx.update(m);
                }
                ctx.update(last);
                let tag = Zeroizing::new(ctx.finalize());
                rc::hmac::Tag::new(&tag.as_bytes()[..])
            }
            AltHmacKey::Sha256(hmac) => {
                let mut ctx = hmac.clone();
                ctx.update(first);
                for m in middle {
                    ctx.update(m);
                }
                ctx.update(last);
                rc::hmac::Tag::new(&Zeroizing::new(ctx.finalize().into_bytes())[..])
            }
            AltHmacKey::Sha384(hmac) => {
                let mut ctx = hmac.clone();
                ctx.update(first);
                for m in middle {
                    ctx.update(m);
                }
                ctx.update(last);
                rc::hmac::Tag::new(&Zeroizing::new(ctx.finalize().into_bytes())[..])
            }
            AltHmacKey::Sha512(hmac) => {
                let mut ctx = hmac.clone();
                ctx.update(first);
                for m in middle {
                    ctx.update(m);
                }
                ctx.update(last);
                rc::hmac::Tag::new(&Zeroizing::new(ctx.finalize().into_bytes())[..])
            }
        }
    }

    fn tag_len(&self) -> usize {
        match self {
            AltHmacKey::Blake3(_) => 32,
            AltHmacKey::Sha256(_) => sha2::Sha256::output_size(),
            AltHmacKey::Sha384(_) => sha2::Sha384::output_size(),
            AltHmacKey::Sha512(_) => sha2::Sha512::output_size(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::crypto::hash::Hash;
    use rustls::crypto::hmac::Hmac as _;

    // FIPS 180-4 example: SHA-512("abc")
    const SHA512_ABC: &str = "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
                              2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f";

    // RFC 4231 test case 2: HMAC-SHA-512(key = "Jefe", "what do ya want for nothing?")
    const HMAC_SHA512_JEFE: &str = "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea250554\
                                    9758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737";

    #[test]
    fn sha512_known_answer() {
        let alg = HashAlgorithm::Sha512;
        assert_eq!(alg.output_len(), 64);
        assert_eq!(hex::encode(alg.hash(b"abc").as_ref()), SHA512_ABC);

        // Incremental, including a fork part way through
        let mut ctx = alg.start();
        ctx.update(b"a");
        let fork = ctx.fork();
        ctx.update(b"bc");
        assert_eq!(hex::encode(ctx.finish().as_ref()), SHA512_ABC);
        let mut fork = fork;
        fork.update(b"bc");
        assert_eq!(hex::encode(fork.fork_finish().as_ref()), SHA512_ABC);
    }

    #[test]
    fn hmac_sha512_known_answer() {
        let key = AltHmac(HashAlgorithm::Sha512).with_key(b"Jefe");
        assert_eq!(key.tag_len(), 64);
        let tag = key.sign_concat(b"what do ", &[b"ya want ", b"for "], b"nothing?");
        assert_eq!(hex::encode(tag.as_ref()), HMAC_SHA512_JEFE);
    }
}
