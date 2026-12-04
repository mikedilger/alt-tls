//! Key exchange groups for TLS 1.3
//!
//! * [`MLKEM1024`], [`MLKEM768`]: pure ML-KEM (FIPS 203), per draft-ietf-tls-mlkem
//! * [`SECP384R1MLKEM1024`]: hybrid P-384 ECDHE + ML-KEM-1024, per draft-ietf-tls-ecdhe-mlkem
//! * [`SECP256R1MLKEM768`]: hybrid P-256 ECDHE + ML-KEM-768, per draft-ietf-tls-ecdhe-mlkem
//! * [`X25519MLKEM768`]: hybrid ML-KEM-768 + X25519, per draft-ietf-tls-ecdhe-mlkem
//! * [`SECP521R1`], [`SECP384R1`], [`SECP256R1`]: classical NIST curve ECDHE (not
//!   post-quantum)
//! * [`X25519`]: classical X25519 ECDHE (not post-quantum)
//!
//! ML-KEM is a KEM rather than a Diffie-Hellman function, so the client sends an
//! encapsulation key and the server replies with a ciphertext. rustls supports this
//! through [`SupportedKxGroup::start_and_complete`] on the server side.

use alloc::boxed::Box;
use alloc::vec::Vec;

use crypto_common::Generate;
use ml_kem::kem::{Decapsulate, KeyExport, TryKeyInit};
use rustls::crypto::{ActiveKeyExchange, CompletedKeyExchange, SharedSecret, SupportedKxGroup};
use rustls::ffdhe_groups::FfdheGroup;
use rustls::{Error, NamedGroup, PeerMisbehaved, ProtocolVersion};
use zeroize::Zeroizing;

/// IANA codepoint for SecP384r1MLKEM1024 (draft-ietf-tls-ecdhe-mlkem).
/// rustls 0.23 does not name this group, so we use `NamedGroup::Unknown`.
pub const SECP384R1MLKEM1024_CODEPOINT: u16 = 0x11ED;

const MLKEM768_ENCAP_KEY_LEN: usize = 1184;
const MLKEM768_CIPHERTEXT_LEN: usize = 1088;
const MLKEM1024_ENCAP_KEY_LEN: usize = 1568;
const MLKEM1024_CIPHERTEXT_LEN: usize = 1568;
// Uncompressed points: 0x04 || X || Y
const SECP256R1_POINT_LEN: usize = 65;
const SECP384R1_POINT_LEN: usize = 97;
const SECP521R1_POINT_LEN: usize = 133;

const INVALID_KEY_SHARE: Error = Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare);

pub use crate::x25519::X25519;

/// Key exchange groups offered by default, most preferred first: post-quantum first,
/// then classical groups strongest first.
///
/// At each ML-KEM strength the hybrids come before pure ML-KEM: a hybrid is secure if
/// either of its halves is, so it is at least as strong as ML-KEM alone.
pub static ALL_KX_GROUPS: &[&dyn SupportedKxGroup] = &[
    SECP384R1MLKEM1024,
    MLKEM1024,
    X25519MLKEM768,
    SECP256R1MLKEM768,
    MLKEM768,
    SECP521R1,
    SECP384R1,
    X25519,
    SECP256R1,
];

/// Pure ML-KEM-768 (NIST security category 3).
pub static MLKEM768: &dyn SupportedKxGroup = &MlKem768Group;

/// Pure ML-KEM-1024 (NIST security category 5; CNSA 2.0).
pub static MLKEM1024: &dyn SupportedKxGroup = &MlKem1024Group;

/// Hybrid SecP384r1MLKEM1024: P-384 ECDHE combined with ML-KEM-1024.
///
/// Per draft-ietf-tls-ecdhe-mlkem the classical (ECDHE) component comes first in both
/// the key shares and the concatenated shared secret.
pub static SECP384R1MLKEM1024: &dyn SupportedKxGroup = &Secp384r1MlKem1024Group;

/// Hybrid X25519MLKEM768: ML-KEM-768 combined with X25519.
///
/// Unlike the other hybrids, draft-ietf-tls-ecdhe-mlkem puts the ML-KEM component first in
/// both the key shares and the concatenated shared secret. This is the most widely deployed
/// post-quantum group.
pub static X25519MLKEM768: &dyn SupportedKxGroup = &X25519MlKem768Group;

/// Hybrid SecP256r1MLKEM768: P-256 ECDHE combined with ML-KEM-768.
///
/// Per draft-ietf-tls-ecdhe-mlkem the classical (ECDHE) component comes first in both
/// the key shares and the concatenated shared secret.
pub static SECP256R1MLKEM768: &dyn SupportedKxGroup = &Secp256r1MlKem768Group;

/// Classical P-256 ECDHE (secp256r1; not post-quantum).
pub static SECP256R1: &dyn SupportedKxGroup = &EcdhGroup::<P256>(core::marker::PhantomData);

/// Classical P-384 ECDHE (secp384r1; not post-quantum).
pub static SECP384R1: &dyn SupportedKxGroup = &EcdhGroup::<P384>(core::marker::PhantomData);

/// Classical P-521 ECDHE (secp521r1; not post-quantum).
pub static SECP521R1: &dyn SupportedKxGroup = &EcdhGroup::<P521>(core::marker::PhantomData);

/// 32 bytes from the operating system, or an error (never a panic) if it has none to give
fn random_32() -> Result<Zeroizing<[u8; 32]>, Error> {
    let mut bytes = Zeroizing::new([0u8; 32]);
    crate::fill_random(&mut *bytes).map_err(|_| Error::FailedToGetRandomBytes)?;
    Ok(bytes)
}

// ---------------------------------------------------------------------------
// ML-KEM-768 and ML-KEM-1024 (ML-KEM-1024 is also the post-quantum half of the hybrid)
// ---------------------------------------------------------------------------

macro_rules! ml_kem_group {
    (
        $group:ident, $active:ident, $kem:ident, $module:ident, $name:expr,
        $encap_key_len:expr, $ciphertext_len:expr
    ) => {
        #[derive(Debug)]
        struct $group;

        impl $group {
            /// Server side: encapsulate to the client's encapsulation key.
            /// Returns (ciphertext, shared secret).
            fn encapsulate(client_share: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), Error> {
                if client_share.len() != $encap_key_len {
                    return Err(INVALID_KEY_SHARE);
                }
                // TryKeyInit performs the FIPS 203 encapsulation key modulus check
                let ek = ml_kem::$module::EncapsulationKey::new_from_slice(client_share)
                    .map_err(|_| INVALID_KEY_SHARE)?;
                // This is `encapsulate_with_rng`, except that a failing random number
                // generator is an error rather than a panic: `m` is 32 fresh random bytes,
                // used once
                let m = random_32()?;
                let (ct, ss) = ek.encapsulate_deterministic((&*m).into());
                let ss = Zeroizing::new(ss);
                Ok((ct.to_vec(), Zeroizing::new(ss.to_vec())))
            }

            fn generate() -> Result<$active, Error> {
                let dk = <ml_kem::$module::DecapsulationKey as Generate>::try_generate_from_rng(
                    &mut getrandom::SysRng,
                )
                .map_err(|_| Error::FailedToGetRandomBytes)?;
                Ok($active {
                    pub_key: dk.encapsulation_key().to_bytes().to_vec(),
                    dk,
                })
            }
        }

        impl SupportedKxGroup for $group {
            fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
                Ok(Box::new(Self::generate()?))
            }

            fn start_and_complete(
                &self,
                client_share: &[u8],
            ) -> Result<CompletedKeyExchange, Error> {
                let (ct, ss) = Self::encapsulate(client_share)?;
                Ok(CompletedKeyExchange {
                    group: self.name(),
                    pub_key: ct,
                    secret: SharedSecret::from(&ss[..]),
                })
            }

            fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
                None
            }

            fn name(&self) -> NamedGroup {
                $name
            }

            fn usable_for_version(&self, version: ProtocolVersion) -> bool {
                version == ProtocolVersion::TLSv1_3
            }
        }

        struct $active {
            dk: ml_kem::$module::DecapsulationKey,
            pub_key: Vec<u8>,
        }

        impl $active {
            fn decapsulate(&self, ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
                if ciphertext.len() != $ciphertext_len {
                    return Err(INVALID_KEY_SHARE);
                }
                let ss = Zeroizing::new(
                    self.dk
                        .decapsulate_slice(ciphertext)
                        .map_err(|_| INVALID_KEY_SHARE)?,
                );
                Ok(Zeroizing::new(ss.to_vec()))
            }
        }

        impl ActiveKeyExchange for $active {
            fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
                Ok(SharedSecret::from(&self.decapsulate(peer_pub_key)?[..]))
            }

            fn pub_key(&self) -> &[u8] {
                &self.pub_key
            }

            fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
                None
            }

            fn group(&self) -> NamedGroup {
                $name
            }
        }
    };
}

ml_kem_group!(
    MlKem768Group,
    ActiveMlKem768,
    MlKem768,
    ml_kem_768,
    NamedGroup::MLKEM768,
    MLKEM768_ENCAP_KEY_LEN,
    MLKEM768_CIPHERTEXT_LEN
);

ml_kem_group!(
    MlKem1024Group,
    ActiveMlKem1024,
    MlKem1024,
    ml_kem_1024,
    NamedGroup::MLKEM1024,
    MLKEM1024_ENCAP_KEY_LEN,
    MLKEM1024_CIPHERTEXT_LEN
);

// ---------------------------------------------------------------------------
// NIST curve ECDHE: P-256, P-384 and P-521 (P-256 and P-384 are also the classical halves
// of hybrids)
// ---------------------------------------------------------------------------

/// An ephemeral ECDHE key pair on a NIST curve
trait EcdhCurve: Sized + Send + Sync + 'static {
    const GROUP: NamedGroup;
    /// Uncompressed SEC1 point length: 0x04 || X || Y
    const POINT_LEN: usize;

    fn start() -> Result<Self, Error>;
    fn pub_key(&self) -> &[u8];
    /// The shared secret: the x-coordinate of the shared point (RFC 8446 section 7.4.2)
    fn complete(&self, peer: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error>;
}

macro_rules! ecdh_curve {
    ($name:ident, $krate:ident, $group:expr, $point_len:expr) => {
        struct $name {
            secret: $krate::ecdh::EphemeralSecret,
            pub_key: Vec<u8>,
        }

        impl EcdhCurve for $name {
            const GROUP: NamedGroup = $group;
            const POINT_LEN: usize = $point_len;

            fn start() -> Result<Self, Error> {
                use $krate::elliptic_curve::Generate;
                let secret =
                    $krate::ecdh::EphemeralSecret::try_generate_from_rng(&mut getrandom::SysRng)
                        .map_err(|_| Error::FailedToGetRandomBytes)?;
                let pub_key = secret.public_key().to_sec1_bytes().to_vec();
                debug_assert_eq!(pub_key.len(), Self::POINT_LEN);
                Ok($name { secret, pub_key })
            }

            fn pub_key(&self) -> &[u8] {
                &self.pub_key
            }

            fn complete(&self, peer: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
                // TLS 1.3 requires the uncompressed point form (RFC 8446 section 4.2.8.2)
                if peer.len() != Self::POINT_LEN || peer[0] != 0x04 {
                    return Err(INVALID_KEY_SHARE);
                }
                // from_sec1_bytes rejects points not on the curve and the identity
                let peer =
                    $krate::PublicKey::from_sec1_bytes(peer).map_err(|_| INVALID_KEY_SHARE)?;
                let shared = self.secret.diffie_hellman(&peer);
                Ok(Zeroizing::new(shared.raw_secret_bytes().to_vec()))
            }
        }
    };
}

ecdh_curve!(P256, p256, NamedGroup::secp256r1, SECP256R1_POINT_LEN);
ecdh_curve!(P384, p384, NamedGroup::secp384r1, SECP384R1_POINT_LEN);
ecdh_curve!(P521, p521, NamedGroup::secp521r1, SECP521R1_POINT_LEN);

/// A key exchange group for plain ECDHE on curve `C`
struct EcdhGroup<C>(core::marker::PhantomData<C>);

impl<C> core::fmt::Debug for EcdhGroup<C> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EcdhGroup").finish_non_exhaustive()
    }
}

impl<C: EcdhCurve> SupportedKxGroup for EcdhGroup<C> {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        Ok(Box::new(ActiveEcdh(C::start()?)))
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        C::GROUP
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

struct ActiveEcdh<C>(C);

impl<C: EcdhCurve> ActiveKeyExchange for ActiveEcdh<C> {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        Ok(SharedSecret::from(&self.0.complete(peer_pub_key)?[..]))
    }

    fn pub_key(&self) -> &[u8] {
        self.0.pub_key()
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> NamedGroup {
        C::GROUP
    }
}

// ---------------------------------------------------------------------------
// SecP256r1MLKEM768 and SecP384r1MLKEM1024 hybrids: ECDHE first, then ML-KEM
// ---------------------------------------------------------------------------

macro_rules! ecdh_mlkem_hybrid {
    (
        $group:ident, $active:ident, $name:expr,
        $curve:ident, $point_len:expr,
        $mlkem_group:ident, $active_mlkem:ident, $encap_key_len:expr, $ciphertext_len:expr
    ) => {
        #[derive(Debug)]
        struct $group;

        impl SupportedKxGroup for $group {
            fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
                let ecdh = $curve::start()?;
                let mlkem = $mlkem_group::generate()?;
                let mut pub_key = Vec::with_capacity($point_len + $encap_key_len);
                pub_key.extend_from_slice(&ecdh.pub_key);
                pub_key.extend_from_slice(&mlkem.pub_key);
                Ok(Box::new($active {
                    ecdh,
                    mlkem,
                    pub_key,
                }))
            }

            fn start_and_complete(
                &self,
                client_share: &[u8],
            ) -> Result<CompletedKeyExchange, Error> {
                if client_share.len() != $point_len + $encap_key_len {
                    return Err(INVALID_KEY_SHARE);
                }
                let (client_ecdh, client_mlkem) = client_share.split_at($point_len);

                let ecdh = $curve::start()?;
                let ecdh_ss = ecdh.complete(client_ecdh)?;
                let (ct, mlkem_ss) = $mlkem_group::encapsulate(client_mlkem)?;

                let mut pub_key = Vec::with_capacity($point_len + $ciphertext_len);
                pub_key.extend_from_slice(&ecdh.pub_key);
                pub_key.extend_from_slice(&ct);

                Ok(CompletedKeyExchange {
                    group: self.name(),
                    pub_key,
                    secret: SharedSecret::from(concat(&ecdh_ss, &mlkem_ss)),
                })
            }

            fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
                None
            }

            fn name(&self) -> NamedGroup {
                $name
            }

            fn usable_for_version(&self, version: ProtocolVersion) -> bool {
                version == ProtocolVersion::TLSv1_3
            }
        }

        struct $active {
            ecdh: $curve,
            mlkem: $active_mlkem,
            pub_key: Vec<u8>,
        }

        impl ActiveKeyExchange for $active {
            fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
                if peer_pub_key.len() != $point_len + $ciphertext_len {
                    return Err(INVALID_KEY_SHARE);
                }
                let (server_ecdh, server_ct) = peer_pub_key.split_at($point_len);
                let ecdh_ss = self.ecdh.complete(server_ecdh)?;
                let mlkem_ss = self.mlkem.decapsulate(server_ct)?;
                Ok(SharedSecret::from(concat(&ecdh_ss, &mlkem_ss)))
            }

            fn pub_key(&self) -> &[u8] {
                &self.pub_key
            }

            fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
                None
            }

            fn group(&self) -> NamedGroup {
                $name
            }
        }
    };
}

ecdh_mlkem_hybrid!(
    Secp256r1MlKem768Group,
    ActiveSecp256r1MlKem768,
    NamedGroup::secp256r1MLKEM768,
    P256,
    SECP256R1_POINT_LEN,
    MlKem768Group,
    ActiveMlKem768,
    MLKEM768_ENCAP_KEY_LEN,
    MLKEM768_CIPHERTEXT_LEN
);

ecdh_mlkem_hybrid!(
    Secp384r1MlKem1024Group,
    ActiveSecp384r1MlKem1024,
    NamedGroup::Unknown(SECP384R1MLKEM1024_CODEPOINT),
    P384,
    SECP384R1_POINT_LEN,
    MlKem1024Group,
    ActiveMlKem1024,
    MLKEM1024_ENCAP_KEY_LEN,
    MLKEM1024_CIPHERTEXT_LEN
);

// ---------------------------------------------------------------------------
// X25519MLKEM768 hybrid
// ---------------------------------------------------------------------------

const X25519_LEN: usize = 32;

#[derive(Debug)]
struct X25519MlKem768Group;

impl SupportedKxGroup for X25519MlKem768Group {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let mlkem = MlKem768Group::generate()?;
        let x25519 = X25519.start()?;
        let pub_key = concat(&mlkem.pub_key, x25519.pub_key());
        Ok(Box::new(ActiveX25519MlKem768 {
            mlkem,
            x25519,
            pub_key,
        }))
    }

    fn start_and_complete(&self, client_share: &[u8]) -> Result<CompletedKeyExchange, Error> {
        if client_share.len() != MLKEM768_ENCAP_KEY_LEN + X25519_LEN {
            return Err(INVALID_KEY_SHARE);
        }
        let (client_mlkem, client_x25519) = client_share.split_at(MLKEM768_ENCAP_KEY_LEN);

        let (ct, mlkem_ss) = MlKem768Group::encapsulate(client_mlkem)?;
        let x25519 = X25519.start()?;
        let pub_key = concat(&ct, x25519.pub_key());
        let x25519_ss = x25519.complete(client_x25519)?;

        Ok(CompletedKeyExchange {
            group: self.name(),
            pub_key,
            secret: SharedSecret::from(concat(&mlkem_ss, x25519_ss.secret_bytes())),
        })
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

struct ActiveX25519MlKem768 {
    mlkem: ActiveMlKem768,
    x25519: Box<dyn ActiveKeyExchange>,
    pub_key: Vec<u8>,
}

impl ActiveKeyExchange for ActiveX25519MlKem768 {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        if peer_pub_key.len() != MLKEM768_CIPHERTEXT_LEN + X25519_LEN {
            return Err(INVALID_KEY_SHARE);
        }
        let (server_ct, server_x25519) = peer_pub_key.split_at(MLKEM768_CIPHERTEXT_LEN);
        let mlkem_ss = self.mlkem.decapsulate(server_ct)?;
        let x25519_ss = self.x25519.complete(server_x25519)?;
        Ok(SharedSecret::from(concat(
            &mlkem_ss,
            x25519_ss.secret_bytes(),
        )))
    }

    fn pub_key(&self) -> &[u8] {
        &self.pub_key
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

/// `a || b`. The exact capacity means the bytes are never moved by a reallocation, so when
/// this holds secrets, the `SharedSecret` that takes the `Vec` wipes the only copy.
fn concat(a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(a.len() + b.len());
    v.extend_from_slice(a);
    v.extend_from_slice(b);
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip(group: &dyn SupportedKxGroup, client_len: usize, server_len: usize) {
        let client = group.start().unwrap();
        assert_eq!(client.pub_key().len(), client_len);
        let server = group.start_and_complete(client.pub_key()).unwrap();
        assert_eq!(server.pub_key.len(), server_len);
        let client_secret = client.complete(&server.pub_key).unwrap();
        assert_eq!(client_secret.secret_bytes(), server.secret.secret_bytes());
    }

    #[test]
    fn mlkem768_roundtrip() {
        roundtrip(MLKEM768, MLKEM768_ENCAP_KEY_LEN, MLKEM768_CIPHERTEXT_LEN);
    }

    #[test]
    fn mlkem768_rejects_bad_shares() {
        assert!(MLKEM768.start_and_complete(&[0u8; 10]).is_err());
        // An all-0xFF encapsulation key fails the FIPS 203 modulus check
        assert!(
            MLKEM768
                .start_and_complete(&[0xFFu8; MLKEM768_ENCAP_KEY_LEN])
                .is_err()
        );
        // An ML-KEM-1024 key share is not an ML-KEM-768 one
        let c = MLKEM1024.start().unwrap();
        assert!(MLKEM768.start_and_complete(c.pub_key()).is_err());
        // Nor is an ML-KEM-1024 ciphertext
        let c = MLKEM768.start().unwrap();
        let s = MLKEM1024
            .start_and_complete(MLKEM1024.start().unwrap().pub_key())
            .unwrap();
        assert!(c.complete(&s.pub_key).is_err());
    }

    #[test]
    fn x25519_mlkem768_roundtrip() {
        roundtrip(
            X25519MLKEM768,
            MLKEM768_ENCAP_KEY_LEN + X25519_LEN,
            MLKEM768_CIPHERTEXT_LEN + X25519_LEN,
        );
        // 32-byte ML-KEM secret || 32-byte X25519 secret
        let c = X25519MLKEM768.start().unwrap();
        let s = X25519MLKEM768.start_and_complete(c.pub_key()).unwrap();
        assert_eq!(s.secret.secret_bytes().len(), 32 + 32);
    }

    #[test]
    fn x25519_mlkem768_rejects_bad_shares() {
        let c = X25519MLKEM768.start().unwrap();
        let good = c.pub_key().to_vec();
        // Wrong length
        assert!(X25519MLKEM768.start_and_complete(&good[1..]).is_err());
        // An invalid ML-KEM-768 encapsulation key
        let mut share = good.clone();
        share[..MLKEM768_ENCAP_KEY_LEN].fill(0xFF);
        assert!(X25519MLKEM768.start_and_complete(&share).is_err());
        // The client rejects a server share of the wrong length
        let s = X25519MLKEM768.start_and_complete(&good).unwrap();
        assert!(c.complete(&s.pub_key[1..]).is_err());
    }

    #[test]
    fn mlkem1024_roundtrip() {
        roundtrip(MLKEM1024, MLKEM1024_ENCAP_KEY_LEN, MLKEM1024_CIPHERTEXT_LEN);
    }

    #[test]
    fn hybrid_roundtrip() {
        roundtrip(
            SECP384R1MLKEM1024,
            SECP384R1_POINT_LEN + MLKEM1024_ENCAP_KEY_LEN,
            SECP384R1_POINT_LEN + MLKEM1024_CIPHERTEXT_LEN,
        );
        // 48-byte ECDH secret || 32-byte ML-KEM secret
        let c = SECP384R1MLKEM1024.start().unwrap();
        let s = SECP384R1MLKEM1024.start_and_complete(c.pub_key()).unwrap();
        assert_eq!(s.secret.secret_bytes().len(), 48 + 32);
    }

    #[test]
    fn secp256r1_mlkem768_roundtrip() {
        roundtrip(
            SECP256R1MLKEM768,
            SECP256R1_POINT_LEN + MLKEM768_ENCAP_KEY_LEN,
            SECP256R1_POINT_LEN + MLKEM768_CIPHERTEXT_LEN,
        );
        // The IANA codepoint
        assert_eq!(u16::from(SECP256R1MLKEM768.name()), 0x11EB);
        // 32-byte ECDH secret || 32-byte ML-KEM secret
        let c = SECP256R1MLKEM768.start().unwrap();
        let good = c.pub_key().to_vec();
        let s = SECP256R1MLKEM768.start_and_complete(&good).unwrap();
        assert_eq!(s.secret.secret_bytes().len(), 32 + 32);

        // Wrong length
        assert!(SECP256R1MLKEM768.start_and_complete(&good[1..]).is_err());
        // Compressed point form is not allowed
        let mut share = good.clone();
        share[0] = 0x02;
        assert!(SECP256R1MLKEM768.start_and_complete(&share).is_err());
        // A point that is not on the curve
        let mut share = good.clone();
        share[SECP256R1_POINT_LEN - 1] ^= 0x01;
        assert!(SECP256R1MLKEM768.start_and_complete(&share).is_err());
        // An invalid ML-KEM-768 encapsulation key
        let mut share = good.clone();
        share[SECP256R1_POINT_LEN..].fill(0xFF);
        assert!(SECP256R1MLKEM768.start_and_complete(&share).is_err());
        // The client rejects a server share of the wrong length
        assert!(c.complete(&s.pub_key[1..]).is_err());
    }

    #[test]
    fn nist_ecdhe_roundtrip() {
        // Shares are uncompressed points; secrets are the x-coordinate
        for (group, point_len, secret_len) in [
            (SECP256R1, 65, 32),
            (SECP384R1, 97, 48),
            (SECP521R1, 133, 66),
        ] {
            roundtrip(group, point_len, point_len);
            let c = group.start().unwrap();
            let s = group.start_and_complete(c.pub_key()).unwrap();
            assert_eq!(s.secret.secret_bytes().len(), secret_len);
        }
    }

    #[test]
    fn nist_ecdhe_rejects_bad_shares() {
        for group in [SECP256R1, SECP384R1, SECP521R1] {
            let c = group.start().unwrap();
            let good = c.pub_key().to_vec();

            // Wrong length
            assert!(group.start_and_complete(&good[1..]).is_err());

            // Compressed point form is not allowed
            let mut share = good.clone();
            share[0] = 0x02;
            assert!(group.start_and_complete(&share).is_err());

            // Not on the curve
            let mut share = good.clone();
            let last = share.len() - 1;
            share[last] ^= 0x01;
            assert!(group.start_and_complete(&share).is_err());
        }
    }

    #[test]
    fn rejects_bad_shares() {
        assert!(MLKEM1024.start_and_complete(&[0u8; 10]).is_err());
        // An all-0xFF encapsulation key fails the FIPS 203 modulus check
        assert!(
            MLKEM1024
                .start_and_complete(&[0xFFu8; MLKEM1024_ENCAP_KEY_LEN])
                .is_err()
        );
        let c = SECP384R1MLKEM1024.start().unwrap();
        let mut share = c.pub_key().to_vec();
        share[0] = 0x02; // compressed point form is not allowed
        assert!(SECP384R1MLKEM1024.start_and_complete(&share).is_err());
    }
}
