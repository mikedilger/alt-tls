use alloc::boxed::Box;

use crypto::SupportedKxGroup;
use rustls::crypto;
use rustls::ffdhe_groups::FfdheGroup;

pub struct KeyExchange {
    // A `StaticSecret` only because it can be built from bytes we drew ourselves (so that
    // a failing random number generator is an error, not a panic). It is used once.
    priv_key: x25519_dalek::StaticSecret,
    pub_key: x25519_dalek::PublicKey,
}

impl crypto::ActiveKeyExchange for KeyExchange {
    fn complete(
        self: Box<KeyExchange>,
        peer: &[u8],
    ) -> Result<crypto::SharedSecret, rustls::Error> {
        let peer_array: [u8; 32] = peer
            .try_into()
            .map_err(|_| rustls::Error::from(rustls::PeerMisbehaved::InvalidKeyShare))?;
        let their_pub = x25519_dalek::PublicKey::from(peer_array);
        let shared_secret = self.priv_key.diffie_hellman(&their_pub);
        // RFC 8446 section 7.4.2: abort if the shared secret is all zeros, which a peer
        // can force by sending a low-order point
        if !shared_secret.was_contributory() {
            return Err(rustls::PeerMisbehaved::InvalidKeyShare.into());
        }
        Ok(crypto::SharedSecret::from(&shared_secret.as_bytes()[..]))
    }

    fn pub_key(&self) -> &[u8] {
        self.pub_key.as_bytes()
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> rustls::NamedGroup {
        X25519.name()
    }
}

pub static X25519: &dyn SupportedKxGroup = &X25519Group;

#[derive(Debug)]
struct X25519Group;

impl crypto::SupportedKxGroup for X25519Group {
    fn start(&self) -> Result<Box<dyn crypto::ActiveKeyExchange>, rustls::Error> {
        let mut bytes = zeroize::Zeroizing::new([0u8; 32]);
        crate::fill_random(&mut *bytes).map_err(|_| rustls::Error::FailedToGetRandomBytes)?;
        let priv_key = x25519_dalek::StaticSecret::from(*bytes);
        Ok(Box::new(KeyExchange {
            pub_key: (&priv_key).into(),
            priv_key,
        }))
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> rustls::NamedGroup {
        rustls::NamedGroup::X25519
    }

    // Like every other alt-tls group: we only do TLS 1.3
    fn usable_for_version(&self, version: rustls::ProtocolVersion) -> bool {
        version == rustls::ProtocolVersion::TLSv1_3
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_group_is_tls13_only() {
        for group in crate::kx::ALL_KX_GROUPS {
            assert!(group.usable_for_version(rustls::ProtocolVersion::TLSv1_3));
            assert!(!group.usable_for_version(rustls::ProtocolVersion::TLSv1_2));
        }
    }

    #[test]
    fn rejects_low_order_points() {
        // Low-order points on Curve25519 (from RFC 7748's Montgomery form): each forces an
        // all-zero shared secret, whatever our private key
        let mut one = [0u8; 32];
        one[0] = 1;
        for point in [[0u8; 32], one] {
            assert!(X25519.start_and_complete(&point).is_err());
            let client = X25519.start().unwrap();
            assert!(client.complete(&point).is_err());
        }

        // The X25519 half of the X25519MLKEM768 hybrid is checked too
        let hybrid = crate::kx::X25519MLKEM768;
        let mut share = hybrid.start().unwrap().pub_key().to_vec();
        let n = share.len();
        share[n - 32..].fill(0);
        assert!(hybrid.start_and_complete(&share).is_err());

        // A normal exchange still works
        let client = X25519.start().unwrap();
        let server = X25519.start_and_complete(client.pub_key()).unwrap();
        assert_eq!(
            client.complete(&server.pub_key).unwrap().secret_bytes(),
            server.secret.secret_bytes()
        );
    }
}
