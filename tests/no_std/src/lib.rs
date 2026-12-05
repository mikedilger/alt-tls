#![no_std]

use alt_tls as _;

#[cfg(test)]
mod tests {
    extern crate std;

    use std::boxed::Box;
    use std::ops::DerefMut;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    use std::vec::Vec;
    use std::{format, vec};

    use alt_tls::{
        PeerKeys, Policy, RawPublicKeyVerifier, SignatureAlgorithm, SigningKey, Ticketer,
    };
    use rustls::client::UnbufferedClientConnection;
    use rustls::crypto::hpke::Hpke;
    use rustls::server::UnbufferedServerConnection;
    use rustls::unbuffered::ConnectionState;
    use rustls::{ClientConfig, HandshakeKind, ServerConfig};

    #[cfg(feature = "custom-entropy-test")]
    static ENTROPY_FAILURE: core::sync::atomic::AtomicBool =
        core::sync::atomic::AtomicBool::new(false);

    #[cfg(feature = "custom-entropy-test")]
    #[unsafe(no_mangle)]
    unsafe extern "Rust" fn __getrandom_v03_custom(
        dest: *mut u8,
        len: usize,
    ) -> Result<(), getrandom::Error> {
        use std::io::Read;
        if ENTROPY_FAILURE.load(Ordering::SeqCst) {
            return Err(getrandom::Error::UNSUPPORTED);
        }
        unsafe {
            dest.write_bytes(0, len);
            let bytes = core::slice::from_raw_parts_mut(dest, len);
            std::fs::File::open("/dev/urandom")
                .and_then(|mut file| file.read_exact(bytes))
                .map_err(|_| getrandom::Error::UNSUPPORTED)
        }
    }

    struct Lock<T>(Mutex<T>);

    impl<T> core::fmt::Debug for Lock<T> {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.debug_struct("Lock").finish_non_exhaustive()
        }
    }

    impl<T: Send> alt_tls::sync::Mutex<T> for Lock<T> {
        fn lock(&self) -> Box<dyn DerefMut<Target = T> + '_> {
            Box::new(self.0.lock().unwrap())
        }
    }

    impl<T: Send> rustls::lock::Lock<T> for Lock<T> {
        fn lock(&self) -> Result<rustls::lock::MutexGuard<'_, T>, rustls::lock::Poisoned> {
            Ok(Box::new(self.0.lock().map_err(|_| rustls::lock::Poisoned)?))
        }
    }

    struct Locks;

    impl alt_tls::sync::MakeMutex for Locks {
        fn make_mutex<T: Send + 'static>(value: T) -> Arc<dyn alt_tls::sync::Mutex<T>> {
            Arc::new(Lock(Mutex::new(value)))
        }
    }

    impl rustls::lock::MakeMutex for Locks {
        fn make_mutex<T: Send + 'static>(value: T) -> Arc<dyn rustls::lock::Lock<T>> {
            Arc::new(Lock(Mutex::new(value)))
        }
    }

    #[derive(Debug)]
    struct Clock(AtomicU64);

    impl rustls::time_provider::TimeProvider for Clock {
        fn current_time(&self) -> Option<rustls::pki_types::UnixTime> {
            let seconds = self.0.load(Ordering::SeqCst);
            (seconds != u64::MAX).then(|| {
                rustls::pki_types::UnixTime::since_unix_epoch(Duration::from_secs(seconds))
            })
        }
    }

    fn handshake(
        client: Arc<ClientConfig>,
        server: Arc<ServerConfig>,
    ) -> Result<(UnbufferedClientConnection, UnbufferedServerConnection), rustls::Error> {
        let mut client = UnbufferedClientConnection::new(client, "localhost".try_into().unwrap())?;
        let mut server = UnbufferedServerConnection::new(server)?;
        let (mut client_in, mut server_in, mut client_out, mut server_out) =
            (Vec::new(), Vec::new(), Vec::new(), Vec::new());

        macro_rules! drive {
            ($conn:expr, $incoming:expr, $outgoing:expr, $peer:expr) => {{
                let status = $conn.process_tls_records(&mut $incoming);
                let discard = status.discard;
                let mut progressed = discard != 0;
                match status.state? {
                    ConnectionState::EncodeTlsData(mut encoder) => {
                        let mut buf = vec![0u8; 65536];
                        let n = encoder.encode(&mut buf).unwrap();
                        $outgoing.extend_from_slice(&buf[..n]);
                        progressed = true;
                    }
                    ConnectionState::TransmitTlsData(transmit) => {
                        $peer.append(&mut $outgoing);
                        transmit.done();
                        progressed = true;
                    }
                    ConnectionState::BlockedHandshake | ConnectionState::WriteTraffic(_) => {}
                    other => panic!("unexpected state: {other:?}"),
                }
                $incoming.drain(..discard);
                progressed
            }};
        }

        loop {
            let a = drive!(client, client_in, client_out, server_in);
            let b = drive!(server, server_in, server_out, client_in);
            if !a && !b {
                break;
            }
        }
        assert!(!client.is_handshaking() && !server.is_handshaking());
        Ok((client, server))
    }

    #[test]
    fn no_std_consumer() {
        let clock = Arc::new(Clock(AtomicU64::new(1_000_000)));
        let server_key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let client_key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let other_key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();

        let keys = PeerKeys::with_mutex::<Locks>([client_key.verifying_key()]);
        let shared = keys.clone();
        assert!(shared.contains(&client_key.verifying_key()));
        assert!(keys.insert(&other_key.verifying_key()));
        assert_eq!(shared.len(), 2);
        assert!(shared.remove(&other_key.verifying_key()));
        keys.replace([client_key.verifying_key()]);
        assert_eq!(keys.len(), 1);

        let policy = Policy::all();
        let mut server = policy
            .server_config_with_time(
                &server_key,
                RawPublicKeyVerifier::only_set(keys.clone()),
                clock.clone(),
            )
            .unwrap();
        let mut client = policy
            .client_config_with_time(
                Some(&client_key),
                RawPublicKeyVerifier::only([server_key.verifying_key()]),
                clock.clone(),
            )
            .unwrap();
        server.alpn_protocols = vec![b"test".to_vec()];
        client.alpn_protocols = vec![b"test".to_vec()];
        server.session_storage = rustls::server::ServerSessionMemoryCache::new::<Locks>(256);
        client.resumption = rustls::client::Resumption::store(Arc::new(
            rustls::client::ClientSessionMemoryCache::new::<Locks>(256),
        ));
        let server = Arc::new(server);
        let client = Arc::new(client);
        let (c, _) = handshake(client.clone(), server.clone()).unwrap();
        assert_eq!(c.handshake_kind(), Some(HandshakeKind::Full));
        let (c, _) = handshake(client.clone(), server.clone()).unwrap();
        assert_eq!(c.handshake_kind(), Some(HandshakeKind::Resumed));
        let mut ticket_server = (*server).clone();
        ticket_server.ticketer = Ticketer::with_clock::<Locks>(clock.clone()).unwrap();
        let mut ticket_client = (*client).clone();
        ticket_client.resumption = rustls::client::Resumption::store(Arc::new(
            rustls::client::ClientSessionMemoryCache::new::<Locks>(256),
        ));
        let ticket_server = Arc::new(ticket_server);
        let ticket_client = Arc::new(ticket_client);
        let (c, _) = handshake(ticket_client.clone(), ticket_server.clone()).unwrap();
        assert_eq!(c.handshake_kind(), Some(HandshakeKind::Full));
        let (c, _) = handshake(ticket_client, ticket_server).unwrap();
        assert_eq!(c.handshake_kind(), Some(HandshakeKind::Resumed));
        keys.remove(&client_key.verifying_key());
        let (c, _) = handshake(client.clone(), server.clone()).unwrap();
        assert_eq!(c.handshake_kind(), Some(HandshakeKind::Resumed));
        let mut fresh_client = (*client).clone();
        fresh_client.resumption = rustls::client::Resumption::disabled();
        assert!(handshake(Arc::new(fresh_client), server.clone()).is_err());
        keys.insert(&client_key.verifying_key());

        let rejected = Policy::all().with_signature_algorithms([SignatureAlgorithm::MlDsa87]);
        let mut restricted = rejected
            .server_config_with_time(
                &server_key,
                RawPublicKeyVerifier::only_set(keys),
                clock.clone(),
            )
            .unwrap();
        restricted.alpn_protocols = vec![b"test".to_vec()];
        assert!(handshake(client, Arc::new(restricted)).is_err());
        assert!(
            Policy::all()
                .with_cipher_suites([])
                .server_config_with_time(&server_key, RawPublicKeyVerifier::any(), clock.clone())
                .is_err()
        );

        let suite = alt_tls::hpke::HpkeRs::new(
            alt_tls::hpke::Kem::MlKem768,
            alt_tls::hpke::Kdf::HkdfSha256,
            alt_tls::hpke::Aead::Aes128Gcm,
        );
        let (public, private) = suite.generate_key_pair().unwrap();
        let (enc, ciphertext) = suite.seal(b"info", b"aad", b"message", &public).unwrap();
        assert_eq!(
            suite
                .open(&enc, b"info", b"aad", &ciphertext, &private)
                .unwrap(),
            b"message"
        );

        let ticketer = Ticketer::with_clock::<Locks>(clock.clone()).unwrap();
        let ticket = ticketer.encrypt(b"session").unwrap();
        assert_eq!(ticketer.decrypt(&ticket).unwrap(), b"session");
        let mut tampered = ticket.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert!(ticketer.decrypt(&tampered).is_none());
        clock.0.store(1_000_000 + 6 * 3600, Ordering::SeqCst);
        let next = ticketer.encrypt(b"next").unwrap();
        assert_eq!(ticketer.decrypt(&ticket).unwrap(), b"session");
        clock.0.store(1_000_000 + 12 * 3600, Ordering::SeqCst);
        assert!(ticketer.decrypt(&ticket).is_none());
        assert_eq!(ticketer.decrypt(&next).unwrap(), b"next");
        clock.0.store(1_000_000 + 18 * 3600, Ordering::SeqCst);
        assert!(ticketer.decrypt(&next).is_none());
        clock.0.store(1_000_000, Ordering::SeqCst);
        assert!(ticketer.encrypt(b"backwards").is_none());
        assert!(ticketer.decrypt(&next).is_none());
        clock.0.store(u64::MAX, Ordering::SeqCst);
        assert!(ticketer.encrypt(b"no time").is_none());
        assert!(ticketer.decrypt(&next).is_none());
        assert!(matches!(
            Ticketer::with_clock::<Locks>(clock.clone()),
            Err(alt_tls::Error::Time)
        ));
        assert!(format!("{:?}", ticketer).contains("ClockTicketer"));

        #[cfg(feature = "custom-entropy-test")]
        {
            clock.0.store(1_000_000 + 18 * 3600, Ordering::SeqCst);
            ENTROPY_FAILURE.store(true, Ordering::SeqCst);
            assert!(SigningKey::generate(SignatureAlgorithm::Ed25519).is_err());
            assert!(Ticketer::with_clock::<Locks>(clock.clone()).is_err());
            assert!(ticketer.encrypt(b"rotation needs randomness").is_none());
            assert!(suite.generate_key_pair().is_err());
            assert!(suite.seal(b"info", b"aad", b"message", &public).is_err());
            ENTROPY_FAILURE.store(false, Ordering::SeqCst);
            assert!(ticketer.encrypt(b"recovered").is_some());
        }
    }
}
