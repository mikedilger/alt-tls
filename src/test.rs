use rustls::{ClientConfig, ServerConfig};
use std::sync::Arc;

use crate::{RawPublicKeyVerifier, SignatureAlgorithm, SigningKey, VerifyingKey};

fn generate_signing_key() -> SigningKey {
    SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap()
}

#[test]
fn test_key_conversions() {
    use rustls::crypto::KeyProvider;

    for &alg in SignatureAlgorithm::ALL {
        let sk = SigningKey::generate(alg).unwrap();
        let vk = sk.verifying_key();
        assert_eq!(sk.algorithm(), alg);
        assert_eq!(vk.algorithm(), alg);

        // seed roundtrip
        let seed = sk.seed();
        assert_eq!(seed.len(), alg.seed_len());
        assert_eq!(
            SigningKey::from_seed(alg, &seed).unwrap().verifying_key(),
            vk
        );
        assert!(matches!(
            SigningKey::from_seed(alg, &seed[1..]),
            Err(crate::Error::InvalidKey)
        ));

        // Debug must not reveal the secret
        let debug = format!("{sk:?}");
        assert!(!debug.contains(&hex::encode(&*seed)), "{debug}");

        // private PEM roundtrip
        let pem = sk.to_pem().unwrap();
        assert!(pem.starts_with("-----BEGIN PRIVATE KEY-----"));
        assert_eq!(SigningKey::from_pem(&pem).unwrap().verifying_key(), vk);

        // private DER roundtrip, and it loads through the rustls KeyProvider
        let der = sk.to_pkcs8_der().unwrap();
        assert_eq!(
            SigningKey::from_pkcs8_der(der.secret_der())
                .unwrap()
                .verifying_key(),
            vk
        );
        let loaded = crate::Provider.load_private_key(der).unwrap();
        assert_eq!(loaded.public_key().unwrap(), vk.to_spki());

        // public PEM roundtrip
        let pub_pem = vk.to_pem().unwrap();
        assert!(pub_pem.starts_with("-----BEGIN PUBLIC KEY-----"));
        assert_eq!(VerifyingKey::from_pem(&pub_pem).unwrap(), vk);

        // public SPKI roundtrip; garbage is rejected
        let spki = vk.to_spki();
        assert_eq!(VerifyingKey::from_spki(spki.as_ref()).unwrap(), vk);
        assert!(VerifyingKey::from_spki(&spki.as_ref()[1..]).is_err());

        // A private key PEM is not a public key PEM, and vice versa
        assert!(VerifyingKey::from_pem(&pem).is_err());
        assert!(SigningKey::from_pem(&pub_pem).is_err());
    }
}

#[test]
fn test_ed25519_encodings_unchanged() {
    use ed25519_dalek::pkcs8::EncodePublicKey;

    // A known key decodes, and re-encodes byte for byte (this was the Ed25519 demo key)
    let private_pem = "-----BEGIN PRIVATE KEY-----
MFECAQEwBQYDK2VwBCIEIAyQ/NgbwYYHMMem43ZoHPUxPmEX15a/iafNKNun1oNm
gSEATOXHLpRvDeOfQxrjcciymz2e7JkuccU/t59wIsDy0KA=
-----END PRIVATE KEY-----
";
    let public_pem = "-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEATOXHLpRvDeOfQxrjcciymz2e7JkuccU/t59wIsDy0KA=
-----END PUBLIC KEY-----
";
    let sk = SigningKey::from_pem(private_pem).unwrap();
    assert_eq!(sk.to_pem().unwrap().as_str(), private_pem);
    assert_eq!(sk.verifying_key().to_pem().unwrap(), public_pem);
    assert_eq!(
        hex::encode(&*sk.seed()),
        "0c90fcd81bc1860730c7a6e376681cf5313e6117d796bf89a7cd28dba7d68366"
    );
    assert_eq!(
        hex::encode(sk.verifying_key().to_bytes()),
        "4ce5c72e946f0de39f431ae371c8b29b3d9eec992e71c53fb79f7022c0f2d0a0"
    );

    // Our SPKI matches ed25519-dalek's encoding
    let VerifyingKey::Ed25519(dalek) = sk.verifying_key() else {
        unreachable!()
    };
    assert_eq!(
        sk.verifying_key().to_spki().as_ref(),
        dalek.to_public_key_der().unwrap().as_bytes()
    );
}

#[test]
fn test_ecdsa_seed_range() {
    // An ECDSA seed is the private scalar: zero and values >= the curve order are invalid
    for alg in [
        SignatureAlgorithm::EcdsaP384Sha384,
        SignatureAlgorithm::EcdsaP521Sha512,
    ] {
        let zero = vec![0u8; alg.seed_len()];
        let too_big = vec![0xFFu8; alg.seed_len()];
        let mut one = vec![0u8; alg.seed_len()];
        *one.last_mut().unwrap() = 1;
        assert!(matches!(
            SigningKey::from_seed(alg, &zero),
            Err(crate::Error::InvalidKey)
        ));
        assert!(matches!(
            SigningKey::from_seed(alg, &too_big),
            Err(crate::Error::InvalidKey)
        ));
        assert_eq!(&*SigningKey::from_seed(alg, &one).unwrap().seed(), &one);
    }
}

#[test]
fn test_ed25519_rejects_small_order_keys() {
    use rustls::pki_types::SignatureVerificationAlgorithm;

    // The identity point is a small-order public key, and (R = identity, s = 0) is a
    // "signature" under it for any message, made without any private key
    let mut weak_key = [0u8; 32];
    weak_key[0] = 1;
    let mut forged = [0u8; 64];
    forged[0] = 1;
    assert!(
        crate::Ed25519Verifier
            .verify_signature(&weak_key, b"any message", &forged)
            .is_err()
    );

    // Such a key is not accepted as a peer identity either
    let mut spki = vec![
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];
    spki.extend_from_slice(&weak_key);
    assert!(matches!(
        VerifyingKey::from_spki(&spki),
        Err(crate::Error::InvalidKey)
    ));

    // A real key still verifies
    let key = generate_signing_key();
    let signer = key
        .signer()
        .choose_scheme(&[rustls::SignatureScheme::ED25519])
        .unwrap();
    let sig = signer.sign(b"hello").unwrap();
    let public = key.verifying_key().to_bytes();
    crate::Ed25519Verifier
        .verify_signature(&public, b"hello", &sig)
        .unwrap();
    assert!(VerifyingKey::from_spki(key.verifying_key().to_spki().as_ref()).is_ok());
}

#[test]
fn test_unsupported_algorithm() {
    // A P-256 public key: a valid SubjectPublicKeyInfo, but not an algorithm we support
    let p256 = "-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEKTCdI8PBMBAmLssgNB8+x27FJo99
blybh0M0odCAhNrxNXzGzAFJn90dDoLs0J/ftk+rga8R/JF7MYDmPTKfcQ==
-----END PUBLIC KEY-----
";
    assert!(matches!(
        VerifyingKey::from_pem(p256),
        Err(crate::Error::UnsupportedAlgorithm)
    ));
}

fn server_config(server_key: &SigningKey, clients: RawPublicKeyVerifier) -> Arc<ServerConfig> {
    Arc::new(crate::server_config(server_key, clients).unwrap())
}

fn client_config(
    client_key: Option<&SigningKey>,
    server: RawPublicKeyVerifier,
) -> Arc<ClientConfig> {
    Arc::new(crate::client_config(client_key, server).unwrap())
}

/// Run a handshake in memory; returns the first error, if any
fn handshake(
    server_config: Arc<ServerConfig>,
    client_config: Arc<ClientConfig>,
) -> Result<(rustls::ServerConnection, rustls::ClientConnection), rustls::Error> {
    let mut server = rustls::ServerConnection::new(server_config).unwrap();
    let mut client =
        rustls::ClientConnection::new(client_config, "localhost".try_into().unwrap()).unwrap();
    while client.is_handshaking() || server.is_handshaking() {
        let mut buf = Vec::new();
        while client.wants_write() {
            client.write_tls(&mut buf).unwrap();
        }
        let mut rd = &buf[..];
        while !rd.is_empty() {
            server.read_tls(&mut rd).unwrap();
        }
        server.process_new_packets()?;

        let mut buf = Vec::new();
        while server.wants_write() {
            server.write_tls(&mut buf).unwrap();
        }
        let mut rd = &buf[..];
        while !rd.is_empty() {
            client.read_tls(&mut rd).unwrap();
        }
        client.process_new_packets()?;
    }
    Ok((server, client))
}

#[test]
fn test_rpk_pinning() {
    let server_key = generate_signing_key();
    let client_key = generate_signing_key();
    let stranger = generate_signing_key().verifying_key();

    // Both sides pinned correctly
    handshake(
        server_config(
            &server_key,
            RawPublicKeyVerifier::only([client_key.verifying_key()]),
        ),
        client_config(
            Some(&client_key),
            RawPublicKeyVerifier::only([server_key.verifying_key()]),
        ),
    )
    .unwrap();

    // Client expects a different server key
    let err = handshake(
        server_config(&server_key, RawPublicKeyVerifier::any()),
        client_config(
            Some(&client_key),
            RawPublicKeyVerifier::only([stranger.clone()]),
        ),
    )
    .unwrap_err();
    assert_eq!(
        err,
        rustls::Error::InvalidCertificate(rustls::CertificateError::ApplicationVerificationFailure)
    );

    // Server expects a different client key
    let err = handshake(
        server_config(&server_key, RawPublicKeyVerifier::only([stranger])),
        client_config(Some(&client_key), RawPublicKeyVerifier::any()),
    )
    .unwrap_err();
    assert_eq!(
        err,
        rustls::Error::InvalidCertificate(rustls::CertificateError::ApplicationVerificationFailure)
    );
}

#[test]
fn test_signature_algorithm_pairs() {
    for &server_alg in SignatureAlgorithm::ALL {
        for &client_alg in SignatureAlgorithm::ALL {
            let server_key = SigningKey::generate(server_alg).unwrap();
            let client_key = SigningKey::generate(client_alg).unwrap();

            // Each side pins the other, alongside a key of every other algorithm
            let decoys = || {
                SignatureAlgorithm::ALL
                    .iter()
                    .map(|&a| SigningKey::generate(a).unwrap().verifying_key())
            };
            let (server, client) = handshake(
                server_config(
                    &server_key,
                    RawPublicKeyVerifier::only(decoys().chain([client_key.verifying_key()])),
                ),
                client_config(
                    Some(&client_key),
                    RawPublicKeyVerifier::only(decoys().chain([server_key.verifying_key()])),
                ),
            )
            .unwrap_or_else(|e| panic!("{server_alg:?} server, {client_alg:?} client: {e}"));

            assert_eq!(
                crate::peer_public_key(&server),
                Some(client_key.verifying_key())
            );
            assert_eq!(
                crate::peer_public_key(&client),
                Some(server_key.verifying_key())
            );

            // A different key of the same algorithm is still rejected
            let impostor = SigningKey::generate(server_alg).unwrap();
            assert!(
                handshake(
                    server_config(&impostor, RawPublicKeyVerifier::any()),
                    client_config(
                        Some(&client_key),
                        RawPublicKeyVerifier::only([server_key.verifying_key()]),
                    ),
                )
                .is_err()
            );
        }
    }
}

#[test]
fn test_policy_suites_and_groups() {
    let server_key = generate_signing_key();
    let client_key = generate_signing_key();
    let client_policy = crate::Policy::all()
        .with_cipher_suites([crate::TLS13_AES_256_GCM_SHA384])
        .with_kx_groups([crate::kx::SECP384R1]);

    // The client's restrictions are what gets negotiated with a permissive server
    let (_server, client) = handshake(
        server_config(&server_key, RawPublicKeyVerifier::any()),
        Arc::new(
            client_policy
                .client_config(
                    Some(&client_key),
                    RawPublicKeyVerifier::only([server_key.verifying_key()]),
                )
                .unwrap(),
        ),
    )
    .unwrap();
    assert_eq!(
        client.negotiated_cipher_suite().map(|s| s.suite()),
        Some(rustls::CipherSuite::TLS13_AES_256_GCM_SHA384)
    );
    assert_eq!(
        client.negotiated_key_exchange_group().map(|g| g.name()),
        Some(rustls::NamedGroup::secp384r1)
    );

    // Nothing in common: no handshake
    let server_policy = crate::Policy::all().with_kx_groups([crate::kx::MLKEM1024]);
    assert!(
        handshake(
            Arc::new(
                server_policy
                    .server_config(&server_key, RawPublicKeyVerifier::any())
                    .unwrap()
            ),
            Arc::new(
                client_policy
                    .client_config(
                        Some(&client_key),
                        RawPublicKeyVerifier::only([server_key.verifying_key()]),
                    )
                    .unwrap(),
            ),
        )
        .is_err()
    );
}

#[test]
fn test_policy_signature_algorithms() {
    use crate::Policy;
    let mldsa_only = Policy::all().with_signature_algorithms([SignatureAlgorithm::MlDsa87]);
    let ed25519_server = generate_signing_key();
    let ed25519_client = generate_signing_key();
    let mldsa_client = SigningKey::generate(SignatureAlgorithm::MlDsa87).unwrap();

    // A client that only accepts ML-DSA-87 rejects an Ed25519 server, even when pinned
    let pinned = || RawPublicKeyVerifier::only([ed25519_server.verifying_key()]);
    assert!(
        handshake(
            server_config(&ed25519_server, RawPublicKeyVerifier::any()),
            Arc::new(mldsa_only.client_config(None, pinned()).unwrap()),
        )
        .is_err()
    );
    // ...but a client that accepts Ed25519 is fine
    let ed25519_only = Policy::all().with_signature_algorithms([SignatureAlgorithm::Ed25519]);
    handshake(
        server_config(&ed25519_server, RawPublicKeyVerifier::any()),
        Arc::new(ed25519_only.client_config(None, pinned()).unwrap()),
    )
    .unwrap();

    // A server that only accepts ML-DSA-87 and requires a pinned Ed25519 client rejects it
    let mldsa_server = SigningKey::generate(SignatureAlgorithm::MlDsa87).unwrap();
    let client_for = |key: &SigningKey| {
        client_config(
            Some(key),
            RawPublicKeyVerifier::only([mldsa_server.verifying_key()]),
        )
    };
    assert!(
        handshake(
            Arc::new(
                mldsa_only
                    .server_config(
                        &mldsa_server,
                        RawPublicKeyVerifier::only([ed25519_client.verifying_key()]),
                    )
                    .unwrap()
            ),
            client_for(&ed25519_client),
        )
        .is_err()
    );

    // With optional client auth, the Ed25519 client connects, but unauthenticated
    let optional = Arc::new(
        mldsa_only
            .server_config(&mldsa_server, RawPublicKeyVerifier::any())
            .unwrap(),
    );
    let (server, _) = handshake(optional.clone(), client_for(&ed25519_client)).unwrap();
    assert_eq!(crate::peer_public_key(&server), None);
    // ...while an ML-DSA-87 client is authenticated
    let (server, _) = handshake(optional, client_for(&mldsa_client)).unwrap();
    assert_eq!(
        crate::peer_public_key(&server),
        Some(mldsa_client.verifying_key())
    );
}

#[test]
fn test_verifier_advertises_only_selected_schemes() {
    use rustls::client::danger::ServerCertVerifier;
    let verifier = RawPublicKeyVerifier::any()
        .with_signature_algorithms([SignatureAlgorithm::EcdsaP384Sha384]);
    assert_eq!(
        verifier.supported_verify_schemes(),
        vec![rustls::SignatureScheme::ECDSA_NISTP384_SHA384]
    );
}

#[test]
fn test_empty_policy() {
    use crate::Policy;
    let key = generate_signing_key();
    for policy in [
        Policy::all().with_cipher_suites([]),
        Policy::all().with_kx_groups([]),
        Policy::all().with_signature_algorithms([]),
    ] {
        assert!(matches!(
            policy.server_config(&key, RawPublicKeyVerifier::any()),
            Err(crate::Error::EmptyPolicy)
        ));
        assert!(matches!(
            policy.client_config(None, RawPublicKeyVerifier::any()),
            Err(crate::Error::EmptyPolicy)
        ));
    }
}

/// Pass anything still queued after the handshake (e.g. session tickets) to the client
fn deliver_post_handshake(
    server: &mut rustls::ServerConnection,
    client: &mut rustls::ClientConnection,
) {
    let mut buf = Vec::new();
    while server.wants_write() {
        server.write_tls(&mut buf).unwrap();
    }
    let mut rd = &buf[..];
    while !rd.is_empty() {
        client.read_tls(&mut rd).unwrap();
    }
    client.process_new_packets().unwrap();
}

#[test]
fn test_session_resumption() {
    let server_key = SigningKey::generate(SignatureAlgorithm::MlDsa87).unwrap();
    let client_key = generate_signing_key();
    let server = server_config(
        &server_key,
        RawPublicKeyVerifier::only([client_key.verifying_key()]),
    );
    let client = client_config(
        Some(&client_key),
        RawPublicKeyVerifier::only([server_key.verifying_key()]),
    );

    for n in 0..3 {
        let (mut s, mut c) = handshake(server.clone(), client.clone()).unwrap();
        deliver_post_handshake(&mut s, &mut c);

        // The first connection is a full handshake; later ones resume with a PSK
        let expected = if n == 0 {
            rustls::HandshakeKind::Full
        } else {
            rustls::HandshakeKind::Resumed
        };
        assert_eq!(c.handshake_kind(), Some(expected));
        assert_eq!(s.handshake_kind(), Some(expected));

        // rustls only resumes with a fresh key exchange (psk_dhe_ke), so forward secrecy
        // and post-quantum key exchange are kept
        assert_eq!(
            c.negotiated_key_exchange_group().map(|g| g.name()),
            Some(crate::kx::SECP384R1MLKEM1024.name())
        );

        // Resumed connections carry the peer identities from the original full handshake
        assert_eq!(crate::peer_public_key(&c), Some(server_key.verifying_key()));
        assert_eq!(crate::peer_public_key(&s), Some(client_key.verifying_key()));
    }

    // Session caches belong to a config: a new client config does a full handshake
    let fresh_client = client_config(
        Some(&client_key),
        RawPublicKeyVerifier::only([server_key.verifying_key()]),
    );
    let (_, c) = handshake(server, fresh_client).unwrap();
    assert_eq!(c.handshake_kind(), Some(rustls::HandshakeKind::Full));
}

#[test]
fn test_session_resumption_with_tickets() {
    let server_key = SigningKey::generate(SignatureAlgorithm::MlDsa87).unwrap();
    let client_key = SigningKey::generate(SignatureAlgorithm::MlDsa87).unwrap();
    let mut server = crate::server_config(
        &server_key,
        RawPublicKeyVerifier::only([client_key.verifying_key()]),
    )
    .unwrap();
    // Stateless: the server keeps no sessions, so resumption can only come from tickets
    server.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    server.ticketer = crate::Ticketer::new().unwrap();
    let server = Arc::new(server);
    let client = client_config(
        Some(&client_key),
        RawPublicKeyVerifier::only([server_key.verifying_key()]),
    );

    for n in 0..3 {
        let (mut s, mut c) = handshake(server.clone(), client.clone()).unwrap();
        deliver_post_handshake(&mut s, &mut c);
        let expected = if n == 0 {
            rustls::HandshakeKind::Full
        } else {
            rustls::HandshakeKind::Resumed
        };
        assert_eq!(c.handshake_kind(), Some(expected));
        assert_eq!(s.handshake_kind(), Some(expected));

        // The ticket carries the client's identity (here a large ML-DSA-87 key)
        assert_eq!(crate::peer_public_key(&c), Some(server_key.verifying_key()));
        assert_eq!(crate::peer_public_key(&s), Some(client_key.verifying_key()));
    }

    // A server with different ticket keys cannot read the tickets: a full handshake
    let mut other = crate::server_config(
        &server_key,
        RawPublicKeyVerifier::only([client_key.verifying_key()]),
    )
    .unwrap();
    other.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    other.ticketer = crate::Ticketer::new().unwrap();
    let (_, c) = handshake(Arc::new(other), client).unwrap();
    assert_eq!(c.handshake_kind(), Some(rustls::HandshakeKind::Full));
}

#[test]
fn test_changing_allowed_peers() {
    use crate::PeerKeys;

    let server_key = generate_signing_key();
    let alice = generate_signing_key();
    let bob = generate_signing_key();
    let connect = |server: &Arc<ServerConfig>, client: &Arc<ClientConfig>| {
        handshake(server.clone(), client.clone()).map(|(mut s, mut c)| {
            deliver_post_handshake(&mut s, &mut c);
            (s, c)
        })
    };
    let client_for = |key: &SigningKey| {
        client_config(
            Some(key),
            RawPublicKeyVerifier::only([server_key.verifying_key()]),
        )
    };

    let clients = PeerKeys::new([alice.verifying_key()]);
    assert!(clients.contains(&alice.verifying_key()));
    assert_eq!((clients.len(), clients.is_empty()), (1, false));
    let server = server_config(&server_key, RawPublicKeyVerifier::only_set(clients.clone()));
    let alice_client = client_for(&alice);
    let bob_client = client_for(&bob);

    // Alice is allowed, Bob is not
    let (_, c) = connect(&server, &alice_client).unwrap();
    assert_eq!(c.handshake_kind(), Some(rustls::HandshakeKind::Full));
    assert!(connect(&server, &bob_client).is_err());

    // Allow Bob: the same server config now accepts him...
    assert!(clients.insert(&bob.verifying_key()));
    assert!(!clients.insert(&bob.verifying_key()));
    let (s, _) = connect(&server, &bob_client).unwrap();
    assert_eq!(crate::peer_public_key(&s), Some(bob.verifying_key()));

    // ...and has kept its session cache: Alice resumes
    let (_, c) = connect(&server, &alice_client).unwrap();
    assert_eq!(c.handshake_kind(), Some(rustls::HandshakeKind::Resumed));

    // Remove Alice: she can no longer complete a full handshake
    assert!(clients.remove(&alice.verifying_key()));
    assert!(!clients.remove(&alice.verifying_key()));
    assert!(connect(&server, &client_for(&alice)).is_err());

    // But a session she already has still resumes (rustls does not consult the verifier
    // on resumption), which the server can catch by checking the set
    let (s, c) = connect(&server, &alice_client).unwrap();
    assert_eq!(c.handshake_kind(), Some(rustls::HandshakeKind::Resumed));
    let peer = crate::peer_public_key(&s).unwrap();
    assert_eq!(peer, alice.verifying_key());
    assert!(!clients.contains(&peer));

    // Bob is unaffected; replacing the set swaps everything at once
    assert!(connect(&server, &bob_client).is_ok());
    clients.replace([alice.verifying_key()]);
    assert!(connect(&server, &client_for(&alice)).is_ok());
    assert!(connect(&server, &client_for(&bob)).is_err());

    // An empty set accepts nobody, and client authentication stays mandatory
    clients.replace([]);
    assert!(clients.is_empty());
    assert!(connect(&server, &client_for(&alice)).is_err());
    assert!(connect(&server, &client_config(None, RawPublicKeyVerifier::any())).is_err());

    // The same works for the servers a client accepts
    let servers = PeerKeys::new([]);
    let client = client_config(None, RawPublicKeyVerifier::only_set(servers.clone()));
    let open_server = server_config(&server_key, RawPublicKeyVerifier::any());
    assert!(connect(&open_server, &client).is_err());
    servers.insert(&server_key.verifying_key());
    assert!(connect(&open_server, &client).is_ok());
}

#[test]
fn test_resumption_with_shared_client_config() {
    // One client config pinning two different servers, both dialled under the same name
    // (which the README advises against): rustls keys the client's session cache by server
    // name, so the client offers one server's ticket to the other.
    let key_a = generate_signing_key();
    let key_b = generate_signing_key();
    let server_a = server_config(&key_a, RawPublicKeyVerifier::any());
    let server_b = server_config(&key_b, RawPublicKeyVerifier::any());
    let client = client_config(
        None,
        RawPublicKeyVerifier::only([key_a.verifying_key(), key_b.verifying_key()]),
    );

    let (mut s, mut c) = handshake(server_a.clone(), client.clone()).unwrap();
    deliver_post_handshake(&mut s, &mut c);
    assert_eq!(c.handshake_kind(), Some(rustls::HandshakeKind::Full));
    assert_eq!(crate::peer_public_key(&c), Some(key_a.verifying_key()));

    // B cannot use A's ticket: a full handshake, in which B authenticates as itself
    let (mut s, mut c) = handshake(server_b.clone(), client.clone()).unwrap();
    deliver_post_handshake(&mut s, &mut c);
    assert_eq!(c.handshake_kind(), Some(rustls::HandshakeKind::Full));
    assert_eq!(crate::peer_public_key(&c), Some(key_b.verifying_key()));

    // Whichever server answers next, the identity reported is the one that proved itself:
    // a resumed session reports the key from its own original handshake
    for (server, key) in [
        (&server_a, &key_a),
        (&server_b, &key_b),
        (&server_a, &key_a),
    ] {
        let (mut s, mut c) = handshake(server.clone(), client.clone()).unwrap();
        deliver_post_handshake(&mut s, &mut c);
        assert_eq!(crate::peer_public_key(&c), Some(key.verifying_key()));
    }
}

#[test]
fn test_peer_public_key_and_optional_client_auth() {
    let server_key = generate_signing_key();
    let client_key = generate_signing_key();

    // Each side learns the other's key
    let (server, client) = handshake(
        server_config(&server_key, RawPublicKeyVerifier::any()),
        client_config(
            Some(&client_key),
            RawPublicKeyVerifier::only([server_key.verifying_key()]),
        ),
    )
    .unwrap();
    assert_eq!(
        crate::peer_public_key(&server),
        Some(client_key.verifying_key())
    );
    assert_eq!(
        crate::peer_public_key(&client),
        Some(server_key.verifying_key())
    );

    // A client without a key is accepted when client auth is optional
    let (server, _client) = handshake(
        server_config(&server_key, RawPublicKeyVerifier::any()),
        client_config(
            None,
            RawPublicKeyVerifier::only([server_key.verifying_key()]),
        ),
    )
    .unwrap();
    assert_eq!(crate::peer_public_key(&server), None);

    // ...but rejected when the server requires a specific client
    let err = handshake(
        server_config(
            &server_key,
            RawPublicKeyVerifier::only([client_key.verifying_key()]),
        ),
        client_config(
            None,
            RawPublicKeyVerifier::only([server_key.verifying_key()]),
        ),
    )
    .unwrap_err();
    assert_eq!(err, rustls::Error::NoCertificatesPresented);
}

/// A policy restricted to one cipher suite and one key exchange group
fn policy(
    suite: rustls::SupportedCipherSuite,
    group: &'static dyn rustls::crypto::SupportedKxGroup,
) -> crate::Policy {
    crate::Policy::all()
        .with_cipher_suites([suite])
        .with_kx_groups([group])
}

#[test]
fn test_data_transfer_blake3_x25519() {
    data_transfer(crate::TLS13_CHACHA20_POLY1305_BLAKE3, crate::kx::X25519);
}

#[test]
fn test_data_transfer_chacha20_x25519() {
    data_transfer(crate::TLS13_CHACHA20_POLY1305_SHA256, crate::kx::X25519);
}

#[test]
fn test_data_transfer_aes256_x25519() {
    data_transfer(crate::TLS13_AES_256_GCM_SHA384, crate::kx::X25519);
}

#[test]
fn test_data_transfer_aes128_x25519() {
    data_transfer(crate::TLS13_AES_128_GCM_SHA256, crate::kx::X25519);
}

#[test]
fn test_data_transfer_blake3_mlkem1024() {
    data_transfer(crate::TLS13_CHACHA20_POLY1305_BLAKE3, crate::kx::MLKEM1024);
}

#[test]
fn test_data_transfer_chacha20_mlkem1024() {
    data_transfer(crate::TLS13_CHACHA20_POLY1305_SHA256, crate::kx::MLKEM1024);
}

#[test]
fn test_data_transfer_aes256_mlkem1024() {
    data_transfer(crate::TLS13_AES_256_GCM_SHA384, crate::kx::MLKEM1024);
}

#[test]
fn test_data_transfer_aes128_mlkem1024() {
    data_transfer(crate::TLS13_AES_128_GCM_SHA256, crate::kx::MLKEM1024);
}

#[test]
fn test_data_transfer_blake3_hybrid() {
    data_transfer(
        crate::TLS13_CHACHA20_POLY1305_BLAKE3,
        crate::kx::SECP384R1MLKEM1024,
    );
}

#[test]
fn test_data_transfer_chacha20_hybrid() {
    data_transfer(
        crate::TLS13_CHACHA20_POLY1305_SHA256,
        crate::kx::SECP384R1MLKEM1024,
    );
}

#[test]
fn test_data_transfer_aes256_hybrid() {
    data_transfer(
        crate::TLS13_AES_256_GCM_SHA384,
        crate::kx::SECP384R1MLKEM1024,
    );
}

#[test]
fn test_data_transfer_aes128_hybrid() {
    data_transfer(
        crate::TLS13_AES_128_GCM_SHA256,
        crate::kx::SECP384R1MLKEM1024,
    );
}

#[test]
fn test_data_transfer_blake3_p384() {
    data_transfer(crate::TLS13_CHACHA20_POLY1305_BLAKE3, crate::kx::SECP384R1);
}

#[test]
fn test_data_transfer_chacha20_p384() {
    data_transfer(crate::TLS13_CHACHA20_POLY1305_SHA256, crate::kx::SECP384R1);
}

#[test]
fn test_data_transfer_aes256_p384() {
    data_transfer(crate::TLS13_AES_256_GCM_SHA384, crate::kx::SECP384R1);
}

#[test]
fn test_data_transfer_aes128_p384() {
    data_transfer(crate::TLS13_AES_128_GCM_SHA256, crate::kx::SECP384R1);
}

#[test]
fn test_data_transfer_blake3_p521() {
    data_transfer(crate::TLS13_CHACHA20_POLY1305_BLAKE3, crate::kx::SECP521R1);
}

#[test]
fn test_data_transfer_chacha20_p521() {
    data_transfer(crate::TLS13_CHACHA20_POLY1305_SHA256, crate::kx::SECP521R1);
}

#[test]
fn test_data_transfer_aes256_p521() {
    data_transfer(crate::TLS13_AES_256_GCM_SHA384, crate::kx::SECP521R1);
}

#[test]
fn test_data_transfer_aes128_p521() {
    data_transfer(crate::TLS13_AES_128_GCM_SHA256, crate::kx::SECP521R1);
}

#[test]
fn test_data_transfer_aes256sha512_mlkem1024() {
    data_transfer(crate::TLS13_AES_256_GCM_SHA512, crate::kx::MLKEM1024);
}

#[test]
fn test_data_transfer_aes256sha512_hybrid() {
    data_transfer(
        crate::TLS13_AES_256_GCM_SHA512,
        crate::kx::SECP384R1MLKEM1024,
    );
}

#[test]
fn test_data_transfer_aes256sha512_p521() {
    data_transfer(crate::TLS13_AES_256_GCM_SHA512, crate::kx::SECP521R1);
}

#[test]
fn test_data_transfer_aes256sha512_p384() {
    data_transfer(crate::TLS13_AES_256_GCM_SHA512, crate::kx::SECP384R1);
}

#[test]
fn test_data_transfer_aes256sha512_x25519() {
    data_transfer(crate::TLS13_AES_256_GCM_SHA512, crate::kx::X25519);
}

#[test]
fn test_data_transfer_chacha20sha512_mlkem1024() {
    data_transfer(crate::TLS13_CHACHA20_POLY1305_SHA512, crate::kx::MLKEM1024);
}

#[test]
fn test_data_transfer_chacha20sha512_hybrid() {
    data_transfer(
        crate::TLS13_CHACHA20_POLY1305_SHA512,
        crate::kx::SECP384R1MLKEM1024,
    );
}

#[test]
fn test_data_transfer_chacha20sha512_p521() {
    data_transfer(crate::TLS13_CHACHA20_POLY1305_SHA512, crate::kx::SECP521R1);
}

#[test]
fn test_data_transfer_chacha20sha512_p384() {
    data_transfer(crate::TLS13_CHACHA20_POLY1305_SHA512, crate::kx::SECP384R1);
}

#[test]
fn test_data_transfer_chacha20sha512_x25519() {
    data_transfer(crate::TLS13_CHACHA20_POLY1305_SHA512, crate::kx::X25519);
}

#[test]
fn test_data_transfer_blake3_mlkem768() {
    data_transfer(crate::TLS13_CHACHA20_POLY1305_BLAKE3, crate::kx::MLKEM768);
}

#[test]
fn test_data_transfer_chacha20_mlkem768() {
    data_transfer(crate::TLS13_CHACHA20_POLY1305_SHA256, crate::kx::MLKEM768);
}

#[test]
fn test_data_transfer_aes256_mlkem768() {
    data_transfer(crate::TLS13_AES_256_GCM_SHA384, crate::kx::MLKEM768);
}

#[test]
fn test_data_transfer_aes128_mlkem768() {
    data_transfer(crate::TLS13_AES_128_GCM_SHA256, crate::kx::MLKEM768);
}

#[test]
fn test_data_transfer_aes256sha512_mlkem768() {
    data_transfer(crate::TLS13_AES_256_GCM_SHA512, crate::kx::MLKEM768);
}

#[test]
fn test_data_transfer_chacha20sha512_mlkem768() {
    data_transfer(crate::TLS13_CHACHA20_POLY1305_SHA512, crate::kx::MLKEM768);
}

#[test]
fn test_data_transfer_blake3_x25519mlkem768() {
    data_transfer(
        crate::TLS13_CHACHA20_POLY1305_BLAKE3,
        crate::kx::X25519MLKEM768,
    );
}

#[test]
fn test_data_transfer_chacha20_x25519mlkem768() {
    data_transfer(
        crate::TLS13_CHACHA20_POLY1305_SHA256,
        crate::kx::X25519MLKEM768,
    );
}

#[test]
fn test_data_transfer_aes256_x25519mlkem768() {
    data_transfer(crate::TLS13_AES_256_GCM_SHA384, crate::kx::X25519MLKEM768);
}

#[test]
fn test_data_transfer_aes128_x25519mlkem768() {
    data_transfer(crate::TLS13_AES_128_GCM_SHA256, crate::kx::X25519MLKEM768);
}

#[test]
fn test_data_transfer_aes256sha512_x25519mlkem768() {
    data_transfer(crate::TLS13_AES_256_GCM_SHA512, crate::kx::X25519MLKEM768);
}

#[test]
fn test_data_transfer_chacha20sha512_x25519mlkem768() {
    data_transfer(
        crate::TLS13_CHACHA20_POLY1305_SHA512,
        crate::kx::X25519MLKEM768,
    );
}

/// Mutually authenticate, then transfer data both ways, using exactly this cipher
/// suite and key exchange group
#[test]
fn test_data_transfer_blake3_p256() {
    data_transfer(crate::TLS13_CHACHA20_POLY1305_BLAKE3, crate::kx::SECP256R1);
}

#[test]
fn test_data_transfer_aes128_p256() {
    data_transfer(crate::TLS13_AES_128_GCM_SHA256, crate::kx::SECP256R1);
}

#[test]
fn test_data_transfer_blake3_secp256r1mlkem768() {
    data_transfer(
        crate::TLS13_CHACHA20_POLY1305_BLAKE3,
        crate::kx::SECP256R1MLKEM768,
    );
}

#[test]
fn test_data_transfer_aes256_secp256r1mlkem768() {
    data_transfer(
        crate::TLS13_AES_256_GCM_SHA384,
        crate::kx::SECP256R1MLKEM768,
    );
}

#[test]
fn test_data_transfer_aes256sha512_secp256r1mlkem768() {
    data_transfer(
        crate::TLS13_AES_256_GCM_SHA512,
        crate::kx::SECP256R1MLKEM768,
    );
}

fn data_transfer(
    suite: rustls::SupportedCipherSuite,
    group: &'static dyn rustls::crypto::SupportedKxGroup,
) {
    use rustls::KeyLogFile;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};

    pub const ALPN: &[u8] = b"testing";

    let server_signing_key = generate_signing_key();
    let server_verifying_key = server_signing_key.verifying_key();
    let client_signing_key = generate_signing_key();
    let client_verifying_key = client_signing_key.verifying_key();

    let server_config = {
        let mut server_config = policy(suite, group)
            .server_config(
                &server_signing_key,
                RawPublicKeyVerifier::only([client_verifying_key.clone()]),
            )
            .unwrap();
        server_config.alpn_protocols = vec![ALPN.to_vec()];
        server_config.key_log = Arc::new(KeyLogFile::new());
        Arc::new(server_config)
    };

    let client_config = {
        let mut client_config = policy(suite, group)
            .client_config(
                Some(&client_signing_key),
                RawPublicKeyVerifier::only([server_verifying_key.clone()]),
            )
            .unwrap();
        client_config.alpn_protocols = vec![ALPN.to_vec()];
        Arc::new(client_config)
    };

    const LEN: usize = 1369;

    // Let the OS pick a port, so tests can run in parallel
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    // Server:
    let server_handle = std::thread::spawn(move || {
        let (mut tcp_stream, _) = listener.accept().unwrap();
        let mut conn = rustls::ServerConnection::new(server_config).unwrap();
        let mut tls = rustls::Stream::new(&mut conn, &mut tcp_stream);

        // Write test data over TLS
        for l in 0..99 {
            let msg: Vec<u8> = (0..LEN).map(|i| ((l * LEN + i) % 256) as u8).collect();
            tls.write_all(&msg).unwrap();
            if l % 3 == 0 {
                // only flush sometimes
                tls.flush().unwrap();
            }
        }
        tls.conn.send_close_notify();
        tls.flush().unwrap();

        let mut bye = [0; 3];
        tls.read_exact(&mut bye).unwrap();
        assert_eq!(&bye, b"BYE");

        crate::peer_public_key(tls.conn)
    });

    let server_name = "alt-tls.invalid".try_into().unwrap();
    let mut conn = rustls::ClientConnection::new(client_config, server_name).unwrap();
    let mut sock = TcpStream::connect(addr).unwrap();
    let mut tls = rustls::Stream::new(&mut conn, &mut sock);

    let mut received = Vec::new();
    tls.read_to_end(&mut received).unwrap();

    assert_eq!(
        tls.conn.negotiated_cipher_suite().map(|s| s.suite()),
        Some(suite.suite())
    );
    assert_eq!(
        tls.conn.negotiated_key_exchange_group().map(|g| g.name()),
        Some(group.name())
    );
    assert_eq!(crate::peer_public_key(tls.conn), Some(server_verifying_key));

    let len = received.len();
    eprintln!("Received {len} bytes");
    assert_eq!(len, 99 * LEN, "Did not receive all the data");
    let proper: Vec<u8> = (0..len).map(|i| (i % 256) as u8).collect();

    tls.write_all(b"BYE").unwrap();
    tls.conn.send_close_notify();
    tls.flush().unwrap();

    let seen_client = server_handle.join().unwrap();
    assert_eq!(seen_client, Some(client_verifying_key));

    // Compare received and proper
    for i in 0..proper.len() {
        assert!(received[i] == proper[i], "Fails at byte {i}");
    }
}

// The constructors written for no_std must keep working when `std` is enabled, so that a
// no_std library still compiles when another crate in the build enables alt-tls's `std`.
#[test]
fn test_portable_constructors_with_std() {
    use crate::sync::StdMakeMutex;

    let key = generate_signing_key();
    let keys = crate::PeerKeys::with_mutex::<StdMakeMutex>([key.verifying_key()]);
    assert!(keys.contains(&key.verifying_key()));

    let clock: Arc<dyn rustls::time_provider::TimeProvider> =
        Arc::new(rustls::time_provider::DefaultTimeProvider);
    let ticketer = crate::Ticketer::with_clock::<StdMakeMutex>(clock).unwrap();
    let ticket = ticketer.encrypt(b"session").unwrap();
    assert_eq!(ticketer.decrypt(&ticket).unwrap(), b"session");
}
