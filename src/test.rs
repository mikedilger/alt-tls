use rustls::{ClientConfig, ServerConfig};
use std::sync::Arc;

use crate::{RawPublicKeyVerifier, SigningKey};

fn generate_signing_key() -> SigningKey {
    crate::generate_signing_key().unwrap()
}

#[test]
fn test_key_conversions() {
    use ed25519_dalek::pkcs8::EncodePublicKey;

    let sk = generate_signing_key();
    let vk = sk.verifying_key();

    // seed roundtrip
    let seed = crate::signing_key_seed(&sk);
    assert_eq!(crate::signing_key_from_seed(&seed).verifying_key(), vk);

    // private PEM roundtrip
    let pem = crate::signing_key_to_pem(&sk).unwrap();
    assert!(pem.starts_with("-----BEGIN PRIVATE KEY-----"));
    assert_eq!(
        crate::signing_key_from_pem(&pem).unwrap().verifying_key(),
        vk
    );

    // private DER loads through the rustls KeyProvider
    let der = crate::signing_key_to_der(&sk).unwrap();
    use rustls::crypto::KeyProvider;
    let loaded = crate::Provider.load_private_key(der).unwrap();
    assert_eq!(loaded.public_key().unwrap(), crate::public_key_spki(&vk));

    // public PEM roundtrip
    let pub_pem = crate::public_key_to_pem(&vk).unwrap();
    assert!(pub_pem.starts_with("-----BEGIN PUBLIC KEY-----"));
    assert_eq!(crate::public_key_from_pem(&pub_pem).unwrap(), vk);

    // Our SPKI matches ed25519-dalek's encoding, and round trips
    let spki = crate::public_key_spki(&vk);
    assert_eq!(spki.as_ref(), vk.to_public_key_der().unwrap().as_bytes());
    assert_eq!(crate::public_key_from_spki(spki.as_ref()).unwrap(), vk);

    // Garbage is rejected
    assert!(crate::public_key_from_spki(&spki.as_ref()[1..]).is_err());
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
        client_config(Some(&client_key), RawPublicKeyVerifier::only([stranger])),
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

/// A provider restricted to one cipher suite and one key exchange group
fn provider(
    suite: rustls::SupportedCipherSuite,
    group: &'static dyn rustls::crypto::SupportedKxGroup,
) -> rustls::crypto::CryptoProvider {
    let mut p = crate::configured_provider(vec![suite]);
    p.kx_groups = vec![group];
    p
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

/// Mutually authenticate, then transfer data both ways, using exactly this cipher
/// suite and key exchange group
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
        let mut server_config = crate::server_config_with_provider(
            provider(suite, group),
            &server_signing_key,
            RawPublicKeyVerifier::only([client_verifying_key]),
        )
        .unwrap();
        server_config.alpn_protocols = vec![ALPN.to_vec()];
        server_config.key_log = Arc::new(KeyLogFile::new());
        Arc::new(server_config)
    };

    let client_config = {
        let mut client_config = crate::client_config_with_provider(
            provider(suite, group),
            Some(&client_signing_key),
            RawPublicKeyVerifier::only([server_verifying_key]),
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
