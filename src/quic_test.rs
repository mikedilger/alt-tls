//! QUIC end to end: the TLS 1.3 handshake as QUIC runs it (rustls' `quic` API, with the
//! handshake messages carried in memory rather than in CRYPTO frames), then packets
//! protected by one side's keys and opened with the other's.

use std::sync::Arc;

use rustls::quic::{
    ClientConnection, Connection, DirectionalKeys, HeaderProtectionKey, KeyChange, Keys, PacketKey,
    Secrets, ServerConnection, Space, Version,
};
use rustls::{ClientConfig, ServerConfig, Side};

use crate::{Policy, RawPublicKeyVerifier, SignatureAlgorithm, SigningKey};

const ALPN: &[u8] = b"alt-tls-quic-test";
const CLIENT_PARAMS: &[u8] = b"client transport parameters";
const SERVER_PARAMS: &[u8] = b"server transport parameters";
const CONNECTION_ID: [u8; 8] = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];

/// The keys one side ends a handshake with
struct Established {
    conn: Connection,
    handshake: Keys,
    one_rtt: Keys,
    next: Secrets,
}

/// Pass everything `from` has to say to `to`, collecting `from`'s new keys
fn transfer(
    from: &mut Connection,
    to: &mut Connection,
    changes: &mut Vec<KeyChange>,
) -> Result<bool, rustls::Error> {
    let mut progressed = false;
    loop {
        let mut buf = Vec::new();
        let change = from.write_hs(&mut buf);
        if buf.is_empty() && change.is_none() {
            return Ok(progressed);
        }
        progressed = true;
        if !buf.is_empty() {
            // The data goes at the level of the keys `from` had before any change that
            // came with it: Initial, then Handshake, then 1-RTT
            let space = match changes.len() {
                0 => Space::Initial,
                1 => Space::Handshake,
                _ => Space::ApplicationData,
            };
            to.read_hs_in_space(&buf, space)?;
        }
        changes.extend(change);
    }
}

fn established(conn: Connection, changes: Vec<KeyChange>) -> Established {
    let mut handshake = None;
    let mut one_rtt = None;
    for change in changes {
        match change {
            KeyChange::Handshake { keys } => handshake = Some(keys),
            KeyChange::OneRtt { keys, next } => one_rtt = Some((keys, next)),
        }
    }
    let (one_rtt, next) = one_rtt.expect("1-RTT keys");
    Established {
        conn,
        handshake: handshake.expect("handshake keys"),
        one_rtt,
        next,
    }
}

/// Run a QUIC handshake in memory. Returns (client, server).
fn quic_handshake(
    client_config: ClientConfig,
    server_config: ServerConfig,
) -> Result<(Established, Established), rustls::Error> {
    let mut client_config = client_config;
    client_config.alpn_protocols = vec![ALPN.to_vec()];
    let mut server_config = server_config;
    server_config.alpn_protocols = vec![ALPN.to_vec()];

    let mut client = Connection::Client(ClientConnection::new(
        Arc::new(client_config),
        Version::V1,
        "localhost".try_into().unwrap(),
        CLIENT_PARAMS.to_vec(),
    )?);
    let mut server = Connection::Server(ServerConnection::new(
        Arc::new(server_config),
        Version::V1,
        SERVER_PARAMS.to_vec(),
    )?);

    let (mut client_changes, mut server_changes) = (Vec::new(), Vec::new());
    loop {
        let a = transfer(&mut client, &mut server, &mut client_changes)?;
        let b = transfer(&mut server, &mut client, &mut server_changes)?;
        if !a && !b {
            break;
        }
    }
    assert!(!client.is_handshaking() && !server.is_handshaking());
    Ok((
        established(client, client_changes),
        established(server, server_changes),
    ))
}

/// Protect a packet with the sender's keys, then open it with the receiver's.
/// `first` is the first header byte, saying long or short header and a 4 byte packet number.
fn send_packet(
    tx: (&dyn HeaderProtectionKey, &dyn PacketKey),
    rx: (&dyn HeaderProtectionKey, &dyn PacketKey),
    first: u8,
    packet_number: u32,
    plaintext: &[u8],
) {
    const PN_LEN: usize = 4;
    assert_eq!(first & 0x03, PN_LEN as u8 - 1);
    let mut header = vec![first];
    header.extend_from_slice(&CONNECTION_ID);
    let pn_offset = header.len();
    header.extend_from_slice(&packet_number.to_be_bytes());

    // Sender: encrypt the payload (the header is the AAD), then protect the header using a
    // sample of the ciphertext, which starts 4 bytes after the start of the packet number
    let mut payload = plaintext.to_vec();
    let tag =
        tx.1.encrypt_in_place(packet_number as u64, &header, &mut payload)
            .unwrap();
    assert_eq!(tag.as_ref().len(), tx.1.tag_len());
    let mut packet = header.clone();
    packet.extend_from_slice(&payload);
    packet.extend_from_slice(tag.as_ref());
    let sample_len = tx.0.sample_len();
    let sample = packet[pn_offset + 4..pn_offset + 4 + sample_len].to_vec();
    let (head, rest) = packet.split_at_mut(pn_offset);
    tx.0.encrypt_in_place(&sample, &mut head[0], &mut rest[..PN_LEN])
        .unwrap();

    // Nothing but the connection ID crosses in the clear
    if plaintext.len() >= 8 {
        assert!(!packet.windows(plaintext.len()).any(|w| w == plaintext));
    }
    assert_ne!(
        (packet[0], &packet[pn_offset..pn_offset + PN_LEN]),
        (header[0], &header[pn_offset..])
    );

    // A tampered packet does not open
    {
        let mut bad = packet.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        let (head, body) = bad.split_at_mut(pn_offset + PN_LEN);
        let sample = body[..sample_len].to_vec();
        let (first, pn) = head.split_at_mut(pn_offset);
        rx.0.decrypt_in_place(&sample, &mut first[0], pn).unwrap();
        assert!(
            rx.1.decrypt_in_place(packet_number as u64, head, body)
                .is_err()
        );
    }

    // Receiver: unprotect the header, then decrypt
    let (head, body) = packet.split_at_mut(pn_offset + PN_LEN);
    let sample = body[..rx.0.sample_len()].to_vec();
    {
        let (first, pn) = head.split_at_mut(pn_offset);
        rx.0.decrypt_in_place(&sample, &mut first[0], pn).unwrap();
    }
    assert_eq!(head, &header[..]);
    let received = u32::from_be_bytes(head[pn_offset..].try_into().unwrap());
    assert_eq!(received, packet_number);
    let opened = rx.1.decrypt_in_place(received as u64, head, body).unwrap();
    assert_eq!(opened, plaintext);
}

fn keys(k: &DirectionalKeys) -> (&dyn HeaderProtectionKey, &dyn PacketKey) {
    (&*k.header, &*k.packet)
}

/// Each side's keys open what the other side's protect, for both header forms
fn exchange_packets(client: &Keys, server: &Keys, first: u8) {
    for (n, message) in [&b"x"[..], b"hello over QUIC", &[0xA5; 1200]]
        .into_iter()
        .enumerate()
    {
        let pn = 0x0102_0300 + n as u32;
        send_packet(
            keys(&client.local),
            keys(&server.remote),
            first,
            pn,
            message,
        );
        send_packet(
            keys(&server.local),
            keys(&client.remote),
            first,
            pn,
            message,
        );
    }
}

const LONG_HEADER: u8 = 0xE3; // long header (handshake packet), 4 byte packet number
const SHORT_HEADER: u8 = 0x43; // short header (1-RTT packet), 4 byte packet number

fn peer_key(conn: &Connection) -> Option<crate::VerifyingKey> {
    match conn {
        Connection::Client(c) => crate::peer_public_key(c),
        Connection::Server(s) => crate::peer_public_key(s),
    }
}

fn negotiated_suite(conn: &Connection) -> Option<rustls::CipherSuite> {
    match conn {
        Connection::Client(c) => c.negotiated_cipher_suite(),
        Connection::Server(s) => s.negotiated_cipher_suite(),
    }
    .map(|s| s.suite())
}

#[test]
fn test_quic_every_cipher_suite_and_kx_group() {
    let server_key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let client_key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();

    for &suite in crate::ALL_CIPHER_SUITES {
        for &group in crate::kx::ALL_KX_GROUPS {
            // QUIC needs TLS13_AES_128_GCM_SHA256 for its Initial packets, whichever suite
            // is then negotiated: `suite` is preferred, so it is the one negotiated
            let policy = Policy::all()
                .with_cipher_suites([suite, crate::TLS13_AES_128_GCM_SHA256])
                .with_kx_groups([group]);
            let (mut client, mut server) = quic_handshake(
                policy
                    .client_config(
                        Some(&client_key),
                        RawPublicKeyVerifier::only([server_key.verifying_key()]),
                    )
                    .unwrap(),
                policy
                    .server_config(
                        &server_key,
                        RawPublicKeyVerifier::only([client_key.verifying_key()]),
                    )
                    .unwrap(),
            )
            .unwrap();

            assert_eq!(negotiated_suite(&client.conn), Some(suite.suite()));
            assert_eq!(negotiated_suite(&server.conn), Some(suite.suite()));

            // Raw public key authentication, both ways
            assert_eq!(peer_key(&client.conn), Some(server_key.verifying_key()));
            assert_eq!(peer_key(&server.conn), Some(client_key.verifying_key()));

            // Each side received the other's transport parameters
            assert_eq!(client.conn.quic_transport_parameters(), Some(SERVER_PARAMS));
            assert_eq!(server.conn.quic_transport_parameters(), Some(CLIENT_PARAMS));

            exchange_packets(&client.handshake, &server.handshake, LONG_HEADER);
            exchange_packets(&client.one_rtt, &server.one_rtt, SHORT_HEADER);

            // Key updates (RFC 9001 section 6): new packet keys, the same header keys
            for _ in 0..2 {
                let client_next = client.next.next_packet_keys();
                let server_next = server.next.next_packet_keys();
                send_packet(
                    (&*client.one_rtt.local.header, &*client_next.local),
                    (&*server.one_rtt.remote.header, &*server_next.remote),
                    SHORT_HEADER,
                    7,
                    b"after a key update",
                );
                send_packet(
                    (&*server.one_rtt.local.header, &*server_next.local),
                    (&*client.one_rtt.remote.header, &*client_next.remote),
                    SHORT_HEADER,
                    7,
                    b"after a key update",
                );
                // The old keys no longer open new packets
                let mut payload = b"after a key update".to_vec();
                let header = [SHORT_HEADER];
                let tag = client_next
                    .local
                    .encrypt_in_place(8, &header, &mut payload)
                    .unwrap();
                payload.extend_from_slice(tag.as_ref());
                assert!(
                    server
                        .one_rtt
                        .remote
                        .packet
                        .decrypt_in_place(8, &header, &mut payload)
                        .is_err()
                );
            }
        }
    }
}

#[test]
fn test_quic_post_quantum_identities() {
    // The defaults (BLAKE3 suite, SecP384r1MLKEM1024), with ML-DSA-87 keys on both sides and
    // optional client authentication
    let server_key = SigningKey::generate(SignatureAlgorithm::MlDsa87).unwrap();
    let client_key = SigningKey::generate(SignatureAlgorithm::MlDsa87).unwrap();
    let (client, server) = quic_handshake(
        crate::client_config(
            Some(&client_key),
            RawPublicKeyVerifier::only([server_key.verifying_key()]),
        )
        .unwrap(),
        crate::server_config(&server_key, RawPublicKeyVerifier::any()).unwrap(),
    )
    .unwrap();
    assert_eq!(
        negotiated_suite(&client.conn),
        Some(crate::TLS13_CHACHA20_POLY1305_BLAKE3.suite())
    );
    assert_eq!(peer_key(&client.conn), Some(server_key.verifying_key()));
    assert_eq!(peer_key(&server.conn), Some(client_key.verifying_key()));
    exchange_packets(&client.one_rtt, &server.one_rtt, SHORT_HEADER);
}

#[test]
fn test_quic_rejects_unpinned_peers() {
    let server_key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let client_key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let stranger = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();

    // The client pins a different server key
    assert!(
        quic_handshake(
            crate::client_config(
                Some(&client_key),
                RawPublicKeyVerifier::only([stranger.verifying_key()]),
            )
            .unwrap(),
            crate::server_config(&server_key, RawPublicKeyVerifier::any()).unwrap(),
        )
        .is_err()
    );

    // The server pins a different client key
    assert!(
        quic_handshake(
            crate::client_config(
                Some(&client_key),
                RawPublicKeyVerifier::only([server_key.verifying_key()]),
            )
            .unwrap(),
            crate::server_config(
                &server_key,
                RawPublicKeyVerifier::only([stranger.verifying_key()]),
            )
            .unwrap(),
        )
        .is_err()
    );
}

#[test]
fn test_quic_needs_aes_128_gcm_sha256() {
    // Without TLS13_AES_128_GCM_SHA256 there is nothing to protect Initial packets with,
    // and rustls refuses to start a QUIC connection
    let key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let policy = Policy::all().with_cipher_suites([crate::TLS13_AES_256_GCM_SHA384]);
    let result = quic_handshake(
        policy
            .client_config(None, RawPublicKeyVerifier::only([key.verifying_key()]))
            .unwrap(),
        policy
            .server_config(&key, RawPublicKeyVerifier::any())
            .unwrap(),
    );
    assert!(matches!(result, Err(rustls::Error::General(_))));
}

#[test]
fn test_quic_initial_keys() {
    // Initial packets are protected with keys derived from the client's destination
    // connection ID, always with AES-128-GCM and SHA-256 (RFC 9001 section 5.2)
    let suite = &crate::tls13::TLS13_AES_128_GCM_SHA256_INTERNAL;
    for version in [Version::V1, Version::V2] {
        let client = Keys::initial(
            version,
            suite,
            suite.quic.unwrap(),
            &CONNECTION_ID,
            Side::Client,
        );
        let server = Keys::initial(
            version,
            suite,
            suite.quic.unwrap(),
            &CONNECTION_ID,
            Side::Server,
        );
        exchange_packets(&client, &server, 0xC3);
    }
}
