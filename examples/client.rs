//! Connects to `examples/server.rs` with TLS 1.3, trusting only the server's
//! known public key.

use alt_tls::{RawPublicKeyVerifier, SignatureAlgorithm, SigningKey, VerifyingKey};
use std::io::{Read, Write, stdout};
use std::net::TcpStream;
use std::sync::Arc;

const PORT: u16 = 4433;

// The server is identified by its public key alone: no certificate, no CA, no name.
const SERVER_PUBLIC_KEY_PEM: &str = include_str!("server_public_key.pem");

fn main() -> Result<(), Box<dyn std::error::Error>> {
    env_logger::init();

    let server_key = VerifyingKey::from_pem(SERVER_PUBLIC_KEY_PEM)?;

    // The client authenticates too, with a throwaway identity. The server key is
    // ML-DSA-87; peers may use different signature algorithms.
    let client_key = SigningKey::generate(SignatureAlgorithm::Ed25519)?;

    let mut client_config =
        alt_tls::client_config(Some(&client_key), RawPublicKeyVerifier::only([server_key]))?;
    client_config.key_log = Arc::new(rustls::KeyLogFile::new());

    // The server name is not used for authentication with raw public keys
    let server_name = "localhost".try_into()?;
    let mut conn = rustls::ClientConnection::new(Arc::new(client_config), server_name)?;
    let mut sock = TcpStream::connect(("::1", PORT))?;
    let mut tls = rustls::Stream::new(&mut conn, &mut sock);
    tls.write_all(
        concat!(
            "GET / HTTP/1.1\r\n",
            "Host: localhost\r\n",
            "Connection: close\r\n",
            "Accept-Encoding: identity\r\n",
            "\r\n"
        )
        .as_bytes(),
    )?;

    eprintln!(
        "Cipher suite: {:?}, key exchange: {:?}",
        tls.conn.negotiated_cipher_suite().map(|s| s.suite()),
        tls.conn.negotiated_key_exchange_group().map(|g| g.name()),
    );

    let mut plaintext = Vec::new();
    tls.read_to_end(&mut plaintext)?;
    stdout().write_all(&plaintext)?;

    Ok(())
}
