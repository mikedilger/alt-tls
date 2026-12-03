//! A tiny HTTPS-ish server using TLS 1.3 with raw public keys.
//!
//! Run with `cargo run --example server`, then `cargo run --example client`.

use alt_tls::RawPublicKeyVerifier;
use std::io::{Read, Write};
use std::sync::Arc;

const PORT: u16 = 4433;

// Demo identity only: this key is public, never use it for anything real.
// Generate your own with `cargo run --bin generate_ed25519_identity`.
const PRIVATE_KEY_PEM: &str = include_str!("server_private_key.pem");

fn main() -> Result<(), Box<dyn std::error::Error>> {
    env_logger::init();

    let signing_key = alt_tls::signing_key_from_pem(PRIVATE_KEY_PEM)?;

    // Accept any client key (client auth is then optional); after the handshake we
    // log which key the client used, if any. Use `RawPublicKeyVerifier::only(...)`
    // to restrict to known clients.
    let mut server_config = alt_tls::server_config(&signing_key, RawPublicKeyVerifier::any())?;
    server_config.key_log = Arc::new(rustls::KeyLogFile::new());
    let server_config = Arc::new(server_config);

    let listener = std::net::TcpListener::bind(("::", PORT))?;
    eprintln!("Listening on port {PORT}");
    for stream in listener.incoming() {
        let mut stream = stream?;
        let mut conn = rustls::ServerConnection::new(server_config.clone())?;
        let mut tls = rustls::Stream::new(&mut conn, &mut stream);

        // Read the request headers first (this also completes the handshake).
        // Closing with the request unread would make the OS reset the connection.
        if let Err(e) = read_request(&mut tls) {
            eprintln!("handshake/read failed: {e}");
            continue;
        }

        let msg = concat!(
            "HTTP/1.1 200 OK\r\n",
            "Connection: Closed\r\n",
            "Content-Type: text/html\r\n",
            "\r\n",
            "<h1>Hello World!</h1>\r\n"
        );
        if let Err(e) = tls.write_all(msg.as_bytes()) {
            eprintln!("write failed: {e}");
            continue;
        }

        let suite = tls.conn.negotiated_cipher_suite().map(|s| s.suite());
        let group = tls.conn.negotiated_key_exchange_group().map(|g| g.name());
        let client = alt_tls::peer_public_key(tls.conn).map(|k| {
            // A short fingerprint of the client's key, as a human-readable label
            let spki = alt_tls::public_key_spki(&k);
            blake3::hash(spki.as_ref()).to_hex()[..16].to_string()
        });
        eprintln!("suite={suite:?} group={group:?} client_key={client:?}");

        tls.conn.send_close_notify();
        let _ = tls.flush();
    }

    Ok(())
}

/// Read until the end of the HTTP request headers
fn read_request(tls: &mut impl Read) -> std::io::Result<()> {
    let mut request = Vec::new();
    let mut buf = [0u8; 1024];
    while !request.ends_with(b"\r\n\r\n") {
        let n = tls.read(&mut buf)?;
        if n == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        request.extend_from_slice(&buf[..n]);
    }
    Ok(())
}
