use alt_tls::RawPublicKeyVerifier;
use std::io::{Read, Write, stdout};
use std::net::TcpStream;
use std::sync::Arc;

const PORT: u32 = 4433;

// The public key of examples/server.rs
const SERVER_PUBLIC_KEY_PEM: &str = "
-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEATOXHLpRvDeOfQxrjcciymz2e7JkuccU/t59wIsDy0KA=
-----END PUBLIC KEY-----
";

fn main() -> Result<(), Box<dyn std::error::Error>> {
    env_logger::init();

    // The server is identified by its public key alone: no certificate, no CA, no name.
    let server_public_key = alt_tls::public_key_from_pem(SERVER_PUBLIC_KEY_PEM)?;

    let mut client_config =
        alt_tls::client_config(None, RawPublicKeyVerifier::only([server_public_key]))?;
    client_config.key_log = Arc::new(rustls::KeyLogFile::new());
    let client_config = Arc::new(client_config);

    let server_name = "localhost".try_into().unwrap();
    let mut conn = rustls::ClientConnection::new(client_config.clone(), server_name).unwrap();
    let mut sock = TcpStream::connect(format!("[::]:{}", PORT)).unwrap();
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
    )
    .unwrap();
    let ciphersuite = tls.conn.negotiated_cipher_suite().unwrap();
    writeln!(
        &mut std::io::stderr(),
        "Current ciphersuite: {:?}",
        ciphersuite.suite()
    )
    .unwrap();
    let mut plaintext = Vec::new();
    tls.read_to_end(&mut plaintext).unwrap();
    stdout().write_all(&plaintext).unwrap();

    Ok(())
}
