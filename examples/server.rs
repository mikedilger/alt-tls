use alt_tls::SigningKey;
use ed25519_dalek::pkcs8::DecodePrivateKey;
use rustls::ServerConfig;
use rustls::server::{Acceptor, AlwaysResolvesServerRawPublicKeys};
use std::io::Write;
use std::sync::Arc;

const PORT: u32 = 4433;

// PRIVATE
// 0c90fcd81bc1860730c7a6e376681cf5313e6117d796bf89a7cd28dba7d68366

// PUBLIC
// 4ce5c72e946f0de39f431ae371c8b29b3d9eec992e71c53fb79f7022c0f2d0a0

const PRIVATE_KEY_PEM: &str = "
-----BEGIN PRIVATE KEY-----
MFECAQEwBQYDK2VwBCIEIAyQ/NgbwYYHMMem43ZoHPUxPmEX15a/iafNKNun1oNm
gSEATOXHLpRvDeOfQxrjcciymz2e7JkuccU/t59wIsDy0KA=
-----END PRIVATE KEY-----
";

fn main() -> Result<(), Box<dyn std::error::Error>> {
    env_logger::init();

    let server_config = {
        let signing_key = SigningKey::from_pkcs8_pem(PRIVATE_KEY_PEM)?;

        // Present our public key as an RFC 7250 raw public key, not a certificate
        let mut server_config = ServerConfig::builder_with_provider(alt_tls::provider().into())
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(AlwaysResolvesServerRawPublicKeys::new(
                alt_tls::certified_key(&signing_key),
            )));

        server_config.key_log = Arc::new(rustls::KeyLogFile::new());

        Arc::new(server_config)
    };

    let listener = std::net::TcpListener::bind(format!("[::]:{}", PORT)).unwrap();
    for stream in listener.incoming() {
        let mut stream = stream.unwrap();
        let mut acceptor = Acceptor::default();

        let accepted = loop {
            acceptor.read_tls(&mut stream).unwrap();
            if let Some(accepted) = acceptor.accept().unwrap() {
                break accepted;
            }
        };

        match accepted.into_connection(server_config.clone()) {
            Ok(mut conn) => {
                let msg = concat!(
                    "HTTP/1.1 200 OK\r\n",
                    "Connection: Closed\r\n",
                    "Content-Type: text/html\r\n",
                    "\r\n",
                    "<h1>Hello World!</h1>\r\n"
                )
                .as_bytes();

                // Note: do not use `unwrap()` on IO in real programs!
                conn.writer().write_all(msg).unwrap();
                conn.write_tls(&mut stream).unwrap();
                conn.complete_io(&mut stream).unwrap();

                conn.send_close_notify();
                conn.write_tls(&mut stream).unwrap();
                conn.complete_io(&mut stream).unwrap();
            }
            Err((err, _)) => {
                eprintln!("{err}");
            }
        }
    }

    Ok(())
}
