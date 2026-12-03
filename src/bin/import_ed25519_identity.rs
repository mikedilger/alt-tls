//! Import an Ed25519 identity from its 32-byte seed (hex) and print it.

use alt_tls::{SignatureAlgorithm, SigningKey};

fn main() {
    eprintln!("WARNING: This just prints secrets to your console. Use as example only.\n");

    let seed_hex = std::env::args()
        .nth(1)
        .expect("USAGE: import_ed25519_identity <hex_seed>");
    let seed = hex::decode(seed_hex.trim()).expect("seed must be hex");
    let signing_key = SigningKey::from_seed(SignatureAlgorithm::Ed25519, &seed)
        .expect("seed must be exactly 32 bytes");
    print_identity(&signing_key);
}

fn print_identity(signing_key: &SigningKey) {
    let verifying_key = signing_key.verifying_key();
    println!(
        "PRIVATE SIGNING KEY SEED (hex):\n{}\n",
        hex::encode(&*signing_key.seed())
    );
    println!(
        "PUBLIC VERIFYING KEY (hex):\n{}\n",
        hex::encode(verifying_key.to_bytes())
    );
    println!(
        "PRIVATE SIGNING KEY (pem, pkcs8):\n{}",
        signing_key.to_pem().unwrap().as_str()
    );
    println!(
        "PUBLIC VERIFYING KEY (pem, spki):\n{}",
        verifying_key.to_pem().unwrap()
    );
}
