//! Generate a new Ed25519 identity and print it.

use alt_tls::{SignatureAlgorithm, SigningKey};

fn main() {
    eprintln!("WARNING: This just prints secrets to your console. Use as example only.\n");

    let signing_key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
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
