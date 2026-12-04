//! Generate a new identity and print it.
//!
//! Usage: `generate_identity <ed25519 | ml-dsa-87 | ml-dsa-65 | ml-dsa-44 | ecdsa-p384 | ecdsa-p521>`

use alt_tls::{SignatureAlgorithm, SigningKey};

fn main() {
    let usage = format!("USAGE: generate_identity <{ALGORITHMS}>");
    let algorithm = std::env::args()
        .nth(1)
        .and_then(|a| parse_algorithm(&a))
        .unwrap_or_else(|| panic!("{usage}"));

    eprintln!("WARNING: This just prints secrets to your console. Use as example only.\n");

    let signing_key = SigningKey::generate(algorithm).unwrap();
    print_identity(&signing_key);
}

const ALGORITHMS: &str = "ed25519 | ml-dsa-87 | ml-dsa-65 | ml-dsa-44 | ecdsa-p384 | ecdsa-p521";

fn parse_algorithm(name: &str) -> Option<SignatureAlgorithm> {
    match name {
        "ed25519" => Some(SignatureAlgorithm::Ed25519),
        "ml-dsa-87" => Some(SignatureAlgorithm::MlDsa87),
        "ml-dsa-65" => Some(SignatureAlgorithm::MlDsa65),
        "ml-dsa-44" => Some(SignatureAlgorithm::MlDsa44),
        "ecdsa-p384" => Some(SignatureAlgorithm::EcdsaP384Sha384),
        "ecdsa-p521" => Some(SignatureAlgorithm::EcdsaP521Sha512),
        _ => None,
    }
}

fn print_identity(signing_key: &SigningKey) {
    let verifying_key = signing_key.verifying_key();
    println!("ALGORITHM: {:?}\n", signing_key.algorithm());
    println!(
        "PRIVATE SIGNING KEY SEED (hex):\n{}\n",
        hex_encode(&signing_key.seed())
    );
    println!(
        "PUBLIC VERIFYING KEY (hex):\n{}\n",
        hex_encode(&verifying_key.to_bytes())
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

/// Lowercase hex. (Written out here so that the library need not depend on a hex crate
/// just for these binaries.)
fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
