//! Import an identity from its seed (hex) and print it. The seed is 32 bytes for
//! Ed25519 and ML-DSA, and the private scalar (48 or 66 bytes) for ECDSA.
//!
//! Usage: `import_identity <ed25519 | ml-dsa-87 | ml-dsa-65 | ml-dsa-44 | ecdsa-p384 | ecdsa-p521> <hex_seed>`

use alt_tls::{SignatureAlgorithm, SigningKey};

fn main() {
    let usage = format!("USAGE: import_identity <{ALGORITHMS}> <hex_seed>");
    let mut args = std::env::args().skip(1);
    let algorithm = args
        .next()
        .and_then(|a| parse_algorithm(&a))
        .unwrap_or_else(|| panic!("{usage}"));
    let seed_hex = args.next().unwrap_or_else(|| panic!("{usage}"));

    eprintln!("WARNING: This just prints secrets to your console. Use as example only.\n");

    let seed = hex::decode(seed_hex.trim()).expect("seed must be hex");
    let signing_key = SigningKey::from_seed(algorithm, &seed)
        .expect("seed must be the right length (and, for ECDSA, in range)");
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
