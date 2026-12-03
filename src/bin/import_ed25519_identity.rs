//! Import an Ed25519 identity from its 32-byte seed (hex) and print it.

fn main() {
    eprintln!("WARNING: This just prints secrets to your console. Use as example only.\n");

    let seed_hex = std::env::args()
        .nth(1)
        .expect("USAGE: import_ed25519_identity <hex_seed>");
    let seed: [u8; 32] = hex::decode(seed_hex.trim())
        .expect("seed must be hex")
        .try_into()
        .expect("seed must be exactly 32 bytes");
    let signing_key = alt_tls::signing_key_from_seed(&seed);
    print_identity(&signing_key);
}

fn print_identity(signing_key: &alt_tls::SigningKey) {
    println!(
        "PRIVATE SIGNING KEY SEED (hex):\n{}\n",
        hex::encode(alt_tls::signing_key_seed(signing_key).as_slice())
    );
    println!(
        "PUBLIC VERIFYING KEY (hex):\n{}\n",
        hex::encode(signing_key.verifying_key().as_bytes())
    );
    println!(
        "PRIVATE SIGNING KEY (pem, pkcs8):\n{}",
        alt_tls::signing_key_to_pem(signing_key).unwrap().as_str()
    );
    println!(
        "PUBLIC VERIFYING KEY (pem, spki):\n{}",
        alt_tls::public_key_to_pem(&signing_key.verifying_key()).unwrap()
    );
}
