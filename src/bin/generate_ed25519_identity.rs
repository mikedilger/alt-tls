//! Generate a new Ed25519 identity and print it.

fn main() {
    eprintln!("WARNING: This just prints secrets to your console. Use as example only.\n");

    let signing_key = alt_tls::generate_signing_key().unwrap();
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
