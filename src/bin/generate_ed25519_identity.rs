use ed25519_dalek::SigningKey;
use ed25519_dalek::pkcs8::spki::der::pem::LineEnding;
use ed25519_dalek::pkcs8::{EncodePrivateKey, EncodePublicKey};
use std::ops::Deref;

#[cfg(target_os = "windows")]
const LINE_ENDING: LineEnding = LineEnding::CRLF;
#[cfg(target_os = "macos")]
const LINE_ENDING: LineEnding = LineEnding::CR;
#[cfg(all(not(target_os = "windows"), not(target_os = "macos")))]
const LINE_ENDING: LineEnding = LineEnding::LF;

fn main() {
    eprintln!("WARNING: This just prints secrets to your console. Use as example only.\n");

    let mut csprng = rand_core::UnwrapErr(getrandom::SysRng);
    let signing_key = SigningKey::generate(&mut csprng);
    println!(
        "PRIVATE SIGNING KEY (hex):\n{}\n",
        hex::encode(signing_key.as_bytes())
    );
    println!(
        "PUBLIC VERIFYING KEY (hex):\n{}\n",
        hex::encode(signing_key.verifying_key().as_bytes())
    );
    let signing_key_pem = signing_key.to_pkcs8_pem(LINE_ENDING).unwrap();
    println!(
        "PRIVATE SIGNING KEY (pem, pkcs8v2):\n{}\n",
        signing_key_pem.deref()
    );

    let verifying_key_pem = signing_key
        .verifying_key()
        .to_public_key_pem(LINE_ENDING)
        .unwrap();
    println!("PUBLIC VERIFYING KEY (pem, spki):\n{}\n", verifying_key_pem);
}
