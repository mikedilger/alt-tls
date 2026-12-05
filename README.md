# alt-tls

This crate provides TLS 1.3 for [rustls](https://crates.io/crates/rustls) between endpoints
that already know each other's public keys. There are no certificates and no certificate
authorities: peers authenticate with [RFC 7250](https://www.rfc-editor.org/rfc/rfc7250) raw
public keys, and a peer's identity *is* its public key.

It offers a range of strong options for consumers to choose from: post-quantum ML-KEM key
exchange (ML-KEM-1024 or ML-KEM-768, pure or in hybrids), post-quantum ML-DSA signatures
(ML-DSA-87, ML-DSA-65 or ML-DSA-44), classical Ed25519 and ECDSA (P-384, P-521) signatures, and non-standard cipher
suites using BLAKE3 or SHA-512.

## Usage

```rust
use alt_tls::{RawPublicKeyVerifier, SignatureAlgorithm, SigningKey};

// Each side has an identity
let server_key = SigningKey::generate(SignatureAlgorithm::Ed25519)?;
let client_key = SigningKey::generate(SignatureAlgorithm::Ed25519)?;

// The server accepts only this client (client auth becomes mandatory)
let server_config = alt_tls::server_config(
    &server_key,
    RawPublicKeyVerifier::only([client_key.verifying_key()]),
)?;

// The client accepts only this server
let client_config = alt_tls::client_config(
    Some(&client_key),
    RawPublicKeyVerifier::only([server_key.verifying_key()]),
)?;
```

Use `RawPublicKeyVerifier::any()` to accept any peer key that proves possession of its
private key (for a server, this makes client authentication optional), then call
`alt_tls::peer_public_key(&conn)` after the handshake to see who connected. A client with
no identity of its own passes `None` to `client_config()`.

The server name passed to `rustls::ClientConnection::new` is not used for authentication.

### Pinning more than one key

`RawPublicKeyVerifier::only()` takes a list, and every key in it is accepted for every
connection. On a server that is the set of clients allowed to connect, and
`peer_public_key()` tells you which one did.

On a client, the keys must all belong to the one peer you are connecting to, for example
its old and new keys during a rotation, or the replicas of one service. Because the server
name is not used for authentication, the holder of any listed key can answer any connection
made with that config. To talk to several distinct peers, build one `ClientConfig` per
peer, each pinning only that peer's keys. That also keeps their session resumption caches
apart: rustls keys a client's cache by server name, so peers sharing a config and a name
are offered each other's tickets. That is not an authentication problem (a peer cannot use
another's ticket, and a full handshake follows), but it shows one peer a ticket issued by
another, and resumption stops working as each peer's tickets displace the other's. If you must share a config between peers, compare
`peer_public_key(&conn)` with the key you expected once the handshake completes, before
sending any application data.

### Changing the allowed peers

`only()` fixes the list when the config is built. To change it while the config is in use,
without rebuilding the config and so losing its session cache, use a `PeerKeys` set:

```rust
use alt_tls::{PeerKeys, RawPublicKeyVerifier};

let clients = PeerKeys::new([alice]);
let server_config =
    alt_tls::server_config(&server_key, RawPublicKeyVerifier::only_set(clients.clone()))?;

// Later:
clients.insert(&bob);
clients.remove(&alice);
```

A change applies to every full handshake that follows. It does not touch connections that
are already open, and it does not stop a removed peer from *resuming* a session it already
has: rustls does not consult the verifier on resumption. Where a removal must take effect
at once, check `clients.contains(&key)` on the `peer_public_key()` of each new connection
(and close open ones yourself), or turn resumption off.

### Choosing algorithms

`server_config()` and `client_config()` use everything alt-tls supports. To choose the
algorithms you trust, start from `Policy::all()` and narrow it down. Cipher suites and key
exchange groups are in preference order:

```rust
use alt_tls::{Policy, SignatureAlgorithm, kx};

// Post-quantum only
let policy = Policy::all()
    .with_cipher_suites([alt_tls::TLS13_AES_256_GCM_SHA384])
    .with_kx_groups([kx::SECP384R1MLKEM1024, kx::MLKEM1024])
    .with_signature_algorithms([SignatureAlgorithm::MlDsa87]);

let server_config = policy.server_config(&server_key, verifier)?;
```

For QUIC, keep `TLS13_AES_128_GCM_SHA256` among the cipher suites (it can be last): QUIC
protects its Initial packets with it whichever suite is then negotiated, and rustls will
not start a QUIC connection without it.

The signature algorithms restrict the peer keys you accept (a peer key of any other algorithm
is rejected, even if pinned), not your own key. When client authentication is optional
(`RawPublicKeyVerifier::any()`), a client whose key the server does not accept connects
unauthenticated. `Policy::provider()` gives a rustls `CryptoProvider` if you build rustls
configs yourself; then also restrict your verifier with
`RawPublicKeyVerifier::with_signature_algorithms()`.

## no_std

Disable default features to use alt-tls with `no_std` and `alloc`. The application must
provide an allocator and a target with the atomics required by `Arc` and the crypto
dependencies. On targets without an OS random source, configure
[getrandom's custom backend](https://docs.rs/getrandom/0.4/getrandom/#custom-backend) in the
application, using a cryptographically secure entropy source. This backend supplies
randomness for key generation, signatures, key exchange, tickets and HPKE. Never use a
predictable test generator in production.

Use `server_config_with_time` and `client_config_with_time` (or the corresponding `Policy`
methods) with an `Arc<dyn rustls::time_provider::TimeProvider>`. rustls uses the clock for
session freshness; provide a reliable clock that advances and reports failures as `None`.
Use rustls's unbuffered connection API and an application-provided transport.

Mutable peer keys and rotating stateless tickets also require an implementation of
`alt_tls::sync::MakeMutex`. It must provide mutual exclusion appropriate to every execution
context that can use the protected data; a spin lock may deadlock when interrupted by code
that takes the same lock. Ticket operations perform cryptography and may obtain entropy while
holding this mutex. `PeerKeys::with_mutex` and `Ticketer::with_clock` exist with and without
`std`, so a library written for no_std keeps compiling when another crate enables `std`.
For example, with an application-defined `Locks` and `clock`:

```rust,ignore
let peers = alt_tls::PeerKeys::with_mutex::<Locks>([client_key.verifying_key()]);
let mut server = alt_tls::server_config_with_time(
    &server_key, alt_tls::RawPublicKeyVerifier::only_set(peers), clock.clone(),
)?;
server.ticketer = alt_tls::Ticketer::with_clock::<Locks>(clock.clone())?;
```

In no_std, rustls disables its default session caches. To enable stateful resumption, set
`server.session_storage` to `rustls::server::ServerSessionMemoryCache::new::<Locks>(256)`
and set `client.resumption` to `rustls::client::Resumption::store` with an
`Arc::new(rustls::client::ClientSessionMemoryCache::new::<Locks>(256))`. These caches
require `Locks` to implement rustls's separate
`rustls::lock::MakeMutex` trait. A stateless ticketer still requires a client session store.
Alternatively supply your own rustls session stores. The constructors of rustls's caches
differ if another dependency enables rustls's `std` feature.

The no_std ticketer rejects operations when the clock is unavailable or moves backwards.
Its clock must continue to advance: a stopped clock cannot enforce ticket expiry. Tickets
are accepted for at most twelve hours after their key was generated.

The command-line tools, `std::io` conversion and network examples require `std`. rustls
0.23 also gates its QUIC connection API on `std`; alt-tls's QUIC cryptographic algorithms
remain available, but a QUIC connection cannot be constructed through rustls without `std`.

The isolated no_std consumer tests can be run with
`cargo test --manifest-path tests/no_std/Cargo.toml`. On Linux, add
`RUSTFLAGS='--cfg getrandom_backend="custom"'` and `--features custom-entropy-test` to
exercise entropy failures with the test-only backend.

`./check.sh` runs every check, including a no_std build for the bare-metal
`thumbv7em-none-eabihf` target. Only that build catches a dependency that quietly needs
`std`; the host tests cannot.

## Identity Management

Keys are `SigningKey` (private) and `VerifyingKey` (public), for a `SignatureAlgorithm`
(Ed25519, ML-DSA-87, ML-DSA-65, ML-DSA-44, ECDSA P-384/SHA-384 or ECDSA P-521/SHA-512). A
private key is derived from a seed: for Ed25519 the 32-byte RFC 8032 private key, for ML-DSA
the 32-byte FIPS 204 seed, and for ECDSA the private scalar (48 bytes for P-384, 66 for
P-521).

ML-DSA keys and signatures are large, more so at the higher security levels:

| Algorithm | NIST security category | Public key | Signature |
|-----------|------------------------|------------|-----------|
| ML-DSA-44 | 2                      | 1312 bytes | 2420 bytes |
| ML-DSA-65 | 3                      | 1952 bytes | 3309 bytes |
| ML-DSA-87 | 5                      | 2592 bytes | 4627 bytes |

Private keys are serialized as PKCS#8, and public keys as SubjectPublicKeyInfo (exactly what
is sent on the wire as a raw public key); decoding detects the algorithm. ML-DSA private
keys are written in RFC 9881's seed form; the seed and "both" forms (OpenSSL's default) are
read. The expanded-only form is refused with `Error::MlDsaExpandedKeyOnly`: it has no seed,
and the seed cannot be recovered from it.

* `SigningKey::generate(alg)`, `SigningKey::from_seed(alg, seed)` / `seed()`
* `SigningKey::to_pem()` / `from_pem()`, `to_pkcs8_der()` / `from_pkcs8_der()`
* `VerifyingKey::to_pem()` / `from_pem()`, `to_spki()` / `from_spki()`, `to_bytes()`

Two binaries are provided: `generate_identity <alg>` and `import_identity <alg> <hex_seed>`,
where `<alg>` is `ed25519`, `ml-dsa-87`, `ml-dsa-65`, `ml-dsa-44`, `ecdsa-p384` or
`ecdsa-p521`. They print the seed
and public key in hex, the private key as PKCS#8 PEM, and the public key as PEM.

## TLS

`provider()` supplies a rustls `CryptoProvider` with a very limited configuration:

* TLS 1.3 only
* Signature algorithms: Ed25519, ML-DSA-87, ML-DSA-65 and ML-DSA-44 (FIPS 204,
  draft-ietf-tls-mldsa),
  `ecdsa_secp384r1_sha384` and `ecdsa_secp521r1_sha512`. Each peer signs with its own key's
  algorithm, and verifies any of them.
* Key exchange groups, in preference order (see the `kx` module):
    * `SECP384R1MLKEM1024`: hybrid P-384 ECDHE + ML-KEM-1024 (codepoint 0x11ED,
      draft-ietf-tls-ecdhe-mlkem)
    * `MLKEM1024`: pure ML-KEM-1024 (FIPS 203, draft-ietf-tls-mlkem)
    * `X25519MLKEM768`: hybrid ML-KEM-768 + X25519 (codepoint 0x11EC,
      draft-ietf-tls-ecdhe-mlkem; the most widely deployed post-quantum group)
    * `SECP256R1MLKEM768`: hybrid P-256 ECDHE + ML-KEM-768 (codepoint 0x11EB,
      draft-ietf-tls-ecdhe-mlkem)
    * `MLKEM768`: pure ML-KEM-768 (FIPS 203, draft-ietf-tls-mlkem)
    * `SECP521R1`: P-521 ECDHE (classical, not post-quantum)
    * `SECP384R1`: P-384 ECDHE (classical, not post-quantum)
    * `X25519` (classical, not post-quantum)
    * `SECP256R1`: P-256 ECDHE (classical, not post-quantum)
* Cipher suites, in preference order:
    * `TLS13_CHACHA20_POLY1305_BLAKE3` (non-standard; only interoperates with alt-tls)
    * `TLS13_AES_256_GCM_SHA512` (non-standard; only interoperates with alt-tls)
    * `TLS13_CHACHA20_POLY1305_SHA512` (non-standard; only interoperates with alt-tls)
    * `TLS13_CHACHA20_POLY1305_SHA256`
    * `TLS13_AES_256_GCM_SHA384`
    * `TLS13_AES_128_GCM_SHA256`

The BLAKE3 suite uses BLAKE3 as the hash, and BLAKE3's keyed hash directly in place of the
HMAC construction.

## Examples

`examples/server.rs` and `examples/client.rs` talk to each other with mutual
authentication. The server has an ML-DSA-87 key; the client pins the server's public key
from `examples/server_public_key.pem`, and authenticates with a throwaway Ed25519 key of its
own. The demo server key in `examples/` is public; never use it for anything real.

```
$ cargo run --example server
$ cargo run --example client
```

They also interoperate with OpenSSL 3.5+ (tested with 4.1; ML-DSA and ML-KEM need 3.5).
As a client (choose a group with `-groups MLKEM1024`, `SecP384r1MLKEM1024`,
`X25519MLKEM768`, `SecP256r1MLKEM768`, `MLKEM768`, `P-521`, `P-384`, `X25519` or `P-256`;
OpenSSL's default is X25519MLKEM768):

```
$ openssl s_client -connect '[::1]:4433' -tls1_3 -groups MLKEM1024 \
    -enable_server_rpk -enable_client_rpk -expected-rpks examples/server_public_key.pem
```

As a server, `openssl s_server` insists on loading a certificate even though only the raw
public key is sent, so make a throwaway one from the key. `-verify 1` is needed because the
example client offers a raw public key for client authentication:

```
$ openssl req -x509 -key examples/server_private_key.pem -subj /CN=unused -out /tmp/cert.pem
$ openssl s_server -accept '[::]:4433' -tls1_3 -cert /tmp/cert.pem \
    -key examples/server_private_key.pem -enable_server_rpk -enable_client_rpk -verify 1 -www
```

### Known limitations

**Client authentication.** A client from `client_config()`, with or without an identity, can
only connect to raw public key servers that request client authentication. RFC 7250 §4.2
says a server that does not request a client certificate must omit the
`client_certificate_type` extension, but rustls 0.23 aborts the handshake when that
extension is missing (`IncorrectCertificateTypeExtension`). Servers built with
`server_config()` always request client authentication, so alt-tls peers are unaffected;
with other servers, enable client certificate requests (e.g. `-verify 1` for
`openssl s_server`, as above).

**No external PSKs.** TLS 1.3 also allows pre-shared keys provisioned out of band (RFC 8446
§2.2; RFC 9258 PSK importers), but rustls 0.23 has no API for them: it only uses PSKs that
it issued itself for session resumption, computing their binders from its own stored
sessions. A rustls crypto provider supplies cryptographic primitives, not handshake logic,
so alt-tls cannot add external PSK support on its own. Session resumption does work: a
resumed handshake still performs a fresh key exchange (`psk_dhe_ke`), so forward secrecy and
post-quantum key exchange are kept, and peers keep the identities from their original full
handshake. Session caches belong to a `ServerConfig` or `ClientConfig`.

**Session tickets are opt-in.** By default a server remembers sessions in memory (rustls
keeps the 256 most recent). To hand clients encrypted session tickets instead, set
`server_config.ticketer = alt_tls::Ticketer::new()?`. Its keys are random, rotate every six
hours and live only in the process, so tickets do not survive a restart and are not shared
between processes. A ticket includes the client's raw public key if the client
authenticated, which for ML-DSA-87 makes each ticket nearly 3 KB.

## Cryptography Providers

We currently are using these:

sha256, sha384, sha512: [RustCrypto/hashes](https://github.com/RustCrypto/hashes)

blake3: [BLAKE3-team/BLAKE3](https://github.com/BLAKE3-team/BLAKE3)

chacha20poly1305, aes-gcm: [RustCrypto/AEADs](https://github.com/RustCrypto/AEADs)

hmac: [RustCrypto/MACs](https://github.com/RustCrypto/MACs)

ed25519 and x25519: [curve25519-dalek](https://github.com/dalek-cryptography/curve25519-dalek)

ml-dsa: [RustCrypto/signatures](https://github.com/RustCrypto/signatures)

ml-kem, p384, p521: [RustCrypto/KEMs](https://github.com/RustCrypto/KEMs), [RustCrypto/elliptic-curves](https://github.com/RustCrypto/elliptic-curves)

HPKE: [hpke-rs](https://crates.io/crates/hpke-rs) with its RustCrypto backend

## Debugging / Inspecting

For deeper inspection into the TLS you can set some environment variables when you run
the examples, e.g.

```
$ RUST_LOG=rustls=trace SSLKEYLOGFILE=sslkeys-server.log cargo run --example server
$ RUST_LOG=rustls=trace SSLKEYLOGFILE=sslkeys-client.log cargo run --example client
```

## HPKE

HPKE [RFC 9180](https://www.rfc-editor.org/rfc/rfc9180.html) standardizes public key
encryption. The `hpke` module provides a rustls HPKE provider backed by hpke-rs. Build a
suite from any combination of:

* KEM: DHKEM(P-256), DHKEM(P-384), DHKEM(X25519), or post-quantum ML-KEM-768,
  ML-KEM-1024 or X-Wing (hybrid ML-KEM-768 + X25519)
* KDF: HKDF-SHA256, HKDF-SHA384 or HKDF-SHA512
* AEAD: AES-128-GCM, AES-256-GCM or ChaCha20-Poly1305

```rust
use alt_tls::hpke::{Aead, HpkeRs, Kdf, Kem};

static MY_SUITE: HpkeRs = HpkeRs::new(Kem::MlKem1024, Kdf::HkdfSha384, Aead::Aes256Gcm);
```

What is an HPKE? It is a newly standardized way to send an encrypted message to someone
when you just know their public key, adopted into TLS and elsewhere. Previously we had
a lot of incompatible implementations like BouncyCastle, NaCl box, etc.
