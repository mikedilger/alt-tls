use crate::{aead, hash, hmac, quic};
pub use rustls::SupportedCipherSuite;
use rustls::{CipherSuite, CipherSuiteCommon, Tls13CipherSuite};

// Codepoints for the non-standard cipher suites, which only interoperate with alt-tls. IANA
// has assigned none: these are from its 'reserved for private use' range (0xFF00-0xFFFF).
// See: https://www.iana.org/assignments/tls-parameters/tls-parameters.xml#tls-parameters-4
const PRIVATE_CHACHA20_POLY1305_BLAKE3: u16 = 0xFFED;
const PRIVATE_AES_256_GCM_SHA512: u16 = 0xFFEE;
const PRIVATE_CHACHA20_POLY1305_SHA512: u16 = 0xFFEF;

// AES-GCM record limit before a key update is forced (matches rustls' own providers).
// See RFC 8446 section 5.5.
const AES_GCM_CONFIDENTIALITY_LIMIT: u64 = 1 << 24;

pub static TLS13_CHACHA20_POLY1305_BLAKE3: SupportedCipherSuite =
    SupportedCipherSuite::Tls13(&TLS13_CHACHA20_POLY1305_BLAKE3_INTERNAL);

pub(crate) static TLS13_CHACHA20_POLY1305_BLAKE3_INTERNAL: Tls13CipherSuite = Tls13CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::Unknown(PRIVATE_CHACHA20_POLY1305_BLAKE3),
        hash_provider: &hash::Algorithm::Blake3,
        confidentiality_limit: u64::MAX,
    },
    hkdf_provider: &rustls::crypto::tls13::HkdfUsingHmac(&hmac::AltHmac(hash::Algorithm::Blake3)),
    aead_alg: &aead::chacha20::Chacha20Poly1305,
    quic: Some(&quic::QuicAlgorithm::ChaCha),
};

pub static TLS13_CHACHA20_POLY1305_SHA256: SupportedCipherSuite =
    SupportedCipherSuite::Tls13(&TLS13_CHACHA20_POLY1305_SHA256_INTERNAL);

pub(crate) static TLS13_CHACHA20_POLY1305_SHA256_INTERNAL: Tls13CipherSuite = Tls13CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
        hash_provider: &hash::Algorithm::Sha256,
        confidentiality_limit: u64::MAX,
    },
    hkdf_provider: &rustls::crypto::tls13::HkdfUsingHmac(&hmac::AltHmac(hash::Algorithm::Sha256)),
    aead_alg: &aead::chacha20::Chacha20Poly1305,
    quic: Some(&quic::QuicAlgorithm::ChaCha),
};

pub static TLS13_AES_128_GCM_SHA256: SupportedCipherSuite =
    SupportedCipherSuite::Tls13(&TLS13_AES_128_GCM_SHA256_INTERNAL);

pub(crate) static TLS13_AES_128_GCM_SHA256_INTERNAL: Tls13CipherSuite = Tls13CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS13_AES_128_GCM_SHA256,
        hash_provider: &hash::Algorithm::Sha256,
        confidentiality_limit: AES_GCM_CONFIDENTIALITY_LIMIT,
    },
    hkdf_provider: &rustls::crypto::tls13::HkdfUsingHmac(&hmac::AltHmac(hash::Algorithm::Sha256)),
    aead_alg: &aead::gcm::Tls13Aes128Gcm,
    quic: Some(&quic::QuicAlgorithm::Aes128),
};

pub static TLS13_AES_256_GCM_SHA384: SupportedCipherSuite =
    SupportedCipherSuite::Tls13(&TLS13_AES_256_GCM_SHA384_INTERNAL);

pub(crate) static TLS13_AES_256_GCM_SHA384_INTERNAL: Tls13CipherSuite = Tls13CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS13_AES_256_GCM_SHA384,
        hash_provider: &hash::Algorithm::Sha384,
        confidentiality_limit: AES_GCM_CONFIDENTIALITY_LIMIT,
    },
    hkdf_provider: &rustls::crypto::tls13::HkdfUsingHmac(&hmac::AltHmac(hash::Algorithm::Sha384)),
    aead_alg: &aead::gcm::Tls13Aes256Gcm,
    quic: Some(&quic::QuicAlgorithm::Aes256),
};

/// AES-256-GCM with SHA-512 (non-standard; only interoperates with alt-tls)
pub static TLS13_AES_256_GCM_SHA512: SupportedCipherSuite =
    SupportedCipherSuite::Tls13(&TLS13_AES_256_GCM_SHA512_INTERNAL);

pub(crate) static TLS13_AES_256_GCM_SHA512_INTERNAL: Tls13CipherSuite = Tls13CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::Unknown(PRIVATE_AES_256_GCM_SHA512),
        hash_provider: &hash::Algorithm::Sha512,
        confidentiality_limit: AES_GCM_CONFIDENTIALITY_LIMIT,
    },
    hkdf_provider: &rustls::crypto::tls13::HkdfUsingHmac(&hmac::AltHmac(hash::Algorithm::Sha512)),
    aead_alg: &aead::gcm::Tls13Aes256Gcm,
    quic: Some(&quic::QuicAlgorithm::Aes256),
};

/// ChaCha20-Poly1305 with SHA-512 (non-standard; only interoperates with alt-tls)
pub static TLS13_CHACHA20_POLY1305_SHA512: SupportedCipherSuite =
    SupportedCipherSuite::Tls13(&TLS13_CHACHA20_POLY1305_SHA512_INTERNAL);

pub(crate) static TLS13_CHACHA20_POLY1305_SHA512_INTERNAL: Tls13CipherSuite = Tls13CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::Unknown(PRIVATE_CHACHA20_POLY1305_SHA512),
        hash_provider: &hash::Algorithm::Sha512,
        confidentiality_limit: u64::MAX,
    },
    hkdf_provider: &rustls::crypto::tls13::HkdfUsingHmac(&hmac::AltHmac(hash::Algorithm::Sha512)),
    aead_alg: &aead::chacha20::Chacha20Poly1305,
    quic: Some(&quic::QuicAlgorithm::ChaCha),
};
