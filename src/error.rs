use core::fmt;

/// Errors that can occur in alt-tls
#[non_exhaustive]
#[derive(Debug)]
pub enum Error {
    /// Private key encoding/decoding error
    Pkcs8(pkcs8::Error),
    /// Public key encoding/decoding error
    Spki(pkcs8::spki::Error),
    /// TLS configuration error
    Rustls(rustls::Error),
    /// The configured random number generator failed
    Random,
    /// The application-supplied clock is unavailable.
    Time,
    /// The key's algorithm is not supported
    UnsupportedAlgorithm,
    /// The key material is invalid (e.g. the wrong length)
    InvalidKey,
    /// An ML-DSA private key in RFC 9881's `expandedKey` form, which has no seed. alt-tls
    /// needs the seed: use a key stored in the `seed` or `both` form. The seed cannot be
    /// recovered from an expanded key, so a key that was only ever stored expanded must be
    /// replaced.
    MlDsaExpandedKeyOnly,
    /// A [`crate::Policy`] has no cipher suites, key exchange groups or signature
    /// algorithms
    EmptyPolicy,
}

impl core::error::Error for Error {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Error::Pkcs8(e) => Some(e),
            Error::Spki(e) => Some(e),
            #[cfg(feature = "std")]
            Error::Rustls(e) => Some(e),
            #[cfg(not(feature = "std"))]
            Error::Rustls(_) => None,
            Error::Random
            | Error::Time
            | Error::UnsupportedAlgorithm
            | Error::InvalidKey
            | Error::MlDsaExpandedKeyOnly
            | Error::EmptyPolicy => None,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Pkcs8(e) => write!(f, "PKCS8: {e}"),
            Error::Spki(e) => write!(f, "SubjectPublicKeyInfo: {e}"),
            Error::Rustls(e) => write!(f, "TLS: {e}"),
            Error::Random => write!(f, "random number generator failure"),
            Error::Time => write!(f, "time provider failure"),
            Error::UnsupportedAlgorithm => write!(f, "unsupported key algorithm"),
            Error::InvalidKey => write!(f, "invalid key"),
            Error::MlDsaExpandedKeyOnly => write!(
                f,
                "ML-DSA private key is in the expanded form without its seed, which is not \
                 supported: use a key stored in the seed or both form (RFC 9881)"
            ),
            Error::EmptyPolicy => write!(
                f,
                "policy needs at least one cipher suite, key exchange group and signature algorithm"
            ),
        }
    }
}

#[cfg(feature = "std")]
impl From<Error> for std::io::Error {
    fn from(e: Error) -> std::io::Error {
        std::io::Error::other(e)
    }
}

impl From<pkcs8::Error> for Error {
    fn from(e: pkcs8::Error) -> Error {
        Error::Pkcs8(e)
    }
}

impl From<pkcs8::spki::Error> for Error {
    fn from(e: pkcs8::spki::Error) -> Error {
        Error::Spki(e)
    }
}

impl From<rustls::Error> for Error {
    fn from(e: rustls::Error) -> Error {
        Error::Rustls(e)
    }
}

impl From<pkcs8::der::Error> for Error {
    fn from(e: pkcs8::der::Error) -> Error {
        Error::Pkcs8(e.into())
    }
}
