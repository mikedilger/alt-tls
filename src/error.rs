use core::fmt;

/// Errors that can occur in alt-tls
#[derive(Debug)]
pub enum Error {
    Pkcs8(pkcs8::Error),
    RcGen(rcgen::Error),
    Dalek(ed25519_dalek::ed25519::Error),
    X509,
    /// The operating system random number generator failed
    Random,
}

impl core::error::Error for Error {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Error::Pkcs8(e) => Some(e),
            Error::RcGen(e) => Some(e),
            Error::Dalek(e) => Some(e),
            _ => None,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Pkcs8(e) => write!(f, "PKCS8: {e}"),
            Error::RcGen(e) => write!(f, "Rcgen: {e}"),
            Error::Dalek(e) => write!(f, "Ed25519 error: {e}"),
            Error::X509 => write!(f, "X509 certificate parsing error"),
            Error::Random => write!(f, "random number generator failure"),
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

impl From<rcgen::Error> for Error {
    fn from(e: rcgen::Error) -> Error {
        Error::RcGen(e)
    }
}

impl From<ed25519_dalek::ed25519::Error> for Error {
    fn from(e: ed25519_dalek::ed25519::Error) -> Error {
        Error::Dalek(e)
    }
}
