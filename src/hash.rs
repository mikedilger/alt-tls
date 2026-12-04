use alloc::boxed::Box;
use rustls::crypto as rc;
use sha2::Digest;

// The TLS HashAlgorithm number we use for BLAKE3. IANA has assigned none: this is from its
// 'reserved for private use' range (224-255).
// See: https://www.iana.org/assignments/tls-parameters/tls-parameters.xml#tls-parameters-18
const PRIVATE_BLAKE3_HASH_ALGORITHM: u8 = 230;

/// Supported Hash algorithms.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Algorithm {
    Blake3,
    Sha256,
    Sha384,
    Sha512,
}

/// A Hash context
#[derive(Clone)]
enum Context {
    Blake3(Box<blake3::Hasher>),
    Sha256(Box<sha2::Sha256>),
    Sha384(Box<sha2::Sha384>),
    Sha512(Box<sha2::Sha512>),
}

impl rc::hash::Hash for Algorithm {
    fn start(&self) -> Box<dyn rc::hash::Context> {
        match &self {
            Algorithm::Blake3 => Box::new(Context::Blake3(Box::new(blake3::Hasher::new()))),
            Algorithm::Sha256 => Box::new(Context::Sha256(Box::new(sha2::Sha256::new()))),
            Algorithm::Sha384 => Box::new(Context::Sha384(Box::new(sha2::Sha384::new()))),
            Algorithm::Sha512 => Box::new(Context::Sha512(Box::new(sha2::Sha512::new()))),
        }
    }

    fn hash(&self, data: &[u8]) -> rc::hash::Output {
        match &self {
            Algorithm::Blake3 => {
                let mut hasher = blake3::Hasher::new();
                hasher.update(data);
                rc::hash::Output::new(hasher.finalize().as_bytes().as_slice())
            }
            Algorithm::Sha256 => rc::hash::Output::new(&sha2::Sha256::digest(data)[..]),
            Algorithm::Sha384 => rc::hash::Output::new(&sha2::Sha384::digest(data)[..]),
            Algorithm::Sha512 => rc::hash::Output::new(&sha2::Sha512::digest(data)[..]),
        }
    }

    fn algorithm(&self) -> rc::hash::HashAlgorithm {
        match &self {
            Algorithm::Blake3 => rc::hash::HashAlgorithm::Unknown(PRIVATE_BLAKE3_HASH_ALGORITHM),
            Algorithm::Sha256 => rc::hash::HashAlgorithm::SHA256,
            Algorithm::Sha384 => rc::hash::HashAlgorithm::SHA384,
            Algorithm::Sha512 => rc::hash::HashAlgorithm::SHA512,
        }
    }

    fn output_len(&self) -> usize {
        match &self {
            Algorithm::Blake3 => 32,
            Algorithm::Sha256 => 32,
            Algorithm::Sha384 => 48,
            Algorithm::Sha512 => 64,
        }
    }
}

impl Context {
    fn finish_inner(self) -> rc::hash::Output {
        match self {
            Self::Blake3(context) => {
                rc::hash::Output::new(context.finalize().as_bytes().as_slice())
            }
            Self::Sha256(context) => rc::hash::Output::new(&context.finalize()[..]),
            Self::Sha384(context) => rc::hash::Output::new(&context.finalize()[..]),
            Self::Sha512(context) => rc::hash::Output::new(&context.finalize()[..]),
        }
    }
}

impl rc::hash::Context for Context {
    fn fork_finish(&self) -> rc::hash::Output {
        let new_context = Box::new(self.clone());
        new_context.finish_inner()
    }

    fn fork(&self) -> Box<dyn rc::hash::Context> {
        Box::new(self.clone())
    }

    fn finish(self: Box<Self>) -> rc::hash::Output {
        self.finish_inner()
    }

    fn update(&mut self, data: &[u8]) {
        match self {
            Self::Blake3(context) => {
                context.update(data);
            }
            Self::Sha256(context) => context.update(data),
            Self::Sha384(context) => context.update(data),
            Self::Sha512(context) => context.update(data),
        }
    }
}
