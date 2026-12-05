//! Choosing which algorithms to use and to accept from peers.

use alloc::sync::Arc;
use alloc::vec::Vec;

use rustls::SupportedCipherSuite;
use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::{
    ClientConfig, ServerConfig, SignatureScheme, client::AlwaysResolvesClientRawPublicKeys,
    server::AlwaysResolvesServerRawPublicKeys, sign::CertifiedKey,
};

use crate::SignatureAlgorithm;
use crate::{Error, RawPublicKeyVerifier, SigningKey};

/// Which cipher suites, key exchange groups and signature algorithms to use and accept.
///
/// Start from [`Policy::all`] (everything alt-tls supports, which is also the default)
/// and narrow it down to the algorithms you trust. Cipher suites and key exchange groups
/// are in preference order, most preferred first.
///
/// ```
/// use alt_tls::{Policy, SignatureAlgorithm, kx};
///
/// // Post-quantum only
/// let policy = Policy::all()
///     .with_cipher_suites([alt_tls::TLS13_AES_256_GCM_SHA384])
///     .with_kx_groups([kx::SECP384R1MLKEM1024, kx::MLKEM1024])
///     .with_signature_algorithms([SignatureAlgorithm::MlDsa87]);
/// ```
///
/// Then build rustls configs with [`Policy::server_config_with_time`] and
/// [`Policy::client_config_with_time`], or the `std` convenience methods.
///
/// The signature algorithms restrict the peer keys accepted: a peer key of any other
/// algorithm is rejected, even if it is pinned with [`RawPublicKeyVerifier::only`]. They
/// do not restrict your own identity key. When client authentication is optional
/// ([`RawPublicKeyVerifier::any`]), a client whose key the server does not accept connects
/// unauthenticated.
#[derive(Debug, Clone)]
pub struct Policy {
    cipher_suites: Vec<SupportedCipherSuite>,
    kx_groups: Vec<&'static dyn SupportedKxGroup>,
    signature_algorithms: Vec<SignatureAlgorithm>,
}

impl Default for Policy {
    fn default() -> Self {
        Policy::all()
    }
}

impl Policy {
    /// Everything alt-tls supports, in its default preference order
    pub fn all() -> Policy {
        Policy {
            cipher_suites: crate::ALL_CIPHER_SUITES.to_vec(),
            kx_groups: crate::kx::ALL_KX_GROUPS.to_vec(),
            signature_algorithms: SignatureAlgorithm::ALL.to_vec(),
        }
    }

    /// Use only these cipher suites, most preferred first.
    ///
    /// For QUIC, include [`crate::TLS13_AES_128_GCM_SHA256`] (it can be last): QUIC protects
    /// its Initial packets with it whichever suite is then negotiated, and rustls will not
    /// start a QUIC connection without it.
    pub fn with_cipher_suites(
        mut self,
        cipher_suites: impl IntoIterator<Item = SupportedCipherSuite>,
    ) -> Policy {
        self.cipher_suites = cipher_suites.into_iter().collect();
        self
    }

    /// Use only these key exchange groups (see [`crate::kx`]), most preferred first
    pub fn with_kx_groups(
        mut self,
        kx_groups: impl IntoIterator<Item = &'static dyn SupportedKxGroup>,
    ) -> Policy {
        self.kx_groups = kx_groups.into_iter().collect();
        self
    }

    /// Accept only peer keys of these signature algorithms
    pub fn with_signature_algorithms(
        mut self,
        signature_algorithms: impl IntoIterator<Item = SignatureAlgorithm>,
    ) -> Policy {
        self.signature_algorithms = signature_algorithms.into_iter().collect();
        self
    }

    /// The cipher suites, most preferred first
    pub fn cipher_suites(&self) -> &[SupportedCipherSuite] {
        &self.cipher_suites
    }

    /// The key exchange groups, most preferred first
    pub fn kx_groups(&self) -> &[&'static dyn SupportedKxGroup] {
        &self.kx_groups
    }

    /// The signature algorithms accepted from peers
    pub fn signature_algorithms(&self) -> &[SignatureAlgorithm] {
        &self.signature_algorithms
    }

    /// A rustls `CryptoProvider` with this policy's cipher suites and key exchange groups.
    ///
    /// If you build rustls configs yourself, also restrict your verifier with
    /// [`RawPublicKeyVerifier::with_signature_algorithms`].
    pub fn provider(&self) -> CryptoProvider {
        CryptoProvider {
            cipher_suites: self.cipher_suites.clone(),
            kx_groups: self.kx_groups.clone(),
            signature_verification_algorithms: crate::SUPPORTED_ALGORITHMS,
            secure_random: &crate::Provider,
            key_provider: &crate::Provider,
        }
    }

    /// Every list must be non-empty, or no handshake could succeed
    fn check(&self) -> Result<(), Error> {
        if self.cipher_suites.is_empty()
            || self.kx_groups.is_empty()
            || self.signature_algorithms.is_empty()
        {
            return Err(Error::EmptyPolicy);
        }
        Ok(())
    }

    #[cfg(feature = "std")]
    /// A TLS 1.3 server config that authenticates with `identity` and verifies clients with
    /// `clients` (use [`RawPublicKeyVerifier::any`] to make client auth optional).
    pub fn server_config(
        &self,
        identity: &SigningKey,
        clients: RawPublicKeyVerifier,
    ) -> Result<ServerConfig, Error> {
        self.server_config_with_time(
            identity,
            clients,
            Arc::new(rustls::time_provider::DefaultTimeProvider),
        )
    }

    /// Build a server config with an application-supplied clock.
    ///
    /// Without rustls's `std` feature, session storage is disabled by default.
    /// Set `session_storage` to a suitable store to enable stateful resumption.
    pub fn server_config_with_time(
        &self,
        identity: &SigningKey,
        clients: RawPublicKeyVerifier,
        time: Arc<dyn rustls::time_provider::TimeProvider>,
    ) -> Result<ServerConfig, Error> {
        self.check()?;
        let clients = clients.with_signature_algorithms(self.signature_algorithms.clone());
        Ok(
            ServerConfig::builder_with_details(Arc::new(self.provider()), time)
                .with_protocol_versions(&[&rustls::version::TLS13])?
                .with_client_cert_verifier(clients.into_arc())
                .with_cert_resolver(Arc::new(AlwaysResolvesServerRawPublicKeys::new(
                    crate::certified_key(identity),
                ))),
        )
    }

    #[cfg(feature = "std")]
    /// A TLS 1.3 client config that verifies the server with `server` (normally
    /// `RawPublicKeyVerifier::only([server_key])`) and optionally authenticates as
    /// `identity`.
    ///
    /// Pin only the keys of the one peer this config is for: see
    /// [`RawPublicKeyVerifier::only`].
    pub fn client_config(
        &self,
        identity: Option<&SigningKey>,
        server: RawPublicKeyVerifier,
    ) -> Result<ClientConfig, Error> {
        self.client_config_with_time(
            identity,
            server,
            Arc::new(rustls::time_provider::DefaultTimeProvider),
        )
    }

    /// Build a client config with an application-supplied clock.
    ///
    /// Without rustls's `std` feature, session storage is disabled by default.
    /// Set `resumption` to a suitable store to enable resumption.
    pub fn client_config_with_time(
        &self,
        identity: Option<&SigningKey>,
        server: RawPublicKeyVerifier,
        time: Arc<dyn rustls::time_provider::TimeProvider>,
    ) -> Result<ClientConfig, Error> {
        self.check()?;
        let server = server.with_signature_algorithms(self.signature_algorithms.clone());
        let builder = ClientConfig::builder_with_details(Arc::new(self.provider()), time)
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .dangerous()
            .with_custom_certificate_verifier(server.into_arc());
        Ok(match identity {
            Some(key) => builder.with_client_cert_resolver(Arc::new(
                AlwaysResolvesClientRawPublicKeys::new(crate::certified_key(key)),
            )),
            // Not `with_no_client_auth()`: we must still advertise RFC 7250 support,
            // or a raw-public-key-only server rejects the ClientHello
            None => builder.with_client_cert_resolver(Arc::new(NoClientRawPublicKey)),
        })
    }
}

/// Advertises raw public key client authentication but has no key to present
#[derive(Debug)]
struct NoClientRawPublicKey;

impl rustls::client::ResolvesClientCert for NoClientRawPublicKey {
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        _sigschemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        None
    }

    fn only_raw_public_keys(&self) -> bool {
        true
    }

    fn has_certs(&self) -> bool {
        false
    }
}
