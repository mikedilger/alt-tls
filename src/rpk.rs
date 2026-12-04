//! RFC 7250 raw public key verification
//!
//! Peers present a bare SubjectPublicKeyInfo instead of an X.509 certificate.
//! There are no names, issuers, or validity periods: identity *is* the public key.

use alloc::sync::Arc;
use alloc::vec::Vec;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, SubjectPublicKeyInfoDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    CertificateError, DigitallySignedStruct, DistinguishedName, Error, PeerIncompatible,
    PeerMisbehaved, SignatureScheme,
};

use crate::{SignatureAlgorithm, VerifyingKey};

/// Verifies peers that authenticate with an RFC 7250 raw public key.
///
/// Use [`RawPublicKeyVerifier::only`] to accept only specific, known peer keys
/// (the normal case), or [`RawPublicKeyVerifier::any`] to accept any key that
/// proves possession of its private half, and then inspect the peer's key after
/// the handshake (see [`crate::peer_public_key`]).
///
/// Used as a client certificate verifier, `only` makes client authentication
/// mandatory and `any` makes it optional.
///
/// To change the accepted keys while a config is in use, see
/// [`RawPublicKeyVerifier::only_set`].
///
/// By default every [`SignatureAlgorithm`] is accepted. [`crate::Policy`] restricts this to
/// its signature algorithms; if you build rustls configs yourself, use
/// [`RawPublicKeyVerifier::with_signature_algorithms`].
#[derive(Debug, Clone)]
pub struct RawPublicKeyVerifier {
    allowed: Allowed,
    algorithms: Vec<SignatureAlgorithm>,
}

#[derive(Debug, Clone)]
enum Allowed {
    /// Any key
    Any,
    /// A fixed list of keys
    Only(Vec<SubjectPublicKeyInfoDer<'static>>),
    /// A set of keys that can be changed at any time
    Set(PeerKeys),
}

/// A set of peer keys that can be changed while the configs using it are in use.
///
/// Clones share the same set: keep one, and give another to
/// [`RawPublicKeyVerifier::only_set`].
///
/// ```
/// # #[cfg(feature = "std")]
/// # fn example() -> Result<(), alt_tls::Error> {
/// use alt_tls::{PeerKeys, RawPublicKeyVerifier, SignatureAlgorithm, SigningKey};
///
/// let server_key = SigningKey::generate(SignatureAlgorithm::Ed25519)?;
/// let alice = SigningKey::generate(SignatureAlgorithm::Ed25519)?.verifying_key();
/// let bob = SigningKey::generate(SignatureAlgorithm::Ed25519)?.verifying_key();
///
/// let clients = PeerKeys::new([alice.clone()]);
/// let server_config =
///     alt_tls::server_config(&server_key, RawPublicKeyVerifier::only_set(clients.clone()))?;
///
/// // Later, with `server_config` in use and its session cache intact:
/// clients.insert(&bob);
/// clients.remove(&alice);
/// # Ok(())
/// # }
/// ```
///
/// A change applies to every full handshake that follows. It does not touch connections
/// that are already open, and it does not stop a removed peer from *resuming* a session it
/// already has: rustls does not consult the verifier on resumption, and a resumed session
/// carries the identity from its original handshake. Where a removal must take effect at
/// once, check [`PeerKeys::contains`] on [`crate::peer_public_key`] after each handshake
/// (and close open connections yourself), or turn resumption off.
#[derive(Debug, Clone, Default)]
#[cfg(feature = "std")]
pub struct PeerKeys(Arc<std::sync::RwLock<std::collections::HashSet<Vec<u8>>>>);

/// A shared, mutable set of peer keys using an application-provided mutex.
///
/// Clones share the same set. A change affects subsequent full handshakes, but not
/// established connections or resumed sessions. Check the peer key after each
/// handshake or disable resumption if removal must take effect immediately.
#[derive(Debug, Clone)]
#[cfg(not(feature = "std"))]
pub struct PeerKeys(Arc<dyn crate::sync::Mutex<alloc::collections::BTreeSet<Vec<u8>>>>);

impl PeerKeys {
    /// A set holding these keys
    #[cfg(feature = "std")]
    pub fn new(keys: impl IntoIterator<Item = VerifyingKey>) -> Self {
        let set = PeerKeys::default();
        set.replace(keys);
        set
    }

    /// A set holding these keys, protected by the application's mutex.
    #[cfg(not(feature = "std"))]
    pub fn new<M: crate::sync::MakeMutex>(keys: impl IntoIterator<Item = VerifyingKey>) -> Self {
        let keys = keys
            .into_iter()
            .map(|k| k.to_spki().as_ref().to_vec())
            .collect();
        Self(M::make_mutex(keys))
    }

    /// Add a key. Returns whether it was newly added.
    pub fn insert(&self, key: &VerifyingKey) -> bool {
        self.write().insert(key.to_spki().as_ref().to_vec())
    }

    /// Remove a key. Returns whether it was present.
    pub fn remove(&self, key: &VerifyingKey) -> bool {
        self.write().remove(key.to_spki().as_ref())
    }

    /// Replace the whole set, in one step
    pub fn replace(&self, keys: impl IntoIterator<Item = VerifyingKey>) {
        let keys = keys
            .into_iter()
            .map(|k| k.to_spki().as_ref().to_vec())
            .collect();
        #[cfg(feature = "std")]
        {
            *self.write() = keys;
        }
        #[cfg(not(feature = "std"))]
        {
            **self.write() = keys;
        }
    }

    /// Whether the set holds this key
    pub fn contains(&self, key: &VerifyingKey) -> bool {
        self.contains_spki(key.to_spki().as_ref())
    }

    /// The number of keys in the set
    pub fn len(&self) -> usize {
        self.read().len()
    }

    /// Whether the set is empty (and so accepts nobody)
    pub fn is_empty(&self) -> bool {
        self.read().is_empty()
    }

    fn contains_spki(&self, spki: &[u8]) -> bool {
        self.read().contains(spki)
    }

    // Nothing here can panic while holding the lock, so it is never really poisoned

    #[cfg(feature = "std")]
    fn read(&self) -> std::sync::RwLockReadGuard<'_, std::collections::HashSet<Vec<u8>>> {
        self.0.read().unwrap_or_else(|e| e.into_inner())
    }

    #[cfg(feature = "std")]
    fn write(&self) -> std::sync::RwLockWriteGuard<'_, std::collections::HashSet<Vec<u8>>> {
        self.0.write().unwrap_or_else(|e| e.into_inner())
    }

    #[cfg(not(feature = "std"))]
    fn read(
        &self,
    ) -> alloc::boxed::Box<
        dyn core::ops::DerefMut<Target = alloc::collections::BTreeSet<Vec<u8>>> + '_,
    > {
        self.0.lock()
    }

    #[cfg(not(feature = "std"))]
    fn write(
        &self,
    ) -> alloc::boxed::Box<
        dyn core::ops::DerefMut<Target = alloc::collections::BTreeSet<Vec<u8>>> + '_,
    > {
        self.0.lock()
    }
}

impl RawPublicKeyVerifier {
    /// Accept any peer key (the peer must still prove possession of the private key)
    pub fn any() -> Self {
        RawPublicKeyVerifier {
            allowed: Allowed::Any,
            algorithms: SignatureAlgorithm::ALL.to_vec(),
        }
    }

    /// Accept only peers presenting one of these keys.
    ///
    /// Every key is accepted for every connection. On a server, that is the set of clients
    /// allowed to connect, and [`crate::peer_public_key`] tells you which one did.
    ///
    /// On a client, the keys must all belong to the one peer you are connecting to (for
    /// example its old and new keys during a rotation, or the replicas of one service):
    /// the server name is not used for authentication, so the holder of any listed key can
    /// answer any connection made with this verifier. To talk to several distinct peers,
    /// build one `ClientConfig` per peer, each pinning only that peer's keys. If you must
    /// share a config between peers, compare [`crate::peer_public_key`] with the key you
    /// expected once the handshake completes, before sending any application data.
    pub fn only(keys: impl IntoIterator<Item = VerifyingKey>) -> Self {
        RawPublicKeyVerifier {
            allowed: Allowed::Only(keys.into_iter().map(|k| k.to_spki()).collect()),
            algorithms: SignatureAlgorithm::ALL.to_vec(),
        }
    }

    /// Accept only peers presenting a key that is in `keys` at the time of the handshake.
    ///
    /// Like [`RawPublicKeyVerifier::only`] (including what it says about clients), but the
    /// set can be changed afterwards without rebuilding the config, and so without losing
    /// its session cache. See [`PeerKeys`] for what a change does and does not affect.
    pub fn only_set(keys: PeerKeys) -> Self {
        RawPublicKeyVerifier {
            allowed: Allowed::Set(keys),
            algorithms: SignatureAlgorithm::ALL.to_vec(),
        }
    }

    /// Accept only peer keys of these signature algorithms
    pub fn with_signature_algorithms(
        mut self,
        algorithms: impl IntoIterator<Item = SignatureAlgorithm>,
    ) -> Self {
        self.algorithms = algorithms.into_iter().collect();
        self
    }

    fn schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.iter().map(|a| a.scheme()).collect()
    }

    fn check_key(&self, end_entity: &CertificateDer<'_>) -> Result<(), Error> {
        // Always require that the SPKI is a well-formed key of an accepted algorithm
        let key = VerifyingKey::from_spki(end_entity.as_ref())
            .map_err(|_| Error::InvalidCertificate(CertificateError::BadEncoding))?;
        if !self.algorithms.contains(&key.algorithm()) {
            return Err(Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ));
        }

        // We don't need constant time compares, these are public keys
        let allowed = match &self.allowed {
            Allowed::Any => true,
            Allowed::Only(keys) => keys.iter().any(|k| k.as_ref() == end_entity.as_ref()),
            Allowed::Set(keys) => keys.contains_spki(end_entity.as_ref()),
        };
        if allowed {
            Ok(())
        } else {
            Err(Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ))
        }
    }

    fn verify_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        // rustls already requires the scheme to be one we advertised; check anyway
        if !self.schemes().contains(&dss.scheme) {
            return Err(PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme.into());
        }
        rustls::crypto::verify_tls13_signature_with_raw_key(
            message,
            &SubjectPublicKeyInfoDer::from(cert.as_ref()),
            dss,
            &crate::SUPPORTED_ALGORITHMS,
        )
    }

    /// Wrap in an `Arc`, as rustls config builders expect
    pub fn into_arc(self) -> Arc<Self> {
        Arc::new(self)
    }
}

impl ServerCertVerifier for RawPublicKeyVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        self.check_key(end_entity)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(PeerIncompatible::Tls12NotOffered.into())
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.verify_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.schemes()
    }

    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

impl ClientCertVerifier for RawPublicKeyVerifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        self.check_key(end_entity)?;
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(PeerIncompatible::Tls12NotOffered.into())
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.verify_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.schemes()
    }

    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        !matches!(self.allowed, Allowed::Any)
    }

    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}
