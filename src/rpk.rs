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
/// By default every [`SignatureAlgorithm`] is accepted. [`crate::Policy`] restricts this to
/// its signature algorithms; if you build rustls configs yourself, use
/// [`RawPublicKeyVerifier::with_signature_algorithms`].
#[derive(Debug, Clone)]
pub struct RawPublicKeyVerifier {
    allowed: Option<Vec<SubjectPublicKeyInfoDer<'static>>>,
    algorithms: Vec<SignatureAlgorithm>,
}

impl RawPublicKeyVerifier {
    /// Accept any peer key (the peer must still prove possession of the private key)
    pub fn any() -> Self {
        RawPublicKeyVerifier {
            allowed: None,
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
            allowed: Some(keys.into_iter().map(|k| k.to_spki()).collect()),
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

        match &self.allowed {
            None => Ok(()),
            // We don't need constant time compare, these are public keys
            Some(allowed) if allowed.iter().any(|k| k.as_ref() == end_entity.as_ref()) => Ok(()),
            Some(_) => Err(Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            )),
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
        self.allowed.is_some()
    }

    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}
