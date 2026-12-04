//! Stateless session tickets (RFC 8446 section 4.6.1)
//!
//! By default a rustls server remembers sessions in memory, which needs no ticketer. With a
//! ticketer the server instead hands each client its session state, encrypted under a key
//! that only the server knows, and keeps nothing itself.

#[cfg(feature = "std")]
use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};

use chacha20poly1305::{AeadInOut, ChaCha20Poly1305, KeyInit};
#[cfg(feature = "std")]
use rustls::crypto::GetRandomFailed;
use rustls::server::ProducesTickets;
use zeroize::Zeroizing;

use crate::Error;

const KEY_NAME_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;

/// How long a key encrypts new tickets, in seconds. Tickets are accepted for at most
/// twice this long, and say they live this long.
const KEY_LIFETIME: u32 = 6 * 60 * 60;

/// Makes session tickets, for stateless session resumption.
///
/// ```
/// # #[cfg(feature = "std")]
/// # fn example() -> Result<(), alt_tls::Error> {
/// # use alt_tls::{RawPublicKeyVerifier, SignatureAlgorithm, SigningKey};
/// # let server_key = SigningKey::generate(SignatureAlgorithm::Ed25519)?;
/// let mut server_config = alt_tls::server_config(&server_key, RawPublicKeyVerifier::any())?;
/// server_config.ticketer = alt_tls::Ticketer::new()?;
/// # Ok(())
/// # }
/// ```
///
/// Tickets are encrypted with ChaCha20-Poly1305 under a random 256-bit key (symmetric, so
/// not threatened by quantum computers) that is replaced every six hours; a ticket is
/// accepted for at most twelve. The keys exist only in this process's memory: tickets do
/// not survive a restart and are not shared between processes.
///
/// Without `std`, `new` requires an application-supplied clock and mutex factory.
///
/// A ticket holds the session's state, including the client's raw public key when the
/// client authenticated, so it is somewhat larger than that key (an ML-DSA-87 key is 2592
/// bytes), and rustls sends two per connection.
pub struct Ticketer {}

impl Ticketer {
    /// A ticketer with freshly generated keys
    // The same shape as `Ticketer::new()` in rustls' own crypto providers
    #[cfg(feature = "std")]
    #[allow(clippy::new_ret_no_self)]
    pub fn new() -> Result<Arc<dyn ProducesTickets>, Error> {
        Ok(Arc::new(rustls::ticketer::TicketRotator::new(
            KEY_LIFETIME,
            generate,
        )?))
    }

    /// A ticketer using an application-supplied clock and mutex.
    ///
    /// A clock failure or a backwards clock causes ticket operations to fail closed.
    /// The clock must continue to advance across calls to limit key lifetimes.
    #[cfg(not(feature = "std"))]
    #[allow(clippy::new_ret_no_self)]
    pub fn new<M: crate::sync::MakeMutex>(
        time: Arc<dyn rustls::time_provider::TimeProvider>,
    ) -> Result<Arc<dyn ProducesTickets>, Error> {
        let now = time.current_time().ok_or(Error::Time)?.as_secs();
        let state = TicketState {
            current: Some(TimedKey {
                ticketer: AeadTicketer::new()?,
                created: now,
            }),
            previous: None,
            last_seen: now,
        };
        Ok(Arc::new(NoStdTicketer {
            time,
            state: M::make_mutex(state),
        }))
    }
}

#[cfg(feature = "std")]
fn generate() -> Result<Box<dyn ProducesTickets>, GetRandomFailed> {
    Ok(Box::new(AeadTicketer::new().map_err(|_| GetRandomFailed)?))
}

#[cfg(not(feature = "std"))]
struct TimedKey {
    ticketer: AeadTicketer,
    created: u64,
}

#[cfg(not(feature = "std"))]
struct TicketState {
    current: Option<TimedKey>,
    previous: Option<TimedKey>,
    last_seen: u64,
}

#[cfg(not(feature = "std"))]
struct NoStdTicketer {
    time: Arc<dyn rustls::time_provider::TimeProvider>,
    state: Arc<dyn crate::sync::Mutex<TicketState>>,
}

#[cfg(not(feature = "std"))]
impl core::fmt::Debug for NoStdTicketer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("NoStdTicketer").finish_non_exhaustive()
    }
}

#[cfg(not(feature = "std"))]
impl NoStdTicketer {
    fn now(&self, state: &mut TicketState) -> Option<u64> {
        let now = self.time.current_time()?.as_secs();
        if now < state.last_seen {
            return None;
        }
        state.last_seen = now;
        if state
            .current
            .as_ref()
            .is_some_and(|key| now - key.created >= u64::from(KEY_LIFETIME) * 2)
        {
            state.current = None;
        }
        if state
            .previous
            .as_ref()
            .is_some_and(|key| now - key.created >= u64::from(KEY_LIFETIME) * 2)
        {
            state.previous = None;
        }
        Some(now)
    }
}

#[cfg(not(feature = "std"))]
impl ProducesTickets for NoStdTicketer {
    fn enabled(&self) -> bool {
        true
    }

    fn lifetime(&self) -> u32 {
        KEY_LIFETIME * 2
    }

    fn encrypt(&self, plain: &[u8]) -> Option<Vec<u8>> {
        let mut state = self.state.lock();
        let now = self.now(&mut state)?;
        if state
            .current
            .as_ref()
            .is_none_or(|key| now - key.created >= u64::from(KEY_LIFETIME))
        {
            let next = TimedKey {
                ticketer: AeadTicketer::new().ok()?,
                created: now,
            };
            state.previous = state.current.replace(next);
        }
        state.current.as_ref()?.ticketer.encrypt(plain)
    }

    fn decrypt(&self, ticket: &[u8]) -> Option<Vec<u8>> {
        let mut state = self.state.lock();
        self.now(&mut state)?;
        if let Some(plain) = state
            .current
            .as_ref()
            .and_then(|key| key.ticketer.decrypt(ticket))
        {
            return Some(plain);
        }
        state
            .previous
            .as_ref()
            .and_then(|key| key.ticketer.decrypt(ticket))
    }
}

/// Encrypts tickets under one key. `TicketRotator` replaces it as time passes.
struct AeadTicketer {
    key: ChaCha20Poly1305,
    /// Sent in the clear at the start of each ticket: says which key encrypted it
    key_name: [u8; KEY_NAME_LEN],
    /// The longest ticket we have made. Anything longer is not ours, and rejecting it
    /// early limits what a partitioning oracle attack can try per query.
    maximum_ticket_len: AtomicUsize,
}

impl core::fmt::Debug for AeadTicketer {
    // Never print the key
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AeadTicketer").finish_non_exhaustive()
    }
}

impl AeadTicketer {
    fn new() -> Result<Self, Error> {
        let mut key = Zeroizing::new([0u8; 32]);
        crate::fill_random(&mut *key)?;
        let mut key_name = [0u8; KEY_NAME_LEN];
        crate::fill_random(&mut key_name)?;
        Ok(AeadTicketer {
            key: ChaCha20Poly1305::new((&*key).into()),
            key_name,
            maximum_ticket_len: AtomicUsize::new(0),
        })
    }
}

impl ProducesTickets for AeadTicketer {
    fn enabled(&self) -> bool {
        true
    }

    fn lifetime(&self) -> u32 {
        KEY_LIFETIME
    }

    /// A ticket is: key_name (16) || nonce (12) || ciphertext || tag (16), with the key
    /// name as the additional authenticated data
    fn encrypt(&self, plain: &[u8]) -> Option<Vec<u8>> {
        // A random nonce: a counter would let observers link and count tickets. With the
        // key replaced every few hours, a repeat among 96-bit nonces is not a concern.
        let mut nonce = [0u8; NONCE_LEN];
        crate::fill_random(&mut nonce).ok()?;

        let mut ticket = Vec::with_capacity(KEY_NAME_LEN + NONCE_LEN + plain.len() + TAG_LEN);
        ticket.extend_from_slice(&self.key_name);
        ticket.extend_from_slice(&nonce);
        ticket.extend_from_slice(plain);
        let tag = self
            .key
            .encrypt_inout_detached(
                &nonce.into(),
                &self.key_name,
                (&mut ticket[KEY_NAME_LEN + NONCE_LEN..]).into(),
            )
            .ok()?;
        ticket.extend_from_slice(&tag);

        self.maximum_ticket_len
            .fetch_max(ticket.len(), Ordering::SeqCst);
        Some(ticket)
    }

    fn decrypt(&self, ticket: &[u8]) -> Option<Vec<u8>> {
        if ticket.len() > self.maximum_ticket_len.load(Ordering::SeqCst)
            || ticket.len() < KEY_NAME_LEN + NONCE_LEN + TAG_LEN
        {
            return None;
        }
        let (key_name, rest) = ticket.split_at(KEY_NAME_LEN);
        let (nonce, rest) = rest.split_at(NONCE_LEN);
        let (ciphertext, tag) = rest.split_at(rest.len() - TAG_LEN);

        // The key name is public, so this need not be constant time. It quickly rejects
        // tickets made under another key; the name is also authenticated, as the AAD.
        if key_name != self.key_name {
            return None;
        }

        let nonce: [u8; NONCE_LEN] = nonce.try_into().ok()?;
        let tag: [u8; TAG_LEN] = tag.try_into().ok()?;
        let mut plain = ciphertext.to_vec();
        self.key
            .decrypt_inout_detached(
                &nonce.into(),
                &self.key_name,
                (&mut plain[..]).into(),
                &tag.into(),
            )
            .ok()?;
        Some(plain)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_rejections() {
        let ticketer = AeadTicketer::new().unwrap();
        let plain = b"session state";
        let ticket = ticketer.encrypt(plain).unwrap();
        assert_eq!(
            ticket.len(),
            KEY_NAME_LEN + NONCE_LEN + plain.len() + TAG_LEN
        );
        assert_eq!(ticketer.decrypt(&ticket).unwrap(), plain);

        // Tickets for the same state differ, and do not contain it
        assert_ne!(ticketer.encrypt(plain).unwrap(), ticket);
        assert!(!ticket.windows(plain.len()).any(|w| w == plain));

        // Any modified byte is rejected: key name, nonce, ciphertext or tag
        for i in 0..ticket.len() {
            let mut bad = ticket.clone();
            bad[i] ^= 1;
            assert!(ticketer.decrypt(&bad).is_none(), "byte {i}");
        }

        // So are truncated tickets, and ones longer than any we made
        for len in 0..ticket.len() {
            assert!(ticketer.decrypt(&ticket[..len]).is_none());
        }
        let mut long = ticket.clone();
        long.push(0);
        assert!(ticketer.decrypt(&long).is_none());

        // Another ticketer has another key
        let other = AeadTicketer::new().unwrap();
        other.encrypt(plain).unwrap();
        assert!(other.decrypt(&ticket).is_none());
    }
}
