//! Locks for shared alt-tls state, supplied by the application.
//!
//! Used by [`crate::PeerKeys::with_mutex`] and [`crate::Ticketer::with_clock`]. With the
//! `std` feature, `PeerKeys::new` uses a std mutex and needs nothing from here.

use alloc::boxed::Box;
use alloc::sync::Arc;
use core::fmt::Debug;
use core::ops::DerefMut;

/// A lock suitable for every execution context in which it will be used.
///
/// The returned guard must provide exclusive access until it is dropped.
pub trait Mutex<T>: Debug + Send + Sync {
    /// Acquire exclusive access, waiting if necessary.
    fn lock(&self) -> Box<dyn DerefMut<Target = T> + '_>;
}

/// Constructs application-provided mutexes for shared alt-tls state.
pub trait MakeMutex {
    /// Create a mutex protecting `value`.
    fn make_mutex<T: Send + 'static>(value: T) -> Arc<dyn Mutex<T>>;
}

/// Makes `std::sync::Mutex`es, for the `std` convenience constructors.
#[cfg(feature = "std")]
pub(crate) struct StdMakeMutex;

#[cfg(feature = "std")]
impl MakeMutex for StdMakeMutex {
    fn make_mutex<T: Send + 'static>(value: T) -> Arc<dyn Mutex<T>> {
        Arc::new(StdMutex(std::sync::Mutex::new(value)))
    }
}

#[cfg(feature = "std")]
struct StdMutex<T>(std::sync::Mutex<T>);

#[cfg(feature = "std")]
impl<T> Debug for StdMutex<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("StdMutex").finish_non_exhaustive()
    }
}

#[cfg(feature = "std")]
impl<T: Send> Mutex<T> for StdMutex<T> {
    fn lock(&self) -> Box<dyn DerefMut<Target = T> + '_> {
        // alt-tls never panics while holding the lock, so a poisoned lock is still sound
        Box::new(self.0.lock().unwrap_or_else(|e| e.into_inner()))
    }
}
