//! Synchronization supplied by a no_std application.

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
