//! The password of an RDP login in memory (VEZHA-26 R4a, G3).
//!
//! The password travels from the viewer's `rdp_login` message to the NLA handshake and nowhere
//! else. While the bridge holds it, it lives in a [`Secret`]: the heap buffer is overwritten with
//! zeros when the value is dropped, and `Debug` never prints it, so a stray `{:?}` of a `Login`
//! cannot put it into a log.
//!
//! What this does NOT reach (so nobody reads more into it): the copy IronRDP makes into its own
//! `Config` / connector (a plain `String` owned by the library), the bytes of the `VncData`
//! message the login arrived in (owned by the gRPC layer; the bridge only sees a slice), and
//! whatever the JSON parser used as scratch. The wipe is plain safe Rust (`fill` and
//! `black_box`, no `unsafe` and no new crate): the optimiser may not drop a store whose memory
//! is then read by `black_box`.

// Off Windows the RDP bridge (its only user) is compiled for the tests only.
#![cfg_attr(not(windows), allow(dead_code))]

use std::fmt;

/// Overwrite `buf` with zeros so that the compiler cannot drop the stores as dead (the memory is
/// about to be freed, which is exactly when an optimiser would).
pub(crate) fn wipe_bytes(buf: &mut [u8]) {
    buf.fill(0);
    std::hint::black_box(&*buf);
    #[cfg(test)]
    let _ = WIPED.try_with(|w| w.borrow_mut().push(buf.len()));
}

// The test hook of the wipe (VEZHA-26 R4a-2, F11): a wipe cannot be seen from outside once the
// buffer is freed, so under test every wipe records the SIZE of what it wiped on the thread that
// did it. A test gives a password a size no other test uses and counts the wipes of that size
// around the call that must end the login (`wiped_count`). Compiled out of every other build.
#[cfg(test)]
thread_local! {
    static WIPED: std::cell::RefCell<Vec<usize>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// How many buffers of `len` bytes were wiped on this thread so far.
#[cfg(test)]
pub(crate) fn wiped_count(len: usize) -> usize {
    WIPED.with(|w| w.borrow().iter().filter(|l| **l == len).count())
}

/// A buffer that wipes itself when dropped. Generic over the buffer so the drop is testable with
/// a borrowed slice: `Wiping(&mut bytes[..])` shows the zeros once the wrapper is gone.
pub(crate) struct Wiping<B: AsMut<[u8]>>(pub(crate) B);

impl<B: AsMut<[u8]>> Drop for Wiping<B> {
    fn drop(&mut self) {
        wipe_bytes(self.0.as_mut());
    }
}

/// A secret text: wiped on drop, redacted in `Debug`, no `Clone` (a copy would be a second
/// buffer to wipe).
pub struct Secret(Wiping<Vec<u8>>);

impl Secret {
    /// Takes the string's own buffer (no copy is made).
    pub fn new(text: String) -> Self {
        Secret(Wiping(text.into_bytes()))
    }

    /// The text, for the one place that must hand it to the RDP library.
    pub fn as_str(&self) -> &str {
        // The bytes came from a `String` and only `wipe_bytes` writes them, after which nobody
        // reads them: the fallback is unreachable in practice.
        std::str::from_utf8(&self.0 .0).unwrap_or("")
    }

    // Only the tests ask for the size of a password.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn len(&self) -> usize {
        self.0 .0.len()
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn is_empty(&self) -> bool {
        self.0 .0.is_empty()
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(<redacted>)")
    }
}

impl PartialEq<&str> for Secret {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}
