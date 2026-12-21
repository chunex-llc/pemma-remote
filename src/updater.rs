// Pemma Support: RustDesk's software update (version check, download, install) is gone. Pemma's
// own updater installs new versions of this host from Pemma's signed releases. What is left is
// the connection bookkeeping other modules still ask about, and a no-op for each entry point.

use std::sync::atomic::{AtomicUsize, Ordering};

static CONTROLLING_SESSION_COUNT: AtomicUsize = AtomicUsize::new(0);

pub fn update_controlling_session_count(count: usize) {
    CONTROLLING_SESSION_COUNT.store(count, Ordering::SeqCst);
}

#[allow(dead_code)]
pub fn start_auto_update() {}

/// True when no connection, controlling or controlled, is open.
pub fn has_no_active_conns() -> bool {
    crate::Connection::alive_conns().is_empty()
        && CONTROLLING_SESSION_COUNT.load(Ordering::SeqCst) == 0
}

/// Asks every logged-in user's server process whether any connection is open.
#[cfg(target_os = "macos")]
pub fn has_no_active_conns_ipc() -> bool {
    // Nothing updates this host from inside, so there is nothing to defer.
    false
}

#[cfg(target_os = "macos")]
pub fn start_auto_update_macos() {}
