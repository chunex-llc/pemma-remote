// Pemma Support: RustDesk's rendezvous mediator is gone. It registered this PC with a RustDesk
// server, punched holes, asked relays to carry sessions and listened on LAN, none of which a
// Pemma host does. What is left keeps the names the rest of the crate still refers to, and
// `start_all` starts the one thing the host runs: the loopback listener behind the token gate
// (see `crate::pemma`). Upstream's version of this file is in RustDesk 1.5.5.

use std::sync::atomic::AtomicBool;

/// Kept only because the IPC and UI code read it; nothing sets it.
pub(crate) static NEEDS_DEPLOY: AtomicBool = AtomicBool::new(false);

#[cfg(target_os = "android")]
pub(crate) fn reset_needs_deploy_notification() {}

#[derive(Clone)]
pub struct RendezvousMediator;

impl RendezvousMediator {
    /// There is no server connection to restart.
    pub fn restart() {}

    /// Starts the host. Never returns.
    pub async fn start_all() {
        crate::pemma::run().await
    }
}

/// Once re-sent this device's public key to the RustDesk server after it changed.
pub struct CheckIfResendPk;

impl CheckIfResendPk {
    pub fn new() -> Self {
        Self
    }
}
