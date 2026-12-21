// Pemma Support: RustDesk's heartbeat to its API server (strategy, device info, pro features) is
// gone. This keeps the few names the rest of the crate reads; nothing here opens a connection.

use std::sync::Mutex;

use hbb_common::tokio::sync::broadcast;

lazy_static::lazy_static! {
    static ref SENDER: Mutex<broadcast::Sender<Vec<i32>>> = Mutex::new(broadcast::channel(1).0);
}

pub fn start() {}

/// A receiver that never fires: no server tells this host to close a connection.
pub fn signal_receiver() -> broadcast::Receiver<Vec<i32>> {
    SENDER.lock().unwrap().subscribe()
}

pub fn is_pro() -> bool {
    false
}

#[cfg(feature = "flutter")]
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub fn register_switch_grant(_switch_uuid: String) {}
