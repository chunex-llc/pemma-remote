//! Which host process the service launched.
//!
//! The service starts the per-session host (`--server`) itself and keeps what identifies it: its
//! process id, held with the handle or child object that reserves the id. An admitted connection
//! is handed only to that process. Nothing else decides who the target is: not a name, not a path,
//! and not anything a peer says over a socket. A process that connects to the handoff endpoint is
//! accepted only if the operating system says its id is the launched one (or, where the launcher
//! runs the host through a wrapper, that it is a direct child of the launched one).

use std::any::Any;
use std::sync::{Arc, Mutex};

/// What the service remembers about the host it launched.
struct Launched {
    pid: u32,
    /// Keeps the id reserved (a process handle, a child that has not been waited for) for as long
    /// as the host is the current one.
    _keep: Box<dyn Any + Send + Sync>,
}

/// The host process the service launched for the current console session, if any.
pub struct HostRegistry {
    current: Mutex<Option<Launched>>,
}

impl HostRegistry {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            current: Mutex::new(None),
        })
    }

    /// The service launched a host with process id `pid`. `keep` is what holds that id (it is
    /// dropped when the host is replaced or cleared). Replaces the previous host: connections no
    /// longer go to it.
    pub fn host_launched(&self, pid: u32, keep: Box<dyn Any + Send + Sync>) {
        *self.lock() = Some(Launched { pid, _keep: keep });
    }

    /// The launched host is gone.
    pub fn clear(&self) {
        *self.lock() = None;
    }

    /// The process id of the host the service launched, if there is one.
    pub fn launched_pid(&self) -> Option<u32> {
        self.lock().as_ref().map(|launched| launched.pid)
    }

    /// Whether `pid` is the launched host, or (when `parent_of` is given) a direct child of it.
    /// The second case is for a launcher that runs the host through a wrapper process that stays
    /// alive as its parent.
    pub fn is_launched(&self, pid: u32, parent_of: Option<&dyn Fn(u32) -> Option<u32>>) -> bool {
        let Some(launched) = self.launched_pid() else {
            return false;
        };
        pid == launched || parent_of.map_or(false, |parent_of| parent_of(pid) == Some(launched))
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Option<Launched>> {
        self.current
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

/// The registry of the service process: `launch_server` and its macOS counterpart record the host
/// here, and the handoff endpoint consults it.
pub fn global_registry() -> &'static Arc<HostRegistry> {
    static REGISTRY: std::sync::OnceLock<Arc<HostRegistry>> = std::sync::OnceLock::new();
    REGISTRY.get_or_init(HostRegistry::new)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_launched_process_is_accepted() {
        let registry = HostRegistry::new();
        assert!(!registry.is_launched(10, None), "nothing launched yet");
        registry.host_launched(10, Box::new(()));
        assert!(registry.is_launched(10, None));
        assert!(!registry.is_launched(11, None));
        registry.host_launched(12, Box::new(()));
        assert!(!registry.is_launched(10, None), "the replaced host is no longer the target");
        assert!(registry.is_launched(12, None));
        registry.clear();
        assert!(!registry.is_launched(12, None));
    }

    #[test]
    fn a_child_of_the_launched_process_is_accepted_only_when_asked_for() {
        let registry = HostRegistry::new();
        registry.host_launched(100, Box::new(()));
        let parent = |pid: u32| if pid == 101 { Some(100) } else { Some(1) };
        assert!(!registry.is_launched(101, None));
        assert!(registry.is_launched(101, Some(&parent)));
        assert!(!registry.is_launched(102, Some(&parent)));
    }

    #[test]
    fn the_keep_is_dropped_when_the_host_is_replaced() {
        struct Flag(Arc<std::sync::atomic::AtomicBool>);
        impl Drop for Flag {
            fn drop(&mut self) {
                self.0.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        }
        let dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let registry = HostRegistry::new();
        registry.host_launched(1, Box::new(Flag(dropped.clone())));
        assert!(!dropped.load(std::sync::atomic::Ordering::SeqCst));
        registry.host_launched(2, Box::new(()));
        assert!(dropped.load(std::sync::atomic::Ordering::SeqCst));
    }
}
