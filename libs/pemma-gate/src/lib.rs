//! Pemma Support's remote screen host: who may connect, and where.
//!
//! RustDesk's service is the controlled side. Pemma replaces how a controller is let in: there is
//! no ID, password, rendezvous server or relay. Pemma's agent on the PC connects to
//! `127.0.0.1:21118` and the viewer's first bytes are a one-time session token (see
//! `docs/pemma.md`). This crate owns that gate and nothing else, so it builds and tests on any
//! machine.

mod gate;
mod owner;
mod registry;
#[cfg(unix)]
mod link_unix;
#[cfg(windows)]
mod link_windows;

#[cfg(any(test, feature = "test-hooks"))]
pub use gate::GateOptions;
pub use registry::{global_registry, HostRegistry};
#[cfg(unix)]
pub use link_unix::{default_socket_path, receive, HandoffError, ServiceLink, HOLD};
#[cfg(windows)]
pub use link_windows::{receive, HandoffError, ServiceLink, HOLD, PIPE_NAME};
pub use gate::{
    Gate, Refused, Trust, FRAME_LEN, GATE_TIMEOUT, MAGIC, MAX_PENDING, MAX_SESSION_LIFETIME,
    TOKEN_LEN,
};

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::{TcpListener, TcpStream};

/// The one address the host listens on. Loopback only: the agent on this PC is the only peer.
pub const LISTEN_ADDR: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST), 21118);

/// `{updater}\remote` of the pipe protocol (section 8.5), the only place that path is written down.
/// The file inside is [`SESSION_FILE`].
pub fn session_dir() -> PathBuf {
    #[cfg(windows)]
    {
        // FOLDERID_ProgramData, asked of the shell rather than read from the environment.
        let base = owner::win::program_data().unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
        base.join("PemmaSupportUpdate").join("remote")
    }
    #[cfg(not(windows))]
    {
        // macOS (and Linux, where only the tests run) use the macOS layout of the contract.
        PathBuf::from("/Library/Application Support/Pemma Support/updater/remote")
    }
}

/// Name of the session file inside [`session_dir`].
pub const SESSION_FILE: &str = "session.json";

/// The session file of this PC.
pub fn session_file() -> PathBuf {
    session_dir().join(SESSION_FILE)
}

/// Binds [`LISTEN_ADDR`], retrying every second until it is free (a restarting service's old
/// process may still hold it for a moment). Never binds any other address.
///
/// On Windows the socket is bound with `SO_EXCLUSIVEADDRUSE`, so no other process can bind the
/// port alongside it, whatever options that process sets.
pub async fn bind_loopback() -> TcpListener {
    let mut failures = 0u32;
    loop {
        match bind_at(LISTEN_ADDR) {
            Ok(listener) => {
                log::info!("Pemma Support listening on {}", LISTEN_ADDR);
                return listener;
            }
            Err(err) => {
                if failures % 60 == 0 {
                    log::error!("cannot listen on {}: {}", LISTEN_ADDR, err);
                }
                failures = failures.saturating_add(1);
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
    }
}

#[cfg(windows)]
fn bind_at(addr: SocketAddr) -> std::io::Result<TcpListener> {
    use socket2::{Domain, Socket, Type};
    let socket = Socket::new(Domain::IPV4, Type::STREAM, None)?;
    set_exclusive_address_use(&socket)?;
    socket.bind(&addr.into())?;
    socket.listen(1024)?;
    socket.set_nonblocking(true)?;
    TcpListener::from_std(socket.into())
}

/// `SO_EXCLUSIVEADDRUSE`: while this socket is bound, no other socket may bind the address.
#[cfg(windows)]
fn set_exclusive_address_use(socket: &socket2::Socket) -> std::io::Result<()> {
    use std::os::windows::io::AsRawSocket;
    use winapi::um::winsock2::{setsockopt, SOCKET_ERROR, SOL_SOCKET, SO_EXCLUSIVEADDRUSE};
    let on: u32 = 1;
    let rc = unsafe {
        setsockopt(
            socket.as_raw_socket() as _,
            SOL_SOCKET,
            SO_EXCLUSIVEADDRUSE,
            &on as *const u32 as *const _,
            std::mem::size_of::<u32>() as _,
        )
    };
    if rc == SOCKET_ERROR {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(windows))]
fn bind_at(addr: SocketAddr) -> std::io::Result<TcpListener> {
    let std_listener = std::net::TcpListener::bind(addr)?;
    std_listener.set_nonblocking(true)?;
    TcpListener::from_std(std_listener)
}

/// Accepts connections on `listener` forever. Each one is checked by `gate` in its own task, so a
/// silent client holds only itself; `on_admitted` gets the ones that passed, with the token
/// frame consumed and nothing else read.
///
/// At most [`Gate::max_pending`] connections wait at the gate. When that many are waiting, the
/// oldest is dropped to take the newest, so a local loop opening silent connections cannot keep
/// the real viewer out: its connection always gets a place, and they are the ones that age out.
pub async fn serve<H, Fut>(listener: TcpListener, gate: Arc<Gate>, on_admitted: H)
where
    H: Fn(TcpStream, SocketAddr) -> Fut + Clone + Send + Sync + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    // The connections waiting at the gate, oldest first, each with the way to tell it to go.
    type Waiting = std::sync::Mutex<std::collections::VecDeque<(u64, Arc<tokio::sync::Notify>)>>;
    let waiting: Arc<Waiting> = Arc::default();
    let mut next_id = 0u64;
    loop {
        let (mut stream, addr) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(err) => {
                log::warn!("accept failed: {}", err);
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        stream.set_nodelay(true).ok();
        let id = next_id;
        next_id = next_id.wrapping_add(1);
        let go = Arc::new(tokio::sync::Notify::new());
        {
            let mut queue = lock(&waiting);
            while queue.len() >= gate.max_pending() {
                if let Some((_, oldest)) = queue.pop_front() {
                    // notify_one keeps the wake-up if that task has not reached its wait yet.
                    oldest.notify_one();
                }
            }
            queue.push_back((id, go.clone()));
        }
        let gate = gate.clone();
        let waiting = waiting.clone();
        let on_admitted = on_admitted.clone();
        tokio::spawn(async move {
            let admitted = tokio::select! {
                admitted = gate.admit(&mut stream) => Some(admitted),
                _ = go.notified() => None,
            };
            // Done waiting, one way or the other: the session that follows is not at the gate.
            lock(&waiting).retain(|(waiting_id, _)| *waiting_id != id);
            match admitted {
                Some(Ok(())) => on_admitted(stream, addr).await,
                // Nothing is said to the peer: the stream is dropped, which closes it.
                Some(Err(refused)) => log::debug!("connection from {} refused: {}", addr, refused),
                None => log::debug!("connection from {} dropped: room for a newer one", addr),
            }
        });
    }
}

fn lock<T>(m: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    // A panic elsewhere must not take the listener down with it.
    m.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// The service's listener: admitted connections are handed to the launched host over `link`.
/// Never returns. The connection is held up to [`HOLD`] for a host that is being relaunched, then
/// closed.
pub async fn serve_in_service(listener: TcpListener, gate: Arc<Gate>, link: Arc<ServiceLink>) {
    serve(listener, gate, move |stream, addr| {
        let link = link.clone();
        async move {
            // The stream is the service's until the host has it: on failure it is dropped here,
            // which closes the connection without a word.
            if let Err(err) = link.deliver(stream, HOLD).await {
                log::warn!("session from {} not handed to a host: {}", addr, err);
            }
        }
    })
    .await
}

/// Runs the service side on Unix: binds the handoff socket at `socket` (retrying while it cannot
/// be made), then the loopback listener behind the gate. `parent_of` names the launched process's
/// direct children as acceptable too, for a launcher that runs the host through a wrapper.
#[cfg(unix)]
pub async fn run_service(
    registry: Arc<HostRegistry>,
    socket: PathBuf,
    parent_of: Option<fn(u32) -> Option<u32>>,
) -> ! {
    let link = loop {
        match ServiceLink::bind(registry.clone(), &socket, parent_of) {
            Ok(link) => break link,
            Err(err) => {
                log::error!("cannot serve the handoff socket {}: {}", socket.display(), err);
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
    };
    let listener = bind_loopback().await;
    serve_in_service(listener, Gate::new(session_file()), link).await;
    loop {
        tokio::time::sleep(Duration::from_secs(3600)).await;
    }
}

/// Runs the service side on Windows: creates the handoff pipe (retrying while its name is taken),
/// then the loopback listener behind the gate.
#[cfg(windows)]
pub async fn run_service(registry: Arc<HostRegistry>) -> ! {
    let link = loop {
        match ServiceLink::bind(registry.clone(), PIPE_NAME) {
            Ok(link) => break link,
            Err(err) => {
                log::error!("cannot serve the handoff pipe {}: {}", PIPE_NAME, err);
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
    };
    let listener = bind_loopback().await;
    serve_in_service(listener, Gate::new(session_file()), link).await;
    loop {
        tokio::time::sleep(Duration::from_secs(3600)).await;
    }
}

#[cfg(all(test, unix))]
mod handoff_tests;

#[cfg(all(test, windows))]
mod windows_handoff_tests;

#[cfg(test)]
mod bind_tests {
    use super::*;

    #[tokio::test]
    async fn a_second_bind_of_the_address_fails_while_the_first_listener_is_open() {
        let first = bind_at("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = first.local_addr().unwrap();
        assert!(bind_at(addr).is_err(), "the address is held");
        drop(first);
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn on_windows_not_even_a_socket_that_asks_to_reuse_the_address_can_bind_it() {
        use socket2::{Domain, Socket, Type};
        let first = bind_at("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = first.local_addr().unwrap();
        let other = Socket::new(Domain::IPV4, Type::STREAM, None).unwrap();
        other.set_reuse_address(true).unwrap();
        assert!(other.bind(&addr.into()).is_err(), "SO_EXCLUSIVEADDRUSE holds it");
        drop(first);
    }
}
