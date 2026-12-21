//! Pemma Support's remote screen host: who may connect, and where.
//!
//! RustDesk's service is the controlled side. Pemma replaces how a controller is let in: there is
//! no ID, password, rendezvous server or relay. Pemma's agent on the PC connects to
//! `127.0.0.1:21118` and the viewer's first bytes are a one-time session token (see
//! `docs/pemma.md`). This crate owns that gate and nothing else, so it builds and tests on any
//! machine.

mod gate;
mod owner;

pub use gate::{
    Gate, GateOptions, Refused, Trust, FRAME_LEN, GATE_TIMEOUT, MAGIC, MAX_PENDING,
    MAX_SESSION_LIFETIME, TOKEN_LEN,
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
        match bind_once() {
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
fn bind_once() -> std::io::Result<TcpListener> {
    use socket2::{Domain, Socket, Type};
    let socket = Socket::new(Domain::IPV4, Type::STREAM, None)?;
    set_exclusive_address_use(&socket)?;
    socket.bind(&LISTEN_ADDR.into())?;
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
fn bind_once() -> std::io::Result<TcpListener> {
    let std_listener = std::net::TcpListener::bind(LISTEN_ADDR)?;
    std_listener.set_nonblocking(true)?;
    TcpListener::from_std(std_listener)
}

/// Accepts connections on `listener` forever. Each one is checked by `gate` in its own task, so a
/// silent client holds only itself; `on_admitted` gets the ones that passed, with the token
/// frame consumed and nothing else read. At most [`Gate::max_pending`] wait at the gate at once;
/// a connection past that is closed unread.
pub async fn serve<H, Fut>(listener: TcpListener, gate: Arc<Gate>, on_admitted: H)
where
    H: Fn(TcpStream, SocketAddr) -> Fut + Clone + Send + Sync + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let pending = Arc::new(tokio::sync::Semaphore::new(gate.max_pending()));
    loop {
        let (mut stream, addr) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(err) => {
                log::warn!("accept failed: {}", err);
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let Ok(place) = pending.clone().try_acquire_owned() else {
            log::debug!("connection from {} refused: too many at the gate", addr);
            continue;
        };
        stream.set_nodelay(true).ok();
        let gate = gate.clone();
        let on_admitted = on_admitted.clone();
        tokio::spawn(async move {
            let admitted = gate.admit(&mut stream).await;
            // The place is for waiting at the gate, not for the session that follows.
            drop(place);
            match admitted {
                Ok(()) => on_admitted(stream, addr).await,
                // Nothing is said to the peer: the stream is dropped, which closes it.
                Err(refused) => log::debug!("connection from {} refused: {}", addr, refused),
            }
        });
    }
}
