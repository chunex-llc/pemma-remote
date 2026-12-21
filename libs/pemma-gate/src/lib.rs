//! Pemma Support's remote screen host: who may connect, and where.
//!
//! RustDesk's service is the controlled side. Pemma replaces how a controller is let in: there is
//! no ID, password, rendezvous server or relay. Pemma's agent on the PC connects to
//! `127.0.0.1:21118` and the viewer's first bytes are a one-time session token (see
//! `docs/pemma.md`). This crate owns that gate and nothing else, so it builds and tests on any
//! machine.

mod gate;

pub use gate::{Gate, Refused, FRAME_LEN, GATE_TIMEOUT, MAGIC, MAX_SESSION_LIFETIME, TOKEN_LEN};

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
        // The service runs as LocalSystem, so this is the machine's `%ProgramData%`.
        let base = std::env::var_os("ProgramData")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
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
pub async fn bind_loopback() -> TcpListener {
    let mut failures = 0u32;
    loop {
        match TcpListener::bind(LISTEN_ADDR).await {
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

/// Accepts connections on `listener` forever. Each one is checked by `gate` in its own task, so a
/// silent client holds only itself; `on_admitted` gets the ones that passed, with the token
/// frame consumed and nothing else read.
pub async fn serve<H, Fut>(listener: TcpListener, gate: Arc<Gate>, on_admitted: H)
where
    H: Fn(TcpStream, SocketAddr) -> Fut + Clone + Send + Sync + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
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
        let gate = gate.clone();
        let on_admitted = on_admitted.clone();
        tokio::spawn(async move {
            match gate.admit(&mut stream).await {
                Ok(()) => on_admitted(stream, addr).await,
                // Nothing is said to the peer: the stream is dropped, which closes it.
                Err(refused) => log::debug!("connection from {} refused: {}", addr, refused),
            }
        });
    }
}
