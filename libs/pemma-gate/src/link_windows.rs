//! The handoff on Windows: an admitted TCP socket travels from the LocalSystem service to the
//! host process with `WSADuplicateSocket`, the protocol information crossing a named pipe.
//!
//! The service creates the pipe with a DACL for SYSTEM only (and the first instance, so a name
//! someone else took is refused). A host connects, and the service asks the kernel who the client
//! is (`GetNamedPipeClientProcessId`): only the process it launched becomes the link. The socket is
//! duplicated *for that process id* (`WSADuplicateSocket`'s target), so nobody else could import
//! it even if the information leaked. The host checks who serves the pipe before it uses it.

use std::io;
use std::mem::{size_of, zeroed};
use std::os::windows::io::{AsRawHandle, AsRawSocket, FromRawSocket};
use std::ptr::null_mut;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeClient, NamedPipeServer, ServerOptions};
use tokio::sync::Mutex;
use winapi::shared::minwindef::DWORD;
use winapi::um::minwinbase::SECURITY_ATTRIBUTES;
use winapi::um::winbase::{LocalFree, GetNamedPipeClientProcessId, GetNamedPipeServerProcessId};
use winapi::um::winsock2::{
    WSADuplicateSocketW, WSAGetLastError, WSASocketW, INVALID_SOCKET, WSAPROTOCOL_INFOW,
    WSA_FLAG_OVERLAPPED,
};

use crate::registry::HostRegistry;

/// `WSA_FLAG_NO_HANDLE_INHERIT` (winsock2.h).
const WSA_FLAG_NO_HANDLE_INHERIT: DWORD = 0x80;

/// How long an admitted connection waits for the host to be there (a relaunch in progress).
pub const HOLD: Duration = Duration::from_secs(5);
/// How long the host has to answer that it took the socket.
const ACK_TIMEOUT: Duration = Duration::from_secs(5);

/// The pipe the service serves and the host connects to.
pub const PIPE_NAME: &str = r"\\.\pipe\PemmaSupport-host";

const INFO_LEN: usize = size_of::<WSAPROTOCOL_INFOW>();

/// Why an admitted connection could not be handed to a host.
#[derive(Debug)]
pub enum HandoffError {
    /// No host the service launched was connected in time.
    NoHost,
    Io(io::Error),
}

impl std::fmt::Display for HandoffError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HandoffError::NoHost => write!(f, "no host process connected in time"),
            HandoffError::Io(e) => write!(f, "{}", e),
        }
    }
}

/// The service's end: the pipe hosts connect to, and the link to the launched one.
pub struct ServiceLink {
    registry: Arc<HostRegistry>,
    active: Arc<Mutex<Option<ActiveLink>>>,
}

struct ActiveLink {
    /// The connected process: the target of the duplication.
    pid: u32,
    /// The launched host this link belongs to: it is the target only while that is still current.
    launched: u32,
    pipe: NamedPipeServer,
}

/// A pipe instance reachable by SYSTEM only.
fn create_instance(name: &str, first: bool, administrators: bool) -> io::Result<NamedPipeServer> {
    // D:P protected DACL; (A;;GA;;;SY) generic all to LocalSystem. Hosts run as SYSTEM. Tests run
    // as an administrator and ask for (A;;GA;;;BA) as well.
    let sddl = if administrators {
        "D:P(A;;GA;;;SY)(A;;GA;;;BA)\0"
    } else {
        "D:P(A;;GA;;;SY)\0"
    };
    let sddl: Vec<u16> = sddl.encode_utf16().collect();
    let mut descriptor = null_mut();
    let ok = unsafe {
        winapi::shared::sddl::ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            1, // SDDL_REVISION_1
            &mut descriptor,
            null_mut(),
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as DWORD,
        lpSecurityDescriptor: descriptor,
        bInheritHandle: 0,
    };
    let result = unsafe {
        ServerOptions::new()
            .first_pipe_instance(first)
            .reject_remote_clients(true)
            .create_with_security_attributes_raw(
                name,
                &mut attributes as *mut SECURITY_ATTRIBUTES as *mut _,
            )
    };
    unsafe { LocalFree(descriptor as _) };
    result
}

impl ServiceLink {
    /// Creates the pipe (failing if the name is already taken) and starts accepting hosts.
    pub fn bind(registry: Arc<HostRegistry>, name: &str) -> io::Result<Arc<Self>> {
        Self::bind_with(registry, name, false)
    }

    /// As [`ServiceLink::bind`]; `administrators` also lets Administrators open the pipe, which
    /// only a test (run as an administrator, not SYSTEM) wants.
    pub(crate) fn bind_with(
        registry: Arc<HostRegistry>,
        name: &str,
        administrators: bool,
    ) -> io::Result<Arc<Self>> {
        let first = create_instance(name, true, administrators)?;
        let link = Arc::new(Self {
            registry,
            active: Arc::new(Mutex::new(None)),
        });
        let accepting = link.clone();
        let name = name.to_owned();
        tokio::spawn(async move {
            let mut server = first;
            loop {
                if let Err(err) = server.connect().await {
                    log::warn!("handoff pipe connect failed: {}", err);
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    match create_instance(&name, false, administrators) {
                        Ok(next) => server = next,
                        Err(err) => {
                            log::error!("handoff pipe cannot be recreated: {}", err);
                            tokio::time::sleep(Duration::from_secs(1)).await;
                        }
                    }
                    continue;
                }
                // The next client needs an instance of its own.
                let next = loop {
                    match create_instance(&name, false, administrators) {
                        Ok(next) => break next,
                        Err(err) => {
                            log::error!("handoff pipe cannot be recreated: {}", err);
                            tokio::time::sleep(Duration::from_secs(1)).await;
                        }
                    }
                };
                let connected = std::mem::replace(&mut server, next);
                accepting.consider(connected).await;
            }
        });
        Ok(link)
    }

    /// A process connected. It becomes the link only if the kernel says it is the host the
    /// service launched.
    async fn consider(&self, pipe: NamedPipeServer) {
        let mut pid: DWORD = 0;
        let ok = unsafe { GetNamedPipeClientProcessId(pipe.as_raw_handle() as _, &mut pid) };
        if ok == 0 || pid == 0 {
            log::warn!("handoff: refused a client whose process id the system did not give");
            return;
        }
        let launched = match self.registry.launched_pid() {
            Some(launched) if self.registry.is_launched(pid, None) => launched,
            _ => {
                log::warn!("handoff: refused process {}: it is not the host the service launched", pid);
                return;
            }
        };
        *self.active.lock().await = Some(ActiveLink { pid, launched, pipe });
    }

    /// Hands `stream`, already admitted, to the launched host. Waits up to `hold` for one to be
    /// connected (a relaunch in progress); past that the caller closes the connection.
    pub async fn deliver(
        &self,
        stream: tokio::net::TcpStream,
        hold: Duration,
    ) -> Result<(), HandoffError> {
        let std_stream = stream.into_std().map_err(HandoffError::Io)?;
        let deadline = Instant::now() + hold;
        loop {
            {
                let mut active = self.active.lock().await;
                let usable = active
                    .as_ref()
                    .map_or(false, |link| self.registry.launched_pid() == Some(link.launched));
                if usable {
                    if let Some(link) = active.as_mut() {
                        match send_socket(link, &std_stream).await {
                            Ok(()) => return Ok(()),
                            Err(err) => {
                                log::warn!("handoff to process {} failed: {}", link.pid, err);
                                *active = None;
                            }
                        }
                    }
                } else {
                    *active = None;
                }
            }
            if Instant::now() >= deadline {
                return Err(HandoffError::NoHost);
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

/// Duplicates the socket for the link's process and sends the information; the service keeps its
/// own descriptor until the host says it has taken the socket.
async fn send_socket(link: &mut ActiveLink, stream: &std::net::TcpStream) -> io::Result<()> {
    let mut info: WSAPROTOCOL_INFOW = unsafe { zeroed() };
    let rc = unsafe { WSADuplicateSocketW(stream.as_raw_socket() as _, link.pid, &mut info) };
    if rc != 0 {
        return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
    }
    let bytes = unsafe { std::slice::from_raw_parts(&info as *const _ as *const u8, INFO_LEN) };
    link.pipe.write_all(bytes).await?;
    let mut ack = [0u8; 1];
    match tokio::time::timeout(ACK_TIMEOUT, link.pipe.read_exact(&mut ack)).await {
        Ok(Ok(_)) if ack[0] == 1 => Ok(()),
        Ok(Ok(_)) => Err(io::Error::new(io::ErrorKind::Other, "the host refused the socket")),
        Ok(Err(err)) => Err(err),
        Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "the host did not take the socket")),
    }
}

/// The host's end: connects to the service's pipe, checks (by `verify_server`, given the process
/// id of whoever serves it) that the service is on the other end, and hands every socket it
/// receives to `on_stream`. Reconnects forever; returns only when `on_stream` asks it to stop.
pub async fn receive<V, F>(name: &str, verify_server: V, mut on_stream: F)
where
    V: Fn(u32) -> bool,
    F: FnMut(tokio::net::TcpStream) -> bool,
{
    loop {
        match ClientOptions::new().open(name) {
            Ok(mut pipe) => {
                let mut pid: DWORD = 0;
                let ok = unsafe { GetNamedPipeServerProcessId(pipe.as_raw_handle() as _, &mut pid) };
                if ok == 0 || pid == 0 || !verify_server(pid) {
                    log::warn!("host: the handoff pipe is not served by the service; not using it");
                } else if receive_from(&mut pipe, &mut on_stream).await {
                    return;
                }
            }
            Err(err) => log::debug!("host: cannot reach the handoff pipe: {}", err),
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

/// Returns true if `on_stream` asked to stop.
async fn receive_from<F>(pipe: &mut NamedPipeClient, on_stream: &mut F) -> bool
where
    F: FnMut(tokio::net::TcpStream) -> bool,
{
    loop {
        let mut info: WSAPROTOCOL_INFOW = unsafe { zeroed() };
        let buffer = unsafe { std::slice::from_raw_parts_mut(&mut info as *mut _ as *mut u8, INFO_LEN) };
        if pipe.read_exact(buffer).await.is_err() {
            return false;
        }
        const FROM_PROTOCOL_INFO: i32 = -1;
        let socket = unsafe {
            WSASocketW(
                FROM_PROTOCOL_INFO,
                FROM_PROTOCOL_INFO,
                FROM_PROTOCOL_INFO,
                &mut info,
                0,
                // Not inheritable: a process the SYSTEM host starts must not get the admitted socket.
                WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT,
            )
        };
        if socket == INVALID_SOCKET {
            log::warn!("host: cannot take the handed-over socket: {}", unsafe { WSAGetLastError() });
            if pipe.write_all(&[0u8]).await.is_err() {
                return false;
            }
            continue;
        }
        let stream = unsafe { std::net::TcpStream::from_raw_socket(socket as _) };
        // A duplicated socket is blocking; tokio needs it not to be.
        let stream = match stream
            .set_nonblocking(true)
            .and_then(|_| tokio::net::TcpStream::from_std(stream))
        {
            Ok(stream) => stream,
            Err(err) => {
                log::warn!("host: cannot use the handed-over socket: {}", err);
                if pipe.write_all(&[0u8]).await.is_err() {
                    return false;
                }
                continue;
            }
        };
        if pipe.write_all(&[1u8]).await.is_err() {
            return false;
        }
        if on_stream(stream) {
            return true;
        }
    }
}
