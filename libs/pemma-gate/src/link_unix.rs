//! The handoff on Unix (macOS, and Linux for tests): an admitted TCP socket travels from the
//! root service to the host process over a Unix socket, as a file descriptor in `SCM_RIGHTS`.
//!
//! The service listens on a socket only root can create. A host connects to it, and the service
//! asks the kernel who the peer is (`SO_PEERCRED` / `LOCAL_PEERPID`): only the process it launched
//! becomes the link. The host asks the same of the service and requires uid 0 (root).

use std::io;
use std::mem::{size_of, zeroed};
use std::os::unix::io::{AsRawFd, FromRawFd, RawFd};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::Interest;
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Mutex;

use crate::registry::HostRegistry;

/// How long an admitted connection waits for the host to be there (a relaunch in progress).
pub const HOLD: Duration = Duration::from_secs(5);

/// Where the service listens in production: under `/var/run`, which only root can write to.
pub fn default_socket_path() -> PathBuf {
    PathBuf::from("/var/run/pemma-support-host.sock")
}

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

/// The service's end: the endpoint hosts connect to, and the link to the launched one.
pub struct ServiceLink {
    registry: Arc<HostRegistry>,
    active: Arc<Mutex<Option<ActiveLink>>>,
}

struct ActiveLink {
    /// The connected process.
    pid: u32,
    /// The launched host this link belongs to: it is the target only while that is still current.
    launched: u32,
    stream: UnixStream,
}

impl ServiceLink {
    /// Binds `path` (removing a stale socket there) and starts accepting hosts.
    /// `parent_of` lets a launcher that runs the host through a wrapper name the wrapper as the
    /// launched process; see [`HostRegistry::is_launched`].
    pub fn bind(
        registry: Arc<HostRegistry>,
        path: &Path,
        parent_of: Option<fn(u32) -> Option<u32>>,
    ) -> io::Result<Arc<Self>> {
        let _ = std::fs::remove_file(path);
        let listener = UnixListener::bind(path)?;
        // Anyone may connect; who gets to be the link is decided by process id, below.
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o666))?;
        }
        let link = Arc::new(Self {
            registry,
            active: Arc::new(Mutex::new(None)),
        });
        let accepting = link.clone();
        tokio::spawn(async move {
            loop {
                let stream = match listener.accept().await {
                    Ok((stream, _)) => stream,
                    Err(err) => {
                        log::warn!("handoff accept failed: {}", err);
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                };
                accepting.consider(stream, parent_of).await;
            }
        });
        Ok(link)
    }

    /// A process connected. It becomes the link only if the kernel says it is the host the
    /// service launched.
    async fn consider(&self, stream: UnixStream, parent_of: Option<fn(u32) -> Option<u32>>) {
        let pid = match stream.peer_cred().ok().and_then(|cred| cred.pid()) {
            Some(pid) if pid > 0 => pid as u32,
            _ => {
                log::warn!("handoff: refused a process whose id the system did not give");
                return;
            }
        };
        let parent = parent_of.as_ref().map(|f| f as &dyn Fn(u32) -> Option<u32>);
        let launched = match self.registry.launched_pid() {
            Some(launched) if self.registry.is_launched(pid, parent) => launched,
            _ => {
                log::warn!("handoff: refused process {}: it is not the host the service launched", pid);
                return;
            }
        };
        *self.active.lock().await = Some(ActiveLink { pid, launched, stream });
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
                // The link counts only while it is still the launched host's.
                let usable = active
                    .as_ref()
                    .map_or(false, |link| self.registry.launched_pid() == Some(link.launched));
                if usable {
                    if let Some(link) = active.as_ref() {
                        match send_fd(&link.stream, std_stream.as_raw_fd()).await {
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

async fn send_fd(socket: &UnixStream, fd: RawFd) -> io::Result<()> {
    loop {
        socket.writable().await?;
        match socket.try_io(Interest::WRITABLE, || sendmsg_fd(socket.as_raw_fd(), fd)) {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
            Err(e) => return Err(e),
        }
    }
}

fn sendmsg_fd(socket: RawFd, fd: RawFd) -> io::Result<()> {
    let mut byte = [1u8];
    let mut iov = libc::iovec {
        iov_base: byte.as_mut_ptr() as *mut libc::c_void,
        iov_len: 1,
    };
    let space = unsafe { libc::CMSG_SPACE(size_of::<RawFd>() as u32) } as usize;
    // u64s: the control buffer must be aligned for a cmsghdr.
    let mut control = vec![0u64; (space + 7) / 8];
    let mut msg: libc::msghdr = unsafe { zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = space as _;
    unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        if cmsg.is_null() {
            return Err(io::Error::new(io::ErrorKind::Other, "no control message space"));
        }
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(size_of::<RawFd>() as u32) as _;
        std::ptr::copy_nonoverlapping(
            &fd as *const RawFd as *const u8,
            libc::CMSG_DATA(cmsg),
            size_of::<RawFd>(),
        );
    }
    let sent = unsafe { libc::sendmsg(socket, &msg, 0) };
    if sent < 0 {
        return Err(io::Error::last_os_error());
    }
    if sent == 0 {
        return Err(io::Error::new(io::ErrorKind::WriteZero, "nothing sent"));
    }
    Ok(())
}

fn recvmsg_fd(socket: RawFd) -> io::Result<Option<RawFd>> {
    let mut byte = [0u8];
    let mut iov = libc::iovec {
        iov_base: byte.as_mut_ptr() as *mut libc::c_void,
        iov_len: 1,
    };
    // Room for one descriptor; a peer that sends more has them closed below.
    let space = unsafe { libc::CMSG_SPACE((4 * size_of::<RawFd>()) as u32) } as usize;
    let mut control = vec![0u64; (space + 7) / 8];
    let mut msg: libc::msghdr = unsafe { zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = space as _;
    // Linux sets close-on-exec atomically; macOS has no such flag, so it is set right after
    // (a window in which a process spawned by another thread could inherit it).
    #[cfg(target_os = "linux")]
    let flags = libc::MSG_CMSG_CLOEXEC;
    #[cfg(not(target_os = "linux"))]
    let flags = 0;
    let received = unsafe { libc::recvmsg(socket, &mut msg, flags) };
    if received < 0 {
        return Err(io::Error::last_os_error());
    }
    if received == 0 {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "the service closed the link"));
    }
    let mut taken: Option<RawFd> = None;
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                let header = libc::CMSG_LEN(0) as usize;
                let count = ((*cmsg).cmsg_len as usize).saturating_sub(header) / size_of::<RawFd>();
                for i in 0..count {
                    let mut fd: RawFd = -1;
                    std::ptr::copy_nonoverlapping(
                        libc::CMSG_DATA(cmsg).add(i * size_of::<RawFd>()),
                        &mut fd as *mut RawFd as *mut u8,
                        size_of::<RawFd>(),
                    );
                    if taken.is_none() {
                        taken = Some(fd);
                    } else {
                        libc::close(fd);
                    }
                }
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }
    if let Some(fd) = taken {
        // macOS has no MSG_CMSG_CLOEXEC.
        unsafe {
            let flags = libc::fcntl(fd, libc::F_GETFD);
            if flags >= 0 {
                libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC);
            }
        }
    }
    Ok(taken)
}

/// The host's end: connects to the service, checks the service is root, and hands every socket it
/// receives to `on_stream`. Reconnects forever; returns only when `on_stream` asks it to stop.
///
/// `server_uid` is the uid the service must run as (0 in production).
pub async fn receive<F>(path: &Path, server_uid: u32, mut on_stream: F)
where
    F: FnMut(tokio::net::TcpStream) -> bool,
{
    loop {
        match UnixStream::connect(path).await {
            Ok(socket) => {
                let uid = socket.peer_cred().ok().map(|cred| cred.uid());
                if uid != Some(server_uid) {
                    log::warn!("host: the handoff endpoint is not served by uid {}; not using it", server_uid);
                } else if receive_from(&socket, &mut on_stream).await {
                    return;
                }
            }
            Err(err) => log::debug!("host: cannot reach the handoff endpoint: {}", err),
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

/// Returns true if `on_stream` asked to stop.
async fn receive_from<F>(socket: &UnixStream, on_stream: &mut F) -> bool
where
    F: FnMut(tokio::net::TcpStream) -> bool,
{
    loop {
        if socket.readable().await.is_err() {
            return false;
        }
        match socket.try_io(Interest::READABLE, || recvmsg_fd(socket.as_raw_fd())) {
            Ok(Some(fd)) => {
                let stream = unsafe { std::net::TcpStream::from_raw_fd(fd) };
                // The socket was non-blocking in the service and stays so, but say it: tokio
                // needs it, and a descriptor from elsewhere is not taken on trust.
                let stream = match stream
                    .set_nonblocking(true)
                    .and_then(|_| tokio::net::TcpStream::from_std(stream))
                {
                    Ok(stream) => stream,
                    Err(err) => {
                        log::warn!("host: cannot use the handed-over socket: {}", err);
                        continue;
                    }
                };
                if on_stream(stream) {
                    return true;
                }
            }
            Ok(None) => {}
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Err(_) => return false,
        }
    }
}
