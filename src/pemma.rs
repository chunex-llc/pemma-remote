//! Pemma Support: how the host takes a controller.
//!
//! Everything RustDesk does to find, introduce and authorise a controller is replaced by one
//! rule: a connection to `127.0.0.1:21118` is let in only when Pemma's server signs the challenge
//! the service sends on it, a grant (the `pemma-gate` crate, `docs/pemma.md`). After that gate the session has the
//! rights of a fully authorised controller of an installed service, minus the features below.
//!
//! This file is the whole of Pemma's policy inside RustDesk; the cut points elsewhere call it.

use base::config::keys;
use hbb_common::{allow_err, log};

use crate::server::{create_tcp_connection, new as new_server, ConnectionMeta, ServerPtr};

/// What a salon sees: every place the program names itself uses this.
pub const PRODUCT_NAME: &str = "Pemma Support";

/// Names the product, once, before anything reads the name: the window titles, the tray, the
/// notifications, the service and the folders the program chooses (its config and log folders are
/// named after it). RustDesk's own "custom client" mechanism is how a rebranded build does this.
pub fn brand() {
    if let Ok(mut name) = hbb_common::config::APP_NAME.write() {
        *name = PRODUCT_NAME.to_owned();
    }
}

/// A salon's copy never starts a server of its own from the small window, never elevates itself
/// and never starts quick support.
pub const GUI_STARTS_SERVER: bool = false;

/// Nothing in this program elevates itself, runs itself as SYSTEM or another account, or starts a
/// server by its own choice. The only privileged process is the installed service, which the
/// service manager (Windows) or launchd (macOS) starts from the protected folder, and what it
/// starts in turn. Every place upstream would elevate (a UAC prompt, a run-as-SYSTEM relaunch, the
/// portable service of "quick support", an installer or updater handoff, `osascript` with
/// administrator privileges) asks here first, and is refused.
pub const SELF_ELEVATION_ALLOWED: bool = false;

/// The error for a place that would elevate, in the shape those places return.
pub fn refuse_elevation<T>(what: &str) -> hbb_common::ResultType<T> {
    log::error!("Pemma Support: refusing to elevate ({})", what);
    hbb_common::bail!("Pemma Support never elevates itself ({})", what)
}

pub use pemma_gate::commands::{is_viewer_launch, shows_a_window, viewer_may_run};

/// When the banner's window last said it was running (the second counter of the process), for
/// `banner_ui_alive`. Starts at zero: the window has until `BANNER_UI_STALE_SECS` to start.
static BANNER_UI_BEAT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static BANNER_CLOCK: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
/// How long the banner's window may go without a beat before the process stops vouching for it.
pub const BANNER_UI_STALE_SECS: u64 = 3;

fn banner_clock_secs() -> u64 {
    BANNER_CLOCK.get_or_init(std::time::Instant::now).elapsed().as_secs()
}

/// Called by the banner's window every second (through the bridge): it is running.
pub fn banner_ui_beat() {
    BANNER_UI_BEAT.store(banner_clock_secs(), std::sync::atomic::Ordering::Relaxed);
}

/// Whether the banner's window has beaten lately. The banner process sends its heartbeat to the
/// host only while this is true, so a process that is suspended *or* whose window hangs goes silent
/// and the host ends the session.
pub fn banner_ui_alive() -> bool {
    let now = banner_clock_secs();
    now.saturating_sub(BANNER_UI_BEAT.load(std::sync::atomic::Ordering::Relaxed)) <= BANNER_UI_STALE_SECS
}

/// Whether the banner is where the person at the PC is looking, which is what it has to be for the
/// banner to say it is alive (Windows). It is not if the input desktop is not the one this window is
/// on (someone made and switched to another desktop), or if no visible window of this process is on
/// the current virtual desktop (someone moved it, or switched to another one). The desktop that
/// holds a UAC prompt, the lock screen or Ctrl+Alt+Del cannot be opened by a user's process; the
/// banner cannot be shown there and is not asked to be, so that does not count against it.
#[cfg(windows)]
pub fn banner_is_in_view() -> bool {
    use winapi::um::processthreadsapi::{GetCurrentProcessId, GetCurrentThreadId};
    use winapi::um::winuser::{
        CloseDesktop, EnumWindows, GetThreadDesktop, GetUserObjectInformationW, GetWindowThreadProcessId,
        IsWindowVisible, OpenInputDesktop, UOI_NAME,
    };
    unsafe fn desktop_name(desktop: winapi::shared::minwindef::LPVOID) -> Option<String> {
        let mut buffer = [0u16; 256];
        let mut needed = 0u32;
        if GetUserObjectInformationW(desktop, UOI_NAME as i32, buffer.as_mut_ptr() as _, (buffer.len() * 2) as u32, &mut needed) == 0 {
            return None;
        }
        Some(String::from_utf16_lossy(&buffer[..(needed as usize / 2).saturating_sub(1)]))
    }
    unsafe extern "system" fn collect(
        window: winapi::shared::windef::HWND,
        found: winapi::shared::minwindef::LPARAM,
    ) -> winapi::shared::minwindef::BOOL {
        let found = &mut *(found as *mut Vec<usize>);
        let mut process = 0u32;
        GetWindowThreadProcessId(window, &mut process);
        if process == GetCurrentProcessId() && IsWindowVisible(window) != 0 {
            found.push(window as usize);
        }
        1
    }
    unsafe {
        // DESKTOP_READOBJECTS
        let input = OpenInputDesktop(0, 0, 0x0001);
        if !input.is_null() {
            let mine = desktop_name(GetThreadDesktop(GetCurrentThreadId()) as _);
            let theirs = desktop_name(input as _);
            CloseDesktop(input);
            // Hidden only if the input desktop is one we could open, is not ours, and is not one
            // the system itself shows (the logon and lock desktop, the screen saver's).
            let system_desktop = theirs.as_deref().map_or(false, |name| {
                ["winlogon", "screen-saver", "disconnect"]
                    .iter()
                    .any(|system| name.eq_ignore_ascii_case(system))
            });
            if mine.is_none() || (mine != theirs && !system_desktop) {
                return false;
            }
        }
        let mut windows: Vec<usize> = Vec::new();
        EnumWindows(Some(collect), &mut windows as *mut Vec<usize> as _);
        if windows.is_empty() {
            return false;
        }
        use windows::Win32::{
            Foundation::HWND,
            System::Com::{CoCreateInstance, CLSCTX_ALL},
            UI::Shell::{IVirtualDesktopManager, VirtualDesktopManager},
        };
        // COM is made ready for this call (the window's thread may or may not have it), and left as
        // it was found. The first thing that goes wrong is logged once.
        use windows::Win32::System::Com::{CoInitializeEx, CoUninitialize, COINIT_APARTMENTTHREADED};
        let initialised = CoInitializeEx(None, COINIT_APARTMENTTHREADED).is_ok();
        let manager: windows::core::Result<IVirtualDesktopManager> =
            CoCreateInstance(&VirtualDesktopManager, None, CLSCTX_ALL);
        let result = match manager {
            // Fails open: with no answer to ask for (an older Windows, or COM refusing), the desktop
            // test above is all there is.
            Err(error) => {
                static LOGGED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
                if !LOGGED.swap(true, std::sync::atomic::Ordering::Relaxed) {
                    log::warn!("Pemma Support: cannot ask for the virtual desktop: {}", error);
                }
                true
            }
            Ok(manager) => windows.iter().any(|w| {
                match manager.IsWindowOnCurrentVirtualDesktop(HWND(*w as *mut _)) {
                    Ok(on) => on.as_bool(),
                    Err(error) => {
                        static LOGGED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
                        if !LOGGED.swap(true, std::sync::atomic::Ordering::Relaxed) {
                            log::warn!("Pemma Support: the virtual desktop answered with an error: {}", error);
                        }
                        true
                    }
                }
            }),
        };
        if initialised {
            CoUninitialize();
        }
        result
    }
}

/// The banner this host started for this session: its process id, and the handle that keeps the id
/// from being reused (Windows). The host accepts a banner only from this process.
#[cfg(windows)]
static BANNER_PROCESS: std::sync::Mutex<Option<(u32, isize)>> = std::sync::Mutex::new(None);

/// Called with the process handle `LaunchProcessWin` returned for the banner the host just started.
#[cfg(windows)]
pub fn banner_started(handle: *mut std::ffi::c_void) {
    use winapi::um::{handleapi::CloseHandle, processthreadsapi::GetProcessId};
    if handle.is_null() {
        return;
    }
    let pid = unsafe { GetProcessId(handle as _) };
    if let Ok(mut slot) = BANNER_PROCESS.lock() {
        if let Some((_, old)) = slot.replace((pid, handle as isize)) {
            unsafe { CloseHandle(old as _) };
        }
    }
}

/// The process id of the banner this host started, if it did.
#[cfg(windows)]
pub fn banner_pid() -> Option<u32> {
    BANNER_PROCESS.lock().ok().and_then(|slot| slot.map(|(pid, _)| pid))
}

/// What the host's error says when the process serving the banner's pipe is one it did not start.
pub const STRAY_BANNER: &str = "stray banner: ";

/// Whether the banner this host started is still running (Windows): its process has not exited. The
/// host starts another only when it is not.
#[cfg(windows)]
pub fn banner_running() -> bool {
    use winapi::um::synchapi::WaitForSingleObject;
    const WAIT_TIMEOUT: u32 = 0x102;
    BANNER_PROCESS
        .lock()
        .ok()
        .and_then(|slot| *slot)
        .map_or(false, |(_, handle)| unsafe { WaitForSingleObject(handle as _, 0) } == WAIT_TIMEOUT)
}

/// Ends a banner process the host did not start (one left from before the host was restarted, or
/// one somebody else made), so the host can start its own.
#[cfg(windows)]
pub fn end_stray_banner(pid: u32) {
    use winapi::um::{
        handleapi::CloseHandle,
        processthreadsapi::{GetProcessId, OpenProcess, TerminateProcess},
        winbase::QueryFullProcessImageNameW,
    };
    const PROCESS_TERMINATE: u32 = 0x0001;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    unsafe {
        // The handle first; then, holding it, what it is: a process with this id that runs this
        // program's own image. An id the system has since given to another program is left alone.
        let process = OpenProcess(PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if process.is_null() {
            return;
        }
        let mut buffer = [0u16; 1024];
        let mut length = buffer.len() as u32;
        let is_ours = GetProcessId(process) == pid
            && QueryFullProcessImageNameW(process, 0, buffer.as_mut_ptr(), &mut length) != 0
            && std::env::current_exe().ok().map_or(false, |own| {
                String::from_utf16_lossy(&buffer[..length as usize]).eq_ignore_ascii_case(&own.to_string_lossy())
            });
        if is_ours && banner_pid() != Some(pid) {
            TerminateProcess(process, 1);
        }
        CloseHandle(process);
    }
}

/// The commands this build acts on: the common list, plus the development service of a test build
/// on Unix (which no shipped build has).
pub fn arguments_allowed(args: &[String]) -> bool {
    #[cfg(all(unix, feature = "pemma-dev-service"))]
    let extra: &[&str] = &["--pemma-service"];
    #[cfg(not(all(unix, feature = "pemma-dev-service")))]
    let extra: &[&str] = &[];
    pemma_gate::commands::arguments_allowed_with(args, extra)
}

/// Whether a privileged process (the service, the per-session host) may run from where this
/// program is. On Windows the program runs from a folder it unpacked into, and that folder must be
/// one only SYSTEM and Administrators can change; anything else is refused. Elsewhere there is no
/// unpack folder.
pub fn privileged_start_allowed() -> bool {
    #[cfg(windows)]
    {
        let Ok(exe) = std::env::current_exe() else {
            log::error!("Pemma Support: cannot tell where this program is running from");
            return false;
        };
        let Some(dir) = exe.parent() else { return false };
        let checked = pemma_gate::install::check_install_folder(dir)
            .and_then(|_| pemma_gate::install::check_install_file(&exe));
        if let Err(why) = checked {
            log::error!("Pemma Support: refusing to run privileged from here: {}", why);
            return false;
        }
    }
    true
}

/// The folder and program this process runs from, if that is the unpack folder of an installed
/// service (so the rest of the program knows it is "installed").
#[cfg(windows)]
pub fn installed_location() -> Option<(String, String)> {
    let exe = std::env::current_exe().ok()?;
    let dir = exe.parent()?;
    if pemma_gate::install::is_in_install_root(dir) {
        Some((dir.to_string_lossy().into_owned(), exe.to_string_lossy().into_owned()))
    } else {
        None
    }
}

/// Runs the host (the per-session `--server` process): it listens for nothing. The long-lived
/// privileged service owns the one listener and the grant gate, and hands each admitted
/// connection to this process, the host it launched; this side takes the socket and carries on
/// with RustDesk's connection handling exactly as for a connection it had accepted itself.
pub async fn run() -> ! {
    crate::server::check_zombie();
    let server = new_server();
    // `receive` hands over a socket already made non-blocking and registered with tokio.
    let on_stream = move |stream: hbb_common::tokio::net::TcpStream| -> bool {
        let server = server.clone();
        hbb_common::tokio::spawn(async move {
            let addr = stream.peer_addr().unwrap_or(pemma_gate::LISTEN_ADDR);
            admitted(server, stream, addr).await
        });
        false
    };
    #[cfg(windows)]
    pemma_gate::receive(pemma_gate::PIPE_NAME, is_the_service, on_stream).await;
    #[cfg(unix)]
    pemma_gate::receive(&pemma_gate::default_socket_path(), 0, on_stream).await;
    // `receive` runs for the life of the process; if it ever returned, park rather than abort.
    loop {
        hbb_common::tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
    }
}

/// Whether the process serving the handoff pipe is the Pemma Support service: LocalSystem, and
/// this program's own image.
#[cfg(windows)]
fn is_the_service(pid: u32) -> bool {
    crate::platform::windows::is_process_running_as_system(pid).unwrap_or(false)
        && crate::ipc::ensure_peer_executable_matches_current_by_pid_opt(Some(pid), "pemma-handoff")
            .is_ok()
}

/// Starts the service's side on Windows (called by the service once it is running): the one
/// listener behind the grant gate, bound once with the exclusive bind and never released while
/// the service lives, and the handoff pipe to the host it launches.
#[cfg(windows)]
pub fn start_service() {
    hbb_common::tokio::spawn(async {
        pemma_gate::run_service(pemma_gate::global_registry().clone()).await
    });
}

/// The service launched `process` as the host for the current session. The registry keeps its own
/// duplicate of the handle, which holds the process id for as long as that host is the current one.
#[cfg(windows)]
pub fn host_launched(process: usize) {
    use windows::Win32::Foundation::{
        CloseHandle, DuplicateHandle, DUPLICATE_SAME_ACCESS, HANDLE as WinHANDLE,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, GetProcessId};

    struct OwnedHandle(WinHANDLE);
    // A process handle is usable from any thread.
    unsafe impl Send for OwnedHandle {}
    unsafe impl Sync for OwnedHandle {}
    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }

    let source = WinHANDLE(process as _);
    let pid = unsafe { GetProcessId(source) };
    if pid == 0 {
        log::error!("Pemma Support: cannot read the id of the host it launched");
        pemma_gate::global_registry().clear();
        return;
    }
    let mut duplicate = WinHANDLE::default();
    let duplicated = unsafe {
        DuplicateHandle(
            GetCurrentProcess(),
            source,
            GetCurrentProcess(),
            &mut duplicate,
            0,
            false,
            DUPLICATE_SAME_ACCESS,
        )
    };
    if duplicated.is_err() {
        log::error!("Pemma Support: cannot keep the host it launched; no sessions until it is relaunched");
        pemma_gate::global_registry().clear();
        return;
    }
    pemma_gate::global_registry().host_launched(pid, Box::new(OwnedHandle(duplicate)));
}

/// The service side on Unix (macOS): the root daemon owns the listener and the gate, launches the
/// host for the console user itself with `spawn`, and records it. `active_user` names the user at
/// the console; when it changes the host is replaced.
///
/// The launcher may run the host through a wrapper (`launchctl asuser`), so a direct child of the
/// launched process counts as the host too.
#[cfg(unix)]
#[allow(dead_code)]
pub fn start_unix_service<F, U>(mut spawn: F, active_user: U)
where
    F: FnMut() -> hbb_common::ResultType<Option<std::process::Child>> + Send + 'static,
    U: Fn() -> String + Send + 'static,
{
    use std::time::Duration;

    let registry = pemma_gate::global_registry().clone();
    let for_runtime = registry.clone();
    let runtime = std::thread::Builder::new()
        .name("pemma-service".to_owned())
        .spawn(move || match hbb_common::tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
        {
            Ok(runtime) => runtime.block_on(async {
                pemma_gate::run_service(
                    for_runtime,
                    pemma_gate::default_socket_path(),
                    Some(parent_pid),
                )
                .await
            }),
            Err(err) => {
                // No listener means no remote screen at all: stop, and let the system restart us.
                log::error!("Pemma Support: cannot start the service listener: {}", err);
                std::process::exit(1);
            }
        });
    if let Err(err) = runtime {
        log::error!("Pemma Support: cannot start the service listener: {}", err);
        std::process::exit(1);
    }
    let launcher = std::thread::Builder::new()
        .name("pemma-host-launcher".to_owned())
        .spawn(move || {
            let mut user = String::new();
            let mut host: Option<std::process::Child> = None;
            loop {
                let now = active_user();
                if !now.is_empty() && now != user {
                    user = now;
                    stop_host(&mut host, &registry);
                }
                if let Some(child) = host.as_mut() {
                    if has_exited(child) {
                        // Forget it before it is reaped: until then its id is still reserved, and
                        // after it, a new process could be given the same one.
                        registry.clear();
                        if let Some(mut gone) = host.take() {
                            gone.wait().ok();
                        }
                    }
                }
                if host.is_none() && !user.is_empty() {
                    match spawn() {
                        Ok(Some(child)) => {
                            registry.host_launched(child.id(), Box::new(()));
                            host = Some(child);
                        }
                        Ok(None) => {}
                        Err(err) => {
                            log::error!("Pemma Support: cannot launch the host: {}", err);
                            std::thread::sleep(Duration::from_secs(3));
                        }
                    }
                }
                std::thread::sleep(Duration::from_millis(300));
            }
        });
    if let Err(err) = launcher {
        log::error!("Pemma Support: cannot start the host launcher: {}", err);
        std::process::exit(1);
    }
}

/// Whether the child has exited, without reaping it (`WNOWAIT`): its process id stays reserved
/// until the caller waits for it.
#[cfg(unix)]
fn has_exited(child: &std::process::Child) -> bool {
    use hbb_common::libc;
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    let rc = unsafe {
        libc::waitid(
            libc::P_PID,
            child.id() as libc::id_t,
            &mut info,
            libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
        )
    };
    if rc != 0 {
        // Cannot tell: treat it as gone, which only ever costs a relaunch.
        return true;
    }
    #[cfg(target_os = "linux")]
    let (pid, code) = unsafe { (info.si_pid(), info.si_code) };
    #[cfg(not(target_os = "linux"))]
    let (pid, code) = (info.si_pid, info.si_code);
    // Only a child that is gone counts. `waitid` can also return for one that stopped or
    // continued (Darwin), and that one is still running. Same values on Linux and Darwin.
    const CLD_EXITED: i32 = 1;
    const CLD_KILLED: i32 = 2;
    const CLD_DUMPED: i32 = 3;
    pid != 0 && matches!(code, CLD_EXITED | CLD_KILLED | CLD_DUMPED)
}

#[cfg(unix)]
fn stop_host(host: &mut Option<std::process::Child>, registry: &pemma_gate::HostRegistry) {
    if let Some(mut child) = host.take() {
        // Forget it first: connections go to no one rather than to a host on its way out.
        registry.clear();
        child.kill().ok();
        child.wait().ok();
    }
}

/// The parent of process `pid`, if the system will say.
#[cfg(target_os = "macos")]
fn parent_pid(pid: u32) -> Option<u32> {
    use hbb_common::libc;
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
    let got = unsafe {
        libc::proc_pidinfo(
            pid as libc::c_int,
            libc::PROC_PIDTBSDINFO,
            0,
            &mut info as *mut libc::proc_bsdinfo as *mut libc::c_void,
            size,
        )
    };
    (got == size).then(|| info.pbi_ppid)
}

#[cfg(all(unix, not(target_os = "macos")))]
fn parent_pid(pid: u32) -> Option<u32> {
    // /proc/<pid>/stat: "pid (comm) state ppid ..."; comm may contain spaces and parentheses.
    let stat = std::fs::read_to_string(format!("/proc/{}/stat", pid)).ok()?;
    let after_comm = &stat[stat.rfind(')')? + 1..];
    after_comm.split_whitespace().nth(1)?.parse().ok()
}

/// A peer that passed the gate. The grant was the authorisation, so RustDesk's own handshake runs
/// unsecured (`secure = false`, as for RustDesk's direct IP access): the peer is the agent on
/// this PC, and Pemma's tunnel carries the bytes.
async fn admitted(server: ServerPtr, stream: hbb_common::tokio::net::TcpStream, addr: std::net::SocketAddr) {
    log::info!("Pemma Support session from {}", addr);
    let local_addr = stream.local_addr().unwrap_or(pemma_gate::LISTEN_ADDR);
    allow_err!(
        create_tcp_connection(
            server,
            hbb_common::Stream::from(stream, local_addr),
            addr,
            false,
            ConnectionMeta::default(),
        )
        .await
    );
}

/// What a session may do, whatever the host's options or the peer's login say. `None` leaves the
/// decision to RustDesk, which is for the options that are not Pemma's to restrict.
///
/// On: keyboard and mouse, clipboard, file transfer, terminal, and the controller's tools on an
/// installed service (restart, recording).
/// Off: tunnels, camera, printer, audio, **privacy mode and block input**. The salon must always be
/// able to see the banner and press Disconnect, and neither belongs to what the tool is for
/// (screen, input, clipboard, file transfer, terminal): privacy mode would hide the screen from the
/// person at the PC, and block input would take their mouse and keyboard.
pub fn permission(option: &str) -> Option<bool> {
    match option {
        keys::OPTION_ENABLE_KEYBOARD
        | keys::OPTION_ENABLE_CLIPBOARD
        | keys::OPTION_ENABLE_FILE_TRANSFER
        | keys::OPTION_ENABLE_TERMINAL
        | keys::OPTION_ENABLE_REMOTE_RESTART
        | keys::OPTION_ENABLE_RECORD_SESSION => Some(true),
        keys::OPTION_ENABLE_BLOCK_INPUT
        | keys::OPTION_ENABLE_PRIVACY_MODE
        | keys::OPTION_ENABLE_TUNNEL
        | keys::OPTION_ENABLE_CAMERA
        | keys::OPTION_ENABLE_REMOTE_PRINTER
        | keys::OPTION_ENABLE_AUDIO => Some(false),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_arguments_is_the_small_window_whoever_runs_it() {
        // Quick support came from the file's name (`-qs-`), an option (`pre-elevate-service`) or an
        // elevated run with no arguments. None of them is a command line, and the code that read
        // them is gone.
        assert!(arguments_allowed(&[]));
        assert!(shows_a_window(&[]));
        assert!(!SELF_ELEVATION_ALLOWED);
        assert!(refuse_elevation::<()>("test").is_err());
    }

    #[test]
    fn features_outside_the_scope_are_off_and_the_scope_is_on() {
        for off in [
            keys::OPTION_ENABLE_TUNNEL,
            keys::OPTION_ENABLE_CAMERA,
            keys::OPTION_ENABLE_REMOTE_PRINTER,
            keys::OPTION_ENABLE_AUDIO,
            keys::OPTION_ENABLE_BLOCK_INPUT,
            keys::OPTION_ENABLE_PRIVACY_MODE,
        ] {
            assert_eq!(permission(off), Some(false), "{off}");
        }
        for on in [
            keys::OPTION_ENABLE_KEYBOARD,
            keys::OPTION_ENABLE_CLIPBOARD,
            keys::OPTION_ENABLE_FILE_TRANSFER,
            keys::OPTION_ENABLE_TERMINAL,
        ] {
            assert_eq!(permission(on), Some(true), "{on}");
        }
    }

    #[test]
    fn switch_sides_is_not_allowed_in_a_remote_session() {
        use base::message_proto::{message::Union, Message, Misc, SwitchSidesRequest};
        let mut misc = Misc::new();
        misc.set_switch_sides_request(SwitchSidesRequest::new());
        let mut msg = Message::new();
        msg.union = Some(Union::Misc(misc));
        assert!(!remote_message_allowed(&msg));
        let mut chat = Misc::new();
        chat.set_close_reason("x".to_owned());
        let mut ok = Message::new();
        ok.union = Some(Union::Misc(chat));
        assert!(remote_message_allowed(&ok));
    }

    #[test]
    fn only_an_inline_image_survives_as_an_avatar() {
        assert_eq!(sanitize_avatar("https://example.com/a.png"), "");
        assert_eq!(sanitize_avatar("http://169.254.169.254/x"), "");
        assert_eq!(sanitize_avatar("//host/a.png"), "");
        assert_eq!(sanitize_avatar("file:///etc/passwd"), "");
        assert_eq!(sanitize_avatar(""), "");
        assert_eq!(
            sanitize_avatar(" data:image/png;base64,AAAA "),
            "data:image/png;base64,AAAA"
        );
        assert_eq!(sanitize_avatar("DATA:IMAGE/png;base64,AA"), "DATA:IMAGE/png;base64,AA");
        // A multi-byte character across byte 11 must not panic (panic = abort kills the host).
        assert_eq!(sanitize_avatar("aaaaaaaaaa€more"), "");
        assert_eq!(sanitize_avatar("データ画像データ画像"), "");
        assert_eq!(sanitize_avatar("data:image\u{e9}/x"), "");
        assert_eq!(sanitize_avatar("short"), "");
    }

    #[test]
    fn the_connection_window_cannot_switch_an_off_feature_on() {
        assert!(!switch_allowed("audio", true));
        assert!(switch_allowed("audio", false));
        assert!(switch_allowed("keyboard", true));
        assert!(switch_allowed("file", true));
    }

    /// The host's exit is seen without reaping it, so its id stays reserved until the registry
    /// has been cleared.
    #[cfg(unix)]
    #[test]
    fn an_exited_host_is_seen_without_being_reaped() {
        let mut child = std::process::Command::new("sh")
            .args(["-c", "exit 0"])
            .spawn()
            .unwrap();
        let mut seen = false;
        for _ in 0..200 {
            if super::has_exited(&child) {
                seen = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(seen, "the exit is noticed");
        // Still there to wait for: it was not reaped by looking.
        assert!(child.try_wait().unwrap().is_some());
        let mut running = std::process::Command::new("sleep").arg("5").spawn().unwrap();
        assert!(!super::has_exited(&running));
        running.kill().ok();
        running.wait().ok();
    }

    #[test]
    fn the_product_is_named_pemma_support_and_the_version_is_the_cargo_one() {
        assert_eq!(PRODUCT_NAME, "Pemma Support");
        // One place: the program reads its version from the root Cargo.toml.
        assert_eq!(crate::VERSION, env!("CARGO_PKG_VERSION"));
        let parts: Vec<&str> = crate::VERSION.split('.').collect();
        assert_eq!(parts.len(), 3);
    }

    #[test]
    fn privacy_mode_and_block_input_cannot_be_asked_for_or_switched_on() {
        use base::message_proto::{
            message::Union, misc, option_message::BoolOption, Message, Misc, OptionMessage,
            TogglePrivacyMode,
        };
        let option = |f: &dyn Fn(&mut OptionMessage)| {
            let mut o = OptionMessage::new();
            f(&mut o);
            let mut m = Misc::new();
            m.union = Some(misc::Union::Option(o));
            let mut msg = Message::new();
            msg.union = Some(Union::Misc(m));
            msg
        };
        assert!(!remote_message_allowed(&option(&|o| o.privacy_mode = BoolOption::Yes.into())));
        assert!(!remote_message_allowed(&option(&|o| o.block_input = BoolOption::Yes.into())));
        // Off, and an ordinary options message (quality, clipboard), are fine.
        assert!(remote_message_allowed(&option(&|o| o.privacy_mode = BoolOption::No.into())));
        assert!(remote_message_allowed(&option(&|o| o.block_input = BoolOption::No.into())));
        assert!(remote_message_allowed(&option(&|o| o.disable_clipboard = BoolOption::Yes.into())));
        let mut m = Misc::new();
        m.union = Some(misc::Union::TogglePrivacyMode(TogglePrivacyMode::new()));
        let mut toggle = Message::new();
        toggle.union = Some(Union::Misc(m));
        assert!(!remote_message_allowed(&toggle));
        // The connection window cannot switch either on.
        assert!(!switch_allowed("privacy_mode", true));
        assert!(!switch_allowed("block_input", true));
        assert!(switch_allowed("privacy_mode", false));
        assert!(!PRIVACY_MODE_AVAILABLE);
    }

    #[test]
    fn voice_call_and_audio_are_not_allowed_in_a_remote_session() {
        use base::message_proto::{message::Union, AudioFrame, Message, VoiceCallRequest};
        let mut call = Message::new();
        call.union = Some(Union::VoiceCallRequest(VoiceCallRequest::new()));
        let mut audio = Message::new();
        audio.union = Some(Union::AudioFrame(AudioFrame::new()));
        assert!(!remote_message_allowed(&call));
        assert!(!remote_message_allowed(&audio));
        assert!(remote_message_allowed(&Message::new()));
    }
}

/// The host makes no connection of its own: no RustDesk server, relay, NAT test, LAN discovery,
/// account or API server, update check or telemetry. Where upstream's code for one of those is
/// still compiled in (because FFI signatures or platform code refer to it), it checks this first,
/// so a merge from upstream that adds a caller still finds the door shut.
pub const NO_OUTSIDE_NETWORK: bool = true;

/// What a neutralised network path returns.
pub fn no_outside_network<T>() -> hbb_common::ResultType<T> {
    hbb_common::bail!("Pemma Support makes no outside connections")
}

/// The grant gate is the whole authorisation: no ID, password, accept prompt, 2FA, trusted device,
/// IP or ID allow-list. The login code checks this where it would ask for any of those.
pub const GATE_IS_AUTHORISATION: bool = true;

/// Messages of a remote-control session that are not Pemma's to allow:
/// - voice call (the peer's microphone to this PC, with its accept prompt) and the audio it carries;
/// - "switch sides", which makes this PC run `--connect` to an address the peer names and so dial
///   out on the peer's say (the response half is refused with it);
/// - privacy mode and block input, asked for or switched on: they would hide the screen from, or
///   take the mouse and keyboard of, the person at the PC (the banner and Disconnect must always be
///   reachable).
pub fn remote_message_allowed(msg: &base::message_proto::Message) -> bool {
    use base::message_proto::{message::Union, misc};
    match &msg.union {
        Some(Union::VoiceCallRequest(_))
        | Some(Union::VoiceCallResponse(_))
        | Some(Union::AudioFrame(_))
        | Some(Union::SwitchSidesResponse(_)) => false,
        Some(Union::Misc(m)) => match &m.union {
            Some(misc::Union::SwitchSidesRequest(_))
            | Some(misc::Union::SwitchBack(_))
            | Some(misc::Union::TogglePrivacyMode(_)) => false,
            Some(misc::Union::Option(o)) => !asks_for_privacy_or_block(o),
            _ => true,
        },
        _ => true,
    }
}

/// Whether an options message switches privacy mode or block input on (off is harmless, and a
/// viewer's ordinary options message leaves both unset).
pub fn asks_for_privacy_or_block(o: &base::message_proto::OptionMessage) -> bool {
    use base::message_proto::option_message::BoolOption;
    o.privacy_mode.enum_value() == Ok(BoolOption::Yes)
        || o.block_input.enum_value() == Ok(BoolOption::Yes)
}

/// Whether the host says it can do privacy mode: it cannot, so the viewer shows no such control.
pub const PRIVACY_MODE_AVAILABLE: bool = false;

/// The avatar a peer sends in its login. It reaches the connection window, which draws a
/// `http(s)://` value by fetching it, so only an inline `data:` image is kept.
pub fn sanitize_avatar(avatar: &str) -> String {
    let trimmed = avatar.trim();
    // Bytes, not a string slice: the peer chooses the text, and a slice that cuts a multi-byte
    // character in two would panic, which aborts the host.
    let is_inline_image = trimmed
        .as_bytes()
        .get(..11)
        .map_or(false, |prefix| prefix.eq_ignore_ascii_case(b"data:image/"));
    if is_inline_image {
        trimmed.to_owned()
    } else {
        String::new()
    }
}

/// Whether the connection window may switch `name` on for a session: not a feature that is off.
/// (The names are the ones `ipc::Data::SwitchPermission` carries.)
pub fn switch_allowed(name: &str, enabled: bool) -> bool {
    if !enabled {
        return true;
    }
    let option = match name {
        "audio" => keys::OPTION_ENABLE_AUDIO,
        "camera" => keys::OPTION_ENABLE_CAMERA,
        "tunnel" => keys::OPTION_ENABLE_TUNNEL,
        "remote_printer" => keys::OPTION_ENABLE_REMOTE_PRINTER,
        "block_input" => keys::OPTION_ENABLE_BLOCK_INPUT,
        "privacy_mode" => keys::OPTION_ENABLE_PRIVACY_MODE,
        _ => return true,
    };
    permission(option) != Some(false)
}
