//! Pemma Support: the staff viewer, the same program in another mode.
//!
//! A staff member clicks "Remote in" in Pemma's admin site, their browser opens a
//! `pemma-remote://view?...` link, and the program opens a window onto the salon PC. The client
//! core is RustDesk's own; what is Pemma's is that it never connects to anything itself. The
//! `pemma-viewer` crate carries each connection the core wants to make to the remote side through
//! one WebSocket to Pemma (`docs/pemma.md`, "The viewer's transport"), and this file is the
//! program's side of that: the mode flag, the link the process was started with, the sessions, and
//! the one cut point in `client.rs` that hands the core a stream instead of a socket to dial.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use hbb_common::{log, ResultType};
use pemma_viewer::{parse_link, Session};

static VIEWER_MODE: AtomicBool = AtomicBool::new(false);

lazy_static::lazy_static! {
    /// The link this process was started with, until the window takes it. Never logged, never
    /// written to disk.
    static ref PENDING_LINK: Mutex<Option<String>> = Mutex::new(None);
    static ref SESSIONS: Mutex<HashMap<String, Arc<Session>>> = Mutex::new(HashMap::new());
}

/// Whether this process is a viewer (started with `--view`, or a window it made).
pub fn is_viewer_mode() -> bool {
    VIEWER_MODE.load(Ordering::SeqCst)
}

/// Why this process may not be a viewer, or `None` if it may. Not SYSTEM, not elevated, not root:
/// the viewer holds a key that opens a remote session and shows a stranger's screen, and a
/// privileged process is no place for either. And not a salon's Mac: the bundle that declares the
/// link scheme is the same one the salon's Mac runs, and a salon's PC must never open a link that
/// connects it to somebody's remote screen (the daemon is installed there).
pub fn refusal() -> Option<&'static str> {
    #[cfg(windows)]
    let privileged = !crate::pemma::viewer_may_run(
        pemma_gate::install::running_as_system(),
        pemma_gate::install::running_elevated(),
    );
    #[cfg(unix)]
    let privileged = !crate::pemma::viewer_may_run(false, unsafe { hbb_common::libc::geteuid() } == 0);
    if privileged {
        return Some("The viewer does not run with administrator rights.");
    }
    #[cfg(target_os = "macos")]
    if crate::platform::macos::is_installed_daemon(false) {
        return Some("This is a salon's computer, so it does not open Remote links.");
    }
    None
}

/// Whether this process may be a viewer.
pub fn may_view() -> bool {
    refusal().is_none()
}

/// Puts this process in viewer mode: from here on it is a viewer and nothing else. The logger must
/// not be asked for more than `debug`: the WebSocket library prints a whole request, key included,
/// at `trace`.
pub fn enter_viewer_mode() {
    VIEWER_MODE.store(true, Ordering::SeqCst);
    std::env::remove_var("RUST_LOG");
    // Whatever the logger was started with, nothing finer than `debug` is written from here on.
    pemma_viewer::clamp_log_level();
    if let Ok(mut shared) = CLIPBOARD_SHARED.lock() {
        shared.clear();
    }
}

/// Whether the stores of RustDesk's own records (a peer's file, recent sessions) are made. A viewer
/// writes none: a record of a session is nothing the staff member asked for.
pub fn writes_records() -> bool {
    !is_viewer_mode()
}

/// Remembers the link the process was started with, for the window to open.
pub fn set_pending_link(link: String) {
    if let Ok(mut pending) = PENDING_LINK.lock() {
        *pending = Some(link);
    }
}

fn take_pending_link() -> Option<String> {
    PENDING_LINK.lock().ok().and_then(|mut pending| pending.take())
}

/// What opening a link says to the window: the session's id (the peer id the client core connects
/// to; it is not secret and it is not the key), or a plain sentence.
#[derive(Debug, PartialEq, Eq)]
pub enum Opened {
    Session(String),
    Refused(String),
    /// Nothing was waiting to be opened.
    Nothing,
}

fn open(mut link: String) -> Opened {
    if let Some(why) = refusal() {
        zero(&mut link);
        return Opened::Refused(why.to_owned());
    }
    let parsed = parse_link(&link);
    // This copy of the link (it has the key in it) is overwritten now that it has been read.
    zero(&mut link);
    match parsed {
        Err(error) => Opened::Refused(error.sentence().to_owned()),
        Ok(parsed) => {
            let session = Session::new(parsed);
            let id = session.id().to_owned();
            if let Ok(mut sessions) = SESSIONS.lock() {
                // A link opened twice is the same session.
                sessions.insert(id.clone(), session);
            }
            // A session starts with the clipboard not shared, whatever the last one did.
            set_clipboard_shared(&id, false);
            Opened::Session(id)
        }
    }
}

/// Opens the link the process was started with.
pub fn open_pending() -> Opened {
    match take_pending_link() {
        Some(link) => open(link),
        None => Opened::Nothing,
    }
}

/// Opens a link that arrived while the program was running (macOS opens the app for it). The
/// program becomes a viewer for it, unless it is one that must not be (a host's service or its
/// session host never reach here: they show no window).
pub fn open_link(link: &str) -> Opened {
    if let Some(why) = refusal() {
        return Opened::Refused(why.to_owned());
    }
    if !is_viewer_mode() {
        enter_viewer_mode();
    }
    open(link.to_owned())
}

/// Overwrites a string's bytes. (The copies the platform and the libraries make are not reachable.)
pub fn zero(text: &mut String) {
    // SAFETY: zero bytes are valid UTF-8.
    for byte in unsafe { text.as_bytes_mut() } {
        unsafe { std::ptr::write_volatile(byte, 0) };
    }
    text.clear();
}

lazy_static::lazy_static! {
    /// The sessions whose text clipboard is shared, both ways, because the staff member turned it on
    /// for that session. Empty means nothing is shared: the clipboard of a viewer is off.
    static ref CLIPBOARD_SHARED: Mutex<std::collections::HashSet<String>> = Mutex::new(Default::default());
}

/// Turns the text clipboard on or off, both ways, for one session. It starts every session off.
pub fn set_clipboard_shared(id: &str, on: bool) {
    if let Ok(mut shared) = CLIPBOARD_SHARED.lock() {
        if on {
            shared.insert(id.to_owned());
        } else {
            shared.remove(id);
        }
    }
}

pub fn clipboard_shared(id: &str) -> bool {
    CLIPBOARD_SHARED.lock().map_or(false, |shared| shared.contains(id))
}

/// Whether text from the clipboard may leave this computer for (or be taken from) the session `id`.
/// Everywhere but a viewer, yes (the host's own rules apply). In a viewer, only when the staff
/// member turned it on for that session. Asked at every place clipboard data leaves or enters.
pub fn text_clipboard_allowed(id: &str) -> bool {
    !is_viewer_mode() || clipboard_shared(id)
}

/// Whether the clipboard may carry files. In a viewer, never: files go through the file transfer
/// window, on purpose.
pub fn file_clipboard_allowed() -> bool {
    !is_viewer_mode()
}

/// Whether a message the client is about to send may go: not clipboard data (text or files) that a
/// viewer has not allowed for this session.
pub fn outgoing_allowed(id: &str, message: &base::message_proto::Message) -> bool {
    use base::message_proto::message::Union;
    if !is_viewer_mode() {
        return true;
    }
    match &message.union {
        Some(Union::Clipboard(_)) | Some(Union::MultiClipboards(_)) => text_clipboard_allowed(id),
        Some(Union::Cliprdr(_)) => false,
        _ => true,
    }
}

/// Whether a message that came from the host may be acted on: not clipboard data (text or files) the
/// viewer has not allowed for this session, and not a chat message (a host can say nothing to the
/// staff member).
pub fn incoming_allowed(id: &str, message: &base::message_proto::Message) -> bool {
    use base::message_proto::{message::Union, misc};
    if !is_viewer_mode() {
        return true;
    }
    match &message.union {
        Some(Union::Clipboard(_)) | Some(Union::MultiClipboards(_)) => text_clipboard_allowed(id),
        Some(Union::Cliprdr(_)) => false,
        Some(Union::Misc(m)) => !matches!(m.union, Some(misc::Union::ChatMessage(_))),
        _ => true,
    }
}

fn session(id: &str) -> Option<Arc<Session>> {
    SESSIONS.lock().ok().and_then(|sessions| sessions.get(id).cloned())
}

/// Whether `peer` is a session of this viewer (so the client core is to get a stream for it).
pub fn is_viewer_peer(peer: &str) -> bool {
    is_viewer_mode() && session(peer).is_some()
}

/// The stream the client core connects with, for a viewer session: one more WebSocket to Pemma.
pub async fn connect(peer: &str) -> ResultType<hbb_common::Stream> {
    let Some(session) = session(peer) else {
        hbb_common::bail!("There is no such session.");
    };
    match session.open_stream().await {
        Ok(socket) => {
            let local = socket.local_addr()?;
            Ok(hbb_common::Stream::from(socket, local))
        }
        // The core shows this text as the reason the connection failed.
        Err(reason) => hbb_common::bail!("{}", reason.sentence()),
    }
}

/// What the window says when the session is over, or an empty string while it is not.
pub fn end_reason(id: &str) -> String {
    session(id)
        .and_then(|s| s.end_reason())
        .map(|reason| reason.sentence().to_owned())
        .unwrap_or_default()
}

/// The window closed: every stream of the session ends.
pub fn stop(id: &str) {
    if let Some(session) = session(id) {
        session.stop();
        log::info!("viewer: session closed");
    }
}

/// Where a link may come from when it is given as the command's second argument: the argument
/// itself, or `-` for the first line of standard input (how the single file hands it to the
/// program it unpacks, so it is on no command line).
pub fn link_from_args(args: &[String]) -> Option<String> {
    match args.get(1).map(String::as_str) {
        None => None,
        Some("-") => read_link_from_stdin(),
        Some(link) => Some(link.to_owned()),
    }
}

fn read_link_from_stdin() -> Option<String> {
    use std::io::BufRead;
    // Bounded in time and size: a launcher that forgot to write must not hang the program.
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut line = String::new();
        let mut input = std::io::stdin().lock().take(1024);
        let _ = input.read_line(&mut line);
        let _ = tx.send(line);
    });
    rx.recv_timeout(std::time::Duration::from_secs(5))
        .ok()
        .map(|mut line| {
            let trimmed = line.trim().to_owned();
            zero(&mut line);
            trimmed
        })
        .filter(|line| !line.is_empty())
}

use std::io::Read;

/// Overwrites this process's own copy of its command line, where the platform keeps one that other
/// programs can read (Windows: the process environment block, which is what task managers and
/// WMI show). The link carries the viewer's key.
pub fn scrub_command_line() {
    #[cfg(windows)]
    unsafe {
        extern "system" {
            fn GetCommandLineW() -> *mut u16;
        }
        let line = GetCommandLineW();
        if !line.is_null() {
            let mut length = 0;
            while *line.add(length) != 0 {
                length += 1;
            }
            for i in 0..length {
                *line.add(i) = b' ' as u16;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    fn link() -> String {
        format!("pemma-remote://view?v=1&server=remotesupport.pemma.com&session=rs_abc&key={}", KEY)
    }

    // The mode flag is process-wide, so one test walks the whole story.
    #[test]
    fn a_link_opens_only_in_viewer_mode_and_only_a_good_one() {
        if !may_view() {
            // Run as root, where a viewer is refused (and so is this test).
            return;
        }
        assert!(!is_viewer_peer("rs_abc"));
        enter_viewer_mode();
        assert!(is_viewer_mode());
        // Nothing pending, then a bad link, then a good one.
        assert_eq!(open_pending(), Opened::Nothing);
        set_pending_link("https://example.com/".into());
        assert!(matches!(open_pending(), Opened::Refused(s) if s.contains("not a Pemma Remote link")));
        set_pending_link(link().replace("remotesupport.pemma.com", "evil.example"));
        assert!(matches!(open_pending(), Opened::Refused(s) if s.contains("somewhere other than Pemma")));
        set_pending_link(link());
        assert_eq!(open_pending(), Opened::Session("rs_abc".to_owned()));
        // The link is taken once.
        assert_eq!(open_pending(), Opened::Nothing);
        assert!(is_viewer_peer("rs_abc"));
        assert!(!is_viewer_peer("rs_other"));
        assert!(!is_viewer_peer("192.168.1.2"));
        assert_eq!(end_reason("rs_abc"), "");
        stop("rs_abc");
        assert_eq!(end_reason("rs_abc"), "The session was closed.");

        // The client core's connection: a stream of RustDesk's own framing, carried through one
        // WebSocket to a stand-in for Pemma's server, and back.
        let runtime = hbb_common::tokio::runtime::Runtime::new().unwrap();
        runtime.block_on(async {
            use pemma_viewer::stub::{spawn, Script};
            let stub = spawn(Script::Echo).await;
            set_pending_link(format!(
                "pemma-remote://view?v=1&server=localhost:{}&session=rs_e2e&key={}",
                stub.addr.port(),
                KEY
            ));
            assert_eq!(open_pending(), Opened::Session("rs_e2e".to_owned()));
            let mut stream = connect("rs_e2e").await.unwrap();
            stream.send_raw(b"hello through pemma".to_vec()).await.unwrap();
            let echoed = stream.next_timeout(5000).await.expect("a reply").unwrap();
            assert_eq!(&echoed[..], b"hello through pemma");
            // A second connection of the core is a second stream.
            let mut second = connect("rs_e2e").await.unwrap();
            second.send_raw(b"again".to_vec()).await.unwrap();
            assert_eq!(&second.next_timeout(5000).await.unwrap().unwrap()[..], b"again");
            assert_eq!(stub.connections.load(std::sync::atomic::Ordering::SeqCst), 2);
            assert_eq!(end_reason("rs_e2e"), "");
            // The bearer was the key, and the path the session's.
            let seen = stub.seen.lock().unwrap().clone();
            assert_eq!(seen[0].path, "/pipe/v1/remote/rs_e2e/stream");
            assert_eq!(seen[0].authorization, format!("Bearer {}", KEY));
        });
    }

    fn clipboard_messages() -> (Vec<base::message_proto::Message>, base::message_proto::Message, base::message_proto::Message) {
        use base::message_proto::*;
        let mut text = Message::new();
        text.set_clipboard(Clipboard::new());
        let mut many = Message::new();
        many.set_multi_clipboards(MultiClipboards::new());
        let mut files = Message::new();
        files.set_cliprdr(Cliprdr::new());
        let mut chat = Message::new();
        let mut misc = Misc::new();
        misc.set_chat_message(ChatMessage::new());
        chat.set_misc(misc);
        (vec![text, many], files, chat)
    }

    #[test]
    fn a_viewers_clipboard_is_off_until_shared_and_files_never_go_through_it() {
        let (texts, files, chat) = clipboard_messages();
        enter_viewer_mode();
        let video = {
            let mut m = base::message_proto::Message::new();
            m.set_video_frame(base::message_proto::VideoFrame::new());
            m
        };
        let id = "rs_clip";
        // Off: nothing leaves, nothing that arrives is taken, for text and for files, and the host's
        // chat is not shown. Everything else goes on as it was.
        assert!(!text_clipboard_allowed(id));
        for text in &texts {
            assert!(!outgoing_allowed(id, text), "text left with the clipboard off");
            assert!(!incoming_allowed(id, text), "text came in with the clipboard off");
        }
        assert!(!outgoing_allowed(id, &files) && !incoming_allowed(id, &files));
        assert!(!incoming_allowed(id, &chat));
        assert!(outgoing_allowed(id, &video) && incoming_allowed(id, &video));
        // On for one session: text both ways, for that session only.
        set_clipboard_shared(id, true);
        assert!(clipboard_shared(id) && text_clipboard_allowed(id));
        for text in &texts {
            assert!(outgoing_allowed(id, text) && incoming_allowed(id, text));
            assert!(!outgoing_allowed("rs_other", text) && !incoming_allowed("rs_other", text));
        }
        // Files never, however it is switched.
        assert!(!outgoing_allowed(id, &files) && !incoming_allowed(id, &files));
        assert!(!file_clipboard_allowed());
        // Off again.
        set_clipboard_shared(id, false);
        for text in &texts {
            assert!(!outgoing_allowed(id, text) && !incoming_allowed(id, text));
        }
        // A viewer writes no record of a session.
        assert!(!writes_records());
    }

    #[test]
    fn a_new_session_starts_with_the_clipboard_off() {
        if !may_view() {
            return;
        }
        enter_viewer_mode();
        let key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        set_pending_link(format!(
            "pemma-remote://view?v=1&server=remotesupport.pemma.com&session=rs_fresh&key={}",
            key
        ));
        assert_eq!(open_pending(), Opened::Session("rs_fresh".to_owned()));
        set_clipboard_shared("rs_fresh", true);
        // The same link opened again (a new session of the same id) is off again.
        set_pending_link(format!(
            "pemma-remote://view?v=1&server=remotesupport.pemma.com&session=rs_fresh&key={}",
            key
        ));
        assert_eq!(open_pending(), Opened::Session("rs_fresh".to_owned()));
        assert!(!clipboard_shared("rs_fresh"));
    }

    #[test]
    fn the_link_comes_from_the_argument_or_from_standard_input() {
        let args = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(link_from_args(&args(&["--view"])), None);
        assert_eq!(link_from_args(&args(&["--view", "pemma-remote://x"])), Some("pemma-remote://x".to_owned()));
    }

    /// Run by `res/pemma/e2e_viewer.sh` against a real host (the development service on a Linux box
    /// with a virtual display) and a stand-in for Pemma's server: opens the link in
    /// `PEMMA_E2E_LINK`, does the client's side of RustDesk's login by hand, and waits for the
    /// host's screen (video frames) to arrive through the whole chain.
    #[test]
    #[ignore = "needs the host and the stand-in server that res/pemma/e2e_viewer.sh starts"]
    fn e2e_a_viewer_session_gets_the_hosts_screen() {
        use base::message_proto::{login_response, message, LoginRequest, Message};
        use hbb_common::protobuf::Message as _;
        let link = std::env::var("PEMMA_E2E_LINK").expect("PEMMA_E2E_LINK");
        enter_viewer_mode();
        set_pending_link(link);
        let Opened::Session(id) = open_pending() else { panic!("the link was not opened") };
        let runtime = hbb_common::tokio::runtime::Runtime::new().unwrap();
        runtime.block_on(async {
            let mut stream = connect(&id).await.expect("a stream to the host through the stand-in");
            let started = std::time::Instant::now();
            let (mut hash, mut host, mut displays, mut frames, mut bytes) = (false, String::new(), 0, 0, 0usize);
            while started.elapsed() < std::time::Duration::from_secs(60) && frames < 3 {
                let Some(next) = stream.next_timeout(10_000).await else { break };
                let Ok(raw) = next else { break };
                let Ok(msg) = Message::parse_from_bytes(&raw) else { continue };
                match msg.union {
                    Some(message::Union::Hash(_)) if !hash => {
                        hash = true;
                        let mut login = LoginRequest::new();
                        login.username = "e2e".into();
                        login.my_id = "e2e-viewer".into();
                        login.my_name = "e2e".into();
                        login.my_platform = "Linux".into();
                        login.version = "1.5.5".into();
                        login.session_id = 1;
                        let mut out = Message::new();
                        out.set_login_request(login);
                        stream.send_raw(out.write_to_bytes().unwrap()).await.unwrap();
                    }
                    Some(message::Union::LoginResponse(response)) => match response.union {
                        Some(login_response::Union::PeerInfo(info)) => {
                            host = info.hostname.clone();
                            displays = info.displays.len();
                        }
                        Some(login_response::Union::Error(error)) => panic!("the host refused the login: {}", error),
                        _ => {}
                    },
                    Some(message::Union::VideoFrame(_)) => {
                        frames += 1;
                        bytes += raw.len();
                    }
                    _ => {}
                }
            }
            println!("E2E hash={} host={:?} displays={} video_frames={} video_bytes={}", hash, host, displays, frames, bytes);
            assert!(hash, "the host never started the login");
            assert!(displays > 0, "the host reported no display");
            assert!(frames >= 1, "no video frame came through");
        });
    }
}
