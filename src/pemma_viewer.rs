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
    let already = VIEWER_MODE.swap(true, Ordering::SeqCst);
    std::env::remove_var("RUST_LOG");
    // Whatever the logger was started with, nothing finer than `debug` is written from here on.
    pemma_viewer::clamp_log_level();
    if !already {
        if let Ok(mut shared) = CLIPBOARD_SHARED.lock() {
            shared.clear();
        }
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
                // A second link with the id of a session that is open does not replace it: the
                // session is open already, and whoever holds the other link is told so.
                if sessions.get(&id).map_or(false, |open| open.end_reason().is_none()) {
                    return Opened::Refused("This session is already open in another window.".to_owned());
                }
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

/// What kind of connection a stream is, for what the host may say on it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamKind {
    /// The remote screen.
    Remote,
    /// The file transfer window.
    Files,
    /// The terminal window.
    Terminal,
    /// Anything else (a camera, a tunnel): the viewer opens none, and takes nothing from it.
    Other,
}

/// What to do with a message that came from the host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Allow,
    /// Not the viewer's to act on: dropped, nothing shown.
    Drop,
    /// The host asks for something the viewer does not do: the session is over.
    EndSession,
}

/// Ends the session because the salon PC asked for something the viewer does not do (a password, a
/// second factor, a message box). The window says one fixed sentence and shows no field.
pub fn host_refused(id: &str) {
    if let Some(session) = session(id) {
        session.end_by_host(pemma_viewer::EndReason::HostRefused);
    }
}

/// Ends the session because the salon PC closed it.
fn host_ended(id: &str) {
    if let Some(session) = session(id) {
        session.end_by_host(pemma_viewer::EndReason::SessionEnded);
    }
}

/// What a viewer does with a message that came from the host: an **allow-list**, per kind of
/// connection. The host is not trusted: it decides nothing the viewer shows or does but what
/// follows from the screen, the cursor, the files and terminal the staff member asked for, and the
/// clipboard when it is shared. Any kind of message not named here, today's and any that upstream
/// adds, is dropped. In particular nothing from the host opens a dialog or a field (a message box, a
/// password or second-factor request), a print job, a file, a sound, a link or a chat.
pub fn incoming_verdict(id: &str, kind: StreamKind, message: &base::message_proto::Message) -> Verdict {
    use base::message_proto::{file_action, message::Union, misc};
    if !is_viewer_mode() {
        return Verdict::Allow;
    }
    let allowed = match &message.union {
        // The login, and the delay test that keeps the stream measured.
        Some(Union::TestDelay(_)) | Some(Union::Hash(_)) | Some(Union::LoginResponse(_)) | Some(Union::PeerInfo(_)) => true,
        // A message box, whatever it says, is the host asking something of the staff member.
        Some(Union::MessageBox(_)) => {
            host_refused(id);
            return Verdict::EndSession;
        }
        Some(Union::Misc(m)) => match &m.union {
            Some(misc::Union::PermissionInfo(_)) => true,
            Some(misc::Union::CloseReason(_)) => {
                host_ended(id);
                return Verdict::EndSession;
            }
            Some(misc::Union::SwitchDisplay(_))
            | Some(misc::Union::SupportedEncoding(_))
            | Some(misc::Union::FollowCurrentDisplay(_)) => kind == StreamKind::Remote,
            _ => false,
        },
        Some(Union::VideoFrame(_))
        | Some(Union::CursorData(_))
        | Some(Union::CursorId(_))
        | Some(Union::CursorPosition(_)) => kind == StreamKind::Remote,
        // The clipboard is the staff member's to share: every format while shared, none otherwise.
        Some(Union::Clipboard(_)) | Some(Union::MultiClipboards(_)) => {
            kind == StreamKind::Remote && text_clipboard_allowed(id)
        }
        // Answers to what the file transfer window asked. (A file the host pushes, a print job,
        // `FileAction::Send`, is never one.)
        Some(Union::FileResponse(_)) => kind == StreamKind::Files,
        Some(Union::FileAction(a)) => {
            matches!(a.union, Some(file_action::Union::SendConfirm(_))) && kind == StreamKind::Files
        }
        Some(Union::TerminalResponse(_)) => kind == StreamKind::Terminal,
        _ => false,
    };
    if allowed {
        Verdict::Allow
    } else {
        Verdict::Drop
    }
}

/// [`incoming_verdict`] for a remote-screen stream, as a yes or no.
pub fn incoming_allowed(id: &str, message: &base::message_proto::Message) -> bool {
    incoming_verdict(id, StreamKind::Remote, message) == Verdict::Allow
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
    fn the_host_is_not_trusted_only_what_the_staff_members_windows_need_is_taken() {
        use base::message_proto::*;
        if !may_view() {
            return;
        }
        enter_viewer_mode();
        let key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        assert_eq!(
            open_link(&format!(
                "pemma-remote://view?v=1&server=remotesupport.pemma.com&session=rs_verdict&key={}",
                key
            )),
            Opened::Session("rs_verdict".to_owned())
        );
        let id = "rs_verdict";
        fn m(f: impl FnOnce(&mut Message)) -> Message {
            let mut message = Message::new();
            f(&mut message);
            message
        }
        fn misc(f: impl FnOnce(&mut Misc)) -> Message {
            m(|message| {
                let mut misc = Misc::new();
                f(&mut misc);
                message.set_misc(misc);
            })
        }
        let verdict = |kind: StreamKind, message: &Message| incoming_verdict(id, kind, message);
        let remote = [
            m(|x| x.set_video_frame(VideoFrame::new())),
            m(|x| x.set_cursor_data(CursorData::new())),
            m(|x| x.set_cursor_position(CursorPosition::new())),
            m(|x| x.set_test_delay(TestDelay::new())),
            m(|x| x.set_hash(Hash::new())),
            m(|x| x.set_login_response(LoginResponse::new())),
            m(|x| x.set_peer_info(PeerInfo::new())),
            misc(|x| x.set_permission_info(PermissionInfo::new())),
            misc(|x| x.set_switch_display(SwitchDisplay::new())),
        ];
        for message in &remote {
            assert_eq!(verdict(StreamKind::Remote, message), Verdict::Allow, "{:?}", message.union);
        }
        // Nothing a host can send opens a dialog, prints, plays, speaks, writes a file, asks for
        // elevation or talks to the staff member; nor anything of a kind not named in the list.
        let refused = [
            m(|x| x.set_audio_frame(AudioFrame::new())),
            m(|x| x.set_voice_call_request(VoiceCallRequest::new())),
            m(|x| x.set_voice_call_response(VoiceCallResponse::new())),
            m(|x| x.set_cliprdr(Cliprdr::new())),
            m(|x| {
                let mut action = FileAction::new();
                let mut send = FileTransferSendRequest::new();
                send.file_type = file_transfer_send_request::FileType::Printer.into();
                action.set_send(send);
                x.set_file_action(action)
            }),
            m(|x| x.set_screenshot_response(ScreenshotResponse::new())),
            m(|x| x.set_switch_sides_response(SwitchSidesResponse::new())),
            m(|x| x.set_port_forward_channel(PortForwardChannel::new())),
            m(|x| x.set_pointer_device_event(PointerDeviceEvent::new())),
            m(|x| x.set_key_event(KeyEvent::new())),
            m(|x| x.set_auth_2fa(Auth2FA::new())),
            m(|x| x.set_os_login(OSLogin::new())),
            misc(|x| x.set_chat_message(ChatMessage::new())),
            misc(|x| x.set_uac(true)),
            misc(|x| x.set_foreground_window_elevated(true)),
            misc(|x| x.set_elevation_response("x".to_owned())),
            misc(|x| x.set_portable_service_running(true)),
            misc(|x| x.set_audio_format(AudioFormat::new())),
            misc(|x| x.set_back_notification(BackNotification::new())),
            misc(|x| x.set_switch_back(SwitchBack::new())),
            // Of the right kind for another connection.
            m(|x| x.set_file_response(FileResponse::new())),
            m(|x| x.set_terminal_response(TerminalResponse::new())),
        ];
        for message in &refused {
            assert_eq!(verdict(StreamKind::Remote, message), Verdict::Drop, "{:?}", message.union);
        }
        // Per kind: a file transfer takes answers about files and the overwrite question, a terminal
        // takes terminal output, and neither takes the screen.
        let files = m(|x| x.set_file_response(FileResponse::new()));
        let confirm = m(|x| {
            let mut action = FileAction::new();
            action.set_send_confirm(FileTransferSendConfirmRequest::new());
            x.set_file_action(action)
        });
        let terminal = m(|x| x.set_terminal_response(TerminalResponse::new()));
        let video = m(|x| x.set_video_frame(VideoFrame::new()));
        assert_eq!(verdict(StreamKind::Files, &files), Verdict::Allow);
        assert_eq!(verdict(StreamKind::Files, &confirm), Verdict::Allow);
        assert_eq!(verdict(StreamKind::Files, &video), Verdict::Drop);
        assert_eq!(verdict(StreamKind::Files, &terminal), Verdict::Drop);
        assert_eq!(verdict(StreamKind::Terminal, &terminal), Verdict::Allow);
        assert_eq!(verdict(StreamKind::Terminal, &files), Verdict::Drop);
        assert_eq!(verdict(StreamKind::Terminal, &confirm), Verdict::Drop);
        assert_eq!(verdict(StreamKind::Other, &video), Verdict::Drop);
        assert_eq!(verdict(StreamKind::Other, &m(|x| x.set_login_response(LoginResponse::new()))), Verdict::Allow);
        // The clipboard only on a remote stream, and only while shared.
        let text = m(|x| x.set_clipboard(Clipboard::new()));
        assert_eq!(verdict(StreamKind::Remote, &text), Verdict::Drop);
        set_clipboard_shared(id, true);
        assert_eq!(verdict(StreamKind::Remote, &text), Verdict::Allow);
        assert_eq!(verdict(StreamKind::Terminal, &text), Verdict::Drop);
        set_clipboard_shared(id, false);
        // A message box, of any kind, is the host asking something of the staff member: the session
        // is over, with one fixed sentence and no field.
        assert_eq!(end_reason(id), "");
        let boxed = m(|x| x.set_message_box(MessageBox::new()));
        assert_eq!(verdict(StreamKind::Remote, &boxed), Verdict::EndSession);
        assert_eq!(
            end_reason(id),
            "The salon PC refused the connection. Start Remote in again from Pemma."
        );
    }

    #[test]
    fn a_host_that_closes_the_session_ends_it_with_the_plain_sentence() {
        use base::message_proto::*;
        if !may_view() {
            return;
        }
        enter_viewer_mode();
        assert_eq!(
            open_link("pemma-remote://view?v=1&server=remotesupport.pemma.com&session=rs_closed&key=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
            Opened::Session("rs_closed".to_owned())
        );
        let mut close = Message::new();
        let mut misc = Misc::new();
        misc.set_close_reason("whatever the host wants to say".to_owned());
        close.set_misc(misc);
        assert_eq!(incoming_verdict("rs_closed", StreamKind::Remote, &close), Verdict::EndSession);
        assert_eq!(end_reason("rs_closed"), "The session has ended.");
    }

    #[test]
    fn a_new_session_starts_with_the_clipboard_off() {
        if !may_view() {
            return;
        }
        enter_viewer_mode();
        let key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let link = format!(
            "pemma-remote://view?v=1&server=remotesupport.pemma.com&session=rs_fresh&key={}",
            key
        );
        assert_eq!(open_link(&link), Opened::Session("rs_fresh".to_owned()));
        set_clipboard_shared("rs_fresh", true);
        // A link with the id of a session that is open does not replace it.
        assert!(matches!(open_link(&link), Opened::Refused(s) if s.contains("already open")));
        assert!(clipboard_shared("rs_fresh"), "the refused link changed the open session");
        // Once that session is over, the same id opens a new one, with the clipboard off again.
        stop("rs_fresh");
        assert_eq!(open_link(&link), Opened::Session("rs_fresh".to_owned()));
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
