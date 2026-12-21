//! Pemma Support: how the host takes a controller.
//!
//! Everything RustDesk does to find, introduce and authorise a controller is replaced by one
//! rule: a connection to `127.0.0.1:21118` whose first bytes are the session token Pemma wrote
//! to `session.json` (the `pemma-gate` crate, `docs/pemma.md`). After that gate the session has the
//! rights of a fully authorised controller of an installed service, minus the features below.
//!
//! This file is the whole of Pemma's policy inside RustDesk; the cut points elsewhere call it.

use base::config::keys;
use hbb_common::{allow_err, log};

use crate::server::{create_tcp_connection, new as new_server, ConnectionMeta, ServerPtr};

/// Runs the host: the one listener, the token gate, and RustDesk's connection handling behind it.
pub async fn run() -> ! {
    crate::server::check_zombie();
    let server = new_server();
    // Only a privileged process holds the port. A `--server` an ordinary user started (the GUI's
    // local hosting, a copy of the program run by hand) must not bind it: it could not be told
    // from the service's host, and would receive a token meant for it.
    if !is_privileged() {
        log::error!(
            "Pemma Support: not listening, this process is not the privileged service host"
        );
        loop {
            hbb_common::tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
        }
    }
    let listener = pemma_gate::bind_loopback().await;
    let gate = pemma_gate::Gate::new(pemma_gate::session_file());
    pemma_gate::serve(listener, gate, move |stream, addr| {
        let server = server.clone();
        async move { admitted(server, stream, addr).await }
    })
    .await;
    // `serve` runs for the life of the process; if it ever returned, park rather than abort.
    loop {
        hbb_common::tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
    }
}

/// LocalSystem on Windows, root elsewhere.
fn is_privileged() -> bool {
    #[cfg(windows)]
    {
        crate::platform::is_root()
    }
    #[cfg(not(windows))]
    {
        unsafe { hbb_common::libc::geteuid() == 0 }
    }
}

/// A peer that passed the gate. The token was the authorisation, so RustDesk's own handshake runs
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
/// installed service (restart, recording, block input, privacy mode).
/// Off: tunnels, camera, printer, audio.
pub fn permission(option: &str) -> Option<bool> {
    match option {
        keys::OPTION_ENABLE_KEYBOARD
        | keys::OPTION_ENABLE_CLIPBOARD
        | keys::OPTION_ENABLE_FILE_TRANSFER
        | keys::OPTION_ENABLE_TERMINAL
        | keys::OPTION_ENABLE_REMOTE_RESTART
        | keys::OPTION_ENABLE_RECORD_SESSION
        | keys::OPTION_ENABLE_BLOCK_INPUT
        | keys::OPTION_ENABLE_PRIVACY_MODE => Some(true),
        keys::OPTION_ENABLE_TUNNEL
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
    fn features_outside_the_scope_are_off_and_the_scope_is_on() {
        for off in [
            keys::OPTION_ENABLE_TUNNEL,
            keys::OPTION_ENABLE_CAMERA,
            keys::OPTION_ENABLE_REMOTE_PRINTER,
            keys::OPTION_ENABLE_AUDIO,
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

/// The token gate is the whole authorisation: no ID, password, accept prompt, 2FA, trusted device,
/// IP or ID allow-list. The login code checks this where it would ask for any of those.
pub const GATE_IS_AUTHORISATION: bool = true;

/// Messages of a remote-control session that are not Pemma's to allow:
/// - voice call (the peer's microphone to this PC, with its accept prompt) and the audio it carries;
/// - "switch sides", which makes this PC run `--connect` to an address the peer names and so dial
///   out on the peer's say (the response half is refused with it).
pub fn remote_message_allowed(msg: &base::message_proto::Message) -> bool {
    use base::message_proto::{message::Union, misc};
    match &msg.union {
        Some(Union::VoiceCallRequest(_))
        | Some(Union::VoiceCallResponse(_))
        | Some(Union::AudioFrame(_))
        | Some(Union::SwitchSidesResponse(_)) => false,
        Some(Union::Misc(m)) => !matches!(
            m.union,
            Some(misc::Union::SwitchSidesRequest(_)) | Some(misc::Union::SwitchBack(_))
        ),
        _ => true,
    }
}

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
        _ => return true,
    };
    permission(option) != Some(false)
}
