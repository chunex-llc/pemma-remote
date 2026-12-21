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
    let listener = pemma_gate::bind_loopback().await;
    let gate = pemma_gate::Gate::new(pemma_gate::session_file());
    pemma_gate::serve(listener, gate, move |stream, addr| {
        let server = server.clone();
        async move { admitted(server, stream, addr).await }
    })
    .await;
    unreachable!("serve does not return");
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

/// Messages of a remote-control session that are not Pemma's to allow: voice call (the peer's
/// microphone to this PC, with its accept prompt) and the audio it carries.
pub fn remote_message_allowed(msg: &base::message_proto::Message) -> bool {
    use base::message_proto::message::Union;
    !matches!(
        msg.union,
        Some(Union::VoiceCallRequest(_)) | Some(Union::VoiceCallResponse(_)) | Some(Union::AudioFrame(_))
    )
}
