//! A session: the streams the client core opens through one link, and what the window says when
//! it is over.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::net::TcpStream;
use tokio::sync::watch;

use crate::link::{Target, ViewerKey, ViewerLink};
use crate::messages::EndReason;
use crate::stream;

/// After the main stream ends for a reason that is not final, how long the core has to open a
/// fresh one (its own reconnect) before the window says the session is over.
pub const RECONNECT_GRACE: Duration = Duration::from_secs(3);

#[derive(Debug)]
enum Main {
    NotOpened,
    Running,
    Ended { reason: EndReason, at: Instant },
}

#[derive(Debug)]
struct State {
    /// The window was closed here.
    closed_here: bool,
    main: Main,
    /// Set once a stream ended, or one was refused, for a reason that cannot be retried.
    final_reason: Option<EndReason>,
    streams_opened: usize,
}

pub struct Session {
    target: Target,
    id: String,
    /// The link's key. Valid for the first stream only: it is sent once, and then it is gone.
    link_key: Mutex<Option<ViewerKey>>,
    /// What the first stream's `101` returned: the bearer of every later stream. Memory only.
    credential: Mutex<Option<Arc<ViewerKey>>>,
    /// Held while the first stream is being opened, so a second connection of the core waits for
    /// the credential instead of reusing the link's key.
    first: tokio::sync::Mutex<()>,
    state: Mutex<State>,
    stop: watch::Sender<bool>,
}

impl Session {
    pub fn new(link: ViewerLink) -> Arc<Session> {
        let (stop, _) = watch::channel(false);
        Arc::new(Session {
            target: link.target,
            id: link.session,
            link_key: Mutex::new(Some(link.key)),
            credential: Mutex::new(None),
            first: tokio::sync::Mutex::new(()),
            state: Mutex::new(State { closed_here: false, main: Main::NotOpened, final_reason: None, streams_opened: 0 }),
            stop,
        })
    }

    /// The session id (`rs_...`). Not secret; it is also the peer id the client core uses.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// How many streams have been opened so far.
    pub fn streams_opened(&self) -> usize {
        self.lock().streams_opened
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        match self.state.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    /// Opens one more stream to Pemma and returns the loopback socket for the client core to use
    /// as its connection to the remote side. `Err` is what the core's connect fails with.
    pub async fn open_stream(self: &Arc<Self>) -> Result<TcpStream, EndReason> {
        if let Some(reason) = self.lock().final_reason {
            return Err(reason);
        }
        if self.lock().closed_here {
            return Err(EndReason::ClosedHere);
        }
        let ws = match self.open_ws().await {
            Ok(ws) => ws,
            Err(reason) => {
                log::info!("viewer: a stream was refused: {:?}", reason);
                self.refused(reason);
                return Err(reason);
            }
        };
        let (client, bridge) = stream::loopback_pair().await.map_err(|_| EndReason::Unreachable)?;
        let is_main = {
            let mut state = self.lock();
            state.streams_opened += 1;
            // The first stream is the main one; so is the next one after the main one ended (the
            // core's own reconnect).
            let becomes_main = !matches!(state.main, Main::Running);
            if becomes_main {
                state.main = Main::Running;
            }
            becomes_main
        };
        let me = self.clone();
        let stop = self.stop.subscribe();
        tokio::spawn(async move {
            let reason = stream::pump(ws, bridge, stop).await;
            log::info!("viewer: a stream ended: {:?}", reason);
            me.ended(is_main, reason);
        });
        Ok(client)
    }

    /// The WebSocket for one stream. The first stream is the only one the link's key opens: it is
    /// sent once, whatever comes of it, and the credential the `101` returns is the bearer from then
    /// on. If the first stream did not get a credential there is nothing to open another with.
    async fn open_ws(&self) -> Result<stream::Ws, EndReason> {
        // Once the credential is there, nothing waits on the first stream.
        if let Some(credential) = self.credential() {
            return stream::open(&self.target, &self.id, &credential, false).await.map(|(ws, _)| ws);
        }
        // Until then the first stream is being opened by someone, and a second connection of the
        // core waits for it (it must not use the link's key).
        let _first = self.first.lock().await;
        if let Some(credential) = self.credential() {
            drop(_first);
            return stream::open(&self.target, &self.id, &credential, false).await.map(|(ws, _)| ws);
        }
        let link_key = self.link_key.lock().ok().and_then(|mut k| k.take());
        let Some(link_key) = link_key else {
            // The link's key was used and nothing came of it: it is not sent again.
            return Err(EndReason::LinkInvalid);
        };
        let (ws, credential) = stream::open(&self.target, &self.id, &link_key, true).await?;
        // `link_key` is overwritten as it goes out of scope here.
        if let (Ok(mut slot), Some(credential)) = (self.credential.lock(), credential) {
            *slot = Some(Arc::new(credential));
        }
        Ok(ws)
    }

    fn credential(&self) -> Option<Arc<ViewerKey>> {
        self.credential.lock().ok().and_then(|c| c.clone())
    }

    /// The host (or the core, on the host's say) ended the session for a reason the viewer does not
    /// go on from: it is over, whatever else is open.
    pub fn end_by_host(&self, reason: EndReason) {
        {
            let mut state = self.lock();
            if state.final_reason.is_none() {
                state.final_reason = Some(reason);
            }
        }
        // A final reason stops the streams; it does not only cover them with a message.
        self.stop.send_replace(true);
    }

    fn refused(&self, reason: EndReason) {
        let mut state = self.lock();
        if reason.is_final() {
            state.final_reason = Some(reason);
            self.stop.send_replace(true);
        }
        if !matches!(state.main, Main::Running) {
            state.main = Main::Ended { reason, at: Instant::now() };
        }
    }

    fn ended(&self, was_main: bool, reason: EndReason) {
        let mut state = self.lock();
        // A reason that cannot be retried ends the session whichever stream said it.
        if reason.is_final() && reason != EndReason::ClosedHere {
            state.final_reason = Some(reason);
            // The session is over: every other stream of it ends too.
            self.stop.send_replace(true);
        }
        if was_main {
            state.main = Main::Ended { reason, at: Instant::now() };
        }
    }

    /// What the window says when the session is over, or `None` while it is not: the main stream
    /// ended for a reason that cannot be retried, or ended and the core has not opened a new one
    /// within [`RECONNECT_GRACE`], or the window was closed here.
    pub fn end_reason(&self) -> Option<EndReason> {
        let state = self.lock();
        // What ended it comes first: a final reason, then the window being closed.
        if let Some(reason) = state.final_reason {
            return Some(reason);
        }
        if state.closed_here {
            return Some(EndReason::ClosedHere);
        }
        match state.main {
            Main::Ended { reason, at } if at.elapsed() >= RECONNECT_GRACE => Some(reason),
            _ => None,
        }
    }

    /// Ends every stream (the window closed).
    pub fn stop(&self) {
        self.lock().closed_here = true;
        // `send_replace`: the value is kept even when no stream is listening yet.
        self.stop.send_replace(true);
    }
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The id is not secret; the key is not shown.
        write!(f, "Session({})", self.id)
    }
}

#[cfg(all(test, feature = "dev"))]
mod tests {
    use super::*;
    use crate::link::Target;
    use crate::stub::{spawn, spawn_strict, Script, STUB_CREDENTIAL};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    fn session_for(stub: &crate::stub::Stub) -> Arc<Session> {
        Session::new(ViewerLink {
            target: Target { host: "localhost".into(), port: stub.addr.port(), tls: false },
            session: "rs_test-1".into(),
            key: ViewerKey::from_checked(KEY).unwrap(),
        })
    }

    async fn read_exactly(socket: &mut TcpStream, n: usize) -> Vec<u8> {
        let mut out = vec![0u8; n];
        tokio::time::timeout(Duration::from_secs(5), socket.read_exact(&mut out))
            .await
            .expect("timed out")
            .expect("read");
        out
    }

    #[tokio::test]
    async fn bytes_go_both_ways_and_the_contract_headers_are_sent() {
        let stub = spawn(Script::Greet(b"hello from pemma".to_vec())).await;
        let session = session_for(&stub);
        let mut core = session.open_stream().await.unwrap();
        // Pemma's first bytes arrive at the client core as they are.
        assert_eq!(read_exactly(&mut core, 16).await, b"hello from pemma");
        // And what the core sends goes through, in order, whatever the chunking.
        core.write_all(b"abc").await.unwrap();
        core.write_all(b"defgh").await.unwrap();
        assert_eq!(read_exactly(&mut core, 8).await, b"abcdefgh");
        let seen = stub.seen.lock().unwrap().clone();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].path, "/pipe/v1/remote/rs_test-1/stream");
        assert_eq!(seen[0].authorization, format!("Bearer {}", KEY));
        assert_eq!(seen[0].protocol, "pemma-remote.v1");
        assert!(session.end_reason().is_none());
    }

    #[tokio::test]
    async fn the_links_key_opens_the_first_stream_once_and_the_credential_opens_the_rest() {
        let stub = spawn_strict(Script::Echo, KEY).await;
        let session = session_for(&stub);
        let mut a = session.open_stream().await.unwrap();
        let mut b = session.open_stream().await.unwrap();
        let mut c = session.open_stream().await.unwrap();
        for (socket, byte) in [(&mut a, b"1"), (&mut b, b"2"), (&mut c, b"3")] {
            socket.write_all(byte).await.unwrap();
            assert_eq!(read_exactly(socket, 1).await, byte);
        }
        let seen = stub.seen.lock().unwrap().clone();
        assert_eq!(seen.len(), 3);
        assert_eq!(seen[0].authorization, format!("Bearer {}", KEY));
        // The link's key was sent once. Every later stream carried what the first one returned.
        for later in &seen[1..] {
            assert_eq!(later.authorization, format!("Bearer {}", STUB_CREDENTIAL));
        }
        assert_eq!(seen.iter().filter(|s| s.authorization.contains(KEY)).count(), 1);
    }

    #[tokio::test]
    async fn a_first_stream_with_no_credential_is_a_protocol_error_and_the_key_is_not_sent_again() {
        let stub = spawn(Script::NoCredential).await;
        let session = session_for(&stub);
        assert_eq!(session.open_stream().await.unwrap_err(), EndReason::ProtocolError);
        // Nothing to open another stream with: the link's key is not sent a second time.
        assert!(session.open_stream().await.is_err());
        assert_eq!(stub.connections.load(Ordering::SeqCst), 1);
        // The protocol error ended the session, and no other stream is opened.
        assert_eq!(session.end_reason(), Some(EndReason::ProtocolError));
    }

    #[tokio::test]
    async fn a_first_stream_that_failed_is_not_retried_with_the_same_key() {
        let stub = spawn(Script::Http(502)).await;
        let session = session_for(&stub);
        assert_eq!(session.open_stream().await.unwrap_err(), EndReason::Unreachable);
        assert_eq!(session.open_stream().await.unwrap_err(), EndReason::LinkInvalid);
        assert_eq!(stub.connections.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_second_connection_opens_a_second_stream() {
        let stub = spawn(Script::Echo).await;
        let session = session_for(&stub);
        let mut a = session.open_stream().await.unwrap();
        let mut b = session.open_stream().await.unwrap();
        a.write_all(b"1").await.unwrap();
        b.write_all(b"22").await.unwrap();
        assert_eq!(read_exactly(&mut a, 1).await, b"1");
        assert_eq!(read_exactly(&mut b, 2).await, b"22");
        assert_eq!(stub.connections.load(Ordering::SeqCst), 2);
        assert_eq!(session.streams_opened(), 2);
        // The second ending does not end the session.
        drop(b);
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(session.end_reason().is_none());
    }

    use std::sync::atomic::Ordering;

    #[tokio::test]
    async fn close_codes_end_the_session_with_the_right_sentence() {
        for (code, sentence) in [
            (4401, "This link is no longer valid. Start Remote in again from Pemma."),
            (4404, "The session has ended."),
        ] {
            let stub = spawn(Script::CloseWith(code)).await;
            let session = session_for(&stub);
            let mut core = session.open_stream().await.unwrap();
            // The stream ends at once; the core sees its socket close.
            let mut buf = [0u8; 1];
            let n = tokio::time::timeout(Duration::from_secs(5), core.read(&mut buf)).await.unwrap().unwrap_or(0);
            assert_eq!(n, 0);
            tokio::time::sleep(Duration::from_millis(500)).await;
            // Final reasons are reported at once, and no more streams are opened.
            let reason = session.end_reason().expect("ended");
            assert_eq!(reason.sentence(), sentence);
            assert_eq!(session.open_stream().await.unwrap_err(), reason);
            assert_eq!(stub.connections.load(Ordering::SeqCst), 1);
        }
    }

    #[tokio::test]
    async fn a_pc_that_is_not_connected_is_reported_after_the_core_had_time_to_reconnect() {
        let stub = spawn(Script::CloseWith(4409)).await;
        let session = session_for(&stub);
        let mut core = session.open_stream().await.unwrap();
        let mut buf = [0u8; 1];
        let _ = core.read(&mut buf).await;
        tokio::task::yield_now().await;
        // Not final: the core may reconnect, so the window waits.
        assert!(session.end_reason().is_none());
        tokio::time::sleep(RECONNECT_GRACE + Duration::from_millis(100)).await;
        assert_eq!(session.end_reason().unwrap().sentence(), "The salon PC is not connected.");
        // A reconnect is allowed (and here fails the same way).
        assert!(session.open_stream().await.is_ok());
    }

    #[tokio::test]
    async fn a_refused_upgrade_says_why_without_a_stream() {
        for (status, sentence) in [
            (401, "This link is no longer valid. Start Remote in again from Pemma."),
            (404, "The session has ended."),
            (409, "The salon PC is not connected."),
            (429, "Too many connections for this session."),
            (502, "Could not reach Pemma."),
        ] {
            let stub = spawn(Script::Http(status)).await;
            let session = session_for(&stub);
            let err = session.open_stream().await.unwrap_err();
            assert_eq!(err.sentence(), sentence, "{}", status);
        }
    }

    #[tokio::test]
    async fn a_text_message_is_a_protocol_error() {
        let stub = spawn(Script::Text).await;
        let session = session_for(&stub);
        let mut core = session.open_stream().await.unwrap();
        let mut buf = [0u8; 1];
        let n = tokio::time::timeout(Duration::from_secs(5), core.read(&mut buf)).await.unwrap().unwrap_or(0);
        assert_eq!(n, 0);
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(session.end_reason(), Some(EndReason::ProtocolError));
    }

    #[tokio::test]
    async fn a_final_reason_stops_every_stream_not_only_the_window() {
        let stub = spawn(Script::Echo).await;
        let session = session_for(&stub);
        let mut a = session.open_stream().await.unwrap();
        let mut b = session.open_stream().await.unwrap();
        // The salon PC asks for something the viewer does not do: the session is over.
        session.end_by_host(EndReason::HostRefused);
        for core in [&mut a, &mut b] {
            let mut buf = [0u8; 1];
            let n = tokio::time::timeout(Duration::from_secs(5), core.read(&mut buf)).await.unwrap().unwrap_or(0);
            assert_eq!(n, 0, "a stream stayed open after the session was over");
        }
        assert_eq!(session.end_reason(), Some(EndReason::HostRefused));
        assert_eq!(
            session.end_reason().unwrap().sentence(),
            "The salon PC refused the connection. Start Remote in again from Pemma."
        );
        // Nothing more is opened, and the reason is the host's, not "closed here".
        assert_eq!(session.open_stream().await.unwrap_err(), EndReason::HostRefused);
        assert_eq!(stub.connections.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn closing_the_window_ends_every_stream() {
        let stub = spawn(Script::Echo).await;
        let session = session_for(&stub);
        let mut core = session.open_stream().await.unwrap();
        session.stop();
        let mut buf = [0u8; 1];
        let n = tokio::time::timeout(Duration::from_secs(5), core.read(&mut buf)).await.unwrap().unwrap_or(0);
        assert_eq!(n, 0);
        assert_eq!(session.end_reason(), Some(EndReason::ClosedHere));
        assert!(session.open_stream().await.is_err());
    }

    #[tokio::test]
    async fn the_loopback_pair_ignores_a_connection_that_is_not_ours() {
        // Three other connections reach the listener before ours; none becomes the other end.
        let (mut client, mut bridge) = crate::stream::loopback_pair_with(3).await.unwrap();
        client.write_all(b"ping").await.unwrap();
        assert_eq!(read_exactly(&mut bridge, 4).await, b"ping");
        bridge.write_all(b"pong").await.unwrap();
        assert_eq!(read_exactly(&mut client, 4).await, b"pong");
    }

    #[tokio::test]
    async fn an_unreachable_server_is_could_not_reach_pemma() {
        let session = Session::new(ViewerLink {
            // Nothing listens on port 1.
            target: Target { host: "localhost".into(), port: 1, tls: false },
            session: "rs_x".into(),
            key: ViewerKey::from_checked(KEY).unwrap(),
        });
        assert_eq!(session.open_stream().await.unwrap_err(), EndReason::Unreachable);
    }
}
