//! Neither the link's key nor the credential reaches a log line, at any level, from any crate,
//! through a whole session, with the viewer's clamp on the log level in place.
//!
//! The WebSocket library prints a whole request (the `Authorization` header with it) at `trace`. A
//! viewer caps the level at `debug` before its logger starts and again when it becomes a viewer, so
//! `RUST_LOG=trace` cannot ask for more. This test starts as the most talkative logger there is
//! (everything enabled, level `trace`), applies the clamp, and then looks at every line any crate
//! writes.
#![cfg(feature = "dev")]

use std::sync::Mutex;
use std::time::Duration;

use pemma_viewer::link::{Target, ViewerKey, ViewerLink};
use pemma_viewer::stub::{spawn, spawn_strict, Script, STUB_CREDENTIAL};
use pemma_viewer::Session;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

static LINES: Mutex<Vec<String>> = Mutex::new(Vec::new());
struct Capture;
impl log::Log for Capture {
    fn enabled(&self, _: &log::Metadata) -> bool {
        true
    }
    fn log(&self, record: &log::Record) {
        if let Ok(mut lines) = LINES.lock() {
            lines.push(format!("{} {}: {}", record.level(), record.target(), record.args()));
        }
    }
    fn flush(&self) {}
}

const KEY: &str = "Zm9vYmFyYmF6cXV4MTIzNDU2Nzg5MGFiY2RlZmdoaWA";

#[tokio::test]
async fn the_key_and_the_credential_are_in_no_log_line() {
    log::set_logger(&Capture).unwrap();
    // As if RUST_LOG=trace had been given: the logger asks for everything.
    log::set_max_level(log::LevelFilter::Trace);
    pemma_viewer::clamp_log_level();
    assert_eq!(log::max_level(), log::LevelFilter::Debug, "the clamp did not hold");
    for (script, strict) in [
        (Script::Echo, true),
        (Script::Echo, false),
        (Script::CloseWith(4401), false),
        (Script::Http(401), false),
        (Script::Text, false),
        (Script::NoCredential, false),
    ] {
        let stub = if strict { spawn_strict(script, KEY).await } else { spawn(script).await };
        let link = ViewerLink {
            target: Target { host: "localhost".into(), port: stub.addr.port(), tls: false },
            session: "rs_logs".into(),
            key: ViewerKey::from_checked(KEY).unwrap(),
        };
        let shown = format!("{:?}", link);
        assert!(!shown.contains(KEY), "Debug shows the key");
        let session = Session::new(link);
        for _ in 0..2 {
            if let Ok(mut core) = session.open_stream().await {
                let _ = core.write_all(b"x").await;
                let mut buf = [0u8; 1];
                let _ = tokio::time::timeout(Duration::from_millis(500), core.read(&mut buf)).await;
            }
        }
        session.stop();
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let lines = LINES.lock().unwrap();
    assert!(!lines.is_empty(), "the capture saw nothing at all");
    for line in lines.iter() {
        let lower = line.to_lowercase();
        assert!(!line.contains(KEY), "a log line has the link's key: {}", line);
        assert!(!line.contains(STUB_CREDENTIAL), "a log line has the credential: {}", line);
        assert!(!lower.contains("bearer"), "a log line has the bearer header: {}", line);
        assert!(!lower.contains("authorization"), "a log line has the authorization header: {}", line);
        assert!(!lower.contains("pemma-remote-credential"), "a log line has the credential header: {}", line);
    }
}
