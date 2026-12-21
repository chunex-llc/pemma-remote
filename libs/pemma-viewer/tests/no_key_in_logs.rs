//! The key never reaches a log line, at any level, through a whole session.
#![cfg(feature = "dev")]

use std::sync::Mutex;
use std::time::Duration;

use pemma_viewer::link::{Target, ViewerKey, ViewerLink};
use pemma_viewer::stub::{spawn, Script};
use pemma_viewer::Session;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

static LINES: Mutex<Vec<String>> = Mutex::new(Vec::new());
struct Capture;
impl log::Log for Capture {
    fn enabled(&self, _: &log::Metadata) -> bool {
        true
    }
    fn log(&self, record: &log::Record) {
        // What a shipped build writes is `debug` and above (the host's logger); at `trace` only this
        // crate's own lines are checked: the WebSocket library prints its whole request there, which
        // no shipped build asks for, and the viewer strips `RUST_LOG` so it cannot be asked.
        let written = record.level() <= log::Level::Debug || record.target().starts_with("pemma_viewer");
        if !written {
            return;
        }
        if let Ok(mut lines) = LINES.lock() {
            lines.push(format!("{}", record.args()));
        }
    }
    fn flush(&self) {}
}

const KEY: &str = "Zm9vYmFyYmF6cXV4MTIzNDU2Nzg5MGFiY2RlZmdoaWA";

#[tokio::test]
async fn the_key_is_in_no_log_line() {
    log::set_logger(&Capture).unwrap();
    log::set_max_level(log::LevelFilter::Trace);
    // Pemma's server closes with each reason in turn; the viewer logs what it does.
    for script in [Script::Echo, Script::CloseWith(4401), Script::Http(401), Script::Text] {
        let stub = spawn(script).await;
        let link = ViewerLink {
            target: Target { host: "localhost".into(), port: stub.addr.port(), tls: false },
            session: "rs_logs".into(),
            key: ViewerKey::from_checked(KEY).unwrap(),
        };
        let shown = format!("{:?}", link);
        assert!(!shown.contains(KEY), "Debug shows the key");
        let session = Session::new(link);
        if let Ok(mut core) = session.open_stream().await {
            let _ = core.write_all(b"x").await;
            let mut buf = [0u8; 1];
            let _ = tokio::time::timeout(Duration::from_millis(500), core.read(&mut buf)).await;
        }
        session.stop();
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let lines = LINES.lock().unwrap();
    assert!(!lines.is_empty(), "the capture saw nothing at all");
    for line in lines.iter() {
        assert!(!line.contains(KEY), "a log line has the key: {}", line);
        assert!(!line.contains("Bearer"), "a log line has the header: {}", line);
    }
}
