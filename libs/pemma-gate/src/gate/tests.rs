use super::*;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const TOKEN: [u8; TOKEN_LEN] = [0x5a; TOKEN_LEN];
const OTHER_TOKEN: [u8; TOKEN_LEN] = [0xa5; TOKEN_LEN];

fn frame(token: &[u8]) -> Vec<u8> {
    let mut f = MAGIC.to_vec();
    f.extend_from_slice(token);
    f
}

fn sha_hex(token: &[u8]) -> String {
    Sha256::digest(token)
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect()
}

fn rfc3339(t: SystemTime) -> String {
    chrono::DateTime::<chrono::Utc>::from(t).to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

/// Writes `session.json` as if the updater had written it at `written`.
fn write_session_at(dir: &Path, json: &str, written: SystemTime) -> PathBuf {
    let path = dir.join("session.json");
    std::fs::write(&path, json).unwrap();
    let file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
    file.set_modified(written).unwrap();
    path
}

fn session_json(token: &[u8], expires: SystemTime) -> String {
    format!(
        r#"{{ "sessionId": "rs_test", "tokenSha256": "{}", "expiresAt": "{}" }}"#,
        sha_hex(token),
        rfc3339(expires)
    )
}

/// A good session: written a moment ago, expiring in five minutes.
fn good_session(dir: &Path) -> PathBuf {
    let now = SystemTime::now();
    write_session_at(
        dir,
        &session_json(&TOKEN, now + Duration::from_secs(300)),
        now,
    )
}

async fn admit_bytes(gate: &Gate, bytes: &[u8]) -> Result<(), Refused> {
    let (mut client, mut server) = tokio::io::duplex(1024);
    client.write_all(bytes).await.unwrap();
    gate.admit(&mut server).await
}

#[tokio::test]
async fn right_token_is_accepted_once_and_the_file_is_gone() {
    let dir = tempfile::tempdir().unwrap();
    let path = good_session(dir.path());
    let gate = Gate::new(path.clone());
    assert_eq!(admit_bytes(&gate, &frame(&TOKEN)).await, Ok(()));
    assert!(!path.exists(), "the file is deleted as the connection is accepted");
    // The same token again: nothing left to match.
    assert_eq!(
        admit_bytes(&gate, &frame(&TOKEN)).await,
        Err(Refused::NoSession("cannot open"))
    );
}

#[tokio::test]
async fn only_the_frame_is_consumed() {
    let dir = tempfile::tempdir().unwrap();
    let gate = Gate::new(good_session(dir.path()));
    let (mut client, mut server) = tokio::io::duplex(1024);
    let mut bytes = frame(&TOKEN);
    bytes.extend_from_slice(b"rustdesk handshake");
    client.write_all(&bytes).await.unwrap();
    assert_eq!(gate.admit(&mut server).await, Ok(()));
    let mut rest = [0u8; 18];
    server.read_exact(&mut rest).await.unwrap();
    assert_eq!(&rest, b"rustdesk handshake");
}

#[tokio::test]
async fn wrong_token_is_refused_and_the_session_survives() {
    let dir = tempfile::tempdir().unwrap();
    let path = good_session(dir.path());
    let gate = Gate::new(path.clone());
    assert_eq!(
        admit_bytes(&gate, &frame(&OTHER_TOKEN)).await,
        Err(Refused::WrongToken)
    );
    assert!(path.exists(), "a wrong guess must not burn the real token");
    assert_eq!(admit_bytes(&gate, &frame(&TOKEN)).await, Ok(()));
}

#[tokio::test]
async fn bad_magic_and_short_frames_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = good_session(dir.path());
    let gate = Gate::with_timeout(path.clone(), Duration::from_millis(200));
    let mut wrong_magic = frame(&TOKEN);
    wrong_magic[3] = b'2';
    assert_eq!(admit_bytes(&gate, &wrong_magic).await, Err(Refused::BadMagic));
    // A RustDesk-looking peer: arbitrary bytes, long enough to be a frame.
    assert_eq!(
        admit_bytes(&gate, &[0x17; FRAME_LEN]).await,
        Err(Refused::BadMagic)
    );
    // Too short and then closed.
    assert_eq!(
        admit_bytes(&gate, &frame(&TOKEN)[..10]).await,
        Err(Refused::NoFrame)
    );
    assert!(path.exists());
}

#[tokio::test]
async fn expired_session_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let now = SystemTime::now();
    let path = write_session_at(
        dir.path(),
        &session_json(&TOKEN, now - Duration::from_secs(2)),
        now - Duration::from_secs(120),
    );
    let gate = Gate::new(path.clone());
    assert_eq!(admit_bytes(&gate, &frame(&TOKEN)).await, Err(Refused::Expired));
}

#[tokio::test]
async fn expiry_more_than_ten_minutes_after_the_write_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let written = SystemTime::now();
    let path = write_session_at(
        dir.path(),
        &session_json(&TOKEN, written + Duration::from_secs(10 * 60 + 2)),
        written,
    );
    let gate = Gate::new(path.clone());
    assert_eq!(admit_bytes(&gate, &frame(&TOKEN)).await, Err(Refused::TooLong));
    assert!(path.exists());
}

#[tokio::test]
async fn ten_minutes_exactly_is_allowed() {
    let dir = tempfile::tempdir().unwrap();
    // Whole seconds, so the file's time and the timestamp agree exactly.
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
    let written = UNIX_EPOCH + Duration::from_secs(secs);
    let path = write_session_at(
        dir.path(),
        &session_json(&TOKEN, written + Duration::from_secs(10 * 60)),
        written,
    );
    let gate = Gate::new(path);
    assert_eq!(admit_bytes(&gate, &frame(&TOKEN)).await, Ok(()));
}

#[tokio::test]
async fn missing_or_malformed_files_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("session.json");
    let gate = Gate::new(path.clone());
    // No file.
    assert!(matches!(
        admit_bytes(&gate, &frame(&TOKEN)).await,
        Err(Refused::NoSession(_))
    ));
    let now = SystemTime::now();
    let soon = rfc3339(now + Duration::from_secs(60));
    let hash = sha_hex(&TOKEN);
    let bad = [
        "".to_owned(),
        "not json".to_owned(),
        "[]".to_owned(),
        "{}".to_owned(),
        format!(r#"{{"sessionId":"rs_1","tokenSha256":"{hash}"}}"#),
        format!(r#"{{"sessionId":"rs_1","expiresAt":"{soon}"}}"#),
        format!(r#"{{"sessionId":"","tokenSha256":"{hash}","expiresAt":"{soon}"}}"#),
        // Not 64 lowercase hex: short, upper case, non-hex.
        format!(r#"{{"sessionId":"rs_1","tokenSha256":"abcd","expiresAt":"{soon}"}}"#),
        format!(
            r#"{{"sessionId":"rs_1","tokenSha256":"{}","expiresAt":"{soon}"}}"#,
            hash.to_uppercase()
        ),
        format!(
            r#"{{"sessionId":"rs_1","tokenSha256":"{}","expiresAt":"{soon}"}}"#,
            "g".repeat(64)
        ),
        format!(r#"{{"sessionId":"rs_1","tokenSha256":"{hash}","expiresAt":"tomorrow"}}"#),
        format!(r#"{{"sessionId":7,"tokenSha256":"{hash}","expiresAt":"{soon}"}}"#),
    ];
    for json in bad {
        write_session_at(dir.path(), &json, now);
        assert!(
            matches!(
                admit_bytes(&gate, &frame(&TOKEN)).await,
                Err(Refused::NoSession(_))
            ),
            "{}",
            json
        );
        assert!(path.exists(), "a file the gate cannot use is left alone: {}", json);
    }
    // Larger than any real file.
    let mut big = session_json(&TOKEN, now + Duration::from_secs(60));
    big.push_str(&" ".repeat(5000));
    write_session_at(dir.path(), &big, now);
    assert!(matches!(
        admit_bytes(&gate, &frame(&TOKEN)).await,
        Err(Refused::NoSession(_))
    ));
}

#[cfg(unix)]
#[tokio::test]
async fn a_link_in_place_of_the_file_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let real = good_session(dir.path());
    let link = dir.path().join("link.json");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let gate = Gate::new(link);
    assert!(matches!(
        admit_bytes(&gate, &frame(&TOKEN)).await,
        Err(Refused::NoSession(_))
    ));
    assert!(real.exists());
}

#[tokio::test]
async fn two_peers_with_the_same_token_admit_only_one() {
    let dir = tempfile::tempdir().unwrap();
    let gate = Gate::new(good_session(dir.path()));
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let gate = gate.clone();
        tasks.push(tokio::spawn(async move {
            admit_bytes(&gate, &frame(&TOKEN)).await
        }));
    }
    let mut admitted = 0;
    for t in tasks {
        if t.await.unwrap().is_ok() {
            admitted += 1;
        }
    }
    assert_eq!(admitted, 1);
}

/// Serves on an ephemeral loopback port and reports each admitted peer on a channel.
async fn serve_for_test(
    gate: Arc<Gate>,
) -> (SocketAddr, tokio::sync::mpsc::UnboundedReceiver<TcpStream>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(crate::serve(listener, gate, move |stream, _| {
        let tx = tx.clone();
        async move {
            tx.send(stream).ok();
        }
    }));
    (addr, rx)
}

use std::net::SocketAddr;

#[tokio::test]
async fn a_good_peer_over_tcp_is_handed_on_and_a_second_is_closed_without_a_word() {
    let dir = tempfile::tempdir().unwrap();
    let gate = Gate::new(good_session(dir.path()));
    let (addr, mut admitted) = serve_for_test(gate).await;

    let mut first = TcpStream::connect(addr).await.unwrap();
    first.write_all(&frame(&TOKEN)).await.unwrap();
    let mut host_side = tokio::time::timeout(Duration::from_secs(5), admitted.recv())
        .await
        .unwrap()
        .unwrap();
    first.write_all(b"hello").await.unwrap();
    let mut hello = [0u8; 5];
    host_side.read_exact(&mut hello).await.unwrap();
    assert_eq!(&hello, b"hello");

    let mut second = TcpStream::connect(addr).await.unwrap();
    second.write_all(&frame(&TOKEN)).await.unwrap();
    let mut reply = Vec::new();
    // Closed, with nothing sent first.
    let n = tokio::time::timeout(Duration::from_secs(5), second.read_to_end(&mut reply))
        .await
        .unwrap()
        .unwrap_or(0);
    assert_eq!((n, reply.len()), (0, 0));
    assert!(admitted.try_recv().is_err());
}

#[tokio::test]
async fn a_silent_client_is_dropped_and_does_not_block_the_next() {
    let dir = tempfile::tempdir().unwrap();
    let gate = Gate::with_timeout(good_session(dir.path()), Duration::from_millis(300));
    let (addr, mut admitted) = serve_for_test(gate).await;

    // Connects and says nothing.
    let mut silent = TcpStream::connect(addr).await.unwrap();
    // Another that sends half a frame and stalls.
    let mut stalled = TcpStream::connect(addr).await.unwrap();
    stalled.write_all(&frame(&TOKEN)[..7]).await.unwrap();

    // A good client is served while both are still open.
    let mut good = TcpStream::connect(addr).await.unwrap();
    good.write_all(&frame(&TOKEN)).await.unwrap();
    let _host_side = tokio::time::timeout(Duration::from_secs(5), admitted.recv())
        .await
        .expect("a silent client must not block the next one")
        .unwrap();

    for client in [&mut silent, &mut stalled] {
        let mut buf = Vec::new();
        let n = tokio::time::timeout(Duration::from_secs(5), client.read_to_end(&mut buf))
            .await
            .expect("the silent client is dropped after the timeout")
            .unwrap_or(0);
        assert_eq!((n, buf.len()), (0, 0));
    }
}

#[test]
fn the_listener_is_loopback_on_21118_and_the_session_file_is_in_the_updater_folder() {
    assert_eq!(crate::LISTEN_ADDR.to_string(), "127.0.0.1:21118");
    assert!(crate::LISTEN_ADDR.ip().is_loopback());
    let file = crate::session_file();
    assert!(file.ends_with("remote/session.json") || file.ends_with(r"remote\session.json"));
    #[cfg(windows)]
    assert!(file.to_string_lossy().contains("PemmaSupportUpdate"));
}

#[test]
fn sha256_hex_parsing_is_strict() {
    let h = sha_hex(&TOKEN);
    assert_eq!(parse_sha256_hex(&h).unwrap(), <[u8; 32]>::from(Sha256::digest(TOKEN)));
    assert!(parse_sha256_hex(&h.to_uppercase()).is_none());
    assert!(parse_sha256_hex(&h[1..]).is_none());
    assert!(parse_sha256_hex(&format!("{h}0")).is_none());
}
