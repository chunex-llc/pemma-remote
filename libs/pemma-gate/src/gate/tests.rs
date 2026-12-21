use super::*;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const TOKEN: [u8; TOKEN_LEN] = [0x5a; TOKEN_LEN];
const OTHER_TOKEN: [u8; TOKEN_LEN] = [0xa5; TOKEN_LEN];

/// A gate a test running as an ordinary user can satisfy: files it makes itself are trusted.
fn gate(path: PathBuf) -> Arc<Gate> {
    gate_with(path, GATE_TIMEOUT)
}

fn gate_with(path: PathBuf, timeout: Duration) -> Arc<Gate> {
    Gate::with_options(
        path,
        GateOptions {
            timeout,
            trust: Trust::current_user_for_tests(),
            max_pending: MAX_PENDING,
        },
    )
}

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

/// Writes `session.json` as if the updater had written it at `written`, in `{dir}/updater/remote`
/// (the layout of the contract: the file, its folder, and `{updater}` above it).
fn write_session_at(dir: &Path, json: &str, written: SystemTime) -> PathBuf {
    let folder = dir.join("updater").join("remote");
    std::fs::create_dir_all(&folder).unwrap();
    write_session_in(&folder, json, written)
}

/// The same, in exactly `folder`.
fn write_session_in(folder: &Path, json: &str, written: SystemTime) -> PathBuf {
    let path = folder.join("session.json");
    std::fs::write(&path, json).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    }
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
    let gate = gate(path.clone());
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
    let gate = gate(good_session(dir.path()));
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
    let gate = gate(path.clone());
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
    let gate = gate_with(path.clone(), Duration::from_millis(200));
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
    let gate = gate(path.clone());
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
    let gate = gate(path.clone());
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
    let gate = gate(path);
    assert_eq!(admit_bytes(&gate, &frame(&TOKEN)).await, Ok(()));
}

#[tokio::test]
async fn missing_or_malformed_files_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("updater").join("remote").join("session.json");
    let gate = gate(path.clone());
    // No file, and no folders.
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
    let gate = gate(link);
    assert!(matches!(
        admit_bytes(&gate, &frame(&TOKEN)).await,
        Err(Refused::NoSession(_))
    ));
    assert!(real.exists());
}

#[tokio::test]
async fn two_peers_with_the_same_token_admit_only_one() {
    let dir = tempfile::tempdir().unwrap();
    let gate = gate(good_session(dir.path()));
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
    let gate = gate(good_session(dir.path()));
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
    let gate = gate_with(good_session(dir.path()), Duration::from_millis(300));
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

#[tokio::test]
async fn a_file_expiring_more_than_ten_minutes_from_now_is_refused_even_if_stamped_ahead() {
    let dir = tempfile::tempdir().unwrap();
    // Written an hour from now with five minutes to live: within 10 minutes of its own stamp,
    // but not within 10 minutes of the present. A future stamp cannot stretch the lifetime.
    let stamp = SystemTime::now() + Duration::from_secs(3600);
    let path = write_session_at(
        dir.path(),
        &session_json(&TOKEN, stamp + Duration::from_secs(300)),
        stamp,
    );
    let gate = gate(path.clone());
    assert!(admit_bytes(&gate, &frame(&TOKEN)).await.is_err());
    assert!(path.exists());
}

#[tokio::test]
async fn a_stamp_a_little_ahead_is_clock_slack_not_a_refusal() {
    let dir = tempfile::tempdir().unwrap();
    let stamp = SystemTime::now() + Duration::from_secs(2);
    let path = write_session_at(
        dir.path(),
        &session_json(&TOKEN, stamp + Duration::from_secs(300)),
        stamp,
    );
    assert_eq!(admit_bytes(&gate(path), &frame(&TOKEN)).await, Ok(()));
}

#[cfg(unix)]
mod unix_owner {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn set_mode(path: &Path, mode: u32) {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    #[tokio::test]
    async fn a_file_writable_by_group_or_others_is_refused() {
        for mode in [0o664, 0o666, 0o620, 0o602] {
            let dir = tempfile::tempdir().unwrap();
            let path = good_session(dir.path());
            set_mode(&path, mode);
            assert_eq!(
                admit_bytes(&gate(path.clone()), &frame(&TOKEN)).await,
                Err(Refused::NoSession("the file is writable by group or others")),
                "{:o}",
                mode
            );
            assert!(path.exists());
        }
    }

    #[tokio::test]
    async fn a_folder_writable_by_group_or_others_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = good_session(dir.path());
        let remote = path.parent().unwrap();
        set_mode(remote, 0o777);
        assert_eq!(
            admit_bytes(&gate(path.clone()), &frame(&TOKEN)).await,
            Err(Refused::NoSession("the folder is writable by group or others"))
        );
        set_mode(remote, 0o755);
        assert_eq!(admit_bytes(&gate(path), &frame(&TOKEN)).await, Ok(()));
    }

    #[tokio::test]
    async fn an_updater_folder_writable_by_group_or_others_is_refused() {
        // Whoever can write `{updater}` could swap `remote` for one of their own.
        let dir = tempfile::tempdir().unwrap();
        let path = good_session(dir.path());
        let updater = path.parent().unwrap().parent().unwrap();
        set_mode(updater, 0o775);
        assert_eq!(
            admit_bytes(&gate(path.clone()), &frame(&TOKEN)).await,
            Err(Refused::NoSession("the folder is writable by group or others"))
        );
        set_mode(updater, 0o755);
        assert_eq!(admit_bytes(&gate(path), &frame(&TOKEN)).await, Ok(()));
    }

    #[tokio::test]
    async fn an_updater_folder_of_another_owner_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = good_session(dir.path());
        // The file and `remote` belong to this user; only `{updater}` is judged not to.
        let me = unsafe { libc::geteuid() };
        let remote = path.parent().unwrap();
        let updater = remote.parent().unwrap();
        // Same owner for the folder check and the file, so a different policy is not enough:
        // check the folder directly.
        assert_eq!(crate::owner::check_folder(updater, Trust::Uid(me)), Ok(()));
        assert!(crate::owner::check_folder(updater, Trust::Uid(me.wrapping_add(1))).is_err());
    }

    #[tokio::test]
    async fn a_file_or_folder_of_another_owner_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = good_session(dir.path());
        let me = unsafe { libc::geteuid() };
        let not_me = Gate::with_options(
            path.clone(),
            GateOptions {
                trust: Trust::Uid(me.wrapping_add(1)),
                ..GateOptions::default()
            },
        );
        assert_eq!(
            admit_bytes(&not_me, &frame(&TOKEN)).await,
            Err(Refused::NoSession("the folder is not owned by a trusted account"))
        );
        assert!(path.exists());
    }

    #[tokio::test]
    async fn the_hosts_own_policy_wants_root_and_refuses_a_file_a_user_wrote() {
        if unsafe { libc::geteuid() } == 0 {
            return; // As root the files below would be root's own.
        }
        let dir = tempfile::tempdir().unwrap();
        let path = good_session(dir.path());
        let host = Gate::new(path.clone());
        assert_eq!(
            admit_bytes(&host, &frame(&TOKEN)).await,
            Err(Refused::NoSession("the folder is not owned by a trusted account"))
        );
        assert!(path.exists());
    }

    #[tokio::test]
    async fn a_fifo_in_place_of_the_file_does_not_hold_the_gate() {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("updater").join("remote");
        std::fs::create_dir_all(&folder).unwrap();
        let path = folder.join("session.json");
        let c = std::ffi::CString::new(path.to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o644) }, 0);
        let gate = gate(path);
        let result = tokio::time::timeout(Duration::from_secs(3), admit_bytes(&gate, &frame(&TOKEN)))
            .await
            .expect("opening a FIFO must not block");
        assert_eq!(result, Err(Refused::NoSession("not a plain file")));
    }

    #[tokio::test]
    async fn a_symlinked_folder_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real");
        std::fs::create_dir(&real).unwrap();
        write_session_in(&real, &session_json(&TOKEN, SystemTime::now() + Duration::from_secs(300)), SystemTime::now());
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        // The file is reached through the link to its folder.
        let gate = gate(link.join("session.json"));
        assert_eq!(
            admit_bytes(&gate, &frame(&TOKEN)).await,
            Err(Refused::NoSession("the folder is not a plain folder"))
        );
    }
}

#[cfg(windows)]
mod windows_owner {
    use super::*;
    use crate::owner::win::*;
    use std::os::windows::io::AsRawHandle;
    use std::process::Command;

    const SYSTEM: &str = "*S-1-5-18";
    const ADMINS: &str = "*S-1-5-32-544";
    const USERS: &str = "*S-1-5-32-545";

    /// A well-known SID, as the buffer `sid_is` compares against.
    fn sid_of(kind: u32) -> Vec<u8> {
        use winapi::um::securitybaseapi::CreateWellKnownSid;
        let mut buf = vec![0u8; 68];
        let mut len = 68u32;
        let ok = unsafe {
            CreateWellKnownSid(kind as _, std::ptr::null_mut(), buf.as_mut_ptr() as _, &mut len)
        };
        assert_ne!(ok, 0);
        buf
    }

    /// Runs icacls; these tests run as an administrator on the CI runners.
    fn icacls(args: &[&str]) {
        let out = Command::new("icacls").args(args).output().expect("icacls");
        assert!(
            out.status.success(),
            "icacls {:?}: {}{}",
            args,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn s(p: &Path) -> String {
        p.to_str().unwrap().to_owned()
    }

    /// icacls leaves an explicit full-control entry for the account that ran it (the runner's
    /// administrator), which is rightly refused: remove it, leaving SYSTEM and Administrators (the
    /// test process holds the latter).
    fn strip_current_user(path: &Path) {
        let who = format!(
            "{}\\{}",
            std::env::var("USERDOMAIN").unwrap_or_default(),
            std::env::var("USERNAME").unwrap_or_default()
        );
        // Fine if there is no such entry.
        let _ = Command::new("icacls").arg(path).args(["/remove:g", &who]).output();
    }

    /// A folder only SYSTEM and Administrators can change; everyone else reads.
    fn protected_folder() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let p = s(dir.path());
        icacls(&[&p, "/inheritance:r", "/grant:r", &format!("{SYSTEM}:(OI)(CI)F"), &format!("{ADMINS}:(OI)(CI)F"), &format!("{USERS}:(OI)(CI)RX")]);
        strip_current_user(dir.path());
        dir
    }

    fn protected_file(dir: &Path) -> PathBuf {
        let path = dir.join("session.json");
        std::fs::write(&path, "{}").unwrap();
        let p = s(&path);
        icacls(&[&p, "/inheritance:r", "/grant:r", &format!("{SYSTEM}:F"), &format!("{ADMINS}:F"), &format!("{USERS}:R")]);
        strip_current_user(&path);
        path
    }

    /// The access list as icacls prints it, for a failure message.
    fn dump(path: &Path) -> String {
        let out = Command::new("icacls").arg(path).output().expect("icacls");
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    fn folder_dacl(path: &Path) -> Result<(), Why> {
        let dir = open_folder(path).unwrap();
        dacl_of_handle_is_safe(dir.as_raw_handle() as _, Kind::Folder)
    }

    fn file_dacl(path: &Path) -> Result<(), Why> {
        let file = std::fs::File::open(path).unwrap();
        dacl_of_handle_is_safe(file.as_raw_handle() as _, Kind::File)
    }

    #[test]
    fn only_system_and_administrators_are_trusted_owners() {
        let trusted = |kind| is_trusted_sid(sid_of(kind).as_mut_ptr() as _);
        assert!(trusted(WIN_LOCAL_SYSTEM_SID));
        assert!(trusted(WIN_BUILTIN_ADMINISTRATORS_SID));
        assert!(!trusted(WIN_WORLD_SID));
        assert!(!trusted(WIN_BUILTIN_USERS_SID));
    }

    #[test]
    fn a_properly_protected_folder_and_file_are_accepted() {
        let dir = protected_folder();
        let file = protected_file(dir.path());
        assert_eq!(folder_dacl(dir.path()), Ok(()), "{}", dump(dir.path()));
        assert_eq!(file_dacl(&file), Ok(()), "{}", dump(&file));
    }

    #[test]
    fn a_folder_that_lets_users_add_files_or_change_it_is_refused() {
        // add file, add subdirectory, delete child, delete, change permissions, take ownership
        for right in ["WD", "AD", "DC", "WA", "WEA", "D", "WDAC", "WO", "GW", "GA"] {
            let dir = protected_folder();
            icacls(&[&s(dir.path()), "/grant", &format!("{USERS}:({right})")]);
            assert!(matches!(folder_dacl(dir.path()), Err(Why::WritableBy(..))), "{}", right);
        }
    }

    #[test]
    fn rights_that_only_inherit_or_only_read_do_not_refuse_a_folder() {
        let dir = protected_folder();
        // Users may create files in what is made inside later, but not in this folder.
        icacls(&[&s(dir.path()), "/grant", &format!("{USERS}:(OI)(CI)(IO)(WD)")]);
        assert_eq!(folder_dacl(dir.path()), Ok(()), "{}", dump(dir.path()));
    }

    #[test]
    fn a_file_that_users_can_write_is_refused() {
        // write data, append, write attributes, write extended attributes, delete, change
        // permissions, take ownership
        for right in ["WD", "AD", "WA", "WEA", "D", "WDAC", "WO", "GW", "GA"] {
            let dir = protected_folder();
            let file = protected_file(dir.path());
            icacls(&[&s(&file), "/grant", &format!("{USERS}:({right})")]);
            assert!(matches!(file_dacl(&file), Err(Why::WritableBy(..))), "{}", right);
        }
    }

    #[test]
    fn a_hard_linked_file_is_refused() {
        let dir = protected_folder();
        let file = protected_file(dir.path());
        let f = std::fs::File::open(&file).unwrap();
        assert_eq!(link_count(f.as_raw_handle() as _).unwrap(), 1);
        std::fs::hard_link(&file, dir.path().join("elsewhere.json")).unwrap();
        assert_eq!(link_count(f.as_raw_handle() as _).unwrap(), 2);
        let f2 = std::fs::File::open(&file).unwrap();
        let meta = f2.metadata().unwrap();
        assert_eq!(
            crate::owner::check_file(&f2, &meta, Trust::System),
            Err("the file has more than one link")
        );
    }

    #[test]
    fn a_junction_in_place_of_a_folder_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        std::fs::create_dir(&target).unwrap();
        let link = dir.path().join("link");
        let out = Command::new("cmd")
            .args(["/C", "mklink", "/J", &s(&link), &s(&target)])
            .output()
            .unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stdout));
        assert_eq!(
            crate::owner::check_folder(&link, Trust::System),
            Err("the folder is not a plain folder")
        );
    }

    #[test]
    fn the_owner_of_an_open_file_and_folder_can_be_read() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("f");
        let file = std::fs::File::create(&path).unwrap();
        // Who owns it depends on the account running the test; reading it must work.
        owner_is_trusted(file.as_raw_handle() as _).unwrap();
        assert_eq!(crate::owner::check_folder(dir.path(), Trust::AnyOwner), Ok(()));
    }

    #[test]
    fn program_data_comes_from_the_shell() {
        let base = program_data().expect("FOLDERID_ProgramData");
        assert!(base.is_absolute());
        assert!(crate::session_dir().starts_with(&base));
    }

    /// Makes `path` what the updater should: SYSTEM and Administrators full control, everyone
    /// else read only, nothing inherited, owned by Administrators.
    fn protect(path: &Path) {
        let p = s(path);
        icacls(&[&p, "/inheritance:r", "/grant:r", &format!("{SYSTEM}:(OI)(CI)F"), &format!("{ADMINS}:(OI)(CI)F"), &format!("{USERS}:(OI)(CI)RX")]);
        strip_current_user(path);
        icacls(&[&p, "/setowner", "Administrators"]);
    }

    #[tokio::test]
    async fn the_hosts_policy_admits_a_protected_location_owned_by_administrators() {
        // `{updater}\remote\session.json` as the updater should make it, with the host's real
        // policy (SYSTEM or Administrators own it, nobody else can change it): the session is
        // admitted, and the file is gone.
        let base = tempfile::tempdir().unwrap();
        let updater = base.path().join("updater");
        std::fs::create_dir(&updater).unwrap();
        protect(&updater);
        let remote = updater.join("remote");
        std::fs::create_dir(&remote).unwrap();
        protect(&remote);
        let path = remote.join("session.json");
        std::fs::write(&path, session_json(&TOKEN, SystemTime::now() + Duration::from_secs(300))).unwrap();
        let p = s(&path);
        icacls(&[&p, "/inheritance:r", "/grant:r", &format!("{SYSTEM}:F"), &format!("{ADMINS}:F"), &format!("{USERS}:R")]);
        strip_current_user(&path);
        icacls(&[&p, "/setowner", "Administrators"]);
        let result = admit_bytes(&Gate::new(path.clone()), &frame(&TOKEN)).await;
        assert_eq!(result, Ok(()), "{}{}{}", dump(&updater), dump(&remote), dump(&path));
        assert!(!path.exists());
    }

    #[tokio::test]
    async fn a_users_writable_remote_folder_is_refused_even_when_administrators_own_it() {
        let base = tempfile::tempdir().unwrap();
        let updater = base.path().join("updater");
        std::fs::create_dir(&updater).unwrap();
        protect(&updater);
        let remote = updater.join("remote");
        std::fs::create_dir(&remote).unwrap();
        protect(&remote);
        icacls(&[&s(&remote), "/grant", &format!("{USERS}:(OI)(CI)(WD)")]);
        let path = remote.join("session.json");
        std::fs::write(&path, session_json(&TOKEN, SystemTime::now() + Duration::from_secs(300))).unwrap();
        assert!(admit_bytes(&Gate::new(path.clone()), &frame(&TOKEN)).await.is_err());
        assert!(path.exists());
    }

    #[test]
    fn the_folders_are_pinned_without_delete_sharing_while_the_file_is_read() {
        let base = tempfile::tempdir().unwrap();
        let updater = base.path().join("updater");
        let remote = updater.join("remote");
        std::fs::create_dir_all(&remote).unwrap();
        let path = remote.join("session.json");
        let pins = crate::owner::pin_folders(&path, Trust::AnyOwner).unwrap();
        assert!(
            std::fs::rename(&remote, updater.join("moved")).is_err(),
            "`remote` cannot be renamed away while pinned"
        );
        assert!(
            std::fs::rename(&updater, base.path().join("moved-updater")).is_err(),
            "the updater folder cannot be renamed away while pinned"
        );
        drop(pins);
        std::fs::rename(&remote, updater.join("moved")).expect("free again once the pins are dropped");
    }

}

#[tokio::test]
async fn a_real_token_is_admitted_while_the_waiting_set_is_full_and_the_oldest_is_dropped() {
    let dir = tempfile::tempdir().unwrap();
    let path = good_session(dir.path());
    // A long timeout: admission below must come from making room, not from the timeout.
    let gate = Gate::with_options(
        path,
        GateOptions {
            timeout: Duration::from_secs(60),
            trust: Trust::current_user_for_tests(),
            max_pending: 4,
        },
    );
    let (addr, mut admitted) = serve_for_test(gate).await;
    let mut silent = Vec::new();
    for _ in 0..4 {
        silent.push(TcpStream::connect(addr).await.unwrap());
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    // The set is full. A fifth, with the real token, takes the place of the oldest.
    let mut good = TcpStream::connect(addr).await.unwrap();
    good.write_all(&frame(&TOKEN)).await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), admitted.recv())
        .await
        .expect("a full waiting set must not keep the real viewer out")
        .unwrap();
    // The oldest silent connection was the one dropped.
    let mut buf = Vec::new();
    let n = tokio::time::timeout(Duration::from_secs(5), silent[0].read_to_end(&mut buf))
        .await
        .expect("the oldest waiting connection is closed")
        .unwrap_or(0);
    assert_eq!(n, 0);
}

#[tokio::test]
async fn a_loop_of_silent_connections_cannot_keep_the_viewer_out() {
    let dir = tempfile::tempdir().unwrap();
    let gate = Gate::with_options(
        good_session(dir.path()),
        GateOptions {
            timeout: Duration::from_secs(60),
            trust: Trust::current_user_for_tests(),
            max_pending: 8,
        },
    );
    let (addr, mut admitted) = serve_for_test(gate).await;
    let mut held = Vec::new();
    for _ in 0..200 {
        held.push(TcpStream::connect(addr).await.unwrap());
    }
    let mut good = TcpStream::connect(addr).await.unwrap();
    good.write_all(&frame(&TOKEN)).await.unwrap();
    assert!(tokio::time::timeout(Duration::from_secs(5), admitted.recv())
        .await
        .unwrap()
        .is_some());
}
