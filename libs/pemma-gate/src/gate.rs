//! The token gate (pipe protocol 8.5).
//!
//! A connection is admitted only when its first bytes are a [`FRAME_LEN`]-byte frame (magic and
//! token) whose token hashes to `tokenSha256` of the session file, before `expiresAt`, with
//! `expiresAt` at most [`MAX_SESSION_LIFETIME`] after the file was written. Admission deletes the
//! file, so one token opens one session. Everything else is [`Refused`] and the caller drops the
//! stream without having spoken.

use std::convert::TryFrom;
use std::fmt;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::Deserialize;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::sync::Mutex;

use crate::owner;

/// First four bytes of the frame; the last is the frame's version.
pub const MAGIC: [u8; 4] = *b"PMT1";
/// The token is 32 opaque bytes; its SHA-256 is `tokenSha256`.
pub const TOKEN_LEN: usize = 32;
/// Magic followed by the token. Nothing else is read before the gate decides.
pub const FRAME_LEN: usize = MAGIC.len() + TOKEN_LEN;
/// A peer that has not delivered the whole frame by then is dropped.
pub const GATE_TIMEOUT: Duration = Duration::from_secs(5);
/// `expiresAt` may be at most this long after the session file was written.
pub const MAX_SESSION_LIFETIME: Duration = Duration::from_secs(10 * 60);
/// The file is a few hundred bytes; anything longer is not ours.
const MAX_FILE_LEN: u64 = 4096;
/// A file stamped later than now by more than this is not one the updater just wrote.
const CLOCK_SLACK: Duration = Duration::from_secs(5);
/// Connections that may wait at the gate at once. Past it the oldest waiting connection is
/// dropped to make room, so a silent peer never holds up the next one.
pub const MAX_PENDING: usize = 2048;

/// Why a connection was turned away. Only logged, never sent.
#[derive(Debug, PartialEq, Eq)]
pub enum Refused {
    /// No complete frame arrived within the timeout, or the stream ended or failed.
    NoFrame,
    BadMagic,
    /// The file is absent, not a plain file, too large, unreadable or not valid.
    NoSession(&'static str),
    Expired,
    /// `expiresAt` is more than 10 minutes after the file was written, or after now.
    TooLong,
    WrongToken,
    /// The file could not be deleted, so the token could not be made one-time.
    NotConsumed,
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Refused::NoFrame => write!(f, "no token frame"),
            Refused::BadMagic => write!(f, "not a token frame"),
            Refused::NoSession(why) => write!(f, "no usable session: {}", why),
            Refused::Expired => write!(f, "session expired"),
            Refused::TooLong => write!(f, "session lives longer than allowed"),
            Refused::WrongToken => write!(f, "wrong token"),
            Refused::NotConsumed => write!(f, "session file could not be deleted"),
        }
    }
}

#[derive(Deserialize)]
struct SessionFile {
    #[serde(rename = "sessionId")]
    session_id: String,
    #[serde(rename = "tokenSha256")]
    token_sha256: String,
    #[serde(rename = "expiresAt")]
    expires_at: String,
}

/// Who may own `session.json` and the folder it is in.
///
/// Anyone who can write the file can open a session, so the file is only believed when a trusted
/// account owns it: SYSTEM or Administrators on Windows, root on Unix (and neither the file nor
/// its folder is writable by group or others there).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trust {
    /// SYSTEM or Administrators (Windows); root (Unix). What the host runs with.
    System,
    /// Owned by this Unix user. For tests only; the mode rules still apply.
    #[cfg(all(unix, any(test, feature = "test-hooks")))]
    #[doc(hidden)]
    Uid(u32),
    /// No owner or permission check. For tests only.
    #[cfg(any(test, feature = "test-hooks"))]
    #[doc(hidden)]
    AnyOwner,
}

#[cfg(any(test, feature = "test-hooks"))]
impl Trust {
    /// The policy a test running as an ordinary user can satisfy.
    #[doc(hidden)]
    pub fn current_user_for_tests() -> Trust {
        #[cfg(unix)]
        {
            Trust::Uid(unsafe { libc::geteuid() })
        }
        #[cfg(not(unix))]
        {
            Trust::AnyOwner
        }
    }
}

/// How a [`Gate`] behaves in a test. The host never builds one: it uses [`Gate::new`]. Not
/// compiled unless the crate's own tests, or the `test-hooks` feature (which the host does not
/// enable), ask for it.
#[cfg(any(test, feature = "test-hooks"))]
#[derive(Clone, Copy, Debug)]
pub struct GateOptions {
    pub timeout: Duration,
    pub trust: Trust,
    pub max_pending: usize,
}

#[cfg(any(test, feature = "test-hooks"))]
impl Default for GateOptions {
    fn default() -> Self {
        Self {
            timeout: GATE_TIMEOUT,
            trust: Trust::System,
            max_pending: MAX_PENDING,
        }
    }
}

/// Checks connections against one session file.
pub struct Gate {
    path: PathBuf,
    timeout: Duration,
    trust: Trust,
    max_pending: usize,
    /// Check-and-delete is one step, so two peers presenting the same token cannot both win.
    claim: Mutex<()>,
}

impl Gate {
    pub fn new(path: PathBuf) -> Arc<Self> {
        Self::build(path, GATE_TIMEOUT, Trust::System, MAX_PENDING)
    }

    #[cfg(any(test, feature = "test-hooks"))]
    pub fn with_options(path: PathBuf, options: GateOptions) -> Arc<Self> {
        Self::build(path, options.timeout, options.trust, options.max_pending)
    }

    fn build(path: PathBuf, timeout: Duration, trust: Trust, max_pending: usize) -> Arc<Self> {
        Arc::new(Self {
            path,
            timeout,
            trust,
            max_pending: max_pending.max(1),
            claim: Mutex::new(()),
        })
    }

    /// How many connections may wait at the gate at once.
    pub fn max_pending(&self) -> usize {
        self.max_pending
    }

    /// Reads the token frame from `stream` and admits or refuses it. On `Ok` the session file has
    /// been deleted and exactly [`FRAME_LEN`] bytes were consumed.
    pub async fn admit<S: AsyncRead + Unpin>(&self, stream: &mut S) -> Result<(), Refused> {
        let mut frame = [0u8; FRAME_LEN];
        match tokio::time::timeout(self.timeout, stream.read_exact(&mut frame)).await {
            Ok(Ok(_)) => {}
            _ => return Err(Refused::NoFrame),
        }
        if frame[..MAGIC.len()] != MAGIC {
            return Err(Refused::BadMagic);
        }
        let token = &frame[MAGIC.len()..];
        let presented: [u8; 32] = Sha256::digest(token).into();

        let _claim = self.claim.lock().await;
        let path = self.path.clone();
        let trust = self.trust;
        // `_pins` keeps `{updater}` and `remote` open (Windows: without delete sharing, so neither
        // can be renamed away) from before the file is opened until it has been deleted.
        let (session, _pins) = tokio::task::spawn_blocking(move || read_session(&path, trust))
            .await
            .map_err(|_| Refused::NoSession("reader failed"))??;
        let expected = parse_sha256_hex(&session.token_sha256)
            .ok_or(Refused::NoSession("tokenSha256 is not 64 lowercase hex"))?;
        if session.session_id.is_empty() {
            return Err(Refused::NoSession("sessionId is empty"));
        }
        let expires_at = chrono::DateTime::parse_from_rfc3339(&session.expires_at)
            .map_err(|_| Refused::NoSession("expiresAt is not a timestamp"))?
            .timestamp_millis();
        let written = session.written_ms;
        let now = now_ms();

        // Constant time on the secret; the rest compares public values.
        let token_ok: bool = presented.ct_eq(&expected).into();
        if !token_ok {
            return Err(Refused::WrongToken);
        }
        if now >= expires_at {
            return Err(Refused::Expired);
        }
        let lifetime = MAX_SESSION_LIFETIME.as_millis() as i64;
        // Both: at most 10 minutes after the write, and at most 10 minutes from now. A file
        // stamped in the future cannot stretch the second.
        if written > now.saturating_add(CLOCK_SLACK.as_millis() as i64) {
            return Err(Refused::NoSession("modified in the future"));
        }
        if expires_at > written.saturating_add(lifetime) || expires_at > now.saturating_add(lifetime)
        {
            return Err(Refused::TooLong);
        }
        // One token, one session: the file must be gone before the peer is let in.
        std::fs::remove_file(&self.path).map_err(|_| Refused::NotConsumed)?;
        Ok(())
    }
}

struct Session {
    session_id: String,
    token_sha256: String,
    expires_at: String,
    written_ms: i64,
}

fn read_session(path: &Path, trust: Trust) -> Result<(Session, owner::Pins), Refused> {
    // The folders first, parent before child, and held: the path cannot change under the open.
    let pins = owner::pin_folders(path, trust).map_err(Refused::NoSession)?;
    let mut file = open_without_following_links(path)
        .map_err(|_| Refused::NoSession("cannot open"))?;
    let meta = file.metadata().map_err(|_| Refused::NoSession("cannot stat"))?;
    if !meta.is_file() || is_reparse_point(&meta) {
        return Err(Refused::NoSession("not a plain file"));
    }
    // Believe the file only if a trusted account owns it and the folder it is in.
    owner::check_file(&file, &meta, trust).map_err(Refused::NoSession)?;
    if meta.len() > MAX_FILE_LEN {
        return Err(Refused::NoSession("too large"));
    }
    let written_ms = meta
        .modified()
        .map_err(|_| Refused::NoSession("no modification time"))
        .map(system_time_ms)?;
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    (&mut file)
        .take(MAX_FILE_LEN + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| Refused::NoSession("cannot read"))?;
    if bytes.len() as u64 > MAX_FILE_LEN {
        return Err(Refused::NoSession("too large"));
    }
    let parsed: SessionFile =
        serde_json::from_slice(&bytes).map_err(|_| Refused::NoSession("not valid JSON"))?;
    Ok((
        Session {
            session_id: parsed.session_id,
            token_sha256: parsed.token_sha256,
            expires_at: parsed.expires_at,
            written_ms,
        },
        pins,
    ))
}

#[cfg(unix)]
fn open_without_following_links(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    // O_NOFOLLOW: a link in place of the file fails the open.
    // O_NONBLOCK: opening a FIFO in its place must not wait for a writer (it is refused as not a
    // plain file once open).
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
}

#[cfg(windows)]
fn open_without_following_links(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::windows::fs::OpenOptionsExt;
    // FILE_FLAG_OPEN_REPARSE_POINT: a link is opened itself, and refused below.
    // Shared for reading and writing but not deleting: the file cannot be swapped while it is read.
    std::fs::OpenOptions::new()
        .read(true)
        .share_mode(0x1 | 0x2)
        .custom_flags(0x0020_0000)
        .open(path)
}

#[cfg(windows)]
fn is_reparse_point(meta: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    meta.file_attributes() & 0x400 != 0
}

#[cfg(not(windows))]
fn is_reparse_point(_meta: &std::fs::Metadata) -> bool {
    false
}

/// Exactly 64 characters of `0-9a-f`.
fn parse_sha256_hex(s: &str) -> Option<[u8; 32]> {
    let b = s.as_bytes();
    if b.len() != 64 {
        return None;
    }
    let nibble = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let mut out = [0u8; 32];
    for (i, pair) in b.chunks(2).enumerate() {
        out[i] = (nibble(pair[0])? << 4) | nibble(pair[1])?;
    }
    Some(out)
}

fn system_time_ms(t: SystemTime) -> i64 {
    // Saturating: a file's time is the one number here that someone else sets.
    let ms = |d: Duration| i64::try_from(d.as_millis()).unwrap_or(i64::MAX);
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => ms(d),
        Err(e) => ms(e.duration()).checked_neg().unwrap_or(i64::MIN),
    }
}

fn now_ms() -> i64 {
    system_time_ms(SystemTime::now())
}

#[cfg(test)]
mod tests;
