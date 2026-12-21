//! The token gate (pipe protocol 8.5).
//!
//! A connection is admitted only when its first bytes are a [`FRAME_LEN`]-byte frame (magic and
//! token) whose token hashes to `tokenSha256` of the session file, before `expiresAt`, with
//! `expiresAt` at most [`MAX_SESSION_LIFETIME`] after the file was written. Admission deletes the
//! file, so one token opens one session. Everything else is [`Refused`] and the caller drops the
//! stream without having spoken.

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

/// Why a connection was turned away. Only logged, never sent.
#[derive(Debug, PartialEq, Eq)]
pub enum Refused {
    /// No complete frame arrived within the timeout, or the stream ended or failed.
    NoFrame,
    BadMagic,
    /// The file is absent, not a plain file, too large, unreadable or not valid.
    NoSession(&'static str),
    Expired,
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

/// Checks connections against one session file.
pub struct Gate {
    path: PathBuf,
    timeout: Duration,
    /// Check-and-delete is one step, so two peers presenting the same token cannot both win.
    claim: Mutex<()>,
}

impl Gate {
    pub fn new(path: PathBuf) -> Arc<Self> {
        Self::with_timeout(path, GATE_TIMEOUT)
    }

    pub fn with_timeout(path: PathBuf, timeout: Duration) -> Arc<Self> {
        Arc::new(Self {
            path,
            timeout,
            claim: Mutex::new(()),
        })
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
        let session = tokio::task::spawn_blocking(move || read_session(&path))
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
        if expires_at > written + MAX_SESSION_LIFETIME.as_millis() as i64 {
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

fn read_session(path: &Path) -> Result<Session, Refused> {
    let mut file = open_without_following_links(path)
        .map_err(|_| Refused::NoSession("cannot open"))?;
    let meta = file.metadata().map_err(|_| Refused::NoSession("cannot stat"))?;
    if !meta.is_file() || is_reparse_point(&meta) {
        return Err(Refused::NoSession("not a plain file"));
    }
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
    Ok(Session {
        session_id: parsed.session_id,
        token_sha256: parsed.token_sha256,
        expires_at: parsed.expires_at,
        written_ms,
    })
}

#[cfg(unix)]
fn open_without_following_links(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    // O_NOFOLLOW: a link in place of the file fails the open.
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
}

#[cfg(windows)]
fn open_without_following_links(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::windows::fs::OpenOptionsExt;
    // FILE_FLAG_OPEN_REPARSE_POINT: a link is opened itself, and refused below.
    std::fs::OpenOptions::new()
        .read(true)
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
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_millis() as i64,
        Err(e) => -(e.duration().as_millis() as i64),
    }
}

fn now_ms() -> i64 {
    system_time_ms(SystemTime::now())
}

#[cfg(test)]
mod tests;
