//! The grant gate (pipe protocol 8.5).
//!
//! As it accepts a connection the service sends a challenge, [`CHALLENGE_LEN`] bytes: `PMC1` and 32
//! bytes from the system's secure random source, new for every connection. The connection is let
//! in only when [`GRANT_LEN`] bytes come back within [`GRANT_TIMEOUT`]: `PMG1`, one byte naming a
//! key, and an Ed25519 signature of `pemma-remote-grant-v1`, a zero byte and the 32 challenge
//! bytes, which verifies under the public key built into this program for that number. A
//! challenge takes one answer: a grant opens the one connection it was signed for. Everything else
//! is [`Refused`] and the caller drops the stream without having said another word.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use sodiumoxide::crypto::sign::ed25519::{verify_detached, PublicKey, Signature};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// First four bytes of the challenge; the last is its version.
pub const CHALLENGE_MAGIC: [u8; 4] = *b"PMC1";
/// First four bytes of the grant; the last is its version.
pub const GRANT_MAGIC: [u8; 4] = *b"PMG1";
/// The random part of the challenge.
pub const NONCE_LEN: usize = 32;
/// What the service sends: the magic and the random bytes.
pub const CHALLENGE_LEN: usize = CHALLENGE_MAGIC.len() + NONCE_LEN;
/// An Ed25519 signature.
pub const SIGNATURE_LEN: usize = 64;
/// What the other end answers: the magic, one key number, the signature. Nothing else is read
/// before the gate decides.
pub const GRANT_LEN: usize = GRANT_MAGIC.len() + 1 + SIGNATURE_LEN;
/// What is signed: this text, one zero byte, then the 32 random bytes of the challenge.
pub const SIGNED_TEXT: &[u8] = b"pemma-remote-grant-v1";
/// A peer that has not delivered the whole grant by then is dropped.
pub const GRANT_TIMEOUT: Duration = Duration::from_secs(10);
/// Connections that may wait at the gate at once. Past it the oldest waiting connection is
/// dropped to make room, so a silent peer never holds up the next one.
pub const MAX_PENDING: usize = 2048;

/// Key `1`: base64 `zW43Z3Axd5hyj4WFphNMYlBKoqU8yBu/KCWD+2GV+Bg=`. Its private half is in Google
/// Cloud KMS (pipe protocol 8.5) and cannot be exported.
const KEY_1: [u8; 32] = [
    0xcd, 0x6e, 0x37, 0x67, 0x70, 0x31, 0x77, 0x98, 0x72, 0x8f, 0x85, 0x85, 0xa6, 0x13, 0x4c, 0x62,
    0x50, 0x4a, 0xa2, 0xa5, 0x3c, 0xc8, 0x1b, 0xbf, 0x28, 0x25, 0x83, 0xfb, 0x61, 0x95, 0xf8, 0x18,
];

/// Key `255`, which exists only in a build with the `dev-key` feature. A TEST FIXTURE: its private
/// half is the fixed seed `[0x55; 32]`, written in the tests and in the development stand-in for
/// Pemma's server, and is public on purpose. It signs nothing real; a normal build has no key 255.
#[cfg(feature = "dev-key")]
const KEY_255: [u8; 32] = [
    0xc6, 0x82, 0x26, 0x37, 0xc7, 0xd3, 0x10, 0xec, 0x57, 0x62, 0x7b, 0xe0, 0x0b, 0xa2, 0x59, 0xd2,
    0x53, 0x74, 0x9f, 0x4a, 0xaf, 0x64, 0x44, 0x70, 0xcf, 0xfb, 0xe5, 0x3a, 0x35, 0xf7, 0x32, 0x42,
];

/// The public key built into this program for a key number, if there is one.
fn builtin_key(number: u8) -> Option<[u8; 32]> {
    match number {
        1 => Some(KEY_1),
        #[cfg(feature = "dev-key")]
        255 => Some(KEY_255),
        _ => None,
    }
}

/// Why a connection was turned away. Only logged, never sent.
#[derive(Debug, PartialEq, Eq)]
pub enum Refused {
    /// The challenge could not be sent, or no complete grant arrived within the timeout, or the
    /// stream ended or failed.
    NoGrant,
    BadMagic,
    /// The grant names a key this program does not have.
    UnknownKey(u8),
    /// The signature does not verify under that key for this connection's challenge.
    BadSignature,
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Refused::NoGrant => write!(f, "no grant"),
            Refused::BadMagic => write!(f, "not a grant"),
            Refused::UnknownKey(n) => write!(f, "unknown key {}", n),
            Refused::BadSignature => write!(f, "bad signature"),
        }
    }
}

/// How a [`Gate`] behaves in a test. The host never builds one: it uses [`Gate::new`]. Not
/// compiled unless the crate's own tests ask for it.
#[cfg(test)]
pub struct GateOptions {
    pub timeout: Duration,
    pub max_pending: usize,
    /// Replaces the built-in keys.
    pub keys: Vec<(u8, [u8; 32])>,
}

/// Challenges connections and checks the grants that answer.
pub struct Gate {
    timeout: Duration,
    max_pending: usize,
    /// `None`: the built-in keys. Only a test sets it.
    keys: Option<Vec<(u8, [u8; 32])>>,
}

impl Gate {
    pub fn new() -> Arc<Self> {
        // libsodium wants this once before use; the check itself needs nothing random.
        if sodiumoxide::init().is_err() {
            log::error!("libsodium did not start");
        }
        Arc::new(Self {
            timeout: GRANT_TIMEOUT,
            max_pending: MAX_PENDING,
            keys: None,
        })
    }

    #[cfg(test)]
    pub fn with_options(options: GateOptions) -> Arc<Self> {
        let _ = sodiumoxide::init();
        Arc::new(Self {
            timeout: options.timeout,
            max_pending: options.max_pending.max(1),
            keys: Some(options.keys),
        })
    }

    /// How many connections may wait at the gate at once.
    pub fn max_pending(&self) -> usize {
        self.max_pending
    }

    fn key(&self, number: u8) -> Option<[u8; 32]> {
        match &self.keys {
            None => builtin_key(number),
            Some(keys) => keys.iter().find(|(n, _)| *n == number).map(|(_, k)| *k),
        }
    }

    /// Sends the challenge on `stream`, reads the grant and admits or refuses it. On `Ok` exactly
    /// [`GRANT_LEN`] bytes were consumed and nothing of RustDesk's protocol has been spoken. This
    /// holds no state shared between connections, so any number can be pending at once.
    pub async fn admit<S: AsyncRead + AsyncWrite + Unpin>(&self, stream: &mut S) -> Result<(), Refused> {
        let mut challenge = [0u8; CHALLENGE_LEN];
        challenge[..CHALLENGE_MAGIC.len()].copy_from_slice(&CHALLENGE_MAGIC);
        // The operating system's secure random source; never a fallback to anything weaker.
        getrandom::getrandom(&mut challenge[CHALLENGE_MAGIC.len()..]).map_err(|_| Refused::NoGrant)?;

        let mut grant = [0u8; GRANT_LEN];
        let exchange = async {
            stream.write_all(&challenge).await?;
            stream.flush().await?;
            stream.read_exact(&mut grant).await.map(|_| ())
        };
        match tokio::time::timeout(self.timeout, exchange).await {
            Ok(Ok(())) => {}
            _ => return Err(Refused::NoGrant),
        }
        if grant[..GRANT_MAGIC.len()] != GRANT_MAGIC {
            return Err(Refused::BadMagic);
        }
        let number = grant[GRANT_MAGIC.len()];
        let public = self.key(number).ok_or(Refused::UnknownKey(number))?;
        if verify(&public, &challenge[CHALLENGE_MAGIC.len()..], &grant[GRANT_MAGIC.len() + 1..]) {
            Ok(())
        } else {
            Err(Refused::BadSignature)
        }
    }
}

/// Whether `signature` is `public`'s Ed25519 signature of the 54 signed bytes for `nonce`.
fn verify(public: &[u8; 32], nonce: &[u8], signature: &[u8]) -> bool {
    match (Signature::from_bytes(signature), PublicKey::from_slice(public)) {
        (Ok(signature), Some(public)) => verify_detached(&signature, &signed_bytes(nonce), &public),
        _ => false,
    }
}

/// The 54 bytes that are signed for a challenge's 32 random bytes.
fn signed_bytes(nonce: &[u8]) -> Vec<u8> {
    let mut message = Vec::with_capacity(SIGNED_TEXT.len() + 1 + NONCE_LEN);
    message.extend_from_slice(SIGNED_TEXT);
    message.push(0);
    message.extend_from_slice(nonce);
    message
}

#[cfg(test)]
pub(crate) mod tests;
