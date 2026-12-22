//! A stand-in for Pemma's server, for tests and for trying the viewer on a box. It speaks the
//! contract of `docs/pemma.md` ("The viewer's transport"). Development builds only.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::tungstenite::{
    handshake::server::{ErrorResponse, Request, Response},
    http::{header, HeaderValue, StatusCode},
    protocol::{frame::coding::CloseCode, CloseFrame},
    Bytes, Message,
};

use crate::stream::{CREDENTIAL_HEADER, SUBPROTOCOL};

/// The private half of key 255, which a host built with `pemma-gate`'s `dev-key` feature accepts. A
/// TEST FIXTURE, public on purpose, that signs nothing real; the same seed is in the gate's tests.
const DEV_KEY_SEED: [u8; 32] = [0x55; 32];

/// The grant that answers `challenge` (`PMC1` and 32 bytes): `PMG1`, key number 255 and the
/// Ed25519 signature of `pemma-remote-grant-v1`, a zero byte and the 32 bytes.
fn dev_grant(challenge: &[u8; 36]) -> Vec<u8> {
    use sodiumoxide::crypto::sign::ed25519::{keypair_from_seed, sign_detached, Seed};
    let mut message = b"pemma-remote-grant-v1".to_vec();
    message.push(0);
    message.extend_from_slice(&challenge[4..]);
    let (_, secret) = keypair_from_seed(&Seed(DEV_KEY_SEED));
    let mut grant = b"PMG1".to_vec();
    grant.push(255);
    grant.extend_from_slice(&sign_detached(&message, &secret).to_bytes());
    grant
}

/// The credential the stub returns on the first stream (43 characters, the last one canonical).
pub const STUB_CREDENTIAL: &str = "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCA";

/// What the stub holds the viewer to: the link's key on the first stream, once, and then the
/// credential it returned.
#[derive(Clone, Debug)]
pub struct Strict {
    pub link_key: String,
    pub used: Arc<AtomicUsize>,
}

/// What the stub does with every stream.
#[derive(Clone, Debug)]
pub enum Script {
    /// Sends the bytes back.
    Echo,
    /// Sends these bytes first, then echoes.
    Greet(Vec<u8>),
    /// Closes with this code straight after the upgrade.
    CloseWith(u16),
    /// Sends a text message.
    Text,
    /// Refuses the upgrade with this HTTP status.
    Http(u16),
    /// Upgrades without the credential header (a protocol error for the first stream).
    NoCredential,
    /// What Pemma's server does: connects to this address (the salon PC's `127.0.0.1:21118`),
    /// reads the 36-byte challenge, signs it with the development key 255 and sends the grant,
    /// then carries bytes both ways.
    ToHost { addr: SocketAddr },
}

#[derive(Clone, Debug, Default)]
pub struct Seen {
    pub path: String,
    pub authorization: String,
    pub protocol: String,
}

pub struct Stub {
    pub addr: SocketAddr,
    pub seen: Arc<Mutex<Vec<Seen>>>,
    pub connections: Arc<AtomicUsize>,
}

/// Starts the stub on an ephemeral loopback port. It accepts any bearer.
pub async fn spawn(script: Script) -> Stub {
    spawn_on(script, 0).await
}

/// Starts the stub, holding the viewer to the credential rules: the link's key opens the first
/// stream only, once; every later stream must carry the credential the first one returned.
pub async fn spawn_strict(script: Script, link_key: &str) -> Stub {
    spawn_with(script, 0, Some(Strict { link_key: link_key.to_owned(), used: Arc::new(AtomicUsize::new(0)) })).await
}

/// Starts the stub on a loopback port (0 for any).
pub async fn spawn_on(script: Script, port: u16) -> Stub {
    spawn_with(script, port, None).await
}

async fn spawn_with(script: Script, port: u16, strict: Option<Strict>) -> Stub {
    let listener = TcpListener::bind(("127.0.0.1", port)).await.expect("bind the stub");
    let addr = listener.local_addr().expect("the stub's address");
    let seen = Arc::new(Mutex::new(Vec::new()));
    let connections = Arc::new(AtomicUsize::new(0));
    let (seen2, count2) = (seen.clone(), connections.clone());
    tokio::spawn(async move {
        loop {
            let Ok((socket, _)) = listener.accept().await else { return };
            count2.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(serve(socket, script.clone(), seen2.clone(), strict.clone()));
        }
    });
    Stub { addr, seen, connections }
}

async fn serve(socket: TcpStream, script: Script, seen: Arc<Mutex<Vec<Seen>>>, strict: Option<Strict>) {
    let refuse = match &script {
        Script::Http(code) => Some(*code),
        _ => None,
    };
    let callback = |req: &Request, mut resp: Response| -> Result<Response, ErrorResponse> {
        let header_text = |name| {
            req.headers()
                .get(name)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_owned()
        };
        if let Ok(mut seen) = seen.lock() {
            seen.push(Seen {
                path: req.uri().path().to_owned(),
                authorization: header_text(header::AUTHORIZATION),
                protocol: header_text(header::SEC_WEBSOCKET_PROTOCOL),
            });
        }
        if let Some(code) = refuse {
            let mut error = ErrorResponse::new(None);
            *error.status_mut() = StatusCode::from_u16(code).unwrap_or(StatusCode::BAD_REQUEST);
            return Err(error);
        }
        let bearer = header_text(header::AUTHORIZATION);
        let bearer = bearer.strip_prefix("Bearer ").unwrap_or("").to_owned();
        let mut issue_credential = !matches!(script, Script::NoCredential);
        if let Some(strict) = &strict {
            // The link's key opens one stream, once; the credential opens the rest.
            let first = bearer == strict.link_key && strict.used.fetch_add(1, Ordering::SeqCst) == 0;
            let later = bearer == STUB_CREDENTIAL;
            if !first && !later {
                let mut error = ErrorResponse::new(None);
                *error.status_mut() = StatusCode::UNAUTHORIZED;
                return Err(error);
            }
            issue_credential = issue_credential && first;
        }
        resp.headers_mut()
            .insert(header::SEC_WEBSOCKET_PROTOCOL, HeaderValue::from_static(SUBPROTOCOL));
        if issue_credential {
            if let Ok(value) = HeaderValue::from_str(STUB_CREDENTIAL) {
                resp.headers_mut().insert(CREDENTIAL_HEADER, value);
            }
        }
        Ok(resp)
    };
    let Ok(mut ws) = tokio_tungstenite::accept_hdr_async(socket, callback).await else { return };
    match script {
        Script::Http(_) => {}
        Script::CloseWith(code) => {
            let _ = ws
                .close(Some(CloseFrame { code: CloseCode::from(code), reason: "".into() }))
                .await;
        }
        Script::Text => {
            let _ = ws.send(Message::text("hello")).await;
            // Wait for the viewer to close.
            while let Some(Ok(_)) = ws.next().await {}
        }
        Script::Echo | Script::Greet(_) | Script::NoCredential => {
            if let Script::Greet(bytes) = &script {
                let _ = ws.send(Message::Binary(Bytes::copy_from_slice(bytes))).await;
            }
            while let Some(Ok(message)) = ws.next().await {
                match message {
                    Message::Binary(bytes) => {
                        if ws.send(Message::Binary(bytes)).await.is_err() {
                            return;
                        }
                    }
                    Message::Close(_) => return,
                    _ => {}
                }
            }
        }
        Script::ToHost { addr } => {
            let Ok(mut host) = TcpStream::connect(addr).await else {
                let _ = ws
                    .close(Some(CloseFrame { code: CloseCode::from(4409), reason: "".into() }))
                    .await;
                return;
            };
            let mut challenge = [0u8; 36];
            if host.read_exact(&mut challenge).await.is_err() || &challenge[..4] != b"PMC1" {
                let _ = ws
                    .close(Some(CloseFrame { code: CloseCode::from(4409), reason: "".into() }))
                    .await;
                return;
            }
            if host.write_all(&dev_grant(&challenge)).await.is_err() {
                return;
            }
            let mut buf = vec![0u8; 32 * 1024];
            loop {
                tokio::select! {
                    n = host.read(&mut buf) => match n {
                        Ok(0) | Err(_) => {
                            let _ = ws.close(Some(CloseFrame { code: CloseCode::from(4404), reason: "".into() })).await;
                            return;
                        }
                        Ok(n) => {
                            if ws.send(Message::Binary(Bytes::copy_from_slice(&buf[..n]))).await.is_err() { return; }
                        }
                    },
                    message = ws.next() => match message {
                        Some(Ok(Message::Binary(bytes))) => {
                            if host.write_all(&bytes).await.is_err() { return; }
                        }
                        Some(Ok(Message::Close(_))) | None | Some(Err(_)) => return,
                        _ => {}
                    },
                }
            }
        }
    }
}
