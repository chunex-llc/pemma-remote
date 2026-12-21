//! One stream: a WebSocket to Pemma, joined to a loopback socket the RustDesk client core talks to.
//!
//! The contract (`docs/pemma.md`, "The viewer's transport"): for each TCP connection the client
//! core wants to make to the remote side, the viewer opens
//! `wss://{server}/pipe/v1/remote/{session}/stream` with `Authorization: Bearer {key}` and
//! `Sec-WebSocket-Protocol: pemma-remote.v1`. After the `101`, binary messages carry the byte
//! stream both ways, message boundaries mean nothing, and a text message is a protocol error.

use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};
use tokio_tungstenite::tungstenite::{
    self,
    client::IntoClientRequest,
    http::{header, HeaderValue},
    protocol::{frame::coding::CloseCode, CloseFrame, WebSocketConfig},
    Bytes, Message,
};
use tokio_tungstenite::{connect_async_tls_with_config, Connector, MaybeTlsStream, WebSocketStream};

use crate::link::{Target, ViewerKey};
use crate::messages::EndReason;

pub const SUBPROTOCOL: &str = "pemma-remote.v1";
/// The header the first stream's `101` carries: the credential for every later stream.
pub const CREDENTIAL_HEADER: &str = "Pemma-Remote-Credential";
/// How long Pemma has to accept a stream (TCP, TLS and the upgrade together).
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// The largest message taken from Pemma: far above anything the client core's framing sends.
const MAX_MESSAGE: usize = 16 * 1024 * 1024;
const CHUNK: usize = 32 * 1024;

pub type Ws = WebSocketStream<MaybeTlsStream<TcpStream>>;

/// `wss://{host}/pipe/v1/remote/{session}/stream` (no port when it is the default one).
pub fn stream_url(target: &Target, session: &str) -> String {
    let scheme = if target.tls { "wss" } else { "ws" };
    let default_port = if target.tls { 443 } else { 80 };
    let port = if target.port == default_port {
        String::new()
    } else {
        format!(":{}", target.port)
    };
    format!("{}://{}{}/pipe/v1/remote/{}/stream", scheme, target.host, port, session)
}

/// Opens the WebSocket, with `key` as the bearer. `Err` says why not, in the terms the window uses.
/// The platform's own TLS and certificate store check the server (no bypass, no extra roots, no
/// proxy). With `expect_credential` (the first stream of a session) the `101` must carry
/// [`CREDENTIAL_HEADER`], a well-formed key, which is returned: its absence is a protocol error.
pub async fn open(
    target: &Target,
    session: &str,
    key: &ViewerKey,
    expect_credential: bool,
) -> Result<(Ws, Option<ViewerKey>), EndReason> {
    let url = stream_url(target, session);
    let mut request = url.into_client_request().map_err(|_| EndReason::Unreachable)?;
    let mut bearer = HeaderValue::from_str(&format!("Bearer {}", key.bearer()))
        .map_err(|_| EndReason::LinkInvalid)?;
    // Kept out of any debug output of the request.
    bearer.set_sensitive(true);
    request.headers_mut().insert(header::AUTHORIZATION, bearer);
    request
        .headers_mut()
        .insert(header::SEC_WEBSOCKET_PROTOCOL, HeaderValue::from_static(SUBPROTOCOL));
    let connector = if target.tls {
        let tls = native_tls::TlsConnector::builder()
            .min_protocol_version(Some(native_tls::Protocol::Tlsv12))
            .build()
            .map_err(|_| EndReason::Unreachable)?;
        Connector::NativeTls(tls)
    } else {
        Connector::Plain
    };
    let mut config = WebSocketConfig::default();
    config.max_message_size = Some(MAX_MESSAGE);
    config.max_frame_size = Some(MAX_MESSAGE);
    let connecting = connect_async_tls_with_config(request, Some(config), true, Some(connector));
    match tokio::time::timeout(CONNECT_TIMEOUT, connecting).await {
        Err(_) => Err(EndReason::Unreachable),
        Ok(Ok((ws, response))) => {
            let protocol = response
                .headers()
                .get(header::SEC_WEBSOCKET_PROTOCOL)
                .and_then(|v| v.to_str().ok());
            if protocol != Some(SUBPROTOCOL) {
                return Err(EndReason::ProtocolError);
            }
            if !expect_credential {
                return Ok((ws, None));
            }
            let credential = response
                .headers()
                .get(CREDENTIAL_HEADER)
                .and_then(|v| v.to_str().ok())
                .and_then(|text| ViewerKey::from_checked(text).ok());
            match credential {
                Some(credential) => Ok((ws, Some(credential))),
                // Dropped: the stream is not used without the credential for the rest.
                None => Err(EndReason::ProtocolError),
            }
        }
        Ok(Err(error)) => Err(reason_from_error(&error)),
    }
}

fn reason_from_error(error: &tungstenite::Error) -> EndReason {
    match error {
        tungstenite::Error::Http(response) => EndReason::from_http_status(response.status().as_u16()),
        tungstenite::Error::Protocol(_) => EndReason::ProtocolError,
        _ => EndReason::Unreachable,
    }
}

fn close_frame(code: CloseCode) -> CloseFrame {
    CloseFrame { code, reason: "".into() }
}

/// Carries bytes between the WebSocket and the loopback socket until one of them ends, and says
/// how it ended. `stop` ends it from outside (the window closed).
///
/// One task for each direction: a write that is blocked (the client core is not reading, or Pemma is
/// not) stalls only its own direction, never the other direction and never the stop signal.
pub async fn pump(ws: Ws, local: TcpStream, mut stop: watch::Receiver<bool>) -> EndReason {
    let (mut sink, mut source) = ws.split();
    let (mut read_half, mut write_half) = local.into_split();
    // What the downward task needs the upward one to send: a pong, or a close for a protocol error.
    let (ctrl_tx, mut ctrl_rx) = mpsc::unbounded_channel::<Message>();
    let ctrl_for_stop = ctrl_tx.clone();

    // The client core -> Pemma.
    let mut up = tokio::spawn(async move {
        let mut buf = vec![0u8; CHUNK];
        loop {
            tokio::select! {
                n = read_half.read(&mut buf) => match n {
                    // The client core hung up (or its socket failed).
                    Ok(0) | Err(_) => {
                        let _ = sink.send(Message::Close(Some(close_frame(CloseCode::Normal)))).await;
                        let _ = sink.close().await;
                        return EndReason::ClosedHere;
                    }
                    Ok(n) => {
                        if sink.send(Message::Binary(Bytes::copy_from_slice(&buf[..n]))).await.is_err() {
                            return EndReason::Unreachable;
                        }
                    }
                },
                Some(message) = ctrl_rx.recv() => {
                    if sink.send(message).await.is_err() {
                        return EndReason::Unreachable;
                    }
                }
            }
        }
    });

    // Pemma -> the client core.
    let mut down = tokio::spawn(async move {
        loop {
            match source.next().await {
                None => return EndReason::Unreachable,
                Some(Err(error)) => return reason_from_error(&error),
                Some(Ok(Message::Binary(bytes))) => {
                    if write_half.write_all(&bytes).await.is_err() {
                        return EndReason::ClosedHere;
                    }
                }
                Some(Ok(Message::Text(_))) => {
                    // The contract has no text messages.
                    let _ = ctrl_tx.send(Message::Close(Some(close_frame(CloseCode::Protocol))));
                    return EndReason::ProtocolError;
                }
                Some(Ok(Message::Close(frame))) => {
                    let code = frame.map(|f| u16::from(f.code)).unwrap_or(1005);
                    return EndReason::from_close_code(code);
                }
                Some(Ok(Message::Ping(payload))) => {
                    let _ = ctrl_tx.send(Message::Pong(payload));
                }
                Some(Ok(_)) => {}
            }
        }
    });

    let mut stopped = false;
    let reason = tokio::select! {
        r = &mut up => r.unwrap_or(EndReason::Unreachable),
        r = &mut down => r.unwrap_or(EndReason::Unreachable),
        _ = stop.changed() => {
            stopped = true;
            let _ = ctrl_for_stop.send(Message::Close(Some(close_frame(CloseCode::Away))));
            EndReason::ClosedHere
        }
    };
    // A close frame that is queued (the window closed, or Pemma sent text) gets a moment to leave;
    // then both directions end.
    if stopped || reason == EndReason::ProtocolError {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    up.abort();
    down.abort();
    reason
}

/// A listener on `127.0.0.1`, an ephemeral port. On Windows the bind is exclusive
/// (`SO_EXCLUSIVEADDRUSE`), so no other program can bind the same port beside it.
fn bind_loopback() -> std::io::Result<TcpListener> {
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    #[cfg(windows)]
    {
        use socket2::{Domain, Socket, Type};
        let socket = Socket::new(Domain::IPV4, Type::STREAM, None)?;
        set_exclusive_address_use(&socket)?;
        socket.bind(&address.into())?;
        socket.listen(16)?;
        socket.set_nonblocking(true)?;
        TcpListener::from_std(socket.into())
    }
    #[cfg(not(windows))]
    {
        let listener = std::net::TcpListener::bind(address)?;
        listener.set_nonblocking(true)?;
        TcpListener::from_std(listener)
    }
}

/// `SO_EXCLUSIVEADDRUSE`: while this socket is bound, no other socket may bind the address.
#[cfg(windows)]
fn set_exclusive_address_use(socket: &socket2::Socket) -> std::io::Result<()> {
    use std::os::windows::io::AsRawSocket;
    use winapi::um::winsock2::{setsockopt, SOCKET_ERROR, SOL_SOCKET, SO_EXCLUSIVEADDRUSE};
    let on: u32 = 1;
    let rc = unsafe {
        setsockopt(
            socket.as_raw_socket() as _,
            SOL_SOCKET,
            SO_EXCLUSIVEADDRUSE,
            &on as *const u32 as *const _,
            std::mem::size_of::<u32>() as _,
        )
    };
    if rc == SOCKET_ERROR {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// A connected pair of loopback sockets: the first is for the client core, the second for
/// [`pump`]. The listener lives only as long as it takes to make the pair, and accepts only the
/// connection that came from the socket just opened here (matched by its address), so another
/// program on the machine that finds the port cannot become the other end.
pub async fn loopback_pair() -> std::io::Result<(TcpStream, TcpStream)> {
    loopback_pair_with(0).await
}

/// [`loopback_pair`], with `decoys` other connections made to the listener first (a test of the
/// match; nothing else passes a number other than 0).
#[doc(hidden)]
pub async fn loopback_pair_with(decoys: usize) -> std::io::Result<(TcpStream, TcpStream)> {
    let listener = bind_loopback()?;
    let addr = listener.local_addr()?;
    let mut held = Vec::with_capacity(decoys);
    for _ in 0..decoys {
        held.push(TcpStream::connect(addr).await?);
    }
    let client = TcpStream::connect(addr).await?;
    let client_addr = client.local_addr()?;
    let accepted = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let (socket, from) = listener.accept().await?;
            if from == client_addr {
                return Ok::<TcpStream, std::io::Error>(socket);
            }
            // Not ours: dropped without a byte.
        }
    })
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "loopback pair"))??;
    drop(listener);
    drop(held);
    client.set_nodelay(true).ok();
    accepted.set_nodelay(true).ok();
    Ok((client, accepted))
}
