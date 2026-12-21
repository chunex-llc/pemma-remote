//! The handoff over a Unix socket: an admitted socket reaches the host the service launched, and
//! nothing else can be made the target.

use super::*;
use std::process::{Child, Command, Stdio};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn my_uid() -> u32 {
    unsafe { libc::geteuid() }
}

/// A connected pair: (the client's end, the accepting side's end).
async fn tcp_pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let client = TcpStream::connect(addr).await.unwrap();
    let (accepted, _) = listener.accept().await.unwrap();
    (client, accepted)
}

/// A process the "service" can say it launched, that is not this one.
fn other_process() -> Child {
    Command::new("sleep")
        .arg("60")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap()
}

/// A host that reports each socket it is handed.
fn start_host(
    socket: PathBuf,
) -> (
    tokio::task::JoinHandle<()>,
    tokio::sync::mpsc::UnboundedReceiver<std::net::TcpStream>,
) {
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let task = tokio::spawn(async move {
        receive(&socket, my_uid(), move |stream| {
            tx.send(stream).ok();
            false
        })
        .await
    });
    (task, rx)
}

fn session_for(dir: &std::path::Path, token: &[u8; TOKEN_LEN]) -> PathBuf {
    use sha2::{Digest, Sha256};
    use std::os::unix::fs::PermissionsExt;
    let folder = dir.join("updater").join("remote");
    std::fs::create_dir_all(&folder).unwrap();
    let hash: String = Sha256::digest(token).iter().map(|b| format!("{:02x}", b)).collect();
    let expires = chrono::DateTime::<chrono::Utc>::from(
        std::time::SystemTime::now() + Duration::from_secs(300),
    )
    .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let path = folder.join("session.json");
    std::fs::write(
        &path,
        format!(r#"{{"sessionId":"rs_t","tokenSha256":"{hash}","expiresAt":"{expires}"}}"#),
    )
    .unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    path
}

fn test_gate(path: PathBuf) -> Arc<Gate> {
    Gate::with_options(
        path,
        GateOptions {
            trust: Trust::current_user_for_tests(),
            ..GateOptions::default()
        },
    )
}

#[tokio::test]
async fn an_admitted_socket_reaches_the_launched_host_and_works_there() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("host.sock");
    let registry = HostRegistry::new();
    // The host is this process: the service "launched" it.
    registry.host_launched(std::process::id(), Box::new(()));
    let link = ServiceLink::bind(registry, &socket, None).unwrap();
    let (host, mut handed) = start_host(socket);

    let token = [0x42u8; TOKEN_LEN];
    let session = session_for(dir.path(), &token);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(serve_in_service(listener, test_gate(session.clone()), link));

    let mut client = TcpStream::connect(addr).await.unwrap();
    let mut first = crate::MAGIC.to_vec();
    first.extend_from_slice(&token);
    first.extend_from_slice(b"hello");
    client.write_all(&first).await.unwrap();

    let std_stream = tokio::time::timeout(Duration::from_secs(10), handed.recv())
        .await
        .expect("the host is handed the admitted socket")
        .unwrap();
    assert!(!session.exists(), "the file was deleted by the service, before the handoff");
    // The host continues from "admitted": the token frame is gone, what follows is there.
    let mut at_host = TcpStream::from_std(std_stream).unwrap();
    let mut hello = [0u8; 5];
    at_host.read_exact(&mut hello).await.unwrap();
    assert_eq!(&hello, b"hello");
    at_host.write_all(b"world").await.unwrap();
    let mut world = [0u8; 5];
    client.read_exact(&mut world).await.unwrap();
    assert_eq!(&world, b"world");
    host.abort();
}

#[tokio::test]
async fn a_process_the_service_did_not_launch_never_becomes_the_link() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("host.sock");
    let registry = HostRegistry::new();
    // The service launched somebody else.
    let mut launched = other_process();
    registry.host_launched(launched.id(), Box::new(()));
    let link = ServiceLink::bind(registry, &socket, None).unwrap();
    // This process connects, as an impostor host would, and waits for sockets.
    let (host, mut handed) = start_host(socket);
    tokio::time::sleep(Duration::from_millis(300)).await;

    let (mut client, accepted) = tcp_pair().await;
    let result = link.deliver(accepted, Duration::from_millis(400)).await;
    assert!(matches!(result, Err(HandoffError::NoHost)), "{:?}", result);
    assert!(handed.try_recv().is_err(), "the impostor was handed nothing");
    // Closed without a word.
    let mut buf = Vec::new();
    let n = tokio::time::timeout(Duration::from_secs(3), client.read_to_end(&mut buf))
        .await
        .unwrap()
        .unwrap_or(0);
    assert_eq!(n, 0);
    host.abort();
    launched.kill().ok();
    launched.wait().ok();
}

#[tokio::test]
async fn a_link_does_not_follow_a_relaunch_to_a_process_that_was_not_connected() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("host.sock");
    let registry = HostRegistry::new();
    registry.host_launched(std::process::id(), Box::new(()));
    let link = ServiceLink::bind(registry.clone(), &socket, None).unwrap();
    let (host, mut handed) = start_host(socket);

    let (_c1, first) = tcp_pair().await;
    link.deliver(first, Duration::from_secs(10)).await.expect("the launched host gets it");
    assert!(handed.recv().await.is_some());

    // The service relaunches: the host is now another process, which has not connected.
    let mut next = other_process();
    registry.host_launched(next.id(), Box::new(()));
    let (_c2, second) = tcp_pair().await;
    let result = link.deliver(second, Duration::from_millis(400)).await;
    assert!(matches!(result, Err(HandoffError::NoHost)), "{:?}", result);
    assert!(handed.try_recv().is_err(), "the old host was not handed the new connection");
    host.abort();
    next.kill().ok();
    next.wait().ok();
}

#[tokio::test]
async fn with_no_launched_host_a_connection_is_held_then_closed() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("host.sock");
    let link = ServiceLink::bind(HostRegistry::new(), &socket, None).unwrap();
    let (mut client, accepted) = tcp_pair().await;
    let started = std::time::Instant::now();
    let result = link.deliver(accepted, Duration::from_millis(500)).await;
    assert!(matches!(result, Err(HandoffError::NoHost)));
    assert!(started.elapsed() >= Duration::from_millis(450), "held for the host to come back");
    let mut buf = Vec::new();
    assert_eq!(client.read_to_end(&mut buf).await.unwrap_or(0), 0);
}

#[tokio::test]
async fn a_host_that_comes_up_during_the_hold_gets_the_connection() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("host.sock");
    let registry = HostRegistry::new();
    let link = ServiceLink::bind(registry.clone(), &socket, None).unwrap();
    let (_client, accepted) = tcp_pair().await;
    let deliver = {
        let link = link.clone();
        tokio::spawn(async move { link.deliver(accepted, Duration::from_secs(10)).await })
    };
    // The relaunch finishes a moment later.
    tokio::time::sleep(Duration::from_millis(300)).await;
    registry.host_launched(std::process::id(), Box::new(()));
    let (host, mut handed) = start_host(socket);
    deliver.await.unwrap().expect("delivered once the host was there");
    assert!(handed.recv().await.is_some());
    host.abort();
}

#[test]
fn the_production_socket_is_in_a_folder_only_root_can_write() {
    assert_eq!(
        default_socket_path().parent().unwrap(),
        std::path::Path::new("/var/run")
    );
}
