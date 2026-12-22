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
    tokio::sync::mpsc::UnboundedReceiver<TcpStream>,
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

fn test_gate() -> Arc<Gate> {
    Gate::with_options(GateOptions {
        timeout: GRANT_TIMEOUT,
        max_pending: MAX_PENDING,
        keys: vec![(7, crate::gate::tests::public_key(&crate::gate::tests::SEED_A))],
    })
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

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(serve_in_service(listener, test_gate(), LinkSlot::with(link)));

    let mut client = TcpStream::connect(addr).await.unwrap();
    let mut challenge = [0u8; CHALLENGE_LEN];
    client.read_exact(&mut challenge).await.unwrap();
    let mut first = crate::gate::tests::grant(&crate::gate::tests::SEED_A, 7, &challenge);
    first.extend_from_slice(b"hello");
    client.write_all(&first).await.unwrap();

    let mut at_host = tokio::time::timeout(Duration::from_secs(10), handed.recv())
        .await
        .expect("the host is handed the admitted socket")
        .unwrap();
    // The host continues from "admitted": the grant is gone, what follows is there.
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
