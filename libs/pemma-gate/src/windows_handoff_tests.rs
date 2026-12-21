//! The handoff over a named pipe with `WSADuplicateSocket`: an admitted socket reaches the host the
//! service launched, and a process the service did not launch is never handed one. Run as an
//! administrator by the CI runners; the pipe admits Administrators as well as SYSTEM for the test.

use super::*;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn unique_pipe() -> String {
    static N: AtomicU32 = AtomicU32::new(0);
    format!(
        r"\\.\pipe\PemmaSupport-test-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    )
}

async fn tcp_pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let client = TcpStream::connect(addr).await.unwrap();
    let (accepted, _) = listener.accept().await.unwrap();
    (client, accepted)
}

/// A process the "service" can say it launched, that is not this one.
fn other_process() -> Child {
    Command::new("powershell")
        .args(["-NoProfile", "-Command", "Start-Sleep -Seconds 60"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap()
}

fn start_host(
    name: String,
    server_is_us: bool,
) -> (
    tokio::task::JoinHandle<()>,
    tokio::sync::mpsc::UnboundedReceiver<std::net::TcpStream>,
) {
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let task = tokio::spawn(async move {
        receive(
            &name,
            move |pid| server_is_us && pid == std::process::id(),
            move |stream| {
                tx.send(stream).ok();
                false
            },
        )
        .await
    });
    (task, rx)
}

#[tokio::test]
async fn an_admitted_socket_reaches_the_launched_host_and_works_there() {
    let name = unique_pipe();
    let registry = HostRegistry::new();
    // The host is this process: the service "launched" it.
    registry.host_launched(std::process::id(), Box::new(()));
    let link = ServiceLink::bind_with(registry, &name, true).unwrap();
    let (host, mut handed) = start_host(name, true);

    let (mut client, accepted) = tcp_pair().await;
    client.write_all(b"hello").await.unwrap();
    link.deliver(accepted, Duration::from_secs(10)).await.expect("handed over");
    let std_stream = tokio::time::timeout(Duration::from_secs(10), handed.recv())
        .await
        .expect("the host is handed the socket")
        .unwrap();
    std_stream.set_nonblocking(true).unwrap();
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
    let name = unique_pipe();
    let registry = HostRegistry::new();
    let mut launched = other_process();
    registry.host_launched(launched.id(), Box::new(()));
    let link = ServiceLink::bind_with(registry, &name, true).unwrap();
    // This process connects, as an impostor host would.
    let (host, mut handed) = start_host(name, true);
    tokio::time::sleep(Duration::from_millis(500)).await;

    let (mut client, accepted) = tcp_pair().await;
    let result = link.deliver(accepted, Duration::from_millis(500)).await;
    assert!(matches!(result, Err(HandoffError::NoHost)), "{:?}", result);
    assert!(handed.try_recv().is_err(), "the impostor was handed nothing");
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
async fn a_host_does_not_use_a_pipe_whose_server_is_not_the_service() {
    let name = unique_pipe();
    let registry = HostRegistry::new();
    registry.host_launched(std::process::id(), Box::new(()));
    let link = ServiceLink::bind_with(registry, &name, true).unwrap();
    // The host's check says the server is not the service.
    let (host, mut handed) = start_host(name, false);
    tokio::time::sleep(Duration::from_millis(500)).await;
    let (_client, accepted) = tcp_pair().await;
    let result = link.deliver(accepted, Duration::from_millis(500)).await;
    // The host never reads the pipe, so nobody takes the socket: no acknowledgement, no handoff.
    assert!(result.is_err(), "{:?}", result);
    assert!(handed.try_recv().is_err());
    host.abort();
}

#[tokio::test]
async fn the_production_pipe_cannot_be_created_twice() {
    let name = unique_pipe();
    let registry = HostRegistry::new();
    let _first = ServiceLink::bind_with(registry.clone(), &name, true).unwrap();
    assert!(
        ServiceLink::bind_with(registry, &name, true).is_err(),
        "the first instance claims the name; a second `first` is refused"
    );
}
