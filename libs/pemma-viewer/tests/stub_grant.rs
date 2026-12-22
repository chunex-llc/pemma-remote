//! The development stand-in for Pemma's server, against the host's real gate: the grant it signs
//! with the development key 255 is the one the gate (built with `dev-key`) admits.
#![cfg(feature = "dev")]

use pemma_viewer::stub::{spawn, Script};
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;

#[tokio::test]
async fn the_stub_answers_the_gates_challenge_and_is_admitted() {
    let host = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stub = spawn(Script::ToHost { addr: host.local_addr().unwrap() }).await;
    // A viewer's stream makes the stub connect to the "salon PC".
    let tcp = TcpStream::connect(stub.addr).await.unwrap();
    let url = format!("ws://{}/pipe/v1/remote/rs_test/stream", stub.addr);
    let mut request = url.into_client_request().unwrap();
    request
        .headers_mut()
        .insert("Sec-WebSocket-Protocol", "pemma-remote.v1".parse().unwrap());
    let _viewer = tokio_tungstenite::client_async(request, tcp).await.unwrap();
    let (mut at_host, _) = tokio::time::timeout(std::time::Duration::from_secs(5), host.accept())
        .await
        .unwrap()
        .unwrap();
    let gate = pemma_gate::Gate::new();
    assert_eq!(gate.admit(&mut at_host).await, Ok(()));
}
