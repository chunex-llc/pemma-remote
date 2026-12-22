//! A stand-in for Pemma's server that hands a viewer's stream to the salon PC on this machine:
//! `stub_server <host-addr> [port]`. It answers the host's challenge with the development key 255, so
//! the host must be a build with the `dev-key` feature. For trying the viewer on a box.
use pemma_viewer::stub::{spawn_on, Script};

#[tokio::main]
async fn main() {
    let mut args = std::env::args().skip(1);
    let addr = args.next().expect("the host's address, 127.0.0.1:21118").parse().expect("an address");
    let port = args.next().map(|p| p.parse().expect("a port")).unwrap_or(0);
    let stub = spawn_on(Script::ToHost { addr }, port).await;
    println!("stub listening on {}", stub.addr);
    loop {
        tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
    }
}
