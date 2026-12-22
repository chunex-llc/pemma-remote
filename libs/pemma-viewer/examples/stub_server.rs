//! A stand-in for Pemma's server that hands a viewer's stream to the salon PC on this machine:
//! `stub_server <host-addr> <token-hex> [port]`. For trying the viewer on a box.
use pemma_viewer::stub::{spawn_on, Script};

#[tokio::main]
async fn main() {
    let mut args = std::env::args().skip(1);
    let addr = args.next().expect("the host's address, 127.0.0.1:21118").parse().expect("an address");
    let hex = args.next().expect("the token as 64 hex characters");
    assert_eq!(hex.len(), 64, "the token is 32 bytes");
    let mut token = [0u8; 32];
    for (i, byte) in token.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).expect("hex");
    }
    let port = args.next().map(|p| p.parse().expect("a port")).unwrap_or(0);
    let stub = spawn_on(Script::ToHost { addr, token }, port).await;
    println!("stub listening on {}", stub.addr);
    loop {
        tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
    }
}
