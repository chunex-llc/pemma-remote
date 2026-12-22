use super::*;
use std::net::SocketAddr;
use std::time::Duration;

use sodiumoxide::crypto::sign::ed25519::{keypair_from_seed, sign_detached, Seed};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

// Test keys: fixed seeds, so the private halves are in this file. They sign nothing real.
pub(crate) const SEED_A: [u8; 32] = [0xa1; 32];
pub(crate) const SEED_B: [u8; 32] = [0xb2; 32];
/// The private half of key 255, a test fixture that is public on purpose. The development stand-in
/// for Pemma's server (`libs/pemma-viewer/src/stub.rs`) has the same seed.
#[cfg(feature = "dev-key")]
const DEV_SEED: [u8; 32] = [0x55; 32];

const KEY_A: u8 = 2;
const KEY_B: u8 = 3;

pub(crate) fn public_key(seed: &[u8; 32]) -> [u8; 32] {
    let (public, _) = keypair_from_seed(&Seed(*seed));
    public.0
}

/// A grant for `challenge` (as the service sent it), signed with `seed` and naming key `number`.
/// The 54 signed bytes are spelled out here, not taken from the gate.
pub(crate) fn grant(seed: &[u8; 32], number: u8, challenge: &[u8]) -> Vec<u8> {
    assert_eq!(challenge.len(), CHALLENGE_LEN);
    assert_eq!(&challenge[..4], b"PMC1");
    let mut message = b"pemma-remote-grant-v1".to_vec();
    message.push(0);
    message.extend_from_slice(&challenge[4..]);
    assert_eq!(message.len(), 54);
    let (_, secret) = keypair_from_seed(&Seed(*seed));
    let mut out = b"PMG1".to_vec();
    out.push(number);
    out.extend_from_slice(&sign_detached(&message, &secret).to_bytes());
    assert_eq!(out.len(), 69);
    out
}

fn test_gate(timeout: Duration) -> Arc<Gate> {
    gate_with(timeout, MAX_PENDING)
}

fn gate_with(timeout: Duration, max_pending: usize) -> Arc<Gate> {
    Gate::with_options(GateOptions {
        timeout,
        max_pending,
        keys: vec![(KEY_A, public_key(&SEED_A)), (KEY_B, public_key(&SEED_B))],
    })
}

/// Runs the gate on one end of an in-memory pipe and plays the other end: `answer` is given the
/// challenge and returns what to send back. The far end stays open until the gate has decided.
async fn admit_with<F>(gate: &Gate, answer: F) -> Result<(), Refused>
where
    F: FnOnce([u8; CHALLENGE_LEN]) -> Vec<u8>,
{
    let (mut client, mut server) = tokio::io::duplex(1024);
    let peer = async move {
        let mut challenge = [0u8; CHALLENGE_LEN];
        client.read_exact(&mut challenge).await.unwrap();
        client.write_all(&answer(challenge)).await.unwrap();
        client
    };
    let (result, _client) = tokio::join!(gate.admit(&mut server), peer);
    result
}

#[tokio::test]
async fn a_good_grant_is_admitted_and_only_the_grant_is_consumed() {
    let gate = test_gate(GRANT_TIMEOUT);
    let (mut client, mut server) = tokio::io::duplex(1024);
    let peer = async {
        let mut challenge = [0u8; CHALLENGE_LEN];
        client.read_exact(&mut challenge).await.unwrap();
        let mut bytes = grant(&SEED_A, KEY_A, &challenge);
        bytes.extend_from_slice(b"rustdesk handshake");
        client.write_all(&bytes).await.unwrap();
    };
    let (result, ()) = tokio::join!(gate.admit(&mut server), peer);
    assert_eq!(result, Ok(()));
    let mut rest = [0u8; 18];
    server.read_exact(&mut rest).await.unwrap();
    assert_eq!(&rest, b"rustdesk handshake");
}

#[tokio::test]
async fn the_challenge_is_pmc1_and_32_bytes_and_nothing_else_is_sent() {
    let gate = test_gate(Duration::from_millis(200));
    let (mut client, mut server) = tokio::io::duplex(1024);
    let (result, ()) = tokio::join!(
        async {
            let result = gate.admit(&mut server).await;
            drop(server);
            result
        },
        async {
            let mut challenge = [0u8; CHALLENGE_LEN];
            client.read_exact(&mut challenge).await.unwrap();
            assert_eq!(CHALLENGE_LEN, 36);
            assert_eq!(&challenge[..4], b"PMC1");
            // The gate times out, closes its end, and has said nothing more.
            let mut more = Vec::new();
            client.read_to_end(&mut more).await.unwrap();
            assert!(more.is_empty());
        }
    );
    assert_eq!(result, Err(Refused::NoGrant));
}

#[tokio::test]
async fn a_signature_that_does_not_verify_is_refused() {
    let gate = test_gate(GRANT_TIMEOUT);
    for bit in [0usize, 7, 100, 8 * 64 - 1] {
        let result = admit_with(&gate, |challenge| {
            let mut bytes = grant(&SEED_A, KEY_A, &challenge);
            bytes[5 + bit / 8] ^= 1 << (bit % 8);
            bytes
        })
        .await;
        assert_eq!(result, Err(Refused::BadSignature), "bit {}", bit);
    }
    // A signature by somebody else's key under this key's number.
    let result = admit_with(&gate, |challenge| grant(&SEED_B, KEY_A, &challenge)).await;
    assert_eq!(result, Err(Refused::BadSignature));
    // All zeros.
    let result = admit_with(&gate, |_| {
        let mut bytes = b"PMG1".to_vec();
        bytes.push(KEY_A);
        bytes.extend_from_slice(&[0u8; 64]);
        bytes
    })
    .await;
    assert_eq!(result, Err(Refused::BadSignature));
}

#[tokio::test]
async fn a_signature_for_another_challenge_is_refused() {
    let gate = test_gate(GRANT_TIMEOUT);
    // A genuine signature, made for a challenge this connection was never sent.
    let mut other = [0u8; CHALLENGE_LEN];
    other[..4].copy_from_slice(b"PMC1");
    other[4..].copy_from_slice(&[0x42; NONCE_LEN]);
    let result = admit_with(&gate, |_| grant(&SEED_A, KEY_A, &other)).await;
    assert_eq!(result, Err(Refused::BadSignature));

    // And one made for an earlier connection's challenge, replayed on a later one.
    let seen = std::sync::Mutex::new(None);
    let first = admit_with(&gate, |challenge| {
        *seen.lock().unwrap() = Some(challenge);
        grant(&SEED_A, KEY_A, &challenge)
    })
    .await;
    assert_eq!(first, Ok(()));
    let old = seen.lock().unwrap().unwrap();
    let replay = admit_with(&gate, |_| grant(&SEED_A, KEY_A, &old)).await;
    assert_eq!(replay, Err(Refused::BadSignature));
}

#[tokio::test]
async fn the_right_signature_under_the_wrong_key_number_is_refused() {
    let gate = test_gate(GRANT_TIMEOUT);
    // Signed by A, but names B (a key the gate has).
    let result = admit_with(&gate, |challenge| grant(&SEED_A, KEY_B, &challenge)).await;
    assert_eq!(result, Err(Refused::BadSignature));
    // Control: each under its own number is admitted.
    assert_eq!(admit_with(&gate, |c| grant(&SEED_A, KEY_A, &c)).await, Ok(()));
    assert_eq!(admit_with(&gate, |c| grant(&SEED_B, KEY_B, &c)).await, Ok(()));
}

#[tokio::test]
async fn an_unknown_key_number_is_refused() {
    let gate = test_gate(GRANT_TIMEOUT);
    for number in [0u8, 1, 4, 9, 254, 255] {
        // The signature is genuine; only the number is one this gate does not have.
        let result = admit_with(&gate, |challenge| grant(&SEED_A, number, &challenge)).await;
        assert_eq!(result, Err(Refused::UnknownKey(number)), "{}", number);
    }
}

#[tokio::test]
async fn a_short_grant_followed_by_silence_is_refused_when_the_time_is_up() {
    let gate = test_gate(Duration::from_millis(300));
    let started = std::time::Instant::now();
    let result = admit_with(&gate, |challenge| {
        let mut bytes = grant(&SEED_A, KEY_A, &challenge);
        bytes.truncate(GRANT_LEN - 1);
        assert_eq!(bytes.len(), 68);
        bytes
    })
    .await;
    assert_eq!(result, Err(Refused::NoGrant));
    assert!(started.elapsed() >= Duration::from_millis(300), "it waited for the rest");
}

#[tokio::test]
async fn a_grant_that_is_short_and_then_closed_is_refused() {
    let gate = test_gate(GRANT_TIMEOUT);
    let (mut client, mut server) = tokio::io::duplex(1024);
    let (result, ()) = tokio::join!(gate.admit(&mut server), async {
        let mut challenge = [0u8; CHALLENGE_LEN];
        client.read_exact(&mut challenge).await.unwrap();
        client.write_all(&grant(&SEED_A, KEY_A, &challenge)[..68]).await.unwrap();
        drop(client);
    });
    assert_eq!(result, Err(Refused::NoGrant));
}

#[tokio::test]
async fn wrong_magic_is_refused() {
    let gate = test_gate(Duration::from_millis(200));
    for magic in [*b"PMG2", *b"PMT1", *b"pmg1", *b"PMC1", [0; 4]] {
        let result = admit_with(&gate, |challenge| {
            let mut bytes = grant(&SEED_A, KEY_A, &challenge);
            bytes[..4].copy_from_slice(&magic);
            bytes
        })
        .await;
        assert_eq!(result, Err(Refused::BadMagic), "{:?}", magic);
    }
    // A RustDesk-looking peer: arbitrary bytes, long enough to be a grant.
    let result = admit_with(&gate, |_| vec![0x17; GRANT_LEN]).await;
    assert_eq!(result, Err(Refused::BadMagic));
}

/// Serves on an ephemeral loopback port and reports each admitted peer on a channel.
async fn serve_for_test(gate: Arc<Gate>) -> (SocketAddr, tokio::sync::mpsc::UnboundedReceiver<TcpStream>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(crate::serve(listener, gate, move |stream, _| {
        let tx = tx.clone();
        async move {
            tx.send(stream).ok();
        }
    }));
    (addr, rx)
}

/// Connects and reads the challenge.
async fn connect(addr: SocketAddr) -> (TcpStream, [u8; CHALLENGE_LEN]) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let mut challenge = [0u8; CHALLENGE_LEN];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut challenge))
        .await
        .expect("the challenge arrives as the connection is accepted")
        .unwrap();
    (stream, challenge)
}

/// What the gate has sent after the challenge until it closes: nothing, if it keeps its word.
async fn rest_until_closed(stream: &mut TcpStream) -> usize {
    let mut buf = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut buf))
        .await
        .expect("the connection is closed")
        .unwrap_or(0)
}

#[tokio::test]
async fn a_good_peer_over_tcp_is_handed_on_and_a_bad_one_is_closed_without_a_word() {
    let (addr, mut admitted) = serve_for_test(test_gate(GRANT_TIMEOUT)).await;

    let (mut first, challenge) = connect(addr).await;
    first.write_all(&grant(&SEED_A, KEY_A, &challenge)).await.unwrap();
    let mut host_side = tokio::time::timeout(Duration::from_secs(5), admitted.recv())
        .await
        .unwrap()
        .unwrap();
    first.write_all(b"hello").await.unwrap();
    let mut hello = [0u8; 5];
    host_side.read_exact(&mut hello).await.unwrap();
    assert_eq!(&hello, b"hello");

    let (mut second, challenge) = connect(addr).await;
    let mut bad = grant(&SEED_A, KEY_A, &challenge);
    bad[40] ^= 1;
    second.write_all(&bad).await.unwrap();
    assert_eq!(rest_until_closed(&mut second).await, 0);
    assert!(admitted.try_recv().is_err());
}

#[tokio::test]
async fn the_challenge_differs_on_every_connection() {
    let (addr, _admitted) = serve_for_test(test_gate(GRANT_TIMEOUT)).await;
    let mut seen = std::collections::HashSet::new();
    let mut held = Vec::new();
    for _ in 0..50 {
        let (stream, challenge) = connect(addr).await;
        assert_eq!(&challenge[..4], b"PMC1");
        assert!(seen.insert(challenge), "a challenge was sent twice");
        held.push(stream);
    }
}

#[tokio::test]
async fn two_connections_pending_at_once_are_each_admitted_by_their_own_grant() {
    let (addr, mut admitted) = serve_for_test(test_gate(GRANT_TIMEOUT)).await;
    let (mut a, challenge_a) = connect(addr).await;
    let (mut b, challenge_b) = connect(addr).await;
    assert_ne!(challenge_a, challenge_b);
    // Answered in the other order from the one they were made in.
    b.write_all(&grant(&SEED_A, KEY_A, &challenge_b)).await.unwrap();
    a.write_all(&grant(&SEED_A, KEY_A, &challenge_a)).await.unwrap();
    let mut got = Vec::new();
    for _ in 0..2 {
        got.push(
            tokio::time::timeout(Duration::from_secs(5), admitted.recv())
                .await
                .expect("both are admitted")
                .unwrap(),
        );
    }
    // Each admitted stream is the one its own client holds.
    a.write_all(b"from a").await.unwrap();
    b.write_all(b"from b").await.unwrap();
    let mut seen = Vec::new();
    for stream in got.iter_mut() {
        let mut buf = [0u8; 6];
        stream.read_exact(&mut buf).await.unwrap();
        seen.push(buf);
    }
    seen.sort();
    assert_eq!(seen, vec![*b"from a", *b"from b"]);
}

#[tokio::test]
async fn neither_of_two_pending_connections_is_admitted_by_the_others_grant() {
    let (addr, mut admitted) = serve_for_test(test_gate(GRANT_TIMEOUT)).await;
    let (mut a, challenge_a) = connect(addr).await;
    let (mut b, challenge_b) = connect(addr).await;
    a.write_all(&grant(&SEED_A, KEY_A, &challenge_b)).await.unwrap();
    b.write_all(&grant(&SEED_A, KEY_A, &challenge_a)).await.unwrap();
    assert_eq!(rest_until_closed(&mut a).await, 0);
    assert_eq!(rest_until_closed(&mut b).await, 0);
    assert!(admitted.try_recv().is_err());
}

#[tokio::test]
async fn a_silent_client_is_dropped_and_does_not_block_the_next() {
    let (addr, mut admitted) = serve_for_test(test_gate(Duration::from_millis(300))).await;

    // Connects and says nothing.
    let (mut silent, _) = connect(addr).await;
    // Another that sends half a grant and stalls.
    let (mut stalled, challenge) = connect(addr).await;
    stalled.write_all(&grant(&SEED_A, KEY_A, &challenge)[..7]).await.unwrap();

    // A good client is served while both are still open.
    let (mut good, challenge) = connect(addr).await;
    good.write_all(&grant(&SEED_A, KEY_A, &challenge)).await.unwrap();
    let _host_side = tokio::time::timeout(Duration::from_secs(5), admitted.recv())
        .await
        .expect("a silent client must not block the next one")
        .unwrap();

    for client in [&mut silent, &mut stalled] {
        assert_eq!(rest_until_closed(client).await, 0, "dropped after the timeout");
    }
}

#[tokio::test]
async fn a_grant_that_arrives_late_is_refused() {
    let (addr, mut admitted) = serve_for_test(test_gate(Duration::from_millis(300))).await;
    let (mut client, challenge) = connect(addr).await;
    tokio::time::sleep(Duration::from_millis(700)).await;
    // The gate has given up; a genuine grant now finds the connection closed.
    let _ = client.write_all(&grant(&SEED_A, KEY_A, &challenge)).await;
    assert_eq!(rest_until_closed(&mut client).await, 0);
    assert!(admitted.try_recv().is_err());
}

#[tokio::test]
async fn a_good_grant_is_admitted_while_the_waiting_set_is_full_and_the_oldest_is_dropped() {
    // A long timeout: admission below must come from making room, not from the timeout.
    let (addr, mut admitted) = serve_for_test(gate_with(Duration::from_secs(60), 4)).await;
    let mut silent = Vec::new();
    for _ in 0..4 {
        silent.push(connect(addr).await.0);
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    // The set is full. A fifth takes the place of the oldest.
    let (mut good, challenge) = connect(addr).await;
    good.write_all(&grant(&SEED_A, KEY_A, &challenge)).await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), admitted.recv())
        .await
        .expect("a full waiting set must not keep the real viewer out")
        .unwrap();
    // The oldest silent connection was the one dropped.
    assert_eq!(rest_until_closed(&mut silent[0]).await, 0);
}

#[tokio::test]
async fn a_loop_of_silent_connections_cannot_keep_the_viewer_out() {
    let (addr, mut admitted) = serve_for_test(gate_with(Duration::from_secs(60), 8)).await;
    let mut held = Vec::new();
    for _ in 0..200 {
        held.push(TcpStream::connect(addr).await.unwrap());
    }
    let (mut good, challenge) = connect(addr).await;
    good.write_all(&grant(&SEED_A, KEY_A, &challenge)).await.unwrap();
    assert!(tokio::time::timeout(Duration::from_secs(5), admitted.recv())
        .await
        .unwrap()
        .is_some());
}

#[test]
fn the_listener_is_loopback_on_21118() {
    assert_eq!(crate::LISTEN_ADDR.to_string(), "127.0.0.1:21118");
    assert!(crate::LISTEN_ADDR.ip().is_loopback());
}

#[test]
fn key_1_is_the_published_key() {
    use base64::Engine;
    let published = base64::engine::general_purpose::STANDARD
        .decode("zW43Z3Axd5hyj4WFphNMYlBKoqU8yBu/KCWD+2GV+Bg=")
        .unwrap();
    assert_eq!(builtin_key(1).unwrap().to_vec(), published);
}

/// A known answer for key 1, made by Google Cloud KMS (`grant-1`, the real key): the signature of
/// `pemma-remote-grant-v1`, a zero byte and the 32 bytes 0x00..=0x1f. A signature over a fixed
/// challenge is not a secret and opens nothing: the service never sends that challenge (each one is
/// random), and this calls the check directly, with no way in the shipped code to fix a challenge.
#[test]
fn key_1_accepts_a_signature_google_cloud_kms_made() {
    const SIGNATURE: &str = "275fbbc438f1aaa2d85d137257733d7658db28e96b72016819276bae6d08fcb4\
                             a43e74c0ce4f4f1fe6216b83ae6101bb1341012bc480831ce452e0eafcdef907";
    let signature: Vec<u8> = (0..SIGNATURE.len() / 2)
        .map(|i| u8::from_str_radix(&SIGNATURE[2 * i..2 * i + 2], 16).unwrap())
        .collect();
    assert_eq!(signature.len(), SIGNATURE_LEN);
    let key = builtin_key(1).unwrap();
    let nonce: Vec<u8> = (0u8..32).collect();
    assert!(verify(&key, &nonce, &signature), "the real signature verifies under key 1");
    for byte in [0, 17, 31] {
        let mut other = nonce.clone();
        other[byte] ^= 1;
        assert!(!verify(&key, &other, &signature), "not for a challenge changed at byte {}", byte);
    }
    let mut bad = signature.clone();
    bad[63] ^= 1;
    assert!(!verify(&key, &nonce, &bad));
}

#[tokio::test]
async fn the_built_in_gate_refuses_a_grant_it_did_not_sign_under_key_1() {
    let gate = Gate::new();
    let result = admit_with(&gate, |challenge| grant(&SEED_A, 1, &challenge)).await;
    assert_eq!(result, Err(Refused::BadSignature));
}

#[cfg(not(feature = "dev-key"))]
#[tokio::test]
async fn a_normal_build_has_no_key_255_and_only_key_1() {
    for number in 0..=255u8 {
        assert_eq!(builtin_key(number).is_some(), number == 1, "key {}", number);
    }
    // And a grant that names 255, signed by the development seed, is refused as an unknown key.
    let gate = Gate::new();
    let result = admit_with(&gate, |challenge| grant(&[0x55; 32], 255, &challenge)).await;
    assert_eq!(result, Err(Refused::UnknownKey(255)));
}

#[cfg(feature = "dev-key")]
#[tokio::test]
async fn with_the_dev_key_feature_key_255_is_the_fixture_and_nothing_else_is_added() {
    for number in 0..=255u8 {
        assert_eq!(builtin_key(number).is_some(), number == 1 || number == 255, "key {}", number);
    }
    assert_eq!(builtin_key(255).unwrap(), public_key(&DEV_SEED));
    let gate = Gate::new();
    assert_eq!(admit_with(&gate, |c| grant(&DEV_SEED, 255, &c)).await, Ok(()));
    // Under another number the same signature does not pass.
    let result = admit_with(&gate, |c| grant(&DEV_SEED, 1, &c)).await;
    assert_eq!(result, Err(Refused::BadSignature));
}
