#!/bin/bash
# End to end, on a Linux box: the viewer's side of a session against a real host.
#
#   Xvfb (a virtual display)  <-  the development host service (`--pemma-service`, root)
#                                   ^ 127.0.0.1:21118: PMT1 + token  (session.json written here)
#   stand-in for Pemma's server (WebSocket, `stub_server` example)  <-  the viewer's streams
#   the viewer: pemma_viewer::connect (the client core's stream), doing RustDesk's login by hand
#
# Passes if the host's screen (video frames) arrives through the whole chain. Run from the repository
# root as a user that has sudo. Needs: Xvfb, strace, openssl, the dependencies of the host build.
set -euo pipefail
cd "$(dirname "$0")/../.."
export VCPKG_ROOT="${VCPKG_ROOT:-/opt/vcpkg}"
PORT=18443
cargo +1.81 build --features pemma-dev-service
cargo +1.81 build -p pemma-viewer --features dev --example stub_server
cargo +1.81 test --lib --no-run 2>&1 | tail -1
TEST_BIN=$(cargo +1.81 test --lib --no-run --message-format=json 2>/dev/null | python3 -c '
import json,sys
for line in sys.stdin:
    try: m=json.loads(line)
    except Exception: continue
    if m.get("profile",{}).get("test") and m.get("executable") and m.get("target",{}).get("name")=="librustdesk":
        print(m["executable"])')
[ -x "$TEST_BIN" ] || { echo "could not find the test binary"; exit 1; }
cleanup() { sudo pkill -f "rustdesk --pemma-service" 2>/dev/null || true; sudo pkill -f "rustdesk --server" 2>/dev/null || true; pkill -f stub_server 2>/dev/null || true; pkill Xvfb 2>/dev/null || true; }
trap cleanup EXIT
cleanup
Xvfb :99 -screen 0 1280x800x24 >/dev/null 2>&1 &
export DISPLAY=:99
sleep 2

TOKEN=$(openssl rand -hex 32)
SHA=$(printf '%s' "$TOKEN" | xxd -r -p | sha256sum | cut -d' ' -f1)
DIR="/Library/Application Support/Pemma Support/updater/remote"
sudo mkdir -p "$DIR"
sudo chown -R root:root "/Library/Application Support/Pemma Support"
sudo chmod -R go-w "/Library/Application Support/Pemma Support"
EXPIRES=$(date -u -d '+8 minutes' +%Y-%m-%dT%H:%M:%SZ)
printf '{ "sessionId": "rs_e2e", "tokenSha256": "%s", "expiresAt": "%s" }\n' "$SHA" "$EXPIRES" | sudo tee "$DIR/session.json" >/dev/null
sudo chown root:root "$DIR/session.json"; sudo chmod 600 "$DIR/session.json"

sudo -E env DISPLAY=:99 ./target/debug/rustdesk --pemma-service >/tmp/pemma-e2e-service.log 2>&1 &
for _ in $(seq 1 60); do ss -ltn 2>/dev/null | grep -q '127.0.0.1:21118' && break; sleep 1; done
ss -ltn | grep -q '127.0.0.1:21118' || { echo "the host service is not listening"; tail -20 /tmp/pemma-e2e-service.log; exit 1; }
./target/debug/examples/stub_server 127.0.0.1:21118 "$TOKEN" $PORT >/tmp/pemma-e2e-stub.log 2>&1 &
sleep 1

KEY=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
export PEMMA_E2E_LINK="pemma-remote://view?v=1&server=localhost:$PORT&session=rs_e2e&key=$KEY"
# The viewer runs under strace so the network it uses can be audited (see audit_viewer_network.sh).
res/pemma/audit_viewer_network.sh "$TEST_BIN" e2e_a_viewer_session_gets_the_hosts_screen --ignored --nocapture
echo "E2E PASSED"
