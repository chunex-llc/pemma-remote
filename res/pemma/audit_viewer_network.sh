#!/bin/bash
# Runs a command under strace and fails if it made a network connection, bound or listened on
# anything but the loopback address (the viewer's stand-in server and its own loopback pair).
# Usage: audit_viewer_network.sh <command> [args...]
set -uo pipefail
LOG=$(mktemp)
strace -f -qq -e trace=connect,bind,listen,sendto,sendmsg -s 64 -o "$LOG" "$@"
STATUS=$?
BAD=$(grep -E '(connect|bind|sendto)\(' "$LOG" | grep -E 'AF_INET6?' | grep -vE 'sin_addr=inet_addr\("127\.0\.0\.1"\)|inet_pton\(AF_INET6, "::1"' || true)
CALLS=$(grep -cE 'AF_INET' "$LOG" || true)
echo "audited $CALLS internet-family calls"
[ "$CALLS" -gt 0 ] || { echo "the audit saw no network calls at all: it did not run what it was meant to"; exit 1; }
if [ -n "$BAD" ]; then
  echo "NETWORK AUDIT FAILED: calls to or from an address other than loopback:"
  echo "$BAD" | head -20
  exit 1
fi
echo "network audit: only loopback"
exit $STATUS
