# Pemma Support: the host in this fork

This repository is RustDesk 1.5.5 (AGPL-3.0) changed into the controlled side of Pemma Support, the
remote screen Pemma's staff use to help a salon on the salon's PC. RustDesk's copyright and licence are
unchanged ([LICENCE](../LICENCE)). Pemma's own code is in `libs/pemma-gate` (the token gate and the
listener) and `src/pemma.rs` (policy inside RustDesk); the other changes are small cut points listed at
the end.

There is no RustDesk server, ID, password, relay or account here. A session works like this:

1. Pemma's agent on the PC holds an outbound tunnel to Pemma. Staff click "Remote in"; Pemma writes the
   SHA-256 of a one-time token to `session.json` on the PC (through the admin-rights updater service)
   and gives the token to the staff member's viewer.
2. The viewer's bytes reach the PC as a plain TCP connection from the agent to `127.0.0.1:21118`.
3. The first thing on that connection is the **token frame** below. If it checks out, the host deletes
   `session.json` and RustDesk's own handshake takes over on the same connection.

## The listener

The host listens on `127.0.0.1:21118` and on nothing else that accepts remote control. It binds no
other network address and makes no outbound connection (see *No network* below).

Only a privileged process listens: LocalSystem on Windows, root elsewhere. A `--server` that an ordinary
user started (the GUI's own "local hosting", a copy run by hand) logs that it is not listening and does
not bind. On Windows the socket is bound with `SO_EXCLUSIVEADDRUSE`, so no other process can bind the
port while the host holds it.

The service closes and relaunches its per-session `--server` process when the console session changes,
and the port is free for a moment in between. A standard user could bind it then and receive a token.
Closing that gap (the service holding the listener and handing already-gated connections to the session
process) is a redesign of how the service and `--server` share a connection and is not part of this
slice, so **the agent must do the check below**.

### The agent MUST check who is listening

Before it writes the token frame, the agent that connects to `127.0.0.1:21118` verifies that the process
serving that connection is the Pemma Support remote service running as LocalSystem:

1. connect, and **do not send anything yet**;
2. find the connection in `GetExtendedTcpTable` (`TCP_TABLE_OWNER_PID_ALL`): the row whose local endpoint
   is `127.0.0.1:21118` and whose remote endpoint is this socket's own local endpoint, that is, the
   server end of the connection just made (not any listener on the port, which could be another process
   by now);
3. find the listening row too (`127.0.0.1:21118`, state LISTEN) and require its PID to equal the
   connection row's PID: the process that accepted this connection is the one holding the port;
4. open that PID and **keep the process handle open for the whole check** (so the PID cannot be reused
   by another process meanwhile). Check that its token's account is `S-1-5-18` (LocalSystem), and that
   its image is the Pemma Support remote service. The image path alone is not enough: a standard user
   can run a copy of the program, and only the account separates it from the service. If the agent
   cannot open a LocalSystem process's token, it may read the account from
   `WTSEnumerateProcessesEx` (level 1, `pUserSid`) instead;
5. only then write the 36 bytes. If anything differs, close without sending the token.

The token is a one-time secret: a process that is not the service must never receive it.

On macOS the same check applies with the owning process's uid being 0 (but see *macOS* below: the
listener does not run there yet).

## The token frame (what a viewer sends first)

Exactly 36 bytes, written before any RustDesk message:

| Offset | Length | Content |
|---|---|---|
| 0 | 4 | the ASCII bytes `PMT1` (magic and version) |
| 4 | 32 | the session token: 32 opaque bytes |

`tokenSha256` in `session.json` is the SHA-256 of **those 32 bytes**, as 64 lowercase hex characters.
If Pemma keeps the token as text (hex or base64), the viewer decodes it to the 32 bytes before sending,
and Pemma hashes the same 32 bytes. Nothing else is read before the decision, so the viewer follows the
frame straight with RustDesk's first message.

A host that refuses closes the TCP connection and sends nothing: no error, no RustDesk message. A viewer
sees the connection close (or reset) and cannot tell why.

## `session.json`

Written by Pemma's updater service, read by this host. Location (contract: *pipe-protocol.md* 8.5):

| | Path |
|---|---|
| Windows | `%ProgramData%\PemmaSupportUpdate\remote\session.json` |
| macOS | `/Library/Application Support/Pemma Support/updater/remote/session.json` |

The directory is one function, `pemma_gate::session_dir`. Content:

```json
{ "sessionId": "rs_…", "tokenSha256": "<64 lowercase hex>", "expiresAt": "2026-12-20T09:20:00Z" }
```

A connection is admitted only when all of these hold; the file is read again for every connection:

- the file exists as a plain file (a link, a directory, a FIFO or a file over 4 KiB is refused), is
  valid JSON with a non-empty `sessionId`, a `tokenSha256` of exactly 64 characters of `0-9a-f`, and
  an RFC 3339 `expiresAt`;
- **who made it**: the open file, and the folder it is in, are owned by a trusted account, or the file
  is not believed. Windows: the owner (read with `GetSecurityInfo` on the open handle) is SYSTEM
  (`S-1-5-18`) or Administrators (`S-1-5-32-544`), and the folder is a plain folder, not a link.
  Unix: `uid == 0`, and neither the file nor the folder is writable by group or others.
  Windows also reads the DACL of the open file and of the folder, and refuses a missing (NULL) DACL,
  an entry type it does not know, and any allow entry that applies to the object itself (not
  inherit-only) and gives an account other than SYSTEM or Administrators any of: add file, add
  subdirectory, delete child, delete, change permissions, take ownership, generic write or all (for the
  file, also write data, append, write attributes, write extended attributes). Any error reading
  these refuses. The file must have exactly one link (a hard link puts the same file under a name in
  a folder someone else controls). The same folder rule applies to `{updater}` (`PemmaSupportUpdate`)
  above `remote`, so a pre-created `{updater}` cannot swap `remote`; each is opened by handle without
  following a link, and a junction or symlink is refused.
  The updater must therefore create `{updater}`, `remote` and the file as SYSTEM, with protected
  permissions (inheritance removed; SYSTEM and Administrators full control, others at most read). A
  folder that inherits `%ProgramData%`'s permissions lets standard users create files in it and is
  refused;
- the frame's SHA-256 equals `tokenSha256` (compared in constant time);
- the time now is before `expiresAt`;
- `expiresAt` is at most 10 minutes after the file was **written**, taken as the file's last-modified
  time (the file has no issued-at field), **and** at most 10 minutes after now. A last-modified time more
  than 5 seconds in the future is refused. The updater must write the file fresh for each session
  (create or replace it; do not copy an older file with its time kept);
- the host can delete the file. It does so as it admits the connection, before RustDesk's handshake, so
  one token opens one session. If it cannot delete, it refuses.

A wrong token, an expired or too-long session, a missing or malformed file all leave the file as it is
(the updater owns it; a wrong guess must not cancel the real session). A peer that does not deliver the
whole frame within 5 seconds is dropped, and each connection is checked in its own task, so a silent
peer does not hold up the next one. Up to 2048 connections wait at the gate at once; when that many
are waiting, the oldest is dropped to take the newest, so a loop of silent local connections never
keeps the real viewer out.

Each TCP connection needs its own token. File transfer, terminal windows and a reconnect after a drop
open separate TCP connections (RustDesk gives each its own), so a viewer that opens them needs a
session file, and so a token, for each one; Pemma writes a fresh `session.json` for each.

The connection is plaintext on loopback, and the agent, which carries it, can read and inject into it.
That is by design: the agent's tunnel is what protects the session once it leaves the PC.

## What an admitted session can do

The token is the whole authorisation: no ID, password, accept prompt on the PC, 2FA, trusted-device list
or IP allow-list. The session has what RustDesk gives a fully authorised controller of an installed
service: screen, keyboard and mouse (including the secure desktop and UAC prompts, as the installed
service allows), clipboard, file transfer, terminal, and the controller's tools on a service (restart
the PC, block local input, privacy mode, session recording).

Off, and not switchable by the peer, by the host's options or by the connection window: port forwarding
and tunnels, camera, remote printer, audio (the host's sound, and voice call), whiteboard ("show my
cursor"). "Switch sides" (which would make this PC dial a peer-named address) is refused. There is no
plugin framework in this build. A peer's avatar is shown only if it is an inline `data:image/` value; a
URL is dropped, so the connection window never fetches one.

## Known behaviour

- File transfer lets the controller name any path, including a UNC path (`\\server\share`). The host
  then opens it as the machine account, which makes a Windows PC open an SMB connection to that
  server. This is a controller action (the controller can do anything on the PC), and it is not
  changed here.
- Terminal and screen control can likewise make the PC connect anywhere; "no network" means the host
  program makes no connection of its own, not that a controller's commands are confined.

## Next slice

These are agreed and not part of this change:

- The gate and the listener move into the long-lived service (LocalSystem on Windows, root on macOS),
  and an admitted connection is handed only to the session process that the service itself launched
  (`WSADuplicateSocket` on Windows, `SCM_RIGHTS` on macOS). The listener is then never released across
  `--server` relaunches, and the macOS host can delete the root-owned `session.json`. The exclusive
  bind stays.
- Until then, connections still open after a `--server` relaunch can keep the exclusive bind from
  succeeding for several minutes (they linger in TIME_WAIT-like states), delaying the new host's
  listener; the retry loop keeps trying every second.
- Check who owns the connection-manager pipe (`\\.\pipe\RustDesk\query_cm`) before using it, so
  another local account cannot squat it and act as the session's connection manager.

## macOS

The macOS service is a root LaunchDaemon, but the `--server` process that captures the screen runs as
the console user in a LaunchAgent. The listener in that process is not root, so it neither binds (see
*The listener*) nor could it delete a root-owned `session.json`. The macOS host therefore does not
accept sessions yet. The arrangement that works on both platforms is the one described above: the root
service owns the listener and the gate and hands each admitted connection to the session process
(`SCM_RIGHTS` over the existing root-service socket on macOS, `WSADuplicateSocket` on Windows). That is
a separate change.

## No network

The host makes no connection of its own. Removed from the source: the rendezvous mediator (ID server
registration, hole punching, relay, LAN listener), LAN discovery and Wake-on-LAN, the heartbeat to the
API server, the account and OpenID sign-in, recording upload, the update downloader and updater. Kept in
the source because FFI signatures or platform code still refer to them, and shut by a check of
`pemma::NO_OUTSIDE_NETWORK` that returns an error first: the HTTP functions of `src/common.rs`
(`post_request_`, `get_http_response_async`, `tcp_proxy_request`, `do_check_software_update`), the NAT and
IPv6/STUN tests, the audit posts, the Telegram 2FA message, and every Dart HTTP call (`HttpService`).

## Cut points in upstream files

`src/rendezvous_mediator.rs` (rewritten to a stub that starts `pemma::run`), `src/updater.rs` and
`src/hbbs_http/sync.rs` (stubs), `src/server.rs` (inbound punch and relay functions and the printer
service removed), `src/server/connection.rs` (permissions, allow-lists, the login branch, voice call,
whiteboard, audit), `src/common.rs`, `src/auth_2fa.rs`, `src/ui.rs`, `src/ui_interface.rs`,
`src/flutter_ffi.rs`, `src/core_main.rs`, `src/lib.rs`, `flutter/lib/utils/http_service.dart`. Search for
`pemma::` and `Pemma Support` to find each.

## Build and CI

`.github/workflows/pemma.yml` runs the Rust tests on Linux and builds the host for Windows x64,
Windows ARM64 and macOS (Apple silicon), unsigned, uploading the build as workflow artifacts. It signs
and publishes nothing. Linux, Android, iOS and web are not built.
