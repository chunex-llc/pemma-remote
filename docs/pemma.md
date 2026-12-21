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

The **long-lived privileged service** owns the one listener and the token gate: the Windows service
process (LocalSystem), or the root LaunchDaemon on macOS. It binds the port when it starts, **before**
it makes the handoff endpoint, and does not release it for as long as it runs. On Windows the socket is
bound with `SO_EXCLUSIVEADDRUSE`, so no other process can bind the port while the service holds it. The
per-session host (`--server`) does not listen at all, so relaunching it when the console session changes
never frees the port. A `--server` that a user started by hand has no listener to offer and, because the
service did not launch it, is never given a connection.

If the handoff endpoint cannot be made (another process took the pipe name or the socket path), the
service keeps the port and keeps retrying the endpoint; admitted connections are dropped meanwhile, so a
squatted name costs sessions but never frees the port.

**This closes the gap only while the service runs.** Across a service restart (an update, a crash, a stop
and start) the port is free for a moment, and a standard user looping a bind of `127.0.0.1:21118` can win
it; the new service's exclusive bind then retries for as long as that user holds it. So the agent's check
of who is listening, below, is a **required** defence, not an extra one.

### How an admitted connection reaches the host

The service checks the token and deletes `session.json` itself, then passes **that one socket** to the
host process it launched for the current session. The host continues exactly as it would for a
connection it had accepted itself.

- The target is the process id the service holds from launching the host (Windows: the process handle
  `CreateProcessAsUser` returned, which the service keeps open so the id cannot be reused; macOS: the
  child it started). It is never chosen by a name, a path, or anything a peer sends.
- The host connects to the service's endpoint (Windows: the named pipe `\\.\pipe\PemmaSupport-host`,
  created first-instance with a DACL for SYSTEM only; macOS: the Unix socket
  `/var/run/pemma-support-host.sock`). The service asks the operating system who connected
  (`GetNamedPipeClientProcessId`, `SO_PEERCRED`/`LOCAL_PEERPID`) and uses only a connection from the
  process it launched. Anyone else's connection is dropped and logged, and receives nothing.
- Windows passes the socket with `WSADuplicateSocket` *for that process id*, so no other process could
  import it even if the information leaked, and keeps its own socket until the host has said it took
  it. macOS passes the descriptor in `SCM_RIGHTS` on the connected Unix socket.
- The host, in turn, checks who serves the endpoint before it uses it: on Windows the pipe's server is
  LocalSystem and runs this program's image; on macOS the socket is served by uid 0.
- If no host is connected (a relaunch is in progress) the admitted connection is held for up to 5
  seconds for the new one, then closed without a word. A link belongs to the host it was made with: when
  the service launches another host, the old link is no longer used.
- On macOS the launcher runs the host through `launchctl asuser`, so a direct child of the launched
  process is accepted as the host too.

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

Because a service restart leaves the port free for a moment, this check is what keeps a token away from
a process that took it then: **the agent must make it on every connection, every time**. On macOS the
owning process's uid must be 0.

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
  Unix: `uid == 0`, and neither the file, `remote` nor `{updater}` is writable by group or others.
  Windows also reads the DACL of the open file and of the folder, and refuses a missing (NULL) DACL,
  an entry type it does not know, and any allow entry that applies to the object itself (not
  inherit-only) and gives an account other than SYSTEM or Administrators any of: add file, add
  subdirectory, delete child, write attributes, write extended attributes, delete, change permissions,
  take ownership, generic write or all (for the file, write data and append are the same bits). Any error reading
  these refuses. The file must have exactly one link (a hard link puts the same file under a name in
  a folder someone else controls). The same folder rule applies to `{updater}` (`PemmaSupportUpdate`)
  above `remote`, so a pre-created `{updater}` cannot swap `remote`. `{updater}` and `remote` are opened
  by handle without following a link (a junction or symlink is refused) and **held open without delete
  sharing from before the file is opened until it has been deleted**, so neither can be renamed away in
  between, and the folder checks are made on those same handles.
  The updater must therefore create `{updater}`, `remote` and the file as SYSTEM, with protected
  permissions (inheritance removed; SYSTEM and Administrators full control). **Standard users should
  have no access to `remote` and to the file at all, read included**: the file holds a token hash and the
  session's expiry, and read access is not needed. The gate does not need Users to be able to read it,
  and it refuses write rights only. A
  folder that inherits `%ProgramData%`'s permissions lets standard users create files in it and is
  refused. **If `{updater}` or `remote` already exists and the updater does not own it, the updater must
  rename it away and create a fresh one; it must never take ownership of it, or change its permissions,
  in place** (a user who pre-created it may hold handles or hard links into it). While the gate reads a
  session it holds `{updater}` and `remote` open without delete sharing, so an updater that replaces the
  file or renames a folder in that instant gets a sharing violation: **it must retry** (a few times over
  a second) rather than treat it as a failure;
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

## Remaining work

- **Windows and macOS have never run this on a real machine.** The handoff and the pipe and DACL checks
  are compiled, and tested where a CI runner can, but a real service-launches-host-hands-a-socket
  session on a Windows or macOS PC has not been seen.
- macOS: the daemon launches the host itself with `launchctl asuser <uid> <program> --server` and
  hands sessions only to that process (or its direct child). A host started any other way, including by
  a LaunchAgent, is refused at the handoff socket and never receives a session, so the installer should
  not install a LaunchAgent that starts `--server`: it would be a second, idle host. Two things must be
  **confirmed on a real Mac** (`ps -o pid,ppid,uid,command -ax | grep -- --server`):
  - `launchctl asuser` runs the command with the *caller's* uid, so the host is expected to run as
    **root** (uid 0) inside the user's session, as it did when RustDesk used this call. Whether such a
    host gets the screen-recording and accessibility permissions it needs is for the installer slice to
    settle.
  - Whether `launchctl` **execs** the command (the host has the pid the daemon holds) or **forks** it
    and stays as the parent (the host is a direct child, and is accepted as such). If instead `launchctl`
    starts the host and **exits**, the host is re-parented to `launchd`, the daemon sees its child gone
    and relaunches in a loop, and no host is ever accepted. The launcher would then have to change to
    something that stays the host's parent or reports its pid, for example a small root helper that
    joins the user's session and executes `--server`.
- Connections that are still open when the service restarts can keep the exclusive bind from succeeding
  for several minutes (they linger in TIME_WAIT-like states) and so delay the new service's listener; the
  retry loop keeps trying every second.

## The connection manager's pipe

Before the host uses the connection manager's pipe (`\\.\pipe\Pemma Support\query_cm`) it asks who serves it
(`GetNamedPipeServerProcessId`): the process must run as SYSTEM or as the user logged on to the session
the **host process itself runs in** (a token SID comparison against that session's user), and must be
this program's image. A pipe served by any other account or program is treated as no connection manager
at all: nothing is sent to it and nothing it says is read. On macOS the connection manager's socket must
be served by uid 0 or the console user (`getpeereid`) before it is used.

## What a salon sees

Everything a salon sees says **Pemma Support**: the product name is set once, in `pemma::brand`
(RustDesk's "custom client" name, applied wherever the program starts), so window titles, the tray,
notifications, the service name, and the folders the program chooses (its config and log folders are
named `Pemma Support`) all use it. Windows file properties say ProductName "Pemma Support", CompanyName
"Chunex LLC"; the macOS bundle is `Pemma Support.app`, identifier `com.pemma.support.remote`. The icons
are the Pemma app icon (`res/pemma/make-icons.py` makes every size from `res/pemma/icon-only.png`). The
internal names (crates, modules, IPC names other than the connection manager's, protocol strings) are
unchanged, to keep the diff against upstream small. The connection manager's pipe name follows the
product name, `\\.\pipe\Pemma Support\query_cm`.

- **The small window.** Opening the program, from the Start menu or the tray, shows one small window:
  "Pemma Support", one sentence saying Pemma staff can connect to help when the salon asks, the version
  and an About link. It starts no service, takes no connection and has no settings, ID, password,
  address book, account or server configuration, and no field to connect to another desktop.
- **The tray.** The tray icon's menu has "Open Pemma Support" and "About". There is no way to stop the
  service from it. **About is a window of its own** (the program started again with `--about`, titled
  "Pemma Support - About"), so it opens whether or not the small window is already open: on Windows the
  program's start-up looks for a window of that title and, if it finds one, only brings it to the front
  (`flutter/windows/runner/main.cpp`); on macOS the tray does not start a second one while one is open.
- **The banner.** While a session is open, an always-on-top banner on the PC's desktop says "Pemma
  Support is connected" with the elapsed time and a **Disconnect** button that ends the session (a salon
  can always stop being watched). It has nothing else: no name, no permissions, no chat. It is the host's
  connection window, so it appears when the first connection of a session is authorised and goes when the
  last one ends. No setting hides it. What holds, per platform:
  - **Both.** The window's close and minimise are ignored. **Every second** a timer shows it again if it
    was hidden, restores it if it was minimised, puts it back at the top of the screen if it is no longer
    mostly on any screen (dragged away, or a monitor unplugged), and asserts "always on top". **The host
    ends the session when the banner goes away:** if the banner cannot be started, or its end of the
    connection closes for any reason (the process was ended, crashed, or closed the connection cleanly),
    the host sends itself a connection-manager error and closes the session (`CmErr` then `on_close`,
    `src/server/connection.rs`). A clean close ends the session too: the read of the pipe fails with
    "reset by the peer", which is an error.
  - **Windows.** Two cases leave the session running with no banner: at the login screen (there is no
    user desktop to show it on), and when the failure is that `explorer.exe` is not running. **Not
    prevented:** a process running as the session user can move the banner to another virtual desktop (it
    stays up and the host sees nothing wrong, but the person looking at the first desktop does not see
    it), cover it with another always-on-top window for the part of a second between two ticks, or end it
    (which ends the session).
  - **macOS.** Since this slice the host ends the session when the banner goes away on macOS too (it did
    not before: the error was sent on Windows only). The banner is a process with no Dock icon and no menu
    bar (`NSApplication` activation policy "accessory"), and the menu items Quit, Hide and Hide Others
    are removed from it, so ⌘Q and ⌘H do nothing (`flutter/macos/Runner/AppDelegate.swift`). Force Quit,
    Activity Monitor or `kill` end the process, and so the session. **Not prevented:** moving the banner
    to another Space. The exceptions above are Windows-only: macOS has no login-screen case and no
    `explorer.exe`. None of this has been seen on a real Mac.
- **About.** "Pemma Support remote screen", the version, "Based on RustDesk, Copyright © 2026 Purslane
  Tech Pte. Ltd. Licensed under the GNU Affero General Public License v3.0." (upstream's own copyright
  line), a link to the source (`https://github.com/chunex-llc/pemma-remote`) and to the licence text
  (`LICENCE` in the repository). `LICENCE` and upstream's notices are unchanged.

Screenshots of the three views are in `docs/screens/` (`small-window.png`, `about.png`, `banner.png`).
They are the Flutter widgets rendered to PNG by `flutter test test/pemma_screens_test.dart
--update-goldens` (on Linux, with the Material fonts), at the size of their windows, **without the
operating system's window frame**: they show the content, not a screenshot of the running program.

## One file per platform

The release is one self-contained program per OS and CPU: the updater allows at most 16 files per
release and checks a signature on each, so there are no loose DLLs or asset folders.

- **Windows (x64 and ARM64): `pemma-support-remote.exe`.** A small packer (`libs/portable`) with the
  whole Flutter application compressed inside. `pemma-support-remote.exe --version` prints
  `MAJOR.MINOR.PATCH` (the version in the root `Cargo.toml`) and exits without unpacking or showing
  anything.
  - **A user running it** gets the small window, whoever they are: an elevated run with no arguments,
    or one under a name that used to switch quick support on (`-qs-`), is the same small window and
    nothing else. It unpacks into the user's own `%LOCALAPPDATA%\pemma-support-remote` and starts nothing
    privileged.
  - **Privileged runs** (the LocalSystem service, and the two install commands below) unpack **only** into
    `%ProgramData%\PemmaSupportRemote\<version>-<build>`, created with a protected DACL (SYSTEM and
    Administrators full control, everyone else read and run, nothing inherited, owned by Administrators or
    SYSTEM). A folder that is already there is checked, never adopted: if it (or the
    `PemmaSupportRemote` folder above it) is not one only SYSTEM and Administrators own and can change
    (a user made it first, say, or it is a link), it is **moved aside** to
    `PemmaSupportRemote.refused-<time>-<pid>` next to it, nothing is run from it, a fresh protected folder
    is made, and `--uninstall-service` removes the moved folders too. After unpacking, **every file** in it
    is checked with the same owner and DACL rule as `session.json`'s folders (owner SYSTEM or
    Administrators, no other account may write, one link). Anything that fails is refused and nothing
    runs from there. Every path in the package is checked to stay inside the folder it is unpacked into.
    The unpacked program (`--service`, `--server`) checks the folder it runs from again on every start
    and exits if it fails. **That check runs after the program's first libraries have loaded**, so the
    folder's protection at unpack time is the real protection, and the file itself must be run from
    a folder only administrators can write (the updater stages it in its own protected folder; a copy in
    Downloads that an administrator runs by hand is the administrator's choice). Before anything else
    loads, the file and the unpacked program restrict where libraries are loaded from to the system
    folder and their own folder (`SetDllDirectory("")`, `SetDefaultDllDirectories`); what the loader
    brings in before that, from the file's own folder, is not covered by this.
  - **The commands.** The single file acts on `--version`, `--install-service`, `--uninstall-service`
    and the program's own `--tray`, `--about`, `--cm`, `--service`, `--server` and the helpers the host
    starts. Anything else (`--install`, `--update`, `--elevate`, `--quick_support`, `--portable-service`,
    `--connect`, ...) is refused, with exit code 1, before anything is unpacked, and again by the
    program inside (`libs/pemma-gate/src/commands.rs`). A process running as SYSTEM never starts a
    window.
- **macOS (Apple silicon): `pemma-support-remote-macos-arm64.zip`**, the `Pemma Support.app` bundle
  (`ditto`, which keeps its links).

### The command lines an installer uses (Windows, run elevated)

| Purpose | Command |
|---|---|
| Install and start the service | `pemma-support-remote.exe --install-service` |
| Stop and remove it | `pemma-support-remote.exe --uninstall-service` |
| Version | `pemma-support-remote.exe --version` |

Both commands **refuse, before touching the disk, unless the process is elevated** (an administrator's
full token, or SYSTEM): they print that they need an elevated prompt and exit with **5** (access
denied), so an installer can tell that from a failure (1).

`--install-service` unpacks into `%ProgramData%\PemmaSupportRemote\<version>-<build>\` (see above for
a folder that is there already), then creates the service **`Pemma Support`** (display name "Pemma
Support") with `sc.exe`, called by its full path in the system folder (as `taskkill` is): `binPath=
"\"%ProgramData%\PemmaSupportRemote\<version>-<build>\pemma-support-remote.exe\" --service" start= auto
obj= LocalSystem`, restart on failure after 5 s, and starts it. If the service already exists it is
stopped, pointed at the new folder and started; the folders of other builds are removed.
`--uninstall-service` stops the service, deletes it, **ends every process still running a program from
the unpack folder** (the tray, the banner, the host of a session), and deletes
`%ProgramData%\PemmaSupportRemote` (and any folder moved aside), so it also works right after a session.
Both exit 1 with a message on failure (5 if not elevated). (An installer that runs these as one step among its own is the
next slice; this one writes none.)

Where files end up: the unpacked application in `%ProgramData%\PemmaSupportRemote\<version>-<build>\`;
state and logs under the SYSTEM profile's `Pemma Support` folder; `session.json` in
`%ProgramData%\PemmaSupportUpdate\remote\` (the updater's, not this program's).

## Nothing elevates itself

The only privileged process is the installed service, started by the service manager (Windows) or launchd
(macOS) from the protected folder, and what it starts. No other code path elevates, runs as SYSTEM or
another account, or starts a server. `pemma::SELF_ELEVATION_ALLOWED` is `false`, and every place that
would elevate asks it first and is refused. What was removed or shut, and where:

- **Quick support** (upstream starts a SYSTEM copy of the program, with a SYSTEM Flutter window, when an
  administrator runs the file with no arguments, or the file's name contains `-qs-`, or the option
  `pre-elevate-service` is `Y`): the code that decided that is gone from `src/core_main.rs`, the packer no
  longer passes `--quick_support`, and the option and the name do nothing.
- **`--portable-service`, `--elevate`, `--run-as-system`, `--quick_support`**, and the portable service
  itself (`start_portable_service` in `src/server/portable_service.rs`, also reachable from a viewer's
  elevation request and from the connection window): refused.
- **UAC prompts and run-as-SYSTEM relaunches** (`run_uac`, `elevate`, `run_as_system`,
  `elevate_or_run_as_system` in `src/platform/windows.rs`), **the elevated installer handoff**
  (`launch_elevated`, which every install, update and uninstall batch goes through), upstream's
  `--service-control` command in the runner (`flutter/windows/runner/main.cpp`).
- **On macOS** every `osascript ... with administrator privileges` (installing the daemon, updating,
  uninstalling, `elevate`).
- **Upstream's installer, updater and tools** (`--install`, `--silent-install`, `--update`, `--uninstall`,
  `--install-idd`, `--install-remote-printer`, `--config`, `--option`, `--password`, `--assign`, ...) and
  **viewer windows from a command line** (`--connect`, `--file-transfer`, `--terminal`, ..., and the
  Flutter `multi_window` argument): refused by `commands.rs`, which both programs ask first.

**Privacy mode** (a controller's tool on a service) needs a copy of `RuntimeBroker.exe` named
`RuntimeBroker_pemma.exe` next to the program. Upstream made that copy with a batch file run elevated,
which this program does not do, and which its own check of the application name refused once the name had
a space in it ("Pemma Support"), so the copy was never made. The copy is now made directly: by the
privileged unpack (before the files are checked), and, if it is missing or differs, by the host, which
runs as SYSTEM from the protected folder, with the system's own `taskkill` and `fs::copy`. The CI service
run checks the copy is there. Privacy mode itself (the window broker and the injection) has not been run
on a real PC.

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
`src/flutter_ffi.rs`, `src/core_main.rs`, `src/lib.rs`, `flutter/lib/utils/http_service.dart`. The
service role is wired in at `run_service` and `launch_server` in `src/platform/windows.rs`, at
`start_os_service` in `src/platform/macos.rs`, and the connection manager's pipe check at `connect` in
`src/ipc.rs` (`ipc/windows.rs`, `platform/windows.rs`). Search for
`pemma::` and `Pemma Support` to find each.

## Build and CI

`.github/workflows/pemma.yml` runs the Rust tests on Linux and builds, unsigned, one file per platform
as workflow artifacts: `pemma-support-remote-windows-x64` and `pemma-support-remote-windows-arm64`
(each holds `pemma-support-remote.exe`) and `pemma-support-remote-macos-arm64`
(`pemma-support-remote-macos-arm64.zip`). On each Windows runner it also checks the file (`--version`,
file properties, nothing unpacked), that upstream's commands are refused, that an elevated run with no
arguments (and under the `-qs-` name) starts nothing as SYSTEM, that the install commands refuse when not
elevated (if the runner can drop its elevation, and says so if it cannot), that a folder a user made is
moved aside, and then installs it as the LocalSystem service, checks every folder and file for any write
access by Everyone, Authenticated Users, INTERACTIVE or Users, checks the service listens on
`127.0.0.1:21118` from the protected folder, starts processes from the folder and removes everything while
they run. It signs and publishes nothing. Linux, Android, iOS and web are not built.
