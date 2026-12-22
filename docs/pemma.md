# Pemma Support: the host in this fork

This repository is RustDesk 1.5.5 (AGPL-3.0) changed into the controlled side of Pemma Support, the
remote screen Pemma's staff use to help a salon on the salon's PC. RustDesk's copyright and licence are
unchanged ([LICENCE](../LICENCE)). Pemma's own code is in `libs/pemma-gate` (the grant gate and the
listener) and `src/pemma.rs` (policy inside RustDesk); the other changes are small cut points listed at
the end.

There is no RustDesk server, ID, password, relay or account here. A session works like this:

1. Pemma's agent on the PC holds an outbound tunnel to Pemma. Staff click "Remote in"; Pemma's server
   opens a stream through the tunnel to `127.0.0.1:21118` on that PC and gives the staff member's viewer
   the other end. Nothing is written on the PC.
2. As the service accepts that connection it sends a **challenge**: 36 bytes, `PMC1` and 32 fresh random
   bytes, new for every connection. Pemma's server reads it from the stream and answers with a **grant**: 69 bytes
   holding an Ed25519 signature of that challenge, made with a key only Pemma holds.
3. If the grant verifies against a public key built into this program, the service lets the connection
   in and RustDesk's own handshake takes over on the same connection. Otherwise it closes the
   connection and says nothing more. Nothing of RustDesk's protocol is spoken before a grant verifies.

The wire format is section 8.5 of Pemma's pipe protocol; this document says what this program does with
it.

## The listener

The host listens on `127.0.0.1:21118` and on nothing else that accepts remote control. It binds no
other network address and makes no outbound connection (see *No network* below).

The **long-lived privileged service** owns the one listener and the grant gate: the Windows service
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

The service sends the challenge and verifies the grant itself, then passes **that one socket** to the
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

Before it carries the stream (pipe protocol 8.5), the agent that connects to `127.0.0.1:21118` verifies
that the process serving that connection is the Pemma Support remote service running as LocalSystem:

1. connect, and **do not send anything**;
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
5. only then carry the stream. If anything differs, close the connection and answer `502` `refused`.

A grant is not a secret and opens nothing but the connection whose challenge it signs. What the check
guards against is another program on the port: a standard user's program can listen on it while the
service is not (across a service restart the port is free for a moment, see above) and show Pemma's
staff a screen that is not the PC's. So **the agent must make the check on every connection, every
time.** On macOS the owning process's uid must be 0.

## The challenge and the grant

The service speaks first, and says only this. As it accepts a connection it sends the **challenge**,
exactly 36 bytes:

| Offset | Length | Content |
|---|---|---|
| 0 | 4 | the ASCII bytes `PMC1` (magic and version) |
| 4 | 32 | 32 bytes from the operating system's secure random source (`getrandom`), new for this connection |

The connection is let in only by a **grant**, which the service reads as exactly 69 bytes, all of them
within **10 seconds** of accepting the connection:

| Offset | Length | Content |
|---|---|---|
| 0 | 4 | the ASCII bytes `PMG1` (magic and version) |
| 4 | 1 | the number of the key that signed |
| 5 | 64 | an Ed25519 signature of the 54 bytes below |

The signed bytes are the ASCII text `pemma-remote-grant-v1` (21 bytes), one zero byte, and the 32 random
bytes of the challenge. Nothing else is read before the decision, so the other end follows the grant
straight with RustDesk's first message (in a session, that end is Pemma's server and the bytes are the
viewer's; the viewer never sees the challenge or the grant).

The service verifies the signature against the public key built into it for that number, with libsodium's
`crypto_sign_verify_detached` (through `sodiumoxide`, which RustDesk's own crates already link), which
refuses a non-canonical signature and a small-order point, so the check is strict. The keys:

| Number | Public key (32 bytes, base64) | Where it exists |
|---|---|---|
| `1` | `zW43Z3Axd5hyj4WFphNMYlBKoqU8yBu/KCWD+2GV+Bg=` | every build. The private half is in Google Cloud KMS and cannot be exported. |
| `255` | the public half of a fixed test key | **only a build with `pemma-gate`'s `dev-key` feature**, which the host's `pemma-dev-service` feature turns on and no shipped build does. The private half is a test fixture, public on purpose (seed `[0x55; 32]`, in the tests and in the stand-in for Pemma's server), and signs nothing real. A test proves a build without the feature has no key 255 (nor any key but `1`). |

A new key number is added in a release before Pemma signs anything with it, so a key can be replaced.

**A known answer for key 1.** Google Cloud KMS (`grant-1`, the real key) signed the 54 bytes
`pemma-remote-grant-v1`, a zero byte and the 32 bytes `00 01 02 … 1f`; the signature, in hex, is
`275fbbc438f1aaa2d85d137257733d7658db28e96b72016819276bae6d08fcb4a43e74c0ce4f4f1fe6216b83ae6101bb1341012bc480831ce452e0eafcdef907`.
A test in every build checks that the built-in key 1 accepts it for that challenge and refuses it for the
challenge with one byte changed. It is not a secret and opens nothing, because the service never sends
that challenge (each one is random).

**What refuses a connection.** A grant that is short (the connection closes or goes silent: the peer
has the 10 seconds to finish it), late, begins with anything but `PMG1`, names a key number the program
does not have, or whose signature does not verify for *this connection's* challenge under *that* key
number. The service then closes the TCP connection and sends nothing more: no error, no RustDesk
message. A viewer sees the connection close (or reset) and cannot tell why. A refusal is only logged.

**One challenge, one answer.** The service keeps no list of challenges and no clock: each connection's
challenge exists only in the task serving it. A signature opens the one connection whose challenge it
signs, and no other (not a second connection on this PC, not another PC, not later), because the other
challenges are different random bytes. No file, queue or setting is read, so there is nothing for the
updater, the agent or a user of the PC to write, and a grant needs no agreement between them.

**Any number of connections can be pending at once, and each is checked in its own task, so a
silent peer holds up nobody.** Each connection needs its own grant. File transfer, terminal windows and
a reconnect after a drop open separate TCP connections (RustDesk gives each its own), so each has its
own challenge and Pemma's server signs each one; they need not wait for each other. Up to 2048
connections wait at the gate at once; when that many are waiting, the oldest is dropped to take the
newest, so a loop of silent local connections never keeps the real viewer out.

**No file on the PC.** Nothing here reads `session.json` or `{updater}\remote\` (the folder setup creates
for the updater): not their content, not their owner or permissions, and nothing deletes anything. The
owner and permission checks that remain are the ones for the install folder and its files (below), and
the handoff endpoints' checks of who connects.

The connection is plaintext on loopback, and the agent, which carries it, can read and inject into it.
That is by design: the agent's tunnel is what protects the session once it leaves the PC.

## What an admitted session can do

The grant is the whole authorisation: no ID, password, accept prompt on the PC, 2FA, trusted-device list
or IP allow-list. The session has what RustDesk gives a fully authorised controller of an installed
service: screen, keyboard and mouse (including the secure desktop and UAC prompts, as the installed
service allows), clipboard, file transfer, terminal, and the controller's tools on a service (restart
the PC, session recording).

Off, and not switchable by the peer, by the host's options or by the connection window: **privacy mode
and block input** (the salon must always be able to see the banner and press Disconnect, and neither is
part of what the tool is for: the host's permission table says no, a message asking for either is dropped
(`remote_message_allowed`), the connection window cannot switch them on, the host does not advertise
privacy mode so a viewer shows no control for it, and `privacy_mode::turn_on_privacy` and the broker's
`start` refuse as the last door), port forwarding and tunnels, camera, remote printer, audio (the host's sound, and voice call), whiteboard ("show my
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
    mostly on any screen (dragged away, or a monitor unplugged), and asserts "always on top".
  - **The host ends the session when the banner goes away.** If the banner cannot be started, its end of
    the connection closes for any reason (the process was ended or crashed, or closed it cleanly: the
    read fails with "reset by the peer"), it stops answering, or it takes too long to start, the host
    sends itself a connection-manager error and closes the session (`CmErr` then `on_close`,
    `src/server/connection.rs`).
  - **The banner has 5 seconds to start.** From the moment a session is authorised (at the login screen,
    from the moment someone logs in) the host starts the banner and waits for it to connect; if it has not
    within **5 seconds** the session ends. (Before this change it waited up to about 26 seconds, ten
    start attempts a second apart and then twenty polls.) That includes starting the Flutter program, so
    on a PC that is slow to start programs (an antivirus scanning the files for the first time) a session
    can end for nothing; the number is Pemma's to change (`BANNER_START_SECS`).
  - **The banner sends a heartbeat every second** while its window is running: the window tells its
    process once a second that it is alive (`pemma_banner_beat`), and the process sends the host a beat
    (`Data::PemmaBeat`) only while the window has done so within the last 3 seconds. If the host hears
    nothing for **5 seconds** the session ends. A suspended banner process stops beating at once (all its
    threads stop) and a hung window stops it within 3 seconds, so the session ends within about 5
    seconds of a suspension and within about 8 of a hang.
  - **A sign-out and sign-in during a session** (Windows, and macOS if the login window shows): when the
    banner goes away and the PC is at the login screen, the host does not end the session; it waits for a
    login, starts the banner again for that connection, and tells it who is connected. The 5-second start
    deadline runs again from the login.
  - **Where it still continues with no banner (Windows).** When the banner cannot start because
    `explorer.exe` is not running (the host cannot find a desktop to put it on): the start attempt stops
    at once, with that error, and the session continues. This is the one exception left. It is not a
    case of a user hiding the banner: a PC with no `explorer.exe` has no desktop shell. (The login screen
    is no longer an exception: see above.)
  - **Windows.** *Intended; not verified on a real PC.* The banner vouches for itself (the heartbeat
    above) only while it is where the person at the PC is looking: each second its process checks that
    the input desktop is not another desktop (`OpenInputDesktop`; a desktop it cannot open is the
    secure desktop of a UAC prompt, the lock screen or Ctrl+Alt+Del, which a user's process cannot reach,
    and counts as fine, as do the logon, screen-saver and disconnect desktops) and that a visible window
    of its own is on the current virtual desktop (`IVirtualDesktopManager`, asked with COM made ready
    for the call, failing open and logged once if COM or the service cannot answer). **A session ends
    when:** the input desktop is a desktop the banner could open, is not the one its window is on, and is
    not one of those system desktops (somebody made and switched to another desktop); or no visible
    window of the banner's process is on the current virtual desktop (somebody moved it, or switched
    to another virtual desktop). It is **not** ended by a UAC prompt, the lock screen or the screen
    saver, or when COM or the virtual-desktop service gives no answer. CI cannot show any of this;
    it compiles. **The host speaks to a banner only if it started it:** it holds the handle of the banner
    process it launched, and the pipe's server must be that process by its id; it starts another banner
    **only when the one it holds has exited** (two connections close together, or a slow start, connect
    to the one that is running and never start a second). A banner it did not start (left from before
    the host was restarted, or somebody else's) is ended, but only after the process is opened and its
    id is confirmed to be a process running this program's image, so an id the system has given to
    something else is never ended.
  - **macOS.** The banner is a process with no Dock icon and no menu bar (`NSApplication` activation
    policy "accessory"), the menu items Quit, Hide and Hide Others are removed from it, so ⌘Q and ⌘H do
    nothing (`flutter/macos/Runner/AppDelegate.swift`), and its windows join **every Space** and are
    stationary (`canJoinAllSpaces`, `stationary`), so switching Spaces does not leave it behind. Force
    Quit, Activity Monitor or `kill` end the process, and so the session. There is no supported way to
    ask, from the banner's own process, whether a window is out of the user's sight beyond that, so the
    heartbeat does not check it; and the host does not check which process serves the banner's socket
    beyond its user, because the banner is started through `launchctl` and the host does not hold its
    process. None of this has been seen on a real Mac.
  - **What this does not do: the banner does not hold against an admitted viewer who sets out to hide
    it.** Whoever is admitted controls the salon PC's keyboard and mouse as its user (and, through the
    terminal, can run programs as that user). A new virtual desktop made and switched to by keystroke
    makes the banner stop beating, so the session **ends** (the check above doing its work). But a
    banner process **started by the viewer on another desktop** through the terminal (a copy of the
    program run with `--cm`) is a process the host did not start: on Windows the host does not accept it
    (and ends it); on macOS it would not be told apart. Beyond that, a viewer can cover the banner with
    another always-on-top window for the part of a second between two ticks, or end the process (which
    ends the session). The banner is a commitment to the salon that a normal session is visible,
    enforced by the host ending the session when it cannot be; it is not a defence against a viewer
    set on deceiving the person at the PC.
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
    is checked by owner and DACL (owner SYSTEM or Administrators, no other account may write, one link). Anything that fails is refused and nothing
    runs from there. Every path in the package is checked to stay inside the folder it is unpacked into.
    The unpacked program (`--service`, `--server`) checks the folder it runs from again on every start
    and exits if it fails. **That check runs after the program's first libraries have loaded**, so the
    folder's protection at unpack time is the real protection, and the file itself must be run from
    a folder only administrators can write (the updater stages it in its own protected folder; a copy in
    Downloads that an administrator runs by hand is the administrator's choice). Before anything else
    loads, the file and the unpacked program restrict where libraries are loaded from to the system
    folder and their own folder (`SetDllDirectory("")`, `SetDefaultDllDirectories`); what the loader
    brings in before that, from the file's own folder, is not covered by this.
  - **The commands.** The single file acts on `--version`, `--install-service`, `--uninstall-service`,
    `--register-viewer`, `--unregister-viewer`, `--view <link>` and the program's own `--tray`,
    `--about`, `--cm`, `--service`, `--server` and the helpers the host starts. Anything else
    (`--install`, `--update`, `--elevate`, `--quick_support`, `--portable-service`, `--connect`, ...) is
    refused, with exit code 1, before anything is unpacked, and again by the program inside
    (`libs/pemma-gate/src/commands.rs`). A `--` command that the program has no code for does nothing
    and shows no window. A process running as SYSTEM never starts a window (the small window, About, the
    tray icon, the banner and the viewer all count). `--view` is refused (exit 5) when the process is
    SYSTEM or elevated.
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
state and logs under the SYSTEM profile's `Pemma Support` folder. The program reads nothing from the
updater's folders.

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
  **upstream's viewer windows from a command line** (`--connect`, `--file-transfer`, `--terminal`, ...):
  refused by `commands.rs`, which both programs ask first. The Flutter `multi_window` argument, which is
  how a window the viewer makes (the remote screen, file transfer, terminal) starts, is taken only by a
  process that is a viewer (`pemma_viewer_mode`); in any other process it is ignored.

**Privacy mode** is off (see "What an admitted session can do"), so nothing copies a
`RuntimeBroker_pemma.exe` any more: not the single file when it unpacks, and not the host. (Upstream's
way of making that copy was an elevated batch file, which this program does not run, and its own check
of the application name refused "Pemma Support" anyway.) `WindowInjection.dll` is still built and
shipped; nothing loads it.

## The viewer (what Pemma staff run)

The same program, on the staff member's Windows PC or Mac, in a viewer mode. A staff member clicks
"Remote in" in Pemma's admin site; their browser opens a link; the viewer opens a window onto the
salon PC. They never see or type an ID, a password, an address or a key. The RustDesk client core
is unchanged; what is Pemma's is the link, the transport, and what the window shows.

### The link

`pemma-remote://view?v=1&server=<host>&session=<sessionId>&key=<viewerKey>`, opened as
`pemma-support-remote --view <link>` (the browser runs this through the registered scheme). Parsed
strictly, in `libs/pemma-viewer/src/link.rs`:

- the scheme is `pemma-remote` (any case), the "host" is `view` (one trailing slash is tolerated), the
  query has exactly `v`, `server`, `session` and `key`, each once, no fragment, at most 512 characters.
  `v` must be `1`; a link of another version says to update the program.
- `server` must be **exactly** `remotesupport.pemma.com`, always `wss` on port 443. A build made with
  the `pemma-dev-server` cargo feature (off in every shipped build) also accepts `pipe.pemma.ai`,
  Pemma's development holder; no shipped viewer does. Not "a host under a Pemma domain": a name under a
  domain is only as good as everything that can serve one, and the viewer connects to its server at
  once. No other subdomain, the bare domains, a port, an IP address, a trailing dot or a user name is
  accepted (the host name is compared in lowercase). No option, environment variable or file adds a
  host. A `pemma-dev-viewer` cargo feature (off in every shipped build, and in CI's build of the three
  artifacts) lets the tests use `localhost[:port]` over plain `ws`, and nothing more.
- `session` is `rs_` and 1 to 64 of `A-Za-z0-9_-`; `key` is 43 characters of base64url that decode to
  32 bytes (the last character carrying no stray bits).
- A refused link says why in a sentence (not a Pemma Remote link; not valid, start Remote in again;
  from a newer version; points somewhere other than Pemma). The sentences never contain the link.

**What a leaked link is worth.** The key in the link is **valid for the first stream only** (see the
transport below): the viewer sends it once, and it is not sent again; every later stream uses a
credential that exists only in the viewer's memory. So a link that someone reads off a command line, a
process-creation log or a browser history is worth nothing after the first stream, and a first stream
opened by someone else makes the staff member's own first stream fail ("This link is no longer valid").

**Where the key is, and is not.** It is never logged (the type has no `Display` and a silent `Debug`;
a test starts a logger that asks for everything, applies the viewer's clamp, runs sessions of every
kind and looks at every line any crate wrote), never written to disk, and not in RustDesk's own
records (a viewer writes no peer file and no recent-sessions list of RustDesk's; the peer id is the
session id and the key is never given to RustDesk's code; **one thing it does leave on Windows** is
described at the end of this section). **It is on a command line for a moment, and that is not
hidden:** the browser starts the single file as `"<file>" --view "<link>"`, so the link is in the
command line of that process from its creation, visible to process-creation logging (Sysmon, ETW,
audit policies) and to any process of the same user that reads command lines before the file blanks
its own copy, which is the first thing it does. After that the file passes the link to the program it
unpacks on **standard input** (`--view -`), so it is on no further command line; the program
overwrites its own copy if it was given the link as an argument. The copies this crate and the
program hold (the key, the pending link, the standard-input line, the arguments) are overwritten when
they are done with; the copies the HTTP and TLS libraries and the operating system make of what is
sent are not under the program's control. On macOS the link arrives as an Apple event, not a command
line. The viewer caps its log level at `debug` before its logger starts (`RUST_LOG` is removed first)
and again when it becomes a viewer, because the WebSocket library prints a whole request, key included,
at `trace`. The window's code never holds the key (it asks the program to open "the link this process
was started with" and gets a session id back; on macOS, where the link comes to the window, the window
passes it straight on). The session id is not secret and is the peer id the client core uses.

**Registering the scheme.** `--register-viewer` (Windows, from the file the staff member downloaded)
registers `pemma-remote` for the current user only, under `HKCU\Software\Classes\pemma-remote`, with
the command `"<full path of this program>" --view "%1"`; `--unregister-viewer` removes it. It refuses
when the program is somewhere another account could change it: on a network path, on a drive that is
not a fixed disk, in a folder (or with a file) that anyone but the current user, SYSTEM,
Administrators and Windows' own installer can write (so the per-user places, and a folder an
administrator made under `C:\Program Files\<name>\`, both pass), or below a folder whose owner is anyone else (Windows' own installer
aside) or that anyone else could delete, or whose permissions or owner anyone else could change (which
is what would let them swap the program). The browser would otherwise run whatever is there, as this
user. The salon's PC never registers it: on Windows nothing in the salon-side install does, and the
small window never does. **On macOS the one bundle is both the salon's program and the staff
viewer, so the bundle declares the scheme (`CFBundleURLTypes`, the one scheme `pemma-remote`) on every
Mac, and a salon Mac refuses it:** where the Pemma Support daemon is installed, `--view` and a link that
opens the app say "This is a salon's computer, so it does not open Remote links." and nothing connects
(`pemma_viewer::refusal`). A second link that carries the id of a session that is open does not
replace it: it is refused with "This session is already open in another window." (Once that session
is over, the same id opens a new one.) A `--view` is refused (exit 5) when the process is SYSTEM, elevated, or root.
In viewer mode the client core refuses any peer that is not one of the viewer's own sessions before
anything can dial (`Client::_start`): no address, no domain, no ID.

**What a Windows session leaves behind.** Upstream RustDesk, on Windows, when a connection's host
description arrives (`handle_peer_info`, then `on_connected`, `src/ui_session_interface.rs`), creates an
empty file `%TEMP%\<peer id>.<app name in lower case>` and adds it to the user's Recent Documents
(`SHAddToRecentDocs`, `src/platform/windows.cc`). This fork does not change it, so in the viewer on
Windows a connected stream leaves an empty file such as `%TEMP%\rs_<session id>.pemma support`, which
is never deleted, and an entry with that name in Windows' Recent list (File Explorer's Recent files and
the program's jump list). It holds no key and no credential, only the session id, which is not secret.
It happens for each connected stream, including a file transfer or terminal window's. Read from the
code; not seen on a real PC. Nothing like it exists on macOS (the code is Windows-only).

### The viewer's transport

The viewer reaches the salon PC only through Pemma. The contract, which Pemma's server is built to:

1. For each TCP connection the RustDesk client core wants to make to the remote side (the main
   session, and the separate ones it opens for file transfer, a terminal window and a reconnect), the
   viewer opens `wss://{server}/pipe/v1/remote/{session}/stream` with `Authorization: Bearer {bearer}`
   and `Sec-WebSocket-Protocol: pemma-remote.v1`. The platform's TLS and certificate store check the
   server (Windows SChannel, macOS Secure Transport); there is no way around a certificate that does not
   check out, no extra root, and no proxy.
   - **The link's `key` is the bearer of the first stream only, and is sent once.** On the first stream's
     `101` the server returns the header `Pemma-Remote-Credential: <43 base64url characters>` (32 bytes,
     canonical). The viewer keeps it in memory only and uses it as the bearer of **every later stream of
     that session**. A first stream whose `101` has no such header, or a malformed one, is a protocol
     error. The link's key is never sent a second time, whatever became of the first stream: if the first
     stream failed (the salon PC not connected, the network), the session is over and the staff member
     starts Remote in again.
2. After the `101`, **binary messages carry the byte stream in both directions**; message boundaries
   mean nothing; a **text message is a protocol error** (the viewer closes with 1002).
3. The viewer sends RustDesk's own protocol from its first byte. **Pemma's server answers the salon PC's
   challenge itself**: it reads the 36-byte challenge the service sends, signs it, and sends the 69-byte
   grant (see "The challenge and the grant") before it carries a byte of the viewer's. The viewer never
   sees a challenge or a grant.
4. **What Pemma's server sends** (the pipe protocol's section 9, "Refusals"): before a stream is let in,
   an HTTP status on the upgrade, never `101`: `401` (no or wrong bearer), `404` (no such session, or it
   has ended) or `429` (too many: at most 8 streams at once for a session). After `101`, `4409` for a
   stream whose PC is offline, refuses the `CONNECT` or sends no challenge, and for one whose PC ends the
   connection later: the session and its other streams stay. `1000` and `4404` mean the session itself
   has ended. A server that is restarting closes with `1012`, and the viewer may reconnect.
   **What the viewer understands**, as plain sentences, is wider than what the server sends: it takes
   `4401` and `4429` as close codes and `403` and `409` as statuses too, and treats each as its
   counterpart. Close codes (or the HTTP status of a refused upgrade):
   - `401`, `403`, `4401`: "This link is no longer valid. Start Remote in again from Pemma."
   - `404`, `4404`, a normal close (`1000`, `1001`): "The session has ended."
   - `409`, `4409`: "The salon PC is not connected."
   - `429`, `4429`: "Too many connections for this session."
   - `1012`, `1011`, any network error, any other code or HTTP status, a TLS failure: "Could not reach
     Pemma." So a restarting server's `1012` shows that sentence, and only if the client core has not
     opened a fresh stream within 3 seconds (below); the viewer never reconnects on its own.
   - a protocol error (a text message, a missing subprotocol, `1002`, `1003`, `1007` to `1010`): "Pemma
     sent something this viewer does not understand. Start Remote in again from Pemma."

**How it is wired** (`libs/pemma-viewer`, `src/pemma_viewer.rs`, one hook in `src/client.rs`): the
client core's connect function, for a peer that is a session of this viewer, asks the viewer for a
stream instead of dialling. The viewer opens the WebSocket first (so a refusal is the reason the core's
connect fails), then makes a **loopback pair**: it binds `127.0.0.1` on an ephemeral port, connects to
it from inside the process, accepts **only the connection whose source address is the socket it just
opened** (any other connection that reaches the listener in that moment is dropped without a byte), and
closes the listener. It lives for milliseconds; there is nothing for another program to find. One end
goes to the client core, the other is pumped to and from the WebSocket. Each new core connection opens
its own stream.

**When a stream ends.** Closing the window ends every stream. A stream that ends for a reason that
cannot be retried (the link no longer valid: `401`, `403`, `4401`; the session ended: `404`, `4404`, a
normal close; a protocol error) ends the session at once, whichever stream it was, and no more are
opened. The main stream ending for another reason (the salon PC not connected, too many streams,
`1012`, network) leaves the core 3 seconds to reconnect on a fresh stream; if it has not, the window
says why. Another stream (file transfer, terminal) ending for one of those reasons ends only itself. The viewer itself never retries a stream.

**No other network.** In viewer mode the program opens no connection, lookup or listener other than
these streams (the host's rules apply: `NO_OUTSIDE_NETWORK`). The mode also removes the macOS listener
for upstream's link handling (the ipc URL server) and the Linux dbus one. A runtime audit
(`res/pemma/audit_viewer_network.sh`, run on a box) traces the viewer's `connect`, `bind` and `listen`
system calls through a real session against a stub server and fails on any address other than the stub
and the loopback pair.

### What the staff member sees

One window: the salon PC's screen in RustDesk's remote window, titled **"Pemma Support — <salon PC name
as the host reports it>"** (the tab says the same name, never the session id; the name is cleaned of
control and direction-changing characters and cut to 60 characters, because the host chooses it), with
a small toolbar for exactly: view and control (the keyboard menu), **Share clipboard** (below), **file
transfer** and **terminal** (each in a window of its own, over its own stream), **Insert Ctrl + Alt +
Del**, **Refresh**, **Disconnect**, and the display settings (scale, quality, monitor choice). No
address book, ID field, password, settings beyond display, recording, chat, voice, camera, port
forwarding, privacy mode, block input, switch sides, restart, lock, screenshot or elevation request.
(The toolbar is RustDesk's, cut down: `flutter/lib/desktop/widgets/remote_toolbar.dart`,
`common/widgets/toolbar.dart`.) When the session ends, a message over the window says why (the
sentences above) with a Close button. The viewer's main window is hidden; the process ends when the
last window it made closes.

**The clipboard is off.** RustDesk shares the clipboard both ways by default, with every open session
whether focused or not, and (on Windows) lets the host pull files the staff member copied. In the
viewer:
- **Files through the clipboard are off and cannot be turned on.** The file transfer window is for
  deliberate transfers. (The toggle is gone from the menus, and the program refuses file-clipboard
  messages both ways whatever any option says.)
- **Text is off in both directions at the start of every session**, and the toolbar has one button,
  "Share clipboard", that turns on **both** directions **for that session only**. While on, the button
  says so ("Clipboard shared", red). It is off again at the start of the next session (a link opened
  again is a new session), and a session that is not shared sends nothing and applies nothing it
  receives. It is enforced in the program, where clipboard data leaves and enters, for every open
  session, not only in the window: the session requires no clipboard monitoring unless shared
  (`is_text_clipboard_required`), a clipboard message to a session that has not shared is dropped
  before it is sent (`Data::Message`), and one that arrives from the host is dropped before it is
  applied (`handle_msg_from_peer`).
- **"Send clipboard keystrokes"** (in the Control menu) stays: it types the staff member's own
  clipboard into the salon PC, on a deliberate click, which is not sharing.
- **A terminal window obeys the same button.** The host's shell can print `ESC ] 52 ; c ; <text> BEL`
  to ask the terminal to put text on the clipboard. RustDesk decides that from the host-reported
  clipboard permission and a local option, asks once, and can save "allow" for every later session.
  In the viewer it is exactly the session's "Share clipboard": allowed while on, denied while off,
  **with no prompt, no saved option, and nothing the host reports counting**. This check is in Dart
  (the terminal's output reaches Dart as events, and the write is done there;
  `models/terminal_viewer_permission.dart`), reading the session's state from the program, with a test.
- The "Share clipboard" button reads the session's state again every second, so the windows of one
  session (the screen, the terminal) agree.
- The login the viewer sends names no one: not the staff member's operating-system user name, not a
  RustDesk ID, no avatar or device id; "Pemma Support" is the only name it gives.

### What the salon PC can make the viewer do

Nothing. The host is not trusted. In viewer mode the program takes a message from the host only if
it is on an **allow-list per kind of connection** (`pemma_viewer::incoming_verdict`), so a kind of
message that upstream adds later is refused by default:

- **the screen's stream:** the video, the cursor's shape, id and position, the delay test, the login
  answer and the host's description of itself, which permissions are on, the monitor it switched to,
  the encoder it supports, which monitor it follows; clipboard text, only while "Share clipboard" is
  on;
- **the file transfer window's stream:** answers about files (listings, blocks, digests, done, errors)
  and the overwrite question, both for what the staff member started;
- **the terminal window's stream:** terminal output;
- **everything else is dropped:** audio and its format, voice calls, chat, privacy-mode and block-input
  notices, the files clipboard, a print job or a file pushed by the host (`FileAction::Send`), a
  screenshot, elevation and UAC notices, a switch of sides, the host's request to be controlled from
  the staff member's side, a port-forward channel, and every kind of message not named above.
- **a message box, from the host, of any kind, ends the session** with one fixed sentence ("The salon PC
  refused the connection. Start Remote in again from Pemma."), and so does **any answer to the login
  that is not success**: a wrong or missing password, a second factor, a re-entry, "terminal admin",
  an "input password" request, any other error. The viewer **never shows a field that asks for a
  secret, whatever the host says**: it does not show RustDesk's password or second-factor dialog, nor
  its brief "Password Required" while it logs in, nor the "wait for the remote side to accept" box.
  The host closing the session ends it with "The session has ended."; the text it gives is not shown.

**The sweep.** Every way a message or reply from the host could make the viewer (a) show a dialog, a
notice or a field, (b) write to the clipboard, a disk, a printer or the speakers, (c) open a link or start a
process, (d) change a saved option, or (e) change window state beyond the session window's content,
and what became of it:

- (a) *Dialogs, notices, fields.* A message box and every login answer that is not success: the session
  ends with the fixed sentence (above). The multi-session chooser a Windows host can ask for (its
  `windows_sessions`): removed. The keyboard layout chooser the host's platform used to bring up:
  removed. The elevation, UAC, privacy, block-input, camera, voice and chat notices: their messages
  are dropped. The overwrite question in the file transfer window is the host answering a transfer the
  staff member started, and stays. Text from the host that is shown as text (the host's name, the names of
  its monitors, files, the terminal's output) is not a dialog; the name in the title is cleaned.
- (b) *Clipboard:* only with "Share clipboard" on, enforced in the program and for the terminal's
  OSC 52 in Dart (above). While it is on, whatever is copied crosses in both directions: text, rich
  text and images. Copying files across is not offered; files go through the file transfer window. *Disk:* only the file transfer window's own jobs, which the host
  can answer but not start (a response for a job the staff member did not start finds no job and is
  ignored; `FileAction::Send` is dropped; a screenshot answer is dropped). No peer record is written, and
  nothing the host says is saved as an option (the terminal's "persistent sessions" list no longer
  opens tabs). *Printer and audio:* the print job and every audio message (frames and the format that sets
  playback up) are dropped, so nothing is printed and no audio output is set up.
- (c) *Links and processes:* nothing the host writes is linkified or opened (a message box's link was
  already limited to a short list of Pemma-chosen addresses; no box reaches the screen now, and the
  tap handlers refuse in the viewer anyway). The host starts no process on the staff member's
  computer: the messages that made RustDesk start one (switch sides, and a link from the operating
  system) are dropped or not handled by the viewer.
- (d) *Saved options:* the viewer writes no peer file, and the options the core sets from what the host
  says (the terminal service id, trusted-device tokens, the peer's description) stay in memory.
- (e) *Window state:* the host cannot make the window full screen, move it, keep it on top or take the
  keyboard: those are the staff member's toolbar actions. It can resize the remote screen's content
  (a change of monitor or resolution), as any remote screen does, and the window's title (cleaned,
  60 characters at most). It cannot open another window (the terminal tab restore is removed; file
  transfer and terminal windows open only from the toolbar).

### Reading the contract

Where the contract could be read two ways, this is the reading taken: `server` is exactly
`remotesupport.pemma.com` (a build made with `pemma-dev-server` also accepts `pipe.pemma.ai`; no name
under any other domain, and no other subdomain); a trailing slash after `view` is tolerated and nothing else is; the host name is compared case-insensitively; the server sends
only section 9's refusals (HTTP 401, 404, 429 before the upgrade; `4409`, `4404`, `1000`, `1012` after it),
and the viewer also takes `4401` and `4429` as close codes and HTTP 403 and 409 as statuses, each as its
counterpart; a normal close from Pemma (1000, 1001) is "The session has ended"; a key must be canonical base64url; the `Authorization` header and the
subprotocol are sent on every stream, and a server that does not echo the subprotocol is a protocol error.

### What Pemma's server must do

The viewer is built on these; the server is built to them.

- Serve only the pinned host (`remotesupport.pemma.com`; `pipe.pemma.ai` for development builds), with
  a certificate from a public certificate authority, and **never redirect** an upgrade.
- Echo `Sec-WebSocket-Protocol: pemma-remote.v1`. Send and accept **binary messages only**, in frames of
  at most 16 MiB, with backpressure (the viewer reads and writes each direction on its own, and a slow
  side slows only itself).
- **Link keys** are 256 bits from a secure random source, bound to the staff account and the session,
  compared in constant time, **consumed atomically** (two streams racing with the same key: one wins,
  the other is refused), valid for **one stream**, and valid before it for **about 120 seconds**, not
  60: the first run of the single file unpacks about 70 MB, and on a PC with antivirus that can take
  tens of seconds before the window opens, and the browser asks the staff member whether to open the
  application, which takes as long as they take. Shorter than that and a slow first run gets "This
  link is no longer valid". (The window is the server's to set; 120 seconds is the recommendation.) The `Pemma-Remote-Credential` it returns is 256 random bits,
  valid for the session, **tied to the session id in the path** (it opens no other session's streams),
  **revoked at its end**.
- A low limit on concurrent streams for a session (at most 8 at once), and rate limits on upgrades and on
  failed bearers.
- **Refusals.** Before a stream is let in, refuse the upgrade with an HTTP status and never answer `101`:
  `401` (no or wrong bearer), `404` (no such session, or it has ended) or `429` (too many: at most 8
  streams at once for a session). After `101`, a stream whose PC is offline, refuses the `CONNECT` or
  sends no challenge is closed with `4409`, and so is a stream whose PC ends the connection later: the
  session and its other streams stay. `1000` and `4404` mean the session itself has ended. A server that
  is restarting closes with `1012`, and the viewer may reconnect (see "When a stream ends").
- **Never log** the `Authorization` header, the link key, the credential or a grant, and never put them in a URL
  (the key is in the link the browser opens, which is why it is single-use).
- **Never give the viewer the challenge or a grant.** For each stream, Pemma's server opens a `CONNECT`
  stream to `127.0.0.1:21118` on **that session's PC** (the agent checks who listens first), reads the
  36-byte challenge, has its signing key (Google Cloud KMS) sign the 54 bytes of "The challenge and the
  grant", sends the 69-byte grant, and only then carries bytes both ways. It signs a challenge only
  there: for a stream of an open session, read from that session's PC, once. It signs nothing else, and
  never a challenge given to it by anyone but the PC. There is no queue: the streams of a session can be
  opened and answered at the same time, each with its own challenge.
- **Never record or log the contents of a stream.**
- Keep an **audit record** of which staff account opened which session, and of every stream of it.
- **One honest sentence: the session inside the stream is not end-to-end encrypted** (the host's
  RustDesk handshake is the unsecured one, because the grant at the door is the authorisation), so
  Pemma's server can see the screen, keystrokes, clipboard and files of every session it carries.

### Testing it

- `cargo test -p pemma-viewer --features dev`: the link (every refusal, every near-miss of the pinned
  hosts), the stream against a stub WebSocket server (bytes both ways, headers, close codes and HTTP
  statuses to sentences, a second connection opening a second stream, the link's key sent once and the
  credential for the rest, a first stream without a credential, a text message, the loopback pair
  ignoring decoys, the key and credential in no log line of any crate at any level with the viewer's
  clamp on). Without the feature: the build has no way to add a host.
- `cargo test -p pemma-gate` (and again with `--features dev-key`): the challenge and the grant. A good
  grant is admitted; a wrong signature, a signature for another challenge, the right signature under
  the wrong key number, an unknown key number, 68 bytes and then silence, a grant that is late and one
  with the wrong magic are each closed without a word; two connections pending at once are each
  admitted by their own grant and neither by the other's; the challenge differs on every connection;
  a build without `dev-key` has no key 255 and no key but `1`.
- `cargo test --lib` in the host: viewer mode and the sessions, the stream a client core's connection
  gets through a stub of Pemma's server, the clipboard gates (off, on for one session, files never, a
  new session off), the command list, the privileged-process refusals.
- On a box (`res/pemma/e2e_viewer.sh`, with `res/pemma/audit_viewer_network.sh` tracing the viewer's
  network calls): the dev-feature host service on Linux under a virtual display, a stub of Pemma's
  server that reads the 36-byte challenge from `127.0.0.1:21118`, signs it with the development
  key 255, sends the grant and pipes (the host is built with `pemma-dev-service`, which turns on the
  gate's `dev-key`), and a viewer that does the
  client's side of RustDesk's login by hand and waits for video frames. It proves the bytes and the
  login go through the whole chain and the host sends its screen; it does not draw a window.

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
