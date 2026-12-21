# Pemma Support remote screen

This is the remote screen of Pemma Support: the program that lets Pemma staff see and control a
salon's PC, with the salon's PC in front of them, when the salon asks for help.

It is a fork of [RustDesk](https://github.com/rustdesk/rustdesk) 1.5.5, licensed under the GNU Affero
General Public License v3.0 ([LICENCE](LICENCE)), with **the RustDesk network removed**: no RustDesk
server, ID, password, relay, account or update check. A session travels only through Pemma's own
tunnel to `127.0.0.1:21118` on the PC, behind a one-time token. The full source of what runs on the
salon's PC is this repository.

- **What a salon sees:** a small window that says what this is, an About screen, and, while a session is
  open, a banner "Pemma Support is connected" with a Disconnect button. Nothing to operate or set up.
- **How it works, the wire format, the checks and the commands an installer uses:** [docs/pemma.md](docs/pemma.md).
- **How it is built:** `.github/workflows/pemma.yml` runs the Rust tests on Linux and builds, unsigned,
  one file for each of Windows x64 (`pemma-support-remote.exe`), Windows ARM64 (the same file name) and
  macOS Apple silicon (`pemma-support-remote-macos-arm64.zip`). It signs and publishes nothing.
- **The upstream README** is kept as [docs/UPSTREAM-README.md](docs/UPSTREAM-README.md).

Copyright © 2026 Chunex LLC. Based on RustDesk, Copyright © 2026 Purslane Tech Pte. Ltd. and contributors.
