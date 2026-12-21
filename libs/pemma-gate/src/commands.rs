//! The commands the program acts on, and which of them show a window.
//!
//! Upstream's program has dozens of commands: an installer, an updater, "quick support" (which
//! elevates), a portable service that runs as SYSTEM, viewer windows. Pemma Support has a few. The
//! single file and the program inside it both ask here first, and refuse the rest before anything
//! is unpacked or run.

/// The commands (the first argument) the program acts on. `--service` and `--server` are the
/// service and the host it launches, `--cm` the banner, `--tray` the tray, `--about` the About
/// window; the rest are upstream's own helpers that the host starts for a session. No argument is
/// the small window.
const COMMANDS: &[&str] = &[
    "--version",
    "--build-date",
    "--about",
    "--tray",
    "--cm",
    "--service",
    "--server",
    "--whiteboard",
    "--terminal-helper",
    "--check-hwcodec-config",
    "--pemma-service",
];

/// Whether the program acts on this command line. A first argument that starts with `--` or is
/// `-gtk-sudo` must be one of [`COMMANDS`]: that refuses upstream's installer, updater, quick
/// support, portable service, viewer windows (`--connect`...), `--elevate`, `--run-as-system`,
/// `--quick_support`, `--install` and the rest. Anything else (what an operating system may pass
/// to an application it launches) leaves the small window.
pub fn arguments_allowed(args: &[String]) -> bool {
    match args.first().map(String::as_str) {
        None => true,
        Some(first) if first.starts_with("--") || first == "-gtk-sudo" => COMMANDS.contains(&first),
        Some(_) => true,
    }
}

/// Whether this command line makes the program show a window: the small window, About, or the
/// banner. No process running as SYSTEM may ever show one.
pub fn shows_a_window(args: &[String]) -> bool {
    match args.first().map(String::as_str) {
        None => true,
        Some("--about") | Some("--cm") => true,
        Some(first) => !first.starts_with("--") && first != "-gtk-sudo",
    }
}


#[cfg(test)]
mod tests {
    use super::*;

    fn argv(args: &[&str]) -> Vec<String> {
        args.iter().map(|a| a.to_string()).collect()
    }

    #[test]
    fn only_pemmas_own_commands_are_acted_on() {
        for ok in [
            &[][..],
            &["--version"],
            &["--about"],
            &["--tray"],
            &["--cm"],
            &["--service"],
            &["--server"],
            &["--whiteboard"],
            &["--terminal-helper", "a", "b", "24", "80", "1"],
            // What an operating system may pass to an application it launches.
            &["-psn_0_12345"],
        ] {
            assert!(arguments_allowed(&argv(ok)), "{:?}", ok);
        }
    }

    #[test]
    fn every_way_upstream_elevates_or_installs_is_refused() {
        for refused in [
            "--elevate",
            "--run-as-system",
            "--quick_support",
            "--portable-service",
            "--portable-service-shmem-name=x",
            "--install",
            "--silent-install",
            "--update",
            "--uninstall",
            "--after-install",
            "--before-uninstall",
            "--install-idd",
            "--uninstall-cert",
            "--uninstall-amyuni-idd",
            "--install-remote-printer",
            "--uninstall-remote-printer",
            "--install-service",
            "--uninstall-service",
            "--noinstall",
            "--remove",
            "--import-config",
            "--password",
            "--set-id",
            "--config",
            "--option",
            "--assign",
            "--deploy",
            "--connect",
            "--play",
            "--file-transfer",
            "--view-camera",
            "--port-forward",
            "--terminal",
            "--terminal-admin",
            "--rdp",
            "--multi-window",
            "-gtk-sudo",
        ] {
            assert!(!arguments_allowed(&argv(&[refused, "x"])), "{}", refused);
            assert!(!arguments_allowed(&argv(&[refused])), "{}", refused);
        }
    }

    #[test]
    fn a_system_process_may_not_show_a_window() {
        assert!(shows_a_window(&argv(&[])));
        assert!(shows_a_window(&argv(&["--about"])));
        assert!(shows_a_window(&argv(&["--cm"])));
        for none in ["--service", "--server", "--tray", "--version", "--whiteboard"] {
            assert!(!shows_a_window(&argv(&[none])), "{}", none);
        }
    }
}
