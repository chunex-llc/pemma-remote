//! The commands the program acts on, and which of them show a window.
//!
//! Upstream's program has dozens of commands: an installer, an updater, "quick support" (which
//! elevates), a portable service that runs as SYSTEM, viewer windows. Pemma Support has a few. The
//! single file and the program inside it both ask here first, and refuse the rest before anything
//! is unpacked or run.

/// The commands (the first argument) the program acts on. `--service` and `--server` are the
/// service and the host it launches, `--cm` the banner, `--tray` the tray, `--about` the About
/// window; `--terminal-helper` and `--check-hwcodec-config` are helpers the host starts for a
/// session. `--view`, `--register-viewer` and `--unregister-viewer` are the staff viewer. No
/// argument is the small window.
const COMMANDS: &[&str] = &[
    "--version",
    "--build-date",
    "--about",
    "--tray",
    "--cm",
    "--service",
    "--server",
    "--terminal-helper",
    "--check-hwcodec-config",
    "--view",
    "--register-viewer",
    "--unregister-viewer",
];

/// Whether the program acts on this command line. A first argument that starts with `--` or is
/// `-gtk-sudo` must be one of [`COMMANDS`] (or of `extra`, which a build may add, such as the
/// development service of a test build): that refuses upstream's installer, updater, quick
/// support, portable service, viewer windows (`--connect`...), `--elevate`, `--run-as-system`,
/// `--quick_support`, `--install` and the rest. Anything else (what an operating system may pass
/// to an application it launches) leaves the small window.
pub fn arguments_allowed_with(args: &[String], extra: &[&str]) -> bool {
    match args.first().map(String::as_str) {
        None => true,
        Some(first) if first.starts_with("--") || first == "-gtk-sudo" => {
            COMMANDS.contains(&first) || extra.contains(&first)
        }
        Some(_) => true,
    }
}

/// [`arguments_allowed_with`] with nothing extra.
pub fn arguments_allowed(args: &[String]) -> bool {
    arguments_allowed_with(args, &[])
}

/// Whether this command line makes the program show a window: the small window, About, the tray
/// icon, the banner or the viewer. No process running as SYSTEM may ever show one.
pub fn shows_a_window(args: &[String]) -> bool {
    match args.first().map(String::as_str) {
        None => true,
        Some("--about") | Some("--cm") | Some("--tray") | Some("--view") => true,
        Some(first) => !first.starts_with("--") && first != "-gtk-sudo",
    }
}

/// Whether this command line is the staff viewer opening a link. It is never run by SYSTEM or by
/// an elevated process: the viewer holds a key that must not be in a privileged process's hands,
/// and what it shows is a stranger's screen.
pub fn is_viewer_launch(args: &[String]) -> bool {
    args.first().map(String::as_str) == Some("--view")
}

/// Whether a viewer launch may go ahead in a process with these rights.
pub fn viewer_may_run(is_system: bool, is_elevated: bool) -> bool {
    !is_system && !is_elevated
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
            &["--view", "pemma-remote://view?v=1"],
            &["--register-viewer"],
            &["--unregister-viewer"],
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
            "--whiteboard",
            "--pemma-service",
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
        for none in ["--service", "--server", "--version", "--register-viewer", "--unregister-viewer"] {
            assert!(!shows_a_window(&argv(&[none])), "{}", none);
        }
        // The tray icon and the viewer are windows a SYSTEM process must not show either.
        assert!(shows_a_window(&argv(&["--tray"])));
        assert!(shows_a_window(&argv(&["--view", "x"])));
    }

    #[test]
    fn only_a_plain_process_may_run_the_viewer() {
        assert!(is_viewer_launch(&argv(&["--view", "x"])));
        assert!(!is_viewer_launch(&argv(&["--about"])));
        assert!(viewer_may_run(false, false));
        assert!(!viewer_may_run(true, false));
        assert!(!viewer_may_run(false, true));
        assert!(!viewer_may_run(true, true));
    }

    #[test]
    fn a_build_may_add_a_command_the_list_does_not_have() {
        assert!(!arguments_allowed(&argv(&["--pemma-service"])));
        assert!(arguments_allowed_with(&argv(&["--pemma-service"]), &["--pemma-service"]));
        assert!(!arguments_allowed_with(&argv(&["--install"]), &["--pemma-service"]));
    }
}
