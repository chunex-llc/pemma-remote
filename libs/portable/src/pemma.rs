//! Pemma Support: what the single file does besides unpacking and running.
//!
//! - `--version` prints the product version and exits, before anything is unpacked or shown.
//! - Anything privileged (the LocalSystem service, `--install-service`) unpacks only into a folder
//!   that only SYSTEM and Administrators can write, made with a protected DACL, and checks it
//!   again, file by file, before anything runs from it.
//! - `--install-service` and `--uninstall-service` are the commands an installer runs.

/// The product version, read from the root `Cargo.toml` when this program is built.
pub const VERSION: &str = env!("PEMMA_VERSION");

/// Writes a line to standard output, or to the parent's console if there is no standard output
/// (this is a Windows-subsystem program: it has no console of its own).
pub fn out(text: &str) {
    use std::io::Write;
    #[cfg(windows)]
    {
        use winapi::um::{
            handleapi::INVALID_HANDLE_VALUE, processenv::GetStdHandle, wincon::AttachConsole,
            winbase::STD_OUTPUT_HANDLE,
        };
        unsafe {
            // ATTACH_PARENT_PROCESS
            AttachConsole(0xFFFF_FFFF);
            let handle = GetStdHandle(STD_OUTPUT_HANDLE);
            if handle.is_null() || handle == INVALID_HANDLE_VALUE {
                if let Ok(mut console) = std::fs::OpenOptions::new().write(true).open("CONOUT$") {
                    let _ = writeln!(console, "{}", text);
                }
                return;
            }
        }
    }
    let _ = writeln!(std::io::stdout(), "{}", text);
}

/// Whether `args` ask for the version and nothing else is wanted.
pub fn wants_version(args: &[String]) -> bool {
    args.first().map(String::as_str) == Some("--version")
}

pub fn print_version() {
    out(VERSION);
}

/// A name for the folder of this build's files: the version and the build's timestamp.
pub fn folder_name(timestamp: u64) -> String {
    if timestamp == 0 {
        VERSION.to_owned()
    } else {
        format!("{}-{}", VERSION, timestamp)
    }
}

#[cfg(windows)]
pub use win::*;

#[cfg(windows)]
mod win {
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::time::{Duration, Instant};

    use pemma_gate::install;

    use crate::bin_reader::BinaryReader;

    /// True for the commands an installer runs, which are privileged.
    pub fn is_service_command(args: &[String]) -> bool {
        matches!(
            args.first().map(String::as_str),
            Some("--install-service") | Some("--uninstall-service")
        )
    }

    /// Whether this run is privileged: the LocalSystem service, or an install command.
    pub fn is_privileged_run(args: &[String]) -> bool {
        install::running_as_system() || is_service_command(args)
    }

    fn walk_files(dir: &Path, out: &mut Vec<PathBuf>) -> std::io::Result<()> {
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            let kind = entry.file_type()?;
            if kind.is_dir() {
                walk_files(&path, out)?;
            } else {
                out.push(path);
            }
        }
        Ok(())
    }

    /// Unpacks into `{ProgramData}\PemmaSupportRemote\{name}`, a folder only SYSTEM and
    /// Administrators can write: made with a protected DACL, or, if it already exists, checked
    /// (never adopted), and every file in it checked after the files are written. Returns the
    /// folder, or why it cannot be used. Nothing is run from a folder that fails.
    pub fn unpack_protected(reader: &BinaryReader, name: &str, ts: u64) -> Result<PathBuf, String> {
        let root = install::install_root();
        let dir = install::app_dir(name);
        if !root.exists() {
            install::create_protected_dir(&root)
                .map_err(|e| format!("cannot create {}: {}", root.display(), e))?;
        }
        if dir.exists() {
            install::check_install_folder(&dir)?;
        } else {
            install::create_protected_dir(&dir)
                .map_err(|e| format!("cannot create {}: {}", dir.display(), e))?;
            install::check_install_folder(&dir)?;
        }
        for file in reader.files.iter() {
            file.write_to_file(&dir);
        }
        crate::write_meta(&dir, ts, &reader.package_paths);
        let mut files = Vec::new();
        walk_files(&dir, &mut files).map_err(|e| format!("cannot list {}: {}", dir.display(), e))?;
        for file in &files {
            // Written just now by this process, which may be an elevated administrator whose files
            // belong to that one account: they are made Administrators'. Then each is checked.
            install::make_owned_by_administrators(file)
                .map_err(|e| format!("cannot set the owner of {}: {}", file.display(), e))?;
            install::check_install_file(file)?;
        }
        let exe = dir.join(reader.exe.trim_start_matches("./").trim_start_matches(".\\"));
        if !exe.is_file() {
            return Err(format!("{} was not unpacked", exe.display()));
        }
        Ok(dir)
    }

    fn sc(args: &[&str]) -> (bool, String) {
        use std::os::windows::process::CommandExt;
        match Command::new("sc.exe")
            .args(args)
            .creation_flags(winapi::um::winbase::CREATE_NO_WINDOW)
            .output()
        {
            Ok(output) => {
                let text = format!(
                    "{}{}",
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                );
                (output.status.success(), text.trim().to_owned())
            }
            Err(error) => (false, error.to_string()),
        }
    }

    fn service_exists() -> bool {
        sc(&["query", install::SERVICE_NAME]).0
    }

    fn wait_stopped() {
        let deadline = Instant::now() + Duration::from_secs(30);
        while Instant::now() < deadline {
            let (ok, text) = sc(&["query", install::SERVICE_NAME]);
            if !ok || text.contains("STOPPED") {
                return;
            }
            std::thread::sleep(Duration::from_millis(500));
        }
    }

    /// Creates (or points at this folder) and starts the service: LocalSystem, start automatically,
    /// restart on failure. `exe` is the unpacked program, which the service runs with `--service`.
    pub fn install_service(exe: &Path) -> Result<(), String> {
        let bin = format!("\"{}\" --service", exe.display());
        if service_exists() {
            let _ = sc(&["stop", install::SERVICE_NAME]);
            wait_stopped();
            let (ok, text) = sc(&[
                "config", install::SERVICE_NAME, "binPath=", &bin, "start=", "auto", "obj=",
                "LocalSystem", "DisplayName=", install::SERVICE_DISPLAY_NAME,
            ]);
            if !ok {
                return Err(format!("sc config failed: {}", text));
            }
        } else {
            let (ok, text) = sc(&[
                "create", install::SERVICE_NAME, "binPath=", &bin, "start=", "auto", "obj=",
                "LocalSystem", "DisplayName=", install::SERVICE_DISPLAY_NAME,
            ]);
            if !ok {
                return Err(format!("sc create failed: {}", text));
            }
        }
        let _ = sc(&["description", install::SERVICE_NAME, install::SERVICE_DESCRIPTION]);
        let _ = sc(&[
            "failure", install::SERVICE_NAME, "reset=", "86400", "actions=",
            "restart/5000/restart/5000/restart/5000",
        ]);
        let (ok, text) = sc(&["start", install::SERVICE_NAME]);
        if !ok && !text.contains("1056") {
            // 1056: already running.
            return Err(format!("sc start failed: {}", text));
        }
        Ok(())
    }

    /// Removes the folders of other builds, best effort (a build still in use stays).
    pub fn remove_other_builds(keep: &Path) {
        let Ok(entries) = std::fs::read_dir(install::install_root()) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() && path != keep {
                let _ = std::fs::remove_dir_all(&path);
            }
        }
    }

    /// Stops and removes the service and every unpacked file.
    pub fn uninstall_service() -> Result<(), String> {
        if service_exists() {
            let _ = sc(&["stop", install::SERVICE_NAME]);
            wait_stopped();
            let (ok, text) = sc(&["delete", install::SERVICE_NAME]);
            if !ok {
                return Err(format!("sc delete failed: {}", text));
            }
        }
        let root = install::install_root();
        if root.exists() {
            for _ in 0..10 {
                if std::fs::remove_dir_all(&root).is_ok() {
                    return Ok(());
                }
                std::thread::sleep(Duration::from_millis(500));
            }
            return Err(format!("could not remove {}", root.display()));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_version_is_major_minor_patch() {
        let parts: Vec<&str> = VERSION.split('.').collect();
        assert_eq!(parts.len(), 3, "{}", VERSION);
        assert!(parts.iter().all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit())));
    }

    #[test]
    fn the_version_flag_is_recognised_only_first() {
        assert!(wants_version(&["--version".to_owned()]));
        assert!(!wants_version(&[]));
        assert!(!wants_version(&["--service".to_owned(), "--version".to_owned()]));
    }

    #[test]
    fn the_folder_name_carries_the_version() {
        assert_eq!(folder_name(0), VERSION);
        assert_eq!(folder_name(7), format!("{}-7", VERSION));
    }
}
