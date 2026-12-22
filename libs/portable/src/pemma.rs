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

/// Overwrites a string's bytes (a link has a key in it). Copies the system makes are out of reach.
pub fn zero_string(text: &mut String) {
    // SAFETY: zero bytes are valid UTF-8.
    for byte in unsafe { text.as_bytes_mut() } {
        unsafe { std::ptr::write_volatile(byte, 0) };
    }
    text.clear();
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

    /// Before anything else is loaded by this program: libraries come from the system folder and
    /// this program's own folder only, never from the current folder or the PATH. (What the loader
    /// brings in before `main`, from this file's own folder, is covered by where the file is run
    /// from: see `docs/pemma.md`.)
    pub fn harden_dll_search() {
        use winapi::um::libloaderapi::SetDefaultDllDirectories;
        use winapi::um::winbase::SetDllDirectoryW;
        const LOAD_LIBRARY_SEARCH_APPLICATION_DIR: u32 = 0x0000_0200;
        const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;
        let empty = [0u16];
        unsafe {
            SetDllDirectoryW(empty.as_ptr());
            SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
        }
    }

    /// Whether this process may run the installer's commands: an elevated administrator, or SYSTEM.
    pub fn may_install() -> bool {
        install::running_elevated() || install::running_as_system()
    }

    /// True for the commands an installer runs, which are privileged.
    pub fn is_service_command(args: &[String]) -> bool {
        matches!(
            args.first().map(String::as_str),
            Some("--install-service") | Some("--uninstall-service")
        )
    }

    /// Overwrites this process's own copy of its command line (the process environment block is
    /// what task managers and WMI show), which carries a Remote link with the viewer's key.
    pub fn scrub_command_line() {
        extern "system" {
            fn GetCommandLineW() -> *mut u16;
        }
        unsafe {
            let line = GetCommandLineW();
            if line.is_null() {
                return;
            }
            let mut length = 0;
            while *line.add(length) != 0 {
                length += 1;
            }
            for i in 0..length {
                *line.add(i) = b' ' as u16;
            }
        }
    }

    const SCHEME_KEY: &str = r"Software\Classes\pemma-remote";

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// Sets a string value (the key's default when `name` is empty) under HKCU.
    fn set_value(key_path: &str, name: &str, value: &str) -> Result<(), String> {
        use std::ptr::null_mut;
        use winapi::um::winnt::{KEY_WRITE, REG_OPTION_NON_VOLATILE, REG_SZ};
        use winapi::um::winreg::{RegCloseKey, RegCreateKeyExW, RegSetValueExW, HKEY_CURRENT_USER};
        let key = wide(key_path);
        let name_wide = wide(name);
        let data = wide(value);
        unsafe {
            let mut handle = null_mut();
            let status = RegCreateKeyExW(
                HKEY_CURRENT_USER,
                key.as_ptr(),
                0,
                null_mut(),
                REG_OPTION_NON_VOLATILE,
                KEY_WRITE,
                null_mut(),
                &mut handle,
                null_mut(),
            );
            if status != 0 {
                return Err(format!("cannot create HKCU\\{}: error {}", key_path, status));
            }
            let status = RegSetValueExW(
                handle,
                if name.is_empty() { null_mut() } else { name_wide.as_ptr() },
                0,
                REG_SZ,
                data.as_ptr() as *const u8,
                (data.len() * 2) as u32,
            );
            RegCloseKey(handle);
            if status != 0 {
                return Err(format!("cannot write HKCU\\{}: error {}", key_path, status));
            }
        }
        Ok(())
    }

    /// Registers the `pemma-remote` link scheme for the current user only (HKCU), pointing at the
    /// full path of this program with `--view "%1"`. Refuses if this program is somewhere another
    /// account could change it: the browser would run whatever is there, as this user.
    pub fn register_viewer() -> Result<(), String> {
        let exe = std::env::current_exe().map_err(|e| format!("cannot tell where this program is: {}", e))?;
        install::check_viewer_program(&exe)
            .map_err(|why| format!("not registering the Remote link from here: {}", why))?;
        let path = exe.to_string_lossy().into_owned();
        if path.contains('"') {
            return Err("the program's path has a quote in it".to_owned());
        }
        set_value(SCHEME_KEY, "", "URL:Pemma Remote")?;
        set_value(SCHEME_KEY, "URL Protocol", "")?;
        set_value(&format!("{}\\DefaultIcon", SCHEME_KEY), "", &format!("\"{}\",0", path))?;
        set_value(
            &format!("{}\\shell\\open\\command", SCHEME_KEY),
            "",
            &format!("\"{}\" --view \"%1\"", path),
        )
    }

    /// Removes the registration.
    pub fn unregister_viewer() -> Result<(), String> {
        use winapi::um::winreg::{RegDeleteTreeW, HKEY_CURRENT_USER};
        let key = wide(SCHEME_KEY);
        let status = unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, key.as_ptr()) };
        // 2: it was not there.
        if status == 0 || status == 2 {
            Ok(())
        } else {
            Err(format!("cannot remove HKCU\\{}: error {}", SCHEME_KEY, status))
        }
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
        ensure_protected_folder(&root)?;
        ensure_protected_folder(&dir)?;
        install::check_install_folder(&dir)?;
        for file in reader.files.iter() {
            file.write_to_file(&dir)?;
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

    /// Whether anything (a file, a folder, a link, even a dangling one) is at `path`.
    fn present(path: &Path) -> bool {
        std::fs::symlink_metadata(path).is_ok()
    }

    /// `path` is a folder only SYSTEM and Administrators can change. If it is there and is not
    /// (somebody else made it, or owns it, or it is a link), it is moved aside, to a name beside it
    /// that nothing runs from, and made again; it is never adopted and never blocks an install for
    /// ever. If it is not there, it is made, protected.
    fn ensure_protected_folder(path: &Path) -> Result<(), String> {
        if present(path) {
            if install::folder_is_protected(path) {
                return Ok(());
            }
            let aside = install::move_aside(path)
                .map_err(|e| format!("{} is not protected and cannot be moved aside: {}", path.display(), e))?;
            crate::pemma::out(&format!(
                "Pemma Support: {} was not protected; moved to {}",
                path.display(),
                aside.display()
            ));
        }
        install::create_protected_dir(path)
            .map_err(|e| format!("cannot create {}: {}", path.display(), e))
    }

    fn sc(args: &[&str]) -> (bool, String) {
        use std::os::windows::process::CommandExt;
        match Command::new(install::system32("sc.exe"))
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

    /// Ends every process running a program from under `root` (the tray, the banner, the host of a
    /// session, anything the service started): files they hold open would stop the folder from
    /// being removed. Returns how many it ended.
    pub fn stop_processes_in(root: &Path) -> usize {
        use std::mem::{size_of, zeroed};
        use winapi::um::handleapi::{CloseHandle, INVALID_HANDLE_VALUE};
        use winapi::um::processthreadsapi::{GetCurrentProcessId, OpenProcess, TerminateProcess};
        use winapi::um::synchapi::WaitForSingleObject;
        use winapi::um::tlhelp32::{
            CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
            TH32CS_SNAPPROCESS,
        };
        use winapi::um::winbase::QueryFullProcessImageNameW;
        const PROCESS_TERMINATE: u32 = 0x0001;
        const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
        const SYNCHRONIZE: u32 = 0x0010_0000;

        let mut prefix = root.to_string_lossy().to_lowercase();
        if !prefix.ends_with('\\') {
            prefix.push('\\');
        }
        let mut stopped = 0;
        unsafe {
            let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snapshot == INVALID_HANDLE_VALUE {
                return 0;
            }
            let own = GetCurrentProcessId();
            let mut entry: PROCESSENTRY32W = zeroed();
            entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;
            let mut more = Process32FirstW(snapshot, &mut entry) != 0;
            while more {
                let pid = entry.th32ProcessID;
                if pid != own && pid != 0 {
                    let handle = OpenProcess(
                        PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE,
                        0,
                        pid,
                    );
                    if !handle.is_null() {
                        let mut buffer = [0u16; 1024];
                        let mut len = buffer.len() as u32;
                        if QueryFullProcessImageNameW(handle, 0, buffer.as_mut_ptr(), &mut len) != 0 {
                            let image = String::from_utf16_lossy(&buffer[..len as usize]).to_lowercase();
                            if image.starts_with(&prefix) && TerminateProcess(handle, 1) != 0 {
                                WaitForSingleObject(handle, 10_000);
                                stopped += 1;
                            }
                        }
                        CloseHandle(handle);
                    }
                }
                more = Process32NextW(snapshot, &mut entry) != 0;
            }
            CloseHandle(snapshot);
        }
        stopped
    }

    /// Stops and removes the service, every process running from the unpack folder, and every
    /// unpacked file (and any folder that was moved aside for being unprotected).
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
        let stopped = stop_processes_in(&root);
        if stopped > 0 {
            crate::pemma::out(&format!("Pemma Support: stopped {} running process(es)", stopped));
        }
        let mut leftovers = vec![root.clone()];
        if let (Some(parent), Some(name)) = (root.parent(), root.file_name()) {
            let prefix = format!("{}{}", name.to_string_lossy(), install::ASIDE_MARK);
            if let Ok(entries) = std::fs::read_dir(parent) {
                for entry in entries.flatten() {
                    if entry.file_name().to_string_lossy().starts_with(&prefix) {
                        leftovers.push(entry.path());
                    }
                }
            }
        }
        for folder in leftovers {
            if !present(&folder) {
                continue;
            }
            let mut removed = false;
            for _ in 0..10 {
                // A link is removed itself, never followed.
                let done = if std::fs::symlink_metadata(&folder).map_or(false, |m| m.file_type().is_symlink()) {
                    std::fs::remove_dir(&folder).or_else(|_| std::fs::remove_file(&folder))
                } else {
                    std::fs::remove_dir_all(&folder)
                };
                if done.is_ok() {
                    removed = true;
                    break;
                }
                stop_processes_in(&folder);
                std::thread::sleep(Duration::from_millis(500));
            }
            if !removed {
                return Err(format!("could not remove {}", folder.display()));
            }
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
