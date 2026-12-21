#![windows_subsystem = "windows"]

use std::{
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use bin_reader::{normalize_path, BinaryReader};

pub mod bin_reader;
mod pemma;
#[cfg(windows)]
mod ui;

#[cfg(windows)]
const APP_METADATA: &[u8] = include_bytes!("../app_metadata.toml");
#[cfg(not(windows))]
const APP_METADATA: &[u8] = &[];
const APP_METADATA_CONFIG: &str = "meta.toml";
const META_LINE_PREFIX_TIMESTAMP: &str = "timestamp = ";
const META_LINE_PREFIX_FILE: &str = "file = ";
const APP_PREFIX: &str = "rustdesk";
#[cfg(windows)]
#[allow(dead_code)]
const VERIFIED_UPDATE_FILE_PREFIX: &str = "rustdesk-verified-";
const APPNAME_RUNTIME_ENV_KEY: &str = "RUSTDESK_APPNAME";
#[cfg(windows)]
const SET_FOREGROUND_WINDOW_ENV_KEY: &str = "SET_FOREGROUND_WINDOW";

// The extraction directory follows whatever executable the payload asks for, so a
// custom client gets its own directory instead of sharing RustDesk's. Falls back to
// APP_PREFIX when no package is injected, which keeps stock builds unchanged.
fn app_dir_name(exe: &str) -> String {
    Path::new(&exe.replace('\\', "/"))
        .file_stem()
        .and_then(|stem| stem.to_str())
        .map(|stem| stem.trim().to_lowercase())
        .filter(|stem| !stem.is_empty())
        .unwrap_or_else(|| APP_PREFIX.to_owned())
}

fn is_timestamp_matches(dir: &Path, ts: &mut u64) -> bool {
    let Ok(app_metadata) = std::str::from_utf8(APP_METADATA) else {
        return true;
    };
    for line in app_metadata.lines() {
        if line.starts_with(META_LINE_PREFIX_TIMESTAMP) {
            if let Ok(stored_ts) = line.replace(META_LINE_PREFIX_TIMESTAMP, "").parse::<u64>() {
                *ts = stored_ts;
                break;
            }
        }
    }
    if *ts == 0 {
        return true;
    }

    if let Ok(content) = std::fs::read_to_string(dir.join(APP_METADATA_CONFIG)) {
        for line in content.lines() {
            if line.starts_with(META_LINE_PREFIX_TIMESTAMP) {
                if let Ok(stored_ts) = line.replace(META_LINE_PREFIX_TIMESTAMP, "").parse::<u64>() {
                    return *ts == stored_ts;
                }
            }
        }
    }
    false
}

pub(crate) fn write_meta(dir: &Path, ts: u64, package_paths: &[String]) {
    let meta_file = dir.join(APP_METADATA_CONFIG);
    let mut content = format!("{}{}\n", META_LINE_PREFIX_TIMESTAMP, ts);
    for path in package_paths {
        content.push_str(&format!("{}{}\n", META_LINE_PREFIX_FILE, path));
    }
    // Ignore is ok here
    let _ = std::fs::write(meta_file, content);
}

fn previous_package_files(dir: &Path) -> Vec<String> {
    let Ok(content) = std::fs::read_to_string(dir.join(APP_METADATA_CONFIG)) else {
        return Vec::new();
    };
    content
        .lines()
        .filter_map(|line| line.strip_prefix(META_LINE_PREFIX_FILE))
        .map(|path| path.trim().to_owned())
        .collect()
}

// meta.toml is plain text in a user-writable directory, and it now drives deletion,
// so the path is rebuilt from plain components rather than joined as written. A
// prefix, root or parent component would otherwise escape the extraction directory:
// Path::join replaces the base entirely when given an absolute path.
pub(crate) fn resolve_within(dir: &Path, relative: &str) -> Option<PathBuf> {
    use std::path::Component;
    let mut path = dir.to_path_buf();
    let mut any = false;
    for component in Path::new(&relative.replace('\\', "/")).components() {
        match component {
            Component::Normal(part) => {
                // A drive-relative name like "C:x" parses as Normal, and only a
                // Windows host would classify "C:/..." as a Prefix, so the colon is
                // rejected outright rather than relying on the host's parser.
                if part.to_string_lossy().contains(':') {
                    return None;
                }
                path.push(part);
                any = true;
            }
            Component::CurDir => {}
            _ => return None,
        }
    }
    if any {
        Some(path)
    } else {
        None
    }
}

// A customer who drops a branding asset gets a package without it, and the file
// would otherwise linger in an existing extraction and keep being used. The wipe
// cannot cover this: it is keyed on the packer's build timestamp, which is now the
// same for every customer of a release.
fn remove_dropped_package_files_with<F>(
    dir: &Path,
    current: &[String],
    mut remove_file: F,
) -> Vec<String>
where
    F: FnMut(&Path) -> std::io::Result<()>,
{
    let keep: std::collections::HashSet<String> =
        current.iter().map(|p| normalize_path(p)).collect();
    let mut failed = Vec::new();
    for previous in previous_package_files(dir) {
        if keep.contains(&normalize_path(&previous)) {
            continue;
        }
        let Some(path) = resolve_within(dir, &previous) else {
            continue;
        };
        if path.is_file() {
            println!("removing dropped {}", previous);
            if let Err(error) = remove_file(&path) {
                eprintln!("failed to remove dropped {}: {}", previous, error);
                failed.push(previous);
            }
        }
    }
    failed
}

fn remove_dropped_package_files(dir: &Path, current: &[String]) -> Vec<String> {
    remove_dropped_package_files_with(dir, current, |path| std::fs::remove_file(path))
}

fn setup(
    reader: BinaryReader,
    dir: Option<PathBuf>,
    clear: bool,
    _args: &Vec<String>,
    _ui: &mut bool,
) -> Option<PathBuf> {
    let dir = if let Some(dir) = dir {
        dir
    } else {
        // home dir
        if let Some(dir) = dirs::data_local_dir() {
            dir.join(app_dir_name(&reader.exe))
        } else {
            eprintln!("not found data local dir");
            return None;
        }
    };

    let mut ts = 0;
    if clear || !is_timestamp_matches(&dir, &mut ts) {
        #[cfg(windows)]
        if _args.is_empty() {
            *_ui = true;
            ui::setup();
        }
        std::fs::remove_dir_all(&dir).ok();
    }
    let mut metadata_paths = reader.package_paths.clone();
    metadata_paths.extend(remove_dropped_package_files(&dir, &reader.package_paths));
    for file in reader.files.iter() {
        if let Err(why) = file.write_to_file(&dir) {
            eprintln!("{}", why);
        }
    }
    write_meta(&dir, ts, &metadata_paths);
    #[cfg(linux)]
    reader.configure_permission(&dir);
    Some(dir.join(&reader.exe))
}

fn use_null_stdio() -> bool {
    #[cfg(windows)]
    {
        // When running in CMD on Windows 7, using Stdio::inherit() with spawn returns an "invalid handle" error.
        // Since using Stdio::null() didn’t cause any issues, and determining whether the program is launched from CMD or by double-clicking would require calling more APIs during startup, we also use Stdio::null() when launched by double-clicking on Windows 7.
        let is_windows_7 = is_windows_7();
        println!("is windows7: {}", is_windows_7);
        return is_windows_7;
    }
    #[cfg(not(windows))]
    false
}

#[cfg(windows)]
fn is_windows_7() -> bool {
    use windows::Wdk::System::SystemServices::RtlGetVersion;
    use windows::Win32::System::SystemInformation::OSVERSIONINFOW;

    unsafe {
        let mut version_info = OSVERSIONINFOW::default();
        version_info.dwOSVersionInfoSize = std::mem::size_of::<OSVERSIONINFOW>() as u32;

        if RtlGetVersion(&mut version_info).is_ok() {
            // Windows 7 is version 6.1
            println!(
                "Windows version: {}.{}",
                version_info.dwMajorVersion, version_info.dwMinorVersion
            );
            return version_info.dwMajorVersion == 6 && version_info.dwMinorVersion == 1;
        }
    }
    false
}

fn execute(path: PathBuf, args: Vec<String>, _ui: bool, stdin_text: Option<String>) {
    println!("executing {}", path.display());
    // setup env
    let exe = std::env::current_exe().unwrap_or_default();
    let exe_name = exe.file_name().unwrap_or_default();
    // run executable
    let mut cmd = Command::new(path);
    cmd.args(args);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(winapi::um::winbase::CREATE_NO_WINDOW);
        if _ui {
            cmd.env(SET_FOREGROUND_WINDOW_ENV_KEY, "1");
        }
    }

    cmd.env(APPNAME_RUNTIME_ENV_KEY, exe_name);
    if stdin_text.is_some() {
        // A Remote link goes to the program on its standard input, so it is on no command line.
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
    } else if use_null_stdio() {
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
    } else {
        cmd.stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit());
    }
    let mut _child = cmd.spawn();
    if let (Ok(child), Some(mut text)) = (_child.as_mut(), stdin_text) {
        use std::io::Write;
        if let Some(mut input) = child.stdin.take() {
            let _ = writeln!(input, "{}", text);
        }
        pemma::zero_string(&mut text);
    }

    #[cfg(windows)]
    if _ui {
        match _child {
            Ok(child) => unsafe {
                winapi::um::winuser::AllowSetForegroundWindow(child.id() as u32);
            },
            Err(e) => {
                eprintln!("{:?}", e);
            }
        }
    }
}

fn main() -> Result<(), String> {
    // Before anything else is loaded.
    #[cfg(windows)]
    pemma::harden_dll_search();
    let mut args: Vec<String> = Vec::new();
    let mut i = 0;
    for arg in std::env::args() {
        if i > 0 {
            args.push(arg);
        }
        i += 1;
    }
    // Before anything is unpacked or shown.
    if pemma::wants_version(&args) {
        pemma::print_version();
        return Ok(());
    }
    // Pemma Support: the commands are a short list. The installer's two are the single file's own
    // (and refuse, before touching the disk, unless elevated); everything else upstream has
    // (installing itself, updating itself, quick support, a viewer, `--elevate`) is refused here,
    // before anything is unpacked, and again by the program inside.
    #[cfg(windows)]
    {
        let service_command = pemma::is_service_command(&args);
        if service_command && !pemma::may_install() {
            pemma::out(
                "Pemma Support: this needs an elevated (Administrator) prompt, and nothing was changed",
            );
            // ERROR_ACCESS_DENIED: an installer can tell "not elevated" from a failure (1).
            std::process::exit(5);
        }
        if !service_command && !pemma_gate::commands::arguments_allowed(&args) {
            pemma::out(&format!("Pemma Support: unknown command {:?}", args.first()));
            std::process::exit(1);
        }
        // A process running as SYSTEM never shows a window, so it does not start the program that
        // would show one.
        if !service_command
            && pemma_gate::commands::shows_a_window(&args)
            && pemma_gate::install::running_as_system()
        {
            std::process::exit(1);
        }
    }
    // The staff viewer's link scheme: registered for the current user from here, by the file the
    // staff member downloaded (it is the one that knows where it is). Nothing is unpacked.
    #[cfg(windows)]
    if matches!(args.first().map(String::as_str), Some("--register-viewer") | Some("--unregister-viewer")) {
        if pemma_gate::install::running_as_system() {
            pemma::out("Pemma Support: not for the SYSTEM account");
            std::process::exit(5);
        }
        let result = if args[0] == "--register-viewer" {
            pemma::register_viewer()
        } else {
            pemma::unregister_viewer()
        };
        return match result {
            Ok(()) => {
                pemma::out("Pemma Support: done");
                Ok(())
            }
            Err(why) => {
                pemma::out(&format!("Pemma Support: {}", why));
                std::process::exit(1);
            }
        };
    }
    // The staff viewer opening a Remote link: never as SYSTEM or elevated. The link (it carries a
    // key) is taken out of this process's command line, and goes to the program on its standard
    // input, as `--view -`.
    #[allow(unused_mut)]
    let mut viewer_link: Option<String> = None;
    #[cfg(windows)]
    if pemma_gate::commands::is_viewer_launch(&args) {
        if !pemma_gate::commands::viewer_may_run(
            pemma_gate::install::running_as_system(),
            pemma_gate::install::running_elevated(),
        ) {
            pemma::out("Pemma Support: the viewer does not run with administrator rights");
            std::process::exit(5);
        }
        viewer_link = args.get(1).cloned();
        pemma::scrub_command_line();
        // This process's own copies of the link are overwritten too.
        for arg in args.iter_mut() {
            pemma::zero_string(arg);
        }
        args = vec!["--view".to_owned(), "-".to_owned()];
    }
    let mut ui = false;
    let reader = BinaryReader::new()?;
    #[cfg(windows)]
    if pemma::is_privileged_run(&args) {
        return privileged_run(reader, args);
    }
    if let Some(exe) = setup(reader, None, false, &args, &mut ui) {
        execute(exe, args, ui, viewer_link);
    }
    Ok(())
}

/// The privileged runs: the LocalSystem service's program, and the installer's commands. They
/// unpack only into a folder SYSTEM and Administrators alone can write, and refuse any other.
#[cfg(windows)]
fn privileged_run(reader: BinaryReader, args: Vec<String>) -> Result<(), String> {
    let mut ts = 0;
    let _ = is_timestamp_matches(Path::new(""), &mut ts);
    let name = pemma::folder_name(ts);
    let fail = |why: String| -> Result<(), String> {
        pemma::out(&format!("Pemma Support: {}", why));
        std::process::exit(1);
    };
    if args.first().map(String::as_str) == Some("--uninstall-service") {
        return match pemma::uninstall_service() {
            Ok(()) => {
                pemma::out("Pemma Support: service and files removed");
                Ok(())
            }
            Err(why) => fail(why),
        };
    }
    let dir = match pemma::unpack_protected(&reader, &name, ts) {
        Ok(dir) => dir,
        Err(why) => return fail(format!("refusing to run: {}", why)),
    };
    let exe = dir.join(reader.exe.trim_start_matches("./").trim_start_matches(".\\"));
    if args.first().map(String::as_str) == Some("--install-service") {
        if let Err(why) = pemma::install_service(&exe) {
            return fail(why);
        }
        pemma::remove_other_builds(&dir);
        pemma::out(&format!("Pemma Support: service installed and started from {}", dir.display()));
        return Ok(());
    }
    // Run as LocalSystem (the service's own copy): the same program, from the protected folder.
    execute(exe, args, false, None);
    Ok(())
}

#[cfg(windows)]
mod win {
    #[allow(dead_code)]
    pub(super) fn schedule_verified_update_cleanup() -> std::io::Result<()> {
        use windows::{
            core::{HSTRING, PCWSTR},
            Win32::Storage::FileSystem::{MoveFileExW, MOVEFILE_DELAY_UNTIL_REBOOT},
        };

        let current_exe = std::env::current_exe()?;
        let is_verified_update = current_exe
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| {
                name.starts_with(super::VERIFIED_UPDATE_FILE_PREFIX) && name.ends_with(".exe")
            });
        if !is_verified_update {
            return Ok(());
        }

        unsafe {
            MoveFileExW(
                &HSTRING::from(current_exe.as_path()),
                PCWSTR::null(),
                MOVEFILE_DELAY_UNTIL_REBOOT,
            )
        }
        .map_err(std::io::Error::other)
    }
}

#[cfg(test)]
mod meta_tests {
    use super::*;

    #[test]
    fn resolve_within_rejects_paths_that_escape() {
        let base = Path::new("/base");
        assert_eq!(
            resolve_within(base, "./data/logo.png"),
            Some(base.join("data").join("logo.png"))
        );
        assert_eq!(
            resolve_within(base, ".\\data\\logo.png"),
            Some(base.join("data").join("logo.png"))
        );
        // meta.toml is user-writable, so these must not reach remove_file.
        assert_eq!(resolve_within(base, "../../etc/passwd"), None);
        assert_eq!(resolve_within(base, "/etc/passwd"), None);
        assert_eq!(resolve_within(base, "C:\\Windows\\System32\\x.dll"), None);
        assert_eq!(resolve_within(base, "."), None);
        assert_eq!(resolve_within(base, ""), None);
    }
}
