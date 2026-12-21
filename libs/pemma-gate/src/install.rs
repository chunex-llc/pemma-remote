//! Where the single-file program puts what it unpacks, and the check that what runs from there is
//! still the unprivileged world's to read and nobody's but SYSTEM's and Administrators' to change.
//!
//! The program is one file. To run, it unpacks its application (Flutter engine, DLLs, assets) into a
//! folder. For anything privileged, that folder must be one only SYSTEM and Administrators can
//! write, created with a protected DACL, and it is checked again, with the same owner and DACL rule
//! as the session file's folders, before anything is run from it. A per-user or world-writable
//! temp folder would let any user replace what the SYSTEM service loads.

use std::path::{Path, PathBuf};

use crate::gate::Trust;
use crate::owner;

/// The name of the Windows service (and the name its program registers with).
pub const SERVICE_NAME: &str = "Pemma Support";
/// What a person sees in the service list.
pub const SERVICE_DISPLAY_NAME: &str = "Pemma Support";
pub const SERVICE_DESCRIPTION: &str = "Pemma Support remote screen";
/// The folder under ProgramData that holds the unpacked application, one folder per version.
pub const INSTALL_FOLDER: &str = "PemmaSupportRemote";

/// `%ProgramData%\PemmaSupportRemote` (Windows). Everything the service runs is under it.
#[cfg(windows)]
pub fn install_root() -> PathBuf {
    owner::win::program_data()
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
        .join(INSTALL_FOLDER)
}

/// The folder a privileged copy unpacks `version`'s files into.
#[cfg(windows)]
pub fn app_dir(version: &str) -> PathBuf {
    install_root().join(version)
}

/// Whether `dir` is one of the folders a privileged copy runs from: directly inside
/// [`install_root`].
#[cfg(windows)]
pub fn is_in_install_root(dir: &Path) -> bool {
    match (dir.parent(), std::fs::canonicalize(install_root())) {
        (Some(parent), Ok(root)) => std::fs::canonicalize(parent).map_or(false, |p| p == root),
        _ => false,
    }
}

/// Makes Administrators the owner of a file this program just wrote into a folder it made.
#[cfg(windows)]
pub fn make_owned_by_administrators(path: &Path) -> std::io::Result<()> {
    owner::win::set_owner_administrators(path)
}

/// `name` in the system folder (`C:\Windows\System32`), asked of the operating system, never of
/// the environment (a user's own `SystemRoot` or `PATH` would otherwise choose the program).
#[cfg(windows)]
pub fn system32(name: &str) -> PathBuf {
    owner::win::system_directory()
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows\System32"))
        .join(name)
}

/// Whether this process runs as LocalSystem (the service, or something it started).
#[cfg(windows)]
pub fn running_as_system() -> bool {
    owner::win::current_process_is_system()
}

/// Whether this process is elevated: an administrator's full token, or SYSTEM. The installer's
/// commands refuse to start otherwise, before they touch the disk.
#[cfg(windows)]
pub fn running_elevated() -> bool {
    owner::win::current_process_is_elevated()
}

/// Whether one folder (not the one above it) is a plain folder SYSTEM or Administrators own that
/// no other account can change.
pub fn folder_is_protected(dir: &Path) -> bool {
    owner::check_folder(dir, Trust::System).is_ok()
}

/// Moves a folder this program cannot trust out of the way, to a name beside it that nothing runs
/// from, and returns that name. The folder is then made again, protected, where it was: it is
/// never adopted and never left to block an install for ever.
pub fn move_aside(dir: &Path) -> std::io::Result<PathBuf> {
    let name = dir
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let aside = dir.with_file_name(format!("{}{}{}-{}", name, ASIDE_MARK, stamp, std::process::id()));
    std::fs::rename(dir, &aside)?;
    Ok(aside)
}

/// What [`move_aside`] puts between a folder's name and the time: the leftovers are found by it.
pub const ASIDE_MARK: &str = ".refused-";

/// Whether `path` (a program a staff member runs on their own PC) is somewhere only that user,
/// SYSTEM and Administrators can change: its folder, and the file itself. Registering the viewer's
/// link scheme points the browser at this program, so a folder another account could write would
/// let that account be run as the staff member.
#[cfg(windows)]
pub fn check_viewer_program(path: &Path) -> Result<(), String> {
    // Not a network path, and not a drive that can be taken away or is someone else's.
    let text = path.to_string_lossy();
    if text.starts_with(r"\\") {
        return Err(format!("{}: a network path", path.display()));
    }
    {
        use winapi::um::fileapi::GetDriveTypeW;
        let root: Vec<u16> = text.chars().take(3).collect::<String>().encode_utf16().chain(std::iter::once(0)).collect();
        // DRIVE_FIXED
        if unsafe { GetDriveTypeW(root.as_ptr()) } != 3 {
            return Err(format!("{}: not on a fixed drive", path.display()));
        }
    }
    let dir = path.parent().ok_or_else(|| "the program has no folder".to_owned())?;
    // The folders above it too: whoever can rename one of them can swap the program.
    for above in dir.ancestors().skip(1) {
        if above.as_os_str().is_empty() {
            continue;
        }
        owner::check_ancestor_for_user(above).map_err(|why| format!("{}: {}", above.display(), why))?;
    }
    owner::check_folder_for_user(dir).map_err(|why| format!("{}: {}", dir.display(), why))?;
    let file = open_for_check(path).map_err(|e| format!("{}: cannot open: {}", path.display(), e))?;
    owner::check_file_for_user(&file).map_err(|why| format!("{}: {}", path.display(), why))
}

/// What a folder must be to run privileged code from: a plain folder owned by SYSTEM or
/// Administrators that no other account can change. Checks `dir` and the folder it is in.
/// (Unix: root-owned and not writable by group or others.)
pub fn check_install_folder(dir: &Path) -> Result<(), String> {
    owner::check_folder(dir, Trust::System)
        .map_err(|why| format!("{}: {}", dir.display(), why))?;
    if let Some(parent) = dir.parent() {
        owner::check_folder(parent, Trust::System)
            .map_err(|why| format!("{}: {}", parent.display(), why))?;
    }
    Ok(())
}

/// The same rule for one file in such a folder: owner, DACL, and exactly one link.
pub fn check_install_file(path: &Path) -> Result<(), String> {
    let file = open_for_check(path).map_err(|e| format!("{}: cannot open: {}", path.display(), e))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("{}: cannot stat: {}", path.display(), e))?;
    if !meta.is_file() {
        return Err(format!("{}: not a plain file", path.display()));
    }
    owner::check_file(&file, &meta, Trust::System)
        .map_err(|why| format!("{}: {}", path.display(), why))
}

#[cfg(windows)]
fn open_for_check(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::windows::fs::OpenOptionsExt;
    // Not following a link; shared for read and write but not delete.
    std::fs::OpenOptions::new()
        .read(true)
        .share_mode(0x1 | 0x2)
        .custom_flags(0x0020_0000)
        .open(path)
}

#[cfg(unix)]
fn open_for_check(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
}

/// Creates `path` (and the folders above it that are missing, each protected the same way) as a
/// folder only SYSTEM and Administrators can change; everyone else may read and run what is in it
/// (the connection window and the tray run as the user). Fails if `path` already exists: an
/// existing folder is checked, never adopted.
#[cfg(windows)]
pub fn create_protected_dir(path: &Path) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.exists() {
            create_protected_dir(parent)?;
        }
    }
    owner::win::create_protected_dir(path)
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn a_staff_members_own_folder_is_a_place_to_register_the_viewer_from() {
        // Their own temp folder: they can write it, nobody else can.
        let dir = tempfile::tempdir().unwrap();
        let program = dir.path().join("pemma-support-remote.exe");
        std::fs::write(&program, b"x").unwrap();
        let result = check_viewer_program(&program);
        assert!(result.is_ok(), "{:?}", result);
        // A folder made under ProgramData is writable by every user (it inherits that): no.
        let shared = std::path::PathBuf::from(std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into()))
            .join(format!("pemma-viewer-test-{}", std::process::id()));
        std::fs::create_dir(&shared).unwrap();
        let program = shared.join("pemma-support-remote.exe");
        std::fs::write(&program, b"x").unwrap();
        let refused = check_viewer_program(&program);
        std::fs::remove_dir_all(&shared).ok();
        assert!(refused.is_err(), "a folder every user can write was accepted");
    }

    #[test]
    fn a_folder_under_program_files_is_a_place_to_register_the_viewer_from() {
        // Made as an elevated administrator would (an installer's folder); skipped where this
        // process cannot write there.
        let base = std::path::PathBuf::from(std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".into()));
        let folder = base.join(format!("pemma-viewer-test-{}", std::process::id()));
        if std::fs::create_dir(&folder).is_err() {
            return;
        }
        let program = folder.join("pemma-support-remote.exe");
        let written = std::fs::write(&program, b"x");
        let result = written.map(|_| check_viewer_program(&program));
        std::fs::remove_dir_all(&folder).ok();
        if let Ok(result) = result {
            assert!(result.is_ok(), "{:?}", result);
        }
    }

    #[test]
    fn a_network_path_or_a_removable_drive_is_not_a_place_to_register_the_viewer_from() {
        let unc = std::path::Path::new(r"\\server\share\pemma-support-remote.exe");
        let refused = check_viewer_program(unc);
        assert!(refused.unwrap_err().contains("network"), "a network path was not refused as one");
        let verbatim = std::path::Path::new(r"\\?\UNC\server\share\pemma-support-remote.exe");
        assert!(check_viewer_program(verbatim).is_err());
    }

    #[test]
    fn an_untrusted_folder_is_moved_aside_and_made_again() {
        let base = tempfile::tempdir().unwrap();
        let root = base.path().join("PemmaSupportRemote");
        // What a user could pre-create: an ordinary folder, owned by them.
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("planted.dll"), b"x").unwrap();
        assert!(!folder_is_protected(&root));
        let aside = move_aside(&root).unwrap();
        assert!(aside.join("planted.dll").exists());
        assert!(aside.to_string_lossy().contains(ASIDE_MARK));
        assert!(!root.exists());
        create_protected_dir(&root).unwrap();
        assert!(folder_is_protected(&root));
    }

    #[test]
    fn a_protected_folder_made_by_us_passes_our_own_check() {
        let base = tempfile::tempdir().unwrap();
        let root = base.path().join("PemmaSupportRemote");
        let app = root.join("0.1.0");
        create_protected_dir(&app).unwrap();
        // Both levels were made protected, so the check on the app folder (and its parent) holds
        // where an administrator or SYSTEM created them.
        let result = check_install_folder(&app);
        assert!(result.is_ok(), "{:?}", result);
        let file = app.join("a.dll");
        std::fs::write(&file, b"x").unwrap();
        // A file the process writes belongs to whoever runs it; the unpacker makes it ours.
        make_owned_by_administrators(&file).unwrap();
        let result = check_install_file(&file);
        assert!(result.is_ok(), "{:?}", result);
        assert!(create_protected_dir(&app).is_err(), "an existing folder is never adopted");
    }

    #[test]
    fn an_ordinary_folder_is_refused() {
        // A temp folder inherits what the user's profile grants; it is not a place to run from.
        let dir = tempfile::tempdir().unwrap();
        assert!(check_install_folder(dir.path()).is_err());
    }
}

#[cfg(all(test, unix))]
mod unix_tests {
    use super::*;

    #[test]
    fn a_folder_owned_by_an_ordinary_user_is_refused() {
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        assert!(check_install_folder(dir.path()).is_err());
    }
}
