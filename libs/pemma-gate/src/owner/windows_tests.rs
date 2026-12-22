//! The owner and DACL checks, against real folders and files (Windows; the CI runners are
//! administrators).

use super::win::*;
use std::path::{Path, PathBuf};
use std::os::windows::io::AsRawHandle;
use std::process::Command;

const SYSTEM: &str = "*S-1-5-18";
const ADMINS: &str = "*S-1-5-32-544";
const USERS: &str = "*S-1-5-32-545";

/// A well-known SID, as the buffer `sid_is` compares against.
fn sid_of(kind: u32) -> Vec<u8> {
    use winapi::um::securitybaseapi::CreateWellKnownSid;
    let mut buf = vec![0u8; 68];
    let mut len = 68u32;
    let ok = unsafe {
        CreateWellKnownSid(kind as _, std::ptr::null_mut(), buf.as_mut_ptr() as _, &mut len)
    };
    assert_ne!(ok, 0);
    buf
}

/// Runs icacls; these tests run as an administrator on the CI runners.
fn icacls(args: &[&str]) {
    let out = Command::new("icacls").args(args).output().expect("icacls");
    assert!(
        out.status.success(),
        "icacls {:?}: {}{}",
        args,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn s(p: &Path) -> String {
    p.to_str().unwrap().to_owned()
}

/// icacls leaves an explicit full-control entry for the account that ran it (the runner's
/// administrator), which is rightly refused: remove it, leaving SYSTEM and Administrators (the
/// test process holds the latter).
fn strip_current_user(path: &Path) {
    let who = format!(
        "{}\\{}",
        std::env::var("USERDOMAIN").unwrap_or_default(),
        std::env::var("USERNAME").unwrap_or_default()
    );
    // Fine if there is no such entry.
    let _ = Command::new("icacls").arg(path).args(["/remove:g", &who]).output();
}

/// A folder only SYSTEM and Administrators can change; everyone else reads.
fn protected_folder() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let p = s(dir.path());
    icacls(&[&p, "/inheritance:r", "/grant:r", &format!("{SYSTEM}:(OI)(CI)F"), &format!("{ADMINS}:(OI)(CI)F"), &format!("{USERS}:(OI)(CI)RX")]);
    strip_current_user(dir.path());
    dir
}

fn protected_file(dir: &Path) -> PathBuf {
    let path = dir.join("file.json");
    std::fs::write(&path, "{}").unwrap();
    let p = s(&path);
    icacls(&[&p, "/inheritance:r", "/grant:r", &format!("{SYSTEM}:F"), &format!("{ADMINS}:F"), &format!("{USERS}:R")]);
    strip_current_user(&path);
    path
}

/// The access list as icacls prints it, for a failure message.
fn dump(path: &Path) -> String {
    let out = Command::new("icacls").arg(path).output().expect("icacls");
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn folder_dacl(path: &Path) -> Result<(), Why> {
    let dir = open_folder(path).unwrap();
    dacl_of_handle_is_safe(dir.as_raw_handle() as _, Kind::Folder)
}

fn file_dacl(path: &Path) -> Result<(), Why> {
    let file = std::fs::File::open(path).unwrap();
    dacl_of_handle_is_safe(file.as_raw_handle() as _, Kind::File)
}

#[test]
fn only_system_and_administrators_are_trusted_owners() {
    let trusted = |kind| is_trusted_sid(sid_of(kind).as_mut_ptr() as _);
    assert!(trusted(WIN_LOCAL_SYSTEM_SID));
    assert!(trusted(WIN_BUILTIN_ADMINISTRATORS_SID));
    assert!(!trusted(WIN_WORLD_SID));
    assert!(!trusted(WIN_BUILTIN_USERS_SID));
}

#[test]
fn a_properly_protected_folder_and_file_are_accepted() {
    let dir = protected_folder();
    let file = protected_file(dir.path());
    assert_eq!(folder_dacl(dir.path()), Ok(()), "{}", dump(dir.path()));
    assert_eq!(file_dacl(&file), Ok(()), "{}", dump(&file));
}

#[test]
fn a_folder_that_lets_users_add_files_or_change_it_is_refused() {
    // add file, add subdirectory, delete child, delete, change permissions, take ownership
    for right in ["WD", "AD", "DC", "WA", "WEA", "D", "WDAC", "WO", "GW", "GA"] {
        let dir = protected_folder();
        icacls(&[&s(dir.path()), "/grant", &format!("{USERS}:({right})")]);
        assert!(matches!(folder_dacl(dir.path()), Err(Why::WritableBy(..))), "{}", right);
    }
}

#[test]
fn rights_that_only_inherit_or_only_read_do_not_refuse_a_folder() {
    let dir = protected_folder();
    // Users may create files in what is made inside later, but not in this folder.
    icacls(&[&s(dir.path()), "/grant", &format!("{USERS}:(OI)(CI)(IO)(WD)")]);
    assert_eq!(folder_dacl(dir.path()), Ok(()), "{}", dump(dir.path()));
}

#[test]
fn a_file_that_users_can_write_is_refused() {
    // write data, append, write attributes, write extended attributes, delete, change
    // permissions, take ownership
    for right in ["WD", "AD", "WA", "WEA", "D", "WDAC", "WO", "GW", "GA"] {
        let dir = protected_folder();
        let file = protected_file(dir.path());
        icacls(&[&s(&file), "/grant", &format!("{USERS}:({right})")]);
        assert!(matches!(file_dacl(&file), Err(Why::WritableBy(..))), "{}", right);
    }
}

#[test]
fn a_hard_linked_file_is_refused() {
    let dir = protected_folder();
    let file = protected_file(dir.path());
    let f = std::fs::File::open(&file).unwrap();
    assert_eq!(link_count(f.as_raw_handle() as _).unwrap(), 1);
    std::fs::hard_link(&file, dir.path().join("elsewhere.json")).unwrap();
    assert_eq!(link_count(f.as_raw_handle() as _).unwrap(), 2);
    let f2 = std::fs::File::open(&file).unwrap();
    let meta = f2.metadata().unwrap();
    assert_eq!(
        crate::owner::check_file(&f2, &meta),
        Err("the file has more than one link")
    );
}

#[test]
fn a_junction_in_place_of_a_folder_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("target");
    std::fs::create_dir(&target).unwrap();
    let link = dir.path().join("link");
    let out = Command::new("cmd")
        .args(["/C", "mklink", "/J", &s(&link), &s(&target)])
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stdout));
    assert_eq!(
        crate::owner::check_folder(&link),
        Err("the folder is not a plain folder")
    );
}

#[test]
fn the_owner_of_an_open_file_and_folder_can_be_read() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("f");
    let file = std::fs::File::create(&path).unwrap();
    // Who owns it depends on the account running the test; reading it must work.
    owner_is_trusted(file.as_raw_handle() as _).unwrap();
        }

#[test]
fn program_data_comes_from_the_shell() {
    let base = program_data().expect("FOLDERID_ProgramData");
    assert!(base.is_absolute());
}

/// Makes `path` what the installer should: SYSTEM and Administrators full control, everyone
/// else read only, nothing inherited, owned by Administrators.
fn protect(path: &Path) {
    let p = s(path);
    icacls(&[&p, "/inheritance:r", "/grant:r", &format!("{SYSTEM}:(OI)(CI)F"), &format!("{ADMINS}:(OI)(CI)F"), &format!("{USERS}:(OI)(CI)RX")]);
    strip_current_user(path);
    icacls(&[&p, "/setowner", "Administrators"]);
}

#[test]
fn the_hosts_policy_admits_a_protected_folder_owned_by_administrators() {
    let base = tempfile::tempdir().unwrap();
    let folder = base.path().join("folder");
    std::fs::create_dir(&folder).unwrap();
    protect(&folder);
    assert_eq!(crate::owner::check_folder(&folder), Ok(()), "{}", dump(&folder));
}

#[test]
fn a_users_writable_folder_is_refused_even_when_administrators_own_it() {
    let base = tempfile::tempdir().unwrap();
    let folder = base.path().join("folder");
    std::fs::create_dir(&folder).unwrap();
    protect(&folder);
    icacls(&[&s(&folder), "/grant", &format!("{USERS}:(OI)(CI)(WD)")]);
    assert!(crate::owner::check_folder(&folder).is_err());
}
