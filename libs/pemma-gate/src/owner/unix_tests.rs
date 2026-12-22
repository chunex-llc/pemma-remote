//! The owner and mode checks of the install folder (Unix), against real folders and files. The
//! tests cannot run as root, so they name their own user as the trusted owner; the rule is the same.

use super::*;
use std::os::unix::fs::PermissionsExt;

fn me() -> u32 {
    unsafe { libc::geteuid() }
}

fn set_mode(path: &Path, mode: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

#[test]
fn a_folder_writable_by_group_or_others_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    for mode in [0o775, 0o757, 0o777, 0o770 | 0o002] {
        set_mode(dir.path(), mode);
        assert_eq!(
            check_folder_owned_by(dir.path(), me()),
            Err("the folder is writable by group or others"),
            "{:o}",
            mode
        );
    }
    set_mode(dir.path(), 0o755);
    assert_eq!(check_folder_owned_by(dir.path(), me()), Ok(()));
}

#[test]
fn a_file_writable_by_group_or_others_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("program");
    std::fs::write(&path, "x").unwrap();
    for mode in [0o664, 0o666, 0o620, 0o602] {
        set_mode(&path, mode);
        let file = File::open(&path).unwrap();
        let meta = file.metadata().unwrap();
        assert_eq!(
            check_unix(&meta, "file", me()),
            Err("the file is writable by group or others"),
            "{:o}",
            mode
        );
    }
    set_mode(&path, 0o755);
    let file = File::open(&path).unwrap();
    assert_eq!(check_unix(&file.metadata().unwrap(), "file", me()), Ok(()));
}

#[test]
fn a_link_in_place_of_a_folder_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("target");
    std::fs::create_dir(&target).unwrap();
    set_mode(&target, 0o755);
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    assert_eq!(check_folder_owned_by(&link, me()), Err("the folder is not a plain folder"));
}

#[test]
fn a_folder_or_file_of_another_owner_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    set_mode(dir.path(), 0o755);
    let other = me().wrapping_add(1);
    assert_eq!(
        check_folder_owned_by(dir.path(), other),
        Err("the folder is not owned by a trusted account")
    );
    let path = dir.path().join("program");
    std::fs::write(&path, "x").unwrap();
    set_mode(&path, 0o755);
    let file = File::open(&path).unwrap();
    assert_eq!(
        check_unix(&file.metadata().unwrap(), "file", other),
        Err("the file is not owned by a trusted account")
    );
}

#[test]
fn the_hosts_own_policy_wants_root_and_refuses_a_folder_a_user_made() {
    if me() == 0 {
        return; // As root the folder below would be root's own.
    }
    let dir = tempfile::tempdir().unwrap();
    set_mode(dir.path(), 0o755);
    assert_eq!(check_folder(dir.path()), Err("the folder is not owned by a trusted account"));
    assert!(crate::install::check_install_folder(dir.path()).is_err());
}
