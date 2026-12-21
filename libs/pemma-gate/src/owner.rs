//! Who owns `session.json` and its folder.
//!
//! The file is believed because the updater service wrote it. If a standard user could create
//! the folder (it is missing, or made with inherited ProgramData permissions) and write their own
//! file there, the gate would admit them, so the owner of the open file and of its folder must be
//! a trusted account.

use std::fs::{File, Metadata};
use std::path::Path;

use crate::gate::Trust;

/// `why` is a short reason for the log.
pub(crate) type Check = Result<(), &'static str>;

#[cfg(unix)]
pub(crate) fn check_file(file: &File, meta: &Metadata, trust: Trust) -> Check {
    let _ = file;
    check_unix(meta, trust, "file")
}

#[cfg(unix)]
pub(crate) fn check_folder(path: &Path, trust: Trust) -> Check {
    // symlink_metadata: a link in place of the folder is not a folder.
    let meta = std::fs::symlink_metadata(path).map_err(|_| "cannot stat the folder")?;
    if !meta.is_dir() {
        return Err("the folder is not a plain folder");
    }
    check_unix(&meta, trust, "folder")
}

#[cfg(unix)]
fn check_unix(meta: &Metadata, trust: Trust, what: &'static str) -> Check {
    use std::os::unix::fs::MetadataExt;
    if trust == Trust::AnyOwner {
        return Ok(());
    }
    let wanted = match trust {
        Trust::System => 0,
        Trust::Uid(uid) => uid,
        Trust::AnyOwner => unreachable!(),
    };
    if meta.uid() != wanted {
        return Err(match what {
            "file" => "the file is not owned by a trusted account",
            _ => "the folder is not owned by a trusted account",
        });
    }
    // Writable by group or others: someone else could replace it.
    if meta.mode() & 0o022 != 0 {
        return Err(match what {
            "file" => "the file is writable by group or others",
            _ => "the folder is writable by group or others",
        });
    }
    Ok(())
}

#[cfg(windows)]
pub(crate) fn check_file(file: &File, _meta: &Metadata, trust: Trust) -> Check {
    use std::os::windows::io::AsRawHandle;
    if trust == Trust::AnyOwner {
        return Ok(());
    }
    match win::owner_is_trusted(file.as_raw_handle() as _) {
        Ok(true) => Ok(()),
        Ok(false) => Err("the file is not owned by SYSTEM or Administrators"),
        Err(_) => Err("cannot read the file's owner"),
    }
}

#[cfg(windows)]
pub(crate) fn check_folder(path: &Path, trust: Trust) -> Check {
    use std::os::windows::{fs::MetadataExt, fs::OpenOptionsExt, io::AsRawHandle};
    if trust == Trust::AnyOwner {
        return Ok(());
    }
    // BACKUP_SEMANTICS opens a directory; OPEN_REPARSE_POINT opens a link itself, refused below.
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    let dir = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .map_err(|_| "cannot open the folder")?;
    let meta = dir.metadata().map_err(|_| "cannot stat the folder")?;
    if !meta.is_dir() || meta.file_attributes() & 0x400 != 0 {
        return Err("the folder is not a plain folder");
    }
    match win::owner_is_trusted(dir.as_raw_handle() as _) {
        Ok(true) => Ok(()),
        Ok(false) => Err("the folder is not owned by SYSTEM or Administrators"),
        Err(_) => Err("cannot read the folder's owner"),
    }
}

#[cfg(windows)]
pub(crate) mod win {
    use std::ptr::null_mut;

    use winapi::shared::minwindef::DWORD;
    use winapi::um::accctrl::SE_FILE_OBJECT;
    use winapi::um::aclapi::GetSecurityInfo;
    use winapi::um::securitybaseapi::{CreateWellKnownSid, EqualSid};
    use winapi::um::winbase::LocalFree;
    use winapi::um::winnt::{OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID};

    // WELL_KNOWN_SID_TYPE values (winnt.h).
    pub(crate) const WIN_WORLD_SID: u32 = 1;
    pub(crate) const WIN_LOCAL_SYSTEM_SID: u32 = 22;
    pub(crate) const WIN_BUILTIN_ADMINISTRATORS_SID: u32 = 26;
    pub(crate) const WIN_BUILTIN_USERS_SID: u32 = 27;
    /// SECURITY_MAX_SID_SIZE.
    const MAX_SID: usize = 68;

    /// Whether `sid` is the well-known SID of `kind`.
    pub(crate) fn sid_is(kind: u32, sid: PSID) -> bool {
        let mut buf = [0u8; MAX_SID];
        let mut len = MAX_SID as DWORD;
        unsafe {
            CreateWellKnownSid(kind as _, null_mut(), buf.as_mut_ptr() as PSID, &mut len) != 0
                && EqualSid(buf.as_mut_ptr() as PSID, sid) != 0
        }
    }

    pub(crate) fn is_trusted_sid(sid: PSID) -> bool {
        sid_is(WIN_LOCAL_SYSTEM_SID, sid) || sid_is(WIN_BUILTIN_ADMINISTRATORS_SID, sid)
    }

    /// Reads the owner of the object behind the open handle, and says whether it is SYSTEM or
    /// Administrators.
    pub(crate) fn owner_is_trusted(handle: winapi::shared::ntdef::HANDLE) -> std::io::Result<bool> {
        let mut owner: PSID = null_mut();
        let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
        let status = unsafe {
            GetSecurityInfo(
                handle,
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION,
                &mut owner,
                null_mut(),
                null_mut(),
                null_mut(),
                &mut descriptor,
            )
        };
        if status != 0 {
            return Err(std::io::Error::from_raw_os_error(status as i32));
        }
        let trusted = !owner.is_null() && is_trusted_sid(owner);
        unsafe { LocalFree(descriptor as _) };
        Ok(trusted)
    }

    /// `FOLDERID_ProgramData`, or `None` if the shell cannot say.
    pub(crate) fn program_data() -> Option<std::path::PathBuf> {
        use std::os::windows::ffi::OsStringExt;
        use winapi::shared::winerror::S_OK;
        use winapi::um::combaseapi::CoTaskMemFree;
        use winapi::um::knownfolders::FOLDERID_ProgramData;
        use winapi::um::shlobj::SHGetKnownFolderPath;
        let mut raw: winapi::shared::ntdef::PWSTR = null_mut();
        let hr = unsafe { SHGetKnownFolderPath(&FOLDERID_ProgramData, 0, null_mut(), &mut raw) };
        let path = if hr == S_OK && !raw.is_null() {
            let mut len = 0;
            while unsafe { *raw.add(len) } != 0 {
                len += 1;
            }
            let wide = unsafe { std::slice::from_raw_parts(raw, len) };
            Some(std::path::PathBuf::from(std::ffi::OsString::from_wide(wide)))
        } else {
            None
        };
        if !raw.is_null() {
            unsafe { CoTaskMemFree(raw as _) };
        }
        path
    }
}
