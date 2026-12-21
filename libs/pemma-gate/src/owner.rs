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

/// The folders the session file is in, kept open while it is read and deleted.
#[cfg(unix)]
pub(crate) struct Pins;

/// `{updater}` then `remote`, checked. Unix: their owner and write bits (renaming either needs
/// write access to the folder above, which the same rule covers).
#[cfg(unix)]
pub(crate) fn pin_folders(file: &Path, trust: Trust) -> Result<Pins, &'static str> {
    let remote = file.parent().ok_or("the session file has no folder")?;
    let updater = remote.parent().ok_or("the session folder has no parent")?;
    check_folder(updater, trust)?;
    check_folder(remote, trust)?;
    Ok(Pins)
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
    let wanted = match trust {
        Trust::System => 0,
        #[cfg(any(test, feature = "test-hooks"))]
        Trust::Uid(uid) => uid,
        #[cfg(any(test, feature = "test-hooks"))]
        Trust::AnyOwner => return Ok(()),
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
    #[cfg(any(test, feature = "test-hooks"))]
    if trust == Trust::AnyOwner {
        return Ok(());
    }
    let _ = trust;
    let handle = file.as_raw_handle() as _;
    // A hard link puts the same file under a name in a folder its writer controls.
    match win::link_count(handle) {
        Ok(1) => {}
        Ok(_) => return Err("the file has more than one link"),
        Err(_) => return Err("cannot read the file's link count"),
    }
    win::check_object(handle, win::Kind::File).map_err(|why| why.for_file())
}

/// The folders the session file is in, kept open while it is read and deleted. Opened without
/// delete sharing, so neither can be renamed or deleted while the handles are held.
#[cfg(windows)]
pub(crate) struct Pins {
    _folders: Vec<File>,
}

/// `{updater}` then `remote`: each opened by handle without following a link, held, and checked
/// (owner and DACL) through that same handle.
#[cfg(windows)]
pub(crate) fn pin_folders(file: &Path, trust: Trust) -> Result<Pins, &'static str> {
    let remote = file.parent().ok_or("the session file has no folder")?;
    let updater = remote.parent().ok_or("the session folder has no parent")?;
    let mut folders = Vec::with_capacity(2);
    for path in [updater, remote] {
        folders.push(open_checked_folder(path, trust)?);
    }
    Ok(Pins { _folders: folders })
}

#[cfg(windows)]
fn open_checked_folder(path: &Path, trust: Trust) -> Result<File, &'static str> {
    use std::os::windows::io::AsRawHandle;
    let dir = win::open_folder(path)?;
    #[cfg(any(test, feature = "test-hooks"))]
    if trust == Trust::AnyOwner {
        return Ok(dir);
    }
    let _ = trust;
    win::check_object(dir.as_raw_handle() as _, win::Kind::Folder).map_err(|why| why.for_folder())?;
    Ok(dir)
}

#[cfg(windows)]
pub(crate) fn check_folder(path: &Path, trust: Trust) -> Check {
    open_checked_folder(path, trust).map(|_| ())
}

/// A folder only the current user, SYSTEM and Administrators can change (Windows).
#[cfg(windows)]
pub(crate) fn check_folder_for_user(path: &Path) -> Check {
    use std::os::windows::io::AsRawHandle;
    let dir = win::open_folder(path)?;
    win::check_object_for_user(dir.as_raw_handle() as _, win::Kind::Folder).map_err(|why| why.for_folder())
}

/// A folder above a program: nobody but the user, SYSTEM, Administrators (and Windows' own installer)
/// can replace what is under it (Windows).
#[cfg(windows)]
pub(crate) fn check_ancestor_for_user(path: &Path) -> Check {
    use std::os::windows::io::AsRawHandle;
    let dir = win::open_folder(path)?;
    win::check_ancestor_for_user(dir.as_raw_handle() as _).map_err(|why| why.for_folder())
}

/// A file only the current user, SYSTEM and Administrators can change (Windows).
#[cfg(windows)]
pub(crate) fn check_file_for_user(file: &File) -> Check {
    use std::os::windows::io::AsRawHandle;
    win::check_object_for_user(file.as_raw_handle() as _, win::Kind::File).map_err(|why| why.for_file())
}

#[cfg(windows)]
pub(crate) mod win {
    use std::fs::File;
    use std::mem::{size_of, zeroed};
    use std::path::Path;
    use std::ptr::null_mut;

    use winapi::shared::minwindef::{DWORD, LPVOID};
    use winapi::shared::ntdef::HANDLE;
    use winapi::um::accctrl::SE_FILE_OBJECT;
    use winapi::um::aclapi::GetSecurityInfo;
    use winapi::um::fileapi::{GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION};
    use winapi::um::securitybaseapi::{CreateWellKnownSid, EqualSid, GetAce, GetAclInformation};
    use winapi::um::winbase::LocalFree;
    use winapi::um::winnt::{
        ACL_SIZE_INFORMATION, DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION,
        PSECURITY_DESCRIPTOR, PSID,
    };

    // WELL_KNOWN_SID_TYPE values (winnt.h).
    #[cfg(test)]
    pub(crate) const WIN_WORLD_SID: u32 = 1;
    pub(crate) const WIN_LOCAL_SYSTEM_SID: u32 = 22;
    pub(crate) const WIN_BUILTIN_ADMINISTRATORS_SID: u32 = 26;
    #[cfg(test)]
    pub(crate) const WIN_BUILTIN_USERS_SID: u32 = 27;
    /// SECURITY_MAX_SID_SIZE.
    const MAX_SID: usize = 68;

    // Access rights (winnt.h). On a folder 0x2 is FILE_ADD_FILE and 0x4 FILE_ADD_SUBDIRECTORY;
    // on a file the same bits are FILE_WRITE_DATA and FILE_APPEND_DATA.
    const FILE_WRITE_DATA: u32 = 0x0002;
    const FILE_APPEND_DATA: u32 = 0x0004;
    const FILE_WRITE_EA: u32 = 0x0010;
    const FILE_DELETE_CHILD: u32 = 0x0040;
    const FILE_WRITE_ATTRIBUTES: u32 = 0x0100;
    const DELETE: u32 = 0x0001_0000;
    const WRITE_DAC: u32 = 0x0004_0000;
    const WRITE_OWNER: u32 = 0x0008_0000;
    const GENERIC_ALL: u32 = 0x1000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    /// What would let someone other than SYSTEM or Administrators change a folder or what is in it.
    const FOLDER_WRITE: u32 = FILE_WRITE_DATA
        | FILE_APPEND_DATA
        | FILE_DELETE_CHILD
        | FILE_WRITE_ATTRIBUTES
        | FILE_WRITE_EA
        | DELETE
        | WRITE_DAC
        | WRITE_OWNER
        | GENERIC_WRITE
        | GENERIC_ALL;
    /// The same for a file.
    const FILE_WRITE: u32 = FOLDER_WRITE;

    const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
    const ACCESS_DENIED_ACE_TYPE: u8 = 1;
    const INHERIT_ONLY_ACE: u8 = 0x08;

    #[repr(C)]
    struct AceHeader {
        ace_type: u8,
        ace_flags: u8,
        ace_size: u16,
    }

    /// ACCESS_ALLOWED_ACE: the SID follows `mask`, starting at `sid_start`.
    #[repr(C)]
    struct AllowedAce {
        header: AceHeader,
        mask: u32,
        // The SID follows, from offset 8.
        sid_start: u32,
    }

    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub(crate) enum Kind {
        File,
        Folder,
    }

    /// Why an object was refused, said once for a file and once for a folder.
    #[derive(Debug, PartialEq, Eq)]
    pub(crate) enum Why {
        Owner,
        CannotRead,
        NullDacl,
        UnknownAce,
        /// An allow entry (its mask and flags) for an account that is not SYSTEM or Administrators.
        WritableBy(u32, u8),
    }

    impl Why {
        pub(crate) fn for_file(self) -> &'static str {
            match self {
                Why::Owner => "the file is not owned by SYSTEM or Administrators",
                Why::CannotRead => "cannot read the file's owner and permissions",
                Why::NullDacl => "the file has no access list",
                Why::UnknownAce => "the file's access list has an entry this check does not know",
                Why::WritableBy(..) => "the file can be written by an account other than SYSTEM or Administrators",
            }
        }

        pub(crate) fn for_folder(self) -> &'static str {
            match self {
                Why::Owner => "the folder is not owned by SYSTEM or Administrators",
                Why::CannotRead => "cannot read the folder's owner and permissions",
                Why::NullDacl => "the folder has no access list",
                Why::UnknownAce => "the folder's access list has an entry this check does not know",
                Why::WritableBy(..) => "the folder can be changed by an account other than SYSTEM or Administrators",
            }
        }
    }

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

    /// Opens a folder by handle, without following a link: a junction or symlink is opened itself
    /// and refused.
    pub(crate) fn open_folder(path: &Path) -> Result<File, &'static str> {
        use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
        // BACKUP_SEMANTICS opens a directory; OPEN_REPARSE_POINT opens a link itself.
        const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        // Share read and write but not delete: while this handle is open the folder cannot be
        // renamed or removed.
        const FILE_SHARE_READ_WRITE: u32 = 0x1 | 0x2;
        let dir = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ_WRITE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
            .map_err(|_| "cannot open the folder")?;
        let meta = dir.metadata().map_err(|_| "cannot stat the folder")?;
        if !meta.is_dir() || meta.file_attributes() & 0x400 != 0 {
            return Err("the folder is not a plain folder");
        }
        Ok(dir)
    }

    /// `nNumberOfLinks` of the open file.
    pub(crate) fn link_count(handle: HANDLE) -> std::io::Result<u32> {
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { zeroed() };
        if unsafe { GetFileInformationByHandle(handle, &mut info) } == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(info.nNumberOfLinks)
    }

    /// The owner of the open object must be SYSTEM or Administrators, and its DACL must not let any
    /// other account change it (or, for a folder, what is in it). Any error refuses.
    pub(crate) fn check_object(handle: HANDLE, kind: Kind) -> Result<(), Why> {
        let mut owner: PSID = null_mut();
        let mut dacl: *mut winapi::um::winnt::ACL = null_mut();
        let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
        let status = unsafe {
            GetSecurityInfo(
                handle,
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner,
                null_mut(),
                &mut dacl,
                null_mut(),
                &mut descriptor,
            )
        };
        if status != 0 {
            return Err(Why::CannotRead);
        }
        let result = (|| {
            if owner.is_null() || !is_trusted_sid(owner) {
                return Err(Why::Owner);
            }
            dacl_is_safe(dacl, kind)
        })();
        unsafe { LocalFree(descriptor as _) };
        result
    }

    /// Reads the owner of the object behind the open handle and says whether SYSTEM or
    /// Administrators own it. For tests and diagnostics.
    #[cfg(test)]
    pub(crate) fn owner_is_trusted(handle: HANDLE) -> std::io::Result<bool> {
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

    /// The DACL, read from an open handle and checked on its own (the owner is not looked at).
    #[cfg(test)]
    pub(crate) fn dacl_of_handle_is_safe(handle: HANDLE, kind: Kind) -> Result<(), Why> {
        let mut dacl: *mut winapi::um::winnt::ACL = null_mut();
        let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
        let status = unsafe {
            GetSecurityInfo(
                handle,
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                &mut dacl,
                null_mut(),
                &mut descriptor,
            )
        };
        if status != 0 {
            return Err(Why::CannotRead);
        }
        let result = dacl_is_safe(dacl, kind);
        unsafe { LocalFree(descriptor as _) };
        result
    }

    /// Refuses a missing DACL, an entry of a kind it does not know, and any allow entry that
    /// applies to the object itself and gives an account other than SYSTEM or Administrators a
    /// right that changes it.
    fn dacl_is_safe(dacl: *mut winapi::um::winnt::ACL, kind: Kind) -> Result<(), Why> {
        dacl_is_safe_for(dacl, kind, None)
    }

    /// [`dacl_is_safe`], where `user` (if given) may also be a writer: the account that runs a viewer
    /// writes its own folder.
    fn dacl_is_safe_for(dacl: *mut winapi::um::winnt::ACL, kind: Kind, user: Option<PSID>) -> Result<(), Why> {
        let dangerous = match kind {
            Kind::File => FILE_WRITE,
            Kind::Folder => FOLDER_WRITE,
        };
        // Where the user's own account may write too (a staff member's program), Windows' own
        // installer may as well: it is how a folder under Program Files is made.
        dacl_is_safe_masked(dacl, dangerous, user, user.is_some())
    }

    /// Whether `sid` is TrustedInstaller, which owns and can change Windows' own folders.
    fn is_windows_installer(sid: PSID) -> bool {
        use winapi::shared::sddl::ConvertStringSidToSidW;
        let text: Vec<u16> = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let mut installer: PSID = null_mut();
        unsafe {
            let same = ConvertStringSidToSidW(text.as_ptr(), &mut installer) != 0 && EqualSid(installer, sid) != 0;
            if !installer.is_null() {
                LocalFree(installer as _);
            }
            same
        }
    }

    /// What would let someone replace or rename what is under a folder (a folder above a program):
    /// delete it or a child of it, change its permissions or owner. Making new entries in it is
    /// not among them.
    const REPLACE_RISK: u32 = FILE_DELETE_CHILD | DELETE | WRITE_DAC | WRITE_OWNER | GENERIC_WRITE | GENERIC_ALL;

    /// [`dacl_is_safe_for`] with the rights that count given.
    fn dacl_is_safe_masked(
        dacl: *mut winapi::um::winnt::ACL,
        dangerous: u32,
        user: Option<PSID>,
        installer_ok: bool,
    ) -> Result<(), Why> {
        // A NULL DACL grants everyone everything.
        if dacl.is_null() {
            return Err(Why::NullDacl);
        }
        let mut size: ACL_SIZE_INFORMATION = unsafe { zeroed() };
        const ACL_SIZE_INFORMATION_CLASS: u32 = 2;
        let ok = unsafe {
            GetAclInformation(
                dacl,
                &mut size as *mut _ as LPVOID,
                size_of::<ACL_SIZE_INFORMATION>() as DWORD,
                ACL_SIZE_INFORMATION_CLASS as _,
            )
        };
        if ok == 0 {
            return Err(Why::CannotRead);
        }
        for index in 0..size.AceCount {
            let mut ace: LPVOID = null_mut();
            if unsafe { GetAce(dacl, index, &mut ace) } == 0 || ace.is_null() {
                return Err(Why::CannotRead);
            }
            let header = unsafe { &*(ace as *const AceHeader) };
            match header.ace_type {
                // A deny entry only takes rights away.
                ACCESS_DENIED_ACE_TYPE => continue,
                ACCESS_ALLOWED_ACE_TYPE => {}
                _ => return Err(Why::UnknownAce),
            }
            if (header.ace_size as usize) < size_of::<AllowedAce>() {
                return Err(Why::UnknownAce);
            }
            // Inherit-only: it does not apply to this object, only to what is made inside it.
            if header.ace_flags & INHERIT_ONLY_ACE != 0 {
                continue;
            }
            let allowed = unsafe { &*(ace as *const AllowedAce) };
            if allowed.mask & dangerous == 0 {
                continue;
            }
            // The SID starts at `sid_start`, 8 bytes in; derive the pointer from the whole ACE.
            let sid = unsafe { (ace as *const u8).add(8) } as PSID;
            let is_user = user.map_or(false, |u| unsafe { EqualSid(u, sid) } != 0);
            if !is_trusted_sid(sid) && !is_user && !(installer_ok && is_windows_installer(sid)) {
                return Err(Why::WritableBy(allowed.mask, header.ace_flags));
            }
        }
        Ok(())
    }

    /// Makes Administrators the owner of `path`. For a file this program has just written into a
    /// folder it made: the process that writes it may be an elevated administrator whose files are
    /// owned by that one account, and a file owned by a person is not one we trust to run.
    pub(crate) fn set_owner_administrators(path: &Path) -> std::io::Result<()> {
        use std::os::windows::ffi::OsStrExt;
        use winapi::um::aclapi::SetNamedSecurityInfoW;
        let mut sid = [0u8; MAX_SID];
        let mut len = MAX_SID as DWORD;
        let made = unsafe {
            CreateWellKnownSid(
                WIN_BUILTIN_ADMINISTRATORS_SID as _,
                null_mut(),
                sid.as_mut_ptr() as PSID,
                &mut len,
            )
        };
        if made == 0 {
            return Err(std::io::Error::last_os_error());
        }
        let mut wide: Vec<u16> = path.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
        let status = unsafe {
            SetNamedSecurityInfoW(
                wide.as_mut_ptr(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION,
                sid.as_mut_ptr() as PSID,
                null_mut(),
                null_mut(),
                null_mut(),
            )
        };
        if status != 0 {
            return Err(std::io::Error::from_raw_os_error(status as i32));
        }
        Ok(())
    }

    /// Whether this process runs as LocalSystem.
    pub(crate) fn current_process_is_system() -> bool {
        use winapi::um::handleapi::CloseHandle;
        use winapi::um::processthreadsapi::{GetCurrentProcess, OpenProcessToken};
        use winapi::um::securitybaseapi::GetTokenInformation;
        use winapi::um::winnt::TOKEN_USER;
        const TOKEN_QUERY: DWORD = 0x0008;
        const TOKEN_USER_CLASS: u32 = 1;
        unsafe {
            let mut token = null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return false;
            }
            let mut len: DWORD = 0;
            GetTokenInformation(token, TOKEN_USER_CLASS as _, null_mut(), 0, &mut len);
            let mut system = false;
            if len as usize >= size_of::<TOKEN_USER>() {
                let mut buffer = vec![0u8; len as usize];
                if GetTokenInformation(token, TOKEN_USER_CLASS as _, buffer.as_mut_ptr() as _, len, &mut len) != 0 {
                    let user: TOKEN_USER = std::ptr::read_unaligned(buffer.as_ptr() as *const TOKEN_USER);
                    system = sid_is(WIN_LOCAL_SYSTEM_SID, user.User.Sid);
                }
            }
            CloseHandle(token);
            system
        }
    }

    /// The system folder, from `GetSystemDirectoryW`.
    pub(crate) fn system_directory() -> Option<std::path::PathBuf> {
        use std::os::windows::ffi::OsStringExt;
        let mut buffer = [0u16; 260];
        let len = unsafe {
            winapi::um::sysinfoapi::GetSystemDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32)
        } as usize;
        if len == 0 || len >= buffer.len() {
            return None;
        }
        Some(std::path::PathBuf::from(std::ffi::OsString::from_wide(&buffer[..len])))
    }

    /// The SID of the account this process runs as, as bytes.
    pub(crate) fn current_user_sid() -> Option<Vec<u8>> {
        use winapi::um::handleapi::CloseHandle;
        use winapi::um::processthreadsapi::{GetCurrentProcess, OpenProcessToken};
        use winapi::um::securitybaseapi::{CopySid, GetLengthSid, GetTokenInformation};
        use winapi::um::winnt::TOKEN_USER;
        const TOKEN_QUERY: DWORD = 0x0008;
        const TOKEN_USER_CLASS: u32 = 1;
        unsafe {
            let mut token = null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return None;
            }
            let mut len: DWORD = 0;
            GetTokenInformation(token, TOKEN_USER_CLASS as _, null_mut(), 0, &mut len);
            let mut out = None;
            if len as usize >= size_of::<TOKEN_USER>() {
                let mut buffer = vec![0u8; len as usize];
                if GetTokenInformation(token, TOKEN_USER_CLASS as _, buffer.as_mut_ptr() as _, len, &mut len) != 0 {
                    let user: TOKEN_USER = std::ptr::read_unaligned(buffer.as_ptr() as *const TOKEN_USER);
                    let sid_len = GetLengthSid(user.User.Sid) as usize;
                    let mut copy = vec![0u8; sid_len];
                    if CopySid(sid_len as DWORD, copy.as_mut_ptr() as PSID, user.User.Sid) != 0 {
                        out = Some(copy);
                    }
                }
            }
            CloseHandle(token);
            out
        }
    }

    /// A folder above a program: owned by SYSTEM, Administrators, TrustedInstaller (Windows' own) or
    /// the user, and nobody else can delete it, delete what is in it, or change its permissions or
    /// owner (which is what would let them swap the program for another).
    pub(crate) fn check_ancestor_for_user(handle: HANDLE) -> Result<(), Why> {
        let mut user = current_user_sid().ok_or(Why::CannotRead)?;
        let user_sid = user.as_mut_ptr() as PSID;
        let mut owner: PSID = null_mut();
        let mut dacl: *mut winapi::um::winnt::ACL = null_mut();
        let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
        let status = unsafe {
            GetSecurityInfo(
                handle,
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner,
                null_mut(),
                &mut dacl,
                null_mut(),
                &mut descriptor,
            )
        };
        if status != 0 {
            return Err(Why::CannotRead);
        }
        let result = (|| {
            let is_installer = !owner.is_null() && is_windows_installer(owner);
            let trusted_owner = !owner.is_null()
                && (is_trusted_sid(owner) || is_installer || unsafe { EqualSid(user_sid, owner) } != 0);
            if !trusted_owner {
                return Err(Why::Owner);
            }
            // TrustedInstaller may also be among the writers (it owns and can change Windows' own
            // folders): not a stranger.
            dacl_is_safe_masked(dacl, REPLACE_RISK, Some(user_sid), true)
        })();
        unsafe { LocalFree(descriptor as _) };
        result
    }

    /// Like `check_object`, but the account running this process may own the object and write it
    /// too (SYSTEM and Administrators still may). Nobody else may write it.
    pub(crate) fn check_object_for_user(handle: HANDLE, kind: Kind) -> Result<(), Why> {
        let mut user = current_user_sid().ok_or(Why::CannotRead)?;
        let user_sid = user.as_mut_ptr() as PSID;
        let mut owner: PSID = null_mut();
        let mut dacl: *mut winapi::um::winnt::ACL = null_mut();
        let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
        let status = unsafe {
            GetSecurityInfo(
                handle,
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner,
                null_mut(),
                &mut dacl,
                null_mut(),
                &mut descriptor,
            )
        };
        if status != 0 {
            return Err(Why::CannotRead);
        }
        let result = (|| {
            if owner.is_null()
                || !(is_trusted_sid(owner)
                    || is_windows_installer(owner)
                    || unsafe { EqualSid(user_sid, owner) } != 0)
            {
                return Err(Why::Owner);
            }
            dacl_is_safe_for(dacl, kind, Some(user_sid))
        })();
        unsafe { LocalFree(descriptor as _) };
        result
    }

    /// Whether this process's token is elevated (an administrator's full token, or SYSTEM).
    pub(crate) fn current_process_is_elevated() -> bool {
        use winapi::um::handleapi::CloseHandle;
        use winapi::um::processthreadsapi::{GetCurrentProcess, OpenProcessToken};
        use winapi::um::securitybaseapi::GetTokenInformation;
        const TOKEN_QUERY: DWORD = 0x0008;
        const TOKEN_ELEVATION_CLASS: u32 = 20;
        unsafe {
            let mut token = null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return false;
            }
            let mut elevation: DWORD = 0;
            let mut len: DWORD = 0;
            let ok = GetTokenInformation(
                token,
                TOKEN_ELEVATION_CLASS as _,
                &mut elevation as *mut DWORD as _,
                size_of::<DWORD>() as DWORD,
                &mut len,
            ) != 0;
            CloseHandle(token);
            ok && elevation != 0
        }
    }

    /// Creates the folder `path` with a protected DACL: SYSTEM and Administrators full control,
    /// everyone else read and execute, nothing inherited from above, inheritable by what is made
    /// inside. Owned by Administrators where the caller may assign that (SYSTEM and elevated
    /// administrators may), otherwise by the caller's default owner. Fails if it exists.
    pub(crate) fn create_protected_dir(path: &Path) -> std::io::Result<()> {
        for sddl in [
            "O:BAD:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)(A;OICI;GRGX;;;BU)",
            "D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)(A;OICI;GRGX;;;BU)",
        ] {
            match create_dir_with(path, sddl) {
                Ok(()) => return Ok(()),
                // The caller may not assign that owner: try without naming one.
                Err(err) if err.raw_os_error() == Some(1307) && sddl.starts_with("O:") => continue,
                Err(err) => return Err(err),
            }
        }
        Err(std::io::Error::new(std::io::ErrorKind::Other, "cannot create a protected folder"))
    }

    fn create_dir_with(path: &Path, sddl: &str) -> std::io::Result<()> {
        use std::os::windows::ffi::OsStrExt;
        use winapi::um::fileapi::CreateDirectoryW;
        use winapi::um::minwinbase::SECURITY_ATTRIBUTES;
        let sddl_wide: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
        let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
        let ok = unsafe {
            winapi::shared::sddl::ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl_wide.as_ptr(),
                1, // SDDL_REVISION_1
                &mut descriptor,
                null_mut(),
            )
        };
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
        let mut attributes = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as DWORD,
            lpSecurityDescriptor: descriptor,
            bInheritHandle: 0,
        };
        let wide: Vec<u16> = path.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
        let created = unsafe { CreateDirectoryW(wide.as_ptr(), &mut attributes) };
        let error = std::io::Error::last_os_error();
        unsafe { LocalFree(descriptor as _) };
        if created == 0 {
            Err(error)
        } else {
            Ok(())
        }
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
