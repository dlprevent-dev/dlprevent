//! Keep handles open through the operation. A name from ETW or an old
//! inventory record is never sufficient authority to remove a file.
use super::*;
use std::os::windows::{
    fs::OpenOptionsExt,
    io::{AsRawHandle, FromRawHandle},
};
use windows::{
    core::{HSTRING, PCWSTR, PWSTR},
    Win32::{
        Foundation::{LocalFree, ERROR_SHARING_VIOLATION, FILETIME, HANDLE, HLOCAL},
        Security::{Authorization::*, *},
        Storage::FileSystem::*,
    },
};

fn handle(f: &File) -> HANDLE {
    HANDLE(f.as_raw_handle())
}

fn info(f: &File) -> Result<BY_HANDLE_FILE_INFORMATION> {
    let mut i = BY_HANDLE_FILE_INFORMATION::default();
    unsafe {
        GetFileInformationByHandle(handle(f), &mut i)?;
    }
    ensure!(
        i.dwFileAttributes
            & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_ENCRYPTED | FILE_ATTRIBUTE_OFFLINE).0
            == 0,
        "reparse point, encrypted or offline file"
    );
    Ok(i)
}

pub fn identity(f: &File) -> Result<[u32; 3]> {
    let i = info(f)?;
    Ok([i.dwVolumeSerialNumber, i.nFileIndexHigh, i.nFileIndexLow])
}

fn final_path(f: &File, flags: GETFINALPATHNAMEBYHANDLE_FLAGS) -> Result<String> {
    let mut buf = vec![0; 32768];
    let n = unsafe { GetFinalPathNameByHandleW(handle(f), &mut buf, flags) } as usize;
    ensure!(n > 0 && n < buf.len(), "cannot resolve open file");
    Ok(String::from_utf16(&buf[..n])?)
}

fn exact(f: &File, path: &Path) -> Result<()> {
    let actual = final_path(f, VOLUME_NAME_DOS)?;
    ensure!(
        actual
            .strip_prefix(r"\\?\")
            .is_some_and(|p| p.eq_ignore_ascii_case(&path.to_string_lossy())),
        "path alias or replacement"
    );
    Ok(())
}

fn ntfs(f: &File) -> Result<()> {
    let mut fs = [0; 32];
    unsafe {
        GetVolumeInformationByHandleW(handle(f), None, None, None, None, Some(&mut fs))?;
    }
    ensure!(fs.starts_with(&[78, 84, 70, 83, 0]), "requires NTFS");
    Ok(())
}

pub fn outside(f: &File, path: &Path, cfg: &Config) -> Result<()> {
    ensure!(!cfg.is_watched(path), "protected location");
    exact(f, path)?;
    let actual = final_path(f, VOLUME_NAME_GUID)?;
    // Resolve local roots through junctions and alternate drive letters.
    for root in &cfg.watched {
        let text = root.to_string_lossy();
        if text.as_bytes().get(1) != Some(&b':') {
            continue;
        }
        let root_file = OpenOptions::new()
            .access_mode(FILE_READ_ATTRIBUTES.0)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0)
            .open(root)
            .with_context(|| format!("cannot verify {text}"))?;
        let real = final_path(&root_file, VOLUME_NAME_GUID)?;
        ensure!(
            !deelpe_core::path::under(&actual, &real),
            "protected directory alias"
        );
    }
    Ok(())
}

/// No share-delete on any directory in the chain. Reject junctions and
/// aliases instead of traversing them as the service identity.
pub fn directories(path: &Path) -> Result<Vec<File>> {
    let mut dirs = Vec::new();
    for dir in path.ancestors().collect::<Vec<_>>().into_iter().rev() {
        let f = OpenOptions::new()
            .access_mode(FILE_READ_ATTRIBUTES.0 | READ_CONTROL.0)
            .share_mode(FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0)
            .custom_flags((FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT).0)
            .open(dir)
            .with_context(|| format!("open {}", dir.display()))?;
        ensure!(
            info(&f)?.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY.0 != 0,
            "expected directory"
        );
        exact(&f, dir)?;
        dirs.push(f);
    }
    ntfs(dirs.last().context("missing directory")?)?;
    Ok(dirs)
}

pub fn regular(f: &File, path: &Path) -> Result<()> {
    let i = info(f)?;
    ensure!(
        i.nNumberOfLinks == 1 && i.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY.0 == 0,
        "hard link or directory"
    );
    exact(f, path)?;
    // Preserve all content or leave the file alone. An extra stream (even
    // Zone.Identifier) must never disappear during the round trip.
    let mut streams = [0u64; 128];
    unsafe {
        GetFileInformationByHandleEx(
            handle(f),
            FileStreamInfo,
            streams.as_mut_ptr().cast(),
            std::mem::size_of_val(&streams) as u32,
        )?;
        let stream = &*streams.as_ptr().cast::<FILE_STREAM_INFO>();
        ensure!(
            stream.NextEntryOffset == 0
                && stream.StreamNameLength == 14
                && std::slice::from_raw_parts(
                    streams
                        .as_ptr()
                        .cast::<u8>()
                        .add(std::mem::offset_of!(FILE_STREAM_INFO, StreamName))
                        .cast::<u16>(),
                    7
                )
                .iter()
                .copied()
                .eq("::$DATA".encode_utf16()),
            "alternate data streams"
        );
    }
    Ok(())
}

pub fn reopen(pin: &File) -> Result<File> {
    // A new handle on the same file object, denying writes and renames
    // throughout capture. ETW often fires before the copier closes.
    for attempt in 0..=40 {
        match unsafe {
            ReOpenFile(
                handle(pin),
                FILE_GENERIC_READ.0 | DELETE.0,
                FILE_SHARE_READ,
                FILE_FLAG_OPEN_REPARSE_POINT,
            )
        } {
            Ok(h) => return Ok(unsafe { File::from_raw_handle(h.0) }),
            Err(e) if e.code() == ERROR_SHARING_VIOLATION.to_hresult() && attempt < 40 => {
                std::thread::sleep(std::time::Duration::from_millis(250))
            }
            Err(e) => return Err(e.into()),
        }
    }
    unreachable!()
}

pub fn dispose(f: &File) -> Result<()> {
    let disposition = FILE_DISPOSITION_INFO { DeleteFile: true };
    unsafe {
        SetFileInformationByHandle(
            handle(f),
            FileDispositionInfo,
            std::ptr::from_ref(&disposition).cast(),
            std::mem::size_of_val(&disposition) as u32,
        )?;
    }
    Ok(())
}

struct Descriptor(PSECURITY_DESCRIPTOR);
impl Drop for Descriptor {
    fn drop(&mut self) {
        unsafe {
            let _ = LocalFree(Some(HLOCAL(self.0 .0)));
        }
    }
}

fn descriptor(sddl: &str) -> Result<Descriptor> {
    let text = HSTRING::from(sddl);
    let mut sd = PSECURITY_DESCRIPTOR::default();
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(text.as_ptr()),
            SDDL_REVISION_1,
            &mut sd,
            None,
        )?;
    }
    Ok(Descriptor(sd))
}

fn attributes(sd: &Descriptor) -> SECURITY_ATTRIBUTES {
    SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.0 .0,
        ..Default::default()
    }
}

pub fn create_vault(path: &Path) -> Result<()> {
    let sd = descriptor(&crate::config::sddl_private())?;
    unsafe {
        CreateDirectoryW(&HSTRING::from(path.as_os_str()), Some(&attributes(&sd)))?;
    }
    Ok(())
}

fn access(f: &File) -> Result<(Descriptor, String, *mut ACL)> {
    let mut sd = PSECURITY_DESCRIPTOR::default();
    let mut owner = PSID::default();
    let mut acl = std::ptr::null_mut();
    unsafe {
        GetSecurityInfo(
            handle(f),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            Some(&mut owner),
            None,
            Some(&mut acl),
            None,
            Some(&mut sd),
        )
        .ok()?;
    }
    let desc = Descriptor(sd);
    ensure!(
        !acl.is_null() && !owner.is_invalid(),
        "missing ACL or owner"
    );
    Ok((
        desc,
        crate::procuser::sid_string(owner).context("owner SID")?,
        acl,
    ))
}

/// Check existing vault and files, including objects left before a service
/// restart. Never adopt or tighten an untrusted directory in place.
pub fn private(f: &File) -> Result<()> {
    let (_sd, owner, acl) = access(f)?;
    let service = crate::config::own_sid().context("service identity")?;
    let trusted = |sid: &str| matches!(sid, "S-1-5-18" | "S-1-5-32-544") || sid == service;
    ensure!(trusted(&owner), "untrusted quarantine owner");
    unsafe {
        ensure!((*acl).AceCount > 0, "empty vault ACL");
        for n in 0..(*acl).AceCount {
            let mut ace = std::ptr::null_mut();
            GetAce(acl, n.into(), &mut ace)?;
            let allow = ace.cast::<ACCESS_ALLOWED_ACE>();
            ensure!((*allow).Header.AceType == 0, "unexpected vault permission");
            let sid = PSID(std::ptr::addr_of_mut!((*allow).SidStart).cast());
            ensure!(
                crate::procuser::sid_string(sid).is_some_and(|s| trusted(&s)),
                "unsafe quarantine access"
            );
        }
    }
    Ok(())
}

pub fn metadata(f: &File) -> Result<(String, String, u64)> {
    let (sd, owner, _) = access(f)?;
    let mut text = PWSTR::null();
    let dacl = unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            sd.0,
            SDDL_REVISION_1,
            DACL_SECURITY_INFORMATION,
            &mut text,
            None,
        )?;
        let result = text.to_string();
        let _ = LocalFree(Some(HLOCAL(text.0.cast())));
        result?
    };
    let t = info(f)?.ftLastWriteTime;
    Ok((
        owner,
        dacl,
        ((t.dwHighDateTime as u64) << 32) | t.dwLowDateTime as u64,
    ))
}

pub fn open_private(path: &Path, remove: bool) -> Result<File> {
    let f = OpenOptions::new()
        .access_mode(FILE_GENERIC_READ.0 | if remove { DELETE.0 } else { 0 })
        .share_mode(FILE_SHARE_READ.0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
        .open(path)?;
    regular(&f, path)?;
    private(&f)?;
    Ok(f)
}

/// CREATE_NEW is the no-clobber check. The initial restrictive ACL and
/// exclusive handle cover even an interrupted restore.
pub fn create(path: &Path) -> Result<File> {
    let sd = descriptor(&crate::config::sddl_private())?;
    let h = unsafe {
        CreateFileW(
            &HSTRING::from(path.as_os_str()),
            FILE_GENERIC_WRITE.0 | FILE_READ_ATTRIBUTES.0 | DELETE.0 | WRITE_DAC.0,
            FILE_SHARE_MODE(0),
            Some(&attributes(&sd)),
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )?
    };
    Ok(unsafe { File::from_raw_handle(h.0) })
}

pub fn apply_metadata(f: &File, record: &Record) -> Result<()> {
    let sd = descriptor(&record.dacl)?;
    let time = FILETIME {
        dwHighDateTime: (record.mtime >> 32) as u32,
        dwLowDateTime: record.mtime as u32,
    };
    unsafe {
        SetFileTime(handle(f), None, None, Some(&time))?;
        SetKernelObjectSecurity(
            handle(f),
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            sd.0,
        )?;
    }
    Ok(())
}
