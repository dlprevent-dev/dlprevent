//! Tamper protection on Windows; what it is for and when it applies is in
//! `deelpe_core::protect`.
//!
//! Four locks:
//!
//! 1. The service does not accept `stop` (`service::accept_stop`), and its access list no
//!    longer lets administrators delete or reconfigure it. SYSTEM still may:
//!    the agent has to be able to take the lock off again.
//! 2. Killed, it comes back — without the brake that normally ends a series
//!    of restarts (`service::keep_restarting`).
//! 3. The start type and the program path in the registry are put back.
//! 4. The program and the credentials are held open without sharing write or
//!    delete. While the agent runs, nobody replaces, renames or deletes them,
//!    whatever their rights. No access list to restore afterwards: when the
//!    process ends, the lock is gone.
//!
//! Whoever becomes SYSTEM or takes ownership gets past all of this. That is
//! the limit without a protected process, which Windows grants only to
//! vendors with a signed early-launch driver.

use crate::service::SERVICE_NAME;
use crate::{browser, config};
use anyhow::{bail, Context, Result};
use deelpe_core::protect::{Locked, Platform};
use std::path::{Path, PathBuf};
use windows::core::{HSTRING, PCWSTR, PWSTR};
use windows::Win32::Foundation::{LocalFree, HLOCAL};
use windows::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW,
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::{
    DACL_SECURITY_INFORMATION, OBJECT_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
    SACL_SECURITY_INFORMATION,
};
use windows::Win32::System::Services::{
    ChangeServiceConfigW, CloseServiceHandle, OpenSCManagerW, OpenServiceW,
    QueryServiceObjectSecurity, SetServiceObjectSecurity, ENUM_SERVICE_TYPE, SC_HANDLE,
    SC_MANAGER_CONNECT, SERVICE_AUTO_START, SERVICE_CHANGE_CONFIG, SERVICE_ERROR,
    SERVICE_NO_CHANGE,
};

/// Everything: what SYSTEM needs to take the lock off again. In Windows'
/// default list SYSTEM has less and gets the rest as an administrator.
const FULL: &str = "CCDCLCSWRPWPDTLOCRSDRCWDWO";
/// What stays for administrators: look, start, and ask to stop — which the
/// service does not accept (`service::accept_stop`).
const LOOK_START_ASK: &str = "CCLCSWRPWPLOCRRC";
const LOOK: &str = "CCLCSWLOCRRC";

const READ_CONTROL: u32 = 0x0002_0000;
const WRITE_DAC: u32 = 0x0004_0000;

/// `own`: the service account, unless it is LocalSystem.
fn sddl(administrators: &str, system: &str, own: Option<&str>) -> String {
    let own = own
        .map(|sid| format!("(A;;{FULL};;;{sid})"))
        .unwrap_or_default();
    format!("D:(A;;{system};;;SY)(A;;{administrators};;;BA)(A;;{LOOK};;;IU)(A;;{LOOK};;;SU){own}")
}

/// Windows' own default for a new service.
// ponytail: whoever had given the service an access list of their own (say,
// for monitoring) gets the default back after a release. Keep the old one in
// the store if that ever matters.
fn sddl_open(own: Option<&str>) -> String {
    sddl(FULL, "CCLCSWRPWPDTLOCRRC", own)
}

struct Handle(SC_HANDLE);
impl Drop for Handle {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseServiceHandle(self.0);
        }
    }
}

fn open(access: u32) -> Result<Handle> {
    unsafe {
        let m = Handle(
            OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT)
                .context("service manager")?,
        );
        let name = HSTRING::from(SERVICE_NAME);
        Ok(Handle(
            OpenServiceW(m.0, PCWSTR(name.as_ptr()), access).context("own service")?,
        ))
    }
}

fn access_list() -> Result<String> {
    let svc = open(READ_CONTROL)?;
    // A service's access list is a few hundred bytes; 64 KB is the most a
    // security descriptor can have.
    let mut buf = vec![0u64; 8192];
    let psd = PSECURITY_DESCRIPTOR(buf.as_mut_ptr() as *mut _);
    let mut needed = 0u32;
    unsafe {
        QueryServiceObjectSecurity(
            svc.0,
            DACL_SECURITY_INFORMATION.0,
            Some(psd),
            (buf.len() * 8) as u32,
            &mut needed,
        )
        .context("reading the service's access list")?;
        let mut text = PWSTR::null();
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            psd,
            SDDL_REVISION_1,
            DACL_SECURITY_INFORMATION,
            &mut text,
            None,
        )?;
        let out = text.to_string();
        let _ = LocalFree(Some(HLOCAL(text.0 as *mut _)));
        Ok(out?)
    }
}

fn set_access_list(sddl: &str) -> Result<()> {
    set_security(WRITE_DAC, DACL_SECURITY_INFORMATION, sddl)
}

fn set_security(access: u32, what: OBJECT_SECURITY_INFORMATION, sddl: &str) -> Result<()> {
    let svc = open(access)?;
    let text = HSTRING::from(sddl);
    let mut psd = PSECURITY_DESCRIPTOR::default();
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(text.as_ptr()),
            SDDL_REVISION_1,
            &mut psd,
            None,
        )?;
        let out = SetServiceObjectSecurity(svc.0, what, psd);
        let _ = LocalFree(Some(HLOCAL(psd.0)));
        out.context("changing the service's access list")
    }
}

/// Report a `sc stop` too. The service manager turns it down before it reaches
/// us, but the security log can say who opened the service to stop it.
///
/// Workstations only: "Handle Manipulation" also logs every handle to a folder
/// with an audit entry, and on a file server those are the shares.
///
/// ponytail: the audit policy stays on after a release or a switch-off, like
/// the file server's own. Remember what was off before if that bothers anybody.
pub fn watch_stop_attempts() {
    std::thread::spawn(|| {
        while !deelpe_core::protect::locked() {
            std::thread::sleep(std::time::Duration::from_secs(5));
        }
        let out = audit_stops().and_then(|()| {
            crate::evtlog::follow(
                &format!("*[System[(EventID=4656)] and EventData[Data[@Name='ObjectName']='{SERVICE_NAME}']]"),
                |e| {
                    if let Some(who) = crate::evtlog::wants_to_stop(e, SERVICE_NAME) {
                        deelpe_core::protect::refuse(
                            "stop",
                            &format!("{who} tried to stop the agent; it was refused"),
                        );
                    }
                },
                // A group policy may have set it back.
                || {
                    if deelpe_core::protect::locked() {
                        let _ = crate::audit::audit_success(&crate::audit::SUBS_SERVICE_OPENED);
                    }
                },
            )
        });
        if let Err(e) = out {
            tracing::warn!("attempts to stop the service will not be reported: {e:#}");
        }
    });
}

fn audit_stops() -> Result<()> {
    const ACCESS_SYSTEM_SECURITY: u32 = 0x0100_0000;
    crate::audit::audit_success(&crate::audit::SUBS_SERVICE_OPENED)?;
    // Windows' default, plus: whoever gets a handle for stopping.
    set_security(
        ACCESS_SYSTEM_SECURITY,
        SACL_SECURITY_INFORMATION,
        &format!("S:(AU;FA;{FULL};;;WD)(AU;SA;WP;;;WD)"),
    )
    .context("audit entry on the service")
}

/// Give a dedicated service account the right to lock and release its own
/// service. LocalSystem has it anyway. Called where an administrator is at
/// work: `service install` and `service start`.
pub fn allow_own_service(account: &str) -> Result<()> {
    let (_, sid) = crate::rights::account_sid(account)?;
    let now = access_list()?;
    if now.contains(&format!("{FULL};;;{sid})")) {
        return Ok(());
    }
    set_access_list(&format!("{now}(A;;{FULL};;;{sid})"))
}

/// Our own account, unless it is LocalSystem.
fn own_sid() -> Option<String> {
    config::own_sid().filter(|s| s != "S-1-5-18")
}

fn registry_key() -> String {
    format!(r"SYSTEM\CurrentControlSet\Services\{SERVICE_NAME}")
}

/// Start type and program path as the registry has them. Not what the service
/// manager says: an edit in the registry shows there only after a reboot, and
/// that is when it would strike.
fn start_config() -> Result<(u32, String)> {
    use windows::Win32::System::Registry::{
        RegGetValueW, HKEY_LOCAL_MACHINE, REG_ROUTINE_FLAGS, RRF_NOEXPAND, RRF_RT_REG_DWORD,
        RRF_RT_REG_EXPAND_SZ, RRF_RT_REG_SZ,
    };
    let key = HSTRING::from(registry_key());
    let read = |name: &str, kind: REG_ROUTINE_FLAGS, buf: &mut [u8]| -> Result<usize> {
        let n = HSTRING::from(name);
        let mut len = buf.len() as u32;
        unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                PCWSTR(key.as_ptr()),
                PCWSTR(n.as_ptr()),
                kind,
                None,
                Some(buf.as_mut_ptr() as *mut _),
                Some(&mut len),
            )
        }
        .ok()
        .with_context(|| format!("reading {name} of the service"))?;
        Ok(len as usize)
    };
    let mut start = [0u8; 4];
    read("Start", RRF_RT_REG_DWORD, &mut start)?;
    let mut path = vec![0u8; 4096];
    let len = read(
        "ImagePath",
        RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND,
        &mut path,
    )?;
    let wide: Vec<u16> = path[..len]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .take_while(|c| *c != 0)
        .collect();
    Ok((u32::from_le_bytes(start), String::from_utf16_lossy(&wide)))
}

fn set_start_config(path: &str) -> Result<()> {
    let svc = open(SERVICE_CHANGE_CONFIG)?;
    let wide = HSTRING::from(path);
    unsafe {
        ChangeServiceConfigW(
            svc.0,
            ENUM_SERVICE_TYPE(SERVICE_NO_CHANGE),
            SERVICE_AUTO_START,
            SERVICE_ERROR(SERVICE_NO_CHANGE),
            PCWSTR(wide.as_ptr()),
            PCWSTR::null(),
            None,
            PCWSTR::null(),
            PCWSTR::null(),
            PCWSTR::null(),
            PCWSTR::null(),
        )
    }
    .context("putting back the start type and the program path")?;
    // If the service manager thinks nothing changed it may leave the
    // registry alone.
    if start_config()?.0 != SERVICE_AUTO_START.0 {
        browser::write_value(
            &registry_key(),
            "Start",
            &browser::Value::Dword(SERVICE_AUTO_START.0),
        )?;
    }
    Ok(())
}

/// Hold a file so that nobody else can write, rename or delete it.
fn hold(path: &Path) -> Result<std::fs::File> {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_SHARE_READ: u32 = 1;
    std::fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(path)
        .with_context(|| format!("holding {}", path.display()))
}

#[derive(Default)]
pub struct Windows {
    /// The access list as Windows gives it back after we set it.
    list: Option<String>,
    /// The command line of the service when it was locked.
    command: Option<String>,
    files: Vec<(PathBuf, std::fs::File)>,
}

impl Windows {
    fn lock_service(&mut self) -> Result<bool> {
        let now = access_list()?;
        if self.list.as_ref() == Some(&now) {
            return Ok(false);
        }
        set_access_list(&sddl(LOOK_START_ASK, FULL, own_sid().as_deref()))?;
        self.list = Some(access_list()?);
        Ok(true)
    }

    fn lock_start(&mut self) -> Result<bool> {
        let (start, command) = start_config()?;
        if self.command.is_none() {
            // Not whatever stands there: at a start after a kill it may be
            // somebody else's.
            let exe = std::env::current_exe()?;
            let exe = exe.to_string_lossy();
            if !command.to_lowercase().contains(&exe.to_lowercase()) {
                bail!("the service points to {command}, not to {exe}");
            }
            self.command = Some(command.clone());
        }
        let want = self.command.clone().unwrap_or_default();
        if start == SERVICE_AUTO_START.0 && command == want {
            return Ok(false);
        }
        set_start_config(&want)?;
        Ok(true)
    }

    fn lock_files(&mut self) -> Result<()> {
        for path in [std::env::current_exe()?, config::CONFIG_PATH.into()] {
            if !self.files.iter().any(|(p, _)| *p == path) {
                let f = hold(&path)?;
                self.files.push((path, f));
            }
        }
        Ok(())
    }
}

impl Platform for Windows {
    fn lock(&mut self) -> Locked {
        let mut out = Locked::default();
        for (what, r) in [
            (
                "the service's lock against stopping",
                crate::service::accept_stop(false).map(|()| false),
            ),
            ("the service's access list", self.lock_service()),
            (
                "the service's start type or program path",
                self.lock_start(),
            ),
            (
                "the service's recovery action",
                crate::service::keep_restarting(true),
            ),
            // Cannot be taken away while we run, so never "changed".
            ("the agent's files", self.lock_files().map(|()| false)),
        ] {
            match r {
                Ok(false) => {}
                Ok(true) => out
                    .changed
                    .push(format!("{what} was changed and has been put back")),
                Err(e) => out.errors.push(format!("{what}: {e:#}")),
            }
        }
        out
    }

    fn unlock(&mut self) {
        if let Err(e) = crate::service::accept_stop(true) {
            tracing::warn!("the service still does not accept a stop: {e:#}");
        }
        self.files.clear();
        self.list = None;
        self.command = None;
        if let Err(e) = set_access_list(&sddl_open(own_sid().as_deref())) {
            tracing::warn!("the service's access list is not released: {e:#}");
        }
        if let Err(e) = crate::service::keep_restarting(false) {
            tracing::warn!("recovery action not reset: {e:#}");
        }
    }

    fn open_files(&mut self) {
        self.files.clear();
    }

    fn write(&self, path: &Path, data: &[u8]) -> Result<()> {
        config::write_private(path, data)
    }

    /// When the machine started, in seconds: Windows has no boot id.
    fn boot(&self) -> String {
        let up = unsafe { windows::Win32::System::SystemInformation::GetTickCount64() } / 1000;
        (chrono::Utc::now().timestamp() - up as i64).to_string()
    }

    /// The clock is set now and then, so not to the second.
    fn same_boot(&self, earlier: &str) -> bool {
        let at = |s: &str| s.parse::<i64>().ok();
        match (at(earlier), at(&self.boot())) {
            (Some(a), Some(b)) => (a - b).abs() <= 30,
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locked_administrators_can_look_start_and_ask_but_not_change() {
        let s = sddl(LOOK_START_ASK, FULL, Some("S-1-5-21-1"));
        let ba = s.split('(').find(|a| a.ends_with(";;;BA)")).unwrap();
        for right in ["DC", "SD", "WD", "WO"] {
            // Pairs, not a substring search: "SWDT" contains a "WD".
            let rights = ba.split(';').nth(2).unwrap().as_bytes();
            assert!(!rights.chunks(2).any(|c| c == right.as_bytes()), "{right}");
        }
        assert!(s.ends_with("(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;S-1-5-21-1)"));
        assert!(sddl_open(None).contains("CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA"));
    }
}
