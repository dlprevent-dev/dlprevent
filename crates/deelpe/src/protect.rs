//! Tamper protection on Linux; what it is for and when it applies is in
//! `deelpe_core::protect`.
//!
//! Three locks:
//!
//! 1. systemd refuses `systemctl stop` and `restart` (`RefuseManualStop`), and
//!    a series of kills no longer ends in "start limit hit". Both in a drop-in
//!    under `/run`: gone after a reboot, and the service writes it again at
//!    every start.
//! 2. `disable` and `mask` are taken back.
//! 3. The program, the credentials, the configuration, the learned pairs and
//!    the unit file are immutable (`chattr +i`).
//!
//! root can take off all of it. What is left then is the event in the
//! dashboard.

use anyhow::{bail, Context, Result};
use deelpe_core::protect::{Locked, Platform};
use std::path::{Path, PathBuf};
use std::process::Command;

pub const DIR: &str = "/var/lib/deelpe";
const UNIT: &str = "deelpe.service";
/// From the package, or put there by hand.
const UNIT_FILES: [&str; 2] = [
    "/usr/lib/systemd/system/deelpe.service",
    "/etc/systemd/system/deelpe.service",
];
const DROP_IN: &str = "/run/systemd/system/deelpe.service.d/50-tamper-protection.conf";
const DROP_IN_TEXT: &str = "# Written by deelpe while tamper protection is on.\n\
    [Unit]\nRefuseManualStop=yes\nStartLimitIntervalSec=0\n";

fn systemctl(args: &[&str]) -> Result<String> {
    let out = Command::new("systemctl")
        .args(args)
        .output()
        .context("systemctl")?;
    if !out.status.success() {
        bail!(
            "systemctl {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// What `systemctl show` says about our unit.
#[derive(Debug, Default, PartialEq)]
struct Unit {
    refuses_stop: bool,
    file_state: String,
}

fn parse_unit(text: &str) -> Unit {
    let get = |key: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(key)?.strip_prefix('='))
            .unwrap_or_default()
            .trim()
            .to_string()
    };
    Unit {
        refuses_stop: get("RefuseManualStop") == "yes",
        file_state: get("UnitFileState"),
    }
}

fn unit() -> Result<Unit> {
    systemctl(&["show", "-p", "RefuseManualStop,UnitFileState", UNIT]).map(|t| parse_unit(&t))
}

fn lock_stop(unit: &Unit) -> Result<bool> {
    if unit.refuses_stop && std::fs::read_to_string(DROP_IN).is_ok_and(|t| t == DROP_IN_TEXT) {
        return Ok(false);
    }
    let path = Path::new(DROP_IN);
    std::fs::create_dir_all(path.parent().expect("has a folder"))?;
    std::fs::write(path, DROP_IN_TEXT).with_context(|| format!("writing {DROP_IN}"))?;
    systemctl(&["daemon-reload"])?;
    Ok(true)
}

fn lock_start(unit: &Unit) -> Result<bool> {
    if unit.file_state == "enabled" {
        return Ok(false);
    }
    if unit.file_state.starts_with("masked") {
        systemctl(&["unmask", UNIT])?;
        systemctl(&["unmask", "--runtime", UNIT])?;
    }
    systemctl(&["enable", UNIT])?;
    Ok(true)
}

/// Set or clear the immutable flag. `true`: it was not that way before.
fn immutable(path: &Path, on: bool) -> Result<bool> {
    use std::os::fd::AsRawFd;
    const IMMUTABLE: libc::c_int = 0x10; // FS_IMMUTABLE_FL
    let f = std::fs::File::open(path).with_context(|| path.display().to_string())?;
    let mut flags: libc::c_int = 0;
    if unsafe { libc::ioctl(f.as_raw_fd(), libc::FS_IOC_GETFLAGS as _, &mut flags) } != 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("{}: file attributes", path.display()));
    }
    let want = if on {
        flags | IMMUTABLE
    } else {
        flags & !IMMUTABLE
    };
    if want == flags {
        return Ok(false);
    }
    if unsafe { libc::ioctl(f.as_raw_fd(), libc::FS_IOC_SETFLAGS as _, &want) } != 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("{}: immutable flag", path.display()));
    }
    Ok(true)
}

/// `/proc/self/exe` of a file that was replaced ends in " (deleted)"; then
/// the new one under the old name is what has to be locked.
fn files() -> Vec<PathBuf> {
    let exe = std::env::current_exe()
        .unwrap_or_default()
        .to_string_lossy()
        .trim_end_matches(" (deleted)")
        .to_string();
    let mut files: Vec<PathBuf> = vec![exe.into(), deelpe::central::CONFIG_PATH.into()];
    // A Debian package from before 0.5.0 does not ask before it is removed, and
    // it stays registered when the agent updates itself. Without its unit file
    // the agent would be gone after the next boot. A masked unit is a link to
    // /dev/null and no file.
    files.extend(
        UNIT_FILES
            .into_iter()
            .chain([crate::daemon::CONFIG, crate::daemon::LEARNED])
            .map(PathBuf::from)
            .filter(|p| p.is_file()),
    );
    files
}

pub struct Linux;

impl Platform for Linux {
    fn lock(&mut self) -> Locked {
        let mut out = Locked::default();
        let mut note = |what: &str, r: Result<bool>| match r {
            Ok(false) => {}
            Ok(true) => out
                .changed
                .push(format!("{what} was changed and has been put back")),
            Err(e) => out.errors.push(format!("{what}: {e:#}")),
        };
        if std::env::var_os("INVOCATION_ID").is_none() {
            note(
                "the service",
                Err(anyhow::anyhow!(
                    "not started by systemd, so it can be stopped"
                )),
            );
        } else {
            match unit() {
                Ok(u) => {
                    note("the lock against stopping the service", lock_stop(&u));
                    note("the start at boot", lock_start(&u));
                }
                Err(e) => note("the service", Err(e)),
            }
        }
        for path in files() {
            note(&path.display().to_string(), immutable(&path, true));
        }
        out
    }

    fn unlock(&mut self) {
        self.open_files();
        if std::fs::remove_file(DROP_IN).is_ok() {
            if let Err(e) = systemctl(&["daemon-reload"]) {
                tracing::warn!("tamper protection not fully released: {e:#}");
            }
        }
    }

    fn open_files(&mut self) {
        for path in files() {
            if let Err(e) = immutable(&path, false) {
                tracing::debug!("{e:#}");
            }
        }
    }

    fn write(&self, path: &Path, data: &[u8]) -> Result<()> {
        deelpe::central::write_private(path, data)
    }

    fn boot(&self) -> String {
        std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .unwrap_or_default()
            .trim()
            .to_string()
    }
}

/// Is this command line one that asks systemd to stop or restart us?
/// `disable`, `mask` and `kill` are left out: they work, and what comes of
/// them is reported anyway.
fn asks_to_stop(args: &[&str]) -> bool {
    const VERBS: [&str; 7] = [
        "stop",
        "restart",
        "try-restart",
        "condrestart",
        "reload-or-restart",
        "try-reload-or-restart",
        "force-reload",
    ];
    let mut words = args.iter().skip(1).filter(|a| !a.starts_with('-'));
    // An option's value may come before the verb (`-t service stop deelpe`).
    words.any(|w| VERBS.contains(w)) && words.any(|w| [UNIT, "deelpe"].contains(w))
}

/// Tell the dashboard about a `systemctl stop` too. systemd turns it down
/// itself and tells nobody, so look at who starts `systemctl`: the kernel says
/// so for this one file (`FAN_OPEN_EXEC`), and the command line is in `/proc`.
///
/// ponytail: sees `systemctl`, not a program that talks to systemd itself (or
/// a renamed copy). It is refused all the same.
pub fn watch_stop_attempts() {
    std::thread::spawn(|| {
        if let Err(e) = stop_attempts() {
            tracing::warn!("attempts to stop the service will not be reported: {e:#}");
        }
    });
}

fn stop_attempts() -> Result<()> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    let os = std::io::Error::last_os_error;
    let raw = unsafe {
        libc::fanotify_init(
            libc::FAN_CLASS_NOTIF | libc::FAN_CLOEXEC,
            (libc::O_RDONLY | libc::O_LARGEFILE | libc::O_CLOEXEC) as u32,
        )
    };
    if raw < 0 {
        return Err(os()).context("fanotify_init");
    }
    let fan = unsafe { OwnedFd::from_raw_fd(raw) };
    // Aligned for the event header.
    let mut buf = [0u64; 512];
    loop {
        // Again every minute: a systemd update puts a new file there.
        let rc = unsafe {
            libc::fanotify_mark(
                fan.as_raw_fd(),
                libc::FAN_MARK_ADD,
                libc::FAN_OPEN_EXEC,
                libc::AT_FDCWD,
                c"/usr/bin/systemctl".as_ptr(),
            )
        };
        if rc < 0 {
            return Err(os()).context("/usr/bin/systemctl");
        }
        let mut poll = libc::pollfd {
            fd: fan.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        if unsafe { libc::poll(&mut poll, 1, 60_000) } <= 0 {
            continue;
        }
        let size = std::mem::size_of_val(&buf);
        let n = unsafe { libc::read(fan.as_raw_fd(), buf.as_mut_ptr().cast(), size) };
        let mut left = usize::try_from(n).unwrap_or(0);
        let mut at = buf.as_ptr().cast::<u8>();
        while left >= std::mem::size_of::<libc::fanotify_event_metadata>() {
            // SAFETY: the kernel wrote whole events into the aligned buffer.
            let ev = unsafe { &*at.cast::<libc::fanotify_event_metadata>() };
            let len = ev.event_len as usize;
            if len == 0 || len > left {
                break;
            }
            if ev.fd >= 0 {
                drop(unsafe { OwnedFd::from_raw_fd(ev.fd) });
            }
            started(ev.pid);
            left -= len;
            at = unsafe { at.add(len) };
        }
    }
}

/// The kernel tells before the new program is in place; until then `/proc`
/// still shows the shell. It takes well under a millisecond, and `systemctl`
/// itself several.
fn started(pid: i32) {
    for _ in 0..50 {
        let Ok(raw) = std::fs::read(format!("/proc/{pid}/cmdline")) else {
            return;
        };
        let text = String::from_utf8_lossy(&raw);
        let args: Vec<&str> = text.split_terminator('\0').collect();
        if args.first().is_some_and(|a| a.ends_with("systemctl")) {
            if asks_to_stop(&args) {
                deelpe_core::protect::refuse(
                    "systemctl",
                    &format!(
                        "somebody tried to stop the agent; it was refused: {}",
                        args.join(" ")
                    ),
                );
            }
            return;
        }
        std::thread::sleep(std::time::Duration::from_micros(200));
    }
}

/// Did SIGTERM come from a machine that is going down, or from a person?
pub fn stopped_by_hand() -> bool {
    // The exit code says "not running" for "stopping" too, so read the word.
    !Command::new("systemctl")
        .arg("is-system-running")
        .output()
        .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).trim() == "stopping")
}

/// For the command line: may the agent be stopped, removed, disconnected?
pub fn release(code: Option<&str>) -> Result<()> {
    deelpe_core::protect::release(Path::new(DIR), code, deelpe::central::write_private)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_what_systemctl_show_prints() {
        let u = parse_unit("RefuseManualStop=yes\nUnitFileState=enabled\n");
        assert_eq!(
            u,
            Unit {
                refuses_stop: true,
                file_state: "enabled".into()
            }
        );
        assert_eq!(parse_unit(""), Unit::default());
    }
}

#[cfg(test)]
mod stop_tests {
    use super::asks_to_stop;

    #[test]
    fn only_a_stop_of_this_service_counts() {
        let ask = |s: &str| asks_to_stop(&s.split(' ').collect::<Vec<_>>());
        assert!(ask("systemctl stop deelpe"));
        assert!(ask(
            "/usr/bin/systemctl --no-block restart sshd deelpe.service"
        ));
        assert!(ask("systemctl -t service stop deelpe"));
        assert!(!ask("systemctl stop sshd"));
        assert!(!ask("systemctl status deelpe"));
        assert!(!ask("systemctl stop deelpe-guard"));
        assert!(!ask(
            "systemctl show -p RefuseManualStop,UnitFileState deelpe.service"
        ));
        assert!(!ask("systemctl enable deelpe.service"));
    }
}
