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

/// `/proc/self/exe` follows the file: it ends in " (deleted)" after a package
/// replaced the program and in ".old" after the agent did
/// (`deelpe_core::update::swap`). What has to be locked is the new one under
/// the old name.
pub fn program() -> PathBuf {
    installed(&std::env::current_exe().unwrap_or_default())
}

fn installed(running: &Path) -> PathBuf {
    running
        .to_string_lossy()
        .trim_end_matches(" (deleted)")
        .trim_end_matches(".old")
        .into()
}

/// Agents up to 0.5.4 could make the previous program immutable while they
/// were being replaced. It then cannot be removed, and no later update can move
/// the program aside.
pub fn open_previous_program() {
    let mut old = program().into_os_string();
    old.push(".old");
    let old = Path::new(&old);
    if !old.exists() {
        return;
    }
    if let Err(e) = immutable(old, false) {
        tracing::warn!("previous agent program not unlocked: {e:#}");
    }
}

fn files() -> Vec<PathBuf> {
    let mut files = vec![program(), deelpe::central::CONFIG_PATH.into()];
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
        // No lock, only the reports: without them the device is protected.
        crate::audit::set_rules(true);
        out
    }

    fn unlock(&mut self) {
        crate::audit::set_rules(false);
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

/// Who is behind an attempt.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Caller {
    pub uid: u32,
    /// The account that signed in. It stays through `sudo` and `su`. A process
    /// that never had one may pick it, so `uid` is always named as well.
    pub login: Option<u32>,
}

impl Caller {
    pub fn new(uid: u32, pid: Option<i32>) -> Self {
        let login = pid
            .and_then(|pid| std::fs::read_to_string(format!("/proc/{pid}/loginuid")).ok())
            .and_then(|text| parse_login(&text));
        Self { uid, login }
    }

    fn of(pid: i32) -> Option<Self> {
        let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
        Some(Self::new(effective_uid(&status)?, Some(pid)))
    }

    fn name(self) -> String {
        match self.login.filter(|login| *login != self.uid) {
            Some(login) => format!("{}, signed in as {}", account(self.uid), account(login)),
            None => account(self.uid),
        }
    }

    /// Report what this caller tried. `true`: the device is locked, so root is
    /// refused too. Without root the answer is no in any case.
    pub fn refuse(self, sort: &'static str, what: &str) -> bool {
        let detail = format!("{} {what}", self.name());
        if self.uid == 0 {
            return deelpe_core::protect::refuse(sort, &detail);
        }
        // By sign-in: with a user namespace one person has thousands of uids.
        deelpe_core::protect::refused_user(sort, self.login.unwrap_or(self.uid), &detail);
        true
    }
}

fn parse_login(text: &str) -> Option<u32> {
    // The kernel's word for "nobody signed in".
    text.trim().parse().ok().filter(|uid| *uid != u32::MAX)
}

/// `Uid:` real, effective, saved, file system.
fn effective_uid(status: &str) -> Option<u32> {
    let uids = status.lines().find_map(|l| l.strip_prefix("Uid:"))?;
    uids.split_whitespace().nth(1)?.parse().ok()
}

/// `alice (uid 1000)`, or only the number if the name is not known here.
fn account(uid: u32) -> String {
    let mut entry: libc::passwd = unsafe { std::mem::zeroed() };
    let mut buf = vec![0 as libc::c_char; 16 * 1024];
    let mut found: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: every buffer is ours and lives until after the last use of
    // `found`, which points at `entry` or is NULL.
    let name = unsafe {
        let rc = libc::getpwuid_r(uid, &mut entry, buf.as_mut_ptr(), buf.len(), &mut found);
        (rc == 0 && !found.is_null()).then(|| {
            std::ffi::CStr::from_ptr((*found).pw_name)
                .to_string_lossy()
                .into_owned()
        })
    };
    match name {
        Some(name) => format!("{name} (uid {uid})"),
        None => format!("uid {uid}"),
    }
}

/// Is this command line one that asks systemd to stop or restart us? From root
/// `disable`, `mask`, `kill` and `freeze` are left out: they work, and what
/// comes of them is reported anyway.
fn asks_to_stop(args: &[&str], root: bool) -> bool {
    const VERBS: [&str; 7] = [
        "stop",
        "restart",
        "try-restart",
        "condrestart",
        "reload-or-restart",
        "try-reload-or-restart",
        "force-reload",
    ];
    const ROOT_MAY: [&str; 4] = ["disable", "mask", "kill", "freeze"];
    // The user's own services, not ours.
    if args.contains(&"--user") {
        return false;
    }
    let mut words = args.iter().skip(1).filter(|a| !a.starts_with('-'));
    // An option's value may come before the verb (`-t service stop deelpe`).
    words.any(|w| VERBS.contains(w) || (!root && ROOT_MAY.contains(w)))
        && words.any(|w| [UNIT, "deelpe"].contains(w))
}

/// Is this command line of our own program one that weakens the protection?
/// Only the command comes back: what follows it may be a release code.
fn asks_to_weaken<'a>(args: &[&'a str]) -> Option<[&'a str; 2]> {
    const COMMANDS: [[&str; 2]; 7] = [
        ["watch", "remove"],
        ["ignore", "add"],
        ["learn", "confirm"],
        ["learn", "remember"],
        ["learn", "restart"],
        ["central", "remove"],
        ["protection", "unlock"],
    ];
    let command = [*args.get(1)?, *args.get(2)?];
    let help = args.iter().any(|a| ["-h", "--help"].contains(a));
    (COMMANDS.contains(&command) && !help).then_some(command)
}

/// Tell the dashboard about a `systemctl stop` too. systemd turns it down
/// itself and tells nobody, so look at who starts `systemctl`: the kernel says
/// so for this one file (`FAN_OPEN_EXEC`), and the command line is in `/proc`.
/// The same for our own program: most users may not even open the service's
/// socket, so it would never hear of them.
///
/// ponytail: sees `systemctl`, not a program that talks to systemd itself (or
/// a renamed copy). It is refused all the same.
pub fn watch_stop_attempts() {
    std::thread::spawn(|| {
        if let Err(e) = stop_attempts() {
            tracing::warn!("attempts to stop or weaken the agent will not all be reported: {e:#}");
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
        // Again every minute: an update puts a new file there.
        for path in ["/usr/bin/systemctl".into(), program()] {
            let name = std::ffi::CString::new(path.as_os_str().as_encoded_bytes())?;
            let rc = unsafe {
                libc::fanotify_mark(
                    fan.as_raw_fd(),
                    libc::FAN_MARK_ADD,
                    libc::FAN_OPEN_EXEC,
                    libc::AT_FDCWD,
                    name.as_ptr(),
                )
            };
            if rc < 0 {
                return Err(os()).with_context(|| path.display().to_string());
            }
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
        // The caller first: whoever is gone by then has no command line either.
        let Some(caller) = Caller::of(pid) else {
            return;
        };
        let Ok(raw) = std::fs::read(format!("/proc/{pid}/cmdline")) else {
            return;
        };
        let text = String::from_utf8_lossy(&raw);
        let args: Vec<&str> = text.split_terminator('\0').collect();
        let program = args.first().copied().unwrap_or_default();
        let root = caller.uid == 0;
        if program.ends_with("systemctl") {
            if asks_to_stop(&args, root) {
                let command = readable(&args.join(" "));
                caller.refuse(
                    "systemctl",
                    &format!("tried to stop the agent; it was refused: {command}"),
                );
            }
            return;
        }
        if program.ends_with("deelpe") {
            // From root the service hears of it itself, and may allow it.
            if let Some(command) = asks_to_weaken(&args).filter(|_| !root) {
                caller.refuse("command", &weakened(&command.join(" ")));
            }
            return;
        }
        std::thread::sleep(std::time::Duration::from_micros(200));
    }
}

/// What the service and the watch above say about a command of ours.
pub fn weakened(command: &str) -> String {
    let command = readable(command);
    format!("tried to weaken the protection on the device; it was refused: {command}")
}

/// Somebody else's words for the dashboard: a command line can be megabytes
/// long and hold anything.
pub fn readable(text: &str) -> String {
    text.chars().filter(|c| !c.is_control()).take(200).collect()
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

    /// An agent that has just replaced itself runs from `deelpe.old`. Locking
    /// that one stopped every later update.
    #[test]
    fn after_an_update_the_new_program_is_the_one_to_lock() {
        for running in [
            "/usr/bin/deelpe",
            "/usr/bin/deelpe (deleted)",
            "/usr/bin/deelpe.old",
            "/usr/bin/deelpe.old (deleted)",
        ] {
            assert_eq!(
                installed(Path::new(running)),
                Path::new("/usr/bin/deelpe"),
                "{running}"
            );
        }
    }
}

#[cfg(test)]
mod stop_tests {
    use super::*;

    #[test]
    fn only_a_stop_of_this_service_counts() {
        let ask = |s: &str| asks_to_stop(&s.split(' ').collect::<Vec<_>>(), true);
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
        assert!(!ask("systemctl --user stop deelpe"));
    }

    #[test]
    fn without_root_the_attempt_counts_where_root_would_succeed() {
        for verb in ["disable --now", "mask", "kill -s KILL", "freeze"] {
            let line = format!("systemctl {verb} deelpe");
            let args: Vec<&str> = line.split(' ').collect();
            assert!(asks_to_stop(&args, false), "{line}");
            assert!(!asks_to_stop(&args, true), "{line}");
        }
        assert!(!asks_to_stop(&["systemctl", "status", "deelpe"], false));
    }

    #[test]
    fn a_weakening_command_is_named_without_its_arguments() {
        let ask = |s: &str| {
            asks_to_weaken(&s.split(' ').collect::<Vec<_>>()).map(|command| command.join(" "))
        };
        assert_eq!(
            ask("deelpe protection unlock --code ABCD-EFGH").as_deref(),
            Some("protection unlock")
        );
        assert_eq!(
            ask("/usr/bin/deelpe watch remove /srv").as_deref(),
            Some("watch remove")
        );
        assert_eq!(ask("deelpe watch add /srv"), None);
        assert_eq!(ask("deelpe watch remove --help"), None);
        assert_eq!(ask("deelpe status"), None);
    }

    #[test]
    fn says_who_it_was() {
        assert_eq!(parse_login("1000"), Some(1000));
        assert_eq!(parse_login("4294967295"), None);
        assert_eq!(parse_login(""), None);
        let status = "Name:\tdeelpe\nUid:\t1000\t0\t0\t0\nGid:\t1000\t0\t0\t0\n";
        assert_eq!(effective_uid(status), Some(0));
        assert_eq!(effective_uid("Name:\tdeelpe\n"), None);

        let caller = |uid, login| Caller { uid, login }.name();
        let nobody = 4_000_000_000;
        assert_eq!(caller(0, None), "root (uid 0)");
        assert_eq!(caller(0, Some(0)), "root (uid 0)");
        assert_eq!(
            caller(0, Some(nobody)),
            "root (uid 0), signed in as uid 4000000000"
        );
    }

    #[test]
    fn a_command_line_is_cut_and_has_no_control_characters() {
        assert_eq!(readable("stop\n\u{1b}[2J deelpe"), "stop[2J deelpe");
        assert_eq!(readable(&"x".repeat(5000)).len(), 200);
    }
}
