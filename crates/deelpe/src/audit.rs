//! Who without root was refused a `kill` of the agent, or its files?
//!
//! The kernel turns both down by itself and tells nobody: fanotify reports
//! what succeeded, and `kill` is no file at all. Only its audit system sees a
//! refused call. While the device is protected ([`set_rules`]), these rules
//! are in it:
//!
//! 1. signals refused with `EPERM`. The record names the target, so the rule
//!    does not depend on our PID;
//! 2. calls refused on the program or on our folders themselves;
//! 3. opens, deletions and the like refused with `EACCES` to somebody who
//!    signed in. Our folders are closed (0700), so the kernel stops before it
//!    knows which file was meant, and no rule can name ours. The CIS
//!    benchmark asks for the same rule.
//!
//! They are read as `journald` reads them, next to `auditd` and not in its
//! place. Rules of others are neither changed nor needed. Whoever keeps an
//! audit log finds these records in it, too.
//!
//! ponytail: 64-bit calls only. A 32-bit program is refused just the same,
//! without an alert; a second set of rules for that when somebody needs it.

use crate::protect::{program, readable, Caller, DIR};
use anyhow::{bail, ensure, Context, Result};
use std::io::Error;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

const CONFIG_DIR: &str = "/etc/deelpe";
/// Marks our rules in `auditctl -l` and their records.
const KEY: &str = "deelpe-refused";

#[cfg(target_arch = "x86_64")]
const ARCH: u32 = 0xC000_003E;
#[cfg(target_arch = "aarch64")]
const ARCH: u32 = 0xC000_00B7;

const SIGNALS: &[i64] = &[
    libc::SYS_kill,
    libc::SYS_tkill,
    libc::SYS_tgkill,
    libc::SYS_pidfd_send_signal,
];
const OPENS: &[i64] = &[
    libc::SYS_openat,
    libc::SYS_openat2,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_open,
];
const CHANGES: &[i64] = &[
    libc::SYS_unlinkat,
    libc::SYS_renameat,
    libc::SYS_renameat2,
    libc::SYS_linkat,
    libc::SYS_truncate,
    libc::SYS_fchmodat,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_creat,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_unlink,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_rename,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_link,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_chmod,
];

// linux/audit.h; `libc` has none of it.
const GET: u16 = 1000;
const SET: u16 = 1001;
const ADD_RULE: u16 = 1011;
const DEL_RULE: u16 = 1012;
const SYSCALL: u16 = 1300;
const PATH: u16 = 1302;
const CWD: u16 = 1307;
const OBJ_PID: u16 = 1318;
const EOE: u16 = 1320;
const F_EUID: u32 = 2;
const F_LOGINUID: u32 = 9;
const F_ARCH: u32 = 11;
const F_EXIT: u32 = 103;
const F_SUCCESS: u32 = 104;
const F_WATCH: u32 = 105;
const F_DIR: u32 = 107;
const F_KEY: u32 = 210;
const EQUAL: u32 = 0x4000_0000;
const NOT_EQUAL: u32 = 0x3000_0000;

/// `struct audit_rule_data`: always write a record when such a call returns.
fn rule(calls: Option<&[i64]>, fields: &[(u32, u32, u32)], place: Option<(u32, &str)>) -> Vec<u8> {
    let mut mask = [if calls.is_none() { u32::MAX } else { 0 }; 64];
    for nr in calls.unwrap_or_default() {
        mask[*nr as usize / 32] |= 1 << (nr % 32);
    }
    let mut all = vec![(F_ARCH, EQUAL, ARCH), (F_EUID, NOT_EQUAL, 0)];
    all.extend(fields);
    let mut text = String::new();
    for (field, value) in place.into_iter().chain([(F_KEY, KEY)]) {
        all.push((field, EQUAL, value.len() as u32));
        text += value;
    }
    let column = |pick: fn(&(u32, u32, u32)) -> u32| {
        let mut out = [0u32; 64];
        for (to, from) in out.iter_mut().zip(&all) {
            *to = pick(from);
        }
        out
    };
    const AT_EXIT: u32 = 4;
    const ALWAYS: u32 = 2;
    [AT_EXIT, ALWAYS, all.len() as u32]
        .into_iter()
        .chain(mask)
        .chain(column(|f| f.0))
        .chain(column(|f| f.2))
        .chain(column(|f| f.1))
        .chain([text.len() as u32])
        .flat_map(u32::to_ne_bytes)
        .chain(text.bytes())
        .collect()
}

fn rules() -> Vec<Vec<u8>> {
    let refused = |errno: i32| (F_EXIT, EQUAL, -errno as u32);
    let failed = (F_SUCCESS, EQUAL, 0);
    let files = [OPENS, CHANGES].concat();
    let program = program();
    vec![
        rule(Some(SIGNALS), &[refused(libc::EPERM)], None),
        rule(None, &[failed], Some((F_WATCH, &program.to_string_lossy()))),
        rule(None, &[failed], Some((F_DIR, CONFIG_DIR))),
        rule(None, &[failed], Some((F_DIR, DIR))),
        rule(
            Some(&files),
            &[refused(libc::EACCES), (F_LOGINUID, NOT_EQUAL, u32::MAX)],
            None,
        ),
    ]
}

fn socket(groups: u32) -> Result<OwnedFd> {
    let raw = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_AUDIT,
        )
    };
    ensure!(raw >= 0, "audit socket: {}", Error::last_os_error());
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    addr.nl_family = libc::AF_NETLINK as u16;
    addr.nl_groups = groups;
    // Never wait for the kernel for good: the caller may hold a lock.
    let wait = libc::timeval {
        tv_sec: 2,
        tv_usec: 0,
    };
    let ok = unsafe {
        libc::bind(
            raw,
            (&addr as *const libc::sockaddr_nl).cast(),
            std::mem::size_of_val(&addr) as u32,
        ) == 0
            && libc::setsockopt(
                raw,
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&wait as *const libc::timeval).cast(),
                std::mem::size_of_val(&wait) as u32,
            ) == 0
    };
    ensure!(ok, "audit socket: {}", Error::last_os_error());
    Ok(fd)
}

fn receive(fd: &OwnedFd, buf: &mut [u8]) -> std::io::Result<usize> {
    let n = unsafe { libc::recv(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
    usize::try_from(n).map_err(|_| Error::last_os_error())
}

/// Type and payload of the message in the buffer. An audit message comes
/// alone, and its length field is not to be relied on: the kernel leaves the
/// header out of it for records.
fn message(buf: &[u8]) -> Option<(u16, &[u8])> {
    let kind = u16::from_ne_bytes(buf.get(4..6)?.try_into().ok()?);
    Some((kind, buf.get(16..)?))
}

/// Send one request and wait for the message of type `until`. An error or the
/// receipt is `NLMSG_ERROR`; what `GET` asked for may come after its receipt.
fn ask(fd: &OwnedFd, kind: u16, payload: &[u8], until: u16) -> Result<Vec<u8>> {
    let flags = (libc::NLM_F_REQUEST | libc::NLM_F_ACK) as u16;
    let mut out = Vec::with_capacity(16 + payload.len());
    out.extend((16 + payload.len() as u32).to_ne_bytes());
    out.extend(kind.to_ne_bytes());
    out.extend(flags.to_ne_bytes());
    out.extend([0; 8]);
    out.extend(payload);
    let n = unsafe { libc::send(fd.as_raw_fd(), out.as_ptr().cast(), out.len(), 0) };
    ensure!(n >= 0, "audit request: {}", Error::last_os_error());
    let mut buf = [0u8; 9000];
    loop {
        let n = receive(fd, &mut buf).context("audit answer")?;
        if let Some((_, data)) = message(&buf[..n]).filter(|(kind, _)| *kind == until) {
            return Ok(data.to_vec());
        }
    }
}

/// The errno of a request that only does something, 0 for done.
fn order(fd: &OwnedFd, kind: u16, payload: &[u8]) -> Result<i32> {
    let receipt = ask(fd, kind, payload, libc::NLMSG_ERROR as u16)?;
    let code = receipt.get(..4).context("audit answer too short")?;
    Ok(-i32::from_ne_bytes(code.try_into()?))
}

/// Ubuntu and Debian start with auditing off, and without it no rule reports
/// anything. Where nobody else uses it we switch it on, and off again when the
/// protection ends. `/run` forgets with the kernel at the next boot.
fn set_auditing(fd: &OwnedFd, on: bool) -> Result<()> {
    const OURS: &str = "/run/deelpe-audit";
    let status = ask(fd, GET, &[], GET)?;
    let field = |i: usize| {
        let bytes = status.get(i * 4..i * 4 + 4).context("audit status")?;
        anyhow::Ok(u32::from_ne_bytes(bytes.try_into()?))
    };
    let (enabled, auditd) = (field(1)? != 0, field(3)? != 0);
    if enabled == on || (!on && (auditd || !Path::new(OURS).exists())) {
        return Ok(());
    }
    // Whoever runs auditd with auditing off means it.
    ensure!(!auditd, "auditing is switched off (auditctl -e 1)");
    // `struct audit_status`: which field is meant, then all of them.
    const ENABLED: u32 = 1;
    let mut set = [0u32; 11];
    (set[0], set[1]) = (ENABLED, on.into());
    let code = order(fd, SET, &set.map(u32::to_ne_bytes).concat())?;
    ensure!(code == 0, "auditing: {}", Error::from_raw_os_error(code));
    if on {
        std::fs::write(OURS, "")?;
    } else {
        std::fs::remove_file(OURS)?;
    }
    Ok(())
}

/// Put our rules in, or take them out. Called again every minute: an
/// `augenrules --load` drops them.
pub fn set_rules(on: bool) {
    // Once per change, not every minute.
    static TOLD: AtomicBool = AtomicBool::new(false);
    match change_rules(on) {
        Ok(()) => TOLD.store(false, Ordering::Relaxed),
        Err(e) if on && !TOLD.swap(true, Ordering::Relaxed) => {
            tracing::warn!("a refused kill or access to the agent's files is not reported: {e:#}")
        }
        Err(e) => tracing::debug!("audit rules: {e:#}"),
    }
}

fn change_rules(on: bool) -> Result<()> {
    let fd = socket(0)?;
    let kind = if on { ADD_RULE } else { DEL_RULE };
    for rule in rules() {
        match order(&fd, kind, &rule)? {
            0 => {}
            libc::EEXIST if on => {}
            libc::ENOENT if !on => {}
            // `auditctl -e 2`: nobody changes a rule until the next boot.
            libc::EPERM => bail!("the audit rules are locked or not ours to change"),
            code => bail!("audit rule: {}", Error::from_raw_os_error(code)),
        }
    }
    set_auditing(&fd, on)
}

/// One audited call, from its records.
#[derive(Debug, Default)]
struct Call {
    serial: String,
    syscall: String,
    cwd: String,
    names: Vec<String>,
    target: Option<u32>,
}

/// So many refused calls a minute go through our rules. Beyond, they are taken
/// out until [`set_rules`] is called the next time: somebody without root in
/// a loop must not push everything else out of the machine's audit log.
const MAX_A_MINUTE: u32 = 600;

/// Report what the rules find, as long as the device is protected.
pub fn watch() {
    std::thread::spawn(|| loop {
        if deelpe_core::protect::locked() {
            if let Err(e) = read_records() {
                tracing::debug!("audit records: {e:#}");
            }
        }
        std::thread::sleep(Duration::from_secs(1));
    });
}

fn read_records() -> Result<()> {
    const READ_LOG: u32 = 1;
    let fd = socket(READ_LOG)?;
    let mut buf = vec![0u8; 9000];
    let mut call = Call::default();
    let mut since = Instant::now();
    let mut ours = 0;
    while deelpe_core::protect::locked() {
        let n = match receive(&fd, &mut buf) {
            Ok(n) => n,
            // Nothing for two seconds, or more than we could read.
            Err(e) if matches!(e.raw_os_error(), Some(libc::EAGAIN | libc::ENOBUFS)) => continue,
            Err(e) => return Err(e.into()),
        };
        let Some((kind, data)) = message(&buf[..n]) else {
            continue;
        };
        let text = String::from_utf8_lossy(data);
        let text = text.trim_end_matches('\0');
        if since.elapsed() > Duration::from_secs(60) {
            (since, ours) = (Instant::now(), 0);
        }
        if kind == SYSCALL && text.contains(KEY) {
            ours += 1;
            if ours == MAX_A_MINUTE {
                tracing::warn!(
                    "{MAX_A_MINUTE} refused calls in a minute, not watching for the rest of it"
                );
                set_rules(false);
            }
        }
        if let Some(done) = call.add(kind, text) {
            report(&done);
        }
    }
    Ok(())
}

impl Call {
    /// Take in one record. `Some`: the call is complete.
    fn add(&mut self, kind: u16, text: &str) -> Option<Call> {
        // `audit(1798548102.802:113): syscall=129 success=no …`
        let (stamp, fields) = text.split_once("): ")?;
        if self.serial != stamp {
            *self = Call {
                serial: stamp.to_string(),
                ..Call::default()
            };
        }
        match kind {
            SYSCALL => self.syscall = fields.to_string(),
            CWD => self.cwd = value(fields, "cwd").unwrap_or_default(),
            PATH => self.names.extend(value(fields, "name")),
            OBJ_PID => self.target = value(fields, "opid").and_then(|v| v.parse().ok()),
            EOE => return Some(std::mem::take(self)),
            _ => {}
        }
        None
    }

    fn number(&self, key: &str) -> Option<i64> {
        value(&self.syscall, key)?.parse().ok()
    }

    /// `a0` to `a3` are in hex.
    fn argument(&self, key: &str) -> Option<i64> {
        i64::from_str_radix(&value(&self.syscall, key)?, 16).ok()
    }

    /// The signal that was refused to us.
    fn signal(&self, own: u32) -> Option<i64> {
        let nr = self.number("syscall")?;
        if self.target != Some(own) || !SIGNALS.contains(&nr) {
            return None;
        }
        let at = if nr == libc::SYS_tgkill { "a2" } else { "a1" };
        // 0 only asks whether the process is there.
        self.argument(at).filter(|signal| *signal != 0)
    }

    /// The file of ours that was refused.
    fn file(&self, program: &Path) -> Option<PathBuf> {
        let opens = OPENS.contains(&self.number("syscall")?);
        self.names
            .iter()
            .map(|name| clean(&Path::new(&self.cwd).join(name)))
            .find(|path| {
                [DIR, CONFIG_DIR].iter().any(|dir| {
                    // Only listing the folder: every `find /etc` does.
                    path.starts_with(dir) && !(opens && path == Path::new(dir))
                }) || path == program
            })
    }
}

/// `key=value` in a record. Text comes in quotes, or in hex if it holds
/// anything that could end them.
fn value(fields: &str, key: &str) -> Option<String> {
    let raw = fields
        .split(' ')
        .find_map(|f| f.strip_prefix(key)?.strip_prefix('='))?;
    if let Some(text) = raw.strip_prefix('"') {
        return Some(text.trim_end_matches('"').to_string());
    }
    if ["name", "cwd", "comm", "exe"].contains(&key) {
        let bytes: Option<Vec<u8>> = (0..raw.len() / 2)
            .map(|i| u8::from_str_radix(raw.get(i * 2..i * 2 + 2)?, 16).ok())
            .collect();
        return bytes.map(|b| String::from_utf8_lossy(&b).into_owned());
    }
    Some(raw.to_string())
}

/// Without `.` and `..`, by text: the user may not look the path up.
fn clean(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for part in path.components() {
        match part {
            Component::ParentDir => {
                out.pop();
            }
            Component::CurDir => {}
            part => out.push(part),
        }
    }
    out
}

fn report(call: &Call) {
    let Some(uid) = call.number("euid").and_then(|v| u32::try_from(v).ok()) else {
        return;
    };
    // Also from rules of others, and then from anybody.
    if uid == 0 || value(&call.syscall, "success").as_deref() != Some("no") {
        return;
    }
    let caller = Caller {
        uid,
        login: call
            .number("auid")
            .and_then(|v| u32::try_from(v).ok())
            .filter(|v| *v != u32::MAX),
    };
    let comm = readable(&value(&call.syscall, "comm").unwrap_or_default());
    let program = program();
    if let Some(signal) = call.signal(std::process::id()) {
        caller.refuse(
            "signal",
            &format!("tried to kill the agent; it was refused: {comm}, signal {signal}"),
        );
    } else if let Some(file) = call.file(&program) {
        // Our own program reads its files for `status`; what weakens the
        // protection is reported by command.
        if value(&call.syscall, "exe").is_some_and(|exe| Path::new(&exe) == program) {
            return;
        }
        let file = readable(&file.to_string_lossy());
        caller.refuse(
            "file",
            &format!("tried to open or change a file of the agent; it was refused: {comm} {file}"),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn call(records: &[(u16, &str)]) -> Call {
        let mut call = Call::default();
        for (kind, text) in records {
            assert!(call.add(*kind, &format!("audit(1.2:3): {text}")).is_none());
        }
        call.add(EOE, "audit(1.2:3): ").expect("complete")
    }

    fn signal(nr: i64, a1: &str, a2: &str, opid: u32) -> Option<i64> {
        call(&[
            (
                SYSCALL,
                &format!("arch=c00000b7 syscall={nr} success=no exit=-1 a0=189a a1={a1} a2={a2} a3=0 items=0 ppid=1 pid=2 auid=1000 uid=1000 euid=1000 comm=\"kill\""),
            ),
            (OBJ_PID, &format!("opid={opid} oauid=-1 ouid=0 ocomm=\"deelpe\"")),
        ])
        .signal(6298)
    }

    #[test]
    fn a_refused_signal_counts_if_it_was_for_us() {
        assert_eq!(signal(libc::SYS_kill, "f", "0", 6298), Some(15));
        assert_eq!(signal(libc::SYS_pidfd_send_signal, "9", "0", 6298), Some(9));
        assert_eq!(signal(libc::SYS_tgkill, "189a", "9", 6298), Some(9));
        assert_eq!(signal(libc::SYS_kill, "0", "0", 6298), None, "only asks");
        assert_eq!(signal(libc::SYS_kill, "9", "0", 77), None, "somebody else");
        assert_eq!(signal(libc::SYS_openat, "9", "0", 6298), None);
    }

    #[test]
    fn a_refused_file_counts_if_it_is_ours() {
        let file = |nr: i64, cwd: &str, name: &str| {
            call(&[
                (SYSCALL, &format!("syscall={nr} success=no exit=-13")),
                (CWD, &format!("cwd={cwd}")),
                (PATH, &format!("item=0 name={name} nametype=UNKNOWN")),
            ])
            .file(Path::new("/usr/bin/deelpe"))
        };
        let (open, remove) = (libc::SYS_openat, libc::SYS_unlinkat);
        let config = Some(PathBuf::from("/etc/deelpe/config.json"));
        assert_eq!(file(open, "\"/\"", "\"/etc/deelpe/config.json\""), config);
        assert_eq!(file(open, "\"/etc\"", "\"deelpe/config.json\""), config);
        assert_eq!(
            file(open, "\"/home/ann\"", "\"../../etc/./deelpe/config.json\""),
            config
        );
        // In hex, because of the space: `/etc/deelpe/a b`.
        assert_eq!(
            file(open, "\"/\"", "2F6574632F6465656C70652F612062"),
            Some("/etc/deelpe/a b".into())
        );
        assert!(file(open, "\"/\"", "\"/usr/bin/deelpe\"").is_some());
        assert!(file(remove, "\"/\"", "\"/etc/deelpe\"").is_some());
        assert_eq!(file(open, "\"/\"", "\"/etc/deelpe\""), None, "find /etc");
        assert_eq!(file(open, "\"/\"", "\"/etc/deelpe.old/x\""), None);
        assert_eq!(file(open, "\"/\"", "\"/root/x\""), None);
        assert_eq!(file(open, "\"/\"", "(null)"), None);
    }

    #[test]
    fn records_of_two_calls_are_not_mixed() {
        let mut call = Call::default();
        call.add(OBJ_PID, "audit(1.2:3): opid=6298");
        call.add(SYSCALL, "audit(1.2:4): syscall=129 success=no a1=9");
        let done = call.add(EOE, "audit(1.2:4): ").unwrap();
        assert_eq!(done.signal(6298), None);
    }

    /// The layout the kernel expects: 4 × 64 columns, 4 single words.
    #[test]
    fn a_rule_has_the_size_the_kernel_expects() {
        let text = CONFIG_DIR.len() + KEY.len();
        let r = rule(Some(SIGNALS), &[], Some((F_DIR, CONFIG_DIR)));
        assert_eq!(r.len(), 4 * (3 + 4 * 64 + 1) + text);
        assert!(r.ends_with(b"/etc/deelpedeelpe-refused"));
        let word = |i: usize| u32::from_ne_bytes(r[i * 4..i * 4 + 4].try_into().unwrap());
        assert_eq!(word(2), 4, "arch, euid, dir, key");
        let nr = libc::SYS_kill as usize;
        assert_eq!(word(3 + nr / 32) >> (nr % 32) & 1, 1);
        assert_eq!(word(3 + 64), F_ARCH);
        assert_eq!(word(3 + 2 * 64), ARCH);
        assert_eq!(word(3 + 3 * 64), EQUAL);
    }
}
