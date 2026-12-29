//! Whose SSH session is this? The client address behind a process, for the
//! exceptions of a guarded folder ([`deelpe_core::config::GuardException`]).
//!
//! The address comes from the TCP socket of the SSH session, never from
//! `SSH_CONNECTION`: a user with a shell starts `sftp-server` with whatever
//! environment they like. And it comes from the **root-owned** session
//! process (`sshd: ann [priv]`), not from the user's (`sshd: ann@notty`):
//! that one also holds the connections of an `ssh -L`, which lead wherever
//! the user wants.
//!
//! `None` is the answer to every doubt, and it grants nothing: the guard
//! then refuses as if there were no exception.
//!
//! Everything is read from `/proc`: this runs while the kernel holds an
//! open, see [`super::guard`].

use super::fanotify::{cmdline, parse_ppid, readlink};
use deelpe_core::config::SshClient;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::unix::fs::MetadataExt;

/// Debian and Ubuntu, then EL. By full path: a name alone is chosen by
/// whoever made the file.
const SFTP_SERVER: &[&str] = &[
    "/usr/lib/openssh/sftp-server",
    "/usr/libexec/openssh/sftp-server",
];
/// OpenSSH 9.8 moved the session out of `sshd` into `sshd-session`; EL9 took
/// that over with 9.9.
const SSHD: &[&str] = &[
    "/usr/sbin/sshd",
    "/usr/bin/sshd",
    "/usr/lib/openssh/sshd-session",
    "/usr/libexec/openssh/sshd-session",
];
/// Ancestors asked. Between the session and the program lie shells, `sudo`
/// and scripts that call each other.
const DEPTH: usize = 32;

/// Sessions remembered at most; beyond that all are asked again.
const MAX_SESSIONS: usize = 1024;

/// The clients of the sessions seen so far. A session keeps its client for
/// life, and finding it reads the whole socket table: 10 ms per open with
/// 6000 connections on the machine, measured on 2026-12-23, and every other
/// open in a guarded folder waits meanwhile. A doubt is not remembered.
///
/// By PID and start time, so a reused PID inherits nothing.
#[derive(Default)]
pub(super) struct Clients(HashMap<(u32, u64), IpAddr>);

impl Clients {
    /// The client of the SSH session this process belongs to. `None` for
    /// everything outside of one, and for what left it: a program that
    /// detached hangs off PID 1, and so does `tmux`, where the next one to
    /// attach may come from anywhere.
    pub(super) fn of(&mut self, pid: u32) -> Option<SshClient> {
        let sftp = serves_sftp(pid);
        let session = session_of(pid)?;
        let key = (session, start_time(session)?);
        if let Some(ip) = self.0.get(&key) {
            return Some(SshClient { ip: *ip, sftp });
        }
        let ip = client_of(session)?;
        if self.0.len() >= MAX_SESSIONS {
            self.0.clear();
        }
        self.0.insert(key, ip);
        Some(SshClient { ip, sftp })
    }
}

fn serves_sftp(pid: u32) -> bool {
    runs(pid, SFTP_SERVER)
        || (runs(pid, SSHD)
            && cmdline(pid).is_some_and(|c| c.trim_end().ends_with("@internal-sftp")))
}

/// The root-owned process of the SSH session a program belongs to.
fn session_of(pid: u32) -> Option<u32> {
    let mut p = parse_ppid(&status(pid)?)?;
    for _ in 0..DEPTH {
        if p <= 1 {
            return None;
        }
        let status = status(p)?;
        if all_root(&status) && runs(p, SSHD) {
            return Some(p);
        }
        p = parse_ppid(&status)?;
    }
    None
}

/// Clock ticks since boot, field 22 of `/proc/<pid>/stat`. Counted from the
/// last bracket: the program name in front of it may hold spaces.
fn start_time(pid: u32) -> Option<u64> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let (_, rest) = stat.rsplit_once(')')?;
    rest.split_whitespace().nth(19)?.parse().ok()
}

fn status(pid: u32) -> Option<String> {
    std::fs::read_to_string(format!("/proc/{pid}/status")).ok()
}

/// Real, effective, saved and filesystem UID. Not the owner of `/proc/<pid>`:
/// that reads root for every process that is not dumpable, and the user's
/// own `sshd` is one of those.
fn all_root(status: &str) -> bool {
    status
        .lines()
        .find_map(|l| l.strip_prefix("Uid:"))
        .is_some_and(|v| {
            let mut n = 0;
            v.split_whitespace().all(|u| {
                n += 1;
                u == "0"
            }) && n == 4
        })
}

/// Is the program one of these, and does the file belong to root? Asked of
/// the running inode, so a package upgrade during the session (` (deleted)`)
/// changes nothing.
fn runs(pid: u32, paths: &[&str]) -> bool {
    let exe = format!("/proc/{pid}/exe");
    readlink(&exe).is_some_and(|p| paths.contains(&p.trim_end_matches(" (deleted)")))
        && std::fs::metadata(&exe).is_ok_and(|m| m.uid() == 0)
}

fn client_of(session: u32) -> Option<IpAddr> {
    let sockets: HashSet<u64> = std::fs::read_dir(format!("/proc/{session}/fd"))
        .ok()?
        .flatten()
        .filter_map(|e| {
            let to = std::fs::read_link(e.path()).ok()?;
            let inode = to.to_str()?.strip_prefix("socket:[")?;
            inode.strip_suffix(']')?.parse().ok()
        })
        .collect();
    // The session's own tables: it may run in another network namespace.
    let mut table = std::fs::read_to_string(format!("/proc/{session}/net/tcp")).ok()?;
    // Missing where IPv6 is switched off.
    table += &std::fs::read_to_string(format!("/proc/{session}/net/tcp6")).unwrap_or_default();
    peer(&table, &sockets)
}

/// A line of `/proc/net/tcp{,6}`.
struct Row {
    local: SocketAddr,
    remote: SocketAddr,
    established: bool,
    inode: u64,
}

/// The far end of the one established connection among these sockets.
///
/// Not if there are several: a root login has no second session process, so
/// its forwards sit next to the client's connection. And not if the
/// connection comes from this machine — then its other end is in the same
/// table. Otherwise anyone with a shell on a server inside a trusted network
/// would arrive from a trusted address by `sftp` to the server itself, or
/// through `ssh -L`.
fn peer(table: &str, sockets: &HashSet<u64>) -> Option<IpAddr> {
    let rows: Vec<Row> = table.lines().filter_map(row).collect();
    let mut mine = rows
        .iter()
        .filter(|r| r.established && sockets.contains(&r.inode));
    let (Some(s), None) = (mine.next(), mine.next()) else {
        return None;
    };
    let from_here = s.remote.ip().is_loopback()
        || rows
            .iter()
            .any(|r| r.local == s.remote && r.remote == s.local);
    (!from_here).then(|| s.remote.ip())
}

/// `0: 01004D0A:0016 07014D0A:86B2 01 <queues> <timer> <retr> <uid> <timeout> <inode> …`;
/// the heading does not parse and drops out.
fn row(line: &str) -> Option<Row> {
    let mut f = line.split_whitespace().skip(1);
    let local = addr(f.next()?)?;
    let remote = addr(f.next()?)?;
    let established = f.next()? == "01";
    let inode = f.nth(5)?.parse().ok()?;
    Some(Row {
        local,
        remote,
        established,
        inode,
    })
}

/// The kernel prints each 32-bit word of the address as a number of this
/// machine, so its bytes here are the ones on the wire. An IPv4 client of an
/// IPv6 socket (`::ffff:10.0.5.7`) comes out as IPv4, as the list names it.
fn addr(field: &str) -> Option<SocketAddr> {
    let (ip, port) = field.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    let word = |i: usize| {
        u32::from_str_radix(ip.get(i * 8..i * 8 + 8)?, 16)
            .ok()
            .map(u32::to_ne_bytes)
    };
    let ip = match ip.len() {
        8 => IpAddr::from(Ipv4Addr::from(word(0)?)),
        32 => {
            let mut all = [0u8; 16];
            for (i, part) in all.as_chunks_mut::<4>().0.iter_mut().enumerate() {
                *part = word(i)?;
            }
            IpAddr::from(Ipv6Addr::from(all)).to_canonical()
        }
        _ => return None,
    };
    Some(SocketAddr::new(ip, port))
}

// The words are in the byte order of the machine; these are little-endian,
// as are both architectures the agent is built for.
#[cfg(all(test, target_endian = "little"))]
mod tests {
    use super::*;

    const HEAD: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";
    const LISTEN: &str = "   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 11 1 0 100 0 0 10 0\n";
    /// 10.77.1.7:34482 to 10.77.1.1:22, addresses as read on Rocky 9.9.
    const CLIENT: &str = "   1: 01014D0A:0016 07014D0A:86B2 01 00000000:00000000 02:000A7C11 00000000     0        0 21 2 0 20 4 29 10 -1\n";
    /// The user's `ssh -L`: from 10.77.1.1 to 10.0.5.9:22.
    const FORWARD: &str = "   2: 01014D0A:9C40 0905000A:0016 01 00000000:00000000 00:00000000 00000000  1000        0 31 1 0 20 4 0 10 -1\n";
    const V6: &str = "   0: 010077FD000000000000000001000000:0016 010077FD000000000000000007000000:AD02 01 00000000:00000000 02:000A7C11 00000000     0        0 41 2 0 20 4 29 10 -1\n";
    const MAPPED: &str = "   1: 0000000000000000FFFF000001014D0A:0016 0000000000000000FFFF000007014D0A:86B4 01 00000000:00000000 02:000A7C11 00000000     0        0 51 2 0 20 4 29 10 -1\n";

    fn ask(table: &str, sockets: &[u64]) -> Option<String> {
        peer(table, &sockets.iter().copied().collect()).map(|ip| ip.to_string())
    }

    #[test]
    fn the_client_is_the_far_end_of_the_sessions_socket() {
        let table = [HEAD, LISTEN, CLIENT, FORWARD, HEAD, V6, MAPPED].concat();
        assert_eq!(ask(&table, &[21]).as_deref(), Some("10.77.1.7"));
        assert_eq!(ask(&table, &[41]).as_deref(), Some("fd77:1::7"));
        assert_eq!(ask(&table, &[51]).as_deref(), Some("10.77.1.7"));
    }

    #[test]
    fn a_doubt_is_no_client() {
        let table = [HEAD, LISTEN, CLIENT, FORWARD].concat();
        assert_eq!(ask(&table, &[]), None, "no socket");
        assert_eq!(ask(&table, &[11]), None, "only listening");
        assert_eq!(ask(&table, &[21, 31]), None, "a root login with a forward");
        assert_eq!(ask("", &[21]), None, "gone from the table");
        assert_eq!(ask("   1: zz:0016 07014D0A:86B2 01", &[21]), None);
    }

    /// `sftp` from the machine to itself, by its address on the network.
    #[test]
    fn a_connection_from_this_machine_is_not_a_client() {
        let out = "   3: 07014D0A:86B2 01014D0A:0016 01 00000000:00000000 00:00000000 00000000  1000        0 61 1 0 20 4 0 10 -1\n";
        assert_eq!(ask(&[CLIENT, out].concat(), &[21]), None);
        // The same over a socket that speaks both families.
        let out = "   3: 0000000000000000FFFF000007014D0A:86B2 0000000000000000FFFF000001014D0A:0016 01 00000000:00000000 00:00000000 00000000  1000        0 61 1 0 20 4 0 10 -1\n";
        assert_eq!(ask(&[CLIENT, out].concat(), &[21]), None);
        let lo = CLIENT.replace("07014D0A", "0100007F");
        assert_eq!(ask(&lo, &[21]), None);
    }

    #[test]
    fn only_a_process_that_is_root_throughout_is_a_session() {
        assert!(all_root(
            "Name:\tsshd\nUid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0\n"
        ));
        assert!(!all_root("Uid:\t1000\t1000\t1000\t1000\n"));
        assert!(!all_root("Uid:\t1000\t0\t0\t0\n"), "setuid");
        assert!(!all_root("Name:\tsshd\n"));
    }

    #[test]
    fn a_program_outside_of_a_session_has_no_client() {
        let mut c = Clients::default();
        assert_eq!(c.of(1), None);
        assert!(c.0.is_empty());
    }

    #[test]
    fn the_start_time_tells_a_process_from_an_older_one() {
        let mut child = std::process::Command::new("sleep")
            .arg("9")
            .spawn()
            .unwrap();
        let (own, later) = (start_time(std::process::id()), start_time(child.id()));
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(own.is_some() && own <= later, "{own:?} {later:?}");
        assert_eq!(start_time(child.id()), None);
    }
}
