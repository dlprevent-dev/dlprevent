use crate::identity::ProcessIdentity;
use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    /// Protected folders. Accesses below them make a process "touched".
    pub watched: Vec<PathBuf>,
    /// How long a process counts as touched after its last file access.
    pub touch_ttl_secs: u64,
    /// Network polling interval.
    pub net_poll_secs: u64,
    /// Below this amount sent (bytes) per interval no alert is raised.
    pub min_bytes_out: u64,
    /// How long a copy or a written file outside the protected folders
    /// counts as derived (copy tracking).
    pub derived_ttl_secs: u64,
    /// How long alerts stay on disk; 0 = unlimited.
    pub alert_retain_days: u32,
    /// Duration of the silent learning phase (M2), in days.
    pub learn_days: u32,
    /// Processes that are never reported. Rules: `TEAM/signing-id`,
    /// `TEAM/prefix.*`, `team:TEAM` or, without a team, just `signing-id`
    /// or `prefix.*` (weaker: any signature may call itself that).
    /// Default: system services that read every file and have network.
    pub ignored: Vec<String>,
    /// Strict folders ("block all"). See [`Strict`].
    pub strict: Vec<Strict>,
    /// Processes allowed by hand: no noise from the learning phase, no
    /// `new` and no `deviation` alert. Program name in comparison form
    /// ([`crate::identity::image_name`]).
    ///
    /// **Not** the same as [`Config::ignored`]: a forbidden destination in
    /// a strict folder stays an alert including the intervention. Whoever
    /// wants to take a process out of the correlator altogether takes
    /// `ignored`. Enforced in [`crate::pipeline::judge`]. Handed out by the
    /// central server.
    pub allow_processes: std::collections::BTreeSet<String>,
    /// Locally managed open guards. Never rewritten by central policy.
    pub guarded: Vec<Guard>,
    /// Last successfully applied dashboard guards, retained while offline.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub central_guarded: Vec<Guard>,
    /// What must not leave because of what it says ([`crate::content`]). From
    /// the central server like the strict folders, kept while offline. The
    /// Linux service reads them here; the Windows agent has its own store.
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "crate::content::known_rules"
    )]
    pub content_rules: Vec<crate::content::ContentRule>,
}

/// A folder the kernel holds every open in until the service has answered
/// (`FAN_OPEN_PERM`), and the answer is no for the programs named here.
///
/// The other rules act after the fact — the touch, the cage, the removed
/// copy. This one acts before the first byte: `cat` gets `Permission
/// denied`. It is meant for what an AI agent must never read
/// (`/root/.ssh`), not for a share people work in.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Guard {
    pub path: PathBuf,
    /// Pieces of a command line (`hermes`). An open is refused when the
    /// process or one of its ancestors carries one of them. Empty: refused
    /// for every program except this service.
    pub processes: Vec<String>,
    /// Clients this guard lets through all the same. Lifts the refusal of
    /// this guard only: any other one over the same file still refuses.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub exceptions: Vec<GuardException>,
    /// Clients let through for a while, see [`Guard::lets_through`].
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub grants: Vec<Grant>,
}

impl Guard {
    /// May this client open the file, which lies in the folder, at `now`?
    /// `client` is only asked when an exception or a grant in force could
    /// let it through.
    ///
    /// A grant names no protocol. It stands for SFTP, the way a file leaves
    /// through a guard, and for every program over SSH only where the rule
    /// itself lets some client do that.
    pub fn lets_through(
        &self,
        file: &Path,
        now: DateTime<Utc>,
        client: impl Fn() -> Option<SshClient>,
    ) -> bool {
        let ssh = self
            .exceptions
            .iter()
            .any(|e| e.protocol == GuardProtocol::Ssh);
        self.exceptions.iter().any(|e| e.covers(client()))
            || self.grants.iter().any(|g| {
                g.in_force(&self.path, file, now)
                    && client().is_some_and(|c| {
                        (c.sftp || ssh) && crate::allow::allows(&g.to, Some(c.ip), None)
                    })
            })
    }
}

/// Opens let through a guard because of who is at the other end of the
/// connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardException {
    pub protocol: GuardProtocol,
    /// Addresses and networks (CIDR), no names, no ports.
    #[serde(default)]
    pub from: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GuardProtocol {
    Sftp,
    /// Every program in an SSH session of the client: its shell, `cat`,
    /// `rsync`, and SFTP as well.
    Ssh,
    /// From a newer central server. Lets nobody through, and does not cost
    /// this agent the rest of its rules.
    #[serde(other)]
    Unknown,
}

/// Who is at the other end of the SSH session a process belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshClient {
    pub ip: std::net::IpAddr,
    /// The process is the session's SFTP server, not a program the user chose.
    pub sftp: bool,
}

impl std::fmt::Display for SshClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let protocol = if self.sftp { "SFTP" } else { "SSH" };
        write!(f, "{protocol} from {}", self.ip)
    }
}

impl GuardException {
    /// Never without a known client.
    pub fn covers(&self, client: Option<SshClient>) -> bool {
        client.is_some_and(|c| {
            let protocol = match self.protocol {
                GuardProtocol::Sftp => c.sftp,
                GuardProtocol::Ssh => true,
                GuardProtocol::Unknown => false,
            };
            protocol && crate::allow::allows(&self.from, Some(c.ip), None)
        })
    }

    /// Checked before it is stored, like [`crate::allow::validate`] — which
    /// also takes names and ports, and neither can ever match here.
    pub fn validate(&self) -> Result<(), String> {
        if self.protocol == GuardProtocol::Unknown {
            return Err("An open guard exception knows the protocols sftp and ssh".into());
        }
        if self.from.is_empty() {
            return Err("An open guard exception needs at least one address".into());
        }
        for e in &self.from {
            crate::allow::validate(e)?;
            if e.trim() != e || !matches!(crate::allow::as_net(e), Some((_, _, None))) {
                return Err(format!(
                    "'{e}' is not an IP or a network (10.0.0.0/8); names and ports do not work here"
                ));
            }
        }
        Ok(())
    }
}

/// Linux only. Old rules without an explicit action never remove files.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LinuxCopy {
    #[serde(default)]
    pub action: CopyAction,
    /// Exact executable paths. A missing process identity cannot disprove an exemption.
    #[serde(default)]
    pub exempt_processes: Vec<String>,
    /// Act in directories owned by the copy's owner too, such as a home.
    /// Off by default: existing rules must not start deleting there.
    pub user_dirs: bool,
}

impl LinuxCopy {
    pub fn is_default(&self) -> bool {
        self == &Self::default()
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CopyAction {
    #[default]
    Report,
    Quarantine,
    Delete,
}

/// A folder out of which nothing may go outside, except to the
/// destinations in `allow`. A process that has read from it triggers an
/// immediate alert with verdict `denied` for every other destination —
/// without a minimum amount, without a learning phase, without silencing.
/// Handed out by the central server as a rule.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Strict {
    pub path: PathBuf,
    /// Allowed destinations: IP or network, each with an optional port
    /// (`crate::allow`).
    pub allow: Vec<String>,
    /// Switch the folder from reporting to acting. **The sending process is
    /// never stopped** — that is what this used to mean, and it is gone
    /// since 2026-09-09, after it took a user's `explorer.exe` twice over a
    /// few hundred bytes of telemetry. A kill lands after the bytes are
    /// already out and prevents nothing.
    ///
    /// What acts instead sits earlier: the network cage takes the network
    /// from a program that has read from the folder without ending it (WFP
    /// on Windows, `winagent::wfp`; nftables on Linux and the content filter
    /// on macOS, `deelpe/src/cage.rs`). On a Windows workstation the browser
    /// connector also refuses an upload before the first byte
    /// (`winagent::browser`, **Firefox only** — Chrome and Edge are
    /// reported after the fact), and the copy action runs after a write ([`crate::enforce::Action::DeleteCopy`]). See ADR 0002.
    pub enforce: bool,
    #[serde(default, skip_serializing_if = "LinuxCopy::is_default")]
    pub linux_copy: LinuxCopy,
    /// Absent on older workstation configurations, which delete on Enforce.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub windows_copy: Option<CopyAction>,
    /// Destinations open for a while, see [`Grant`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub grants: Vec<Grant>,
}

/// A temporary permission: until `until`, what lies under `path` may also go
/// to the destinations in `to`, and an SFTP client at one of these addresses
/// gets through the open guard. Handed out by the central server with the
/// rule. The device checks the end itself: it has to come on a machine that
/// is offline, too.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Grant {
    /// File or subfolder, relative to the folder of the rule, so that it
    /// holds under every name the folder is handed out with. Empty: all of it.
    #[serde(default)]
    pub path: String,
    /// Like [`Strict::allow`].
    pub to: Vec<String>,
    pub until: DateTime<Utc>,
}

impl Grant {
    /// Does it hold at `now` for this file, `folder` being that of the rule?
    fn in_force(&self, folder: &Path, file: &Path, now: DateTime<Utc>) -> bool {
        now < self.until && under(file, &folder.join(&self.path))
    }
}

impl Strict {
    /// Where this file, which lies in the folder, may go at `now`: the
    /// rule's own list and that of every grant in force for the file.
    pub fn allow_for(&self, file: &Path, now: DateTime<Utc>) -> Vec<String> {
        let file = normalize(file);
        let granted = self
            .grants
            .iter()
            .filter(|g| g.in_force(&self.path, &file, now))
            .flat_map(|g| &g.to);
        self.allow.iter().chain(granted).cloned().collect()
    }
}

/// Indexer, backup, cloud sync and virus scanner read everything and send
/// as well. Without this list the table before the learning phase (M2) is
/// full of noise. All bound to the team: `apple` are platform binaries
/// (eslogger.rs).
pub const DEFAULT_IGNORED: &[&str] = &[
    "apple/com.apple.metadata.mds",
    "apple/com.apple.metadata.mds_stores",
    "apple/com.apple.metadata.mdworker*",
    "apple/com.apple.mdworker_shared",
    "apple/com.apple.backupd",
    "apple/com.apple.bird",
    "apple/com.apple.cloudd",
    "apple/com.apple.fileproviderd",
    "apple/com.apple.syncdefaultsd",
    "apple/com.apple.Spotlight",
    "apple/com.apple.photoanalysisd",
    "apple/com.apple.mediaanalysisd",
    "apple/com.apple.XProtect*",
    "apple/com.apple.MRT",
    "GUNFMW623Y/com.bitdefender.*",
];

/// Minimum length of a prefix, so that `*` does not switch everything off.
const MIN_PREFIX: usize = 4;

/// Default touch expiry of the correlator.
///
/// Stands here as a `const` so that the sensor can **compute** its starting
/// value from it instead of recomputing it by hand: `etw.rs` briefly had a
/// 660 that had been formed by hand out of 600 + 60 — exactly the
/// duplication this value is meant to avoid.
pub const DEFAULT_TOUCH_TTL_SECS: u64 = 600;

/// Lead of the sensor over the correlator, see
/// [`Config::sensor_taint_ttl`].
pub const SENSOR_TAINT_MARGIN_SECS: u64 = 60;

impl Default for Config {
    fn default() -> Self {
        Self {
            watched: Vec::new(),
            touch_ttl_secs: DEFAULT_TOUCH_TTL_SECS,
            net_poll_secs: 3,
            min_bytes_out: 4096,
            derived_ttl_secs: 86_400,
            alert_retain_days: 365,
            learn_days: 7,
            ignored: DEFAULT_IGNORED.iter().map(|s| s.to_string()).collect(),
            strict: Vec::new(),
            allow_processes: Default::default(),
            guarded: Vec::new(),
            central_guarded: Vec::new(),
            content_rules: Vec::new(),
        }
    }
}

impl Config {
    /// How long a sensor has to let a touched process through.
    ///
    /// The sensor discards file events **outside** the protected folders
    /// before they go into the channel — except from a process that has
    /// just read from a protected folder. That is exactly how the
    /// correlator gets to see the copy on the desktop.
    ///
    /// So the sensor may never be the narrower filter: it has to keep
    /// letting the process through while the correlator still holds it as
    /// touched. Before, a `const` of 300 s stood here next to a
    /// `touch_ttl_secs` of 600 by default — and between the two the copy
    /// was lost. Hence derived instead of written down alongside.
    pub fn sensor_taint_ttl(&self) -> std::time::Duration {
        // The margin covers the offset: the correlator starts its expiry
        // at the read, the sensor at the event before it.
        std::time::Duration::from_secs(self.touch_ttl_secs.saturating_add(SENSOR_TAINT_MARGIN_SECS))
    }

    pub fn load(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw =
            std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
        serde_json::from_str(&raw).with_context(|| format!("parse {}", path.display()))
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        // Only root reads it: otherwise the list of protected folders and
        // exceptions tells an attacker what is watched and what is not.
        use std::io::Write;
        #[cfg(unix)]
        {
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(path)?;
            f.write_all(serde_json::to_string_pretty(self)?.as_bytes())?;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        }
        // Windows: the agent has its own configuration and does not use
        // this type; there the file is protected through the DACL.
        #[cfg(not(unix))]
        {
            let mut f = std::fs::File::create(path)?;
            f.write_all(serde_json::to_string_pretty(self)?.as_bytes())?;
        }
        Ok(())
    }

    /// The configuration of an **endpoint**: its folders come from the
    /// central server, it has no file of its own.
    ///
    /// The remaining fields belong to the Mac service, which really keeps
    /// this file; here they stay at the default. That an endpoint drags
    /// them along is the price for the correlator and the service sharing
    /// one type — visible in exactly this place instead of at every caller.
    pub fn for_endpoint(watched: Vec<PathBuf>, strict: Vec<Strict>, learn_days: u32) -> Self {
        Self {
            watched,
            strict,
            learn_days: learn_days.max(1),
            // The default exception list names Apple signatures and
            // matches nothing on a Windows machine. A list of its own (say
            // `Microsoft Corporation/*`) belongs in the dashboard and is
            // not handed out yet — until then every program is reported.
            ignored: Vec::new(),
            ..Default::default()
        }
    }

    /// Adopt the central server's allow list, in comparison form.
    ///
    /// Takes raw lines, not the finished set: the central server sends what
    /// a human typed, and the comparison form belongs in exactly one place
    /// — see [`crate::identity::image_name`].
    pub fn with_allowed(mut self, names: &[String]) -> Self {
        self.allow_processes = names
            .iter()
            .map(|n| crate::identity::image_name(n))
            .collect();
        self
    }

    /// Is the file inside a protected folder? Other routes to the same
    /// data (firmlink, Time Machine snapshot) count too, see `normalize`.
    pub fn is_watched(&self, file: &Path) -> bool {
        let file = normalize(file);
        self.watched.iter().any(|w| under(&file, w))
            || self.strict.iter().any(|s| under(&file, &s.path))
    }

    /// The strict folder for this file; with nested ones the longest path,
    /// so that a subfolder can replace its parent folder's allow list
    /// instead of inheriting it.
    pub fn strict_for(&self, file: &Path) -> Option<&Strict> {
        let file = normalize(file);
        self.strict
            .iter()
            .filter(|s| under(&file, &s.path))
            .max_by_key(|s| s.path.as_os_str().len())
    }

    pub fn guards(&self) -> impl Iterator<Item = &Guard> {
        self.guarded.iter().chain(&self.central_guarded)
    }

    /// Most specific label for the alert. Any matching guard may refuse.
    pub fn guard_for(&self, file: &Path) -> Option<&Guard> {
        let file = normalize(file);
        self.guards()
            .filter(|g| under(&file, &g.path))
            .max_by_key(|g| g.path.as_os_str().len())
    }

    /// The strict folder that forbids this flow: the first one among the
    /// files that were read whose allow list does not know the destination.
    ///
    /// **One** touched file from a strict folder is enough. Anyone checking
    /// only the first file here would let a process that has read from
    /// `/GL` (destination allowed) and `/HR` (nothing allowed) send at
    /// will — and which folder wins would hang on the order of reading.
    /// The machine itself is not a destination. A strict folder forbids
    /// data from **going away**; to `127.0.0.1` it goes nowhere. Without
    /// this line Firefox died in the lab on 2026-09-08: one byte to itself,
    /// an empty allow list, "block all" — and the intervention stopped the
    /// browser.
    ///
    /// The price is a forwarder on the same machine that takes the data in
    /// and carries it out. This layer then does not catch it; caging a
    /// browser because it is talking to itself is the more expensive
    /// mistake — the same trade-off as with a destination without a name.
    pub fn denies(
        &self,
        files: &[PathBuf],
        ip: Option<IpAddr>,
        port: Option<u16>,
    ) -> Option<&Strict> {
        if ip.is_some_and(|a| a.is_loopback()) {
            return None;
        }
        let now = Utc::now();
        files
            .iter()
            .filter_map(|f| Some((f, self.strict_for(f)?)))
            .find(|(f, s)| !crate::allow::allows(&s.allow_for(f, now), ip, port))
            .map(|(_, s)| s)
    }

    /// The allow list for the network cage of a process that just read
    /// `origin`; `None` if the folder does not enforce.
    ///
    /// The cage does not know which file a program sends. So a grant counts
    /// only while it covers **everything** in `touched`: otherwise reading
    /// the permitted file would open the way for the secret read before it.
    pub fn cage_allow(
        &self,
        origin: &Path,
        touched: &[PathBuf],
        now: DateTime<Utc>,
    ) -> Option<Vec<String>> {
        let strict = self.strict_for(origin).filter(|s| s.enforce)?;
        let mut allow = strict.allow_for(origin, now);
        if !strict.grants.is_empty() {
            let others: Vec<Vec<String>> = touched
                .iter()
                .filter_map(|f| Some(self.strict_for(f)?.allow_for(f, now)))
                .collect();
            allow.retain(|d| strict.allow.contains(d) || others.iter().all(|o| o.contains(d)));
        }
        Some(allow)
    }

    /// Does an entry of the exception list match this identity? Unsigned
    /// processes are never ignored (design: "is always reported").
    pub fn is_ignored(&self, id: &ProcessIdentity) -> bool {
        self.ignored.iter().any(|rule| rule_matches(rule, id))
    }

    /// A rule for exactly this identity, as app and CLI should create it.
    pub fn ignore_rule_for(id: &ProcessIdentity) -> Option<String> {
        match id {
            ProcessIdentity::Signed {
                team_id,
                signing_id,
            } if !signing_id.is_empty() => Some(format!("{team_id}/{signing_id}")),
            _ => None,
        }
    }
}

/// Is `file` inside `base`? See [`crate::path::under`] — that is also
/// where it says why the comparison ignores upper and lower case.
fn under(file: &Path, base: &Path) -> bool {
    crate::path::under(&file.to_string_lossy(), &base.to_string_lossy())
}

/// Leads detours back to the actual path: `/System/Volumes/Data/Users/…`
/// is `/Users/…` via firmlink, and Time Machine snapshots
/// (`…/Backups.backupdb/<Mac>/<Zeit>/Data/Users/…`, locally under
/// `/Volumes/com.apple.TimeMachine.localsnapshots`, older form
/// `<Zeit>/Macintosh HD - Data/`) contain the same files. Otherwise an
/// attacker reads the copy in the snapshot without touching the folder.
pub fn normalize(path: &Path) -> PathBuf {
    if let Ok(rest) = path.strip_prefix("/System/Volumes/Data") {
        return Path::new("/").join(rest);
    }
    let comps: Vec<&std::ffi::OsStr> = path.iter().collect();
    if let Some(i) = comps.iter().position(|c| *c == "Backups.backupdb") {
        // Backups.backupdb / <Mac> / <Zeit> / <Volume> / rest
        if let Some(vol) = comps.get(i + 3) {
            let v = vol.to_string_lossy();
            if v == "Data" || v.ends_with("- Data") {
                let mut out = PathBuf::from("/");
                out.extend(&comps[i + 4..]);
                return out;
            }
        }
    }
    path.to_path_buf()
}

/// Add every other spelling under which a protected folder reaches the same
/// bytes, so the textual comparison in [`crate::path::under`] sees them all.
///
/// The case this exists for is the **8.3 short name** on Windows. NTFS keeps
/// `C:\Freigaben\GL` reachable as `C:\FREIG~1\GL`, both are real directory
/// entries, and event tracing reports whichever one the program opened. A
/// rule written with the long name therefore misses a read through the short
/// one — not an exotic trick but a known way past a folder watch, and one no
/// amount of string normalising can undo: `FREIG~1` cannot be turned back
/// into `Freigaben` without asking the file system.
///
/// So it is asked **once**, when a ruleset arrives, and not per event: the
/// folders are few and the events are many. `alias` is passed in rather than
/// called here because the answer comes from Win32
/// (`GetShortPathNameW`) — this half stays pure, and gets tested on the
/// machine the agent is built on.
///
/// A folder that does not exist, or has no second spelling, adds nothing.
/// The direction of the error is "more protection": an alias only ever adds
/// a path that leads to the folder that was already protected.
pub fn add_path_aliases(cfg: &mut Config, alias: impl Fn(&Path) -> Option<PathBuf>) {
    let mut extra: Vec<PathBuf> = Vec::new();
    for w in &cfg.watched {
        if let Some(a) = alias(w).filter(|a| a != w && !cfg.watched.contains(a)) {
            extra.push(a);
        }
    }
    extra.dedup();
    cfg.watched.extend(extra);

    // A strict folder carries its allow list with it, so the alias has to be
    // a strict folder of its own with the same list — put behind the
    // original, so `strict_for`, which prefers the longest path, keeps
    // picking the spelling the rule was written in wherever both match.
    let mut extra: Vec<Strict> = Vec::new();
    for s in &cfg.strict {
        if let Some(a) =
            alias(&s.path).filter(|a| *a != s.path && !cfg.strict.iter().any(|o| o.path == *a))
        {
            extra.push(Strict {
                path: a,
                allow: s.allow.clone(),
                enforce: s.enforce,
                linux_copy: s.linux_copy.clone(),
                windows_copy: s.windows_copy,
                grants: s.grants.clone(),
            });
        }
    }
    cfg.strict.extend(extra);
}

/// Checks a rule before it goes into the list. Rejects anything that would
/// switch off everything or all Apple programs.
pub fn validate_ignore_rule(rule: &str) -> Result<(), String> {
    let rule = rule.trim();
    if rule.is_empty() || rule.contains(char::is_whitespace) {
        return Err("a rule must not be empty or contain spaces".into());
    }
    if let Some(team) = rule.strip_prefix("team:") {
        return if team.is_empty() || team == "apple" {
            Err("team:apple would switch off every Apple program; name a signing id instead".into())
        } else {
            Ok(())
        };
    }
    let signing = rule.split_once('/').map_or(rule, |(_, s)| s);
    match signing.strip_suffix('*') {
        Some(prefix) if prefix.len() < MIN_PREFIX => Err(format!(
            "the prefix before * needs at least {MIN_PREFIX} characters"
        )),
        _ if signing.is_empty() => Err("signing id is missing".into()),
        _ => Ok(()),
    }
}

fn rule_matches(rule: &str, id: &ProcessIdentity) -> bool {
    let ProcessIdentity::Signed {
        team_id,
        signing_id,
    } = id
    else {
        return false;
    };
    if let Some(team) = rule.strip_prefix("team:") {
        return team_id == team;
    }
    let signing = match rule.split_once('/') {
        Some((team, signing)) => {
            if team_id != team {
                return false;
            }
            signing
        }
        None => rule,
    };
    match signing.strip_suffix('*') {
        Some(prefix) => signing_id.starts_with(prefix),
        None => signing_id == signing,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signed(team: &str, id: &str) -> ProcessIdentity {
        ProcessIdentity::Signed {
            team_id: team.into(),
            signing_id: id.into(),
        }
    }

    #[test]
    fn ignore_rules() {
        let cfg = Config {
            ignored: vec![
                "com.apple.backupd".into(),
                "com.bitdefender.*".into(),
                "team:ABC".into(),
            ],
            ..Default::default()
        };
        assert!(cfg.is_ignored(&signed("apple", "com.apple.backupd")));
        assert!(!cfg.is_ignored(&signed("apple", "com.apple.backupd2")));
        assert!(cfg.is_ignored(&signed("X", "com.bitdefender.epsecurity")));
        assert!(cfg.is_ignored(&signed("ABC", "anything")));
        assert!(!cfg.is_ignored(&ProcessIdentity::Unknown {
            path: "/tmp/com.apple.backupd".into()
        }));
        assert!(!cfg.is_ignored(&ProcessIdentity::Hashed {
            path: "/x".into(),
            sha256: "team:ABC".into()
        }));
    }

    #[test]
    fn team_bound_rules_reject_impostors() {
        let cfg = Config::default();
        assert!(cfg.is_ignored(&signed("apple", "com.apple.backupd")));
        assert!(
            !cfg.is_ignored(&signed("EVIL1", "com.apple.backupd")),
            "fremde Signatur mit Apple-Namen"
        );
        assert!(cfg.is_ignored(&signed("apple", "com.apple.metadata.mdworker_shared")));
        assert!(!cfg.is_ignored(&signed("EVIL1", "com.bitdefender.epsecurity")));
        assert!(cfg.is_ignored(&signed("GUNFMW623Y", "com.bitdefender.epsecurity")));
        assert_eq!(
            Config::ignore_rule_for(&signed("ABC", "com.x.y")).as_deref(),
            Some("ABC/com.x.y")
        );
        assert_eq!(
            Config::ignore_rule_for(&ProcessIdentity::Unknown { path: "/x".into() }),
            None
        );
    }

    #[test]
    fn rule_validation() {
        assert!(validate_ignore_rule("apple/com.apple.backupd").is_ok());
        assert!(validate_ignore_rule("com.example.*").is_ok());
        assert!(validate_ignore_rule("team:ABC").is_ok());
        assert!(validate_ignore_rule("*").is_err());
        assert!(validate_ignore_rule("co*").is_err());
        assert!(validate_ignore_rule("apple/*").is_err());
        assert!(validate_ignore_rule("team:apple").is_err());
        assert!(validate_ignore_rule("team:").is_err());
        assert!(validate_ignore_rule("").is_err());
        assert!(validate_ignore_rule("a b").is_err());
        assert!(validate_ignore_rule("ABC/").is_err());
    }

    #[test]
    fn old_config_without_new_keys_gets_defaults() {
        let cfg: Config = serde_json::from_str(r#"{"watched":["/a"]}"#).unwrap();
        assert_eq!(cfg.ignored, DEFAULT_IGNORED);
        assert_eq!(cfg.derived_ttl_secs, 86_400);
        assert_eq!(cfg.alert_retain_days, 365);
        assert!(cfg.strict.is_empty());
    }

    #[test]
    fn strict_folder_is_watched_and_the_longest_path_wins() {
        let cfg = Config {
            strict: vec![
                Strict {
                    path: "/srv/GL".into(),
                    allow: vec!["10.0.0.1".into()],
                    enforce: false,
                    linux_copy: Default::default(),
                    windows_copy: None,
                    grants: vec![],
                },
                Strict {
                    path: "/srv/GL/Vertraege".into(),
                    allow: vec![],
                    enforce: true,
                    linux_copy: Default::default(),
                    windows_copy: None,
                    grants: vec![],
                },
            ],
            ..Default::default()
        };
        assert!(cfg.is_watched(Path::new("/srv/GL/a.xlsx")));
        assert!(cfg.is_watched(Path::new("/System/Volumes/Data/srv/GL/a.xlsx")));
        assert!(!cfg.is_watched(Path::new("/srv/Other/a.xlsx")));
        assert_eq!(
            cfg.strict_for(Path::new("/srv/GL/a.xlsx")).unwrap().allow,
            ["10.0.0.1"]
        );
        assert!(
            cfg.strict_for(Path::new("/srv/GL/Vertraege/b.pdf"))
                .unwrap()
                .enforce
        );
        assert!(cfg.strict_for(Path::new("/srv/Other/a")).is_none());
    }

    #[test]
    fn any_strict_folder_in_the_flow_can_deny_it() {
        let cfg = Config {
            strict: vec![
                Strict {
                    path: "/srv/GL".into(),
                    allow: vec!["10.0.0.5".into()],
                    enforce: false,
                    linux_copy: Default::default(),
                    windows_copy: None,
                    grants: vec![],
                },
                Strict {
                    path: "/srv/HR".into(),
                    allow: vec![],
                    enforce: true,
                    linux_copy: Default::default(),
                    windows_copy: None,
                    grants: vec![],
                },
            ],
            ..Default::default()
        };
        let ip = Some("10.0.0.5".parse().unwrap());
        let gl: Vec<PathBuf> = vec!["/srv/GL/a.xlsx".into()];
        let both: Vec<PathBuf> = vec!["/srv/GL/a.xlsx".into(), "/srv/HR/b.xlsx".into()];
        assert!(
            cfg.denies(&gl, ip, Some(443)).is_none(),
            "GL erlaubt dieses Ziel"
        );
        // HR allows nothing — the order of reading must not change that.
        let d = cfg.denies(&both, ip, Some(443)).expect("HR verbietet");
        assert_eq!(d.path, Path::new("/srv/HR"));
        assert!(d.enforce);
        let mut reversed = both.clone();
        reversed.reverse();
        assert_eq!(
            cfg.denies(&reversed, ip, Some(443)).unwrap().path,
            Path::new("/srv/HR")
        );
        assert!(cfg.denies(&[], ip, Some(443)).is_none());
    }
}

#[cfg(test)]
mod path_tests {
    use super::*;

    #[test]
    fn normalize_maps_firmlink_and_snapshots_back() {
        assert_eq!(
            normalize(Path::new("/System/Volumes/Data/Users/me/Steuern/a.pdf")),
            PathBuf::from("/Users/me/Steuern/a.pdf")
        );
        assert_eq!(
            normalize(Path::new("/Volumes/com.apple.TimeMachine.localsnapshots/Backups.backupdb/Mac/2026-09-05-101010/Data/Users/me/Steuern/a.pdf")),
            PathBuf::from("/Users/me/Steuern/a.pdf")
        );
        assert_eq!(
            normalize(Path::new("/Volumes/Backup/Backups.backupdb/Mac/2026-09-05-101010/Macintosh HD - Data/Users/me/Steuern/a.pdf")),
            PathBuf::from("/Users/me/Steuern/a.pdf")
        );
        // No snapshot pattern: unchanged.
        assert_eq!(
            normalize(Path::new("/Users/me/Backups.backupdb/x")),
            PathBuf::from("/Users/me/Backups.backupdb/x")
        );
        assert_eq!(normalize(Path::new("/tmp/x")), PathBuf::from("/tmp/x"));
    }

    #[test]
    fn paths_match_regardless_of_case_and_separator() {
        let c = Config {
            watched: vec![r"\\srv01\GL".into()],
            ..Default::default()
        };
        assert!(c.is_watched(Path::new(r"\\srv01\GL\zahlen.xlsx")));
        assert!(
            c.is_watched(Path::new(r"\\SRV01\gl\Zahlen.xlsx")),
            "Freigaben schreibt jeder anders"
        );
        assert!(c.is_watched(Path::new(r"\\srv01\GL")));
        assert!(
            !c.is_watched(Path::new(r"\\srv01\GL2\a.txt")),
            "kein Treffer mitten im Namen"
        );
        assert!(!c.is_watched(Path::new(r"\\srv01\Andere\a.txt")));
        // An empty rule path protects nothing rather than everything.
        let empty = Config {
            watched: vec!["".into()],
            ..Default::default()
        };
        assert!(!empty.is_watched(Path::new("/a/b")));
    }

    #[test]
    fn is_watched_sees_through_snapshots() {
        let c = Config {
            watched: vec!["/Users/me/Steuern".into()],
            ..Default::default()
        };
        assert!(c.is_watched(Path::new("/Users/me/Steuern/a")));
        assert!(c.is_watched(Path::new("/System/Volumes/Data/Users/me/Steuern/a")));
        assert!(c.is_watched(Path::new("/Volumes/com.apple.TimeMachine.localsnapshots/Backups.backupdb/Mac/2026-09-05-101010/Data/Users/me/Steuern/a")));
        assert!(!c.is_watched(Path::new("/Users/me/Other/a")));
    }

    /// A folder reachable under a second spelling has to be watched under
    /// both. On Windows that is the 8.3 short name: `C:\FREIG~1\GL` and
    /// `C:\Freigaben\GL` are the same directory, event tracing reports
    /// whichever one was opened, and the comparison is textual — so a read
    /// through the short name walks past a rule written with the long one.
    #[test]
    fn a_folder_is_watched_under_every_spelling_that_reaches_it() {
        // Stands in for `GetShortPathNameW`: only this one folder has a
        // second spelling, and only it may gain one.
        let alias = |p: &Path| match p.to_str() {
            Some(r"C:\Freigaben\GL") => Some(PathBuf::from(r"C:\FREIG~1\GL")),
            _ => None,
        };
        let mut cfg = Config {
            watched: vec![r"C:\Freigaben\GL".into(), r"C:\Kurz".into()],
            strict: vec![Strict {
                path: r"C:\Freigaben\GL".into(),
                allow: vec!["10.0.0.5".into()],
                enforce: true,
                linux_copy: Default::default(),
                windows_copy: None,
                grants: vec![],
            }],
            ..Default::default()
        };
        assert!(
            !cfg.is_watched(Path::new(r"C:\FREIG~1\GL\zahlen.xlsx")),
            "ohne Alias geht der kurze Name durch"
        );
        add_path_aliases(&mut cfg, alias);

        assert!(cfg.is_watched(Path::new(r"C:\FREIG~1\GL\zahlen.xlsx")));
        assert!(
            cfg.is_watched(Path::new(r"C:\Freigaben\GL\zahlen.xlsx")),
            "der lange Name bleibt"
        );
        assert!(!cfg.is_watched(Path::new(r"C:\Anderes\a.txt")));
        // The alias is a strict folder in its own right, or the allow list
        // would not apply to it and the folder would report instead of act.
        let s = cfg
            .strict_for(Path::new(r"C:\FREIG~1\GL\zahlen.xlsx"))
            .expect("der kurze Name ist streng");
        assert_eq!(s.allow, ["10.0.0.5"]);
        assert!(s.enforce);
        // A folder without a second spelling adds nothing, and running it
        // twice must not pile up duplicates — a ruleset arrives on every
        // change, and the lists are rebuilt from it each time.
        assert_eq!(cfg.watched.len(), 3);
        let (w, s) = (cfg.watched.len(), cfg.strict.len());
        add_path_aliases(&mut cfg, alias);
        assert_eq!(
            (cfg.watched.len(), cfg.strict.len()),
            (w, s),
            "zweimal angewandt bleibt es dasselbe"
        );
    }

    /// The sensor's starting value (`etw::DEFAULT_TAINT_TTL`) is computed
    /// from exactly these two constants. If somebody changes the formula
    /// here without touching the sensor, it shows up here — on every
    /// platform, not only on Windows, where `etw.rs` compiles at all.
    #[test]
    fn the_sensors_starting_value_is_derived_not_retyped() {
        assert_eq!(
            Config::default().sensor_taint_ttl(),
            std::time::Duration::from_secs(DEFAULT_TOUCH_TTL_SECS + SENSOR_TAINT_MARGIN_SECS),
        );
    }

    /// The sensor may never be the narrower filter: otherwise it discards
    /// the copy the correlator is still waiting for. Until 2026-09-08 the
    /// ETW sensor had a `const` of 300 s against a default of 600 s.
    #[test]
    fn sensor_outlives_the_correlators_touch() {
        for secs in [0, 1, 10, 300, 600, 3600, u64::MAX] {
            let c = Config {
                touch_ttl_secs: secs,
                ..Default::default()
            };
            assert!(
                c.sensor_taint_ttl() >= std::time::Duration::from_secs(secs),
                "sensor ttl {:?} is shorter than touch_ttl_secs {secs}",
                c.sensor_taint_ttl(),
            );
        }
    }

    /// The machine itself is not a leak. On 2026-09-08 one byte to
    /// `127.0.0.1` killed Firefox in the lab: an empty allow list, "block
    /// all", and the intervention stopped the browser.
    #[test]
    fn the_machine_itself_is_never_a_forbidden_destination() {
        let c = Config {
            strict: vec![Strict {
                path: "/srv/GL".into(),
                allow: vec![],
                enforce: true,
                linux_copy: Default::default(),
                windows_copy: None,
                grants: vec![],
            }],
            ..Default::default()
        };
        let files = vec![PathBuf::from("/srv/GL/a.xlsx")];
        for local in ["127.0.0.1", "127.0.0.53", "::1"] {
            assert!(
                c.denies(&files, Some(local.parse().unwrap()), Some(443))
                    .is_none(),
                "{local} verlaesst den Rechner nicht"
            );
        }
        // Outbound it stays forbidden.
        assert!(c
            .denies(&files, Some("203.0.113.9".parse().unwrap()), Some(443))
            .is_some());
    }

    fn granted(path: &str, to: &str, until: DateTime<Utc>) -> Config {
        Config {
            strict: vec![Strict {
                path: "/srv/GL".into(),
                allow: vec!["10.0.0.7".into()],
                enforce: true,
                grants: vec![Grant {
                    path: path.into(),
                    to: vec![to.into()],
                    until,
                }],
                ..Default::default()
            }],
            ..Default::default()
        }
    }

    #[test]
    fn a_grant_opens_one_file_to_one_destination_for_a_while() {
        let later = Utc::now() + chrono::Duration::minutes(5);
        let cfg = granted("offer/plan.pdf", "203.0.113.9:443", later);
        let denied = |cfg: &Config, files: &[&str], ip: &str, port| {
            let files: Vec<PathBuf> = files.iter().map(PathBuf::from).collect();
            cfg.denies(&files, Some(ip.parse().unwrap()), Some(port))
                .is_some()
        };
        let plan = "/srv/GL/offer/plan.pdf";
        assert!(!denied(&cfg, &[plan], "203.0.113.9", 443));
        assert!(!denied(&cfg, &[plan], "10.0.0.7", 443), "the rule's list");
        assert!(denied(&cfg, &[plan], "203.0.113.9", 80), "another port");
        assert!(denied(&cfg, &[plan], "203.0.113.10", 443), "somebody else");
        for other in ["/srv/GL/offer/plan.pdf.bak", "/srv/GL/offer", "/srv/GL/x"] {
            assert!(denied(&cfg, &[other], "203.0.113.9", 443), "{other}");
            assert!(
                denied(&cfg, &[plan, other], "203.0.113.9", 443),
                "a program that read {other} as well"
            );
        }
        // A copy has no destination in the network sense and stays forbidden.
        assert!(cfg.denies(&[plan.into()], None, None).is_some());

        let over = granted("offer/plan.pdf", "203.0.113.9:443", Utc::now());
        assert!(denied(&over, &[plan], "203.0.113.9", 443), "expired");
        let all = granted("", "203.0.113.9", later);
        assert!(!denied(&all, &["/srv/GL/x"], "203.0.113.9", 443));
    }

    #[test]
    fn a_grant_ends_at_a_nested_strict_folder() {
        let mut cfg = granted("", "203.0.113.9", Utc::now() + chrono::Duration::hours(1));
        cfg.strict.push(Strict {
            path: "/srv/GL/HR".into(),
            ..Default::default()
        });
        let to = Some("203.0.113.9".parse().unwrap());
        assert!(cfg.denies(&["/srv/GL/a".into()], to, None).is_none());
        assert!(cfg.denies(&["/srv/GL/HR/a".into()], to, None).is_some());
    }

    #[test]
    fn the_cage_opens_for_a_grant_only_while_it_covers_everything_read() {
        let now = Utc::now();
        let cfg = granted("plan.pdf", "203.0.113.9", now + chrono::Duration::hours(1));
        let plan = PathBuf::from("/srv/GL/plan.pdf");
        let secret = PathBuf::from("/srv/GL/secret.pdf");
        let base = vec!["10.0.0.7".to_string()];
        let open = vec!["10.0.0.7".to_string(), "203.0.113.9".to_string()];
        let cage = |origin: &Path, touched: &[PathBuf], at| cfg.cage_allow(origin, touched, at);
        let only_plan = std::slice::from_ref(&plan);
        assert_eq!(cage(&plan, only_plan, now), Some(open));
        let both = [secret, plan.clone()];
        assert_eq!(cage(&plan, &both, now), Some(base.clone()));
        let after = now + chrono::Duration::hours(1);
        assert_eq!(cage(&plan, only_plan, after), Some(base));
        assert_eq!(cage(Path::new("/tmp/x"), &[], now), None);
    }

    #[test]
    fn a_grant_holds_under_the_other_names_of_the_folder() {
        let until = Utc::now() + chrono::Duration::hours(1);
        let mut cfg = granted("Offer\\Plan.pdf", "203.0.113.9", until);
        cfg.strict[0].path = r"C:\Freigaben\GL".into();
        add_path_aliases(&mut cfg, |_| Some(r"C:\FREIG~1\GL".into()));
        let to = Some("203.0.113.9".parse().unwrap());
        for f in [
            r"c:\freigaben\gl\offer\plan.pdf",
            r"C:\FREIG~1\GL\Offer\Plan.pdf",
        ] {
            assert!(cfg.denies(&[f.into()], to, None).is_none(), "{f}");
        }
    }
}
