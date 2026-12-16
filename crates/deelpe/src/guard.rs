//! The LLM guard (`dlprevent-guard`) on this machine, as the dashboard steers
//! it: its status goes up with the report, the profiles made there come back
//! with the answer. The two never talk to each other, they share two files —
//! the guard needs no way to the central server for it.

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use deelpe_core::central::GuardStatus;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

/// Where the guard's compose file mounts its log, and where it reads from.
pub const STATUS: &str = "/var/log/dlprevent-guard/status.json";
pub const DIR: &str = "/etc/dlprevent-guard";

/// The guard writes every ten seconds.
const ALIVE_SECS: i64 = 60;
const MAX_BYTES: u64 = 64 * 1024;

/// What the guard last said, or `None` if there is none (or one from before
/// the file). The container can write there: only a plain file is read, and
/// only so much of it.
pub fn status(path: &Path, now: DateTime<Utc>) -> Option<GuardStatus> {
    if !std::fs::symlink_metadata(path).ok()?.is_file() {
        return None;
    }
    let mut text = String::new();
    std::fs::File::open(path)
        .ok()?
        .take(MAX_BYTES)
        .read_to_string(&mut text)
        .ok()?;
    let v: serde_json::Value = serde_json::from_str(&text).ok()?;
    let at = DateTime::parse_from_rfc3339(v["at"].as_str()?).ok()?;
    let mut g: GuardStatus = serde_json::from_value(v).ok()?;
    g.running = (now - at.with_timezone(&Utc)).num_seconds().abs() <= ALIVE_SECS;
    g.error = g.error.map(|e| e.chars().take(500).collect());
    Some(g)
}

/// Puts the dashboard's profiles where the guard looks. Beside it first, then
/// renamed: the guard never reads half a file. `false` if it was there
/// already — the order stands until the guard reports the version.
pub fn write(dir: &Path, profiles: &serde_json::Value) -> Result<bool> {
    let path = dir.join("guard.json");
    let text = serde_json::to_vec(profiles)?;
    if std::fs::read(&path).is_ok_and(|old| old == text) {
        return Ok(false);
    }
    std::fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
    let new = dir.join(".guard.json.new");
    let mut f = std::fs::File::create(&new).with_context(|| format!("write {}", new.display()))?;
    // Readable for the container, whatever the umask. There is no key in it.
    f.set_permissions(std::fs::Permissions::from_mode(0o644))?;
    f.write_all(&text)?;
    f.sync_all()?;
    std::fs::rename(&new, &path).with_context(|| format!("replace {}", path.display()))?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A file exactly as the guard wrote it in its container.
    const FILE: &str = r#"{"at":"2026-12-16T21:48:39.145Z","managed":true,"version":1,"error":"profile \"nope\" is not built in","routes":[{"route":"home","profile":"lab","mode":"block"},{"route":null,"profile":null,"mode":"flag"}]}"#;

    #[test]
    fn the_status_is_read_and_an_old_one_means_not_running() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("status.json");
        let at: DateTime<Utc> = "2026-12-16T21:48:50Z".parse().unwrap();
        assert!(status(&path, at).is_none(), "no guard here");
        std::fs::write(&path, FILE).unwrap();
        let g = status(&path, at).unwrap();
        assert!(g.running && g.managed);
        assert_eq!(g.version, Some(1));
        assert_eq!(g.routes[0].profile.as_deref(), Some("lab"));
        assert_eq!(g.routes[1].route, None);
        assert!(
            !status(&path, at + chrono::Duration::minutes(5))
                .unwrap()
                .running
        );

        let link = dir.path().join("link.json");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(
            status(&link, at).is_none(),
            "the container's link is not followed"
        );
        std::fs::write(&path, "{").unwrap();
        assert!(status(&path, at).is_none());
    }

    #[test]
    fn profiles_are_written_once_and_readable_for_the_container() {
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path().join("dlprevent-guard");
        let v = serde_json::json!({ "version": 7, "routes": { "home": "lab" } });
        assert!(write(&dir, &v).unwrap());
        assert!(!write(&dir, &v).unwrap(), "unchanged is left alone");
        let path = dir.join("guard.json");
        let back: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(back, v);
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o644
        );
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
    }
}
