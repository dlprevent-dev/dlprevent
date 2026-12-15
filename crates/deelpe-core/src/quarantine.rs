//! Optional endpoint exchange over the same authenticated connection as
//! reports. No payload, credentials, or administrator-supplied paths travel here.
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

pub const PAGE: usize = 100;
pub const BATCH: usize = 8;

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct Entry {
    pub id: String,
    pub original: String,
    /// Windows supplies the original owner SID instead of Unix identities.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_sid: Option<String>,
    #[serde(default)]
    pub uid: u32,
    #[serde(default)]
    pub gid: u32,
    pub size: u64,
    pub quarantined_at: DateTime<Utc>,
    pub alert_id: u64,
    /// Binds a queued command to the exact local record the administrator saw.
    pub record_sha256: String,
}

impl Entry {
    pub fn valid_for(&self, kind: &str) -> bool {
        match kind {
            "linux" => self.owner_sid.is_none() && self.original.starts_with('/'),
            "windows_client" => {
                self.owner_sid.as_deref().is_some_and(|sid| {
                    sid.starts_with("S-1-")
                        && sid.len() <= 184
                        && sid[4..]
                            .split('-')
                            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
                }) && windows_path(&self.original)
            }
            _ => false,
        }
    }

    pub fn valid(&self) -> bool {
        self.quarantined_at
            .timestamp_nanos_opt()
            .is_some_and(|n| self.id == format!("{}-{n}", self.alert_id))
            && (self.valid_for("linux") || self.valid_for("windows_client"))
            && self.original.len() <= 4096
            && !self.original.contains('\0')
            && self.record_sha256.len() == 64
            && self.record_sha256.bytes().all(|b| b.is_ascii_hexdigit())
    }
}

#[derive(Debug, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Inventory {
    /// Sorted slice (after, through], extending to infinity on the final page.
    pub after: String,
    pub entries: Vec<Entry>,
    pub through: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Restore,
    Delete,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct Command {
    pub id: String,
    pub entry_id: String,
    pub record_sha256: String,
    pub action: Action,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Outcome {
    pub command: Command,
    pub success: bool,
    #[serde(default)]
    pub message: String,
}

#[derive(Debug, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Sync {
    pub inventory: Option<Inventory>,
    pub results: Vec<Outcome>,
}

#[derive(Debug, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Reply {
    pub commands: Vec<Command>,
}

/// Accept only ordinary absolute paths on a drive. No network paths,
/// alternate streams, device prefixes, dot segments or ambiguous suffixes.
pub fn windows_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    bytes.len() > 3
        && bytes[0].is_ascii_alphabetic()
        && &bytes[1..3] == b":\\"
        && !path[3..].contains([':', '/', '\0'])
        && path[3..]
            .split('\\')
            .all(|part| !part.is_empty() && !part.ends_with(['.', ' ']))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_paths_are_local_and_unambiguous() {
        assert!(windows_path(r"D:\Exports\Q1.csv"));
        for path in [
            r"\\server\file",
            r"\\?\C:\file",
            r"C:file",
            r"C:\..\data",
            r"C:\name:stream",
            r"C:\file.",
            r"C:\folder\file ",
            r"C:\a\\b",
            "/srv/data",
        ] {
            assert!(!windows_path(path), "{path}");
        }
    }

    #[test]
    fn linux_entries_keep_their_wire_format_and_cannot_impersonate_a_workstation() {
        let t = Utc::now();
        let mut e = Entry {
            id: format!("1-{}", t.timestamp_nanos_opt().unwrap()),
            original: "/tmp/copy".into(),
            owner_sid: None,
            uid: 501,
            gid: 20,
            size: 10,
            quarantined_at: t,
            alert_id: 1,
            record_sha256: "a".repeat(64),
        };
        let old = serde_json::to_value(&e).unwrap();
        assert!(old.get("owner_sid").is_none());
        assert!(e.valid() && !e.valid_for("windows_client"));
        e.original = r"C:\out\copy".into();
        assert!(!e.valid());
        e.owner_sid = Some("S-1-5-18".into());
        assert!(e.valid() && !e.valid_for("linux"));
        e.owner_sid = Some("SYSTEM".into());
        assert!(!e.valid());
    }
}
