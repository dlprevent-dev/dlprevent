//! Optional Linux-only exchange over the same authenticated connection as
//! reports. No payload, credentials, or administrator-supplied paths travel here.
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

pub const PAGE: usize = 100;
pub const BATCH: usize = 8;

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct Entry {
    pub id: String,
    pub original: String,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
    pub quarantined_at: DateTime<Utc>,
    pub alert_id: u64,
    /// Binds a queued command to the exact local record the administrator saw.
    pub record_sha256: String,
}

impl Entry {
    pub fn valid(&self) -> bool {
        self.quarantined_at
            .timestamp_nanos_opt()
            .is_some_and(|n| self.id == format!("{}-{n}", self.alert_id))
            && self.original.starts_with('/')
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
