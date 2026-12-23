//! Content rules for a copy: what has to happen to it, and the alert.
//!
//! Without a driver the copy exists before anybody can ask. So the *copy* is
//! checked, and moved to quarantine if a rule says so. The decision is the same on
//! Windows and Linux; opening and removing is not, see `copies.rs` of the
//! two agents.

use crate::content::{strongest, summary, ContentAction, ContentFinding};
use crate::correlate::Alert;
use crate::learn::Verdict;
use std::path::Path;

/// Does a rule want the copy gone? Only "quarantine" does. "Block" refuses
/// where that is possible before the first byte; a copy is there already and
/// stays, with an alert.
pub fn to_quarantine(found: &[ContentFinding]) -> bool {
    strongest(found) == Some(ContentAction::Quarantine)
}

/// The alert for one checked copy, out of the correlator's for the whole
/// touch. Its own alert per file: that one counts files up under one id, and
/// the next file would overwrite the finding. `None` if no rule wants to be
/// told.
pub fn alert_for(folder: &Alert, copy: &Path, found: Vec<ContentFinding>) -> Option<Alert> {
    let content: Vec<_> = found
        .into_iter()
        .filter(|f| f.action >= ContentAction::Alert)
        .collect();
    if content.is_empty() {
        return None;
    }
    let source = folder
        .files
        .iter()
        .find(|f| f.file_name() == copy.file_name())
        .or(folder.files.first());
    Some(Alert {
        files: source.into_iter().cloned().collect(),
        via: Some(format!("copied to {}", copy.display())),
        last_at: None,
        // Like a strict folder: never learned, never silenced.
        verdict: Verdict::Denied,
        reason: Some(format!("copy matches {}", summary(&content))),
        content,
        ..folder.clone()
    })
}

/// Reported a moment ago? One copy is many writes, and each of them can lead
/// to a check.
pub fn already_told<'a>(mut known: impl Iterator<Item = &'a Alert>, a: &Alert) -> bool {
    let rules = |a: &Alert| {
        a.content
            .iter()
            .map(|f| f.rule_id.clone())
            .collect::<Vec<_>>()
    };
    known.any(|k| {
        k.pid == a.pid
            && k.via == a.via
            && rules(k) == rules(a)
            && a.at - k.at < chrono::Duration::minutes(5)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::content::{Severity, Unscannable};
    use crate::identity::ProcessIdentity;

    fn finding(action: ContentAction) -> ContentFinding {
        ContentFinding {
            rule_id: "r1".into(),
            name: "IDs".into(),
            severity: Severity::High,
            action,
            count: 3,
            samples: vec!["35202-*******-1".into()],
            unscannable: None,
        }
    }

    fn folder() -> Alert {
        Alert {
            id: 7,
            at: chrono::Utc::now(),
            pid: 10,
            identity: ProcessIdentity::Unknown {
                path: "explorer.exe".into(),
            },
            files: vec!["/gl/last.txt".into(), "/gl/ids.txt".into()],
            remote: None,
            remote_port: None,
            bytes_out: 0,
            via: Some("2 files copied".into()),
            last_at: Some(chrono::Utc::now()),
            verdict: Verdict::New,
            reason: None,
            volume: None,
            copy_to: Some("/usb".into()),
            sender_read_directly: true,
            upload_url: None,
            content: Vec::new(),
            user: None,
        }
    }

    #[test]
    fn only_quarantine_takes_a_copy_away() {
        use ContentAction::*;
        assert!(!to_quarantine(&[]));
        assert!(!to_quarantine(&[finding(Alert), finding(Block)]));
        assert!(to_quarantine(&[finding(Quarantine), finding(Block)]));
    }

    #[test]
    fn a_checked_copy_is_an_alert_of_its_own_with_the_finding() {
        use ContentAction::*;
        let copy = Path::new("/usb/ids.txt");
        assert!(alert_for(&folder(), copy, vec![finding(Monitor)]).is_none());
        let a = alert_for(&folder(), copy, vec![finding(Monitor), finding(Block)]).unwrap();
        assert_eq!(a.content, vec![finding(Block)]);
        assert_eq!(a.files, vec![std::path::PathBuf::from("/gl/ids.txt")]);
        assert_eq!((a.verdict, a.last_at), (Verdict::Denied, None));
        assert_eq!(a.copy_to, folder().copy_to);
        let reason = a.reason.clone().unwrap();
        assert!(
            reason.contains("IDs") && !reason.contains("35202"),
            "{reason}"
        );

        let unread = ContentFinding {
            count: 0,
            samples: vec![],
            unscannable: Some(Unscannable::Encrypted),
            ..finding(Block)
        };
        let b = alert_for(&folder(), copy, vec![unread]).unwrap();
        assert!(b.reason.unwrap().contains("not scannable"));

        // The next write of the same copy is no news, a later copy is.
        assert!(already_told([&a].into_iter(), &a));
        assert!(!already_told([&folder()].into_iter(), &a));
        let mut later = a.clone();
        later.at += chrono::Duration::minutes(6);
        assert!(!already_told([&a].into_iter(), &later));
        let other = alert_for(&folder(), Path::new("/usb/2.txt"), vec![finding(Block)]).unwrap();
        assert!(!already_told([&a].into_iter(), &other));
    }
}
