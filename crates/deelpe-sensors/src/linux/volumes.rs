//! Match kernel device numbers, independent of labels and automounter paths.
use super::fanotify::unescape;
use chrono::Utc;
use deelpe_core::event::{Event, MountEvent};
use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
};
use tokio::sync::mpsc;

#[derive(Default)]
pub(super) struct Volumes(BTreeSet<PathBuf>);

impl Volumes {
    pub(super) async fn scan(&mut self, tx: &mpsc::Sender<Event>) {
        let Ok(table) = fs::read_to_string("/proc/self/mountinfo") else {
            tracing::warn!("cannot refresh removable volumes");
            return;
        };
        let next = points(&table, |device| {
            let Ok(node) = fs::canonicalize(Path::new("/sys/dev/block").join(device)) else {
                return false;
            };
            removable(&node, |dir| {
                fs::read_to_string(dir.join("removable")).is_ok_and(|s| s.trim() == "1")
            })
        });
        for (set, other, mounted) in [(&self.0, &next, false), (&next, &self.0, true)] {
            for point in set.difference(other) {
                tracing::info!("removable volume {} mounted={mounted}", point.display());
                let event = MountEvent {
                    at: Utc::now(),
                    mount_point: point.clone(),
                    mounted,
                };
                if tx.send(Event::Mount(event)).await.is_err() {
                    return;
                }
            }
        }
        self.0 = next;
    }
}

fn points(table: &str, is_removable: impl Fn(&str) -> bool) -> BTreeSet<PathBuf> {
    table
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_ascii_whitespace();
            let device = fields.nth(2)?;
            let point = fields.nth(1)?;
            (point != "/" && is_removable(device)).then(|| PathBuf::from(unescape(point)))
        })
        .collect()
}

fn removable(node: &Path, flag: impl Fn(&Path) -> bool) -> bool {
    // Partitions inherit the disk's flag. Many USB SSDs report a fixed
    // disk, but the USB bus is still present in their sysfs ancestry.
    node.ancestors().any(|dir| {
        flag(dir)
            || dir
                .file_name()
                .and_then(|s| s.to_str())
                .and_then(|name| name.strip_prefix("usb"))
                .is_some_and(|bus| !bus.is_empty() && bus.bytes().all(|b| b.is_ascii_digit()))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn partition_flags_usb_bus_and_escaped_mountpoints() {
        assert!(removable(Path::new("/devices/block/sdb/sdb1"), |p| p.ends_with("sdb")));
        assert!(removable(
            Path::new("/devices/pci/usb3/3-1/block/sdc"),
            |_| false
        ));
        assert!(!removable(
            Path::new("/devices/pci/usbhost/block/vda"),
            |_| false
        ));
        let mounts = points(
            "1 2 8:1 / /mnt/Test\\040Disk rw - ext4 /dev/sda1 rw\n2 3 2:2 / /data rw",
            |dev| dev == "8:1",
        );
        assert_eq!(mounts, BTreeSet::from([PathBuf::from("/mnt/Test Disk")]));
    }
}
