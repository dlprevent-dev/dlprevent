//! Replacing the agent's own program with the one the central server holds
//! ready — the parts every platform shares.
//!
//! The central server announces a checksum (`AgentConfig::update_to_sha256`),
//! the agent downloads over its connection, checks, and swaps. What differs
//! per platform is only who starts the new program: the Windows service
//! manager's recovery action (`deelpe-winagent/src/update.rs`), systemd's
//! `Restart=always` on Linux (`deelpe/src/daemon.rs`).

use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tracing::{info, warn};

/// This many times the same checksum is tried, then it is quiet for
/// [`QUIET`]. Without the limit, an agent whose download keeps breaking
/// fetches four and a half megabytes on every report — and the central does
/// keep ordering the update, because it keeps seeing the old fingerprint.
const MAX_ATTEMPTS: u8 = 3;

/// After this long the same checksum gets another round. Three attempts are
/// over in two minutes: a central that was unreachable for that long, or a
/// disk that was full, must not cost the device the update until somebody
/// restarts its service.
const QUIET: Duration = Duration::from_secs(6 * 60 * 60);

/// What is left of the update attempts between two rounds.
///
/// Deliberately in memory only: after a restart it may be tried again. The
/// restart is precisely what separates a swapped program from a failed
/// attempt.
#[derive(Default)]
pub struct Updater {
    tried: Option<(String, u8, Instant)>,
}

impl Updater {
    /// May this checksum (still) be downloaded? Counts the attempt right
    /// away. A different checksum starts over — the operator has then
    /// uploaded something else, and that may well be the thing that fixes
    /// the last failure.
    pub fn may_try(&mut self, sha: &str) -> bool {
        self.may_try_at(sha, Instant::now())
    }

    fn may_try_at(&mut self, sha: &str, now: Instant) -> bool {
        match &mut self.tried {
            Some((s, n, since)) if s == sha && now.duration_since(*since) < QUIET => {
                if *n >= MAX_ATTEMPTS {
                    return false;
                }
                *n += 1;
                if *n == MAX_ATTEMPTS {
                    warn!(want = short(sha), "last attempt at this agent program for now; if it fails too, the next one follows in {} hours or after a restart", QUIET.as_secs() / 3600);
                }
                true
            }
            _ => {
                self.tried = Some((sha.to_string(), 1, now));
                true
            }
        }
    }
}

/// Does that even look like a SHA-256? Sixty-four hex digits, no more and
/// no less.
///
/// Stands before everything else in [`apply`], because `short` cuts by
/// **bytes**: a string whose twelfth byte sits in the middle of a character
/// would otherwise take the whole task down with it — and before anything
/// has been checked at that.
pub fn is_sha256(s: &str) -> bool {
    s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit())
}

/// May this process replace its own program?
///
/// What gets checked is what the swap really needs: creating a file in the
/// **program folder** and clearing it away again. A right on our own file is
/// not enough — `swap` puts `.new` next to it and renames twice, and both of
/// those are changes to the folder.
///
/// On 2026-09-10 on the lab DC: the service runs there as a domain account
/// and downloaded four and a half megabytes three times, only to fail on
/// this line afterwards.
pub fn can_replace(exe: &Path) -> Result<()> {
    let dir = exe
        .parent()
        .ok_or_else(|| anyhow::anyhow!("{} has no folder", exe.display()))?;
    let probe = sibling(exe, "probe");
    std::fs::write(&probe, b"deelpe").map_err(|e| {
        anyhow::anyhow!(
            "cannot replace the program: {} is not writable for the account this service runs under ({e}).              Grant it modify on that folder, or roll the agent out the way you did before — see docs/INSTALL.md.",
            dir.display()
        )
    })?;
    let _ = std::fs::remove_file(&probe);
    Ok(())
}

/// Are these the bytes the central announced?
pub fn verify(bytes: &[u8], want: &str) -> Result<()> {
    let got: String = Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    if !got.eq_ignore_ascii_case(want.trim()) {
        bail!("checksum does not match: downloaded {got}, central announced {want}. nothing was written.");
    }
    Ok(())
}

/// Did the release key sign these bytes for this slot, at a version not
/// older than the running one? The checksum from the central server says
/// only that the download arrived as the server meant it; this says the
/// release meant it too.
///
/// `key` is [`crate::signing::BUILT_IN_PUBKEY`]. An agent built without one
/// accepts what the checksum admits, as before — nobody gets locked out of
/// updates by a missing build variable. With one, a missing or wrong
/// statement refuses the swap and the agent keeps running what it has.
pub fn check_release(
    bytes: &[u8],
    statement: Option<&str>,
    key: Option<&str>,
    file_name: &str,
    running: &str,
) -> Result<()> {
    let Some(key) = key.map(str::trim).filter(|k| !k.is_empty()) else {
        return Ok(());
    };
    let statement = statement.ok_or_else(|| anyhow::anyhow!("this agent checks the release signature, and the central server sent none with the program; staying on the running version"))?;
    let version = crate::signing::verify_release(bytes, statement, key, file_name)
        .context("the release signature does not hold; staying on the running version")?;
    if crate::signing::parse_version(&version) < crate::signing::parse_version(running) {
        bail!("the central server holds version {version}, older than the running {running}; staying on the running version");
    }
    Ok(())
}

/// Replace the running program with the new bytes.
///
/// A running file cannot be overwritten under Windows, but it can be
/// renamed — hence the three steps. The old one stays behind as `.old` and
/// is cleared away on the next start: until then it is what a human can copy
/// back if the new program does not come up.
pub fn swap(exe: &Path, bytes: &[u8]) -> Result<()> {
    let new = sibling(exe, "new");
    let old = sibling(exe, "old");
    // Write it **next to it**, not somewhere else and then move it in: a
    // file that comes into being in this folder inherits that folder's
    // access list. One that is moved in brings its own — and then the
    // service account may no longer read its own program and the service
    // starts with "access denied" without saying to what. That is exactly
    // what `service::repair_access` cleans up after on every start; here the
    // error does not arise in the first place.
    write_program(&new, bytes).with_context(|| format!("writing {}", new.display()))?;
    let _ = std::fs::remove_file(&old);
    std::fs::rename(exe, &old).with_context(|| format!("moving {} aside", exe.display()))?;
    if let Err(e) = std::fs::rename(&new, exe) {
        // Without this the service stands there without a program and never
        // starts again.
        let back = std::fs::rename(&old, exe);
        bail!(
            "could not put the new program in place ({e}); the old one is {}",
            if back.is_ok() {
                "back where it was"
            } else {
                "gone as well — restore it by hand"
            }
        );
    }
    Ok(())
}

/// The new program, executable and on the disk before anything is renamed. A
/// rename can outlive a power cut that the contents did not: the service
/// would then have an empty file for a program, and nothing left to repair
/// it with.
fn write_program(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut f = std::fs::File::create(path)?;
    f.write_all(bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        f.set_permissions(std::fs::Permissions::from_mode(0o755))?;
    }
    f.sync_all()
}

/// Clear away the previous version.
///
/// **Only after an accepted report**, not at startup. That a program starts
/// says little — it can still fail afterwards on its configuration, on the
/// connection or on the first report. For exactly that case the previous
/// version is the net underneath, and a cleanup at startup would have cut
/// that net first thing. Whoever has reported in to the central once is
/// really running.
///
/// Costs one `exists()` per round after that; that is cheaper than a flag
/// somebody has to maintain.
pub fn cleanup_old() {
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let old = sibling(&exe, "old");
    if !old.exists() {
        return;
    }
    match std::fs::remove_file(&old) {
        Ok(()) => info!(path = %old.display(), "previous agent program removed"),
        // No reason to stop: the file bothers nobody, it is merely lying
        // around. Try again on the next start.
        Err(e) => warn!(path = %old.display(), "previous agent program stays: {e:#}"),
    }
}

/// `deelpe-winagent.exe` + `old` → `deelpe-winagent.exe.old`. The suffix is
/// **appended**, not replaced: a `deelpe-winagent.old` would be a second
/// program in the same folder, and a start script that works with wildcards
/// would find two.
fn sibling(exe: &Path, suffix: &str) -> PathBuf {
    let mut name = exe.file_name().unwrap_or_default().to_os_string();
    name.push(".");
    name.push(suffix);
    exe.with_file_name(name)
}

/// For the log: the first few digits are enough to recognise it.
pub fn short(sha: &str) -> &str {
    &sha[..sha.len().min(crate::central::BUILD_FINGERPRINT_HEX)]
}

#[cfg(test)]
mod tests {
    /// The agent checks the release statement itself: a central server (or
    /// its administrator login) could otherwise hand every endpoint any
    /// program, and only the checksum the server itself announced stood in
    /// the way.
    #[test]
    fn an_agent_with_a_key_swaps_only_to_a_signed_release_not_older_than_itself() {
        use ring::signature::KeyPair;
        let pkcs8 =
            ring::signature::Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new())
                .unwrap();
        let kp = ring::signature::Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let enc = |b: &[u8]| {
            const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            b.chunks(3)
                .flat_map(|c| {
                    let n = (c[0] as u32) << 16
                        | (*c.get(1).unwrap_or(&0) as u32) << 8
                        | *c.get(2).unwrap_or(&0) as u32;
                    (0..4).map(move |i| {
                        if i <= c.len() {
                            A[((n >> (18 - i * 6)) & 63) as usize] as char
                        } else {
                            '='
                        }
                    })
                })
                .collect::<String>()
        };
        let key = enc(kp.public_key().as_ref());
        let exe = b"MZ neu";
        let sha: String = Sha256::digest(exe)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let signed = |file: &str, version: &str| {
            let st = crate::signing::statement(file, version, &sha);
            format!("{st}sig: {}\n", enc(kp.sign(st.as_bytes()).as_ref()))
        };
        let good = signed("deelpe-winagent.exe", "0.1.9");
        assert!(
            check_release(exe, Some(&good), Some(&key), "deelpe-winagent.exe", "0.1.8").is_ok()
        );
        assert!(
            check_release(exe, Some(&good), Some(&key), "deelpe-winagent.exe", "0.1.9").is_ok(),
            "the same version rebuilt"
        );
        assert!(
            check_release(exe, None, Some(&key), "deelpe-winagent.exe", "0.1.8").is_err(),
            "no statement from the server"
        );
        assert!(
            check_release(exe, Some(&good), Some(&key), "deelpe-linux-amd64", "0.1.8").is_err(),
            "another slot"
        );
        assert!(
            check_release(
                exe,
                Some(&signed("deelpe-winagent.exe", "0.1.7")),
                Some(&key),
                "deelpe-winagent.exe",
                "0.1.8"
            )
            .is_err(),
            "older than itself"
        );
        assert!(
            check_release(
                b"MZ anders",
                Some(&good),
                Some(&key),
                "deelpe-winagent.exe",
                "0.1.8"
            )
            .is_err(),
            "other bytes"
        );
        // Built without a key: the checksum alone decides, as before.
        assert!(check_release(exe, None, None, "deelpe-winagent.exe", "0.1.8").is_ok());
    }

    use super::*;

    const SHA_LEER: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    /// Only what the central announced gets written. Without this check the
    /// connection to the central would be a way to bring an arbitrary
    /// program with system rights onto every machine.
    #[test]
    fn only_the_announced_bytes_pass() {
        assert!(verify(b"", SHA_LEER).is_ok());
        assert!(
            verify(b"", &SHA_LEER.to_uppercase()).is_ok(),
            "Schreibweise entscheidet nicht"
        );
        assert!(verify(b"etwas anderes", SHA_LEER).is_err());
        assert!(verify(b"", "").is_err());
    }

    /// The swap: new program in its place, old one next to it.
    #[test]
    fn the_new_program_takes_the_place_and_the_old_one_waits_next_to_it() {
        let dir = std::env::temp_dir().join(format!("deelpe-update-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("deelpe-winagent.exe");
        std::fs::write(&exe, b"alt").unwrap();

        swap(&exe, b"neu").unwrap();

        assert_eq!(std::fs::read(&exe).unwrap(), b"neu");
        assert_eq!(
            std::fs::read(dir.join("deelpe-winagent.exe.old")).unwrap(),
            b"alt"
        );
        assert!(
            !dir.join("deelpe-winagent.exe.new").exists(),
            "die Zwischendatei bleibt nicht liegen"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// What comes off the wire is not believed. `short` cuts by **bytes**: a
    /// checksum whose twelfth byte sits in the middle of a character would
    /// otherwise take the whole task down with it — and before anything has
    /// been checked at that. So the bolt sits right at the front of `apply`,
    /// before `may_try` and before the download.
    #[test]
    fn only_something_shaped_like_a_checksum_gets_that_far() {
        assert!(is_sha256(&"ab".repeat(32)));
        assert!(is_sha256(&"AB".repeat(32)));
        for junk in [
            "",
            "kurz",
            &"ü".repeat(32),
            &"zz".repeat(32),
            &"ab".repeat(33),
            &"ab".repeat(31),
        ] {
            assert!(!is_sha256(junk), "{junk:?} ist keine SHA-256");
        }
        // And what gets through survives the truncation for the log.
        assert_eq!(short(&"ab".repeat(32)), "ababababababa"[..12].to_string());
    }

    /// Whoever may not write should notice it **before** the download.
    #[test]
    fn a_folder_that_cannot_be_written_is_found_before_anything_is_downloaded() {
        let dir = std::env::temp_dir().join(format!("deelpe-probe-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("deelpe-winagent.exe");
        std::fs::write(&exe, b"alt").unwrap();
        can_replace(&exe).expect("ein beschreibbarer Ordner geht durch");
        // And the probe leaves nothing behind.
        assert_eq!(
            std::fs::read_dir(&dir).unwrap().count(),
            1,
            "nur die EXE bleibt liegen"
        );

        // A folder that does not exist is just as unwritable as one without
        // permission — and the message names it.
        let gone = dir.join("weg").join("deelpe-winagent.exe");
        let e = can_replace(&gone).unwrap_err().to_string();
        assert!(e.contains("cannot replace the program"), "{e}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Three times, then quiet: an agent whose download keeps breaking would
    /// otherwise download again on every report — the central does keep
    /// ordering the same update, because it keeps seeing the old
    /// fingerprint.
    #[test]
    fn the_same_checksum_is_not_tried_forever() {
        let mut u = Updater::default();
        assert!(u.may_try("aa"));
        assert!(u.may_try("aa"));
        assert!(u.may_try("aa"));
        assert!(!u.may_try("aa"));
        assert!(!u.may_try("aa"));
        // Something else uploaded: that may be exactly the thing that fixes
        // the failure.
        assert!(u.may_try("bb"));
    }

    #[test]
    fn a_checksum_given_up_on_gets_another_round_later() {
        let mut u = Updater::default();
        let start = Instant::now();
        while u.may_try_at("aa", start) {}
        assert!(!u.may_try_at("aa", start + QUIET - Duration::from_secs(1)));
        assert!(u.may_try_at("aa", start + QUIET));
        assert!(u.may_try_at("aa", start + QUIET), "a whole round");
    }
}
