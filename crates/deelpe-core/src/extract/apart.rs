//! Archives and PDFs, read in a process of its own.
//!
//! The limits next door count bytes, not what a parser makes of them, and a
//! few megabytes built for the purpose grew to sixteen gigabytes in `lopdf`.
//! So the program starts itself once more, with the file's bytes as its input
//! and a ceiling on its memory. Whatever goes wrong there, a stack that ran
//! over included, ends that process and not the agent.
//!
//! The bytes and not the open file: reads are watched, and the agent knows
//! its own by the process they come from.

use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::Duration;

use super::{from_bytes, Extracted, Limits, Reason};

const ARG: &str = "__read-file";
/// What a reader may take. A 50 MB PDF is held in memory and unpacked in
/// parts; the rest is room for a parser that is not economical.
pub const MEMORY: usize = 512 << 20;
/// On top of the time a file has: the reader stops by itself, and then still
/// has to hand over what it read.
const GRACE: Duration = Duration::from_secs(3);

static ON: AtomicBool = AtomicBool::new(false);

pub(super) fn on() -> bool {
    ON.load(Ordering::Relaxed)
}

/// The first line of `main`. Started as a reader, the process does that and
/// ends here; otherwise files are read in processes from now on.
/// `limit_memory` has to keep this process below [`MEMORY`].
pub fn serve_if_asked(limit_memory: fn() -> io::Result<()>) {
    if std::env::args_os().nth(1).as_deref() != Some(OsStr::new(ARG)) {
        ON.store(true, Ordering::Relaxed);
        return;
    }
    let done = limit_memory().and_then(|()| {
        let limits = Limits::default();
        let mut bytes = Vec::new();
        io::stdin().take(limits.file + 1).read_to_end(&mut bytes)?;
        let read = from_bytes(bytes, &limits);
        let mut out = io::stdout().lock();
        serde_json::to_writer(&mut out, &read.incomplete)?;
        out.write_all(b"\n")?;
        out.write_all(read.text.as_bytes())?;
        out.flush()
    });
    std::process::exit(done.is_err().into());
}

/// The running program, also after an update has put another one in its place.
pub(super) fn read(file: File, limits: &Limits) -> Extracted {
    #[cfg(target_os = "linux")]
    let program = Ok(std::path::PathBuf::from("/proc/self/exe"));
    #[cfg(not(target_os = "linux"))]
    let program = std::env::current_exe();
    program
        .and_then(|p| read_with(&p, file, limits))
        .unwrap_or_else(|e| {
            tracing::warn!("content check: no process to read the file in: {e}");
            Extracted::nothing(Reason::Io)
        })
}

/// `program` calls [`serve_if_asked`] in its `main`.
pub fn read_with(program: &Path, file: File, limits: &Limits) -> io::Result<Extracted> {
    let mut command = Command::new(program);
    command
        .arg(ARG)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    let mut child = command.spawn()?;
    let (to, from) = (child.stdin.take(), child.stdout.take());
    let (most, max) = (limits.file + 1, limits.text as u64 + 100);
    // Both end with the child at the latest, their pipes do.
    let writer = std::thread::spawn(move || {
        if let Some(mut to) = to {
            // An error is the child gone, and then it has no answer either.
            let _ = io::copy(&mut file.take(most), &mut to);
        }
    });
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut all = Vec::new();
        let read = from.map(|p| p.take(max).read_to_end(&mut all));
        let _ = tx.send(read.is_some_and(|r| r.is_ok()).then_some(all));
    });
    let answer = rx.recv_timeout(limits.budget + GRACE);
    // It is through, or it never will be.
    let _ = child.kill();
    let _ = child.wait();
    // The position in the file is shared with whoever has it open.
    let _ = writer.join();
    Ok(match answer {
        Err(_) => Extracted::nothing(Reason::Timeout),
        Ok(all) => all.and_then(parse).unwrap_or_else(|| {
            tracing::info!("content check: the reader gave up on a file, out of memory or crashed");
            Extracted::nothing(Reason::TooBig)
        }),
    })
}

fn parse(all: Vec<u8>) -> Option<Extracted> {
    let line = all.iter().position(|&b| b == b'\n')?;
    Some(Extracted {
        incomplete: serde_json::from_slice(&all[..line]).ok()?,
        text: String::from_utf8(all[line + 1..].to_vec()).ok()?,
    })
}
