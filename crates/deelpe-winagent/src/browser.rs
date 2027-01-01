//! The browser asks **before** it sends.
//!
//! Firefox (from 137 on) and Chrome speak the same protocol: Google's Content
//! Analysis SDK. Before an upload, a paste from the clipboard or a print job
//! the browser sends a request to a named pipe and **waits for the verdict**
//! before it carries the action out.
//!
//! This is the only intervention in this program where there is no race.
//! Everything else reports after the bytes are gone: event tracing delivers a
//! touch a median of 1.5 s after the read, and the browser's connection to the
//! destination has been up since the tab loaded anyway. See ADR 0002.
//!
//! **Why the pipe lives under `ProtectedPrefix\Administrators\`.** The SDK
//! knows two forms: `\\.\pipe\<name>.<SID>` for a per-user agent, and
//! `\\.\pipe\ProtectedPrefix\Administrators\<name>` for one with
//! administrator rights. Only an administrator may create anything there —
//! that is the protection against some arbitrary user process passing itself
//! off as the DLP agent and waving everything through. We are a service
//! running as LocalSystem, so the second form applies, and for that Firefox
//! needs `IsPerUser: false` in the `ContentAnalysis` policy.

// Used only by the named pipe, and that exists only on Windows.
#[cfg(windows)]
use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use deelpe_core::config::Config;
#[cfg(any(windows, test))]
use deelpe_core::content::Unscannable;
use deelpe_core::content::{strongest, summary, ContentAction, ContentFinding};
use deelpe_core::correlate::Alert;
use deelpe_core::extract::Inspector;
use deelpe_core::identity::ProcessIdentity;
use deelpe_core::learn::Verdict;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::RwLock;

/// Name of the pipe the browser policy has to point at. It lives here so
/// that service and policy can never drift apart.
pub const PIPE_NAME: &str = "deelpe";

/// The pipe base name Chrome's built-in local agent is hardwired to.
///
/// Unlike Firefox — which we hand our own `PIPE_NAME` through
/// `PipePathName` — Chrome does **not** let a policy pick the pipe. Its
/// `service_provider: local_system_agent` always rendezvous with the base
/// `brcm_chrm_cas` (non-user-specific), from the SDK's `demo/agent.cc`
/// (`kPathSystem`). So to be reachable by Chrome at all we have to listen
/// under this name too, in parallel to our own.
pub const CHROME_PIPE_NAME: &str = "brcm_chrm_cas";

/// `TriggeredRule.Action`
const ACTION_BLOCK: u64 = 3;
/// `Result.Status`
const STATUS_SUCCESS: u64 = 1;

/// The pipe's buffer. Longer messages arrive all the same, in pieces.
#[cfg(windows)]
const PIPE_BUFFER: u32 = 4 * 1024 * 1024;

/// This is how much of a message we keep: 20 MB of pasted text, as much as
/// the content check reads of a file, plus what stands around it. The rest is
/// read and dropped, and the text counts as not fully checked.
const MAX_MESSAGE: usize = 20 * 1024 * 1024 + 64 * 1024;

/// How long the browser waits for the content check. Firefox gives up after
/// 30 s and then lets everything through, so the answer has to come before.
/// ponytail: one request at a time per connection. A browser that queues
/// many slow files behind one connection can still run into its own timeout.
const INSPECT_WAIT: std::time::Duration = std::time::Duration::from_secs(15);

/// This is how long the destination URL may get. It comes out of a browser's
/// address bar, so from outside, and it ends up in an alert, in the central
/// and in a table cell of the dashboard. A destination nobody can read any
/// more is not a better report — and the message may be megabytes large.
/// 2048 is the limit browsers and servers keep to as well; the hostname is at
/// the front and stays in.
const MAX_URL: usize = 2048;

// ---------------------------------------------------------------------------
// Protobuf, only as much as needed
// ---------------------------------------------------------------------------
//
// Deliberately without a library. There are five fields to read and three
// nested messages to write; a code generator in the mingw cross build costs
// more friction than it carries here. The field numbers come from the SDK's
// `proto/content_analysis/sdk/analysis.proto` and are noted at every access,
// so they can be followed without that file at hand.

/// A step counter over a protobuf message. Returns `None` as soon as
/// something no longer adds up — truncated, overlong, unknown wire type. A
/// browser is a trust boundary here like any other.
struct Reader<'a> {
    b: &'a [u8],
    i: usize,
    /// The end of the message was dropped, see [`MAX_MESSAGE`]: a field that
    /// points past the end yields what is there.
    cut: bool,
}

impl<'a> Reader<'a> {
    fn new(b: &'a [u8], cut: bool) -> Self {
        Self { b, i: 0, cut }
    }

    fn done(&self) -> bool {
        self.i >= self.b.len()
    }

    fn varint(&mut self) -> Option<u64> {
        let mut v = 0u64;
        for shift in (0..64).step_by(7) {
            let byte = *self.b.get(self.i)?;
            self.i += 1;
            v |= u64::from(byte & 0x7f).checked_shl(shift)?;
            if byte & 0x80 == 0 {
                return Some(v);
            }
        }
        None
    }

    fn bytes(&mut self) -> Option<&'a [u8]> {
        let len = usize::try_from(self.varint()?).ok()?;
        let mut end = self.i.checked_add(len)?;
        if self.cut {
            end = end.min(self.b.len());
        }
        let out = self.b.get(self.i..end)?;
        self.i = end;
        Some(out)
    }

    /// Next field as (number, wire type). Skips nothing — the caller does
    /// that via [`Reader::skip`].
    fn key(&mut self) -> Option<(u64, u64)> {
        let k = self.varint()?;
        Some((k >> 3, k & 7))
    }

    /// Pass over a field whose number does not interest us.
    fn skip(&mut self, wire: u64) -> Option<()> {
        match wire {
            0 => {
                self.varint()?;
            }
            1 => self.i = self.i.checked_add(8).filter(|e| *e <= self.b.len())?,
            2 => {
                self.bytes()?;
            }
            5 => self.i = self.i.checked_add(4).filter(|e| *e <= self.b.len())?,
            // 3 and 4 are the abolished groups, 6 and 7 do not exist.
            _ => return None,
        }
        Some(())
    }
}

fn put_varint(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let b = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out.push(b);
            return;
        }
        out.push(b | 0x80);
    }
}

fn put_len_field(out: &mut Vec<u8>, field: u64, data: &[u8]) {
    put_varint(out, (field << 3) | 2);
    put_varint(out, data.len() as u64);
    out.extend_from_slice(data);
}

fn put_varint_field(out: &mut Vec<u8>, field: u64, v: u64) {
    put_varint(out, field << 3);
    put_varint(out, v);
}

/// Pasted text. In memory until the verdict, and in no log: `Debug` shows only
/// the length.
#[derive(Default, PartialEq, Eq)]
pub struct Pasted(pub String);

impl std::fmt::Debug for Pasted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} bytes", self.0.len())
    }
}

/// What the browser asks us.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Request {
    /// Passed through raw: the answer has to carry the same token, otherwise
    /// the browser does not match it up.
    pub token: Vec<u8>,
    /// `AnalysisConnector`: attach, paste, print …
    pub connector: u64,
    /// Destination URL out of `ContentMetaData`.
    pub url: Option<String>,
    /// On an upload the path of the file; empty on a paste.
    pub file_path: Option<PathBuf>,
    /// On a paste the content itself is in the request. It is checked against
    /// the content rules and dropped with the request, never stored or sent.
    pub text: Option<Pasted>,
}

/// What arrives on the pipe.
///
/// The browser does **not** send the bare `ContentAnalysisRequest` but the
/// envelope `ChromeToAgent` — and inside it acknowledgements and
/// cancellations too, not just questions. Leave the envelope out and every
/// message reads as empty and gets answered with an empty token; the browser
/// then matches the answer to no question and waits until the timeout. That
/// is exactly how it sat in the lab on 2026-09-08.
#[derive(Debug, PartialEq, Eq)]
pub enum Incoming {
    /// A question. This is the only thing that gets an answer.
    Ask(Request),
    /// Acknowledgement or cancellation. Noted, no answer.
    Note,
}

/// How long the message that starts like this is in total. `None`: the start
/// does not say (yet).
///
/// Tokio reads a pipe 4 KB at a time and hands over a longer message in
/// pieces without marking the end. The envelope says it: it is one field, and
/// that field carries its length.
#[cfg(any(windows, test))]
fn announced(start: &[u8]) -> Option<usize> {
    let mut r = Reader::new(start, false);
    let (_, wire) = r.key()?;
    if wire != 2 {
        return None;
    }
    let len = usize::try_from(r.varint()?).ok()?;
    r.i.checked_add(len)
}

/// Read `ChromeToAgent`. `None` means: not readable. `cut`: the end of the
/// message is missing.
pub fn parse_message(buf: &[u8], cut: bool) -> Option<Incoming> {
    let mut r = Reader::new(buf, cut);
    let mut out = None;
    while !r.done() {
        let (field, wire) = r.key()?;
        match (field, wire) {
            // ChromeToAgent.request = 1
            (1, 2) => out = Some(Incoming::Ask(parse_request(r.bytes()?, cut)?)),
            // ack = 2, cancel = 3
            (2, 2) | (3, 2) => {
                r.bytes()?;
                out = out.or(Some(Incoming::Note));
            }
            _ => r.skip(wire)?,
        }
    }
    out
}

/// Read the inner `ContentAnalysisRequest`.
fn parse_request(buf: &[u8], cut: bool) -> Option<Request> {
    let mut req = Request::default();
    // What stands before the cut counts: without an answer the browser would
    // let the oversized paste through.
    (read_request(buf, cut, &mut req).is_some() || cut).then_some(req)
}

fn read_request(buf: &[u8], cut: bool, req: &mut Request) -> Option<()> {
    let mut r = Reader::new(buf, cut);
    while !r.done() {
        let (field, wire) = r.key()?;
        match (field, wire) {
            // request_token = 5
            (5, 2) => req.token = r.bytes()?.to_vec(),
            // analysis_connector = 9
            (9, 0) => req.connector = r.varint()?,
            // request_data = 10 (ContentMetaData), url = 1 inside it
            (10, 2) => {
                let mut inner = Reader::new(r.bytes()?, cut);
                while !inner.done() {
                    let (f, w) = inner.key()?;
                    match (f, w) {
                        (1, 2) => {
                            let mut url = String::from_utf8_lossy(inner.bytes()?).into_owned();
                            url.truncate(
                                url.char_indices()
                                    .nth(MAX_URL)
                                    .map_or(url.len(), |(i, _)| i),
                            );
                            req.url = Some(url);
                        }
                        _ => inner.skip(w)?,
                    }
                }
            }
            // content_data is a oneof: text_content = 13, file_path = 14
            (13, 2) => {
                let text = String::from_utf8_lossy(r.bytes()?).into_owned();
                req.text = Some(Pasted(text));
            }
            (14, 2) => {
                req.file_path = Some(PathBuf::from(
                    String::from_utf8_lossy(r.bytes()?).into_owned(),
                ))
            }
            _ => r.skip(wire)?,
        }
    }
    Some(())
}

/// Build the `ContentAnalysisResponse`.
///
/// Allowing means: a result with status `SUCCESS` and **no** triggered rule.
/// An empty `results` would not be a yes but an answer without a statement —
/// depending on the setting the browser treats it as an error.
pub fn response(token: &[u8], block: Option<&str>) -> Vec<u8> {
    let mut result = Vec::new();
    // Result.tag = 1 — the name the browser shows the rule under.
    put_len_field(&mut result, 1, b"dlp");
    // Result.status = 2
    put_varint_field(&mut result, 2, STATUS_SUCCESS);
    if let Some(rule) = block {
        let mut triggered = Vec::new();
        // TriggeredRule.action = 1
        put_varint_field(&mut triggered, 1, ACTION_BLOCK);
        // TriggeredRule.rule_name = 2 — shown in the browser's notice window.
        put_len_field(&mut triggered, 2, rule.as_bytes());
        // Result.triggered_rules = 3
        put_len_field(&mut result, 3, &triggered);
    }

    let mut resp = Vec::new();
    // ContentAnalysisResponse.request_token = 1
    put_len_field(&mut resp, 1, token);
    // ContentAnalysisResponse.results = 4
    put_len_field(&mut resp, 4, &result);

    // And the envelope around it: AgentToChrome.response = 1.
    let mut out = Vec::new();
    put_len_field(&mut out, 1, &resp);
    out
}

// ---------------------------------------------------------------------------
// The verdict
// ---------------------------------------------------------------------------

/// A drive letter is not a different place — here for the second time.
///
/// The sensor converts kernel paths (`deelpe_sensors::winpath`); the browser
/// on the other hand names the path to us the way the user sees it:
/// `G:\Zahlen\Zahlen-004.dat`. At the endpoint the rule reads
/// `\\fs-01\GL`, and the letter does not match that. On 2026-09-08
/// that let through every upload picked via the mapped drive instead of via
/// the UNC path — and that is the normal case, because handing out the
/// letters is exactly what the group policy is for.
///
/// The mapping lives in `HKU\<SID>\Network\<letter>\RemotePath`, and **the
/// SID belongs to the browser, not to us**: network drives hang off the logon
/// session, the service runs as LocalSystem and has no `G:` of its own. So we
/// take the SID of the asking process — known, because its PID is looked up
/// at the pipe anyway.
fn splice(remote: &str, rest: &str) -> PathBuf {
    let mut s = remote.trim_end_matches('\\').to_string();
    s.push_str(rest);
    PathBuf::from(s)
}

/// Splits `G:\rest` into letter and remainder. `None` if there is no drive
/// letter there.
fn drive_of(path: &Path) -> Option<(char, String)> {
    let s = path.to_string_lossy();
    let mut it = s.chars();
    let letter = it.next()?;
    if !letter.is_ascii_alphabetic() || it.next()? != ':' {
        return None;
    }
    Some((letter.to_ascii_uppercase(), s[2..].to_string()))
}

/// Trace the answer of `QueryDosDeviceW` back to a share.
///
/// Two forms occur, depending on the Windows version:
///
/// | answer | means |
/// |---|---|
/// | `\Device\LanmanRedirector\;G:0000…\srv\GL` | `\\srv\GL` |
/// | `\??\UNC\srv\GL` | `\\srv\GL` |
///
/// [`deelpe_sensors::winpath::to_user_path`] already knows the first one — it
/// throws away the `;G:…` sections, which belong to the mapping and not to
/// the place. The second one is here because it comes out of this query and
/// not out of event tracing.
///
/// `None` means: no network drive. Then the browser's path stays as it is —
/// with a local drive it is the right one already anyway.
fn nt_to_share(nt: &str) -> Option<String> {
    let trimmed = nt.trim_end_matches('\0');
    for p in [r"\??\UNC\", r"\\?\UNC\"] {
        if let Some(rest) = trimmed.strip_prefix(p) {
            return Some(format!(r"\\{rest}"));
        }
    }
    let user = deelpe_sensors::winpath::to_user_path(trimmed, &std::collections::HashMap::new());
    user.starts_with(r"\\").then_some(user)
}

/// Trace the browser's path back to the share, if it came via a network
/// drive.
///
/// **Why this is necessary.** The sensor converts kernel paths; the browser
/// names the path to us the way the user sees it: `G:\Zahlen\a.dat`. At the
/// endpoint the rule reads `\\fs-01\GL`, and the letter does not match
/// that. On 2026-09-08 that let through every upload picked via the mapped
/// drive — so the normal case, because handing out the letters is exactly
/// what the group policy is for.
///
/// **Why via the browser's session and not out of the registry.** Tried
/// first: `HKU\<SID>\Network\<letter>\RemotePath`. On the test client there
/// is **nothing** there — the group policy's mappings do not end up in the
/// registry, and the resolution would silently never have taken hold. A drive
/// letter belongs to the logon session, not to the machine: the service runs
/// as LocalSystem and has no `G:` of its own.
///
/// [`ImpersonateNamedPipeClient`] lends us the user at the other end of the
/// pipe for two calls — device table included. `QueryDosDeviceW` then answers
/// with the kernel form, and that one
/// [`deelpe_sensors::winpath::to_user_path`] already knows: it throws away the
/// `;G:…` sections, which belong to the mapping and not to the place.
///
/// Between impersonating and reverting there must be **no `await`** — the
/// task could switch threads and take the identity along. Hence synchronous
/// and in one piece.
#[cfg(windows)]
fn on_the_share(pipe: &tokio::net::windows::named_pipe::NamedPipeServer, path: &Path) -> PathBuf {
    use std::os::windows::io::AsRawHandle;
    use windows::core::{HSTRING, PCWSTR};
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Security::RevertToSelf;
    use windows::Win32::Storage::FileSystem::QueryDosDeviceW;
    use windows::Win32::System::Pipes::ImpersonateNamedPipeClient;

    let Some((letter, rest)) = drive_of(path) else {
        return path.to_path_buf();
    };
    let drive = HSTRING::from(format!("{letter}:"));
    let mut buf = [0u16; 1024];
    let n = unsafe {
        if ImpersonateNamedPipeClient(HANDLE(pipe.as_raw_handle())).is_err() {
            return path.to_path_buf();
        }
        let n = QueryDosDeviceW(PCWSTR(drive.as_ptr()), Some(&mut buf));
        let _ = RevertToSelf();
        n
    };
    if n == 0 {
        return path.to_path_buf();
    }
    let nt = String::from_utf16_lossy(&buf[..n as usize]);
    let Some(base) = nt_to_share(&nt) else {
        return path.to_path_buf();
    };
    let full = splice(&base, &rest);
    tracing::debug!("content analysis: {} is {}", path.display(), full.display());
    full
}

/// Forbidden? And if so, with what reason for the notice window.
///
/// Two questions, in this order: does the file lie in a strict folder that
/// enforces — and is the destination on that folder's allow list?
///
/// **Only** this layer can ask the second one. On the network path there is
/// just an IP, and the service resolves no names; here the browser supplies
/// the destination URL along with it. So here the name counts, and that is
/// why `chatgpt.com` may stand next to `10.0.0.7` in the dashboard — see
/// [`deelpe_core::allow`]. That keeps an AI service the operator trusts
/// usable while everything else is shut.
pub fn verdict(cfg: &Config, req: &Request) -> Option<String> {
    let file = req.file_path.as_ref()?;
    let strict = cfg.strict_for(file)?;
    if !strict.enforce {
        return None;
    }
    if req
        .url
        .as_deref()
        .is_some_and(|u| deelpe_core::allow::allows_host(&strict.allow_for(file, Utc::now()), u))
    {
        return None;
    }
    Some(format!(
        "{} may not leave {}",
        file.display(),
        strict.path.display()
    ))
}

/// Do content rules apply to this action? Upload, paste and file transfer; a
/// download comes in, and a print job never carries its text here.
fn carries_content(connector: u64) -> bool {
    matches!(connector, 2 | 3 | 5)
}

/// Who is asking at the pipe. Settled once, when the program connects: a PID
/// goes to somebody else as soon as its process has ended, while the
/// connection can live on in another one. Asked per request, the file would
/// then be opened with that stranger's rights.
#[cfg(any(windows, test))]
struct Asker {
    user: Option<crate::procuser::User>,
    account: String,
}

/// Hold the content rules against what the browser is about to send. `path`
/// is the one the browser named: it is opened as its user, who has the drive
/// letters.
#[cfg(any(windows, test))]
async fn inspect(
    rules: Arc<Inspector>,
    asker: Arc<Asker>,
    path: Option<PathBuf>,
    text: Option<Pasted>,
    cut: bool,
    wait: std::time::Duration,
) -> Vec<ContentFinding> {
    // Moved into the work: a check nobody waits for any more still occupies
    // its place.
    static SLOTS: std::sync::LazyLock<crate::slots::Slots> =
        std::sync::LazyLock::new(Default::default);
    let checker = rules.clone();
    let work = async move {
        let place = SLOTS.take(&asker.account).await?;
        tokio::task::spawn_blocking(move || {
            let _place = place;
            let mut found = Vec::new();
            if let Some(p) = path {
                found = checker.file(&p, crate::procuser::open_as(asker.user.as_ref(), &p));
            }
            if let Some(Pasted(t)) = text {
                found.extend(checker.text(&t, cut.then_some(Unscannable::TooBig)));
            }
            found
        })
        .await
        .ok()
    };
    match tokio::time::timeout(wait, work).await {
        Ok(Some(found)) => found,
        _ => {
            tracing::warn!("content check: not finished in time");
            rules.text("", Some(Unscannable::Timeout))
        }
    }
}

/// Folder rule and content rules together: the reason for the no, if there is
/// one, and the findings the central is to learn of. The strictest wins.
fn decide(
    folder: Option<String>,
    found: Vec<ContentFinding>,
) -> (Option<String>, Vec<ContentFinding>) {
    let content = (strongest(&found) >= Some(ContentAction::Block)).then(|| {
        let refusing: Vec<_> = found
            .iter()
            .filter(|f| f.action >= ContentAction::Block)
            .cloned()
            .collect();
        summary(&refusing)
    });
    let reasons: Vec<String> = folder.into_iter().chain(content).collect();
    let report = found
        .into_iter()
        .filter(|f| f.action >= ContentAction::Alert)
        .collect();
    ((!reasons.is_empty()).then(|| reasons.join("; ")), report)
}

// ---------------------------------------------------------------------------
// The report to the central
// ---------------------------------------------------------------------------

/// A block, the way the central is meant to learn of it.
///
/// Until 2026-09-08 a block wrote only a log line. **Nothing** of it was to
/// be seen in the dashboard — of all things from the one intervention that
/// takes effect before the bytes are gone. Whoever only looks at the
/// dashboard saw a silent agent and took it for idle.
#[derive(Debug, Clone)]
pub struct Blocked {
    pub at: DateTime<Utc>,
    pub pid: u32,
    pub identity: ProcessIdentity,
    /// The file, already traced back to the share. A paste has none.
    pub file: Option<PathBuf>,
    /// Destination URL, if the browser sent one along.
    pub url: Option<String>,
    /// The SDK's `AnalysisConnector` — which action was intercepted.
    pub connector: u64,
    /// Reason out of [`verdict`], word for word the one in the notice window.
    /// When letting through, this says **why** nothing was blocked.
    pub reason: String,
    /// Was the action refused? `false` means: seen and let through. An upload
    /// out of a watched folder is worth a line even then — otherwise "never
    /// asked" looks like "asked and allowed" in the dashboard, and whoever
    /// has set no block sees nothing at all of their outflows.
    pub blocked: bool,
    /// What the content rules found, from the action "alert" on.
    pub content: Vec<ContentFinding>,
}

/// `AnalysisConnector` out of `analysis.proto`, for humans.
fn connector_name(c: u64) -> &'static str {
    match c {
        1 => "download",
        2 => "upload",
        3 => "paste",
        4 => "print",
        5 => "file transfer",
        _ => "browser action",
    }
}

/// Build the alert that goes to the central out of a block.
///
/// `Denied`, like every violation of a strict folder: never learned, never
/// silenced. No destination in the network sense — there is no IP but the
/// name the browser supplies (ADR 0002), and that goes in `upload_url`. And
/// `sender_read_directly` stays false: the browser asked and got a no, so
/// killing it afterwards prevents nothing.
pub fn alert_for(b: &Blocked, id: u64) -> Alert {
    Alert {
        id,
        at: b.at,
        pid: b.pid,
        identity: b.identity.clone(),
        files: b.file.iter().cloned().collect(),
        remote: None,
        remote_port: None,
        bytes_out: 0,
        via: None,
        last_at: None,
        // Let through is not an alert: `New` appears in the table and in the
        // dashboard but sets off no mail (see `mail::ALARM_VERDICTS`). A
        // content rule set to "alert" lets through and is one.
        verdict: if b.blocked || !b.content.is_empty() {
            Verdict::Denied
        } else {
            Verdict::New
        },
        reason: Some(if b.blocked {
            format!(
                "{} blocked before sending: {}",
                connector_name(b.connector),
                b.reason
            )
        } else {
            format!("{} allowed: {}", connector_name(b.connector), b.reason)
        }),
        volume: None,
        copy_to: None,
        sender_read_directly: false,
        upload_url: b.url.clone(),
        content: b.content.clone(),
        user: None,
    }
}

/// The same action as already reported? A browser that asks again after the
/// no should not flood the list — then `last_at` grows instead of the table.
/// The same promise as in the correlator: one alert per sender, destination
/// and touch.
pub fn same_action(a: &Alert, b: &Blocked) -> bool {
    let rules = |c: &[ContentFinding]| c.iter().map(|f| f.rule_id.clone()).collect::<Vec<_>>();
    a.pid == b.pid
        && a.upload_url == b.url
        && a.files.first() == b.file.as_ref()
        && rules(&a.content) == rules(&b.content)
}

// ---------------------------------------------------------------------------
// The pipe
// ---------------------------------------------------------------------------

/// Full pipe name for an agent with administrator rights.
///
/// Matches `BuildPipeName(kPipePrefixForAgent, base, /*user_specific=*/false)`
/// out of the SDK's `common/utils_win.cc`.
pub fn pipe_path(base: &str) -> String {
    format!(r"\\.\pipe\ProtectedPrefix\Administrators\{base}")
}

/// Access list of the pipe, word for word the SDK's `kDaclEveryone`: full
/// access for creator and administrators, read and write for everyone.
///
/// "Everyone" sounds wide and is not: under
/// `ProtectedPrefix\Administrators\` only an administrator may create the
/// pipe; what keeps others from joining it is [`listen`]. Read and write **has** to be allowed for
/// everyone — the browser runs as an ordinary user and would otherwise not
/// get at its own watchdog.
#[cfg(any(windows, test))]
const PIPE_DACL: &str = "D:(A;OICI;GA;;;CO)(A;OICI;GA;;;BA)(A;OICI;GRGW;;;WD)";
/// While the instances are being created, see [`create_all`].
#[cfg(windows)]
const DACL_CLOSED: &str = "D:(A;;GA;;;SY)(A;;GA;;;BA)";

/// As many as Windows lets a pipe have. All of them are ours, see [`listen`].
// ponytail: 254 browsers at once per pipe; a terminal server with more needs
// a second pipe name, which only Firefox could be told.
#[cfg(windows)]
const INSTANCES: usize = 254;

/// Connections one account may hold over both pipes, so that nobody can use
/// up the instances for the others. A browser opens one.
#[cfg(windows)]
const PER_ACCOUNT: usize = 32;

/// How long a message may take once it has begun. Each keeps up to
/// [`MAX_MESSAGE`] in memory.
#[cfg(windows)]
const MESSAGE_WAIT: std::time::Duration = std::time::Duration::from_secs(30);

/// Elsewhere there is no named pipe a browser reports to. The protocol and
/// the verdict over it -- [`verdict`], [`alert_for`] -- are checked on every
/// platform; only the listening needs Windows.
#[cfg(not(windows))]
pub async fn serve(
    _base: &str,
    _cfg: Arc<RwLock<Config>>,
    _rules: Arc<RwLock<Arc<Inspector>>>,
    _blocked: tokio::sync::mpsc::Sender<Blocked>,
) {
}

#[cfg(windows)]
pub async fn serve(
    base: &str,
    cfg: Arc<RwLock<Config>>,
    rules: Arc<RwLock<Arc<Inspector>>>,
    blocked: tokio::sync::mpsc::Sender<Blocked>,
) {
    // While nobody listens the browsers let everything through, so this never
    // gives up.
    loop {
        if let Err(e) = listen(base, &cfg, &rules, &blocked).await {
            tracing::warn!("content analysis on pipe '{base}' stopped, starting again: {e:#}");
        }
        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
    }
}

/// Listen with every instance the pipe can have, and never let go of one.
///
/// Browsers open the pipe with `GENERIC_WRITE`, and on a pipe that includes
/// the right to add an instance; the access list cannot tell the two apart.
/// `ProtectedPrefix\Administrators` only guards the **first** instance. In the
/// lab (2026-12-25) an account without any rights added one of its own to the
/// running service's pipe, and from there it can answer a browser with "let it
/// through". With no instance left to add, it cannot.
#[cfg(windows)]
async fn listen(
    base: &str,
    cfg: &Arc<RwLock<Config>>,
    rules: &Arc<RwLock<Arc<Inspector>>>,
    blocked: &tokio::sync::mpsc::Sender<Blocked>,
) -> Result<()> {
    let path = pipe_path(base);
    let mut tasks = tokio::task::JoinSet::new();
    let attend = |pipe| attend(pipe, cfg.clone(), rules.clone(), blocked.clone());
    let all = create_all(&path)?;
    // After `tasks`, so that it goes first.
    let _gate = Gate::over(&path, &all[0])?;
    for pipe in all {
        tasks.spawn(attend(pipe));
    }
    tracing::info!(pipe = %path, instances = tasks.len(), "content analysis: listening for browsers");
    loop {
        tokio::select! {
            // None of them ends by itself.
            gone = tasks.join_next() => anyhow::bail!("an instance ended: {gone:?}"),
            _ = tokio::time::sleep(std::time::Duration::from_secs(5)), if tasks.len() < INSTANCES => {
                if let Ok(pipe) = create_pipe(&path, false) {
                    tasks.spawn(attend(pipe));
                }
            }
        }
    }
}

/// The pipes that are open to everyone at the moment, each with a handle to
/// close it by.
#[cfg(windows)]
static OPEN: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashMap<String, std::os::windows::io::OwnedHandle>>,
> = std::sync::LazyLock::new(Default::default);

/// Closes its pipe to everyone once we stop listening on it.
#[cfg(windows)]
struct Gate(String);

#[cfg(windows)]
impl Gate {
    fn over(path: &str, pipe: &tokio::net::windows::named_pipe::NamedPipeServer) -> Result<Self> {
        use std::os::windows::io::{AsRawHandle, BorrowedHandle};
        let handle = unsafe { BorrowedHandle::borrow_raw(pipe.as_raw_handle()) };
        let handle = handle.try_clone_to_owned().context("pipe handle")?;
        OPEN.lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(path.to_string(), handle);
        Ok(Gate(path.to_string()))
    }
}

#[cfg(windows)]
impl Drop for Gate {
    fn drop(&mut self) {
        let mut open = OPEN.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(h) = open.remove(&self.0) {
            shut(&self.0, &h);
        }
    }
}

/// Before the service ends: no new instances for anybody. The instances go
/// one after the other, and in the lab a program that kept trying had taken
/// the place of the first ones before the last was gone. It would then have
/// sat in the pipe of the restarted service.
#[cfg(windows)]
pub fn shut_pipes() {
    for (path, h) in OPEN.lock().unwrap_or_else(|e| e.into_inner()).iter() {
        shut(path, h);
    }
}

#[cfg(windows)]
fn shut(path: &str, handle: &std::os::windows::io::OwnedHandle) {
    if let Err(e) = set_access(handle, DACL_CLOSED) {
        tracing::warn!("content analysis: {path} stays open while stopping: {e:#}");
    }
}

/// One instance: a client, then the next one. Disconnected and not closed in
/// between, see [`listen`].
#[cfg(windows)]
async fn attend(
    mut pipe: tokio::net::windows::named_pipe::NamedPipeServer,
    cfg: Arc<RwLock<Config>>,
    rules: Arc<RwLock<Arc<Inspector>>>,
    blocked: tokio::sync::mpsc::Sender<Blocked>,
) {
    loop {
        let r = match pipe.connect().await {
            Ok(()) => talk(&mut pipe, &cfg, &rules, &blocked).await,
            Err(e) => {
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                Err(e.into())
            }
        };
        if let Err(e) = r {
            // A browser that throws the connection away is not a fault of
            // the service — but we want to see it when it piles up.
            tracing::debug!("content analysis: connection ended: {e:#}");
        }
        let _ = pipe.disconnect();
    }
}

/// All instances, with the pipe closed to everyone until the last one exists.
#[cfg(windows)]
fn create_all(path: &str) -> Result<Vec<tokio::net::windows::named_pipe::NamedPipeServer>> {
    let first = match create_pipe(path, true) {
        Ok(p) => p,
        // A program that kept its end open across our restart keeps the
        // pipe's name alive. Not listening at all would be the worse answer.
        Err(e) => {
            tracing::warn!("content analysis: somebody still holds the pipe: {e:#}");
            create_pipe(path, false)?
        }
    };
    set_access(&first, DACL_CLOSED)?;
    let mut all = vec![first];
    while all.len() < INSTANCES {
        match create_pipe(path, false) {
            Ok(p) => all.push(p),
            Err(e) => {
                tracing::warn!(
                    "content analysis: {} of {INSTANCES} instances: {e:#}",
                    all.len()
                );
                break;
            }
        }
    }
    set_access(&all[0], PIPE_DACL)?;
    Ok(all)
}

/// Set the access list of the whole pipe, not only of this instance.
#[cfg(windows)]
fn set_access(pipe: &impl std::os::windows::io::AsRawHandle, sddl: &str) -> Result<()> {
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Security::{SetKernelObjectSecurity, DACL_SECURITY_INFORMATION};
    with_descriptor(sddl, |psd| unsafe {
        SetKernelObjectSecurity(HANDLE(pipe.as_raw_handle()), DACL_SECURITY_INFORMATION, psd)
    })?
    .context("access list of the content-analysis pipe")
}

/// `f` with the security descriptor `sddl` spells out.
#[cfg(windows)]
fn with_descriptor<T>(
    sddl: &str,
    f: impl FnOnce(windows::Win32::Security::PSECURITY_DESCRIPTOR) -> T,
) -> Result<T> {
    use windows::core::{HSTRING, PCWSTR};
    use windows::Win32::Foundation::{LocalFree, HLOCAL};
    use windows::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    let sddl = HSTRING::from(sddl);
    let mut psd = windows::Win32::Security::PSECURITY_DESCRIPTOR::default();
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(sddl.as_ptr()),
            SDDL_REVISION_1,
            &mut psd,
            None,
        )
        .context("DACL for the content-analysis pipe")?;
    }
    let out = f(psd);
    unsafe {
        let _ = LocalFree(Some(HLOCAL(psd.0)));
    }
    Ok(out)
}

/// Create one pipe instance, closed to everyone but administrators; see
/// [`create_all`].
///
/// `first` sets `FILE_FLAG_FIRST_PIPE_INSTANCE`: if somebody is already
/// listening under this name, creation fails. That is exactly how it should
/// be — a second listener would be either a service started twice or someone
/// passing themselves off as the watchdog.
#[cfg(windows)]
fn create_pipe(
    path: &str,
    first: bool,
) -> Result<tokio::net::windows::named_pipe::NamedPipeServer> {
    use tokio::net::windows::named_pipe::{PipeMode, ServerOptions};
    use windows::Win32::Security::SECURITY_ATTRIBUTES;

    with_descriptor(DACL_CLOSED, |psd| {
        let mut sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: psd.0,
            bInheritHandle: false.into(),
        };
        unsafe {
            ServerOptions::new()
                .first_pipe_instance(first)
                .max_instances(INSTANCES)
                .write_dac(true)
                .pipe_mode(PipeMode::Message)
                .reject_remote_clients(true)
                .in_buffer_size(PIPE_BUFFER)
                .out_buffer_size(PIPE_BUFFER)
                .create_with_security_attributes_raw(
                    path,
                    &mut sa as *mut _ as *mut std::ffi::c_void,
                )
        }
    })?
    .with_context(|| format!("create {path}"))
}

/// Programs that have ever reported at the pipe — by **image path**, not by
/// PID.
///
/// A PID is the wrong question when it comes to the network cage: on
/// 2026-09-09 `firefox.exe` was caged and lost seven open connections
/// because *this* PID had not asked yet. But a browser asks as a program,
/// not as a process — and whoever has asked once asks on the next start too.
fn asking_images() -> &'static std::sync::Mutex<std::collections::HashSet<String>> {
    static I: std::sync::OnceLock<std::sync::Mutex<std::collections::HashSet<String>>> =
        std::sync::OnceLock::new();
    I.get_or_init(Default::default)
}

/// Browsers whose content-analysis connector may speak for their program:
/// publisher from the signature, original file name from the version
/// resource. Nothing else earns the exemption.
const CONNECTOR_BROWSERS: &[(&str, &str)] = &[
    ("Google LLC", "chrome.exe"),
    ("Microsoft Corporation", "msedge.exe"),
    ("Mozilla Corporation", "firefox.exe"),
];

/// May a process with this identity exempt its program from the network
/// cage by connecting to the pipe?
///
/// Pentest 8840/0003: the pipe has to be open to everyone (browsers run as
/// ordinary users), and every client's image was remembered on connect,
/// before a single message. Any tool of the monitored user connected once
/// and was never caged again. A signature from a browser vendor under that
/// browser's own name cannot be had by renaming a file — and a vendor name
/// alone is not enough either: Microsoft signs `curl.exe` too.
pub fn may_exempt_its_image(id: &ProcessIdentity) -> bool {
    match id {
        ProcessIdentity::Signed {
            team_id,
            signing_id,
        } => {
            let name = deelpe_core::identity::image_name(signing_id);
            CONNECTOR_BROWSERS
                .iter()
                .any(|(p, n)| team_id == p && name == *n)
        }
        _ => false,
    }
}

/// Remember that this program asks. Without an expiry: a program does not
/// unlearn that, and the set stays as large as the number of browsers on the
/// machine. Only for a client [`may_exempt_its_image`] lets through.
pub fn note_image(exe: &str) {
    if exe.is_empty() {
        return;
    }
    if let Ok(mut i) = asking_images().lock() {
        i.insert(exe.to_lowercase());
    }
}

/// Does this **program** ask before it sends? The network cage's question:
/// it hangs off the EXE, so the exception has to hang off the EXE too.
pub fn image_asks_before_sending(exe: &str) -> bool {
    asking_images()
        .lock()
        .is_ok_and(|i| i.contains(&exe.to_lowercase()))
}

/// Who is hanging on the other end? Without that, the log says only that
/// somebody asked — and the first question in an incident is always
/// **which** browser it was.
#[cfg(windows)]
fn client_of(pipe: &tokio::net::windows::named_pipe::NamedPipeServer) -> Option<u32> {
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::System::Pipes::GetNamedPipeClientProcessId;
    let mut pid = 0u32;
    unsafe { GetNamedPipeClientProcessId(HANDLE(pipe.as_raw_handle()), &mut pid) }.ok()?;
    Some(pid)
}

/// Who is the browser? The same identification as everywhere else in the
/// agent: valid signature including issuer, otherwise the path. Asked once
/// per connection — the check is expensive, and a process does not swap its
/// EXE.
#[cfg(windows)]
fn identity_of_pid(pid: u32) -> ProcessIdentity {
    deelpe_sensors::windows::signature::SignatureCache::default().identity(&image_of(pid))
}

/// Image path of a PID; empty if it cannot be determined.
#[cfg(windows)]
fn image_of(pid: u32) -> String {
    deelpe_sensors::windows::procinfo::image_path(pid).unwrap_or_default()
}

/// A connection that counts against its account's [`PER_ACCOUNT`].
#[cfg(windows)]
struct Counted(String);

#[cfg(windows)]
static CONNECTIONS: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashMap<String, usize>>,
> = std::sync::LazyLock::new(Default::default);

#[cfg(windows)]
impl Counted {
    fn new(account: &str) -> Option<Self> {
        let mut c = CONNECTIONS.lock().unwrap_or_else(|e| e.into_inner());
        let n = c.entry(account.to_string()).or_default();
        if *n >= PER_ACCOUNT {
            return None;
        }
        *n += 1;
        Some(Counted(account.to_string()))
    }
}

#[cfg(windows)]
impl Drop for Counted {
    fn drop(&mut self) {
        let mut c = CONNECTIONS.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = c.get_mut(&self.0) {
            *n -= 1;
            if *n == 0 {
                c.remove(&self.0);
            }
        }
    }
}

/// One connection: read requests, judge, answer — until the browser leaves.
#[cfg(windows)]
async fn talk(
    pipe: &mut tokio::net::windows::named_pipe::NamedPipeServer,
    cfg: &RwLock<Config>,
    rules: &RwLock<Arc<Inspector>>,
    blocked: &tokio::sync::mpsc::Sender<Blocked>,
) -> Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let client = client_of(pipe);
    let asker = Arc::new(Asker {
        user: client.and_then(|pid| crate::procuser::User::of(pid).ok()),
        account: client.and_then(crate::procuser::sid).unwrap_or_default(),
    });
    let Some(_counted) = Counted::new(&asker.account) else {
        anyhow::bail!("{} already holds {PER_ACCOUNT} connections", asker.account);
    };
    // Who the browser is, is otherwise only needed once something really
    // gets blocked: the signature check is the most expensive step here.
    let mut identity: Option<ProcessIdentity> = None;
    // Remember the image path **right away**, not only when blocking: the
    // network cage's exception hangs off it, and it has to be in place before
    // the browser touches a protected folder for the first time. But only for
    // a real browser — once per program, the set remembers it after that.
    if let Some(pid) = client {
        let exe = image_of(pid);
        if !image_asks_before_sending(&exe) {
            let id = identity_of_pid(pid);
            if may_exempt_its_image(&id) {
                note_image(&exe);
            } else {
                tracing::warn!(pid, exe = %exe, "content analysis: a program that is not a known browser connected; it stays subject to the network cage");
            }
            identity = Some(id);
        }
    }
    tracing::info!(
        pid = client.unwrap_or(0),
        "content analysis: browser connected"
    );
    loop {
        let mut buf = Vec::new();
        let mut piece = [0u8; 4096];
        let mut n = 0;
        let mut until = None;
        loop {
            let got = match until {
                None => pipe.read(&mut piece).await?,
                Some(t) => tokio::time::timeout_at(t, pipe.read(&mut piece))
                    .await
                    .context("a message that never ended")??,
            };
            until.get_or_insert_with(|| tokio::time::Instant::now() + MESSAGE_WAIT);
            if got == 0 {
                return Ok(());
            }
            n += got;
            let room = MAX_MESSAGE - buf.len();
            buf.extend_from_slice(&piece[..got.min(room)]);
            if announced(&buf).is_none_or(|all| n >= all) {
                break;
            }
        }
        let cut = n > buf.len();
        let mut req = match parse_message(&buf, cut) {
            Some(Incoming::Ask(req)) => req,
            // Acknowledgement or cancellation: noted, no answer. Whoever
            // answers here sends the browser an answer to something it never
            // asked.
            Some(Incoming::Note) => continue,
            None => {
                // Unreadable. Nothing to answer that the browser could
                // match up — the token is in the request, after all.
                tracing::warn!("content analysis: unreadable message ({n} bytes)");
                continue;
            }
        };
        drop(buf);
        let named = req.file_path.clone();
        // The letter becomes the share before any rule is asked.
        if let Some(p) = req.file_path.as_deref() {
            req.file_path = Some(on_the_share(pipe, p));
        }
        // Verdict and "does this concern anybody at all" in one grab: the
        // folder decides both, and locking twice would be waiting twice.
        let (folder, watched) = {
            let c = cfg.read().await;
            (
                verdict(&c, &req),
                req.file_path.as_deref().is_some_and(|f| c.is_watched(f)),
            )
        };
        let text = req.text.take();
        let content = rules.read().await.clone();
        let found = if content.is_empty() || !carries_content(req.connector) {
            Vec::new()
        } else {
            inspect(content, asker.clone(), named, text, cut, INSPECT_WAIT).await
        };
        if !found.is_empty() {
            tracing::info!(connector = req.connector, "{}", summary(&found));
        }
        let (block, content) = decide(folder, found);
        // Allowing belongs in the log too. Without this line "never asked"
        // and "asked and let through" look the same, and that is exactly what
        // cost half an hour of guessing on 2026-09-08.
        match &block {
            Some(reason) => tracing::warn!(
                pid = client.unwrap_or(0),
                url = req.url.as_deref().unwrap_or("-"),
                connector = req.connector,
                "BLOCKED: {reason}"
            ),
            None => tracing::info!(
                pid = client.unwrap_or(0),
                url = req.url.as_deref().unwrap_or("-"),
                connector = req.connector,
                file = %req.file_path.as_deref().unwrap_or(std::path::Path::new("-")).display(),
                "content analysis: allowed"
            ),
        }
        // Out of a watched folder, allowing is worth a line in the dashboard
        // too. On 2026-09-09 somebody uploaded six files out of
        // `\\fs-01\Engineering\Doku` to Gemini; the folder had set no
        // enforcement, and the dashboard said nothing — only six INFO lines
        // in the workstation's log that nobody reads. Whoever blocks nothing
        // still wants to see.
        let reason = match &block {
            Some(r) => Some(r.clone()),
            None if !content.is_empty() => Some(summary(&content)),
            None => watched.then(|| "watched folder, no rule forbids this destination".to_string()),
        };
        if let Some(reason) = reason {
            let identity = identity
                .get_or_insert_with(|| {
                    client
                        .map(identity_of_pid)
                        .unwrap_or(ProcessIdentity::Unknown {
                            path: String::new(),
                        })
                })
                .clone();
            // The central learns of it, not just the log. Without `await`-free
            // sending the browser would hang on our backlog: a full mailbox
            // costs the report, never the no. `try_send` is the fail-open
            // direction here that ADR 0002 lays down for this whole building
            // block.
            if let Err(e) = blocked.try_send(Blocked {
                at: Utc::now(),
                pid: client.unwrap_or(0),
                identity,
                file: req.file_path.clone(),
                url: req.url.clone(),
                connector: req.connector,
                reason,
                blocked: block.is_some(),
                content,
            }) {
                tracing::warn!("browser action not reported to the central: {e}");
            }
        }
        let out = response(&req.token, block.as_deref());
        pipe.write_all(&out).await?;
        pipe.flush().await?;
    }
}

// ---------------------------------------------------------------------------
// The policy that tells the browser we exist
// ---------------------------------------------------------------------------
//
// Without it no browser asks, and the connector has no effect — it listens
// at a pipe nobody knows about. So it belongs to the agent's installation and
// not into a manual: a protection that still has to be switched on by hand
// after the rollout is off on half the machines.

/// The key Firefox reads its enterprise policies under.
const POLICY_KEY: &str = r"SOFTWARE\Policies\Mozilla\Firefox\ContentAnalysis";

/// The Chromium browsers that read the same local-agent connectors, each
/// under its own policy key. Both rendezvous with `local_system_agent` at
/// [`CHROME_PIPE_NAME`], so step 1's pipe already serves them — only the key
/// differs. Each key is shared with every other policy of that browser, so
/// removal deletes only our values, never the tree.
///
/// Edge here goes against the old lore that it needs a Microsoft partnership:
/// that gate is on the *cloud* connectors. The *local* agent is a plain
/// registry policy, documented for Edge ≥ 137 exactly as for Chrome.
const CONNECTOR_POLICY_KEYS: &[(&str, &str)] = &[
    ("Chrome", r"SOFTWARE\Policies\Google\Chrome"),
    ("Edge", r"SOFTWARE\Policies\Microsoft\Edge"),
];

/// The three enterprise connectors we switch on: the upload, the paste of
/// bulk data, and the print — the same three interception points Firefox
/// gets. Each is a single `REG_SZ` holding a JSON array (data type
/// *Dictionary*), not the subkey/DWORD shape Firefox uses. Chrome and Edge
/// use the same names.
const CHROME_CONNECTORS: &[&str] = &[
    "OnFileAttachedEnterpriseConnector",
    "OnBulkDataEntryEnterpriseConnector",
    "OnPrintEnterpriseConnector",
];

/// What each connector points at. `local_system_agent` is the one Chrome ties
/// to the system pipe [`CHROME_PIPE_NAME`] — the name it will knock on.
/// `block_until_verdict: 1` is the whole point: Chrome waits for our answer
/// before the bytes move, the one place without a race. `default_action:
/// allow` is the fail-open out of ADR 0002 — if the agent is unreachable the
/// browser is not crippled; it matches Firefox's `DefaultResult`/`TimeoutResult`
/// on *allow*. The per-file block itself comes from our response, not from here.
const CHROME_CONNECTOR_JSON: &str = r#"[{"service_provider":"local_system_agent","enable":[{"url_list":["*"],"tags":["dlp"]}],"block_until_verdict":1,"default_action":"allow"}]"#;

/// The paste connector takes one field more: unset, the browser sends only
/// pastes of 100 bytes and longer, and a card number has 16.
const CHROME_PASTE_JSON: &str = r#"[{"service_provider":"local_system_agent","enable":[{"url_list":["*"],"tags":["dlp"]}],"block_until_verdict":1,"default_action":"allow","minimum_data_size":1}]"#;

fn connector_json(connector: &str) -> &'static str {
    match connector {
        "OnBulkDataEntryEnterpriseConnector" => CHROME_PASTE_JSON,
        _ => CHROME_CONNECTOR_JSON,
    }
}

/// Where each Chromium browser reads its cloud-management enrollment token.
/// The key is the same as the connector policy, but the value name differs:
/// Chrome calls it `CloudManagementEnrollmentToken`, Edge
/// `EdgeManagementEnrollmentToken`. Without the token the browser is not
/// cloud-managed and ignores the connectors (`Error` in `chrome://policy`).
const ENROLLMENT_TOKEN_VALUES: &[(&str, &str)] = &[
    (
        r"SOFTWARE\Policies\Google\Chrome",
        "CloudManagementEnrollmentToken",
    ),
    (
        r"SOFTWARE\Policies\Microsoft\Edge",
        "EdgeManagementEnrollmentToken",
    ),
];

/// One entry of the policy: subkey, name, value.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Value {
    Dword(u32),
    Text(&'static str),
    /// A string only known at runtime — an enrollment token from the config.
    Owned(String),
}

/// What has to be in the policy so that Firefox asks us.
///
/// The values live here and not in a manual so that they cannot drift apart:
/// `PipePathName` **has** to be the same name the service listens at, and
/// `IsPerUser` **has** to be false, because our pipe lies under
/// `ProtectedPrefix\Administrators\` and not per user. A test pins both down.
///
/// All five interception points are on. On 2026-09-08 `DragAndDrop` and
/// `Clipboard` stood at false in the lab — "just for the first test" — and
/// whoever dragged the file into the window was never asked. A hole nobody
/// sees, because nothing happens.
///
/// `DefaultResult` and `TimeoutResult` on *allow*: no agent, no standstill.
/// That is the fail-open decision out of ADR 0002 — a DLP building block that
/// cripples the browser when it fails itself is worse than the leak it is up
/// against.
fn policy() -> Vec<(&'static str, &'static str, Value)> {
    let mut v = vec![
        ("", "Enabled", Value::Dword(1)),
        ("", "PipePathName", Value::Text(PIPE_NAME)),
        ("", "IsPerUser", Value::Dword(0)),
        ("", "AgentName", Value::Text("DLPrevent")),
        ("", "AgentTimeout", Value::Dword(30)),
        ("", "DefaultResult", Value::Dword(2)),
        ("", "TimeoutResult", Value::Dword(2)),
        ("", "ShowBlockedResult", Value::Dword(1)),
    ];
    for p in [
        r"InterceptionPoints\FileUpload",
        r"InterceptionPoints\DragAndDrop",
        r"InterceptionPoints\Clipboard",
        r"InterceptionPoints\Print",
        r"InterceptionPoints\Download",
    ] {
        v.push((p, "Enabled", Value::Dword(1)));
    }
    // Otherwise Firefox sees only `text/plain` on paste and drag — but a
    // file carries other formats, and we are meant to get those too.
    v.push((
        r"InterceptionPoints\Clipboard",
        "PlainTextOnly",
        Value::Dword(0),
    ));
    v.push((
        r"InterceptionPoints\DragAndDrop",
        "PlainTextOnly",
        Value::Dword(0),
    ));
    v
}

/// Set one registry value under `HKLM\<path>`, creating the key if need be.
#[cfg(windows)]
pub(crate) fn write_value(path: &str, name: &str, value: &Value) -> anyhow::Result<()> {
    use anyhow::Context;
    use windows::core::{HSTRING, PCWSTR};
    use windows::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegSetValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_WRITE,
        REG_DWORD, REG_OPTION_NON_VOLATILE, REG_SZ,
    };

    let wide = HSTRING::from(path);
    let mut key = HKEY::default();
    unsafe {
        RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(wide.as_ptr()),
            None,
            None,
            REG_OPTION_NON_VOLATILE,
            KEY_WRITE,
            None,
            &mut key,
            None,
        )
        .ok()
        .with_context(|| format!("create HKLM\\{path}"))?;
    }
    let n = HSTRING::from(name);
    let r = unsafe {
        match value {
            Value::Dword(d) => RegSetValueExW(
                key,
                PCWSTR(n.as_ptr()),
                None,
                REG_DWORD,
                Some(&d.to_le_bytes()),
            ),
            Value::Text(_) | Value::Owned(_) => {
                let t: &str = match value {
                    Value::Text(t) => t,
                    Value::Owned(t) => t.as_str(),
                    Value::Dword(_) => unreachable!(),
                };
                // REG_SZ wants UTF-16 with a trailing zero, as bytes.
                let bytes: Vec<u8> = t
                    .encode_utf16()
                    .chain(std::iter::once(0))
                    .flat_map(|c| c.to_le_bytes())
                    .collect();
                RegSetValueExW(key, PCWSTR(n.as_ptr()), None, REG_SZ, Some(&bytes))
            }
        }
    };
    unsafe {
        let _ = RegCloseKey(key);
    }
    r.ok()
        .with_context(|| format!("set {name} under HKLM\\{path}"))
}

/// Write the policy. Belongs to `service install`.
#[cfg(windows)]
pub fn install_policy() -> anyhow::Result<()> {
    for (sub, name, value) in policy() {
        let path = if sub.is_empty() {
            POLICY_KEY.to_string()
        } else {
            format!(r"{POLICY_KEY}\{sub}")
        };
        write_value(&path, name, &value)?;
    }
    println!("Firefox content-analysis policy written (pipe '{PIPE_NAME}').");
    println!("Firefox reads it at startup — a running browser has to be restarted once.");
    Ok(())
}

/// Write the Chromium connector policy for every browser in
/// [`CONNECTOR_POLICY_KEYS`] (Chrome and Edge). Belongs to `service install`,
/// right after the Firefox one. Three `REG_SZ` values under each browser's
/// shared policy key.
#[cfg(windows)]
pub fn install_chrome_policy() -> anyhow::Result<()> {
    for (label, key) in CONNECTOR_POLICY_KEYS {
        for connector in CHROME_CONNECTORS {
            write_value(key, connector, &Value::Text(connector_json(connector)))?;
        }
        println!("{label} content-analysis policy written (pipe '{CHROME_PIPE_NAME}').");
    }
    println!("Chrome/Edge read it at startup — a running browser has to be restarted once.");
    println!(
        "NOTE: they honour these connectors only on a browser managed by Chrome \
         Enterprise Core / Microsoft Edge management; an unmanaged browser ignores \
         them. Verify in the lab."
    );
    Ok(())
}

/// Write — or clear — the cloud-management enrollment tokens so Chrome and
/// Edge count as managed and actually honour the connectors. A `Some`,
/// non-empty token is written; `None` or empty **clears** any token we set, so
/// unenrolling a browser is just emptying the field in the dashboard. Called
/// from the config apply path, so it runs at startup and on every change.
#[cfg(windows)]
pub fn install_enrollment_tokens(chrome: Option<&str>, edge: Option<&str>) -> anyhow::Result<()> {
    for ((key, name), token) in ENROLLMENT_TOKEN_VALUES.iter().zip([chrome, edge]) {
        match token.map(str::trim).filter(|t| !t.is_empty()) {
            Some(t) => write_value(key, name, &Value::Owned(t.to_string()))?,
            None => delete_value(key, name),
        }
    }
    Ok(())
}

/// No registry off Windows; the config carries the tokens on every platform,
/// only the writing is Windows-only.
#[cfg(not(windows))]
pub fn install_enrollment_tokens(_chrome: Option<&str>, _edge: Option<&str>) -> anyhow::Result<()> {
    Ok(())
}

/// Delete one value under `HKLM\<path>` if the key exists. Used both to clear
/// an enrollment token and to clean up on uninstall.
#[cfg(windows)]
fn delete_value(path: &str, name: &str) {
    use windows::core::{HSTRING, PCWSTR};
    use windows::Win32::System::Registry::{
        RegCloseKey, RegDeleteValueW, RegOpenKeyExW, HKEY, HKEY_LOCAL_MACHINE, KEY_SET_VALUE,
    };

    let wide = HSTRING::from(path);
    let mut key = HKEY::default();
    if unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(wide.as_ptr()),
            None,
            KEY_SET_VALUE,
            &mut key,
        )
    }
    .is_ok()
    {
        let n = HSTRING::from(name);
        unsafe {
            let _ = RegDeleteValueW(key, PCWSTR(n.as_ptr()));
            let _ = RegCloseKey(key);
        }
    }
}

/// Remove the policy again. Belongs to `service uninstall`: a browser that
/// after the uninstall keeps asking for an agent that is no longer there
/// waits for the timeout on every upload.
#[cfg(windows)]
pub fn remove_policy() -> anyhow::Result<()> {
    use windows::core::{HSTRING, PCWSTR};
    use windows::Win32::System::Registry::{RegDeleteTreeW, HKEY_LOCAL_MACHINE};

    let wide = HSTRING::from(POLICY_KEY);
    // If it is gone already that is no error — uninstalling is meant to work.
    unsafe {
        let _ = RegDeleteTreeW(HKEY_LOCAL_MACHINE, PCWSTR(wide.as_ptr()));
    }
    Ok(())
}

/// Remove the Chromium connector values *and* enrollment tokens for Chrome
/// and Edge. Each browser's policy key is shared with every other policy of
/// that browser, so this deletes only our values by name — never the key
/// itself. The token has to go too, or the browser stays enrolled after the
/// agent is gone.
#[cfg(windows)]
pub fn remove_chrome_policy() -> anyhow::Result<()> {
    for (_label, policy_key) in CONNECTOR_POLICY_KEYS {
        for connector in CHROME_CONNECTORS {
            delete_value(policy_key, connector);
        }
    }
    for (key, name) in ENROLLMENT_TOKEN_VALUES {
        delete_value(key, name);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use deelpe_core::config::Strict;

    /// Whoever runs the tests.
    fn asker() -> Arc<Asker> {
        #[cfg(windows)]
        let user = crate::procuser::User::of(std::process::id()).ok();
        #[cfg(not(windows))]
        let user = Some(crate::procuser::User);
        Arc::new(Asker {
            user,
            account: String::new(),
        })
    }

    fn cfg(enforce: bool) -> Config {
        cfg_allowing(enforce, vec![])
    }

    fn cfg_allowing(enforce: bool, allow: Vec<&str>) -> Config {
        let allow = allow.into_iter().map(String::from).collect();
        Config {
            strict: vec![Strict {
                path: r"\\srv\GL".into(),
                allow,
                enforce,
                linux_copy: Default::default(),
                windows_copy: None,
                grants: vec![],
            }],
            ..Default::default()
        }
    }

    fn blocked() -> Blocked {
        Blocked {
            at: Utc::now(),
            pid: 4242,
            identity: ProcessIdentity::Unknown {
                path: r"C:\Program Files\Mozilla Firefox\firefox.exe".into(),
            },
            file: Some(PathBuf::from(r"\\srv\GL\Zahlen.xlsx")),
            url: Some("https://chatgpt.com/c/1".into()),
            connector: 2,
            reason: r"\\srv\GL\Zahlen.xlsx may not leave \\srv\GL".into(),
            blocked: true,
            content: Vec::new(),
        }
    }

    /// An upload no rule forbids is still worth a line — but not an alert:
    /// `New` appears in the dashboard and sets off no mail. On 2026-09-09 six
    /// files went out of a watched folder to Gemini, and there was nothing of
    /// it to see.
    /// Pentest 8840/0003: connecting to the pipe once must not exempt just
    /// any program from the network cage.
    #[test]
    fn only_a_signed_browser_exempts_its_program_from_the_cage() {
        let signed = |p: &str, n: &str| ProcessIdentity::Signed {
            team_id: p.into(),
            signing_id: n.into(),
        };
        assert!(may_exempt_its_image(&signed("Google LLC", "chrome.exe")));
        assert!(may_exempt_its_image(&signed(
            "Microsoft Corporation",
            "msedge.exe"
        )));
        assert!(
            may_exempt_its_image(&signed("Mozilla Corporation", "FIREFOX.EXE.MUI")),
            "the name in any spelling Windows hands out"
        );
        assert!(
            !may_exempt_its_image(&ProcessIdentity::Unknown {
                path: r"C:\Users\me\chrome.exe".into()
            }),
            "a renamed tool is unsigned"
        );
        assert!(
            !may_exempt_its_image(&signed("Microsoft Corporation", "curl.exe")),
            "the vendor alone is not enough"
        );
        assert!(
            !may_exempt_its_image(&signed("Evil LLC", "chrome.exe")),
            "the name alone is not enough"
        );
    }

    #[test]
    fn an_allowed_upload_is_visible_but_is_not_an_alarm() {
        let allowed = Blocked {
            blocked: false,
            reason: "watched folder, no rule forbids this destination".into(),
            ..blocked()
        };
        let a = alert_for(&allowed, 8);
        assert_eq!(a.verdict, Verdict::New, "durchgelassen ist kein Alarm");
        assert_ne!(a.verdict, Verdict::Denied, "sonst kommt dafuer Mail");
        assert!(
            a.reason.as_deref().unwrap().starts_with("upload allowed:"),
            "{:?}",
            a.reason
        );
        assert_eq!(a.files, vec![PathBuf::from(r"\\srv\GL\Zahlen.xlsx")]);
        assert_eq!(a.upload_url.as_deref(), Some("https://chatgpt.com/c/1"));
    }

    /// The block becomes an alert, and that one carries the destination —
    /// otherwise the dashboard shows a line without the place it was about.
    #[test]
    fn a_block_becomes_an_alert_the_dashboard_can_show() {
        use deelpe_core::correlate::Target;
        let a = alert_for(&blocked(), 7);
        assert_eq!(a.id, 7);
        assert_eq!(a.identity.short(), "firefox.exe");
        assert_eq!(a.files, vec![PathBuf::from(r"\\srv\GL\Zahlen.xlsx")]);
        assert_eq!(
            a.verdict,
            Verdict::Denied,
            "ein strenger Ordner wird nie gelernt"
        );
        assert_eq!(a.target(), Target::Upload("https://chatgpt.com/c/1"));
        assert!(a
            .reason
            .as_deref()
            .unwrap()
            .starts_with("upload blocked before sending:"));
        // The browser asked and waited — it does not get killed.
        assert!(!a.sender_read_directly);
        assert_eq!(a.bytes_out, 0, "es ging kein Byte hinaus");
    }

    /// The browser is a trust boundary: an address bar with a megabyte in it
    /// must not end up as a destination in the alert list.
    #[test]
    fn an_absurdly_long_url_is_cut_but_keeps_its_host() {
        let long = format!("https://chatgpt.com/{}", "a".repeat(1_000_000));
        let req = asked(&upload(b"t", r"\\srv\GL\a.dat", &long));
        let url = req.url.unwrap();
        assert_eq!(url.len(), MAX_URL);
        assert!(url.starts_with("https://chatgpt.com/"));
        // And the allow list judges by it unchanged afterwards.
        assert!(deelpe_core::allow::allows_host(
            &["chatgpt.com".to_string()],
            &url
        ));
    }

    /// The same action twice is one alert, not two.
    #[test]
    fn the_same_action_twice_is_one_alert() {
        let b = blocked();
        let a = alert_for(&b, 7);
        assert!(same_action(&a, &b));
        let mut other = b.clone();
        other.url = Some("https://gemini.google.com/".into());
        assert!(!same_action(&a, &other));
        let mut elsewhere = b.clone();
        elsewhere.file = Some(PathBuf::from(r"\\srv\GL\Andere.xlsx"));
        assert!(!same_action(&a, &elsewhere));
    }

    /// The bare `ContentAnalysisRequest` — the way it does **not** come over
    /// the pipe.
    fn inner_upload(token: &[u8], path: &str, url: &str) -> Vec<u8> {
        let mut meta = Vec::new();
        put_len_field(&mut meta, 1, url.as_bytes()); // ContentMetaData.url
        let mut out = Vec::new();
        put_len_field(&mut out, 5, token); // request_token
        put_varint_field(&mut out, 9, 2); // analysis_connector = FILE_ATTACHED
        put_len_field(&mut out, 10, &meta); // request_data
        put_len_field(&mut out, 14, path.as_bytes()); // file_path
        out
    }

    /// A request the way Firefox really sends it: in the envelope
    /// `ChromeToAgent`, field 1.
    fn upload(token: &[u8], path: &str, url: &str) -> Vec<u8> {
        let mut out = Vec::new();
        put_len_field(&mut out, 1, &inner_upload(token, path, url));
        out
    }

    /// Fetch the question out of a message; anything else is a test failure.
    fn asked(raw: &[u8]) -> Request {
        match parse_message(raw, false) {
            Some(Incoming::Ask(r)) => r,
            other => panic!("keine Frage: {other:?}"),
        }
    }

    #[test]
    fn an_upload_request_is_read_field_by_field() {
        let raw = upload(
            b"tok-1",
            r"\\srv\GL\Zahlen.xlsx",
            "https://gemini.google.com/app",
        );
        let req = asked(&raw);
        assert_eq!(req.token, b"tok-1");
        assert_eq!(req.connector, 2, "FILE_ATTACHED");
        assert_eq!(req.url.as_deref(), Some("https://gemini.google.com/app"));
        assert_eq!(req.file_path, Some(PathBuf::from(r"\\srv\GL\Zahlen.xlsx")));
        assert_eq!(req.text, None);
    }

    /// The reader has to pass over unknown fields: even today the SDK
    /// carries `tags`, `client_metadata`, `user_action_id` along, and more
    /// will come. A reader that trips over them fails on the next browser
    /// version — and silently at that.
    #[test]
    fn unknown_fields_are_skipped() {
        let mut inner = inner_upload(b"t", r"\\srv\GL\a.dat", "https://x.test/");
        put_varint_field(&mut inner, 17, 42); // user_action_requests_count
        put_len_field(&mut inner, 11, b"dlp"); // tags
        put_varint_field(&mut inner, 15, 1_700_000_000); // expires_at
        let mut raw = Vec::new();
        put_len_field(&mut raw, 1, &inner);
        put_varint_field(&mut raw, 9, 7); // unknown field of the envelope
        let req = asked(&raw);
        assert_eq!(req.file_path, Some(PathBuf::from(r"\\srv\GL\a.dat")));
        assert_eq!(req.token, b"t");
    }

    /// The browser is a trust boundary. Something truncated may yield `None`,
    /// but never panic.
    #[test]
    fn a_truncated_request_is_refused_not_fatal() {
        let raw = upload(b"tok", r"\\srv\GL\a.dat", "https://x.test/");
        for cut in 1..raw.len() {
            let _ = parse_message(&raw[..cut], false);
        }
        // A length that points past the end.
        assert_eq!(parse_message(&[(1 << 3) | 2, 200, b'a'], false), None);
        // A wire type that does not exist.
        assert_eq!(parse_message(&[(1 << 3) | 6], false), None);
    }

    #[test]
    fn a_file_from_a_strict_folder_is_blocked_whatever_the_destination() {
        let c = cfg(true);
        let req = asked(&upload(
            b"t",
            r"\\srv\GL\Zahlen.xlsx",
            "https://gemini.google.com/app",
        ));
        assert!(
            verdict(&c, &req).is_some(),
            "Upload aus dem strengen Ordner"
        );

        // Without enforcement it is only reported, not blocked.
        assert_eq!(verdict(&cfg(false), &req), None);

        // File outside: concerns nobody.
        let other = asked(&upload(
            b"t",
            r"C:\Users\eva\Bilder\urlaub.jpg",
            "https://gemini.google.com/app",
        ));
        assert_eq!(verdict(&c, &other), None);
    }

    /// The operator enters an AI service in the dashboard that he trusts.
    /// The file may go there, nowhere else — the case the customer cared
    /// about on 2026-09-08.
    #[test]
    fn a_whitelisted_destination_may_receive_the_file() {
        let c = cfg_allowing(true, vec!["ethical-ai.example"]);
        let ok = asked(&upload(
            b"t",
            r"\\srv\GL\Zahlen.xlsx",
            "https://chat.ethical-ai.example/upload",
        ));
        assert_eq!(verdict(&c, &ok), None, "freigegebenes Ziel");

        let nope = asked(&upload(
            b"t",
            r"\\srv\GL\Zahlen.xlsx",
            "https://gemini.google.com/app",
        ));
        assert!(verdict(&c, &nope).is_some(), "alles andere bleibt zu");

        // An IP in the list allows no name.
        let ip_only = cfg_allowing(true, vec!["10.0.0.7"]);
        assert!(
            verdict(&ip_only, &ok).is_some(),
            "IP-Eintrag deckt keinen Hostnamen"
        );
    }

    #[test]
    fn a_temporary_permission_lets_one_file_through_until_it_ends() {
        let mut c = cfg(true);
        c.strict[0].grants = vec![deelpe_core::config::Grant {
            path: "Offers/Plan.pdf".into(),
            to: vec!["partner.example".into()],
            until: Utc::now() + chrono::Duration::minutes(5),
        }];
        let upload = |file: &str, url: &str| asked(&upload(b"t", file, url));
        let plan = upload(r"\\srv\GL\offers\plan.pdf", "https://partner.example/in");
        assert_eq!(verdict(&c, &plan), None);
        for (file, url) in [
            (r"\\srv\GL\offers\other.pdf", "https://partner.example/in"),
            (r"\\srv\GL\offers\plan.pdf", "https://gemini.google.com/app"),
        ] {
            assert!(verdict(&c, &upload(file, url)).is_some(), "{file} {url}");
        }
        c.strict[0].grants[0].until = Utc::now();
        assert!(verdict(&c, &plan).is_some(), "expired");
    }

    /// A paste from the clipboard carries no path. Today we pass no verdict
    /// on it — but the request has to stay readable, otherwise the browser
    /// gets no answer and waits until the timeout.
    #[test]
    fn a_paste_carries_text_and_no_path() {
        let mut inner = Vec::new();
        put_len_field(&mut inner, 5, b"tok-paste");
        put_varint_field(&mut inner, 9, 3); // BULK_DATA_ENTRY
        put_len_field(&mut inner, 13, b"streng geheime Zahlen");
        let mut raw = Vec::new();
        put_len_field(&mut raw, 1, &inner);
        let req = asked(&raw);
        assert_eq!(req.text, Some(Pasted("streng geheime Zahlen".into())));
        assert!(!format!("{req:?}").contains("geheime"), "not in any log");
        assert_eq!(req.file_path, None);
        assert_eq!(verdict(&cfg(true), &req), None);
    }

    fn paste(text: &[u8]) -> Vec<u8> {
        let mut inner = Vec::new();
        put_len_field(&mut inner, 5, b"tok-paste");
        put_varint_field(&mut inner, 9, 3); // BULK_DATA_ENTRY
        put_len_field(&mut inner, 13, text);
        put_len_field(&mut inner, 19, b"later field");
        let mut raw = Vec::new();
        put_len_field(&mut raw, 1, &inner);
        raw
    }

    /// A long paste comes in pieces, and one beyond the limit without its
    /// end. Unanswered, the browser would let both through.
    #[test]
    fn a_long_paste_is_put_together_and_an_oversized_one_still_read() {
        let raw = paste("ä".repeat(10_000).as_bytes());
        assert_eq!(announced(&raw[..4096]), Some(raw.len()));
        assert_eq!(announced(&raw[..1]), None, "length not there yet");
        assert_eq!(announced(&[(1 << 3) | 2, 0x80]), None);
        for end in 40..raw.len() {
            let req = match parse_message(&raw[..end], true) {
                Some(Incoming::Ask(r)) => r,
                other => panic!("{end}: {other:?}"),
            };
            assert_eq!(req.token, b"tok-paste");
            assert!(req.text.is_some_and(|t| t.0.starts_with("ää")));
        }
    }

    const CARD: &str = "4111 1111 1111 1111";

    fn rules(action: ContentAction, unscannable_matches: bool) -> Arc<Inspector> {
        use deelpe_core::content::{Builtin, ContentRule, Egress, Pattern};
        let rule = ContentRule {
            id: "r1".into(),
            name: "Cards".into(),
            enabled: true,
            action,
            patterns: vec![Pattern::Builtin(Builtin::CreditCard)],
            unscannable_matches,
            ..Default::default()
        };
        Arc::new(Inspector::new(&[rule], Egress::Browser))
    }

    /// The whole way of an action through rules and folder, without the pipe.
    async fn ask(
        rules: Arc<Inspector>,
        path: Option<&Path>,
        text: Option<&str>,
        folder: Option<&str>,
    ) -> (Option<String>, Vec<ContentFinding>) {
        let text = text.map(|t| Pasted(t.into()));
        let path = path.map(Into::into);
        let found = inspect(rules, asker(), path, text, false, INSPECT_WAIT).await;
        decide(folder.map(Into::into), found)
    }

    #[tokio::test]
    async fn content_rules_decide_over_uploads_and_pastes() {
        use ContentAction::*;
        let dir = std::env::temp_dir().join(format!("deelpe-browser-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (hit, clean, big) = (
            dir.join("hit.txt"),
            dir.join("clean.txt"),
            dir.join("big.txt"),
        );
        std::fs::write(&hit, CARD).unwrap();
        std::fs::write(&clean, "nothing in here").unwrap();
        std::fs::write(&big, "x".repeat(5_000_000)).unwrap();

        let (block, report) = ask(rules(Block, false), Some(&hit), None, None).await;
        assert!(block.unwrap().contains("Cards"));
        assert_eq!((report[0].count, report[0].unscannable), (1, None));
        // There is no quarantine for something that never left.
        assert!(ask(rules(Quarantine, false), Some(&hit), None, None)
            .await
            .0
            .is_some());
        assert_eq!(
            ask(rules(Block, false), Some(&clean), None, None).await,
            (None, vec![])
        );

        let (block, report) = ask(rules(Block, false), None, Some(CARD), None).await;
        assert!(block.is_some());
        assert!(!format!("{report:?}").contains("1111 1111"), "masked");
        assert_eq!(
            ask(rules(Block, false), None, Some("hello"), None).await,
            (None, vec![])
        );

        let (block, report) = ask(rules(Alert, false), Some(&hit), None, None).await;
        assert_eq!((block, report.len()), (None, 1));
        assert_eq!(
            ask(rules(Monitor, false), Some(&hit), None, None).await,
            (None, vec![])
        );

        // The folder keeps deciding, with and without content rules.
        let none = Arc::new(Inspector::new(&[], deelpe_core::content::Egress::Browser));
        for r in [none, rules(Monitor, false)] {
            let (block, report) = ask(r, Some(&hit), None, Some("folder")).await;
            assert_eq!((block.as_deref(), report), (Some("folder"), vec![]));
        }
        let both = ask(rules(Block, false), Some(&hit), None, Some("folder"))
            .await
            .0;
        assert!(both.unwrap().starts_with("folder; content rule"));

        // Not readable: the rule's switch decides.
        let gone = dir.join("gone.txt");
        assert_eq!(
            ask(rules(Block, false), Some(&gone), None, None).await,
            (None, vec![])
        );
        let (block, report) = ask(rules(Block, true), Some(&gone), None, None).await;
        assert!(block.is_some());
        assert_eq!(report[0].unscannable, Some(Unscannable::Io));

        // Out of time: the same as not readable.
        let late = |r| {
            inspect(
                r,
                asker(),
                Some(big.clone()),
                None,
                false,
                std::time::Duration::ZERO,
            )
        };
        assert_eq!(late(rules(Block, false)).await, vec![]);
        assert_eq!(
            late(rules(Block, true)).await[0].unscannable,
            Some(Unscannable::Timeout)
        );
        // A paste with its end missing as well.
        let cut = inspect(
            rules(Block, true),
            asker(),
            None,
            Some(Pasted("x".into())),
            true,
            INSPECT_WAIT,
        )
        .await;
        assert_eq!(cut[0].unscannable, Some(Unscannable::TooBig));
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(!carries_content(1) && !carries_content(4) && carries_content(3));
    }

    #[test]
    fn a_content_finding_is_an_alert_even_when_let_through() {
        let content = rules(ContentAction::Alert, false).text(CARD, None);
        let b = Blocked {
            blocked: false,
            file: None,
            connector: 3,
            reason: summary(&content),
            content,
            ..blocked()
        };
        let a = alert_for(&b, 9);
        assert_eq!(a.verdict, Verdict::Denied);
        assert!(a.files.is_empty());
        assert_eq!(a.content[0].rule_id, "r1");
        assert!(a
            .reason
            .as_deref()
            .unwrap()
            .starts_with("paste allowed: content rule"));
        assert!(same_action(&a, &b));
        let plain = Blocked {
            content: Vec::new(),
            ..b.clone()
        };
        assert!(!same_action(&a, &plain));
    }

    /// Fetch one field out of a message, length-limited. For tests that
    /// really read the answer instead of poking around at byte offsets — that
    /// is exactly how the missing envelope slipped through on 2026-09-08.
    fn field(buf: &[u8], want: u64) -> Option<Vec<u8>> {
        let mut r = Reader::new(buf, false);
        while !r.done() {
            let (f, w) = r.key()?;
            if w == 2 {
                let d = r.bytes()?;
                if f == want {
                    return Some(d.to_vec());
                }
            } else {
                r.skip(w)?;
            }
        }
        None
    }

    /// The answer sits in the envelope `AgentToChrome` and carries the same
    /// token as the question. Without the envelope the browser matches it to
    /// no question and waits until the timeout — in the lab that looked like
    /// "the upload just does not work".
    #[test]
    fn the_answer_is_wrapped_and_carries_the_token_and_the_verdict() {
        for (block, expect_rule) in [(None, false), (Some("kein Abfluss aus GL"), true)] {
            let msg = response(b"tok-1", block);
            // AgentToChrome.response = 1
            let resp = field(&msg, 1).expect("Huelle AgentToChrome fehlt");
            // ContentAnalysisResponse.request_token = 1
            assert_eq!(
                field(&resp, 1).as_deref(),
                Some(&b"tok-1"[..]),
                "Zeichen fehlt"
            );
            // results = 4
            let result = field(&resp, 4).expect("results fehlt");
            assert_eq!(field(&result, 1).as_deref(), Some(&b"dlp"[..]), "tag");
            // triggered_rules = 3 only exists on a block
            let rules = field(&result, 3);
            assert_eq!(
                rules.is_some(),
                expect_rule,
                "triggered_rules bei block={block:?}"
            );
            if let Some(tr) = rules {
                assert_eq!(
                    field(&tr, 2).as_deref(),
                    Some("kein Abfluss aus GL".as_bytes()),
                    "Regelname"
                );
            }
        }
    }

    /// The letter has to become the share, otherwise no rule matches. On
    /// 2026-09-08 every upload picked via `G:` instead of via the UNC path
    /// went through -- and the normal case runs over the letter, since that
    /// is what the group policy hands it out for.
    #[test]
    fn a_drive_letter_is_taken_apart_and_put_back_on_the_share() {
        assert_eq!(
            drive_of(Path::new(r"G:\Zahlen\Zahlen-004.dat")),
            Some(('G', r"\Zahlen\Zahlen-004.dat".to_string()))
        );
        assert_eq!(
            drive_of(Path::new(r"g:\a")),
            Some(('G', r"\a".to_string())),
            "kleiner Buchstabe zaehlt auch"
        );
        // No letter: UNC paths and nonsense stay as they are.
        assert_eq!(drive_of(Path::new(r"\\srv\GL\a.dat")), None);
        assert_eq!(drive_of(Path::new("/tmp/a")), None);
        assert_eq!(drive_of(Path::new("")), None);

        assert_eq!(
            splice(r"\\fs-01\GL", r"\Zahlen\Zahlen-004.dat"),
            PathBuf::from(r"\\fs-01\GL\Zahlen\Zahlen-004.dat")
        );
        // A trailing separator in the registry must not double up.
        assert_eq!(
            splice(r"\\fs-01\GL\", r"\Zahlen\a.dat"),
            PathBuf::from(r"\\fs-01\GL\Zahlen\a.dat")
        );
    }

    /// Both forms `QueryDosDevice` delivers for a network drive have to lead
    /// to the same share. The second one turns up on newer Windows versions
    /// and was the reason not to trust `winpath` blindly here.
    #[test]
    fn both_forms_of_a_mapped_drive_lead_to_the_share() {
        assert_eq!(
            nt_to_share(r"\??\UNC\fs-01\GL").as_deref(),
            Some(r"\\fs-01\GL")
        );
        assert_eq!(
            nt_to_share(r"\Device\LanmanRedirector\;G:0000000000123456\fs-01\GL").as_deref(),
            Some(r"\\fs-01\GL")
        );
        assert_eq!(
            nt_to_share("\\??\\UNC\\srv\\GL\0\0").as_deref(),
            Some(r"\\srv\GL"),
            "Nullbytes am Ende stoeren nicht"
        );
        // A local drive is no share.
        assert_eq!(nt_to_share(r"\Device\HarddiskVolume3"), None);
    }

    /// The policy has to match what the service really does. If the two
    /// drift apart, the agent listens at a pipe no browser asks for — and
    /// nobody notices anything, because nothing happens.
    #[test]
    fn the_policy_matches_the_pipe_the_service_opens() {
        let p = policy();
        let get = |sub: &str, name: &str| {
            p.iter()
                .find(|(s, n, _)| *s == sub && *n == name)
                .map(|(_, _, v)| v)
        };

        assert_eq!(
            get("", "PipePathName"),
            Some(&Value::Text(PIPE_NAME)),
            "Richtlinie und Pipe muessen denselben Namen nennen"
        );
        assert_eq!(
            get("", "IsPerUser"),
            Some(&Value::Dword(0)),
            "unsere Pipe liegt unter ProtectedPrefix\\Administrators, nicht je Benutzer"
        );
        assert_eq!(get("", "Enabled"), Some(&Value::Dword(1)));

        // All five interception points. On 2026-09-08 two of them were off,
        // and whoever dragged the file into the window was never asked.
        for point in [
            "FileUpload",
            "DragAndDrop",
            "Clipboard",
            "Print",
            "Download",
        ] {
            let sub = format!("InterceptionPoints\\{point}");
            assert_eq!(
                get(&sub, "Enabled"),
                Some(&Value::Dword(1)),
                "{point} muss an sein"
            );
        }

        // Fail-open, see ADR 0002: no agent, no standstill.
        assert_eq!(get("", "DefaultResult"), Some(&Value::Dword(2)));
        assert_eq!(get("", "TimeoutResult"), Some(&Value::Dword(2)));
    }

    /// Chrome's policy is a different shape — one JSON string per connector —
    /// but it has to agree with the Firefox one: wait for the verdict, and
    /// fail open. A broken string here means every Chrome upload silently
    /// bypasses us, so parse it and pin the fields that matter.
    #[test]
    fn the_chrome_policy_waits_for_the_verdict_and_fails_open() {
        let parsed = |connector| -> serde_json::Value {
            serde_json::from_str(connector_json(connector))
                .expect("the connector JSON has to parse, Chrome reads it verbatim")
        };
        let v = parsed("OnFileAttachedEnterpriseConnector");
        let mut paste = parsed("OnBulkDataEntryEnterpriseConnector");
        let least = paste[0]
            .as_object_mut()
            .unwrap()
            .remove("minimum_data_size");
        assert_eq!(least, Some(1.into()), "a card number is a short paste");
        assert_eq!(paste, v, "otherwise the same");
        let c = &v[0];
        assert_eq!(
            c["service_provider"], "local_system_agent",
            "ties Chrome to the system pipe brcm_chrm_cas"
        );
        assert_eq!(
            c["block_until_verdict"], 1,
            "no race: wait before the bytes move"
        );
        assert_eq!(c["default_action"], "allow", "fail-open, ADR 0002");
        assert_eq!(
            c["enable"][0]["url_list"][0], "*",
            "every destination is analysed"
        );

        // The three interception points Firefox gets, named the Chrome way.
        assert!(CHROME_CONNECTORS.contains(&"OnFileAttachedEnterpriseConnector"));
        assert!(CHROME_CONNECTORS.contains(&"OnBulkDataEntryEnterpriseConnector"));
        assert!(CHROME_CONNECTORS.contains(&"OnPrintEnterpriseConnector"));

        // Both Chromium browsers, each under its own key — Edge included.
        let keys: Vec<&str> = CONNECTOR_POLICY_KEYS.iter().map(|(_, k)| *k).collect();
        assert!(keys.contains(&r"SOFTWARE\Policies\Google\Chrome"));
        assert!(keys.contains(&r"SOFTWARE\Policies\Microsoft\Edge"));
    }

    /// An acknowledgement is not a question. Whoever answers it sends the
    /// browser an answer to something it never asked.
    #[test]
    fn an_acknowledgement_is_noted_and_not_answered() {
        let mut ack = Vec::new();
        put_len_field(&mut ack, 1, b"tok-1"); // request_token
        put_varint_field(&mut ack, 2, 1); // status = SUCCESS
        let mut raw = Vec::new();
        put_len_field(&mut raw, 2, &ack); // ChromeToAgent.ack = 2
        assert_eq!(parse_message(&raw, false), Some(Incoming::Note));

        let mut cancel = Vec::new();
        put_len_field(&mut cancel, 1, b"aktion-7");
        let mut raw = Vec::new();
        put_len_field(&mut raw, 3, &cancel); // ChromeToAgent.cancel = 3
        assert_eq!(parse_message(&raw, false), Some(Incoming::Note));
    }

    /// The bare request without its envelope must **not** pass as a question.
    /// That is exactly how it was built, and exactly how every message came
    /// in empty on 2026-09-08: `url=- connector=0 file=-`, and everything was
    /// let through.
    #[test]
    fn a_request_without_its_envelope_is_not_a_question() {
        let bare = inner_upload(
            b"t",
            r"\\srv\GL\Zahlen.xlsx",
            "https://gemini.google.com/app",
        );
        assert!(
            !matches!(parse_message(&bare, false), Some(Incoming::Ask(_))),
            "ohne Huelle ist es keine Frage"
        );
    }

    #[test]
    fn the_pipe_lies_where_only_an_administrator_may_create_it() {
        assert_eq!(
            pipe_path("deelpe"),
            r"\\.\pipe\ProtectedPrefix\Administrators\deelpe"
        );
        // Chrome only ever rendezvous under the SDK's hardwired system name;
        // if this drifts, Chrome talks to a pipe nobody opened.
        assert_eq!(
            pipe_path(CHROME_PIPE_NAME),
            r"\\.\pipe\ProtectedPrefix\Administrators\brcm_chrm_cas"
        );
        // The browser has to be allowed to read and write, otherwise it does
        // not reach its own watchdog.
        assert!(PIPE_DACL.contains("GRGW;;;WD"));
    }
}
