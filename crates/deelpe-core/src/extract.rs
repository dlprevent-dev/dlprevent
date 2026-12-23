//! A file on disk → its text, for the content rules.
//!
//! The file is untrusted and may be built to hurt the parser: everything
//! read here is counted against [`Limits`], unpacked bytes included, and
//! nothing is allocated because a header says so.
//!
//! What was read before a problem came up is kept: a match in the first
//! 20 MB of text is a match, whatever the rest holds.

use std::cell::Cell;
use std::collections::HashMap;
use std::fs::File;
use std::io::{self, BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime};

use quick_xml::events::Event;
use zip::result::ZipError;

use crate::content::{ContentFinding, ContentRule, Egress, Matcher};

pub use crate::content::Unscannable as Reason;

mod pdf;

#[derive(Debug, Clone)]
pub struct Limits {
    /// Size of the file itself, bytes.
    pub file: u64,
    /// Everything unpacked from one archive, bytes.
    pub unpacked: u64,
    /// Entries of an archive.
    pub entries: usize,
    /// Text handed to the matcher, bytes.
    pub text: usize,
    /// Wall clock for the whole file.
    pub budget: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            file: 50 << 20,
            unpacked: 200 << 20,
            entries: 10_000,
            text: 20 << 20,
            budget: Duration::from_secs(10),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Extracted {
    pub text: String,
    /// Why `text` is not all there is. `None`: the file was read completely.
    pub incomplete: Option<Reason>,
}

pub fn extract(path: &Path, limits: &Limits) -> Extracted {
    // Before opening: a named pipe would wait for a writer.
    match std::fs::metadata(path) {
        Ok(m) if !m.is_file() => Extracted::nothing(Reason::Unsupported),
        Ok(_) => File::open(path).map_or(Extracted::nothing(Reason::Io), |f| from_file(f, limits)),
        Err(_) => Extracted::nothing(Reason::Io),
    }
}

/// For a file the caller had to open itself, with somebody else's rights.
pub fn from_file(file: File, limits: &Limits) -> Extracted {
    let mut out = Out {
        text: String::new(),
        max: limits.text,
        deadline: Instant::now() + limits.budget,
    };
    let incomplete = read(file, limits, &mut out).err();
    Extracted {
        text: out.text,
        incomplete,
    }
}

impl Extracted {
    fn nothing(why: Reason) -> Self {
        Extracted {
            text: String::new(),
            incomplete: Some(why),
        }
    }
}

type Version = (PathBuf, u64, SystemTime);

/// The content rules of one egress point, ready to be asked about a file.
/// Build once per configuration.
pub struct Inspector {
    matcher: Matcher,
    limits: Limits,
    /// Path, size and time of change; since when, and what was found.
    hits: Mutex<HashMap<Version, (Instant, Vec<ContentFinding>)>>,
}

/// Somebody told no tries again; that is no reason to unpack it all again.
const REMEMBER: Duration = Duration::from_secs(300);

impl Inspector {
    pub fn new(rules: &[ContentRule], egress: Egress) -> Self {
        Inspector {
            matcher: Matcher::for_egress(rules, egress),
            limits: Limits::default(),
            hits: Mutex::default(),
        }
    }

    /// No rule applies: nothing has to be opened.
    pub fn is_empty(&self) -> bool {
        self.matcher.is_empty()
    }

    /// Blocks, for seconds on a large file.
    pub fn file(&self, path: &Path, file: io::Result<File>) -> Vec<ContentFinding> {
        let meta = file.as_ref().ok().and_then(|f| f.metadata().ok());
        let key = meta.and_then(|m| Some((path.to_path_buf(), m.len(), m.modified().ok()?)));
        let mut hits = self.hits.lock().unwrap_or_else(|e| e.into_inner());
        hits.retain(|_, (at, _)| at.elapsed() < REMEMBER);
        if let Some((_, known)) = key.as_ref().and_then(|k| hits.get(k)) {
            return known.clone();
        }
        drop(hits);
        let read = file.map_or(Extracted::nothing(Reason::Io), |f| {
            from_file(f, &self.limits)
        });
        if let Some(why) = read.incomplete {
            tracing::info!(file = %path.display(), "content check: not all of it could be read: {why}");
        }
        let found = self.matcher.check(&read.text, read.incomplete);
        // Hits only: size and time are easily kept while the content changes,
        // and then a "clean" from before would be a way out.
        if let (Some(key), false) = (key, found.is_empty()) {
            let mut hits = self.hits.lock().unwrap_or_else(|e| e.into_inner());
            hits.insert(key, (Instant::now(), found.clone()));
        }
        found
    }

    /// `cut`: `text` is not all there was.
    pub fn text(&self, text: &str, cut: Option<Reason>) -> Vec<ContentFinding> {
        self.matcher.check(text, cut)
    }
}

struct Out {
    text: String,
    max: usize,
    deadline: Instant,
}

impl Out {
    fn push(&mut self, s: &str) -> Result<(), Reason> {
        let room = self.max - self.text.len();
        if s.len() <= room {
            self.text.push_str(s);
            return Ok(());
        }
        self.text.push_str(&s[..s.floor_char_boundary(room)]);
        Err(Reason::TooBig)
    }

    /// Between cells and paragraphs, so that two never make one number.
    fn separate(&mut self) -> Result<(), Reason> {
        if self.text.is_empty() || self.text.ends_with('\n') {
            return Ok(());
        }
        self.push("\n")
    }
}

/// By content only. The extension is what the user can change.
fn read(mut file: File, limits: &Limits, out: &mut Out) -> Result<(), Reason> {
    let meta = file.metadata().map_err(|_| Reason::Io)?;
    if !meta.is_file() {
        return Err(Reason::Unsupported);
    }
    if meta.len() > limits.file {
        return Err(Reason::TooBig);
    }
    let mut head = Vec::new();
    file.by_ref()
        .take(8192)
        .read_to_end(&mut head)
        .map_err(|_| Reason::Io)?;
    file.seek(SeekFrom::Start(0)).map_err(|_| Reason::Io)?;

    if head.starts_with(b"PK\x03\x04") || head.starts_with(b"PK\x05\x06") {
        return office(file, limits, out);
    }
    if head.starts_with(b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1") {
        return Err(compound(file, limits));
    }
    // Readers accept a PDF that starts a little later; so does a check that is
    // not to be fooled by one byte in front.
    if head[..head.len().min(1024)]
        .windows(5)
        .any(|w| w == b"%PDF-")
    {
        let mut bytes = Vec::new();
        (&file)
            .take(limits.file)
            .read_to_end(&mut bytes)
            .map_err(|_| Reason::Io)?;
        match pdf::read(bytes, limits, out) {
            // A text that only mentions the magic.
            Err(Reason::Corrupt) if !head.starts_with(b"%PDF-") && out.text.is_empty() => {
                file.seek(SeekFrom::Start(0)).map_err(|_| Reason::Io)?;
            }
            result => return result,
        }
    }
    let utf16 = head.starts_with(b"\xFF\xFE") || head.starts_with(b"\xFE\xFF");
    if !utf16 && head.contains(&0) {
        return Err(Reason::Unsupported);
    }
    plain(file, out)
}

/// UTF-8, UTF-16 with BOM, otherwise Windows-1252.
fn plain(file: File, out: &mut Out) -> Result<(), Reason> {
    let mut bytes = Vec::new();
    // One more than fits, so that `push` notices.
    let max = out.max as u64 * 2 + 4;
    file.take(max)
        .read_to_end(&mut bytes)
        .map_err(|_| Reason::Io)?;
    let utf16 = |bytes: &[u8], unit: fn([u8; 2]) -> u16| {
        let units = bytes.chunks_exact(2).map(|b| unit([b[0], b[1]]));
        char::decode_utf16(units)
            .map(|c| c.unwrap_or('\u{FFFD}'))
            .collect::<String>()
    };
    match &bytes[..] {
        [0xFF, 0xFE, rest @ ..] => out.push(&utf16(rest, u16::from_le_bytes)),
        [0xFE, 0xFF, rest @ ..] => out.push(&utf16(rest, u16::from_be_bytes)),
        [0xEF, 0xBB, 0xBF, rest @ ..] => out.push(&String::from_utf8_lossy(rest)),
        all => match std::str::from_utf8(all) {
            Ok(s) => out.push(s),
            // Cut in the middle of a character by the limit above.
            Err(e) if e.error_len().is_none() && all.len() as u64 == max => {
                out.push(&String::from_utf8_lossy(&all[..e.valid_up_to()]))
            }
            Err(_) => out.push(&all.iter().map(|&b| windows_1252(b)).collect::<String>()),
        },
    }
}

fn windows_1252(b: u8) -> char {
    const HIGH: [char; 32] = [
        '€', '\u{81}', '‚', 'ƒ', '„', '…', '†', '‡', 'ˆ', '‰', 'Š', '‹', 'Œ', '\u{8d}', 'Ž',
        '\u{8f}', '\u{90}', '‘', '’', '“', '”', '•', '–', '—', '˜', '™', 'š', '›', 'œ', '\u{9d}',
        'ž', 'Ÿ',
    ];
    match b {
        0x80..=0x9F => HIGH[b as usize - 0x80],
        _ => b as char,
    }
}

/// The container of old Office files, and of new ones with a password: those
/// have a stream called `EncryptedPackage`.
fn compound(file: File, limits: &Limits) -> Reason {
    let name: Vec<u8> = "EncryptedPackage"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let mut bytes = Vec::new();
    match file.take(limits.file).read_to_end(&mut bytes) {
        Err(_) => Reason::Io,
        Ok(_) if bytes.windows(name.len()).any(|w| w == name) => Reason::Encrypted,
        Ok(_) => Reason::Unsupported,
    }
}

fn office(file: File, limits: &Limits, out: &mut Out) -> Result<(), Reason> {
    let mut zip = zip::ZipArchive::new(BufReader::new(file)).map_err(zip_reason)?;
    if zip.len() > limits.entries {
        return Err(Reason::TooBig);
    }
    let unpacked = Cell::new(limits.unpacked);
    let mut parts = 0;
    let mut problem = None;
    for i in 0..zip.len() {
        let name = match zip.name_for_index(i) {
            Some(Ok(n)) => n.to_ascii_lowercase(),
            _ => return Err(Reason::Corrupt),
        };
        // Every part and not only `document.xml`: Office itself also writes
        // `document2.xml`, and headers, notes, comments, diagrams have text.
        if !name.ends_with(".xml") || !["word/", "xl/", "ppt/"].iter().any(|d| name.starts_with(d))
        {
            continue;
        }
        parts += 1;
        let read = zip.by_index(i).map_err(zip_reason).and_then(|entry| {
            let element = Cell::new(0);
            part(
                Guarded {
                    inner: entry,
                    unpacked: &unpacked,
                    element: &element,
                    out_of: out.max,
                    deadline: out.deadline,
                },
                &element,
                out,
            )
        });
        match read {
            Ok(()) => {}
            // One damaged part does not hide the others.
            Err(r @ (Reason::Corrupt | Reason::Encrypted | Reason::Unsupported)) => {
                problem.get_or_insert(r);
            }
            Err(r) => return Err(r),
        }
        out.separate()?;
    }
    match problem {
        Some(r) => Err(r),
        None if parts == 0 => Err(Reason::Unsupported),
        None => Ok(()),
    }
}

fn zip_reason(e: ZipError) -> Reason {
    match e {
        ZipError::UnsupportedArchive(ZipError::PASSWORD_REQUIRED) => Reason::Encrypted,
        ZipError::UnsupportedArchive(_) => Reason::Unsupported,
        _ => Reason::Corrupt,
    }
}

/// Counts what comes out of the archive, whatever its header claims.
struct Guarded<'a, R> {
    inner: R,
    unpacked: &'a Cell<u64>,
    /// Bytes since the last XML event; the parser holds one event in memory.
    element: &'a Cell<usize>,
    out_of: usize,
    deadline: Instant,
}

impl<R: Read> Read for Guarded<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if Instant::now() > self.deadline {
            return Err(io::Error::other(Reason::Timeout));
        }
        let n = self.inner.read(buf)?;
        self.element.set(self.element.get() + n);
        match self.unpacked.get().checked_sub(n as u64) {
            Some(left) if self.element.get() <= self.out_of.max(1 << 20) => self.unpacked.set(left),
            _ => return Err(io::Error::other(Reason::TooBig)),
        }
        Ok(n)
    }
}

/// The text of one XML part. Goes by local names, which do not collide
/// between Word, Excel and PowerPoint where it matters.
fn part(entry: Guarded<impl Read>, element: &Cell<usize>, out: &mut Out) -> Result<(), Reason> {
    let mut xml = quick_xml::Reader::from_reader(BufReader::new(entry));
    let mut buf = Vec::new();
    let mut wanted = false;
    // A cell whose value is an index into the shared strings.
    let mut index = false;
    // The same text box again, for old versions.
    let mut fallback = 0usize;
    let mut value = String::new();
    loop {
        buf.clear();
        element.set(0);
        let event = match xml.read_event_into(&mut buf) {
            Ok(e) => e,
            Err(quick_xml::Error::Io(e)) => {
                return Err(e
                    .get_ref()
                    .and_then(|e| e.downcast_ref::<Reason>())
                    .copied()
                    .unwrap_or(Reason::Corrupt))
            }
            Err(_) => return Err(Reason::Corrupt),
        };
        match event {
            Event::Start(e) => match e.local_name().as_ref() {
                "t" | "delText" | "instrText" | "text" => wanted = fallback == 0,
                "v" => wanted = fallback == 0 && !index,
                "c" => index = matches!(e.try_get_attribute("t"), Ok(Some(a)) if a.value == "s"),
                "Fallback" => fallback += 1,
                _ => {}
            },
            Event::Empty(e) => match e.local_name().as_ref() {
                "noBreakHyphen" => out.push("-")?,
                "br" | "tab" | "cr" | "p" => out.separate()?,
                _ => {}
            },
            Event::Text(t) if wanted => value.push_str(&t.xml10_content()),
            Event::CData(t) if wanted => value.push_str(&t.xml10_content()),
            Event::GeneralRef(r) if wanted => match r.resolve_char_ref() {
                Ok(Some(c)) => value.push(c),
                _ => {
                    value.push_str(quick_xml::escape::resolve_predefined_entity(&r).unwrap_or(" "))
                }
            },
            Event::End(e) => match e.local_name().as_ref() {
                "t" | "delText" | "instrText" | "text" => {
                    wanted = false;
                    out.push(&std::mem::take(&mut value))?;
                }
                "v" => {
                    wanted = false;
                    out.push(&number(std::mem::take(&mut value)))?;
                    out.separate()?;
                }
                "p" | "si" | "c" | "tc" | "comment" => out.separate()?,
                "Fallback" => fallback = fallback.saturating_sub(1),
                _ => {}
            },
            Event::Eof => return Ok(()),
            _ => {}
        }
    }
}

/// Excel writes long numbers as `4.1111111111111103E+15`.
fn number(v: String) -> String {
    match v.parse::<f64>() {
        Ok(n) if v.contains(['e', 'E']) && n.abs() < 1e20 && n.fract() == 0.0 => format!("{n:.0}"),
        _ => v,
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::content::{Builtin, ContentRule, Matcher, Pattern};
    use std::io::Write;
    use zip::write::SimpleFileOptions;

    /// A file in the temp directory, gone with the value.
    pub(crate) struct Fixture(pub(crate) std::path::PathBuf);

    impl Fixture {
        pub(crate) fn new(bytes: &[u8]) -> Self {
            use std::sync::atomic::{AtomicU32, Ordering};
            static N: AtomicU32 = AtomicU32::new(0);
            let n = N.fetch_add(1, Ordering::Relaxed);
            let path =
                std::env::temp_dir().join(format!("deelpe-extract-{}-{n}", std::process::id()));
            std::fs::write(&path, bytes).unwrap();
            Fixture(path)
        }

        fn read(&self) -> Extracted {
            extract(&self.0, &Limits::default())
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    fn archive(parts: &[(&str, &str)]) -> Vec<u8> {
        let mut zip = zip::ZipWriter::new(io::Cursor::new(Vec::new()));
        for (name, xml) in parts {
            zip.start_file(*name, SimpleFileOptions::default()).unwrap();
            zip.write_all(xml.as_bytes()).unwrap();
        }
        zip.finish().unwrap().into_inner()
    }

    fn complete(bytes: &[u8]) -> String {
        let e = Fixture::new(bytes).read();
        assert_eq!(e.incomplete, None);
        e.text
    }

    fn hits(builtin: Builtin, text: &str) -> u32 {
        let rule = ContentRule {
            id: "r".into(),
            name: "r".into(),
            patterns: vec![Pattern::Builtin(builtin)],
            ..Default::default()
        };
        Matcher::compile(&[rule])
            .unwrap()
            .scan(text)
            .first()
            .map_or(0, |f| f.count)
    }

    #[test]
    fn plain_text_in_its_encodings() {
        assert_eq!(
            complete("Zürich 35202-1234567-1".as_bytes()),
            "Zürich 35202-1234567-1"
        );
        assert_eq!(complete(b"\xEF\xBB\xBFa"), "a");
        assert_eq!(complete(b"Z\xFCrich \x80 5"), "Zürich € 5");
        let units: Vec<u16> = "\u{feff}Zürich 😀".encode_utf16().collect();
        let le: Vec<u8> = units.iter().flat_map(|u| u.to_le_bytes()).collect();
        let be: Vec<u8> = units.iter().flat_map(|u| u.to_be_bytes()).collect();
        assert_eq!(complete(&le), "Zürich 😀");
        assert_eq!(complete(&be), "Zürich 😀");
        assert_eq!(complete(b""), "");
    }

    #[test]
    fn word() {
        let text = complete(&archive(&[
            ("[Content_Types].xml", "<Types/>"),
            (
                "word/document2.xml",
                // Word splits a number over runs as it likes.
                "<w:document><w:p><w:r><w:t>ID 35202-12</w:t></w:r><w:r><w:t>34567-1</w:t></w:r></w:p>\
                 <w:p><w:r><w:t>R&amp;D &#228;</w:t><w:tab/><w:t>x</w:t></w:r></w:p>\
                 <mc:Fallback><w:t>twice</w:t></mc:Fallback></w:document>",
            ),
            ("word/header1.xml", "<w:hdr><w:p><w:t>42101-7654321-3</w:t></w:p></w:hdr>"),
        ]));
        assert_eq!(text, "ID 35202-1234567-1\nR&D ä\nx\n42101-7654321-3\n");
        assert_eq!(hits(Builtin::Cnic, &text), 2);
    }

    #[test]
    fn excel() {
        let text = complete(&archive(&[
            (
                "xl/sharedStrings.xml",
                "<sst><si><t>35202-1234567-1</t></si><si><r><t>a</t></r><r><t>b</t></r></si></sst>",
            ),
            (
                "xl/worksheets/sheet1.xml",
                "<worksheet><row><c r=\"A1\" t=\"s\"><v>0</v></c><c><v>4222222222222</v></c>\
                 <c><v>5.105105105105100E+15</v></c><c t=\"inlineStr\"><is><t>in</t></is></c>\
                 <c><v>4111</v></c><c><v>1111</v></c></row></worksheet>",
            ),
        ]));
        assert_eq!(
            text,
            "35202-1234567-1\nab\n4222222222222\n5105105105105100\nin\n4111\n1111\n"
        );
        assert_eq!(
            hits(Builtin::Cnic, &text),
            2,
            "the 13-digit card has the shape of one too"
        );
        assert_eq!(hits(Builtin::CreditCard, &text), 2);
    }

    #[test]
    fn powerpoint() {
        let text = complete(&archive(&[(
            "ppt/slides/slide1.xml",
            "<p:sld><a:p><a:r><a:t>35202-1234567-1</a:t></a:r></a:p></p:sld>",
        )]));
        assert_eq!(hits(Builtin::Cnic, &text), 1);
    }

    #[test]
    fn a_zip_bomb_stops_at_the_limit() {
        let xml = format!("<w:p><w:t>first</w:t></w:p>{}", "<w:p/>".repeat(1 << 20));
        let bytes = archive(&[("word/document.xml", &xml)]);
        assert!(bytes.len() < 100_000);
        let f = Fixture::new(&bytes);
        let e = extract(
            &f.0,
            &Limits {
                unpacked: 1 << 20,
                ..Limits::default()
            },
        );
        assert_eq!(e.incomplete, Some(Reason::TooBig));
        assert_eq!(e.text, "first\n", "what came before still counts");
        // One endless element: the parser would hold it in memory whole.
        let f = Fixture::new(&archive(&[(
            "word/document.xml",
            &format!("<w:t>{}", "a".repeat(3 << 20)),
        )]));
        let e = extract(
            &f.0,
            &Limits {
                text: 1 << 20,
                ..Limits::default()
            },
        );
        assert_eq!(e.incomplete, Some(Reason::TooBig));
        let e = extract(
            &f.0,
            &Limits {
                entries: 0,
                ..Limits::default()
            },
        );
        assert_eq!(e.incomplete, Some(Reason::TooBig));
        let e = extract(
            &f.0,
            &Limits {
                file: 10,
                ..Limits::default()
            },
        );
        assert_eq!(e.incomplete, Some(Reason::TooBig));
        let e = extract(
            &f.0,
            &Limits {
                budget: Duration::ZERO,
                ..Limits::default()
            },
        );
        assert_eq!(e.incomplete, Some(Reason::Timeout));
    }

    #[test]
    fn long_text_is_cut_and_says_so() {
        for text in [
            "ä".repeat(100).into_bytes(),
            vec![b'a'; 100],
            b"\xFC".repeat(100),
        ] {
            let f = Fixture::new(&text);
            let e = extract(
                &f.0,
                &Limits {
                    text: 21,
                    ..Limits::default()
                },
            );
            assert_eq!(e.incomplete, Some(Reason::TooBig));
            assert!((20..=21).contains(&e.text.len()));
        }
    }

    #[test]
    fn the_inspector_remembers_hits_and_nothing_else() {
        let rule = |unscannable_matches| ContentRule {
            name: "IDs".into(),
            enabled: true,
            patterns: vec![Pattern::Builtin(Builtin::Cnic)],
            unscannable_matches,
            ..Default::default()
        };
        let count = |i: &Inspector, f: &Fixture| {
            i.file(&f.0, File::open(&f.0))
                .first()
                .map(|f| (f.count, f.unscannable))
        };
        let i = Inspector::new(&[rule(false)], Egress::Copy);
        let f = Fixture::new(b"35202-1234567-1");
        assert_eq!(count(&i, &f), Some((1, None)));
        assert_eq!(
            (count(&i, &f), i.hits.lock().unwrap().len()),
            (Some((1, None)), 1)
        );
        let clean = Fixture::new(b"nothing here");
        assert_eq!((count(&i, &clean), i.hits.lock().unwrap().len()), (None, 1));

        let gone = Path::new("/does/not/exist");
        assert!(i.file(gone, File::open(gone)).is_empty());
        let strict = Inspector::new(&[rule(true)], Egress::Copy);
        assert_eq!(
            strict.file(gone, File::open(gone))[0].unscannable,
            Some(Reason::Io)
        );
        assert_eq!(
            strict.text("", Some(Reason::TooBig))[0].unscannable,
            Some(Reason::TooBig)
        );
        assert!(Inspector::new(&[], Egress::Copy).is_empty());
    }

    #[test]
    fn what_cannot_be_read_says_why() {
        let reason = |bytes: &[u8]| Fixture::new(bytes).read().incomplete;
        let docx = archive(&[("word/document.xml", &"<w:p><w:t>abc</w:t></w:p>".repeat(50))]);
        assert_eq!(reason(&docx[..docx.len() / 2]), Some(Reason::Corrupt));
        assert_eq!(
            reason(&archive(&[("word/document.xml", "<w:p></w:t>")])),
            Some(Reason::Corrupt)
        );
        assert_eq!(
            reason(&archive(&[("photo.jpg", "x")])),
            Some(Reason::Unsupported)
        );
        let mut cfb = b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1".to_vec();
        assert_eq!(reason(&cfb), Some(Reason::Unsupported));
        cfb.extend("EncryptedPackage".encode_utf16().flat_map(u16::to_le_bytes));
        assert_eq!(reason(&cfb), Some(Reason::Encrypted));
        // A picture, whatever its name.
        assert_eq!(
            reason(b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR 4111111111111111"),
            Some(Reason::Unsupported)
        );
        assert_eq!(
            extract(Path::new("/does/not/exist"), &Limits::default()).incomplete,
            Some(Reason::Io)
        );
        assert_eq!(
            extract(&std::env::temp_dir(), &Limits::default()).incomplete,
            Some(Reason::Unsupported)
        );
    }
}
