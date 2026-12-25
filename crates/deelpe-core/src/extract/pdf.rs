//! PDF → text, on `lopdf`'s parser.
//!
//! `lopdf` has a text extraction of its own, but it ignores where text is
//! drawn: two table cells become one number, a number drawn glyph by glyph
//! falls apart, and forms are skipped. So the pages are walked here, with
//! positions and glyph widths. Not a layout engine: text comes in the order
//! it is drawn.

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::rc::Rc;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::Instant;

use lopdf::content::Content;
use lopdf::{Dictionary, Document, Encoding, Error, LoadOptions, Object, ObjectId};

use super::{Limits, Out, Reason};

/// Unpacked content of one page or form. Parsed it takes many times that.
const MAX_CONTENT: usize = 8 << 20;
const MAX_CMAP: usize = 4 << 20;
/// Codes have two bytes; what a font says about others is no width.
const MAX_CODE: usize = 0x1_0000;
/// Appended to a page. Where the parser meets something it does not know, it
/// stops without a word, and then this one does not come out at the end.
const LAST: &str = "DeelpeLast";
/// So many different glyphs without a character are text. Fewer are ligatures,
/// bullets and leader dots, which manuals set by troff and TeX are full of.
// ponytail: a font that is broken for its ten digits alone passes. Telling
// those apart takes the shapes, that is, text recognition.
const NAMELESS: usize = 12;
/// Fonts kept in memory at a time.
const MAX_FONTS: usize = 64;
/// Forms in forms. One that draws itself ends here.
const MAX_DEPTH: usize = 8;

enum Message {
    Text(String),
    End(Result<(), Reason>),
}

/// The parser gets a thread of its own: on a built file it may panic or take
/// forever, and neither may reach the agent. A thread that ran out of time
/// ends by itself soon after; until then the limits bound what it holds.
pub(super) fn read(bytes: Vec<u8>, limits: &Limits, out: &mut Out) -> Result<(), Reason> {
    let (tx, rx) = mpsc::sync_channel(4);
    let (deadline, unpacked) = (out.deadline, limits.unpacked as usize);
    std::thread::Builder::new()
        .name("pdf".into())
        .stack_size(8 << 20)
        .spawn(move || {
            let send = |text| tx.send(Message::Text(text)).map_err(|_| Reason::Timeout);
            let end = document(&bytes, unpacked, deadline, send);
            let _ = tx.send(Message::End(end));
        })
        .map_err(|_| Reason::Io)?;
    loop {
        match rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            Ok(Message::Text(text)) => {
                out.push(&text)?;
                out.separate()?;
            }
            Ok(Message::End(result)) => return result,
            Err(RecvTimeoutError::Timeout) => return Err(Reason::Timeout),
            // It panicked.
            Err(RecvTimeoutError::Disconnected) => return Err(Reason::Corrupt),
        }
    }
}

fn document(
    bytes: &[u8],
    unpacked: usize,
    deadline: Instant,
    send: impl Fn(String) -> Result<(), Reason>,
) -> Result<(), Reason> {
    // All object streams are unpacked on loading, each up to the limit.
    let streams = count(bytes, b"ObjStm").max(1);
    let options = LoadOptions {
        max_decompressed_size: Some(unpacked / streams),
        ..Default::default()
    };
    let doc = Document::load_mem_with_options(bytes, options).map_err(|e| reason(&e))?;
    // One that only restricts printing opens without a password.
    if doc.is_encrypted() {
        return Err(Reason::Encrypted);
    }
    let mut walk = Walk {
        doc: &doc,
        deadline,
        unpacked,
        fonts: HashMap::new(),
        text: String::new(),
        end: None,
        actual: Vec::new(),
        nameless: HashSet::new(),
        problem: None,
    };
    if doc.objects.values().any(is_attachment) {
        walk.problem = Some(Reason::Unsupported);
    }
    let (mut pages, mut blank) = (0, true);
    for page in doc.page_iter() {
        pages += 1;
        match walk.page(page) {
            Ok(()) => {}
            Err(r @ Reason::Timeout) => return Err(r),
            Err(r) => {
                walk.problem.get_or_insert(r);
            }
        }
        let text = std::mem::take(&mut walk.text);
        if !text.trim().is_empty() {
            blank = false;
            send(text)?;
        }
    }
    let tail = &bytes[bytes.len().saturating_sub(4096)..];
    match walk.problem {
        _ if pages == 0 || count(tail, b"%%EOF") == 0 => Err(Reason::Corrupt),
        Some(r) => Err(r),
        None if blank => Err(Reason::NoTextLayer),
        None => Ok(()),
    }
}

/// A file in the file. Readers list it next to the pages.
fn is_attachment(object: &Object) -> bool {
    let dict = match object {
        Object::Dictionary(d) => d,
        Object::Stream(s) => &s.dict,
        _ => return false,
    };
    dict.has(b"EF") || dict.has_type(b"EmbeddedFile")
}

fn count(bytes: &[u8], word: &[u8]) -> usize {
    bytes.windows(word.len()).filter(|w| *w == word).count()
}

fn reason(e: &Error) -> Reason {
    match e {
        Error::InvalidPassword | Error::Decryption(_) | Error::UnsupportedSecurityHandler(_) => {
            Reason::Encrypted
        }
        Error::Decompress(lopdf::DecompressError::MemoryLimitExceeded { .. }) => Reason::TooBig,
        _ => Reason::Corrupt,
    }
}

type Matrix = [f64; 6];
const IDENTITY: Matrix = [1.0, 0.0, 0.0, 1.0, 0.0, 0.0];

/// `a` first, then `b`.
fn multiply(a: &Matrix, b: &Matrix) -> Matrix {
    [
        a[0] * b[0] + a[1] * b[2],
        a[0] * b[1] + a[1] * b[3],
        a[2] * b[0] + a[3] * b[2],
        a[2] * b[1] + a[3] * b[3],
        a[4] * b[0] + a[5] * b[2] + b[4],
        a[4] * b[1] + a[5] * b[3] + b[5],
    ]
}

struct Font<'a> {
    encoding: Option<Encoding<'a>>,
    /// First code → last code and width, in thousandths of the font size.
    widths: BTreeMap<u32, (u32, f64)>,
    default: f64,
    two_bytes: bool,
    /// By code: looked at in [`Walk::nameless`].
    checked: RefCell<Vec<bool>>,
}

/// The part of the graphics state that places text.
#[derive(Clone)]
struct State<'a> {
    ctm: Matrix,
    font: Option<Rc<Font<'a>>>,
    size: f64,
    leading: f64,
    char_space: f64,
    word_space: f64,
    scale: f64,
}

struct Walk<'a> {
    doc: &'a Document,
    deadline: Instant,
    unpacked: usize,
    fonts: HashMap<ObjectId, Rc<Font<'a>>>,
    text: String,
    /// Where the last glyph ended, on the page.
    end: Option<(f64, f64)>,
    /// `/ActualText` of the marked spans around. Stands in for glyphs the font
    /// has no character for; LibreOffice writes digits like that.
    actual: Vec<Option<String>>,
    /// Different glyphs without a character.
    nameless: HashSet<usize>,
    /// Text that is there and could not be read.
    problem: Option<Reason>,
}

impl<'a> Walk<'a> {
    fn page(&mut self, id: ObjectId) -> Result<(), Reason> {
        let page = self.doc.get_dictionary(id).map_err(|e| reason(&e))?;
        let limit = MAX_CONTENT.min(self.unpacked);
        let content = self
            .doc
            .get_page_content_with_limit(id, limit)
            .map_err(|e| reason(&e))?;
        let resources = self.inherited(page, b"Resources");
        self.end = None;
        self.content(&content, resources, IDENTITY, 0)?;

        // Comments, stamps and what was typed into a form.
        let annotations = page
            .get_deref(b"Annots", self.doc)
            .and_then(Object::as_array);
        for annotation in annotations.into_iter().flatten() {
            let shown = self
                .dictionary(annotation)
                .and_then(|a| self.dictionary(a.get(b"AP").ok()?))
                .and_then(|ap| ap.get(b"N").ok());
            if let Some(form) = shown {
                self.end = None;
                self.form(form, resources, IDENTITY, 0)?;
            }
        }
        Ok(())
    }

    fn dictionary(&self, object: &'a Object) -> Option<&'a Dictionary> {
        self.doc.dereference(object).ok()?.1.as_dict().ok()
    }

    fn inherited(&self, page: &'a Dictionary, key: &[u8]) -> Option<&'a Dictionary> {
        let mut node = page;
        for _ in 0..32 {
            if let Ok(found) = node.get(key) {
                return self.dictionary(found);
            }
            node = self.dictionary(node.get(b"Parent").ok()?)?;
        }
        None
    }

    fn form(
        &mut self,
        object: &'a Object,
        outer: Option<&'a Dictionary>,
        ctm: Matrix,
        depth: usize,
    ) -> Result<(), Reason> {
        let Ok((_, Object::Stream(form))) = self.doc.dereference(object) else {
            return Ok(());
        };
        let image = form
            .dict
            .get_deref(b"Subtype", self.doc)
            .and_then(Object::as_name);
        if image.is_ok_and(|n| n != b"Form") || depth >= MAX_DEPTH {
            return Ok(());
        }
        let content = form
            .get_plain_content_with_limit(MAX_CONTENT.min(self.unpacked))
            .map_err(|e| reason(&e))?;
        let mut matrix = IDENTITY;
        if let Ok(m) = form
            .dict
            .get_deref(b"Matrix", self.doc)
            .and_then(Object::as_array)
        {
            for (to, from) in matrix.iter_mut().zip(m) {
                *to = number(from);
            }
        }
        let own = form
            .dict
            .get(b"Resources")
            .ok()
            .and_then(|r| self.dictionary(r));
        self.content(&content, own.or(outer), multiply(&matrix, &ctm), depth + 1)
    }

    fn content(
        &mut self,
        content: &[u8],
        resources: Option<&'a Dictionary>,
        ctm: Matrix,
        depth: usize,
    ) -> Result<(), Reason> {
        self.unpacked = self
            .unpacked
            .checked_sub(content.len())
            .ok_or(Reason::TooBig)?;
        let doc = self.doc;
        let named = |kind: &[u8], name: &[u8]| -> Option<&'a Object> {
            let of_kind = doc.dereference(resources?.get(kind).ok()?).ok()?.1;
            of_kind.as_dict().ok()?.get(name).ok()
        };
        let content = [content, b"\n", LAST.as_bytes()].concat();
        let mut complete = false;
        let mut s = State {
            ctm,
            font: None,
            size: 1.0,
            leading: 0.0,
            char_space: 0.0,
            word_space: 0.0,
            scale: 1.0,
        };
        let mut stack = Vec::new();
        self.actual.clear();
        let (mut line, mut at) = (IDENTITY, IDENTITY);
        // One at a time: all of them take a hundred times the page.
        for (i, op) in Content::decode_iter(&content).enumerate() {
            let op = op.map_err(|e| reason(&e))?;
            complete = op.operator == LAST;
            if i % 256 == 0 && Instant::now() > self.deadline {
                return Err(Reason::Timeout);
            }
            let n = |i: usize| op.operands.get(i).map_or(0.0, number);
            let matrix = || [n(0), n(1), n(2), n(3), n(4), n(5)];
            let name = op
                .operands
                .first()
                .and_then(|o| o.as_name().ok())
                .unwrap_or(b"");
            let mut next_line = |x: f64, y: f64| {
                line = multiply(&[1.0, 0.0, 0.0, 1.0, x, y], &line);
                line
            };
            match op.operator.as_str() {
                "q" if stack.len() < 256 => stack.push(s.clone()),
                "Q" => s = stack.pop().unwrap_or(s),
                "cm" => s.ctm = multiply(&matrix(), &s.ctm),
                "BT" => (line, at) = (IDENTITY, IDENTITY),
                "Tm" => (line, at) = (matrix(), matrix()),
                "Td" => at = next_line(n(0), n(1)),
                "TD" => {
                    s.leading = -n(1);
                    at = next_line(n(0), n(1));
                }
                "T*" => at = next_line(0.0, -s.leading),
                "TL" => s.leading = n(0),
                "Tc" => s.char_space = n(0),
                "Tw" => s.word_space = n(0),
                "Tz" => s.scale = n(0) / 100.0,
                "Tf" => {
                    s.font = named(b"Font", name).and_then(|f| self.font(f));
                    s.size = n(1);
                }
                "Tj" => self.show(&s, &mut at, op.operands.first()),
                "TJ" => {
                    for part in op
                        .operands
                        .first()
                        .and_then(|a| a.as_array().ok())
                        .into_iter()
                        .flatten()
                    {
                        match part {
                            Object::String(..) => self.show(&s, &mut at, Some(part)),
                            kern => advance(&mut at, -number(kern) / 1000.0 * s.size * s.scale),
                        }
                    }
                }
                "'" => {
                    at = next_line(0.0, -s.leading);
                    self.show(&s, &mut at, op.operands.first());
                }
                "\"" => {
                    (s.word_space, s.char_space) = (n(0), n(1));
                    at = next_line(0.0, -s.leading);
                    self.show(&s, &mut at, op.operands.get(2));
                }
                "BMC" => self.actual.push(None),
                "BDC" => {
                    let properties = op.operands.get(1).and_then(|o| o.as_dict().ok());
                    let text = properties.and_then(|p| p.get(b"ActualText").ok());
                    self.actual
                        .push(text.and_then(|t| lopdf::decode_text_string(t).ok()));
                }
                "EMC" => drop(self.actual.pop()),
                "Do" => {
                    if let Some(form) = named(b"XObject", name) {
                        self.form(form, resources, s.ctm, depth)?;
                    }
                }
                _ => {}
            }
        }
        if !complete {
            self.problem.get_or_insert(Reason::Corrupt);
        }
        Ok(())
    }

    /// Appends a string, with a space or a new line in front if the gap to
    /// the one before looks like it.
    fn show(&mut self, s: &State<'a>, at: &mut Matrix, string: Option<&Object>) {
        let Some(Object::String(bytes, _)) = string else {
            return;
        };
        let mut decoded = s
            .font
            .as_ref()
            .and_then(|f| f.encoding.as_ref()?.bytes_to_string(bytes).ok());
        if let Some(Some(actual)) = self.actual.last_mut() {
            if decoded.as_ref().is_none_or(|t| t.contains('\u{FFFD}')) {
                decoded = Some(std::mem::take(actual));
            }
        } else if decoded.is_some() {
            self.nameless(s, bytes);
        } else if !bytes.is_empty() {
            self.problem.get_or_insert(Reason::Unsupported);
        }
        let (Some(text), Some(font)) = (decoded, &s.font) else {
            return;
        };
        let start = multiply(at, &s.ctm);
        // Not `hypot`: built on Debian 12 it needs glibc 2.35, EL9 has 2.34.
        let length = (start[0] * start[0] + start[1] * start[1]).sqrt();
        let em = (length * s.size).abs();
        if let Some((x, y)) = self.end {
            let (dx, dy) = (start[4] - x, start[5] - y);
            let along = (dx * start[0] + dy * start[1]) / length / em;
            let across = (dx * start[1] - dy * start[0]) / length / em;
            // A gap wider than any space is the next cell of a table.
            if !(across.abs() < 0.5 && (-0.5..1.5).contains(&along)) {
                self.text.push('\n');
            } else if along > 0.17 && !self.text.ends_with(char::is_whitespace) {
                self.text.push(' ');
            }
        }
        self.text.extend(
            text.chars()
                .filter(|c| !c.is_control() || c.is_whitespace()),
        );
        advance(at, font.length(bytes, s));
        let end = multiply(at, &s.ctm);
        self.end = Some((end[4], end[5]));
    }

    /// Counts glyphs that are drawn and stand for no character, as far as the
    /// font says; `lopdf` leaves them out. A bullet or a leader dot is no
    /// reason to call a whole manual unreadable.
    fn nameless(&mut self, s: &State<'a>, bytes: &[u8]) {
        let Some(font) = &s.font else { return };
        let Some(encoding) = &font.encoding else {
            return;
        };
        let mut checked = font.checked.borrow_mut();
        for code in bytes.chunks(if font.two_bytes { 2 } else { 1 }) {
            let n = code.iter().fold(0, |n, &b| n << 8 | usize::from(b));
            if std::mem::replace(&mut checked[n], true) {
                continue;
            }
            let glyph = encoding.bytes_to_string(code).unwrap_or_default();
            if glyph.is_empty() || glyph.contains('\u{FFFD}') {
                self.nameless.insert(n);
                if self.nameless.len() >= NAMELESS {
                    self.problem.get_or_insert(Reason::Unsupported);
                }
            }
        }
    }

    fn font(&mut self, object: &'a Object) -> Option<Rc<Font<'a>>> {
        let id = object.as_reference().ok();
        if let Some(known) = id.and_then(|id| self.fonts.get(&id)) {
            return Some(known.clone());
        }
        let font = Rc::new(Font::new(self.dictionary(object)?, self.doc));
        if let Some(id) = id {
            if self.fonts.len() >= MAX_FONTS {
                self.fonts.clear();
            }
            self.fonts.insert(id, font.clone());
        }
        Some(font)
    }
}

fn advance(at: &mut Matrix, x: f64) {
    *at = multiply(&[1.0, 0.0, 0.0, 1.0, x, 0.0], at);
}

fn number(o: &Object) -> f64 {
    o.as_float().map_or(0.0, f64::from)
}

impl<'a> Font<'a> {
    fn new(font: &'a Dictionary, doc: &'a Document) -> Self {
        let array = |d: &'a Dictionary, key: &[u8]| {
            d.get_deref(key, doc)
                .and_then(Object::as_array)
                .map_or(&[][..], |a| &a[..])
        };
        let resolve = |o: &'a Object| doc.dereference(o).map_or(o, |(_, o)| o);
        let code = |o: &'a Object| number(resolve(o)) as u32;
        let is = |key: &[u8], value: &[u8]| {
            font.get_deref(key, doc)
                .and_then(Object::as_name)
                .is_ok_and(|n| n.starts_with(value))
        };
        let composite = is(b"Subtype", b"Type0");
        // `lopdf` would read them as Latin text.
        let glyph_numbers = composite && is(b"Encoding", b"Identity") && !font.has(b"ToUnicode");
        let mut widths = BTreeMap::new();
        let descendant = array(font, b"DescendantFonts")
            .first()
            .and_then(|d| resolve(d).as_dict().ok());
        let default = match descendant {
            Some(d) => {
                // `first [w w w]` or `first last w`.
                let mut rest = array(d, b"W");
                while let [first, second, more @ ..] = rest {
                    if widths.len() > MAX_CODE {
                        break;
                    }
                    let first = code(first);
                    if let Object::Array(list) = resolve(second) {
                        for (c, w) in (first..).zip(list).take(MAX_CODE) {
                            widths.insert(c, (c, number(resolve(w))));
                        }
                        rest = more;
                    } else if let [w, more @ ..] = more {
                        widths.insert(first, (code(second), number(resolve(w))));
                        rest = more;
                    } else {
                        break;
                    }
                }
                d.get_deref(b"DW", doc).map_or(1000.0, number)
            }
            None => {
                let first = font.get(b"FirstChar").map_or(0, code);
                for (c, w) in (first..).zip(array(font, b"Widths")).take(MAX_CODE) {
                    widths.insert(c, (c, number(resolve(w))));
                }
                // The standard fonts may come without widths. Close enough:
                // within one string it cancels out.
                if is(b"BaseFont", b"Courier") {
                    600.0
                } else {
                    500.0
                }
            }
        };
        Font {
            encoding: if glyph_numbers {
                None
            } else {
                font.get_font_encoding_with_limit(doc, MAX_CMAP).ok()
            },
            widths,
            default,
            two_bytes: composite,
            checked: RefCell::new(vec![false; MAX_CODE]),
        }
    }

    fn length(&self, bytes: &[u8], s: &State) -> f64 {
        let glyph = |code: u32| {
            let width = match self.widths.range(..=code).next_back() {
                Some((_, &(last, w))) if code <= last => w,
                _ => self.default,
            };
            let space = if code == 32 && !self.two_bytes {
                s.word_space
            } else {
                0.0
            };
            (width / 1000.0 * s.size + s.char_space + space) * s.scale
        };
        if self.two_bytes {
            bytes
                .chunks(2)
                .map(|c| glyph(c.iter().fold(0, |n, &b| n << 8 | u32::from(b))))
                .sum()
        } else {
            bytes.iter().map(|&b| glyph(b.into())).sum()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::Fixture;
    use super::super::{extract, Extracted};
    use super::*;
    use crate::content::{Builtin, ContentRule, Matcher, Pattern};
    use lopdf::{dictionary, Stream};
    use std::time::Duration;

    /// One page with Helvetica as F1 (no widths, as old writers do) and a
    /// form X1 around `form`.
    fn pdf(content: &str, form: &str) -> Vec<u8> {
        let mut doc = Document::with_version("1.5");
        let font = doc.add_object(dictionary! {
            "Type" => "Font", "Subtype" => "Type1", "BaseFont" => "Helvetica",
            "Encoding" => "WinAnsiEncoding",
        });
        let x1 = doc.new_object_id();
        let resources = doc.add_object(dictionary! {
            "Font" => dictionary! {
                "F1" => font,
                // Glyph numbers without a map to characters.
                "F2" => dictionary! {
                    "Type" => "Font", "Subtype" => "Type0", "Encoding" => "Identity-H",
                },
            },
            "XObject" => dictionary! { "X1" => x1 },
        });
        let dict =
            dictionary! { "Type" => "XObject", "Subtype" => "Form", "Resources" => resources };
        doc.objects
            .insert(x1, Stream::new(dict, form.into()).into());
        let content = doc.add_object(Stream::new(dictionary! {}, content.into()));
        let pages = doc.new_object_id();
        let page = doc.add_object(dictionary! {
            "Type" => "Page", "Parent" => pages, "Contents" => content,
        });
        // Resources are inherited from the parent.
        let tree = dictionary! {
            "Type" => "Pages", "Kids" => vec![page.into()], "Count" => 1, "Resources" => resources,
        };
        doc.objects.insert(pages, tree.into());
        let catalog = doc.add_object(dictionary! { "Type" => "Catalog", "Pages" => pages });
        doc.trailer.set("Root", catalog);
        let mut bytes = Vec::new();
        doc.compress();
        doc.save_to(&mut bytes).unwrap();
        bytes
    }

    fn read(bytes: &[u8]) -> Extracted {
        extract(&Fixture::new(bytes).0, &Limits::default())
    }

    fn text(content: &str) -> String {
        let e = read(&pdf(content, ""));
        assert_eq!(e.incomplete, None);
        e.text
    }

    #[test]
    fn a_card_number_is_found() {
        let e = read(&pdf(
            "BT /F1 12 Tf 50 700 Td (Card 4111 1111 1111 1111) Tj ET",
            "",
        ));
        let rule = ContentRule {
            id: "r".into(),
            name: "r".into(),
            patterns: vec![Pattern::Builtin(Builtin::CreditCard)],
            ..Default::default()
        };
        assert_eq!(Matcher::compile(&[rule]).unwrap().scan(&e.text)[0].count, 1);
    }

    #[test]
    fn position_decides_what_belongs_together() {
        // Two cells, two lines, a word gap by kerning, one number in pieces.
        assert_eq!(
            text("BT /F1 10 Tf (4111) Tj 200 0 Td (1111) Tj ET"),
            "4111\n1111\n"
        );
        assert_eq!(
            text("BT /F1 10 Tf 12 TL (4111) Tj T* (1111) Tj ET"),
            "4111\n1111\n"
        );
        assert_eq!(
            text("BT /F1 10 Tf [(Projekt) -300 (Falke)] TJ ET"),
            "Projekt Falke\n"
        );
        assert_eq!(
            text("BT /F1 10 Tf [(41) 20 (11)] TJ (11) Tj 35 0 Td (22) Tj ET"),
            "411111 22\n"
        );
        // Font size 1, scaled by the matrix; rotated by 90 degrees.
        assert_eq!(
            text("BT /F1 1 Tf 0 10 -10 0 90 90 Tm (41) Tj (11) Tj ET"),
            "4111\n"
        );
    }

    #[test]
    fn text_in_forms_and_behind_actual_text() {
        let e = read(&pdf(
            "q 1 0 0 1 9 9 cm /X1 Do Q",
            "BT /F1 9 Tf (inside) Tj ET /X1 Do",
        ));
        assert!(e.text.starts_with("inside\n"), "{e:?}");
        assert!(
            e.text.matches("inside").count() <= MAX_DEPTH,
            "draws itself, and ends"
        );
        assert_eq!(e.incomplete, None);
        let glyphs = "BT /F2 9 Tf /Span <</ActualText (42)>> BDC <0001> Tj <0002> Tj EMC ET";
        assert_eq!(text(glyphs), "42\n");
    }

    #[test]
    fn what_cannot_be_read_says_why() {
        let good = pdf("BT /F1 12 Tf (abc) Tj ET", "");
        assert_eq!(
            read(&good[..good.len() / 2]).incomplete,
            Some(Reason::Corrupt)
        );
        assert_eq!(read(b"%PDF-1.7\n").incomplete, Some(Reason::Corrupt));
        assert_eq!(
            read(&pdf("0 0 9 9 re f", "")).incomplete,
            Some(Reason::NoTextLayer)
        );
        // A font that is not there: text we know we cannot read.
        assert_eq!(
            read(&pdf("BT /F9 12 Tf (abc) Tj ET", "")).incomplete,
            Some(Reason::Unsupported)
        );
        // One byte in front changes nothing, a text about PDF is a text.
        assert_eq!(read(&[b"\n", &good[..]].concat()).text, "abc\n");
        assert_eq!(
            read(b"It starts with %PDF-1.7").text,
            "It starts with %PDF-1.7"
        );

        let bomb = pdf(&" ".repeat(MAX_CONTENT + 1), "");
        assert!(bomb.len() < 100_000);
        assert_eq!(read(&bomb).incomplete, Some(Reason::TooBig));
        let limits = Limits {
            budget: Duration::ZERO,
            ..Limits::default()
        };
        let late = extract(&Fixture::new(&good).0, &limits);
        assert_eq!(late.incomplete, Some(Reason::Timeout));
    }

    /// Each of these used to come back as read completely.
    #[test]
    fn text_that_was_passed_over_is_said_to_be_missing() {
        // The parser stops at what it does not know, without a word.
        let e = read(&pdf(
            "BT /F1 12 Tf (abc) Tj ET ) BT /F1 12 Tf (4111 1111 1111 1111) Tj ET",
            "",
        ));
        assert_eq!((&*e.text, e.incomplete), ("abc\n", Some(Reason::Corrupt)));

        // Glyphs without a character: a few are bullets, more are text.
        let cmap = "/CIDInit /ProcSet findresource begin 12 dict begin begincmap \
            1 begincodespacerange <00> <FF> endcodespacerange \
            1 beginbfchar <41> <0041> endbfchar endcmap end end";
        let glyphs = |string: &str| {
            let content = format!("BT /F1 9 Tf {string} Tj ET");
            let mut doc = Document::load_mem(&pdf(&content, "")).unwrap();
            let map = doc.add_object(Stream::new(dictionary! {}, cmap.into()));
            for o in doc.objects.values_mut() {
                if let Ok(font) = o.as_dict_mut() {
                    if font.has(b"BaseFont") {
                        font.set("ToUnicode", map);
                        font.remove(b"Encoding");
                    }
                }
            }
            let mut bytes = Vec::new();
            doc.save_to(&mut bytes).unwrap();
            read(&bytes)
        };
        assert_eq!(glyphs("<41>").incomplete, None);
        assert_eq!(glyphs("<8E8E8E8E8E8E8E41>").incomplete, None);
        assert_eq!(
            glyphs("<418182838485868788898A8B8C8D8E>").incomplete,
            Some(Reason::Unsupported)
        );

        let mut doc = Document::load_mem(&pdf("BT /F1 12 Tf (abc) Tj ET", "")).unwrap();
        let file = doc.add_object(Stream::new(
            dictionary! { "Type" => "EmbeddedFile" },
            b"4111 1111 1111 1111".to_vec(),
        ));
        doc.add_object(dictionary! { "Type" => "Filespec", "EF" => dictionary! { "F" => file } });
        let mut bytes = Vec::new();
        doc.save_to(&mut bytes).unwrap();
        assert_eq!(read(&bytes).incomplete, Some(Reason::Unsupported));
    }

    #[test]
    fn encrypted() {
        use lopdf::encryption::{EncryptionState, EncryptionVersion, Permissions};
        let with = |user: &str| {
            let mut doc = Document::load_mem(&pdf("BT /F1 12 Tf (abc) Tj ET", "")).unwrap();
            let id = Object::string_literal(vec![7u8; 16]);
            doc.trailer.set("ID", vec![id.clone(), id]);
            let version = EncryptionVersion::V2 {
                document: &doc,
                owner_password: "owner",
                user_password: user,
                key_length: 128,
                permissions: Permissions::empty(),
            };
            let state = EncryptionState::try_from(version).unwrap();
            doc.encrypt(&state).unwrap();
            let mut bytes = Vec::new();
            doc.save_to(&mut bytes).unwrap();
            read(&bytes)
        };
        assert_eq!(with("secret").incomplete, Some(Reason::Encrypted));
        // Only the owner has a password: it opens for everybody.
        assert_eq!(
            with(""),
            Extracted {
                text: "abc\n".into(),
                incomplete: None
            }
        );
    }
}
