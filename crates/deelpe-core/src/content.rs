//! Content rules: does this text match, and how often.
//!
//! Lives here because both sides need it and have to behave alike: the
//! server for the rule test in the dashboard, the agents at the egress
//! points. Pure, no I/O. The text itself never leaves this module: a
//! finding carries a count and masked samples.

use std::borrow::Cow;
use std::ops::Range;

use anyhow::{anyhow, bail, Result};
use regex::{Regex, RegexBuilder, RegexSet, RegexSetBuilder};
use serde::{Deserialize, Serialize};
use unicode_normalization::{is_nfkc_quick, IsNormalized, UnicodeNormalization};

/// Compiled size of one pattern. An operator's `(\w{500}){500}` has to fail
/// here and not eat the agent's memory.
const PATTERN_LIMIT: usize = 2 << 20;
/// Compiled size of all patterns together.
const TOTAL_LIMIT: usize = 32 << 20;
const MAX_SAMPLES: usize = 3;
/// Characters of a masked sample; a regex can match a whole document.
const MAX_SAMPLE_CHARS: usize = 40;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Pattern {
    Keyword {
        text: String,
        #[serde(default)]
        whole_word: bool,
        #[serde(default)]
        case_sensitive: bool,
    },
    Regex {
        expr: String,
    },
    Builtin(Builtin),
}

/// A shape plus a check; a candidate that fails the check is no match.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Builtin {
    /// 13–19 digits starting with 2–6, Luhn.
    CreditCard,
    /// ISO 13616, mod 97.
    Iban,
    /// Pakistani identity card. Has no check digit.
    Cnic,
    Email,
    /// Swiss social security number, EAN-13 check digit.
    SwissAhv,
}

/// What the matcher needs of a content rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContentRuleSpec {
    pub id: String,
    pub name: String,
    pub patterns: Vec<Pattern>,
    /// The rule hits from this many matches on, over all its patterns.
    /// 0 counts as 1.
    pub min_matches: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub rule_id: String,
    pub count: u32,
    /// Masked and distinct, at most three.
    pub samples: Vec<String>,
}

/// All content rules, compiled. Build once per configuration, not per text.
#[derive(Debug)]
pub struct Matcher {
    rules: Vec<(String, u32)>,
    /// Which patterns occur at all, in one pass over the text. Only those
    /// get a pass of their own for counting.
    set: RegexSet,
    /// Same order as in `set`.
    patterns: Vec<Compiled>,
}

#[derive(Debug)]
struct Compiled {
    /// Index into `Matcher::rules`.
    rule: usize,
    re: Regex,
    check: Check,
}

#[derive(Debug, Clone, Copy)]
enum Check {
    None,
    WholeWord,
    Builtin(Builtin),
}

impl Matcher {
    pub fn compile(rules: &[ContentRuleSpec]) -> Result<Matcher> {
        let mut exprs = Vec::new();
        let mut patterns = Vec::new();
        for (i, rule) in rules.iter().enumerate() {
            let named = |e: &dyn std::fmt::Display| anyhow!("content rule \"{}\": {e}", rule.name);
            if rule.patterns.is_empty() {
                return Err(named(&"has no patterns"));
            }
            for pattern in &rule.patterns {
                let (expr, check) = pattern.expr().map_err(|e| named(&e))?;
                let re = RegexBuilder::new(&expr)
                    .size_limit(PATTERN_LIMIT)
                    .build()
                    .map_err(|e| named(&e))?;
                // `a*` is found between any two characters.
                if re.is_match("") {
                    return Err(named(&format!("\"{expr}\" matches empty text")));
                }
                exprs.push(expr);
                patterns.push(Compiled { rule: i, re, check });
            }
        }
        let set = RegexSetBuilder::new(&exprs)
            .size_limit(TOTAL_LIMIT)
            .build()
            .map_err(|e| anyhow!("content rules taken together: {e}"))?;
        Ok(Matcher {
            rules: rules
                .iter()
                .map(|r| (r.id.clone(), r.min_matches.max(1)))
                .collect(),
            set,
            patterns,
        })
    }

    /// The rules that hit, in the order they were compiled.
    // ponytail: no time limit in here. An operator's regex can be slow
    // (`.*x|y` on a long line); the caller has the budget.
    pub fn scan(&self, text: &str) -> Vec<Finding> {
        let text = normalize(text);
        let mut findings: Vec<Finding> = self
            .rules
            .iter()
            .map(|(id, _)| Finding {
                rule_id: id.clone(),
                count: 0,
                samples: Vec::new(),
            })
            .collect();
        for i in self.set.matches(&text) {
            let pattern = &self.patterns[i];
            let finding = &mut findings[pattern.rule];
            pattern.each_match(&text, |hit| {
                finding.count = finding.count.saturating_add(1);
                if finding.samples.len() < MAX_SAMPLES {
                    let sample = pattern.mask(hit);
                    if !finding.samples.contains(&sample) {
                        finding.samples.push(sample);
                    }
                }
            });
        }
        let mut min = self.rules.iter().map(|(_, min)| *min);
        findings.retain(|f| min.next().is_some_and(|min| f.count >= min));
        findings
    }
}

/// NFKC, so full-width digits, ligatures and no-break spaces do not slip past.
fn normalize(text: &str) -> Cow<'_, str> {
    if text.is_ascii() || is_nfkc_quick(text.chars()) == IsNormalized::Yes {
        Cow::Borrowed(text)
    } else {
        Cow::Owned(text.nfkc().collect())
    }
}

impl Pattern {
    fn expr(&self) -> Result<(String, Check)> {
        Ok(match self {
            Pattern::Keyword {
                text,
                whole_word,
                case_sensitive,
            } => {
                // Extracted text breaks lines anywhere: any white space in
                // the keyword stands for any white space in the text.
                let words: Vec<String> = normalize(text)
                    .split_whitespace()
                    .map(regex::escape)
                    .collect();
                if words.is_empty() {
                    bail!("empty keyword");
                }
                let flag = if *case_sensitive { "" } else { "(?i)" };
                // Not `\b`: on non-ASCII text that costs the fast engine,
                // for every pattern in the set.
                let check = if *whole_word {
                    Check::WholeWord
                } else {
                    Check::None
                };
                (format!("{flag}{}", words.join(r"\s+")), check)
            }
            Pattern::Regex { expr } => (ascii_boundaries(expr)?, Check::None),
            Pattern::Builtin(b) => (b.expr(), Check::Builtin(*b)),
        })
    }
}

/// A Unicode `\b` drops the whole set to the slowest engine as soon as the
/// text has one umlaut: a minute instead of 0.3 s for 10 MB. The ASCII one
/// does not; the price is that it sees a word end in front of an `ä`.
fn ascii_boundaries(expr: &str) -> Result<String> {
    let mut out = String::with_capacity(expr.len());
    let mut rest = expr.chars().peekable();
    while let Some(c) = rest.next() {
        out.push(c);
        if c != '\\' {
            continue;
        }
        match rest.next() {
            Some('B' | '<' | '>') => bail!("\\B, \\< and \\> are not supported, use \\b"),
            Some('b') if rest.peek() == Some(&'{') => bail!("\\b{{…}} is not supported, use \\b"),
            Some('b') => {
                out.pop();
                out.push_str(r"(?-u:\b)");
            }
            Some(escaped) => out.push(escaped),
            None => {}
        }
    }
    Ok(out)
}

/// Word turns `-` into a no-break hyphen, NFKC turns that into U+2010.
fn is_dash(c: char) -> bool {
    c == '-' || ('\u{2010}'..='\u{2015}').contains(&c)
}

fn is_separator(c: char) -> bool {
    c == ' ' || is_dash(c)
}

impl Builtin {
    fn expr(self) -> String {
        const DASH: &str = r"[-\x{2010}-\x{2015}]";
        const SEP: &str = r"[ \-\x{2010}-\x{2015}]";
        match self {
            // In one piece or in the groups printed on cards. Any other
            // grouping would make candidates out of every table of numbers.
            Builtin::CreditCard => format!(
                "[0-9]{{13,19}}\
                 |[0-9]{{4}}(?:{SEP}[0-9]{{4}}){{3}}(?:{SEP}[0-9]{{3}})?\
                 |[0-9]{{4}}{SEP}[0-9]{{6}}{SEP}[0-9]{{4,5}}\
                 |[0-9]{{4}}(?:{SEP}[0-9]{{4}}){{2}}{SEP}[0-9]"
            ),
            Builtin::Iban => format!(
                "(?i)[A-Z]{{2}}[0-9]{{2}}(?:{SEP}?[A-Z0-9]{{4}}){{2,7}}(?:{SEP}?[A-Z0-9]{{1,3}})?"
            ),
            Builtin::Cnic => format!("[0-9]{{5}}{DASH}?[0-9]{{7}}{DASH}?[0-9]"),
            Builtin::Email => r"[\w.%+-]+@(?:[\w-]+\.)+\pL{2,}".into(),
            Builtin::SwissAhv => "756[. ]?[0-9]{4}[. ]?[0-9]{4}[. ]?[0-9]{2}".into(),
        }
    }

    fn valid(self, s: &str) -> bool {
        match self {
            Builtin::CreditCard => {
                let d = digits(s);
                // 2–6 is where payment cards start. Without that, one in ten
                // millisecond timestamps (1…) and barcodes (7…, 0…) is a card.
                (13..=19).contains(&d.len()) && (2..=6).contains(&d[0]) && luhn(&d)
            }
            Builtin::Iban => iban(s),
            Builtin::SwissAhv => ean13(&digits(s)),
            Builtin::Cnic | Builtin::Email => true,
        }
    }
}

impl Compiled {
    fn each_match(&self, text: &str, mut found: impl FnMut(&str)) {
        let mut at = 0;
        while let Some(m) = self.re.find_at(text, at) {
            at = match self.accept(text, m.range()) {
                Some(hit) => {
                    let end = hit.end;
                    found(&text[hit]);
                    end
                }
                // Not past the candidate: in "1234 4111 1111 1111 1111" the
                // card starts inside the first one.
                None => match text[m.start()..].chars().next() {
                    Some(c) => m.start() + c.len_utf8(),
                    None => return,
                },
            };
        }
    }

    /// The part of a candidate that is a match, if any. Never empty.
    fn accept(&self, text: &str, mut r: Range<usize>) -> Option<Range<usize>> {
        let ok = |r: &Range<usize>| match self.check {
            Check::None => !r.is_empty(),
            Check::WholeWord => stands_alone(text, r),
            Check::Builtin(Builtin::Email) => true,
            Check::Builtin(b) => {
                stands_alone(text, r) && !in_decimal(text, r) && b.valid(&text[r.clone()])
            }
        };
        loop {
            if ok(&r) {
                return Some(r);
            }
            // The candidate may have swallowed what follows the number:
            // "4111 1111 1111 1111 123", "BE68 5390 0754 7034 BIC".
            if !matches!(
                self.check,
                Check::Builtin(Builtin::CreditCard | Builtin::Iban)
            ) {
                return None;
            }
            r.end = r.start + text[r.clone()].rfind(is_separator)?;
        }
    }

    /// Enough to recognise the place in the document, never the value.
    fn mask(&self, hit: &str) -> String {
        if let Check::Builtin(b) = self.check {
            if b != Builtin::Email {
                // First four and last four, separators stay readable.
                let total = hit.chars().filter(|c| c.is_alphanumeric()).count();
                let mut seen = 0;
                return hit
                    .chars()
                    .map(|c| {
                        if !c.is_alphanumeric() {
                            return c;
                        }
                        seen += 1;
                        if seen <= 4 || seen + 4 > total {
                            c
                        } else {
                            '*'
                        }
                    })
                    .collect();
            }
        }
        // First four, of short ones at most half.
        let total = hit.chars().take(MAX_SAMPLE_CHARS).count();
        let keep = 4.min(total / 2);
        hit.chars()
            .take(keep)
            .chain(std::iter::repeat_n('*', total - keep))
            .collect()
    }
}

/// No letter or digit right before or after: not a piece of a longer word,
/// number or hash.
fn stands_alone(text: &str, r: &Range<usize>) -> bool {
    let joined = |c: Option<char>| c.is_some_and(char::is_alphanumeric);
    !joined(text[..r.start].chars().next_back()) && !joined(text[r.end..].chars().next())
}

/// One side of a decimal point: 0.4111111111111111.
fn in_decimal(text: &str, r: &Range<usize>) -> bool {
    let point =
        |a: Option<char>, b: Option<char>| a == Some('.') && b.is_some_and(|c| c.is_ascii_digit());
    let mut before = text[..r.start].chars().rev();
    let mut after = text[r.end..].chars();
    point(before.next(), before.next()) || point(after.next(), after.next())
}

fn digits(s: &str) -> Vec<u32> {
    s.chars().filter_map(|c| c.to_digit(10)).collect()
}

fn luhn(d: &[u32]) -> bool {
    let sum: u32 = d
        .iter()
        .rev()
        .enumerate()
        .map(|(i, &n)| match i % 2 {
            0 => n,
            _ if n > 4 => 2 * n - 9,
            _ => 2 * n,
        })
        .sum();
    sum.is_multiple_of(10)
}

fn ean13(d: &[u32]) -> bool {
    let sum: u32 = d
        .iter()
        .enumerate()
        .map(|(i, &n)| if i % 2 == 0 { n } else { 3 * n })
        .sum();
    d.len() == 13 && sum.is_multiple_of(10)
}

fn iban(s: &str) -> bool {
    let v: Vec<u32> = s.chars().filter_map(|c| c.to_digit(36)).collect();
    if !(15..=34).contains(&v.len()) {
        return false;
    }
    let rest = v[4..]
        .iter()
        .chain(&v[..4])
        .fold(0, |rest, &n| (rest * if n > 9 { 100 } else { 10 } + n) % 97);
    rest == 1
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(patterns: Vec<Pattern>) -> ContentRuleSpec {
        ContentRuleSpec {
            id: "r7".into(),
            name: "Customer IDs".into(),
            patterns,
            min_matches: 1,
        }
    }

    fn keyword(text: &str, whole_word: bool, case_sensitive: bool) -> Pattern {
        Pattern::Keyword {
            text: text.into(),
            whole_word,
            case_sensitive,
        }
    }

    fn regex(expr: &str) -> Pattern {
        Pattern::Regex { expr: expr.into() }
    }

    fn scan(pattern: Pattern, text: &str) -> (u32, Vec<String>) {
        let mut f = Matcher::compile(&[rule(vec![pattern])]).unwrap().scan(text);
        assert!(f.len() <= 1);
        f.pop().map_or((0, vec![]), |f| (f.count, f.samples))
    }

    fn count(b: Builtin, text: &str) -> u32 {
        scan(Pattern::Builtin(b), text).0
    }

    #[test]
    fn credit_cards() {
        let n = |text| count(Builtin::CreditCard, text);
        for valid in [
            "4111111111111111",
            "4111 1111 1111 1111",
            "4111-1111-1111-1111",
            "4111\u{2011}1111\u{2011}1111\u{2011}1111",
            "4111\u{a0}1111\u{a0}1111\u{a0}1111",
            "3782 822463 10005",
            "4222222222222",
            "Card:5555555555554444.",
            "a,4111111111111111,b",
            // Full-width digits.
            "４１１１１１１１１１１１１１１１",
        ] {
            assert_eq!(n(valid), 1, "{valid}");
        }
        for invalid in [
            // Luhn off by one digit.
            "4111111111111112",
            "4111 1111 1111 1112",
            // Too long, part of a hash, a decimal number.
            "41111111111111111111",
            "a4111111111111111f",
            "0.4111111111111111",
            // Passes Luhn, but no card starts like that.
            "0000 0000 0000 0000",
            "",
        ] {
            assert_eq!(n(invalid), 0, "{invalid}");
        }
    }

    #[test]
    fn a_number_is_found_between_other_numbers() {
        let n = |text| count(Builtin::CreditCard, text);
        assert_eq!(n("2 4111 1111 1111 1111"), 1);
        assert_eq!(n("1234 4111 1111 1111 1111"), 1);
        assert_eq!(n("4111 1111 1111 1111 123"), 1);
        assert_eq!(n("4111 1111 1111 1111 1226"), 1);
        assert_eq!(n("4111 1111 1111 1111 5555 5555 5555 4444"), 2);
        assert_eq!(
            count(Builtin::Iban, "AB12 3456 CH93 0076 2011 6238 5295 7"),
            1
        );
        assert_eq!(count(Builtin::Iban, "BE68 5390 0754 7034 BIC GEBABEBB"), 1);
    }

    #[test]
    fn ibans() {
        let n = |text| count(Builtin::Iban, text);
        assert_eq!(n("CH93 0076 2011 6238 5295 7"), 1);
        assert_eq!(n("CH9300762011623852957"), 1);
        assert_eq!(n("DE89 3704 0044 0532 0130 00"), 1);
        assert_eq!(n("de89370400440532013000"), 1);
        assert_eq!(n("CH94 0076 2011 6238 5295 7"), 0);
        assert_eq!(n("DE89 3704 0044 0532 0130 01"), 0);
    }

    #[test]
    fn cnic_with_and_without_dashes() {
        let n = |text| count(Builtin::Cnic, text);
        assert_eq!(n("35202-1234567-1"), 1);
        assert_eq!(n("3520212345671"), 1);
        assert_eq!(n("35202-1234567-1, 42101-7654321-3"), 2);
        assert_eq!(n("35202-123456-1"), 0);
        assert_eq!(n("35202123456712"), 0);
    }

    #[test]
    fn email_and_ahv() {
        assert_eq!(
            count(
                Builtin::Email,
                "Mail an max.muster@example.ch, info@müller.ch."
            ),
            2
        );
        assert_eq!(count(Builtin::Email, "@example max@localhost"), 0);
        assert_eq!(
            count(Builtin::SwissAhv, "756.9217.0769.85 / 7569217076985"),
            2
        );
        assert_eq!(count(Builtin::SwissAhv, "756.9217.0769.84"), 0);
    }

    #[test]
    fn keywords() {
        let n = |whole, case, text| scan(keyword("Geheim", whole, case), text).0;
        assert_eq!(n(false, false, "streng GEHEIM, Geheimnis"), 2);
        assert_eq!(n(true, false, "streng GEHEIM, Geheimnis"), 1);
        assert_eq!(n(true, false, "Ungeheim geheimä"), 0);
        assert_eq!(n(true, false, "geheim_2026.docx"), 1);
        assert_eq!(n(false, true, "GEHEIM Geheim"), 1);
        // Broken over a line, a ligature, a decomposed umlaut, no regex.
        assert_eq!(
            scan(keyword("Projekt Adler", false, false), "projekt\r\n  adler").0,
            1
        );
        assert_eq!(scan(keyword("Office", false, false), "O\u{fb03}ce").0, 1);
        assert_eq!(scan(keyword("Zürich", false, false), "Zu\u{308}rich").0, 1);
        assert_eq!(scan(keyword("C++", true, false), "in C++, ccc").0, 1);
    }

    #[test]
    fn a_rule_hits_from_min_matches_on() {
        let mut r = rule(vec![keyword("a1", false, false), regex("b[0-9]")]);
        r.min_matches = 3;
        let other = ContentRuleSpec {
            id: "r8".into(),
            ..rule(vec![keyword("a1", false, false)])
        };
        let m = Matcher::compile(&[r, other]).unwrap();
        let ids = |text| {
            m.scan(text)
                .iter()
                .map(|f| (f.rule_id.clone(), f.count))
                .collect::<Vec<_>>()
        };
        assert_eq!(ids("a1 b2"), [("r8".to_string(), 1)]);
        assert_eq!(
            ids("a1 b2 b3"),
            [("r7".to_string(), 3), ("r8".to_string(), 1)]
        );
        assert_eq!(ids("nothing"), []);
        assert!(Matcher::compile(&[]).unwrap().scan("a1").is_empty());
    }

    #[test]
    fn samples_never_show_the_value() {
        let masked = |p, text| scan(p, text).1;
        let builtin = |b, text| masked(Pattern::Builtin(b), text);
        assert_eq!(
            builtin(Builtin::CreditCard, "4111 1111 1111 1111"),
            ["4111 **** **** 1111"]
        );
        assert_eq!(
            builtin(Builtin::SwissAhv, "756.9217.0769.85"),
            ["756.9***.**69.85"]
        );
        assert_eq!(
            builtin(Builtin::Email, "max@example.ch"),
            ["max@**********"]
        );
        assert_eq!(
            masked(keyword("Projekt X", false, false), "Projekt X"),
            ["Proj*****"]
        );
        assert_eq!(masked(regex("[a-z]+"), "abcd abc a"), ["ab**", "a**", "*"]);
        assert_eq!(
            masked(regex("(?s).+"), &"x".repeat(9999))[0].len(),
            MAX_SAMPLE_CHARS
        );
        // Distinct ones, at most three.
        assert_eq!(
            scan(regex("[a-z]{2}"), "ab ab cd ef gh"),
            (5, vec!["a*".into(), "c*".into(), "e*".into()])
        );
    }

    #[test]
    fn word_boundaries_in_a_regex() {
        assert_eq!(scan(regex(r"\bKD-\d+\b"), "für KD-12, XKD-13, KD-14x").0, 1);
        // An escaped backslash before a `b` is no boundary.
        assert_eq!(scan(regex(r"C:\\b"), r"C:\b").0, 1);
        for slow in [r"\Bx", r"\b{start}x", r"\<x"] {
            let e = Matcher::compile(&[rule(vec![regex(slow)])])
                .unwrap_err()
                .to_string();
            assert!(e.contains("Customer IDs") && e.contains(r"use \b"), "{e}");
        }
    }

    #[test]
    fn a_bad_pattern_names_its_rule() {
        for bad in [
            regex("(unclosed"),
            regex(r"(\w{500}){500}"),
            regex("a*"),
            keyword(" ", false, false),
        ] {
            let e = Matcher::compile(&[rule(vec![bad.clone()])])
                .unwrap_err()
                .to_string();
            assert!(e.contains("Customer IDs"), "{bad:?}: {e}");
        }
        assert!(Matcher::compile(&[rule(vec![])]).is_err());
        // Zero-length matches that the check above cannot see.
        assert_eq!(scan(regex(r"\b"), "ein Wort").0, 0);
    }

    /// `cargo test --release -p deelpe-core content -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn ten_megabytes_take_well_under_a_second() {
        let mut patterns: Vec<Pattern> = [
            Builtin::CreditCard,
            Builtin::Iban,
            Builtin::Cnic,
            Builtin::Email,
            Builtin::SwissAhv,
        ]
        .map(Pattern::Builtin)
        .into();
        patterns.extend((0..200).map(|i| keyword(&format!("Projekt{i}"), true, false)));
        patterns.push(regex(r"\bKD-[0-9]{6}\b"));
        let m = Matcher::compile(&[rule(patterns)]).unwrap();
        let line =
            "Der Umsatz für März 2026 betrug 12 345.60 Franken, siehe Beleg 1766500000000.\n";
        let hit = "Projekt7 4111 1111 1111 1111 KD-123456\n";
        for (name, line) in [
            ("ASCII", line.replace(['ü', 'ä'], "u")),
            ("UTF-8", line.into()),
        ] {
            let mut text = line.repeat((10 << 20) / line.len());
            text.push_str(hit);
            let start = std::time::Instant::now();
            // The timestamp is a CNIC by shape: every line is a match.
            assert!(m.scan(&text)[0].count > 100_000);
            let took = start.elapsed();
            println!("{name}: {took:?}");
            assert!(took.as_millis() < 1000, "{name}: {took:?}");
        }
    }
}
