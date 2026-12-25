//! Archives and PDFs are read in a process of their own (`extract/apart.rs`):
//! the same answer, and a file built to exhaust memory ends that process only.

use deelpe_core::content::Unscannable;
use deelpe_core::extract::{apart, extract, Extracted, Limits};
use std::io::Write;
use std::path::PathBuf;

/// This crate's program; the Windows agent runs the same tests, and names its
/// own when they are not run where they were built.
fn program() -> PathBuf {
    let built =
        option_env!("CARGO_BIN_EXE_deelpe").or(option_env!("CARGO_BIN_EXE_deelpe-winagent"));
    std::env::var_os("DEELPE_TEST_PROGRAM").map_or_else(|| built.unwrap().into(), PathBuf::from)
}

fn read(bytes: &[u8]) -> (Extracted, Extracted) {
    let mut f = tempfile(bytes);
    f.1.flush().unwrap();
    let here = extract(&f.0, &Limits::default());
    let there = apart::read_with(
        &program(),
        std::fs::File::open(&f.0).unwrap(),
        &Limits::default(),
    );
    std::fs::remove_file(&f.0).unwrap();
    (here, there.unwrap())
}

fn tempfile(bytes: &[u8]) -> (std::path::PathBuf, std::fs::File) {
    let path = std::env::temp_dir().join(format!(
        "deelpe-apart-{}-{}",
        std::process::id(),
        bytes.len()
    ));
    let mut f = std::fs::File::create(&path).unwrap();
    f.write_all(bytes).unwrap();
    (path, f)
}

/// A PDF of one page that says `text`, plus `more` objects.
fn pdf(text: &str, more: &str) -> Vec<u8> {
    let content = format!("BT /F1 12 Tf 50 700 Td ({text}) Tj ET");
    format!(
        "%PDF-1.5\n1 0 obj <</Type/Catalog/Pages 2 0 R>> endobj\n\
         2 0 obj <</Type/Pages/Kids[3 0 R]/Count 1>> endobj\n\
         3 0 obj <</Type/Page/Parent 2 0 R/Contents 4 0 R/Resources<</Font<</F1 5 0 R>>>>>> endobj\n\
         4 0 obj <</Length {}>> stream\n{content}\nendstream endobj\n\
         5 0 obj <</Type/Font/Subtype/Type1/BaseFont/Helvetica/Encoding/WinAnsiEncoding>> endobj\n\
         {more}\ntrailer <</Root 1 0 R/Size 6>>\nstartxref\n0\n%%EOF\n",
        content.len()
    )
    .into_bytes()
}

#[test]
fn the_reader_answers_the_same() {
    let (here, there) = read(&pdf("Card 4111 1111 1111 1111", ""));
    assert_eq!(here, there);
    assert_eq!(there.text, "Card 4111 1111 1111 1111\n");
    assert_eq!(there.incomplete, None);

    let (here, there) = read(b"PK\x05\x06 not an archive");
    assert_eq!(here, there);
    assert_eq!(there.incomplete, Some(Unscannable::Corrupt));
}

/// Every entry of an object stream points at the same array, and the parser
/// builds it anew each time: half a megabyte becomes gigabytes. Not on macOS,
/// which has no such limit and does not check contents.
#[cfg(not(target_os = "macos"))]
#[test]
fn a_file_that_takes_all_memory_ends_the_reader_and_nothing_else() {
    let n = 20_000;
    let index: String = (0..n).map(|i| format!("{} 0 ", i + 100)).collect();
    let array = format!("[{}]", "1 ".repeat(100_000));
    let stream = format!(
        "9 0 obj <</Type/ObjStm/N {n}/First {}/Length {}>> stream\n{index}{array}\nendstream endobj",
        index.len(),
        index.len() + array.len()
    );
    let bytes = pdf("abc", &stream);
    assert!(bytes.len() < 1 << 20);
    let path = tempfile(&bytes).0;
    let read = apart::read_with(
        &program(),
        std::fs::File::open(&path).unwrap(),
        &Limits::default(),
    )
    .unwrap();
    std::fs::remove_file(&path).unwrap();
    assert_eq!(read.incomplete, Some(Unscannable::TooBig));
}
