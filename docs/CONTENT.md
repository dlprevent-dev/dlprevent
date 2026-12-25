# Content rules

The other rules ask *where* a file lies. A content rule asks *what is in it*:
card numbers, account numbers, a project name. **Setup → Content rules**
in the dashboard; administrators create them, agents fetch them with their
next report. File servers and NAS devices do not get any.

## What a rule consists of

**What to look for.** Any mix of these; all hits of one rule are counted
together.

| Pattern | What counts |
|---|---|
| Credit card | 13–19 digits with a valid check digit |
| IBAN | valid check digits |
| CNIC | Pakistani identity card, 13 digits. It has no check digit, so any lone 13-digit number counts |
| E-mail address | |
| AHV number | Swiss, `756.…` with a valid check digit |
| Keywords | one per line; **Whole words only** and **Match case** apply to all of them |
| Regular expressions | one per line, [Rust syntax](https://docs.rs/regex/latest/regex/#syntax): no look-around, no back-references. `\b` separates ASCII letters only |

**Matches needed.** One card number is a receipt, twenty are a list.

**Try it** checks a pasted text on the server with the same code the agents
use. The text is not stored.

**Action.** What it does depends on whether there is still something to stop:

| Action | Upload or paste in the browser | Copy out of a protected folder |
|---|---|---|
| Monitor | allowed, a line in the agent's log | the same |
| Alert | allowed, alert | alert |
| Block | refused before the first byte, alert | alert, **the copy stays** |
| Quarantine | refused, alert | moved to quarantine right after it was written, alert |

If several rules match, the strictest action wins. If the folder is strict
as well, its rule keeps applying; where that already removes the copy,
nothing is checked any more.

**Treat unscannable files as a hit.** Off: a file nobody could read passes,
with a line in the agent's log. On: it counts as a match. That is strict, it
stops every encrypted document and every photo.

## Where it is checked

| | Uploads and pastes | Copies |
|---|---|---|
| Windows workstation | Firefox; Chrome and Edge with an [enrollment token](SERVER.md#blocking-the-browser-upload) | yes |
| Linux | – | yes |
| macOS, file server | – | – |

**Agents → (row)** shows under *Content rules* what a device checks. *not
applied* means the platform cannot do it, or the agent is older than 0.3.7.

- **Browser:** every upload and every paste, whatever folder the file is in.
  The file is opened with the rights of the browser's user. After 15 seconds
  the check gives up and the file counts as unscannable; the browser would
  otherwise stop waiting and send it.
- **Copies:** only of files out of a protected folder, and only under the
  same file name. A copy from the desktop to a USB stick is not seen.
  Quarantine needs a local NTFS volume on Windows, ext4 or XFS on Linux: a
  copy on an exFAT stick or a network share is reported and stays there. The
  alert then says *copy left in place* and why.

## What can be read

Plain text (UTF-8, UTF-16, Windows-1252), CSV, DOCX, XLSX, PPTX and PDF.
Not readable, and therefore *unscannable*:

| Reason in the alert | Meaning |
|---|---|
| encrypted | password-protected |
| no text, only a picture | a scanned PDF; there is no text recognition |
| too big | over 50 MB, over 200 MB unpacked, more than 20 MB of text, or more memory than the check may use |
| damaged | broken, or cut off |
| unknown format | everything else: `.doc`, `.xls`, `.xlsb`, archives, pictures. Also a document with a part in such a format: an embedded object, a file attached to a PDF, a font that does not say which characters it shows |
| took too long | 10 seconds per file |
| not readable | locked, or no rights |

What was read before the end counts: a hit in the first 20 MB of text is a
hit. Only a file that used up the memory leaves nothing behind.

Text that tracked changes removed is still in the file and is checked too, as
is a workbook embedded in a document. Pictures inside a document are not
looked at, and the document counts as read. Office files and PDFs are read in
a separate process of the agent with at most 512 MB of memory, so for a moment
you may see a second `deelpe` or `deelpe-winagent.exe`.

## What is stored

Name of the rule, number of hits, and at most three samples with the middle
blanked out. Never the text, never a full number. A pasted text stays in the
agent's memory until the answer and is in no log.

## What it does not do

A determined user gets around it: renaming does not help them, but an
archive, a photo of the screen or a program other than the browser does. It
is made for mistakes and convenience, and it gives a reason when it says no.
The [network cage and strict folders](SERVER.md#strict-folder-everything-forbidden-except-the-allow-list)
are the harder limit.
