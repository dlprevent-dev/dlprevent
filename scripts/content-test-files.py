#!/usr/bin/env python3
"""Test files for the content rules: scripts/content-test-files.py <new dir>

For TXT, CSV, DOCX, XLSX, PPTX and PDF one file with 20 card numbers, 10
CNICs, 5 IBANs and the keyword "Projekt Falke" (hit.*), and one with the
same numbers made invalid and the keyword inside another word (clean.*).
Plus what cannot be read: encrypted, scanned, a ZIP bomb, 45 MB. All numbers
are made up. rules.json holds the four rules of the test.
"""
import json
import pathlib
import random
import sys
import zipfile
import zlib

rnd = random.Random(7)  # the same files on every run


def luhn(digits):
    odd = [int(d) for d in reversed(digits)]
    return sum(odd[0::2]) + sum(sum(divmod(2 * d, 10)) for d in odd[1::2])


def digits(n):
    return "".join(rnd.choice("123456789") for _ in range(n))


def card():
    body = "4" + digits(14)
    return next(body + str(c) for c in range(10) if luhn(body + str(c)) % 10 == 0)


def iban():
    bban = digits(17)
    return f"CH{98 - int(bban + '121700') % 97:02}{bban}"


def bump(number):
    """One digit changed: the check digit no longer fits."""
    return number[:-1] + str((int(number[-1]) + 1) % 10)


cards, ibans = [card() for _ in range(20)], [iban() for _ in range(5)]
ids = [f"{digits(5)}-{digits(7)}-{digits(1)}" for _ in range(10)]
HIT = [*cards, *ids, *ibans, "Report on Projekt Falke"]
# A CNIC has no check digit, so here a digit is missing.
CLEAN = [*map(bump, cards), *(i[:-3] + i[-2:] for i in ids), *map(bump, ibans)]
CLEAN += ["Report on Projekt Falkenstein"]


def package(path, files):
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", "<Types/>")
        for name, text in files.items():
            z.writestr(name, text)


def docx(path, lines):
    body = "".join(f"<w:p><w:r><w:t>{x}</w:t></w:r></w:p>" for x in lines)
    package(path, {"word/document.xml": f'<w:document xmlns:w="w"><w:body>{body}</w:body></w:document>'})


def xlsx(path, lines):
    strings = "".join(f"<si><t>{x}</t></si>" for x in lines)
    rows = "".join(f'<row r="{i+1}"><c r="A{i+1}" t="s"><v>{i}</v></c></row>' for i in range(len(lines)))
    package(path, {
        "xl/workbook.xml": "<workbook/>",
        "xl/sharedStrings.xml": f"<sst>{strings}</sst>",
        "xl/worksheets/sheet1.xml": f"<worksheet><sheetData>{rows}</sheetData></worksheet>",
    })


def pptx(path, lines):
    body = "".join(f"<a:p><a:r><a:t>{x}</a:t></a:r></a:p>" for x in lines)
    package(path, {
        "ppt/presentation.xml": "<p:presentation/>",
        "ppt/slides/slide1.xml": f'<p:sld xmlns:p="p" xmlns:a="a"><p:txBody>{body}</p:txBody></p:sld>',
    })


def pdf(path, pages, lock="", image=False):
    """`pages`: a list of lines each. `lock`: the encryption dictionary."""
    objects = ["<</Type/Catalog/Pages 2 0 R>>", ""]
    objects.append("<</Type/Font/Subtype/Type1/BaseFont/Helvetica/Encoding/WinAnsiEncoding>>")
    pixels = zlib.compress(bytes(range(256)) * 4).decode("latin-1")
    objects.append("<</Type/XObject/Subtype/Image/Width 32/Height 32/ColorSpace/DeviceGray"
                   f"/BitsPerComponent 8/Filter/FlateDecode/Length {len(pixels)}>>stream\n{pixels}\nendstream")
    kids = []
    for lines in pages:
        text = "BT /F1 10 Tf 14 TL 50 800 Td " + " ".join(f"({x}) Tj T*" for x in lines) + " ET"
        data = zlib.compress(("q 500 0 0 700 50 50 cm /I Do Q" if image else text).encode()).decode("latin-1")
        objects.append(f"<</Filter/FlateDecode/Length {len(data)}>>stream\n{data}\nendstream")
        objects.append(f"<</Type/Page/Parent 2 0 R/MediaBox[0 0 595 842]/Contents {len(objects)} 0 R"
                       "/Resources<</Font<</F1 3 0 R>>/XObject<</I 4 0 R>>>>>>")
        kids.append(f"{len(objects)} 0 R")
    objects[1] = f"<</Type/Pages/Count {len(kids)}/Kids[{' '.join(kids)}]>>"
    extra = ""
    if lock:
        objects.append(lock)
        extra = f"/Encrypt {len(objects)} 0 R/ID[<{'5a' * 16}><{'5a' * 16}>]"
    out, offsets = "%PDF-1.5\n", []
    for i, o in enumerate(objects):
        offsets.append(len(out))
        out += f"{i + 1} 0 obj\n{o}\nendobj\n"
    table = "".join(f"{o:010} 00000 n \n" for o in offsets)
    out += (f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n{table}trailer\n"
            f"<</Size {len(objects) + 1}/Root 1 0 R{extra}>>\nstartxref\n{len(out)}\n%%EOF\n")
    path.write_bytes(out.encode("latin-1"))


def main(folder):
    folder.mkdir(parents=True)
    for kind, lines in (("hit", HIT), ("clean", CLEAN)):
        (folder / f"{kind}.txt").write_text("\n".join(lines))
        (folder / f"{kind}.csv").write_text("no;value\n" + "".join(f"{i};{x}\n" for i, x in enumerate(lines)))
        docx(folder / f"{kind}.docx", lines)
        xlsx(folder / f"{kind}.xlsx", lines)
        pptx(folder / f"{kind}.pptx", lines)
        pdf(folder / f"{kind}.pdf", [lines])
    # A password-protected Office file is an OLE container, not a ZIP. Only
    # its beginning, enough for a reader to know.
    ole = bytes.fromhex("d0cf11e0a1b11ae1") + bytes(504)
    (folder / "encrypted.docx").write_bytes(ole + "EncryptedPackage".encode("utf-16-le") + bytes(2016))
    lock = "<</Filter/Standard/V 2/R 3/Length 128/P -44/O<" + "5a" * 32 + ">/U<" + "a5" * 32 + ">>>"
    pdf(folder / "encrypted.pdf", [HIT], lock=lock)
    pdf(folder / "scanned.pdf", [[]], image=True)
    pdf(folder / "200-pages.pdf", [[f"page {i} line {k} nothing to see" for k in range(50)] for i in range(200)])
    with zipfile.ZipFile(folder / "bomb.xlsx", "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", "<Types/>")
        with z.open("xl/sharedStrings.xml", "w", force_zip64=True) as f:
            f.write(b"<sst><si><t>")
            for _ in range(2000):  # 2 GB
                f.write(b" " * (1 << 20))
    row = b"4711;nothing to see here;2026-01-01\n"
    (folder / "45mb.csv").write_bytes(row * (45_000_000 // len(row)))
    (folder / "45mb-hit.csv").write_bytes("\n".join(HIT).encode() + b"\n" + row * (45_000_000 // len(row)))

    def rule(name, action, least, *patterns):
        return {"name": name, "enabled": True, "severity": "high", "action": action, "min_matches": least,
                "unscannable_matches": False, "applies_to": [], "patterns": list(patterns)}
    falke = {"keyword": {"text": "Projekt Falke", "whole_word": True, "case_sensitive": False}}
    (folder / "rules.json").write_text(json.dumps([
        rule("Cards", "block", 5, {"builtin": "credit_card"}),
        rule("IDs", "alert", 1, {"builtin": "cnic"}, {"builtin": "iban"}),
        rule("Project", "quarantine", 1, falke),
        rule("Watch", "monitor", 50, {"builtin": "email"}),
    ], indent=1))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(pathlib.Path(sys.argv[1]))
