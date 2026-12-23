"""Regenerate deterministic book-v1 and request vectors for Rust and Android."""
import io
import json
from pathlib import Path
import struct
import zipfile

base = Path(__file__).resolve().parent
books = base / "book-v1"
books.mkdir(exist_ok=True)
cases = []


def fixture(key, blob, name, result):
    key += ".bin"
    (books / key).write_bytes(blob)
    cases.append(dict(file=key, name=name, result=result))


def pdf():
    data = b"%PDF-1.7\n"
    offsets = []
    for number, obj in enumerate([b"/Type/Catalog /Pages 2 0 R",
                                  b"/Type/Pages /Kids[3 0 R] /Count 1",
                                  b"/Type/Page /Parent 2 0 R /MediaBox[0 0 72 72]"], 1):
        offsets.append(len(data))
        data += b"%d 0 obj\n<< %s >>\nendobj\n" % (number, obj)
    end = len(data)
    data += b"xref\n0 4\n0000000000 65535 f \n"
    for offset in offsets:
        data += b"%010d 00000 n \n" % offset
    return data + b"trailer\n<</Size 4 /Root 1 0 R>>\nstartxref\n%d\n%%%%EOF\n" % end


def epub(extra="chapter.xhtml", mime=b"application/epub+zip"):
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as archive:
        for key, value in [
            ("mimetype", mime),
            ("META-INF/container.xml", b'<container version="1.0" xmlns="urn:oasis:names:tc:opendocument:xmlns:container"><rootfiles><rootfile full-path="book.opf" media-type="application/oebps-package+xml"/></rootfiles></container>'),
            ("book.opf", b'<package version="3.0" xmlns="http://www.idpf.org/2007/opf" unique-identifier="id"><metadata xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:identifier id="id">demo</dc:identifier><dc:title>Book</dc:title><dc:language>en</dc:language></metadata><manifest><item id="one" href="chapter.xhtml" media-type="application/xhtml+xml" properties="nav"/></manifest><spine><itemref idref="one"/></spine></package>'),
            (extra, b'<html xmlns="http://www.w3.org/1999/xhtml"><head><title>Book</title></head><body>Hello</body></html>'),
        ]:
            archive.writestr(zipfile.ZipInfo(key), value)
    return data.getvalue()


def palm(version):
    text = b"<html><body>Hello</body></html>"
    data = bytearray(96 + 16 + 232 + 4)
    data[:4] = b"Demo"
    data[60:68] = b"BOOKMOBI"
    struct.pack_into(">HIIII", data, 76, 2, 96, 0, len(data), 1)
    struct.pack_into(">HHIHHHH", data, 96, 1, 0, len(text), 1, 4096, 0, 0)
    struct.pack_into(">4s5I", data, 112, b"MOBI", 232, 2, 65001, 123, version)
    struct.pack_into(">II", data, 112 + 68, 248, 4)
    data[-4:] = b"Demo"
    return bytes(data) + text


def patch(blob, pos, value):
    return blob[:pos] + value + blob[pos+len(value):]


bad = "unsupported_file_type"
fixture("pdf", pdf(), "近传.PDF", "pdf")
fixture("epub", epub(), "Book.epub", "epub")
fixture("mobi", palm(6), "Demo.MOBI", "mobi")
fixture("azw3", palm(8), "Demo.azw3", "azw3")
fixture("empty", b"", "zero.pdf", bad)
fixture("script", b"#!/bin/sh\nexit 0\n", "payload.pdf", bad)
fixture("prefix", b"X" + pdf(), "x.pdf", bad)
fixture("trailing", pdf() + b"x", "x.pdf", bad)
fixture("xref", pdf().split(b"startxref")[0] + b"startxref\n9999999\n%%EOF\n", "x.pdf", bad)
fixture("wrongkind", pdf(), "x.epub", bad)
fixture("zip-slip", epub("../bad"), "x.epub", bad)
fixture("wrongmime", epub(mime=b"application/zip"), "x.epub", bad)
fixture("truncated", epub()[:-1], "x.epub", bad)
fixture("encrypted", patch(palm(6),108,b"\0\1"), "x.mobi", bad)
fixture("hybrid", palm(7), "x.mobi", bad)
fixture("kf8-misnamed", palm(8), "x.mobi", bad)
fixture("record-order", patch(palm(8),86,struct.pack(">I",96)), "x.azw3", bad)
fixture("chained-db", patch(palm(6),72,struct.pack(">I",1)), "x.mobi", bad)
fixture("drm", patch(palm(8),96+172,struct.pack(">I",1)), "x.azw3", bad)
fixture("text-overflow", patch(palm(6),100,struct.pack(">I",8193)), "x.mobi", bad)
fixture("exth-overflow", patch(palm(8),96+128,struct.pack(">I",64)), "x.azw3", bad)
fixture("link", patch(epub(),epub().rfind(b"PK\x01\x02")+40,b"\x00\xa0"), "x.epub", bad)
fixture("mime-crc", epub().replace(struct.pack("<I",0x2cab616f),bytes(4)), "x.epub", bad)
fixture("secondary-path", epub("．．/x"), "x.epub", bad)
fixture("nonlocal", patch(epub(),epub().find(b"PK\x01\x02")+12,b"\x01\x02"), "x.epub", bad)
for name in ["bad\u2066.pdf","bad\u2215x.pdf","bad\u00a0x.pdf"]:
    cases.append(dict(file="pdf.bin", name=name, result="unsafe_name"))
for name in ["x.sh", "x.exe", "x.apk", "x.bin", "x.kfx", "x.txt", "x.zip", "book.pdf.sh", "app.sh.pdf", "a.exe.epub", "book"]:
    cases.append(dict(file="pdf.bin", name=name, result=bad))
for name in ["../book.pdf", "a\\b.pdf", "C:book.pdf", ".pdf", "NUL.pdf", "Lpt1.PDF", "x\u202e.pdf", "x／y.pdf", "a.pdf ", "x\0.pdf"]:
    cases.append(dict(file="pdf.bin", name=name, result="unsafe_name"))
(books / "vectors.json").write_text(json.dumps(cases, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

ticket = "00112233445566778899aabbccddeeff"
vectors = []


def add(valid, op, **extra):
    vectors.append(dict(valid=valid, json=json.dumps(dict(v=2, op=op, **extra), ensure_ascii=False, separators=(",", ":"))))


add(True, "mercury.hello", platform="kindle", network="lan", seen="1234abcd")
add(True, "mercury.hello", platform="kindle", network="auto")
add(False, "mercury.hello", platform="windows", network="auto", seen="00000000")
add(False, "mercury.hello", platform="android", network="lan")
add(False, "text.send", id=ticket, body="你好 🌿\nhello")
add(True, "file.offer", id=ticket, name="演示.pdf", kind="pdf", size=104857600, sha256="a"*64)
add(True, "file.progress", id=ticket, bytes=0)
add(True, "file.status", id=ticket)
add(True, "file.cancel", id=ticket)
add(True, "idle")
add(False, "mercury.hello", platform="ios", network="lan", seen="1234abcd")
add(False, "text.send", id=ticket, body="")
add(False, "text.send", id=ticket, body="x\0y")
add(False, "text.send", id=ticket.upper(), body="a")
add(False, "text.send", id=ticket, body=1)
add(False, "idle", secret="x")
add(False, "file.progress", id=ticket, bytes=1.5)
add(False, "file.status", id=[ticket])
add(False, "unknown")
for s in ['{"v":2,"v":2,"op":"idle"}','{"v":2,"op":"idle","op":"idle"}','{"v":0,"op":"idle"}','{"v":2,"op":"idle"}{}','[]','\ufeff{"v":2,"op":"idle"}']:
    vectors.append(dict(valid=False,json=s))
vectors.append(dict(valid=False,json='{"v":1,"op":"demo.hello","platform":"kindle","network":"lan","seen":"1234abcd"}'))
for kind, name, size, valid in [
    ("pdf", "demo.pdf", 2**30, True), ("pdf", "demo.pdf", 2**30 + 1, False),
    ("file", "movie.mp4", 2**33, True), ("file", "empty", 0, True),
    ("epub", "x.epub", 22, False),
]:
    add(valid, "file.offer", id=ticket, name=name, kind=kind, size=size, sha256="a"*64)
(base / "messages.json").write_text(json.dumps(vectors, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
