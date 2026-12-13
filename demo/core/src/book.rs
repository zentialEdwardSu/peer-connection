//! Bounded container checks for book-v1. No content is decompressed or executed.
use crate::{
    Offer,
    wire::{MAX, Result, hex_id},
};
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    fs::File,
    io::{Read, Seek, SeekFrom},
};
use unicode_normalization_alignments::UnicodeNormalization;

pub const UNSUPPORTED: &str = "unsupported_file_type";
const UNSAFE: &str = "unsafe_name";
pub(crate) const CHUNK: usize = 65536;

fn invisible(c: char) -> bool {
    c.is_control()
        || (c != ' ' && c.is_whitespace())
        || matches!(c,
        '\u{ad}'|'\u{600}'..='\u{605}'|'\u{61c}'|'\u{6dd}'|'\u{70f}'|'\u{890}'|'\u{891}'|'\u{8e2}'|
        '\u{180e}'|'\u{200b}'..='\u{200f}'|'\u{2028}'..='\u{202e}'|'\u{2060}'..='\u{206f}'|'\u{2215}'|'\u{2044}'|'\u{feff}'|
        '\u{fff9}'..='\u{fffb}'|'\u{110bd}'|'\u{110cd}'|'\u{13430}'..='\u{1343f}'|'\u{1bca0}'..='\u{1bca3}'|
        '\u{1d173}'..='\u{1d17a}'|'\u{e0001}'|'\u{e0020}'..='\u{e007f}')
}
fn safe(name: &str) -> Result<()> {
    let unsafe_char = |c: char| invisible(c) || "\\/:*?\"<>|".contains(c);
    if name.is_empty()
        || name.len() > 180
        || name.trim() != name
        || name.starts_with('.')
        || name.ends_with('.')
        || name.chars().any(unsafe_char)
    {
        return Err(UNSAFE);
    }
    let base = name
        .split('.')
        .next()
        .unwrap()
        .trim_end()
        .to_ascii_lowercase();
    if matches!(
        base.as_str(),
        "con" | "prn" | "aux" | "nul" | "conin$" | "conout$"
    ) || ["com", "lpt"].iter().any(|p| {
        base.strip_prefix(p)
            .is_some_and(|n| matches!(n.as_bytes(), [b'1'..=b'9']))
    }) {
        return Err(UNSAFE);
    }
    for part in name.rsplit_once('.').map_or("", |p| p.0).split('.').skip(1) {
        if matches!(
            part.trim().to_ascii_lowercase().as_str(),
            "sh" | "exe"
                | "bat"
                | "cmd"
                | "ps1"
                | "apk"
                | "bin"
                | "txt"
                | "kfx"
                | "zip"
                | "js"
                | "vbs"
                | "com"
                | "scr"
                | "msi"
                | "lnk"
                | "jar"
                | "html"
                | "htm"
                | "kpkg"
                | "pdf"
                | "epub"
                | "mobi"
                | "azw3"
        ) {
            return Err(UNSUPPORTED);
        }
    }
    Ok(())
}

pub fn kind(name: &str) -> Result<&'static str> {
    safe(name)?;
    safe(&name.nfc().map(|c| c.0).collect::<String>())?;
    safe(&name.nfkc().map(|c| c.0).collect::<String>())?;
    match name
        .rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase())
        .as_deref()
    {
        Some("pdf") => Ok("pdf"),
        Some("epub") => Ok("epub"),
        Some("mobi") => Ok("mobi"),
        Some("azw3") => Ok("azw3"),
        _ => Err(UNSUPPORTED),
    }
}

pub(crate) fn canonical(name: &str) -> Result<String> {
    let k = kind(name)?;
    let stem = name
        .rsplit_once('.')
        .unwrap()
        .0
        .nfc()
        .map(|c| c.0)
        .collect::<String>();
    let out = format!("{stem}.{k}");
    kind(&out)?;
    Ok(out)
}
fn check(condition: bool) -> Result<()> {
    condition.then_some(()).ok_or(UNSUPPORTED)
}
fn read(file: &mut File, offset: u64, len: usize) -> Result<Vec<u8>> {
    file.seek(SeekFrom::Start(offset)).map_err(|_| "io")?;
    let mut buf = vec![0; len];
    for part in buf.chunks_mut(CHUNK) {
        file.read_exact(part).map_err(|_| UNSUPPORTED)?
    }
    Ok(buf)
}
pub(crate) fn header(k: &str, b: &[u8]) -> Result<()> {
    check(match k {
        "pdf" => matches!(
            b,
            [
                b'%',
                b'P',
                b'D',
                b'F',
                b'-',
                b'1',
                b'.',
                b'0'..=b'7',
                b'\r' | b'\n',
                ..
            ] | [
                b'%',
                b'P',
                b'D',
                b'F',
                b'-',
                b'2',
                b'.',
                b'0',
                b'\r' | b'\n',
                ..
            ]
        ),
        "epub" => b.starts_with(b"PK\x03\x04"),
        "mobi" | "azw3" => b.get(60..68) == Some(b"BOOKMOBI"),
        _ => false,
    })
}
fn pdf(f: &mut File, n: u64) -> Result<()> {
    let start = n.saturating_sub(4096);
    let buf = read(f, start, (n - start) as usize)?;
    let mut lines = buf
        .rsplit(|c| matches!(c, b'\n' | b'\r'))
        .map(|l| l.trim_ascii_end())
        .filter(|l| !l.is_empty());
    check(lines.next() == Some(&b"%%EOF"[..]))?;
    let digits = lines.next().ok_or(UNSUPPORTED)?.trim_ascii_start();
    check(digits.iter().all(u8::is_ascii_digit) && lines.next() == Some(&b"startxref"[..]))?;
    let off = std::str::from_utf8(digits)
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .ok_or(UNSUPPORTED)?;
    check(off < n)
}
fn be(b: &[u8], i: usize) -> usize {
    u32::from_be_bytes(b[i..i + 4].try_into().unwrap()) as usize
}
fn short(b: &[u8], i: usize) -> usize {
    u16::from_be_bytes([b[i], b[i + 1]]) as usize
}
fn palm(f: &mut File, n: u64, k: &str) -> Result<()> {
    let count = short(&read(f, 76, 2)?, 0);
    check(count >= 2 && be(&read(f, 72, 4)?, 0) == 0)?;
    let table = read(f, 78, count * 8)?;
    let mut last = 77 + count * 8;
    for record in table.as_chunks::<8>().0 {
        let pos = be(record, 0);
        check(pos > last && pos < n as usize)?;
        last = pos;
    }
    let start = be(&table, 0);
    let end = be(&table, 8);
    let head = read(f, start as u64, 132)?;
    let length = be(&head, 20);
    check(
        matches!(short(&head, 0), 1 | 2 | 17480)
            && be(&head, 4) > 0
            && (1..count).contains(&short(&head, 8))
            && be(&head, 4) <= short(&head, 8) * short(&head, 10)
            && short(&head, 12) == 0
            && &head[16..20] == b"MOBI"
            && length >= 116
            && length <= end.saturating_sub(start + 16)
            && be(&head, 36) == if k == "mobi" { 6 } else { 8 },
    )?;
    if length >= 164 {
        check(read(f, (start + 172) as u64, 8)? == [0; 8])?;
    }
    if be(&head, 128) & 0x40 != 0 {
        let at = start + 16 + length;
        let ex = read(f, at as u64, 12)?;
        let len = be(&ex, 4);
        let fields = be(&ex, 8);
        check(ex.starts_with(b"EXTH") && (12..=end - at).contains(&len) && fields <= 4096)?;
        let mut pos = 12;
        for _ in 0..fields {
            check(len - pos >= 8)?;
            let field = read(f, (at + pos) as u64, 8)?;
            let size = be(&field, 4);
            check(be(&field, 0) != 121 && (8..=len - pos).contains(&size))?;
            pos += size;
        }
    }
    // Hybrid KF8 files have a dedicated eight-byte boundary record.
    for i in 1..count {
        let pos = be(&table, i * 8);
        let next = if i + 1 == count {
            n as usize
        } else {
            be(&table, i * 8 + 8)
        };
        if next - pos == 8 {
            check(read(f, pos as u64, 8)? != b"BOUNDARY")?;
        }
    }
    Ok(())
}

fn u16le(data: &[u8], p: usize) -> usize {
    u16::from_le_bytes([data[p], data[p + 1]]) as usize
}
fn u32le(data: &[u8], p: usize) -> u64 {
    u32::from_le_bytes(data[p..p + 4].try_into().unwrap()).into()
}
fn extras(mut data: &[u8]) -> Result<()> {
    while !data.is_empty() {
        check(data.len() >= 4 && !matches!(u16le(data, 0), 1 | 0x7075 | 0x9901 | 0x756e))?;
        data = data.get(4 + u16le(data, 2)..).ok_or(UNSUPPORTED)?;
    }
    Ok(())
}
fn zip_path(path: &str) -> bool {
    !path.contains(['\\', ':'])
        && !path.chars().any(invisible)
        && !path
            .strip_suffix('/')
            .unwrap_or(path)
            .split('/')
            .any(|s| matches!(s, "" | "." | ".."))
}
fn epub(f: &mut File, n: u64) -> Result<()> {
    let tail = read(f, n.saturating_sub(65557), n.min(65557) as usize)?;
    let i = tail
        .windows(22)
        .enumerate()
        .rev()
        .find(|(i, w)| w.starts_with(b"PK\x05\x06") && i + 22 + u16le(w, 20) == tail.len())
        .map(|(i, _)| i)
        .ok_or(UNSUPPORTED)?;
    let e = &tail[i..];
    check(e.len() >= 22 && e.len() == 22 + u16le(e, 20) && u32le(e, 4) == 0)?;
    let entries = u16le(e, 10);
    let size = u32le(e, 12);
    let directory = u32le(e, 16);
    check(
        entries == u16le(e, 8)
            && (3..=4096).contains(&entries)
            && size <= 4 * 1024 * 1024
            && directory + size + e.len() as u64 == n,
    )?;
    let mut names = HashSet::new();
    let mut ranges = vec![];
    let mut total = 0;
    let (mut container, mut package) = (false, false);
    let mut cur = directory;
    for _ in 0..entries {
        let d = read(f, cur, 46)?;
        let flags = u16le(&d, 8);
        let method = u16le(&d, 10);
        let packed = u32le(&d, 20);
        let unpacked = u32le(&d, 24);
        let name_len = u16le(&d, 28);
        let extra = u16le(&d, 30);
        let at = u32le(&d, 42);
        let mode = u16le(&d, 40) & 0xf000;
        total += unpacked;
        check(
            d.starts_with(b"PK\x01\x02")
                && matches!(method, 0 | 8)
                && flags & !(if method == 0 { 0x800 } else { 0x806 }) == 0
                && (method != 0 || packed == unpacked)
                && u16le(&d, 34) == 0
                && u16le(&d, 38) & 0x400 == 0
                && (unpacked == 0 || packed != 0)
                && total <= 512 * 1024 * 1024
                && (1..=4096).contains(&name_len)
                && at < directory,
        )?;
        cur += 46 + (name_len + extra + u16le(&d, 32)) as u64;
        check(cur <= directory + size)?;
        let name = read(f, cur - (name_len + extra + u16le(&d, 32)) as u64, name_len)?;
        extras(&read(f, cur - (extra + u16le(&d, 32)) as u64, extra)?)?;
        let path = std::str::from_utf8(&name).map_err(|_| UNSUPPORTED)?;
        let norm = path.nfkc().map(|c| c.0).collect::<String>();
        let folder = path.ends_with('/');
        check(
            zip_path(path)
                && zip_path(&norm)
                && path.matches('/').count() == norm.matches('/').count()
                && (mode == 0 || mode == if folder { 0x4000 } else { 0x8000 })
                && (!folder || unpacked == 0)
                && names.insert(path.nfc().map(|c| c.0).collect::<String>()),
        )?;
        if unpacked > 0 && packed > 0 {
            container |= path == "META-INF/container.xml";
            package |= path.ends_with(".opf");
        }
        let local = read(f, at, 30)?;
        let local_extra = u16le(&local, 28);
        let body = at + 30 + (name_len + local_extra) as u64;
        check(
            local.starts_with(b"PK\x03\x04")
                && local[4..28] == d[6..30]
                && body + packed <= directory
                && read(f, at + 30, name_len)? == name,
        )?;
        extras(&read(f, at + 30 + name_len as u64, local_extra)?)?;
        if at == 0 {
            check(
                path == "mimetype"
                    && method == 0
                    && local_extra == 0
                    && packed == 20
                    && u32le(&d, 16) == 0x2cab616f
                    && read(f, body, 20)? == b"application/epub+zip",
            )?;
        }
        ranges.push((at, body + packed));
    }
    ranges.sort_unstable();
    let mut end = 0;
    for (start, next) in ranges {
        check(start == end)?;
        end = next;
    }
    check(end == directory && cur == directory + size && container && package)
}
pub fn validate(name: &str, file: &mut File) -> Result<Offer> {
    let k = kind(name)?;
    let meta = file.metadata().map_err(|_| "io")?;
    let size = meta.len();
    if size > MAX {
        return Err("too_large");
    }
    check(meta.is_file() && size != 0)?;
    header(k, &read(file, 0, size.min(78) as usize)?)?;
    match k {
        "pdf" => pdf(file, size)?,
        "epub" => epub(file, size)?,
        _ => palm(file, size, k)?,
    }
    file.rewind().map_err(|_| "io")?;
    let mut digest = Sha256::new();
    let mut buf = vec![0; CHUNK];
    let mut count = 0;
    loop {
        let n = file.read(&mut buf).map_err(|_| "io")?;
        if n == 0 {
            break;
        }
        count += n as u64;
        if count > size {
            return Err("length");
        }
        digest.update(&buf[..n]);
    }
    if count != size {
        return Err("length");
    }
    file.rewind().map_err(|_| "io")?;
    Ok(Offer {
        id: hex_id(),
        name: name.into(),
        size,
        sha256: hex::encode(digest.finalize()),
        kind: k.into(),
    })
}

#[test]
fn shared_books() {
    let cases: Vec<serde_json::Value> =
        serde_json::from_str(include_str!("../../protocol/book-v1/vectors.json")).unwrap();
    for case in cases {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../protocol/book-v1")
            .join(case["file"].as_str().unwrap());
        let actual = validate(
            case["name"].as_str().unwrap(),
            &mut File::open(path).unwrap(),
        )
        .map(|b| b.kind)
        .unwrap_or_else(str::to_owned);
        assert_eq!(actual, case["result"], "{case}");
    }
}
