//! A one-shot, local handoff. Paths never travel through the UI protocol.
use super::{DOCUMENTS, HOME, annotations};
use serde::Deserialize;
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Component, Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
#[cfg(test)]
const TOOL: &str = "./mercury-kfx";
#[cfg(not(test))]
const TOOL: &str = "/pdata/.peer-transfer-demo/mercury-kfx";
#[cfg(test)]
const SPOOL: &str = ".";
#[cfg(not(test))]
const SPOOL: &str = "/mnt/us/.mercury";
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Handoff {
    v: u8,
    #[serde(rename = "type")]
    kind: String,
    source: String,
    name: String,
    pages: u32,
}

#[derive(Clone)]
pub(super) struct Source {
    pub name: String,
    pub pages: u32,
    pub mode: &'static str,
    notes: Option<(annotations::Notes, Stamp)>,
    path: PathBuf,
    stamp: Stamp,
}
#[derive(Deserialize)]
struct Report {
    pages: u32,
    damaged: Vec<u32>,
    unlocated: u32,
}

pub(super) struct Product {
    _dir: tempfile::TempDir,
    path: PathBuf,
    pub source: Source,
    pub recipient: String,
    pub damaged: String,
    pub unlocated: u32,
}
impl Product {
    pub fn open(&self, peer: &str) -> io::Result<File> {
        if peer != self.recipient || !self.source.current() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&self.path)?;
        if !file.metadata()?.is_file() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(file)
    }
}
type Stamp = (u64, u64, u64, i64, i64);
fn stamp(p: &Path) -> io::Result<Stamp> {
    let m = fs::symlink_metadata(p)?;
    if !m.is_file() || m.len() == 0 || fs::canonicalize(p)? != p {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok((m.dev(), m.ino(), m.len(), m.mtime(), m.mtime_nsec()))
}
fn uuid(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
}
fn valid_relative(s: &str) -> bool {
    !s.is_empty()
        && !s.contains('\\')
        && Path::new(s)
            .components()
            .all(|p| matches!(p, Component::Normal(_)))
}
fn filename(title: &str) -> String {
    let clean = title
        .trim()
        .trim_start_matches('.')
        .chars()
        .filter(|c| !c.is_control() && !"\\/:*?\"<>|".contains(*c))
        .take(40)
        .collect::<String>();
    let name = format!("{}.pdf", clean.trim());
    if demo_core::book::kind(&name).is_ok() {
        name
    } else {
        "Mercury.pdf".into()
    }
}
pub(super) fn take() -> Result<Option<Source>, &'static str> {
    let path = Path::new(HOME).join("share.json");
    let claimed = path.with_extension("claimed");
    match fs::rename(path, &claimed) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err("无法读取分享请求"),
        _ => {}
    }
    let result = read(&claimed);
    let _ = fs::remove_file(claimed);
    result.map(Some)
}
fn read(path: &Path) -> Result<Source, &'static str> {
    let bad = "请重新打开分享面板";
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| bad)?;
    let m = file.metadata().map_err(|_| bad)?;
    if !m.is_file()
        || m.len() > 16384
        || m.uid() != unsafe { libc::geteuid() }
        || m.mode() & 0o077 != 0
        || m.modified()
            .ok()
            .and_then(|t| t.elapsed().ok())
            .is_none_or(|age| age > Duration::from_secs(90))
    {
        return Err(bad);
    }
    let h: Handoff = serde_json::from_reader(file.take(16384)).map_err(|_| bad)?;
    if h.v != 1 {
        return Err(bad);
    }
    let mut title = h.name;
    let source = match h.kind.as_str() {
        "notebook" if uuid(&h.source) => Path::new("/mnt/us/.notebooks").join(h.source).join("nbk"),
        "book" if valid_relative(&h.source) => Path::new(DOCUMENTS).join(&h.source),
        _ => return Err(bad),
    };
    let snapshot = stamp(&source).map_err(|_| bad)?;
    let inspect = |op: &str| -> Result<serde_json::Value, &'static str> {
        let info = Command::new(TOOL)
            .arg(op)
            .arg(&source)
            .output()
            .map_err(|_| "导出工具不可用")?;
        if !info.status.success() {
            return Err(failure(&info.stderr));
        }
        serde_json::from_slice(&info.stdout).map_err(|_| bad)
    };
    let mut notes = None;
    let (mode, pages) = if h.kind == "notebook" {
        let count = inspect("inspect")?;
        let pages = count["pages"]
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .ok_or(bad)?;
        // 5.20.3 can omit the last blank canvas from activeContext.TotalPages.
        let extra_blank = count["trailing_blank"] == true && h.pages.checked_add(1) == Some(pages);
        if pages == 0 || (h.pages != 0 && h.pages != pages && !extra_blank) {
            return Err("页数不一致，请保存后重试");
        }
        ("notebook", pages)
    } else {
        let (mode, pages) = match inspect("inspect-kfx")?["pdf_resources"].as_u64() {
            Some(1) => {
                let ranges = inspect("inspect-position-map")?;
                if ranges["contiguous"] != true {
                    return Err("原文页序不完整");
                }
                let count = ranges["pages"]
                    .as_u64()
                    .and_then(|n| u32::try_from(n).ok())
                    .filter(|n| *n > 0)
                    .ok_or(bad)?;
                ("annotated", count)
            }
            Some(0) => ("book", 0),
            _ => return Err("原文不唯一"),
        };
        let linked = annotations::locate(&source, mode == "book")?;
        if !linked.title.is_empty() {
            title = linked.title.clone();
        } else if let Some(stem) = source.file_stem().and_then(|s| s.to_str()) {
            title = stem.into()
        }
        let note_version = stamp(&linked.path).map_err(|_| bad)?;
        notes = Some((linked, note_version));
        (mode, pages)
    };
    Ok(Source {
        name: filename(&title),
        pages,
        path: source,
        mode,
        notes,
        stamp: snapshot,
    })
}
fn failure(stderr: &[u8]) -> &'static str {
    let s = String::from_utf8_lossy(stderr);
    if s.contains("PENDING") {
        "请等待笔记保存完成"
    } else if s.contains("No space") {
        "Kindle 空间不足"
    } else if s.contains("PROTECTED") || s.contains("DRM") || s.contains("ENCRYPTED") {
        "无法读取受保护的内容"
    } else {
        "无法完整导出文档"
    }
}
impl Source {
    fn current(&self) -> bool {
        stamp(&self.path).is_ok_and(|s| s == self.stamp)
            && self.notes.as_ref().is_none_or(|(notes, v)| {
                stamp(&notes.path).is_ok_and(|s| s == *v)
                    && notes
                        .snapshot(self.mode == "book")
                        .is_ok_and(|map| map == notes.map)
            })
    }
    pub fn convert(
        mut self,
        recipient: String,
        stop: Arc<AtomicBool>,
        mode: Option<String>,
    ) -> Result<Product, &'static str> {
        let changed = "笔记已更改，请重新分享";
        if !self.current() {
            return Err(changed);
        }
        let root = Path::new(SPOOL);
        if !root.exists() {
            fs::create_dir(root).map_err(|_| "无法建立导出目录")?;
        }
        #[cfg(not(test))]
        if fs::canonicalize(root).ok().as_deref() != Some(root) {
            return Err("导出目录不可用");
        }
        let dir = tempfile::Builder::new()
            .prefix("export-")
            .tempdir_in(root)
            .map_err(|_| "空间不足")?;
        let out = dir.path().join("output.pdf");
        let op = match (self.mode, mode.as_deref()) {
            ("notebook", None) => "notebook",
            ("annotated", None) => "annotated",
            ("book", Some("book")) => "book",
            ("book", Some("summary")) => {
                self.name = filename(&format!("标注汇总-{}", self.name.trim_end_matches(".pdf")));
                "summary"
            }
            _ => return Err("请重新选择导出方式"),
        };
        let mut tool = Command::new(TOOL);
        tool.arg(op).arg(&self.path);
        let mut index = None;
        if let Some((notes, _)) = &self.notes {
            use std::io::Write;
            // Keep the annotation index on private storage, outside the book volume.
            let mut tmp = tempfile::NamedTempFile::new_in(HOME).map_err(|_| "索引暂存失败")?;
            tmp.write_all(notes.map.as_bytes())
                .map_err(|_| "索引暂存失败")?;
            tool.arg(&notes.path).arg(tmp.path());
            index = Some(tmp);
        }
        let mut child = tool
            .arg(&out)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|_| "导出工具不可用")?;
        let started = Instant::now();
        loop {
            if stop.load(Ordering::Relaxed) || started.elapsed() > Duration::from_secs(1800) {
                let _ = child.kill();
                let _ = child.wait();
                return Err("导出已取消");
            }
            if child.try_wait().map_err(|_| "转换失败")?.is_some() {
                break;
            }
            std::thread::sleep(Duration::from_millis(150));
        }
        let info = child.wait_with_output().map_err(|_| "转换失败")?;
        drop(index);
        if !info.status.success() {
            return Err(failure(&info.stderr));
        }
        if !self.current() {
            return Err(changed);
        }
        let report: Report = serde_json::from_slice(&info.stdout).map_err(|_| "无法核对 PDF")?;
        if report.pages == 0
            || (self.mode != "book" && report.pages != self.pages)
            || report
                .damaged
                .iter()
                .any(|p| !(1..=report.pages).contains(p))
        {
            return Err("页数不一致，已取消发送");
        }
        self.pages = report.pages;
        let size = out.metadata().map_err(|_| "无法读取 PDF")?.len();
        if size > demo_core::book::KINDLE_LIMIT {
            return Err("PDF 超过 1 GiB");
        }
        if size == 0 {
            return Err("PDF 为空");
        }
        let damaged = report
            .damaged
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        if damaged.len() > 380 {
            return Err("受损页数过多，已取消发送");
        }
        Ok(Product {
            _dir: dir,
            path: out,
            source: self,
            recipient,
            damaged,
            unlocated: report.unlocated,
        })
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn identity() {
        assert!(uuid("ff003322-1222-0000-0123-0000ABCDEF21"));
        assert!(!uuid("ff003322-1222-0000-0123-0000ABCDEF2/"));
        assert!(!valid_relative("/mnt/us/other"));
        assert!(!valid_relative("book/../other"));
        assert_eq!(filename("..Test/Foo"), "TestFoo.pdf");
    }
}

#[cfg(test)]
mod reader_tests {
    use super::*;
    /// Opt in on a reader only. The setup supplies one real handoff in a
    /// private scratch directory. All generated products are owned by TempDir.
    #[test]
    #[ignore]
    fn device_handoff() {
        assert!(
            std::env::current_dir()
                .unwrap()
                .file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("mercury-test.")
        );
        let src = take().expect("inspect").expect("missing test request");
        assert!(take().unwrap().is_none());
        let modes = if src.mode == "book" {
            vec![Some("book".into()), Some("summary".into())]
        } else {
            vec![None]
        };
        for mode in modes {
            let p = src
                .clone()
                .convert("fixture".into(), Arc::default(), mode)
                .expect("real conversion");
            assert!(p.open("wrong").is_err());
            let mut pdf = p.open("fixture").unwrap();
            let offer =
                demo_core::book::validate(&p.source.name, &mut pdf).expect("reader PDF policy");
            println!(
                "{} pages={} bytes={} unlocated={} damaged={} sha256={}",
                src.mode,
                p.source.pages,
                offer.size,
                p.unlocated,
                !p.damaged.is_empty(),
                offer.sha256
            );
            let tmp = p.path.clone();
            drop(p);
            assert!(!tmp.exists());
        }
    }
}
