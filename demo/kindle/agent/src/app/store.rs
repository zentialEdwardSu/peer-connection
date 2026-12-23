//! Execute short transactions with the reader's SQLite binary. No shell, plaintext
//! filenames in argv or loaded database engine while Mercury is in standby.
use super::{HOME, aliases};
use serde_json::Value;
use std::{
    fmt::Write as _,
    io::{self, Write},
    path::Path,
    process::{Command, Stdio},
};

pub(super) struct Transfer {
    pub name: String,
    pub size: u64,
    pub peer: String,
    pub received: bool,
}

pub(super) fn literal(text: &str) -> String {
    let mut out = String::from("CAST(X'");
    for byte in text.bytes() {
        write!(&mut out, "{byte:02x}").unwrap();
    }
    out.push_str("' AS TEXT)");
    out
}

fn query(sql: &str) -> io::Result<String> {
    sqlite(&Path::new(HOME).join("mercury.sqlite"), sql, false)
}
pub(super) fn sqlite(path: &Path, sql: &str, readonly: bool) -> io::Result<String> {
    let mut sqlite = Command::new("/usr/bin/sqlite3");
    if readonly {
        sqlite.arg("-readonly");
    }
    let mut cmd = sqlite
        .args(["-batch", "-bail", "-noheader", "-init", "/dev/null"])
        .arg(path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let input = writeln!(cmd.stdin.take().unwrap(), ".timeout 2000\n{sql}");
    let out = cmd.wait_with_output()?;
    input?;
    if !out.status.success() {
        return Err(io::Error::other("history unavailable"));
    }
    String::from_utf8(out.stdout).map_err(io::Error::other)
}

pub(super) fn init() -> io::Result<()> {
    query(
        "CREATE TABLE IF NOT EXISTS preferences(key TEXT PRIMARY KEY, value INTEGER NOT NULL);
           CREATE TABLE IF NOT EXISTS automatic(peer TEXT PRIMARY KEY);
           CREATE TABLE IF NOT EXISTS history(id INTEGER PRIMARY KEY, name TEXT NOT NULL,
             size INTEGER NOT NULL, peer TEXT NOT NULL, received INTEGER NOT NULL,
             time INTEGER NOT NULL, result TEXT NOT NULL);",
    )
    .map(drop)
}
pub(super) fn overlay_enabled() -> io::Result<bool> {
    match query("SELECT value FROM preferences WHERE key='share_button';")?.trim() {
        "" | "1" => Ok(true),
        "0" => Ok(false),
        _ => Err(io::ErrorKind::InvalidData.into()),
    }
}
pub(super) fn set_overlay(enabled: bool) -> io::Result<()> {
    query(&format!(
        "INSERT OR REPLACE INTO preferences VALUES ('share_button',{});",
        u8::from(enabled)
    ))
    .map(drop)
}

pub(super) fn automatic() -> io::Result<std::collections::BTreeSet<String>> {
    let rows = query("SELECT peer FROM automatic;")?;
    Ok(rows
        .lines()
        .filter(|s| aliases::parse(s).is_some())
        .map(str::to_owned)
        .collect())
}
pub(super) fn set_auto(peer: &str, enable: bool) -> io::Result<()> {
    let key = literal(peer);
    let sql = if enable {
        format!("INSERT OR IGNORE INTO automatic VALUES ({key});")
    } else {
        format!("DELETE FROM automatic WHERE peer={key};")
    };
    query(&sql).map(drop)
}
pub(super) fn append(t: Transfer, result: &str) -> io::Result<()> {
    query(&format!(
        "INSERT INTO history(name,size,peer,received,time,result)
      VALUES ({},{},{},{},unixepoch(),{});",
        literal(&t.name),
        t.size,
        literal(&t.peer),
        u8::from(t.received),
        literal(result)
    ))
    .map(drop)
}
pub(super) fn clear() -> io::Result<()> {
    query("DELETE FROM history;").map(drop)
}
pub(super) fn page(page: usize) -> io::Result<Vec<Value>> {
    let skip = page.checked_mul(8).ok_or(io::ErrorKind::InvalidInput)?;
    let rows=query(&format!("SELECT json_object('name',name,'size',size,'peer',peer,
        'received',json(CASE received WHEN 1 THEN 'true' ELSE 'false' END),'time',time,'result',result)
        FROM history ORDER BY id DESC LIMIT 9 OFFSET {skip};"))?;
    rows.lines()
        .map(|line| serde_json::from_str(line).map_err(io::Error::from))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    #[ignore]
    fn device_history() {
        assert!(
            std::env::current_dir()
                .unwrap()
                .file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("mercury-test.")
        );
        init().unwrap();
        assert!(overlay_enabled().unwrap());
        set_overlay(false).unwrap();
        init().unwrap();
        let id = "11".repeat(32);
        set_auto(&id, true).unwrap();
        let name = "测试' ; --.txt";
        for i in 0..10 {
            append(
                Transfer {
                    name: name.into(),
                    size: 1 << 30,
                    peer: "fixture".into(),
                    received: i % 2 == 1,
                },
                "saved",
            )
            .unwrap()
        }
        let recent = page(0).unwrap();
        assert_eq!(recent.len(), 9);
        assert_eq!(recent[0]["name"], name);
        assert_eq!(recent[0]["received"], true);
        assert_eq!(page(1).unwrap().len(), 2);
        clear().unwrap();
        assert!(page(0).unwrap().is_empty());
        assert!(!overlay_enabled().unwrap());
        set_overlay(true).unwrap();
        assert!(overlay_enabled().unwrap());
        assert!(automatic().unwrap().contains(&id));
        set_auto(&id, false).unwrap();
        assert!(automatic().unwrap().is_empty());
    }
}
