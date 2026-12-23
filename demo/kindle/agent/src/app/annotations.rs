//! Locate a single local PDOC and just its own handwriting. No payload text or
//! account paths cross the GTK boundary. Local edits take precedence over stale
//! server snapshots; wait for materialization if the edit semantics are unknown.
use super::store::{literal, sqlite};
use serde_json::Value;
use std::{
    fs, io,
    path::{Path, PathBuf},
};

#[derive(Clone, PartialEq, Eq)]
pub(super) struct Notes {
    pub path: PathBuf,
    pub map: String,
    pub title: String,
    key: String,
}
fn bad() -> io::Error {
    io::ErrorKind::InvalidData.into()
}

pub(super) fn locate(path: &Path, book: bool) -> Result<Notes, &'static str> {
    let missing = "无法核对原文和笔迹";
    let name = literal(path.to_str().ok_or(missing)?);
    let sql = format!(
        "SELECT DISTINCT json_array(p_cdeKey,p_titles_0_nominal)
        FROM Entries WHERE p_location={name} AND p_cdeType='PDOC' LIMIT 2;"
    );
    let rows = sqlite(Path::new("/var/local/cc.db"), &sql, true).map_err(|_| missing)?;
    let (key, title): (String, Option<String>) =
        serde_json::from_str(rows.trim()).map_err(|_| missing)?;
    if key.is_empty()
        || key.len() > 180
        || !key
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
    {
        return Err(missing);
    }
    let ink = Path::new("/mnt/us/.notebooks").join(format!("{key}!!PDOC!!notebook/nbk"));
    if !ink.is_file() || fs::canonicalize(&ink).ok().as_ref() != Some(&ink) {
        return Err("未找到本机手写批注");
    }
    let mut notes = Notes {
        key,
        path: ink,
        title: title.unwrap_or_default(),
        map: String::new(),
    };
    notes.map = notes.snapshot(book).map_err(|e| match e.kind() {
        io::ErrorKind::WouldBlock => "请等待批注保存完成",
        _ => "无法核对批注位置",
    })?;
    Ok(notes)
}

impl Notes {
    pub fn snapshot(&self, book: bool) -> io::Result<String> {
        let key = literal(&self.key);
        let root = Path::new("/mnt/us/system/ksdk/.annotations");
        let mut found = None;
        for folder in fs::read_dir(root)? {
            let folder = folder?;
            if !folder.file_type()?.is_dir() {
                continue;
            }
            for file in fs::read_dir(folder.path())? {
                let file = file?;
                if !file.file_type()?.is_file() || file.path().extension().is_none_or(|x| x != "db")
                {
                    continue;
                }
                let sql=format!("BEGIN;
                    SELECT COUNT(*) FROM local_edit WHERE instr(dataset_id,{key}||'-PDOC-')=1;
                    SELECT json_array(dataset_id,json_extract(serialized_payload,'$.type'),
                        json_extract(serialized_payload,'$.start_position.shortPosition'),
                        json_extract(serialized_payload,'$.end_position.shortPosition'),
                        CASE WHEN json_valid(json_extract(serialized_payload,'$.json_metadata'))
                        THEN json_extract(json_extract(serialized_payload,'$.json_metadata'),'$.note_id') END)
                    FROM server_view
                    WHERE instr(dataset_id,{key}||'-PDOC-')=1
                    AND json_extract(serialized_payload,'$.book_data.asin')={key}
                    AND json_extract(serialized_payload,'$.book_data.contentType')='PDOC'
                    AND json_extract(serialized_payload,'$.type') IS NOT NULL
                    ORDER BY json_extract(serialized_payload,'$.start_position.shortPosition'),annotation_id LIMIT 10001;
                    COMMIT;");
                let data = sqlite(&file.path(), &sql, true)?;
                if let Some(map) = parse(&data, book)? {
                    if found.replace(map).is_some() {
                        return Err(bad());
                    }
                }
            }
        }
        found.ok_or_else(bad)
    }
}

fn parse(data: &str, book: bool) -> io::Result<Option<String>> {
    let mut lines = data.lines();
    if lines.next() != Some("0") {
        return Err(io::ErrorKind::WouldBlock.into());
    }
    let mut out = String::new();
    let mut dataset = None;
    for (n, line) in lines.enumerate() {
        if n >= 10000 {
            return Err(bad());
        }
        let row: Value = serde_json::from_str(line)?;
        let ds = row[0].as_str().ok_or_else(bad)?;
        if dataset.as_deref().is_some_and(|d| d != ds) {
            return Err(bad());
        }
        dataset = Some(ds.to_owned());
        let kind = row[1].as_str().ok_or_else(bad)?;
        let ink = kind == "HANDWRITTENINLINENOTE";
        if !ink && !matches!(kind, "UNDERLINE" | "HIGHLIGHT" | "CIRCLE") {
            continue;
        }
        if !ink && !book {
            return Err(bad());
        }
        let start = row[2].as_u64().ok_or_else(bad)?;
        let end = row[3].as_u64().filter(|v| *v >= start).ok_or_else(bad)?;
        let id = if ink {
            row[4]
                .as_str()
                .filter(|s| !s.is_empty() && s.len() <= 200 && !s.chars().any(char::is_control))
                .ok_or_else(bad)?
        } else {
            "-"
        };
        if book {
            out.push_str(&format!("{kind}\t{start}\t{end}\t{id}\n"))
        } else {
            out.push_str(&format!("pid\t{start}\t{id}\n"))
        }
    }
    Ok(dataset.map(|_| out))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn matched_positions() {
        let item = "0\n[\"doc\",\"HANDWRITTENINLINENOTE\",2550,2550,\"id\"]\n";
        assert_eq!(parse(item, false).unwrap().unwrap(), "pid\t2550\tid\n");
        assert_eq!(
            parse(item, true).unwrap().unwrap(),
            "HANDWRITTENINLINENOTE\t2550\t2550\tid\n"
        );
        assert!(parse("1\n", true).is_err());
        assert!(parse("0\n[\"b\",\"CIRCLE\",23,66,null]\n", false).is_err());
        assert!(
            parse(
                &format!("{item}[\"other\",\"UNDERLINE\",23,66,null]\n"),
                true
            )
            .is_err()
        );
        assert!(parse("0\n[\"a\",\"HANDWRITTENINLINENOTE\",0,0,\"x\\ny\"]", true).is_err());
    }
}
