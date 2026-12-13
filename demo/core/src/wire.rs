use crate::book;
use serde::{
    Deserialize, Serialize,
    de::{Error, MapAccess, Visitor},
};
use serde_json::{Map, Value, json};
use std::fmt;

pub(crate) type Result<T> = std::result::Result<T, &'static str>;
pub(crate) const BAD: &str = "bad_request";
pub(crate) const MAX: u64 = 104_857_600;

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct Offer {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub size: u64,
    pub sha256: String,
}

pub fn hex_id() -> String {
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes).expect("OS random source");
    hex::encode(bytes)
}

pub(crate) fn is_hex(s: &str, n: usize) -> bool {
    s.len() == n
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

struct Flat;
impl<'de> Visitor<'de> for Flat {
    type Value = Value;
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a flat v1 object")
    }
    fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> std::result::Result<Value, A::Error> {
        let mut out = Map::new();
        while let Some((key, value)) = a.next_entry::<String, Value>()? {
            if !(value.is_string() || value.is_boolean() || value.is_u64())
                || out.insert(key, value).is_some()
            {
                return Err(A::Error::custom(BAD));
            }
        }
        Ok(Value::Object(out))
    }
}
pub(crate) fn parse(raw: &[u8]) -> Result<Value> {
    if raw.len() > 32768 {
        return Err("too_large");
    }
    let mut reader = serde_json::Deserializer::from_slice(raw);
    let obj = serde::Deserializer::deserialize_map(&mut reader, Flat).map_err(|_| BAD)?;
    reader.end().map_err(|_| BAD)?;
    if obj["v"] != 1 {
        return Err("version");
    }
    Ok(obj)
}

pub(crate) fn field<'a>(v: &'a Value, k: &str) -> Result<&'a str> {
    v[k].as_str().ok_or(BAD)
}
fn shape(v: &Value, keys: &[&str]) -> Result<()> {
    let map = v.as_object().ok_or(BAD)?;
    if map.len() != keys.len() || !keys.iter().all(|k| map.contains_key(*k)) {
        Err(BAD)
    } else {
        Ok(())
    }
}
pub(crate) fn text(body: &str) -> Result<()> {
    if body.len() > 8192 {
        return Err("too_large");
    }
    if body.is_empty() || body.contains('\0') {
        return Err(BAD);
    }
    Ok(())
}
fn platform(v: &Value) -> Result<()> {
    if !matches!(field(v, "platform")?, "android" | "windows" | "kindle")
        || !matches!(field(v, "network")?, "lan" | "p2p")
    {
        return Err(BAD);
    }
    Ok(())
}
pub(crate) fn request(v: &Value) -> Result<()> {
    let op = field(v, "op")?;
    if !matches!(op, "idle" | "demo.hello") && !is_hex(field(v, "id")?, 32) {
        return Err(BAD);
    }
    match op {
        "demo.hello" => {
            shape(v, &["v", "op", "platform", "network", "seen"])?;
            platform(v)?;
            if !is_hex(field(v, "seen")?, 8) {
                return Err(BAD);
            }
        }
        "idle" => shape(v, &["v", "op"])?,
        "text.send" => {
            shape(v, &["v", "op", "id", "body"])?;
            text(field(v, "body")?)?;
        }
        "file.offer" => {
            shape(v, &["v", "op", "id", "name", "kind", "size", "sha256"])?;
            let size = v["size"].as_u64().ok_or(BAD)?;
            if size > MAX {
                return Err("too_large");
            }
            if size == 0 || book::kind(field(v, "name")?)? != field(v, "kind")? {
                return Err(book::UNSUPPORTED);
            }
            if !is_hex(field(v, "sha256")?, 64) {
                return Err(BAD);
            }
        }
        "file.progress" => {
            shape(v, &["v", "op", "id", "bytes"])?;
            if v["bytes"].as_u64().is_none_or(|n| n > MAX) {
                return Err(BAD);
            }
        }
        "file.status" | "file.cancel" => shape(v, &["v", "op", "id"])?,
        _ => return Err(BAD),
    }
    Ok(())
}
const ERRORS: &[&str] = &[
    "bad_request",
    "version",
    "mismatch",
    "busy",
    "rejected",
    "expired",
    "unsafe_name",
    "unsupported_file_type",
    "too_large",
    "no_space",
    "io",
    "hash",
    "length",
    "cancelled",
    "unknown_id",
    "conflict",
];
pub(crate) fn error(v: &Value) -> Result<&'static str> {
    ERRORS.iter().copied().find(|&s| v["error"] == s).ok_or(BAD)
}
pub(crate) fn response(raw: &[u8], req: &Value) -> Result<Value> {
    let v = parse(raw)?;
    if req.get("id") != v.get("id") {
        return Err("mismatch");
    }
    if !v["ok"].as_bool().ok_or(BAD)? {
        if req.get("id").is_some() {
            shape(&v, &["v", "id", "ok", "error"])?
        } else {
            shape(&v, &["v", "ok", "error"])?
        }
        return Err(error(&v)?);
    }
    match field(req, "op")? {
        "demo.hello" => {
            shape(&v, &["v", "ok", "network", "platform"])?;
            platform(&v)?;
        }
        "text.send" | "file.offer" => shape(&v, &["v", "ok", "id"])?,
        "file.status" | "file.cancel" => match field(&v, "state")? {
            "saved" => {
                shape(&v, &["v", "ok", "id", "state", "size", "sha256"])?;
                if !is_hex(field(&v, "sha256")?, 64) || !matches!(v["size"].as_u64(), Some(1..=MAX))
                {
                    return Err(BAD);
                }
            }
            "failed" => {
                shape(&v, &["v", "ok", "id", "state", "error"])?;
                error(&v)?;
            }
            "cancelled" | "receiving" | "verifying" => shape(&v, &["v", "ok", "id", "state"])?,
            _ => return Err(BAD),
        },
        _ => return Err(BAD),
    }
    Ok(v)
}
pub(crate) fn ok(id: &str) -> Value {
    json!({"v":1,"id":id,"ok":true})
}
pub(crate) fn fail(id: &str, reason: &str) -> Value {
    let mut v = json!({"v":1,"ok":false,"error":reason});
    if is_hex(id, 32) {
        v["id"] = id.into()
    }
    v
}
pub(crate) fn bytes(v: &Value) -> Result<Vec<u8>> {
    let b = serde_json::to_vec(v).map_err(|_| BAD)?;
    if b.len() > 32768 {
        Err("too_large")
    } else {
        Ok(b)
    }
}

#[test]
fn shared_protocol() {
    let cases: Vec<Value> =
        serde_json::from_str(include_str!("../../protocol/messages.json")).unwrap();
    for case in cases {
        let parsed = parse(case["json"].as_str().unwrap().as_bytes()).and_then(|v| request(&v));
        assert_eq!(parsed.is_ok(), case["valid"], "{case}");
    }
    assert!(parse(&[0xff]).is_err());
    assert!(parse(&[b' '; 32769]).is_err());
    assert!(text(&"a".repeat(8192)).is_ok());
    assert!(text(&"界".repeat(2731)).is_err());
}
