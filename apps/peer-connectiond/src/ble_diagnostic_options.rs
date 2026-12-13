use std::{ffi::OsString, path::PathBuf};

use peer_runtime::bootstrap::diagnostic::Mtu;

pub(super) fn absolute_path(value: OsString) -> Option<PathBuf> {
    let path = PathBuf::from(value);
    path.is_absolute().then_some(path)
}

pub(super) fn mtu(value: &str) -> Option<Mtu> {
    match value {
        "23" => Some(Mtu::Force23),
        "247" => Some(Mtu::Cap247),
        "negotiated" => Some(Mtu::Negotiated),
        _ => None,
    }
}

pub(super) fn rounds(value: &str) -> Option<u8> {
    if value.starts_with('0') || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    value
        .parse()
        .ok()
        .filter(|number| (1..=30).contains(number))
}
