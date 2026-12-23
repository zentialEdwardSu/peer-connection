use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::Path,
};

use peer_runtime::PeerId;

const CAP: u64 = 32 * 1024;

#[derive(Default)]
pub(super) struct Aliases(BTreeMap<String, String>);

impl Aliases {
    pub fn load(path: &Path) -> io::Result<Self> {
        let file = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
        {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(error) => return Err(error),
        };
        let mut bytes = Vec::new();
        file.take(CAP + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > CAP {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let labels: BTreeMap<String, String> = serde_json::from_slice(&bytes)?;
        if labels.len() > 64
            || labels
                .iter()
                .any(|(key, name)| parse(key).is_none() || !valid(name))
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(Self(labels))
    }

    pub fn name(&self, peer: PeerId) -> String {
        let id = format(peer);
        self.0
            .get(&id)
            .cloned()
            .unwrap_or_else(|| id[..12].to_owned())
    }

    // Called only after the authenticated application handshake. A display
    // name never participates in authorization or automatic acceptance.
    pub fn remember_platform(
        &mut self,
        path: &Path,
        peer: PeerId,
        platform: &str,
    ) -> io::Result<()> {
        let id = format(peer);
        if self.0.contains_key(&id) {
            return Ok(());
        }
        let name = if self.0.values().any(|other| other == platform) {
            format!("{} {}", platform, &id[..6])
        } else {
            platform.to_owned()
        };
        self.update(path, peer, Some(name))
    }

    pub fn update(&mut self, path: &Path, peer: PeerId, name: Option<String>) -> io::Result<()> {
        let mut updated = self.0.clone();
        let id = format(peer);
        if let Some(name) = name {
            if !valid(&name) || (updated.len() >= 64 && !updated.contains_key(&id)) {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            updated.insert(id, name);
        } else {
            updated.remove(&id);
        }
        let staged = path.with_extension("tmp");
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&staged)?;
        file.write_all(&serde_json::to_vec(&updated)?)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&staged, path)?;
        File::open(path.parent().ok_or(io::ErrorKind::InvalidInput)?)?.sync_all()?;
        self.0 = updated;
        Ok(())
    }
}

fn valid(name: &str) -> bool {
    !name.trim().is_empty()
        && name.len() <= 80
        && name.chars().all(|c| {
            !c.is_control() && !matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
}

pub(super) fn format(peer: PeerId) -> String {
    let mut text = String::with_capacity(64);
    for byte in peer {
        use std::fmt::Write as _;
        write!(text, "{byte:02x}").expect("writing to a String");
    }
    text
}

pub(super) fn parse(text: &str) -> Option<PeerId> {
    if text.len() != 64 || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let mut id = [0; 32];
    for (offset, byte) in id.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[offset * 2..][..2], 16).ok()?;
    }
    Some(id)
}

#[test]
fn names_survive_reconnect_and_keep_the_user_alias() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("aliases.json");
    let mut names = Aliases::default();
    names.remember_platform(&path, [1; 32], "Windows").unwrap();
    names.remember_platform(&path, [2; 32], "Windows").unwrap();
    assert_eq!(names.name([1; 32]), "Windows");
    assert_ne!(names.name([2; 32]), "Windows");
    names.update(&path, [1; 32], Some("书房".into())).unwrap();
    let mut restored = Aliases::load(&path).unwrap();
    restored
        .remember_platform(&path, [1; 32], "Windows")
        .unwrap();
    assert_eq!(restored.name([1; 32]), "书房");
}
